use crate::config::{CliArgs, DeleteMode, ThemeMode};
use crate::engine::metrics::LiveMetrics;
use crate::engine::{execute_plan, ExecutionSummary};
use crate::safety::{validate_paths, ValidatedPaths, ValidationError};
use crate::scan::{scan_and_plan, MirrorPlan, ScanLiveCounters};
use crate::tree::{DiffTree, FlatRow, ReviewTab};
use crossbeam_channel::{bounded, Receiver};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    ValidationError,
    Scanning,
    Review,
    Confirm,
    Running,
    Summary,
}

pub struct App {
    pub args: CliArgs,
    pub screen: Screen,
    pub should_quit: bool,
    pub exit_code: i32,
    pub tick: u64,
    pub show_help: bool,

    // Phase 0
    pub validated: Option<ValidatedPaths>,
    pub validation_error: Option<ValidationError>,

    // Phase 1: Scanning
    pub scan_started: Instant,
    pub scan_counters: Arc<ScanLiveCounters>,
    pub scan_cancel: Arc<AtomicBool>,
    pub scan_rx: Option<Receiver<Result<MirrorPlan, String>>>,

    // Phase 2: Review
    pub plan: Option<Arc<MirrorPlan>>,
    pub tree: Option<DiffTree>,
    pub review_tab: ReviewTab,
    pub delete_mode: DeleteMode,
    pub theme: ThemeMode,
    pub show_unchanged: bool,
    pub show_inspector: bool,
    pub sort_deletions_by_size: bool,
    pub expanded: HashSet<String>,
    pub flat_rows: Vec<FlatRow>,
    pub selected_row: usize,
    pub scroll_offset: usize,
    pub filter_active: bool,
    pub filter_text: String,

    // Phase 3: Confirm modal
    pub confirm_input: String,

    // Phase 4: Running & Summary
    pub metrics: Option<Arc<LiveMetrics>>,
    pub exec_rx: Option<Receiver<ExecutionSummary>>,
    pub summary: Option<ExecutionSummary>,
    pub show_errors: bool,

    // Smoothed speed tracking
    last_speed_sample: Instant,
    last_bytes_sample: u64,
    pub ema_speed_bps: f64,
}

impl App {
    pub fn new(args: CliArgs) -> Self {
        let delete_mode = args.delete_mode;
        let no_color_env = std::env::var_os("NO_COLOR")
            .map(|v| !v.is_empty())
            .unwrap_or(false);
        let theme = if args.no_color || no_color_env {
            ThemeMode::Mono
        } else {
            args.theme
        };
        let mut app = Self {
            args,
            screen: Screen::Scanning,
            should_quit: false,
            exit_code: 0,
            tick: 0,
            show_help: false,
            validated: None,
            validation_error: None,
            scan_started: Instant::now(),
            scan_counters: Arc::new(ScanLiveCounters::default()),
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_rx: None,
            plan: None,
            tree: None,
            review_tab: ReviewTab::Overview,
            delete_mode,
            theme,
            show_unchanged: false,
            show_inspector: false, // Clean & calm by default; press [i] to toggle
            sort_deletions_by_size: true,
            expanded: HashSet::new(),
            flat_rows: Vec::new(),
            selected_row: 0,
            scroll_offset: 0,
            filter_active: false,
            filter_text: String::new(),
            confirm_input: String::new(),
            metrics: None,
            exec_rx: None,
            summary: None,
            show_errors: false,
            last_speed_sample: Instant::now(),
            last_bytes_sample: 0,
            ema_speed_bps: 0.0,
        };
        app.start_validate_and_scan();
        app
    }

    pub fn start_validate_and_scan(&mut self) {
        self.validation_error = None;
        self.plan = None;
        self.tree = None;
        self.flat_rows.clear();
        self.expanded.clear();
        self.selected_row = 0;
        self.scroll_offset = 0;

        match validate_paths(&self.args) {
            Ok(valid) => {
                self.validated = Some(valid.clone());
                self.screen = Screen::Scanning;
                self.scan_started = Instant::now();
                self.scan_counters = Arc::new(ScanLiveCounters::default());
                self.scan_cancel = Arc::new(AtomicBool::new(false));

                let (tx, rx) = bounded(1);
                self.scan_rx = Some(rx);
                let args = self.args.clone();
                let counters = self.scan_counters.clone();
                let cancel = self.scan_cancel.clone();
                std::thread::spawn(move || {
                    let res = scan_and_plan(valid, &args, counters, cancel);
                    let _ = tx.send(res);
                });
            }
            Err(err) => {
                self.validation_error = Some(err);
                self.exit_code = 2;
                self.screen = Screen::ValidationError;
            }
        }
    }

    pub fn refresh_flat_rows(&mut self) {
        let Some(tree) = &self.tree else {
            self.flat_rows.clear();
            return;
        };
        let prev_key = self.flat_rows.get(self.selected_row).map(|r| r.key().to_string());
        self.flat_rows = tree.flatten(
            self.review_tab,
            &self.expanded,
            self.show_unchanged,
            &self.filter_text,
            self.sort_deletions_by_size,
        );
        if let Some(pk) = prev_key {
            if let Some(pos) = self.flat_rows.iter().position(|r| r.key() == pk) {
                self.selected_row = pos;
            }
        }
        if self.selected_row >= self.flat_rows.len() {
            self.selected_row = self.flat_rows.len().saturating_sub(1);
        }
    }

    pub fn required_confirm_phrase(&self) -> Option<String> {
        let plan = self.plan.as_ref()?;
        if plan.empty_source_danger {
            Some(format!("WIPE {}", plan.dst_total_files))
        } else if plan.high_impact_delete {
            Some(plan.dst_folder_name())
        } else {
            None
        }
    }

    pub fn is_confirm_unlocked(&self) -> bool {
        match self.required_confirm_phrase() {
            Some(phrase) => self.confirm_input.trim() == phrase,
            None => true,
        }
    }

    fn start_execution(&mut self) {
        let Some(plan) = self.plan.clone() else {
            return;
        };
        let metrics = Arc::new(LiveMetrics::new(
            plan.total_write_bytes(),
            plan.total_write_files(),
            plan.delete_files,
            plan.delete_bytes,
            plan.io_profile.large_workers,
        ));
        self.metrics = Some(metrics.clone());
        self.summary = None;
        self.last_speed_sample = Instant::now();
        self.last_bytes_sample = 0;
        self.ema_speed_bps = 0.0;
        self.screen = Screen::Running;

        let (tx, rx) = bounded(1);
        self.exec_rx = Some(rx);
        let args = self.args.clone();
        let del_mode = self.delete_mode;

        std::thread::spawn(move || {
            let summary = execute_plan(plan, args, del_mode, metrics);
            let _ = tx.send(summary);
        });
    }

    pub fn run<B: ratatui::backend::Backend>(&mut self, terminal: &mut Terminal<B>) -> io::Result<i32>
    where
        io::Error: From<B::Error>,
    {
        while !self.should_quit {
            self.poll_background();
            terminal.draw(|f| crate::ui::render(f, self))?;

            if event::poll(Duration::from_millis(40))? {
                if let Event::Key(key) = event::read()? {
                    // Only handle Press events (Crossterm on Windows can emit Press + Release)
                    if key.kind == crossterm::event::KeyEventKind::Press {
                        self.handle_key(key);
                    }
                }
            }
            self.tick = self.tick.wrapping_add(1);
        }
        Ok(self.exit_code)
    }

    fn poll_background(&mut self) {
        if self.screen == Screen::Scanning {
            if let Some(rx) = &self.scan_rx {
                if let Ok(result) = rx.try_recv() {
                    self.scan_rx = None;
                    match result {
                        Ok(plan) => {
                            let tree = DiffTree::from_plan(&plan);
                            self.plan = Some(Arc::new(plan));
                            self.tree = Some(tree);
                            self.review_tab = ReviewTab::Overview;
                            self.refresh_flat_rows();
                            self.screen = Screen::Review;
                        }
                        Err(_) => {
                            self.should_quit = true;
                            self.exit_code = 1;
                        }
                    }
                }
            }
        } else if self.screen == Screen::Running {
            // Update EMA transfer speed
            if let Some(m) = &self.metrics {
                let dt = self.last_speed_sample.elapsed().as_secs_f64();
                if dt >= 0.25 {
                    let cur = m.bytes_copied.load(Ordering::Relaxed);
                    let inst_bps = cur.saturating_sub(self.last_bytes_sample) as f64 / dt;
                    if self.ema_speed_bps == 0.0 {
                        self.ema_speed_bps = inst_bps;
                    } else {
                        self.ema_speed_bps = 0.35 * inst_bps + 0.65 * self.ema_speed_bps;
                    }
                    self.last_bytes_sample = cur;
                    self.last_speed_sample = Instant::now();
                }
            }

            if let Some(rx) = &self.exec_rx {
                if let Ok(summary) = rx.try_recv() {
                    self.exec_rx = None;
                    if self.metrics.as_ref().map(|m| m.error_count()).unwrap_or(0) > 0 {
                        self.exit_code = 1;
                    }
                    self.summary = Some(summary);
                    self.screen = Screen::Summary;
                }
            }
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        // Ctrl+C anywhere
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            match self.screen {
                Screen::Scanning => {
                    self.scan_cancel.store(true, Ordering::Relaxed);
                    self.should_quit = true;
                }
                Screen::Running => {
                    if let Some(m) = &self.metrics {
                        m.cancel.store(true, Ordering::Relaxed);
                    }
                }
                _ => self.should_quit = true,
            }
            return;
        }

        if self.show_help {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')) {
                self.show_help = false;
            }
            return;
        }

        if key.code == KeyCode::Char('?') && self.screen != Screen::Confirm && !self.filter_active {
            self.show_help = true;
            return;
        }

        match self.screen {
            Screen::ValidationError => {
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Enter | KeyCode::Esc) {
                    self.should_quit = true;
                }
            }
            Screen::Scanning => {
                if matches!(key.code, KeyCode::Char('q') | KeyCode::Esc) {
                    self.scan_cancel.store(true, Ordering::Relaxed);
                    self.should_quit = true;
                }
            }
            Screen::Review => self.handle_review_key(key),
            Screen::Confirm => self.handle_confirm_key(key),
            Screen::Running => self.handle_running_key(key),
            Screen::Summary => match key.code {
                KeyCode::Char('q') | KeyCode::Enter | KeyCode::Esc => self.should_quit = true,
                KeyCode::Char('r') => self.start_validate_and_scan(),
                _ => {}
            },
        }
    }

    fn handle_review_key(&mut self, key: KeyEvent) {
        if self.filter_active {
            match key.code {
                KeyCode::Esc => {
                    self.filter_active = false;
                    self.filter_text.clear();
                    self.refresh_flat_rows();
                }
                KeyCode::Enter => {
                    self.filter_active = false;
                }
                KeyCode::Backspace => {
                    self.filter_text.pop();
                    self.refresh_flat_rows();
                }
                KeyCode::Char(c) => {
                    self.filter_text.push(c);
                    self.refresh_flat_rows();
                }
                _ => {}
            }
            return;
        }

        match key.code {
            KeyCode::Char('q') => self.should_quit = true,
            KeyCode::Esc => {
                if !self.filter_text.is_empty() {
                    self.filter_text.clear();
                    self.refresh_flat_rows();
                } else {
                    self.should_quit = true;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !self.flat_rows.is_empty() {
                    self.selected_row = (self.selected_row + 1).min(self.flat_rows.len() - 1);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected_row = self.selected_row.saturating_sub(1);
            }
            KeyCode::PageDown => {
                if !self.flat_rows.is_empty() {
                    self.selected_row = (self.selected_row + 15).min(self.flat_rows.len() - 1);
                }
            }
            KeyCode::PageUp => {
                self.selected_row = self.selected_row.saturating_sub(15);
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                if let Some(FlatRow::Dir { key, expanded, .. }) = self.flat_rows.get(self.selected_row).cloned() {
                    if expanded {
                        self.expanded.remove(&key);
                    } else {
                        self.expanded.insert(key);
                    }
                    self.refresh_flat_rows();
                }
            }
            KeyCode::Right | KeyCode::Char('l') => {
                if let Some(FlatRow::Dir { key, .. }) = self.flat_rows.get(self.selected_row).cloned() {
                    self.expanded.insert(key);
                    self.refresh_flat_rows();
                }
            }
            KeyCode::Left | KeyCode::Char('h') => {
                if let Some(FlatRow::Dir { key, expanded, .. }) = self.flat_rows.get(self.selected_row).cloned() {
                    if expanded {
                        self.expanded.remove(&key);
                        self.refresh_flat_rows();
                    }
                }
            }
            KeyCode::Char('c') => {
                self.expanded.clear();
                self.refresh_flat_rows();
            }
            KeyCode::Char('u') => {
                self.show_unchanged = !self.show_unchanged;
                self.refresh_flat_rows();
            }
            KeyCode::Char('i') => {
                self.show_inspector = !self.show_inspector;
            }
            KeyCode::Char('d') => {
                self.delete_mode = self.delete_mode.next();
            }
            KeyCode::Char('t') => {
                self.theme = self.theme.next();
            }
            KeyCode::Char('s') => {
                self.sort_deletions_by_size = !self.sort_deletions_by_size;
                self.refresh_flat_rows();
            }
            KeyCode::Char('/') => {
                self.filter_active = true;
            }
            KeyCode::Char('1') => {
                self.review_tab = ReviewTab::Overview;
                self.refresh_flat_rows();
            }
            KeyCode::Char('2') => {
                self.review_tab = ReviewTab::Deletions;
                self.refresh_flat_rows();
            }
            KeyCode::Char('3') => {
                self.review_tab = ReviewTab::Copies;
                self.refresh_flat_rows();
            }
            KeyCode::Char('4') => {
                self.review_tab = ReviewTab::Warnings;
                self.refresh_flat_rows();
            }
            KeyCode::Tab => {
                self.review_tab = self.review_tab.next();
                self.refresh_flat_rows();
            }
            KeyCode::Char('r') => {
                self.start_validate_and_scan();
            }
            KeyCode::Char('P') => {
                if !self.args.dry_run {
                    if let Some(plan) = &self.plan {
                        if plan.has_any_changes() && plan.insufficient_space_bytes.is_none() {
                            self.confirm_input.clear();
                            self.screen = Screen::Confirm;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_confirm_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('d') {
            self.delete_mode = self.delete_mode.next();
            return;
        }
        match key.code {
            KeyCode::Esc => {
                self.confirm_input.clear();
                self.screen = Screen::Review;
            }
            KeyCode::Enter => {
                if self.is_confirm_unlocked() {
                    self.start_execution();
                }
            }
            KeyCode::Backspace => {
                self.confirm_input.pop();
            }
            KeyCode::Char(c) => {
                if self.required_confirm_phrase().is_some() {
                    self.confirm_input.push(c);
                } else if c == 'd' {
                    self.delete_mode = self.delete_mode.next();
                }
            }
            _ => {}
        }
    }

    fn handle_running_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('p') => {
                if let Some(m) = &self.metrics {
                    let cur = m.paused.load(Ordering::Relaxed);
                    m.paused.store(!cur, Ordering::Relaxed);
                }
            }
            KeyCode::Char('e') => {
                self.show_errors = !self.show_errors;
            }
            KeyCode::Esc | KeyCode::Char('q') => {
                if let Some(m) = &self.metrics {
                    m.cancel.store(true, Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }
}
