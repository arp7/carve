use crate::app::{App, Screen};
use crate::config::{DeleteMode, ThemeMode};
use crate::engine::metrics::ExecPhase;
use crate::scan::DiffAction;
use crate::tree::{FlatRow, ReviewTab, SubtreeKind};
use crate::util::{
    display_path, format_bytes, format_count, format_duration, format_mtime_date, format_rate,
    format_signed_bytes, truncate_middle,
};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Gauge, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::sync::atomic::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub mono: bool,
    pub text: Color,
    pub muted: Color,
    pub dim: Color,
    pub accent: Color,
    pub copy: Color,
    pub update: Color,
    pub moved: Color,
    pub warn: Color,
    pub delete: Color,
    pub sel_bg: Color,
    pub modal_bg: Color,
    pub gauge_bg: Color,
}

impl Palette {
    pub fn for_theme(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Default => Self {
                mono: false,
                text: Color::Rgb(230, 237, 243),
                muted: Color::Rgb(125, 133, 144),
                dim: Color::Rgb(72, 79, 88),
                accent: Color::Rgb(57, 197, 207),
                copy: Color::Rgb(63, 185, 80),
                update: Color::Rgb(88, 166, 255),
                moved: Color::Rgb(188, 140, 255),
                warn: Color::Rgb(210, 153, 34),
                delete: Color::Rgb(248, 81, 73),
                sel_bg: Color::Rgb(28, 40, 54),
                modal_bg: Color::Rgb(16, 21, 28),
                gauge_bg: Color::Rgb(33, 38, 45),
            },
            // Accessible Okabe-Ito palette (distinguishable under protanopia, deuteranopia & tritanopia)
            ThemeMode::Accessible => Self {
                mono: false,
                text: Color::Rgb(238, 242, 246),
                muted: Color::Rgb(140, 148, 158),
                dim: Color::Rgb(86, 94, 104),
                accent: Color::Rgb(86, 180, 233),  // Sky blue
                copy: Color::Rgb(86, 180, 233),    // Sky blue (safe addition)
                update: Color::Rgb(0, 158, 115),   // Bluish green / teal
                moved: Color::Rgb(204, 121, 167),  // Reddish purple / magenta
                warn: Color::Rgb(240, 228, 66),    // High-contrast bright yellow
                delete: Color::Rgb(213, 94, 0),    // Vermilion (distinct from yellow & blue)
                sel_bg: Color::Rgb(28, 40, 54),
                modal_bg: Color::Rgb(16, 21, 28),
                gauge_bg: Color::Rgb(33, 38, 45),
            },
            // Monochrome / NO_COLOR: zero ANSI RGB colors, relies strictly on bold/dim/reverse/symbols
            ThemeMode::Mono => Self {
                mono: true,
                text: Color::Reset,
                muted: Color::Reset,
                dim: Color::Reset,
                accent: Color::Reset,
                copy: Color::Reset,
                update: Color::Reset,
                moved: Color::Reset,
                warn: Color::Reset,
                delete: Color::Reset,
                sel_bg: Color::Reset,
                modal_bg: Color::Reset,
                gauge_bg: Color::Reset,
            },
        }
    }

    fn style_muted(&self) -> Style {
        if self.mono {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(self.muted)
        }
    }

    fn style_dim(&self) -> Style {
        if self.mono {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(self.dim)
        }
    }

    fn style_selected(&self) -> Style {
        if self.mono {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default().bg(self.sel_bg)
        }
    }

    fn style_delete_bold(&self) -> Style {
        if self.mono {
            Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default().fg(self.delete).add_modifier(Modifier::BOLD)
        }
    }

    fn style_warn_bold(&self) -> Style {
        if self.mono {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default().fg(self.warn).add_modifier(Modifier::BOLD)
        }
    }
}

pub fn render(frame: &mut Frame, app: &mut App) {
    let pal = Palette::for_theme(app.theme);
    let area = frame.area();
    if area.width < 40 || area.height < 12 {
        let msg = Paragraph::new("Terminal too small (need at least 40x12)")
            .style(pal.style_warn_bold());
        frame.render_widget(msg, area);
        return;
    }

    match app.screen {
        Screen::ValidationError => render_validation_error(frame, app, &pal, area),
        Screen::Scanning => render_scanning(frame, app, &pal, area),
        Screen::Review => render_review(frame, app, &pal, area),
        Screen::Confirm => {
            render_review(frame, app, &pal, area);
            render_confirm_modal(frame, app, &pal, area);
        }
        Screen::Running => render_running(frame, app, &pal, area),
        Screen::Summary => render_summary(frame, app, &pal, area),
    }

    if app.show_help {
        render_help_modal(frame, &pal, area);
    }
}

fn hairline(width: u16, pal: &Palette) -> Paragraph<'static> {
    let line = "─".repeat(width as usize);
    Paragraph::new(line).style(pal.style_dim())
}

fn padded(area: Rect) -> Rect {
    Rect {
        x: area.x.saturating_add(2),
        y: area.y.saturating_add(1),
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(2),
    }
}

// ============================================================================
// SCREEN 1b: VALIDATION BLOCKED
// ============================================================================
fn render_validation_error(frame: &mut Frame, app: &App, pal: &Palette, full: Rect) {
    let area = padded(full);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(10),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    let header = Line::from(vec![
        Span::styled("carve", Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)),
        Span::styled("  ·  ", pal.style_dim()),
        Span::styled("Blocked: Unsafe Paths", pal.style_delete_bold()),
    ]);
    frame.render_widget(Paragraph::new(header), chunks[0]);
    frame.render_widget(hairline(chunks[1].width, pal), chunks[1]);

    let mut lines = Vec::new();
    lines.push(Line::raw(""));
    if let Some(err) = &app.validation_error {
        lines.push(Line::from(Span::styled(
            format!("✗  {}", err.headline()),
            pal.style_delete_bold(),
        )));
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            err.to_string(),
            Style::default().fg(pal.text),
        )));
        lines.push(Line::raw(""));

        match err {
            crate::safety::ValidationError::SameDirectory {
                canonical_src,
                canonical_dst,
                detail,
            }
            | crate::safety::ValidationError::DestinationInsideSource {
                canonical_src,
                canonical_dst,
                detail,
            }
            | crate::safety::ValidationError::SourceInsideDestination {
                canonical_src,
                canonical_dst,
                detail,
            } => {
                lines.push(Line::from(vec![
                    Span::styled("  Source (canonical):  ", pal.style_muted()),
                    Span::styled(canonical_src.clone(), Style::default().fg(pal.text)),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("  Dest   (canonical):  ", pal.style_muted()),
                    Span::styled(canonical_dst.clone(), Style::default().fg(pal.delete)),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("  Reason:              ", pal.style_muted()),
                    Span::styled(detail.clone(), Style::default().fg(pal.warn)),
                ]));
            }
            _ => {}
        }
    }

    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "No files were modified or deleted.",
        pal.style_muted(),
    )));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), chunks[2]);
    frame.render_widget(hairline(chunks[3].width, pal), chunks[3]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("q / Enter", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
            Span::styled(" Exit", pal.style_muted()),
        ])),
        chunks[4],
    );
}

// ============================================================================
// SCREEN 1: SCANNING
// ============================================================================
fn render_scanning(frame: &mut Frame, app: &App, pal: &Palette, full: Rect) {
    let area = padded(full);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(10),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    let src_disp = app
        .validated
        .as_ref()
        .map(|v| display_path(&v.canonical_src))
        .unwrap_or_else(|| display_path(&app.args.source));
    let dst_disp = app
        .validated
        .as_ref()
        .map(|v| display_path(&v.canonical_dst))
        .unwrap_or_else(|| display_path(&app.args.destination));

    let header = vec![
        Line::from(vec![
            Span::styled("carve", Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)),
            Span::styled("  ·  Scanning (Read-Only)", pal.style_muted()),
        ]),
        Line::from(vec![
            Span::styled(src_disp, Style::default().fg(pal.text)),
            Span::styled("  →  ", Style::default().fg(pal.accent)),
            Span::styled(dst_disp, Style::default().fg(pal.text)),
        ]),
    ];
    frame.render_widget(Paragraph::new(header), chunks[0]);
    frame.render_widget(hairline(chunks[1].width, pal), chunks[1]);

    let spin = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let glyph = spin[(app.tick as usize) % spin.len()];
    let c = &app.scan_counters;
    let sf = c.src_files.load(Ordering::Relaxed);
    let sb = c.src_bytes.load(Ordering::Relaxed);
    let sd = c.src_dirs.load(Ordering::Relaxed);
    let df = c.dst_files.load(Ordering::Relaxed);
    let db = c.dst_bytes.load(Ordering::Relaxed);
    let dd = c.dst_dirs.load(Ordering::Relaxed);
    let links = c.symlinks_skipped.load(Ordering::Relaxed);
    let active_src = c.active_src_dir.lock().clone();
    let active_dst = c.active_dst_dir.lock().clone();
    let elapsed = app.scan_started.elapsed();

    let mut lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled("✓ ", Style::default().fg(pal.copy)),
            Span::styled("Paths validated — disjoint directories, safe to scan", Style::default().fg(pal.text)),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::styled(format!("{} ", glyph), Style::default().fg(pal.accent)),
            Span::styled("Comparing source and destination trees…  ", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
            Span::styled(format_duration(elapsed), pal.style_muted()),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::styled("  Source   ", pal.style_muted()),
            Span::styled(format!("{} files", format_count(sf)), Style::default().fg(pal.text)),
            Span::styled(format!("  ·  {}  ·  {} folders", format_bytes(sb), format_count(sd)), pal.style_muted()),
        ]),
        Line::from(vec![
            Span::styled("  Dest     ", pal.style_muted()),
            Span::styled(format!("{} files", format_count(df)), Style::default().fg(pal.text)),
            Span::styled(format!("  ·  {}  ·  {} folders", format_bytes(db), format_count(dd)), pal.style_muted()),
        ]),
        Line::raw(""),
    ];

    if !active_src.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("  Scanning ", pal.style_muted()),
            Span::styled(
                truncate_middle(&active_src, area.width.saturating_sub(16) as usize),
                Style::default().fg(pal.accent),
            ),
        ]));
    }
    if !active_dst.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("           ", pal.style_muted()),
            Span::styled(
                truncate_middle(&active_dst, area.width.saturating_sub(16) as usize),
                pal.style_muted(),
            ),
        ]));
    }
    if links > 0 {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!("  Skipped {} symlink(s)/junction(s)", links),
            Style::default().fg(pal.warn),
        )));
    }
    lines.push(Line::raw(""));
    lines.push(Line::from(Span::styled(
        "Nothing will be written or deleted until you review the plan and confirm.",
        pal.style_muted(),
    )));

    frame.render_widget(Paragraph::new(lines), chunks[2]);
    frame.render_widget(hairline(chunks[3].width, pal), chunks[3]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Esc / q", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
            Span::styled(" Abort scan", pal.style_muted()),
        ])),
        chunks[4],
    );
}

// ============================================================================
// SCREEN 2 & 3: PRE-FLIGHT REVIEW (CALM, ACCESSIBLE DESIGN)
// ============================================================================
fn render_review(frame: &mut Frame, app: &mut App, pal: &Palette, full: Rect) {
    let Some(plan) = app.plan.clone() else {
        return;
    };

    let area = padded(full);

    let has_banner = plan.empty_source_danger
        || plan.insufficient_space_bytes.is_some()
        || plan.dest_newer_files > 0
        || !plan.unreadable_src_dirs.is_empty();
    let filter_bar_h = if app.filter_active || !app.filter_text.is_empty() {
        1
    } else {
        0
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(if has_banner { 1 } else { 0 }),
            Constraint::Length(1),
            Constraint::Length(filter_bar_h),
            Constraint::Length(1),
            Constraint::Min(6),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    // 1. Header
    let mode_style = match app.delete_mode {
        DeleteMode::Permanent => pal.style_delete_bold(),
        DeleteMode::Quarantine => Style::default().fg(pal.warn),
        DeleteMode::Recycle => Style::default().fg(pal.update),
    };
    let dry_tag = if app.args.dry_run { "  [DRY-RUN]" } else { "" };
    let mut header_top_spans = vec![
        Span::styled("carve", Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)),
        Span::styled(format!("  ·  Pre-Flight Plan{}", dry_tag), pal.style_muted()),
        Span::styled("   │   ", pal.style_dim()),
        Span::styled(app.delete_mode.label(), mode_style),
    ];
    if app.theme != ThemeMode::Default {
        header_top_spans.push(Span::styled(
            format!("   [{}]", app.theme.label()),
            pal.style_dim(),
        ));
    }

    let max_path = (area.width.saturating_sub(14) / 2).max(16) as usize;
    let src_s = truncate_middle(&display_path(&plan.validated.canonical_src), max_path);
    let dst_s = truncate_middle(&display_path(&plan.validated.canonical_dst), max_path);
    let header_paths = Line::from(vec![
        Span::styled(src_s, Style::default().fg(pal.text)),
        Span::styled("  →  ", Style::default().fg(pal.accent)),
        Span::styled(dst_s, Style::default().fg(pal.text)),
        Span::styled(
            format!(
                "   ({} → {})",
                plan.io_profile.src_kind.label(),
                plan.io_profile.dst_kind.label()
            ),
            pal.style_muted(),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(vec![Line::from(header_top_spans), header_paths]),
        chunks[0],
    );
    frame.render_widget(hairline(chunks[1].width, pal), chunks[1]);

    // 2. Compact 1-line summary strip
    let mut summary_spans = vec![
        Span::styled(
            format!("+{} copy", format_count(plan.copy_new_files)),
            Style::default().fg(pal.copy),
        ),
        Span::styled(
            format!(" ({})   ", format_bytes(plan.copy_new_bytes)),
            pal.style_muted(),
        ),
        Span::styled(
            format!("~{} update", format_count(plan.update_files)),
            Style::default().fg(pal.update),
        ),
        Span::styled(
            format!(" ({})   ", format_bytes(plan.update_bytes)),
            pal.style_muted(),
        ),
    ];

    if plan.moved_files > 0 {
        summary_spans.push(Span::styled(
            format!("↪{} move", format_count(plan.moved_files)),
            Style::default().fg(pal.moved),
        ));
        summary_spans.push(Span::styled(
            format!(" ({})   ", format_bytes(plan.moved_bytes)),
            pal.style_muted(),
        ));
    }

    summary_spans.extend([
        Span::styled(
            format!("-{} delete", format_count(plan.delete_files)),
            if plan.delete_files > 0 {
                pal.style_delete_bold()
            } else {
                pal.style_muted()
            },
        ),
        Span::styled(
            format!(" ({})", format_bytes(plan.delete_bytes)),
            if plan.delete_files > 0 {
                Style::default().fg(pal.delete)
            } else {
                pal.style_muted()
            },
        ),
    ]);

    if let Some(free) = plan.validated.dst_free_bytes {
        let delta = plan.net_delta_bytes();
        let after = (free as i128 - delta).max(0) as u64;
        summary_spans.push(Span::styled("   │   ", pal.style_dim()));
        summary_spans.push(Span::styled("Free after: ", pal.style_muted()));
        summary_spans.push(Span::styled(
            format_bytes(after),
            if plan.insufficient_space_bytes.is_some() {
                pal.style_delete_bold()
            } else {
                Style::default().fg(pal.text)
            },
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(summary_spans)), chunks[2]);

    // 3. Conditional single-line alert banner
    if has_banner {
        let alert = if plan.empty_source_danger {
            Line::from(Span::styled(
                format!(
                    "▲ CRITICAL: Source has 0 files while Destination has {} files — verify source drive is mounted!",
                    format_count(plan.dst_total_files)
                ),
                pal.style_delete_bold(),
            ))
        } else if let Some(short) = plan.insufficient_space_bytes {
            Line::from(Span::styled(
                format!(
                    "▲ Insufficient disk space on destination: short by {} (free space or use --delete-order before)",
                    format_bytes(short)
                ),
                pal.style_delete_bold(),
            ))
        } else if plan.dest_newer_files > 0 {
            Line::from(Span::styled(
                format!(
                    "▲ ATTENTION: {} file(s) in DESTINATION are NEWER than SOURCE and would be overwritten — inspect [2] Deletions or [4] Warnings!",
                    plan.dest_newer_files
                ),
                pal.style_warn_bold(),
            ))
        } else {
            Line::from(Span::styled(
                format!(
                    "▲ {} unreadable source folder(s) — matching destination files are PROTECTED from deletion",
                    plan.unreadable_src_dirs.len()
                ),
                pal.style_warn_bold(),
            ))
        };
        frame.render_widget(Paragraph::new(alert), chunks[3]);
    }

    // 4. Clean tab bar
    let tab_style = |active: bool, color: Color| {
        if active {
            Style::default()
                .fg(color)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            pal.style_muted()
        }
    };
    let unchanged_hint = if let Some(tree) = &app.tree {
        if tree.hidden_unchanged_dirs > 0 {
            if app.show_unchanged {
                format!("   ({} unchanged shown)", tree.hidden_unchanged_dirs)
            } else {
                format!(
                    "   ({} unchanged folders hidden · [u])",
                    tree.hidden_unchanged_dirs
                )
            }
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let tabs_line = Line::from(vec![
        Span::styled(
            "1 Overview",
            tab_style(app.review_tab == ReviewTab::Overview, pal.accent),
        ),
        Span::raw("    "),
        Span::styled(
            format!("2 Deletions ({})", format_count(plan.delete_files + plan.dest_newer_files)),
            tab_style(
                app.review_tab == ReviewTab::Deletions,
                if plan.delete_files > 0 { pal.delete } else { pal.accent },
            ),
        ),
        Span::raw("    "),
        Span::styled(
            format!(
                "3 Copies{} ({})",
                if plan.moved_files > 0 { "/Moves" } else { "" },
                format_count(plan.total_write_files() + plan.moved_files)
            ),
            tab_style(app.review_tab == ReviewTab::Copies, pal.copy),
        ),
        Span::raw("    "),
        Span::styled(
            format!("4 Warnings ({})", format_count(plan.warning_count)),
            tab_style(
                app.review_tab == ReviewTab::Warnings,
                if plan.warning_count > 0 { pal.warn } else { pal.accent },
            ),
        ),
        Span::styled(unchanged_hint, pal.style_dim()),
    ]);
    frame.render_widget(Paragraph::new(tabs_line), chunks[4]);

    if filter_bar_h > 0 {
        let f_line = Line::from(vec![
            Span::styled("Filter: ", Style::default().fg(pal.accent)),
            Span::styled(&app.filter_text, Style::default().fg(pal.text)),
            if app.filter_active {
                Span::styled("▌", Style::default().fg(pal.accent))
            } else {
                Span::styled("  (press Esc to clear)", pal.style_muted())
            },
        ]);
        frame.render_widget(Paragraph::new(f_line), chunks[5]);
    }

    frame.render_widget(hairline(chunks[6].width, pal), chunks[6]);

    // 5. Main Tree (+ optional Inspector toggled with [i])
    let main_area = chunks[7];
    let (tree_area, inspector_area) = if app.show_inspector && main_area.width >= 92 {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(65), Constraint::Percentage(35)])
            .split(main_area);
        (split[0], Some(split[1]))
    } else {
        (main_area, None)
    };

    render_tree_list(frame, app, pal, tree_area);
    if let Some(insp) = inspector_area {
        render_inspector(frame, app, pal, insp);
    }

    frame.render_widget(hairline(chunks[8].width, pal), chunks[8]);

    // 6. Clean footer keybindings
    let mut footer_spans = vec![
        Span::styled("↑↓", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(" nav  ", pal.style_muted()),
        Span::styled("Enter", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(" fold/expand  ", pal.style_muted()),
        Span::styled("c", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(" collapse all  ", pal.style_muted()),
        Span::styled("d", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(" del mode  ", pal.style_muted()),
        Span::styled("i", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(" details  ", pal.style_muted()),
        Span::styled("/", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(" filter  ", pal.style_muted()),
    ];
    if !app.args.dry_run && plan.has_any_changes() && plan.insufficient_space_bytes.is_none() {
        footer_spans.push(Span::styled(
            "P",
            Style::default().fg(pal.copy).add_modifier(Modifier::BOLD),
        ));
        footer_spans.push(Span::styled(
            " proceed  ",
            Style::default().fg(pal.copy),
        ));
    }
    footer_spans.push(Span::styled("q", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)));
    footer_spans.push(Span::styled(" quit", pal.style_muted()));

    frame.render_widget(Paragraph::new(Line::from(footer_spans)), chunks[9]);
}

fn render_tree_list(frame: &mut Frame, app: &mut App, pal: &Palette, area: Rect) {
    if app.flat_rows.is_empty() {
        let msg = if let Some(plan) = &app.plan {
            if !plan.has_any_changes() {
                "✓ Source and destination are already identical — nothing to copy or delete."
            } else {
                "No matching items in this view."
            }
        } else {
            "No items."
        };
        let p = Paragraph::new(vec![
            Line::raw(""),
            Line::from(Span::styled(msg, Style::default().fg(pal.copy))),
        ]);
        frame.render_widget(p, area);
        return;
    }

    let visible_h = area.height.saturating_sub(1) as usize;
    if app.selected_row >= app.flat_rows.len() {
        app.selected_row = app.flat_rows.len().saturating_sub(1);
    }
    if app.selected_row < app.scroll_offset {
        app.scroll_offset = app.selected_row;
    } else if visible_h > 0 && app.selected_row >= app.scroll_offset + visible_h {
        app.scroll_offset = app.selected_row + 1 - visible_h;
    }

    let w = area.width as usize;
    const STATUS_W: usize = 10;
    const SIZE_W: usize = 12;
    let actions_w: usize = if app.review_tab == ReviewTab::Deletions {
        18
    } else {
        22
    };
    let right_total = STATUS_W + actions_w + SIZE_W;
    let path_col_w = w.saturating_sub(right_total).max(16);

    let header_left = "Folder / Path";
    let header_pad = " ".repeat(path_col_w.saturating_sub(header_left.len()));
    let actions_hdr = if app.review_tab == ReviewTab::Deletions {
        "Files"
    } else {
        "+new ~upd ↪mov -del"
    };
    let size_hdr = if app.review_tab == ReviewTab::Deletions {
        "Size"
    } else {
        "Net Size"
    };
    let header_line = Line::from(Span::styled(
        format!(
            "{}{}{:<sw$}{:<aw$}{:>szw$}",
            header_left,
            header_pad,
            "Status",
            actions_hdr,
            size_hdr,
            sw = STATUS_W,
            aw = actions_w,
            szw = SIZE_W
        ),
        pal.style_dim(),
    ));
    frame.render_widget(
        Paragraph::new(header_line),
        Rect { height: 1, ..area },
    );

    let list_area = Rect {
        y: area.y.saturating_add(1),
        height: area.height.saturating_sub(1),
        ..area
    };

    let items: Vec<ListItem> = app
        .flat_rows
        .iter()
        .enumerate()
        .skip(app.scroll_offset)
        .take(visible_h)
        .map(|(idx, row)| {
            let selected = idx == app.selected_row;
            let line = format_flat_row(row, path_col_w, STATUS_W, actions_w, SIZE_W, app.review_tab, pal);
            let mut item = ListItem::new(line);
            if selected {
                item = item.style(pal.style_selected());
            }
            item
        })
        .collect();

    frame.render_widget(List::new(items), list_area);
}

#[allow(clippy::too_many_arguments)]
fn format_flat_row(
    row: &FlatRow,
    path_col_w: usize,
    status_w: usize,
    actions_w: usize,
    size_w: usize,
    tab: ReviewTab,
    pal: &Palette,
) -> Line<'static> {
    match row {
        FlatRow::Dir {
            display_path,
            depth,
            expanded,
            kind,
            new_files,
            update_files,
            dest_newer_files,
            moved_files,
            moved_bytes,
            dir_moved_from,
            delete_files,
            delete_bytes,
            unchanged_files,
            warning_count,
            nested_subdirs,
            net_bytes,
            ..
        } => {
            let indent = "  ".repeat(*depth);
            let arrow = if *expanded { "▾ " } else { "▸ " };
            let extra_hint = if let Some(from) = dir_moved_from {
                format!(" (from {}/)", from)
            } else if !*expanded && *nested_subdirs > 0 {
                format!(" ({} subdirs)", nested_subdirs)
            } else {
                String::new()
            };
            let full_label = format!("{}{}{}{}", indent, arrow, display_path, extra_hint);
            let label = truncate_middle(&full_label, path_col_w.saturating_sub(1));
            let pad = " ".repeat(path_col_w.saturating_sub(label.chars().count()));

            // Clear non-color distinction: destructive folders get BOLD + "MIXED -" / "DEL DIR"
            let (name_style, badge_text, badge_style) = match kind {
                SubtreeKind::AllDelete => (pal.style_delete_bold(), "DEL DIR", pal.style_delete_bold()),
                SubtreeKind::AllMove => (
                    Style::default().fg(pal.moved),
                    "MOVE",
                    Style::default().fg(pal.moved),
                ),
                SubtreeKind::AllNew => (
                    Style::default().fg(pal.copy),
                    "ALL NEW",
                    Style::default().fg(pal.copy),
                ),
                SubtreeKind::AllUpdate => (
                    Style::default().fg(pal.update),
                    "ALL UPD",
                    Style::default().fg(pal.update),
                ),
                SubtreeKind::Mixed => {
                    if *delete_files > 0 {
                        (pal.style_delete_bold(), "MIXED -", pal.style_delete_bold())
                    } else if *dest_newer_files > 0 {
                        (pal.style_warn_bold(), "MIXED ▲", pal.style_warn_bold())
                    } else if *moved_files > 0 {
                        (
                            Style::default().fg(pal.moved),
                            "MIXED",
                            Style::default().fg(pal.accent),
                        )
                    } else {
                        (
                            Style::default().fg(pal.text),
                            "MIXED",
                            Style::default().fg(pal.accent),
                        )
                    }
                }
                SubtreeKind::WarningsOnly => (pal.style_warn_bold(), "WARNING", pal.style_warn_bold()),
                SubtreeKind::Unchanged => (pal.style_muted(), "OK", pal.style_dim()),
            };

            let mut spans = vec![
                Span::styled(label, name_style),
                Span::raw(pad),
                Span::styled(format!("{:<sw$}", badge_text, sw = status_w), badge_style),
            ];

            if tab == ReviewTab::Deletions {
                if *delete_files > 0 {
                    let act = format!("-{}", format_count(*delete_files));
                    let act_pad = " ".repeat(actions_w.saturating_sub(act.chars().count()));
                    spans.push(Span::styled(act, pal.style_delete_bold()));
                    spans.push(Span::raw(act_pad));
                    spans.push(Span::styled(
                        format!("{:>szw$}", format_bytes(*delete_bytes), szw = size_w),
                        Style::default().fg(pal.delete),
                    ));
                } else if *dest_newer_files > 0 {
                    let act = format!("▲ {} NEWER IN DEST", dest_newer_files);
                    let act_pad = " ".repeat(actions_w.saturating_sub(act.chars().count()));
                    spans.push(Span::styled(act, pal.style_warn_bold()));
                    spans.push(Span::raw(act_pad));
                    spans.push(Span::raw(" ".repeat(size_w)));
                }
            } else {
                let mut parts: Vec<(String, Style)> = Vec::new();
                if *new_files > 0 {
                    parts.push((
                        format!("+{} ", format_count(*new_files)),
                        Style::default().fg(pal.copy),
                    ));
                }
                if *update_files > 0 {
                    parts.push((
                        format!("~{} ", format_count(*update_files)),
                        Style::default().fg(pal.update),
                    ));
                }
                if *moved_files > 0 {
                    let txt = if *kind == SubtreeKind::AllMove {
                        format!("↪{} (instant) ", format_count(*moved_files))
                    } else {
                        format!("↪{} ", format_count(*moved_files))
                    };
                    parts.push((txt, Style::default().fg(pal.moved)));
                }
                if *delete_files > 0 {
                    parts.push((
                        format!("-{} ", format_count(*delete_files)),
                        pal.style_delete_bold(),
                    ));
                }
                if *dest_newer_files > 0 {
                    parts.push((
                        format!("▲{} NEWER ", dest_newer_files),
                        pal.style_warn_bold(),
                    ));
                } else if *warning_count > 0 && parts.is_empty() {
                    parts.push((
                        format!("!{} ", warning_count),
                        Style::default().fg(pal.warn),
                    ));
                }
                if parts.is_empty() && *unchanged_files > 0 {
                    parts.push((
                        format!("={} ", format_count(*unchanged_files)),
                        pal.style_muted(),
                    ));
                }

                let mut used_act_chars = 0usize;
                for (txt, st) in parts {
                    used_act_chars += txt.chars().count();
                    spans.push(Span::styled(txt, st));
                }
                let act_pad = " ".repeat(actions_w.saturating_sub(used_act_chars));
                spans.push(Span::raw(act_pad));

                if *kind == SubtreeKind::AllMove {
                    spans.push(Span::styled(
                        format!("{:>szw$}", format_bytes(*moved_bytes), szw = size_w),
                        pal.style_muted(),
                    ));
                } else {
                    let size_str = format_signed_bytes(*net_bytes);
                    let size_style = if *net_bytes < 0 {
                        Style::default().fg(pal.delete)
                    } else if *net_bytes > 0 {
                        Style::default().fg(pal.copy)
                    } else {
                        pal.style_muted()
                    };
                    spans.push(Span::styled(
                        format!("{:>szw$}", size_str, szw = size_w),
                        size_style,
                    ));
                }
            }

            Line::from(spans)
        }
        FlatRow::File { depth, leaf, .. } => {
            let indent = "  ".repeat(*depth + 1);
            let (sym, style, tag, sz) = match leaf.action {
                DiffAction::CopyNew => ("+ ", Style::default().fg(pal.copy), "NEW", format_bytes(leaf.src_size)),
                DiffAction::UpdateNewer => ("~ ", Style::default().fg(pal.update), "UPDATE", format_bytes(leaf.src_size)),
                DiffAction::UpdateDestNewer => ("▲ ", pal.style_warn_bold(), "NEWER IN DEST", format_bytes(leaf.src_size)),
                DiffAction::MoveFile => ("↪ ", Style::default().fg(pal.moved), "MOVE", format_bytes(leaf.src_size)),
                DiffAction::MoveDir => ("↪ ", Style::default().fg(pal.moved), "MOVE DIR", String::new()),
                DiffAction::DeleteFile => ("- ", pal.style_delete_bold(), "DELETE", format_bytes(leaf.dst_size)),
                DiffAction::Unchanged => ("= ", pal.style_muted(), "OK", format_bytes(leaf.src_size)),
                DiffAction::SkipSymlink => ("↗ ", Style::default().fg(pal.warn), "SYMLINK", "skip".to_string()),
                DiffAction::SkipCloudOnly => ("☁ ", Style::default().fg(pal.warn), "CLOUD", "skip".to_string()),
                DiffAction::SkipProtected => ("? ", Style::default().fg(pal.warn), "PROTECT", "kept".to_string()),
                DiffAction::SkipInvalidName => ("! ", Style::default().fg(pal.warn), "BADNAME", "skip".to_string()),
                DiffAction::SkipCaseCollision => ("! ", Style::default().fg(pal.warn), "CASECOL", "skip".to_string()),
                DiffAction::StaleTemp => ("· ", pal.style_muted(), "STALE", format_bytes(leaf.dst_size)),
                DiffAction::DeleteDir => ("- ", pal.style_delete_bold(), "DEL DIR", String::new()),
            };

            let display_name = if let Some(from) = &leaf.moved_from {
                format!("{}  (from {})", leaf.name, from)
            } else if leaf.action == DiffAction::UpdateDestNewer {
                format!("{}  (DEST newer than SRC!)", leaf.name)
            } else {
                leaf.name.clone()
            };
            let full = format!("{}{}{}", indent, sym, display_name);
            let label = truncate_middle(&full, path_col_w.saturating_sub(1));
            let pad = " ".repeat(path_col_w.saturating_sub(label.chars().count()));

            let status_and_act_w = status_w + actions_w;
            let tag_pad = " ".repeat(status_and_act_w.saturating_sub(tag.chars().count()));

            Line::from(vec![
                Span::styled(label, style),
                Span::raw(pad),
                Span::styled(tag, style),
                Span::raw(tag_pad),
                Span::styled(format!("{:>szw$}", sz, szw = size_w), pal.style_muted()),
            ])
        }
    }
}

fn render_inspector(frame: &mut Frame, app: &App, pal: &Palette, area: Rect) {
    let block = Block::default()
        .borders(Borders::LEFT)
        .border_style(pal.style_dim());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let pad = Rect {
        x: inner.x.saturating_add(2),
        y: inner.y,
        width: inner.width.saturating_sub(2),
        height: inner.height,
    };

    let Some(row) = app.flat_rows.get(app.selected_row) else {
        return;
    };

    let mut lines = Vec::new();
    match row {
        FlatRow::Dir { key, kind, .. } => {
            if let Some(dir) = app.tree.as_ref().and_then(|t| t.find_dir(key)) {
                lines.push(Line::from(Span::styled(
                    format!("{}/", dir.rel_path),
                    Style::default().fg(pal.text).add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::styled("Status    ", pal.style_muted()),
                    Span::styled(kind.badge(), Style::default().fg(pal.accent)),
                ]));
                lines.push(Line::from(vec![
                    Span::styled("Subdirs   ", pal.style_muted()),
                    Span::styled(format_count(dir.nested_subdir_count), Style::default().fg(pal.text)),
                ]));
                if dir.new_files > 0 {
                    lines.push(Line::from(vec![
                        Span::styled("Copy      ", pal.style_muted()),
                        Span::styled(
                            format!("+{} ({})", format_count(dir.new_files), format_bytes(dir.new_bytes)),
                            Style::default().fg(pal.copy),
                        ),
                    ]));
                }
                if dir.update_files > 0 {
                    lines.push(Line::from(vec![
                        Span::styled("Update    ", pal.style_muted()),
                        Span::styled(
                            format!("~{} ({})", format_count(dir.update_files), format_bytes(dir.update_bytes)),
                            Style::default().fg(pal.update),
                        ),
                    ]));
                }
                if dir.moved_files > 0 {
                    lines.push(Line::from(vec![
                        Span::styled("Move      ", pal.style_muted()),
                        Span::styled(
                            format!("↪{} ({}, instant)", format_count(dir.moved_files), format_bytes(dir.moved_bytes)),
                            Style::default().fg(pal.moved),
                        ),
                    ]));
                }
                if dir.delete_files > 0 {
                    lines.push(Line::from(vec![
                        Span::styled("Delete    ", pal.style_muted()),
                        Span::styled(
                            format!("-{} ({})", format_count(dir.delete_files), format_bytes(dir.delete_bytes)),
                            pal.style_delete_bold(),
                        ),
                    ]));
                }
                if dir.dest_newer_files > 0 {
                    lines.push(Line::from(vec![
                        Span::styled("Warning   ", pal.style_muted()),
                        Span::styled(
                            format!(
                                "▲ ATTENTION: {} file(s) in DESTINATION are NEWER than SOURCE!",
                                dir.dest_newer_files
                            ),
                            pal.style_warn_bold(),
                        ),
                    ]));
                }

                let top = dir.top_notable_files(4);
                if !top.is_empty() {
                    lines.push(Line::raw(""));
                    lines.push(Line::from(Span::styled(
                        "Largest changes inside:",
                        pal.style_muted(),
                    )));
                    for f in top {
                        let sz = format_bytes(f.dst_size.max(f.src_size));
                        let st = match f.action {
                            DiffAction::DeleteFile => pal.style_delete_bold(),
                            DiffAction::CopyNew => Style::default().fg(pal.copy),
                            DiffAction::MoveFile => Style::default().fg(pal.moved),
                            DiffAction::UpdateDestNewer => pal.style_warn_bold(),
                            _ => Style::default().fg(pal.update),
                        };
                        let nm = truncate_middle(&f.name, pad.width.saturating_sub(12) as usize);
                        lines.push(Line::from(vec![
                            Span::styled(format!("  {} ", nm), st),
                            Span::styled(sz, pal.style_muted()),
                        ]));
                    }
                }
            }
        }
        FlatRow::File { leaf, .. } => {
            lines.push(Line::from(Span::styled(
                leaf.name.clone(),
                Style::default().fg(pal.text).add_modifier(Modifier::BOLD),
            )));
            lines.push(Line::raw(""));
            lines.push(Line::from(vec![
                Span::styled("Path      ", pal.style_muted()),
                Span::styled(leaf.rel_path.clone(), Style::default().fg(pal.text)),
            ]));
            if leaf.src_size > 0 || leaf.src_mtime.is_some() {
                lines.push(Line::from(vec![
                    Span::styled("Source    ", pal.style_muted()),
                    Span::styled(
                        format!("{} · {}", format_bytes(leaf.src_size), format_mtime_date(leaf.src_mtime)),
                        Style::default().fg(pal.text),
                    ),
                ]));
            }
            if leaf.dst_size > 0 || leaf.dst_mtime.is_some() {
                lines.push(Line::from(vec![
                    Span::styled("Dest      ", pal.style_muted()),
                    Span::styled(
                        format!("{} · {}", format_bytes(leaf.dst_size), format_mtime_date(leaf.dst_mtime)),
                        Style::default().fg(pal.text),
                    ),
                ]));
            }
            if let Some(d) = &leaf.detail {
                lines.push(Line::raw(""));
                lines.push(Line::from(Span::styled(d.clone(), pal.style_warn_bold())));
            }
        }
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), pad);
}

// ============================================================================
// SCREEN 4: SAFETY CONFIRMATION MODAL
// ============================================================================
fn render_confirm_modal(frame: &mut Frame, app: &App, pal: &Palette, full: Rect) {
    let Some(plan) = &app.plan else {
        return;
    };

    let extra_warn_h = if plan.dest_newer_files > 0 { 2u16 } else { 0u16 };
    let mw = 74u16.min(full.width.saturating_sub(4));
    let mh = (19u16 + extra_warn_h).min(full.height.saturating_sub(2));
    let modal = Rect {
        x: full.x + (full.width.saturating_sub(mw)) / 2,
        y: full.y + (full.height.saturating_sub(mh)) / 2,
        width: mw,
        height: mh,
    };

    frame.render_widget(Clear, modal);

    let border_col = if plan.empty_source_danger || plan.delete_files > 0 || plan.dest_newer_files > 0 {
        pal.delete
    } else {
        pal.accent
    };
    let block = Block::default()
        .title(" Confirm Mirror ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_col))
        .style(Style::default().bg(pal.modal_bg));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);

    let pad = Rect {
        x: inner.x.saturating_add(2),
        y: inner.y.saturating_add(1),
        width: inner.width.saturating_sub(4),
        height: inner.height.saturating_sub(2),
    };

    let expected = app.required_confirm_phrase();
    let unlocked = app.is_confirm_unlocked();

    let mut lines = vec![
        Line::from(vec![
            Span::styled("From  ", pal.style_muted()),
            Span::styled(
                truncate_middle(&display_path(&plan.validated.canonical_src), pad.width.saturating_sub(8) as usize),
                Style::default().fg(pal.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("Into  ", pal.style_muted()),
            Span::styled(
                truncate_middle(&display_path(&plan.validated.canonical_dst), pad.width.saturating_sub(8) as usize),
                Style::default().fg(pal.text).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::styled(format!("  + Copy     {} files ({})", format_count(plan.copy_new_files), format_bytes(plan.copy_new_bytes)), Style::default().fg(pal.copy)),
        ]),
        Line::from(vec![
            Span::styled(format!("  ~ Update   {} files ({})", format_count(plan.update_files), format_bytes(plan.update_bytes)), Style::default().fg(pal.update)),
        ]),
        Line::from(vec![
            Span::styled(
                format!("  ↪ Move     {} files ({} · instant rename)", format_count(plan.moved_files), format_bytes(plan.moved_bytes)),
                if plan.moved_files > 0 {
                    Style::default().fg(pal.moved)
                } else {
                    pal.style_muted()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled(
                format!("  - Delete   {} files ({})", format_count(plan.delete_files), format_bytes(plan.delete_bytes)),
                if plan.delete_files > 0 {
                    pal.style_delete_bold()
                } else {
                    pal.style_muted()
                },
            ),
        ]),
    ];

    if plan.dest_newer_files > 0 {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!(
                "▲ WARNING: {} file(s) in DESTINATION are NEWER than SOURCE and will be OVERWRITTEN!",
                plan.dest_newer_files
            ),
            pal.style_warn_bold(),
        )));
    }

    lines.extend([
        Line::raw(""),
        Line::from(vec![
            Span::styled("Delete mode: ", pal.style_muted()),
            Span::styled(
                app.delete_mode.label(),
                match app.delete_mode {
                    DeleteMode::Permanent => pal.style_delete_bold(),
                    DeleteMode::Quarantine => Style::default().fg(pal.warn),
                    DeleteMode::Recycle => Style::default().fg(pal.update),
                },
            ),
            Span::styled("   (Ctrl+D to switch)", pal.style_dim()),
        ]),
        Line::raw(""),
    ]);

    if let Some(phrase) = expected {
        lines.push(Line::from(vec![
            Span::styled("Type ", Style::default().fg(pal.text)),
            Span::styled(phrase, Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)),
            Span::styled(" and press Enter to begin:", Style::default().fg(pal.text)),
        ]));
        lines.push(Line::from(vec![
            Span::styled("> ", Style::default().fg(if unlocked { pal.copy } else { pal.accent })),
            Span::styled(&app.confirm_input, Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
            Span::styled("▌", Style::default().fg(pal.accent)),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            "Press Enter to begin mirroring, or Esc to cancel.",
            Style::default().fg(pal.text),
        )));
    }

    lines.push(Line::raw(""));
    lines.push(Line::from(vec![
        Span::styled("Esc", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(" Cancel    ", pal.style_muted()),
        Span::styled(
            if unlocked { "Enter  Start Mirror ✓" } else { "Enter  Start Mirror (locked)" },
            if unlocked {
                Style::default().fg(pal.copy).add_modifier(Modifier::BOLD)
            } else {
                pal.style_dim()
            },
        ),
    ]));

    frame.render_widget(Paragraph::new(lines), pad);
}

// ============================================================================
// SCREEN 5: LIVE EXECUTION (CLEAN & SPACIOUS)
// ============================================================================
fn render_running(frame: &mut Frame, app: &App, pal: &Palette, full: Rect) {
    let (Some(plan), Some(metrics)) = (&app.plan, &app.metrics) else {
        return;
    };

    let area = padded(full);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(6),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    let phase = metrics.phase();
    let paused = metrics.paused.load(Ordering::Relaxed);
    let status_text = if paused { "Paused" } else { phase.label() };
    let status_col = if paused { pal.warn } else { pal.accent };

    let header = vec![
        Line::from(vec![
            Span::styled("carve", Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)),
            Span::styled("  ·  ", pal.style_dim()),
            Span::styled(status_text, Style::default().fg(status_col).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled(display_path(&plan.validated.canonical_src), pal.style_muted()),
            Span::styled("  →  ", pal.style_dim()),
            Span::styled(display_path(&plan.validated.canonical_dst), pal.style_muted()),
        ]),
    ];
    frame.render_widget(Paragraph::new(header), chunks[0]);
    frame.render_widget(hairline(chunks[1].width, pal), chunks[1]);

    let copied_b = metrics.bytes_copied.load(Ordering::Relaxed);
    let total_b = metrics.total_copy_bytes;
    let written_f = metrics.files_written();
    let total_f = metrics.total_copy_files;
    let deleted_f = metrics.files_deleted.load(Ordering::Relaxed);
    let total_del_f = metrics.total_delete_files;

    let ratio = if phase == ExecPhase::DeletingAfter || phase == ExecPhase::DeletingBefore {
        if total_del_f > 0 {
            (deleted_f as f64 / total_del_f as f64).clamp(0.0, 1.0)
        } else {
            1.0
        }
    } else if total_b > 0 {
        (copied_b as f64 / total_b as f64).clamp(0.0, 1.0)
    } else if total_f > 0 {
        (written_f as f64 / total_f as f64).clamp(0.0, 1.0)
    } else {
        1.0
    };

    let gauge = Gauge::default()
        .gauge_style(
            Style::default()
                .fg(if paused { pal.warn } else { pal.accent })
                .bg(pal.gauge_bg),
        )
        .ratio(ratio)
        .label(format!("{:.1}%", ratio * 100.0));
    frame.render_widget(gauge, Rect { height: 1, ..chunks[2] });

    let left_b = total_b.saturating_sub(copied_b);
    let left_f = total_f.saturating_sub(written_f);
    let speed = app.ema_speed_bps;
    let eta = if !paused && speed > 1.0 && left_b > 0 {
        format_duration(std::time::Duration::from_secs_f64(left_b as f64 / speed))
    } else {
        "--:--".to_string()
    };

    let stats = vec![
        Line::from(vec![
            Span::styled("Copied  ", pal.style_muted()),
            Span::styled(format_bytes(copied_b), Style::default().fg(pal.copy).add_modifier(Modifier::BOLD)),
            Span::styled(format!(" / {}     ", format_bytes(total_b)), pal.style_muted()),
            Span::styled("Files  ", pal.style_muted()),
            Span::styled(format_count(written_f), Style::default().fg(pal.text)),
            Span::styled(format!(" / {}     ", format_count(total_f)), pal.style_muted()),
            Span::styled("Speed  ", pal.style_muted()),
            Span::styled(format_rate(speed), Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled("Left    ", pal.style_muted()),
            Span::styled(format_bytes(left_b), Style::default().fg(pal.warn)),
            Span::styled("               ", pal.style_muted()),
            Span::styled("Left   ", pal.style_muted()),
            Span::styled(format!("{} files", format_count(left_f)), Style::default().fg(pal.warn)),
            Span::styled("      ETA    ", pal.style_muted()),
            Span::styled(eta, Style::default().fg(pal.text)),
            Span::styled(format!("   Elapsed {}", format_duration(metrics.elapsed())), pal.style_muted()),
        ]),
    ];
    frame.render_widget(Paragraph::new(stats), chunks[3]);
    frame.render_widget(hairline(chunks[4].width, pal), chunks[4]);

    let mut lines = Vec::new();
    let max_file_w = chunks[5].width.saturating_sub(36).max(20) as usize;

    lines.push(Line::from(Span::styled("Active", pal.style_muted())));

    let large_slots = metrics.active_large.lock().clone();
    let mut any_active = false;
    for slot in large_slots.into_iter().flatten() {
        any_active = true;
        let pct = if slot.bytes_total > 0 {
            (slot.bytes_done as f64 / slot.bytes_total as f64 * 100.0).min(100.0)
        } else {
            0.0
        };
        lines.push(Line::from(vec![
            Span::styled("  LARGE  ", Style::default().fg(pal.accent)),
            Span::styled(truncate_middle(&slot.rel_path, max_file_w), Style::default().fg(pal.text)),
            Span::styled(
                format!(
                    "   {:.0}% ({} / {})",
                    pct,
                    format_bytes(slot.bytes_done),
                    format_bytes(slot.bytes_total)
                ),
                pal.style_muted(),
            ),
        ]));
    }
    if let Some(slot) = metrics.active_med.lock().clone() {
        any_active = true;
        lines.push(Line::from(vec![
            Span::styled("  MED    ", Style::default().fg(pal.update)),
            Span::styled(truncate_middle(&slot.rel_path, max_file_w), Style::default().fg(pal.text)),
            Span::styled(format!("   ({})", format_bytes(slot.bytes_total)), pal.style_muted()),
        ]));
    }
    if let Some(slot) = metrics.active_small.lock().clone() {
        any_active = true;
        lines.push(Line::from(vec![
            Span::styled("  SMALL  ", Style::default().fg(pal.copy)),
            Span::styled(truncate_middle(&slot.rel_path, max_file_w), Style::default().fg(pal.text)),
            Span::styled(
                format!("   ({} done)", format_count(metrics.small_files_done.load(Ordering::Relaxed))),
                pal.style_muted(),
            ),
        ]));
    }
    if let Some(mv_path) = metrics.active_move.lock().clone() {
        any_active = true;
        lines.push(Line::from(vec![
            Span::styled("  MOVE   ", Style::default().fg(pal.moved)),
            Span::styled(truncate_middle(&mv_path, max_file_w), Style::default().fg(pal.moved)),
            Span::styled(
                format!("   ({} moved)", format_count(metrics.files_moved.load(Ordering::Relaxed))),
                pal.style_muted(),
            ),
        ]));
    }
    if let Some(del_path) = metrics.active_delete.lock().clone() {
        any_active = true;
        lines.push(Line::from(vec![
            Span::styled("  DEL    ", pal.style_delete_bold()),
            Span::styled(truncate_middle(&del_path, max_file_w), Style::default().fg(pal.delete)),
            Span::styled(
                format!("   ({} / {})", format_count(deleted_f), format_count(total_del_f)),
                pal.style_muted(),
            ),
        ]));
    }
    if !any_active {
        lines.push(Line::from(Span::styled("  …", pal.style_dim())));
    }

    if total_del_f > 0 && phase == ExecPhase::Copying {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Pending deletion phase: {} files ({}) — runs only after all copies finish",
                format_count(total_del_f),
                format_bytes(metrics.total_delete_bytes)
            ),
            pal.style_muted(),
        )));
    }

    let feed = metrics.recent_feed.lock();
    if !feed.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled("Recent", pal.style_muted())));
        for entry in feed.iter().rev().take(4) {
            lines.push(Line::from(vec![
                Span::styled("  ✓ ", Style::default().fg(pal.copy)),
                Span::styled(
                    truncate_middle(entry, chunks[5].width.saturating_sub(6) as usize),
                    pal.style_muted(),
                ),
            ]));
        }
    }

    let errs = metrics.errors.lock();
    if app.show_errors && !errs.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!("Errors ({})", errs.len()),
            pal.style_delete_bold(),
        )));
        for e in errs.iter().rev().take(5) {
            lines.push(Line::from(Span::styled(
                format!("  ✗ [{}] {}: {}", e.phase, e.rel_path, e.message),
                Style::default().fg(pal.delete),
            )));
        }
    }

    frame.render_widget(Paragraph::new(lines), chunks[5]);
    frame.render_widget(hairline(chunks[6].width, pal), chunks[6]);

    let err_cnt = errs.len();
    let footer = Line::from(vec![
        Span::styled("p", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(if paused { " resume   " } else { " pause   " }, pal.style_muted()),
        Span::styled("e", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!(" errors ({})   ", err_cnt),
            if err_cnt > 0 { pal.style_delete_bold() } else { pal.style_muted() },
        ),
        Span::styled("Esc", Style::default().fg(pal.warn).add_modifier(Modifier::BOLD)),
        Span::styled(" safe cancel (finishes active write, skips deletes)", pal.style_muted()),
    ]);
    frame.render_widget(Paragraph::new(footer), chunks[7]);
}

// ============================================================================
// SCREEN 6: COMPLETION & AUDIT SUMMARY
// ============================================================================
fn render_summary(frame: &mut Frame, app: &App, pal: &Palette, full: Rect) {
    let (Some(plan), Some(metrics)) = (&app.plan, &app.metrics) else {
        return;
    };

    let area = padded(full);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(10),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    let cancelled = app.summary.as_ref().map(|s| s.cancelled).unwrap_or(false);
    let errs = metrics.errors.lock();
    let (badge, col) = if cancelled {
        ("Cancelled Safely", pal.warn)
    } else if !errs.is_empty() {
        ("Completed with Errors", pal.warn)
    } else {
        ("✓ Mirror Complete", pal.copy)
    };

    let header = vec![
        Line::from(vec![
            Span::styled("carve", Style::default().fg(pal.accent).add_modifier(Modifier::BOLD)),
            Span::styled("  ·  ", pal.style_dim()),
            Span::styled(badge, Style::default().fg(col).add_modifier(Modifier::BOLD)),
        ]),
        Line::from(vec![
            Span::styled(display_path(&plan.validated.canonical_src), pal.style_muted()),
            Span::styled("  →  ", pal.style_dim()),
            Span::styled(display_path(&plan.validated.canonical_dst), pal.style_muted()),
        ]),
    ];
    frame.render_widget(Paragraph::new(header), chunks[0]);
    frame.render_widget(hairline(chunks[1].width, pal), chunks[1]);

    let copied = metrics.files_copied_new.load(Ordering::Relaxed);
    let updated = metrics.files_updated.load(Ordering::Relaxed);
    let moved = metrics.files_moved.load(Ordering::Relaxed);
    let bytes_moved = metrics.bytes_moved.load(Ordering::Relaxed);
    let deleted = metrics.files_deleted.load(Ordering::Relaxed);
    let bytes_copied = metrics.bytes_copied.load(Ordering::Relaxed);
    let bytes_deleted = metrics.bytes_deleted.load(Ordering::Relaxed);
    let elapsed = metrics.elapsed();
    let avg_bps = if elapsed.as_secs_f64() > 0.0 {
        bytes_copied as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };

    let mut lines = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled("  + Copied      ", Style::default().fg(pal.copy)),
            Span::styled(format!("{} files", format_count(copied)), Style::default().fg(pal.text)),
        ]),
        Line::from(vec![
            Span::styled("  ~ Updated     ", Style::default().fg(pal.update)),
            Span::styled(format!("{} files", format_count(updated)), Style::default().fg(pal.text)),
        ]),
        Line::from(vec![
            Span::styled("  ↪ Moved       ", Style::default().fg(pal.moved)),
            Span::styled(
                format!("{} files ({} · instant rename)", format_count(moved), format_bytes(bytes_moved)),
                if moved > 0 { Style::default().fg(pal.text) } else { pal.style_muted() },
            ),
        ]),
        Line::from(vec![
            Span::styled("  - Deleted     ", pal.style_delete_bold()),
            Span::styled(
                format!("{} files ({})", format_count(deleted), format_bytes(bytes_deleted)),
                Style::default().fg(pal.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("  = Unchanged   ", pal.style_muted()),
            Span::styled(format!("{} files", format_count(plan.unchanged_files)), pal.style_muted()),
        ]),
        Line::raw(""),
        Line::from(vec![
            Span::styled("  Transferred   ", pal.style_muted()),
            Span::styled(format_bytes(bytes_copied), Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
            Span::styled(
                format!("   in {}   (avg {})", format_duration(elapsed), format_rate(avg_bps)),
                Style::default().fg(pal.accent),
            ),
        ]),
        Line::from(vec![
            Span::styled("  IO Lanes      ", pal.style_muted()),
            Span::styled(
                format!(
                    "Large: {} ({})  ·  Med: {} ({})  ·  Small: {} ({})",
                    format_count(metrics.large_files_done.load(Ordering::Relaxed)),
                    format_bytes(metrics.large_bytes_done.load(Ordering::Relaxed)),
                    format_count(metrics.med_files_done.load(Ordering::Relaxed)),
                    format_bytes(metrics.med_bytes_done.load(Ordering::Relaxed)),
                    format_count(metrics.small_files_done.load(Ordering::Relaxed)),
                    format_bytes(metrics.small_bytes_done.load(Ordering::Relaxed)),
                ),
                pal.style_muted(),
            ),
        ]),
    ];

    if let Some(Some(log_p)) = app.summary.as_ref().map(|s| s.audit_log_path.as_ref()) {
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::styled("  Audit log     ", pal.style_muted()),
            Span::styled(display_path(log_p), Style::default().fg(pal.accent)),
        ]));
    }

    if !errs.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            format!("  Errors ({}):", errs.len()),
            pal.style_delete_bold(),
        )));
        for e in errs.iter().take(6) {
            lines.push(Line::from(Span::styled(
                format!("    ✗ [{}] {}: {}", e.phase, e.rel_path, e.message),
                Style::default().fg(pal.delete),
            )));
        }
    }

    frame.render_widget(Paragraph::new(lines), chunks[2]);
    frame.render_widget(hairline(chunks[3].width, pal), chunks[3]);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("r", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
            Span::styled(" re-scan   ", pal.style_muted()),
            Span::styled("q / Enter", Style::default().fg(pal.text).add_modifier(Modifier::BOLD)),
            Span::styled(" quit", pal.style_muted()),
        ])),
        chunks[4],
    );
}

fn render_help_modal(frame: &mut Frame, pal: &Palette, full: Rect) {
    let mw = 60u16.min(full.width.saturating_sub(4));
    let mh = 18u16.min(full.height.saturating_sub(2));
    let modal = Rect {
        x: full.x + (full.width.saturating_sub(mw)) / 2,
        y: full.y + (full.height.saturating_sub(mh)) / 2,
        width: mw,
        height: mh,
    };
    frame.render_widget(Clear, modal);
    let block = Block::default()
        .title(" Keybindings ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(pal.accent))
        .style(Style::default().bg(pal.modal_bg));
    let inner = block.inner(modal);
    frame.render_widget(block, modal);

    let lines = vec![
        Line::from("  ↑ / ↓ or j / k     Move selection"),
        Line::from("  → / Enter / ←      Expand / collapse folder"),
        Line::from("  c                  Collapse all folders"),
        Line::from("  1 / 2 / 3 / 4      Overview / Deletions / Copies / Warnings"),
        Line::from("  u                  Toggle unchanged folders"),
        Line::from("  d                  Cycle delete mode (Perm / Quarantine / Trash)"),
        Line::from("  t                  Switch theme (default / accessible / mono)"),
        Line::from("  i                  Toggle folder inspector pane"),
        Line::from("  /                  Filter paths"),
        Line::from("  P (Shift+P)        Confirm & start mirror"),
        Line::from("  p                  Pause / resume during copy"),
        Line::from("  Esc                Safe cancel (skips deletions)"),
        Line::raw(""),
        Line::from(Span::styled("  Press ? or Esc to close", pal.style_muted())),
    ];
    frame.render_widget(Paragraph::new(lines), inner);
}
