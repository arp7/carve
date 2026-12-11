use parking_lot::Mutex;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExecPhase {
    Preparing = 0,
    DeletingBefore = 1,
    Moving = 2,
    Copying = 3,
    DeletingAfter = 4,
    Complete = 5,
    Cancelled = 6,
}

impl ExecPhase {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Preparing,
            1 => Self::DeletingBefore,
            2 => Self::Moving,
            3 => Self::Copying,
            4 => Self::DeletingAfter,
            5 => Self::Complete,
            _ => Self::Cancelled,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Preparing => "Creating directories",
            Self::DeletingBefore => "Deleting orphans first",
            Self::Moving => "Moving renamed files",
            Self::Copying => "Copying & updating",
            Self::DeletingAfter => "Deleting orphans",
            Self::Complete => "Complete",
            Self::Cancelled => "Cancelled safely",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoLane {
    Small,
    Medium,
    Large,
    Delete,
}

impl IoLane {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Small => "SMALL",
            Self::Medium => "MED",
            Self::Large => "LARGE",
            Self::Delete => "DEL",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ActiveTransfer {
    pub slot_id: usize,
    pub lane: IoLane,
    pub rel_path: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub direct_io: bool,
    pub started: Instant,
}

impl ActiveTransfer {
    pub fn speed_bps(&self) -> f64 {
        let secs = self.started.elapsed().as_secs_f64().max(0.01);
        self.bytes_done as f64 / secs
    }
}

#[derive(Debug, Clone)]
pub struct TransferError {
    pub phase: &'static str,
    pub rel_path: String,
    pub message: String,
}

pub struct LiveMetrics {
    pub started: Instant,
    pub phase: AtomicU8,
    pub paused: AtomicBool,
    pub cancel: AtomicBool,

    // Totals from plan
    pub total_copy_bytes: u64,
    pub total_copy_files: u64,
    pub total_delete_files: u64,
    pub total_delete_bytes: u64,

    // Live atomic counters
    pub bytes_copied: AtomicU64,
    pub files_copied_new: AtomicU64,
    pub files_updated: AtomicU64,
    pub files_moved: AtomicU64,
    pub bytes_moved: AtomicU64,
    pub dirs_moved: AtomicU64,
    pub files_deleted: AtomicU64,
    pub bytes_deleted: AtomicU64,
    pub dirs_deleted: AtomicU64,
    pub stale_temps_cleaned: AtomicU64,
    pub retries: AtomicU64,

    // Per-lane stats
    pub small_files_done: AtomicU64,
    pub small_bytes_done: AtomicU64,
    pub med_files_done: AtomicU64,
    pub med_bytes_done: AtomicU64,
    pub large_files_done: AtomicU64,
    pub large_bytes_done: AtomicU64,

    // Active slots and feeds
    pub active_large: Mutex<Vec<Option<ActiveTransfer>>>,
    pub active_med: Mutex<Option<ActiveTransfer>>,
    pub active_small: Mutex<Option<ActiveTransfer>>,
    pub active_move: Mutex<Option<String>>,
    pub active_delete: Mutex<Option<String>>,
    pub recent_feed: Mutex<VecDeque<String>>,
    pub errors: Mutex<Vec<TransferError>>,
    pub finished_at: Mutex<Option<Duration>>,
}

impl LiveMetrics {
    pub fn new(
        total_copy_bytes: u64,
        total_copy_files: u64,
        total_delete_files: u64,
        total_delete_bytes: u64,
        large_slots: usize,
    ) -> Self {
        Self {
            started: Instant::now(),
            phase: AtomicU8::new(ExecPhase::Preparing as u8),
            paused: AtomicBool::new(false),
            cancel: AtomicBool::new(false),
            total_copy_bytes,
            total_copy_files,
            total_delete_files,
            total_delete_bytes,
            bytes_copied: AtomicU64::new(0),
            files_copied_new: AtomicU64::new(0),
            files_updated: AtomicU64::new(0),
            files_moved: AtomicU64::new(0),
            bytes_moved: AtomicU64::new(0),
            dirs_moved: AtomicU64::new(0),
            files_deleted: AtomicU64::new(0),
            bytes_deleted: AtomicU64::new(0),
            dirs_deleted: AtomicU64::new(0),
            stale_temps_cleaned: AtomicU64::new(0),
            retries: AtomicU64::new(0),
            small_files_done: AtomicU64::new(0),
            small_bytes_done: AtomicU64::new(0),
            med_files_done: AtomicU64::new(0),
            med_bytes_done: AtomicU64::new(0),
            large_files_done: AtomicU64::new(0),
            large_bytes_done: AtomicU64::new(0),
            active_large: Mutex::new(vec![None; large_slots.max(1)]),
            active_med: Mutex::new(None),
            active_small: Mutex::new(None),
            active_move: Mutex::new(None),
            active_delete: Mutex::new(None),
            recent_feed: Mutex::new(VecDeque::with_capacity(32)),
            errors: Mutex::new(Vec::new()),
            finished_at: Mutex::new(None),
        }
    }

    pub fn phase(&self) -> ExecPhase {
        ExecPhase::from_u8(self.phase.load(Ordering::Acquire))
    }

    pub fn set_phase(&self, p: ExecPhase) {
        self.phase.store(p as u8, Ordering::Release);
    }

    pub fn files_written(&self) -> u64 {
        self.files_copied_new.load(Ordering::Relaxed) + self.files_updated.load(Ordering::Relaxed)
    }

    pub fn elapsed(&self) -> Duration {
        self.finished_at
            .lock()
            .unwrap_or_else(|| self.started.elapsed())
    }

    pub fn push_feed(&self, line: String) {
        let mut feed = self.recent_feed.lock();
        if feed.len() >= 16 {
            feed.pop_front();
        }
        feed.push_back(line);
    }

    pub fn push_error(&self, phase: &'static str, rel_path: String, message: String) {
        self.errors.lock().push(TransferError {
            phase,
            rel_path,
            message,
        });
    }

    pub fn error_count(&self) -> usize {
        self.errors.lock().len()
    }

    pub fn wait_if_paused(&self) {
        while self.paused.load(Ordering::Relaxed) && !self.cancel.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(60));
        }
    }
}
