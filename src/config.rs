use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompareMode {
    /// Compare file size and modification time (fast, default)
    Meta,
    /// Compare file size and BLAKE3 content hash (slower, byte-exact)
    Checksum,
    /// Compare file size only
    SizeOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DeleteMode {
    /// Permanently delete orphaned destination files
    Permanent,
    /// Move orphaned destination files into <DST>/.carve-trash/<timestamp>/
    Quarantine,
    /// Move orphaned destination files to the OS Recycle Bin / Trash
    Recycle,
}

impl DeleteMode {
    pub fn label(&self) -> &'static str {
        match self {
            DeleteMode::Permanent => "Delete Mode",
            DeleteMode::Quarantine => "Quarantine Mode",
            DeleteMode::Recycle => "Recycle-Bin Mode",
        }
    }

    pub fn next(&self) -> Self {
        match self {
            DeleteMode::Permanent => DeleteMode::Quarantine,
            DeleteMode::Quarantine => DeleteMode::Recycle,
            DeleteMode::Recycle => DeleteMode::Permanent,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DeleteOrder {
    /// Copy/update all files first, then delete orphans (safest default)
    After,
    /// Delete orphans before copying (only when disk space is tight)
    Before,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SymlinkPolicy {
    /// Skip symlinks and directory junctions safely (default)
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ThemeMode {
    /// Standard high-contrast dark theme
    Default,
    /// Accessible Okabe-Ito palette designed for color vision deficiency
    Accessible,
    /// Monochrome theme using bold, underline, and symbols only (also enabled by NO_COLOR)
    Mono,
}

impl ThemeMode {
    pub fn next(&self) -> Self {
        match self {
            Self::Default => Self::Accessible,
            Self::Accessible => Self::Mono,
            Self::Mono => Self::Default,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Accessible => "accessible",
            Self::Mono => "mono",
        }
    }
}

#[derive(Debug, Clone, Parser)]
#[command(
    name = "carve",
    version,
    about = "High-performance, safety-first directory mirroring TUI"
)]
pub struct CliArgs {
    /// Source directory to mirror from
    pub source: PathBuf,

    /// Destination directory to mirror into
    pub destination: PathBuf,

    /// File comparison strategy
    #[arg(long, value_enum, default_value_t = CompareMode::Meta)]
    pub compare: CompareMode,

    /// Read back and verify BLAKE3 hash of every copied/updated file before atomic commit
    #[arg(long, default_value_t = false)]
    pub verify: bool,

    /// How orphaned destination files are removed
    #[arg(long, value_enum, default_value_t = DeleteMode::Permanent)]
    pub delete_mode: DeleteMode,

    /// Execution ordering for deletions
    #[arg(long, value_enum, default_value_t = DeleteOrder::After)]
    pub delete_order: DeleteOrder,

    /// Deletion percentage of destination files triggering high-impact typed confirmation
    #[arg(long, default_value_t = 20)]
    pub max_delete_pct: u8,

    /// Deletion file count triggering high-impact typed confirmation
    #[arg(long, default_value_t = 500)]
    pub max_delete_count: u64,

    /// Exclusion glob patterns (repeatable, matched against relative paths)
    #[arg(long = "exclude")]
    pub excludes: Vec<String>,

    /// Symlink / reparse point policy
    #[arg(long, value_enum, default_value_t = SymlinkPolicy::Skip)]
    pub symlinks: SymlinkPolicy,

    /// Override automatic IO thread count
    #[arg(long)]
    pub threads: Option<usize>,

    /// Disable unbuffered Direct IO for large files
    #[arg(long, default_value_t = false)]
    pub no_direct_io: bool,

    /// Disable automatic move/rename detection (treat moves as delete + copy)
    #[arg(long, default_value_t = false)]
    pub no_move_detect: bool,

    /// Allow reading cloud-only placeholder files (e.g., OneDrive Files On-Demand) instead of skipping them
    #[arg(long, default_value_t = false)]
    pub hydrate_cloud: bool,

    /// Color palette theme (default, accessible, or mono)
    #[arg(long, value_enum, default_value_t = ThemeMode::Default)]
    pub theme: ThemeMode,

    /// Disable all ANSI colors (equivalent to --theme mono; also honors NO_COLOR env var)
    #[arg(long, default_value_t = false)]
    pub no_color: bool,

    /// Disable NTFS ChangeTime / baseline state cache (pure stateless comparison)
    #[arg(long, default_value_t = false)]
    pub no_state: bool,

    /// Internal/test override for baseline state cache directory
    #[arg(skip)]
    pub state_dir_override: Option<PathBuf>,

    /// Optional explicit path for JSONL audit log
    #[arg(long)]
    pub log: Option<PathBuf>,

    /// Run pre-flight scan and open review TUI in read-only mode (execution disabled)
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,

    /// Explicitly allow a drive or filesystem root as source or destination
    #[arg(long, default_value_t = false)]
    pub allow_root: bool,
}

impl CliArgs {
    pub fn for_paths(source: PathBuf, destination: PathBuf) -> Self {
        Self {
            source,
            destination,
            compare: CompareMode::Meta,
            verify: false,
            delete_mode: DeleteMode::Permanent,
            delete_order: DeleteOrder::After,
            max_delete_pct: 20,
            max_delete_count: 500,
            excludes: Vec::new(),
            symlinks: SymlinkPolicy::Skip,
            threads: None,
            no_direct_io: false,
            no_move_detect: false,
            hydrate_cloud: false,
            theme: ThemeMode::Default,
            no_color: false,
            no_state: false,
            state_dir_override: None,
            log: None,
            dry_run: false,
            allow_root: false,
        }
    }
}
