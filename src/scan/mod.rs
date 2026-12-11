pub mod baseline;
pub mod moves;
pub mod storage;

use crate::config::{CliArgs, CompareMode};
use crate::safety::{validate_windows_filename, ValidatedPaths};
use crate::util::system_time_to_nanos;
use crossbeam_deque::{Injector, Steal};
use globset::{Glob, GlobSet, GlobSetBuilder};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use baseline::{BaselineCache, BaselineEntry};
pub use moves::DirMoveOp;
pub use storage::{IoProfile, StorageKind};

pub const STAGING_PREFIX: &str = ".carve.";
pub const STAGING_SUFFIX: &str = ".tmp";
pub const QUARANTINE_DIR_NAME: &str = ".carve-trash";

// Win32 Reparse & Cloud Attribute constants (platform-independent so unit tests run everywhere)
pub const WIN_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
pub const WIN_ATTR_OFFLINE: u32 = 0x0000_1000;
pub const WIN_ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const WIN_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
pub const WIN_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const WIN_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReparseKind {
    /// Normal local file/dir (including locally-hydrated OneDrive, WOF-compressed, NTFS dedup)
    NormalLocal,
    /// True symlink or NTFS directory junction (must NOT follow!)
    SymlinkOrJunction,
    /// Dehydrated cloud-only placeholder (e.g. OneDrive Files On-Demand not downloaded locally)
    CloudOnlyPlaceholder,
}

/// Accurately classify a Win32 directory entry using both `dwFileAttributes` and `dwReserved0`
/// (the reparse tag) so locally hydrated OneDrive / WOF / Dedup files are never misclassified as symlinks,
/// while true symlinks/junctions and cloud-only placeholders are handled safely.
pub fn classify_win32_reparse_entry(attrs: u32, reparse_tag: u32) -> ReparseKind {
    if (attrs & WIN_ATTR_REPARSE_POINT) != 0 {
        if reparse_tag == WIN_REPARSE_TAG_SYMLINK || reparse_tag == WIN_REPARSE_TAG_MOUNT_POINT {
            return ReparseKind::SymlinkOrJunction;
        }
    }
    if (attrs & (WIN_ATTR_RECALL_ON_DATA_ACCESS | WIN_ATTR_RECALL_ON_OPEN | WIN_ATTR_OFFLINE)) != 0
    {
        return ReparseKind::CloudOnlyPlaceholder;
    }
    ReparseKind::NormalLocal
}

#[derive(Debug, Clone)]
pub struct ScannedEntry {
    /// Forward-slash normalized relative path (e.g., "2026-08-Iceland/RAW/DSC01.ARW")
    pub rel_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub mtime: Option<SystemTime>,
    /// NTFS ChangeTime (100ns ticks) or Unix ctime (ns) — updated by OS even if mtime is forged!
    pub change_time: Option<i64>,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffAction {
    CopyNew,
    UpdateNewer,
    /// Destination has a strictly newer mtime than source — potential data loss risk!
    UpdateDestNewer,
    /// Existing destination file renamed/moved to a new relative path (0 bytes copied!)
    MoveFile,
    /// Entire destination directory renamed/moved to a new path in O(1)
    MoveDir,
    DeleteFile,
    DeleteDir,
    SkipProtected,
    SkipSymlink,
    SkipCloudOnly,
    SkipInvalidName,
    SkipCaseCollision,
    StaleTemp,
    Unchanged,
}

#[derive(Debug, Clone)]
pub struct DiffItem {
    pub rel_path: String,
    pub action: DiffAction,
    pub is_dir: bool,
    pub src_size: u64,
    pub dst_size: u64,
    pub src_mtime: Option<SystemTime>,
    pub dst_mtime: Option<SystemTime>,
    pub src_change_time: Option<i64>,
    pub src_readonly: bool,
    pub dst_readonly: bool,
    pub moved_from: Option<String>,
    pub covered_by_dir_move: bool,
    pub is_type_conflict: bool,
    pub detail: Option<String>,
}

impl DiffItem {
    fn new_simple(rel_path: String, action: DiffAction, is_dir: bool) -> Self {
        Self {
            rel_path,
            action,
            is_dir,
            src_size: 0,
            dst_size: 0,
            src_mtime: None,
            dst_mtime: None,
            src_change_time: None,
            src_readonly: false,
            dst_readonly: false,
            moved_from: None,
            covered_by_dir_move: false,
            is_type_conflict: false,
            detail: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct ScanLiveCounters {
    pub src_files: AtomicU64,
    pub src_bytes: AtomicU64,
    pub src_dirs: AtomicU64,
    pub dst_files: AtomicU64,
    pub dst_bytes: AtomicU64,
    pub dst_dirs: AtomicU64,
    pub symlinks_skipped: AtomicU64,
    pub cloud_skipped: AtomicU64,
    pub active_src_dir: Mutex<String>,
    pub active_dst_dir: Mutex<String>,
}

#[derive(Debug, Clone)]
pub struct MirrorPlan {
    pub validated: ValidatedPaths,
    pub io_profile: IoProfile,
    pub items: Vec<DiffItem>,
    pub dir_moves: Vec<DirMoveOp>,
    pub scan_duration: Duration,
    pub src_total_files: u64,
    pub src_total_bytes: u64,
    pub dst_total_files: u64,
    pub dst_total_bytes: u64,

    // Rollup summary counts
    pub copy_new_files: u64,
    pub copy_new_bytes: u64,
    pub update_files: u64,
    pub update_bytes: u64,
    pub dest_newer_files: u64,
    pub moved_files: u64,
    pub moved_bytes: u64,
    pub delete_files: u64,
    pub delete_bytes: u64,
    pub delete_dirs: u64,
    pub unchanged_files: u64,
    pub unchanged_bytes: u64,
    pub warning_count: u64,
    pub cloud_skipped_count: u64,
    pub stale_temp_count: u64,
    pub changetime_rehashed: u64,
    pub changetime_catches: u64,

    pub empty_source_danger: bool,
    pub high_impact_delete: bool,
    pub insufficient_space_bytes: Option<u64>,
    pub unreadable_src_dirs: Vec<String>,
}

impl MirrorPlan {
    pub fn total_write_files(&self) -> u64 {
        self.copy_new_files + self.update_files
    }

    pub fn total_write_bytes(&self) -> u64 {
        self.copy_new_bytes + self.update_bytes
    }

    pub fn net_delta_bytes(&self) -> i128 {
        let added = self.copy_new_bytes as i128 + self.update_bytes as i128;
        let overwritten_or_deleted: i128 = self
            .items
            .iter()
            .filter(|i| {
                matches!(
                    i.action,
                    DiffAction::UpdateNewer | DiffAction::UpdateDestNewer | DiffAction::DeleteFile
                )
            })
            .map(|i| i.dst_size as i128)
            .sum();
        added - overwritten_or_deleted
    }

    pub fn has_any_changes(&self) -> bool {
        self.copy_new_files > 0
            || self.update_files > 0
            || self.moved_files > 0
            || !self.dir_moves.is_empty()
            || self.delete_files > 0
            || self.delete_dirs > 0
            || self.stale_temp_count > 0
    }

    pub fn dst_folder_name(&self) -> String {
        self.validated
            .canonical_dst
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "destination".to_string())
    }
}

#[derive(Default)]
struct TreeWalkResult {
    entries: HashMap<String, ScannedEntry>,
    symlinks: Vec<(String, String)>,
    cloud_only: Vec<(String, bool, u64)>, // (rel_path, is_dir, logical_size)
    unreadable_dirs: Vec<(String, String)>,
    stale_temps: Vec<(String, u64)>,
    total_files: u64,
    total_bytes: u64,
}

fn build_excludes(patterns: &[String]) -> GlobSet {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        if let Ok(g) = Glob::new(pat) {
            builder.add(g);
        }
    }
    builder.build().unwrap_or_else(|_| GlobSet::empty())
}

pub fn scan_and_plan(
    validated: ValidatedPaths,
    args: &CliArgs,
    counters: Arc<ScanLiveCounters>,
    cancel: Arc<AtomicBool>,
) -> Result<MirrorPlan, String> {
    let started = Instant::now();
    let io_profile = IoProfile::detect(
        &validated.canonical_src,
        &validated.canonical_dst,
        validated.same_volume,
        args.threads,
        args.no_direct_io,
    );
    let excludes = Arc::new(build_excludes(&args.excludes));
    let hydrate_cloud = args.hydrate_cloud;

    let src_root = validated.canonical_src.clone();
    let dst_root = validated.canonical_dst.clone();
    let dst_exists = validated.dst_exists;
    let workers_each = (io_profile.scan_workers / 2).max(2);

    let c_src = counters.clone();
    let ex_src = excludes.clone();
    let can_src = cancel.clone();
    let src_handle = std::thread::spawn(move || {
        walk_tree_parallel(
            &src_root,
            true,
            hydrate_cloud,
            workers_each,
            ex_src,
            c_src,
            can_src,
        )
    });

    let c_dst = counters.clone();
    let ex_dst = excludes.clone();
    let can_dst = cancel.clone();
    let dst_handle = std::thread::spawn(move || {
        if dst_exists {
            walk_tree_parallel(
                &dst_root,
                false,
                hydrate_cloud,
                workers_each,
                ex_dst,
                c_dst,
                can_dst,
            )
        } else {
            TreeWalkResult::default()
        }
    });

    let src_walk = src_handle
        .join()
        .map_err(|_| "Source scanner thread panicked".to_string())?;
    let dst_walk = dst_handle
        .join()
        .map_err(|_| "Destination scanner thread panicked".to_string())?;

    if cancel.load(Ordering::Relaxed) {
        return Err("Scan aborted by user".to_string());
    }

    let plan = build_diff_plan(
        validated,
        io_profile,
        args,
        src_walk,
        dst_walk,
        started.elapsed(),
    );
    Ok(plan)
}

fn build_diff_plan(
    validated: ValidatedPaths,
    io_profile: IoProfile,
    args: &CliArgs,
    src: TreeWalkResult,
    dst: TreeWalkResult,
    scan_duration: Duration,
) -> MirrorPlan {
    let mut items: Vec<DiffItem> = Vec::with_capacity(src.entries.len() + dst.entries.len());

    // Record unreadable source dirs — CRITICAL SAFETY: any DST entry under these is PROTECTED from deletion!
    let unreadable_prefixes: Vec<String> = src
        .unreadable_dirs
        .iter()
        .map(|(rel, _)| rel.clone())
        .collect();

    for (rel, reason) in &src.unreadable_dirs {
        let mut it = DiffItem::new_simple(rel.clone(), DiffAction::SkipProtected, true);
        it.detail = Some(format!(
            "Source folder unreadable ({}); destination preserved",
            reason
        ));
        items.push(it);
    }

    // Record skipped symlinks/junctions (keep DST symlink/junction paths separately so we NEVER
    // traverse or write through a symlink/junction sitting inside DST!)
    let mut dst_symlink_prefixes: Vec<String> = Vec::new();
    for (rel, detail) in dst.symlinks {
        let norm = if validated.dst_case_insensitive {
            rel.to_lowercase()
        } else {
            rel.clone()
        };
        dst_symlink_prefixes.push(norm);
        let mut it = DiffItem::new_simple(rel, DiffAction::SkipSymlink, false);
        it.detail = Some(detail);
        items.push(it);
    }
    for (rel, detail) in src.symlinks {
        let mut it = DiffItem::new_simple(rel, DiffAction::SkipSymlink, false);
        it.detail = Some(detail);
        items.push(it);
    }

    // Record skipped cloud-only placeholders (e.g. OneDrive Files On-Demand)
    // CRITICAL SAFETY: protect any matching destination copy from being treated as an orphan!
    let mut protected_cloud_keys: HashSet<String> = HashSet::new();
    let mut protected_cloud_dir_prefixes: Vec<String> = Vec::new();
    let mut cloud_skipped_count = 0u64;
    for (rel, is_dir, sz) in src.cloud_only {
        cloud_skipped_count += 1;
        let key = if validated.dst_case_insensitive {
            rel.to_lowercase()
        } else {
            rel.clone()
        };
        protected_cloud_keys.insert(key);
        if is_dir {
            protected_cloud_dir_prefixes.push(rel.clone());
        }
        let mut it = DiffItem::new_simple(rel, DiffAction::SkipCloudOnly, is_dir);
        it.src_size = sz;
        it.detail = Some(
            "Cloud-only placeholder (not downloaded locally; pass --hydrate-cloud to copy)"
                .to_string(),
        );
        items.push(it);
    }

    // Record stale staging temp files in DST
    let mut stale_temp_count = 0u64;
    for (rel, sz) in dst.stale_temps {
        stale_temp_count += 1;
        let mut it = DiffItem::new_simple(rel, DiffAction::StaleTemp, false);
        it.dst_size = sz;
        it.detail = Some("Leftover staging temp file from interrupted run".to_string());
        items.push(it);
    }

    // Detect case collisions in source when targeting case-insensitive destination
    let mut case_collisions: HashSet<String> = HashSet::new();
    if validated.dst_case_insensitive {
        let mut seen_lower: HashMap<String, String> = HashMap::new();
        for rel in src.entries.keys() {
            let lower = rel.to_lowercase();
            if let Some(prev) = seen_lower.get(&lower) {
                if prev != rel {
                    case_collisions.insert(prev.clone());
                    case_collisions.insert(rel.clone());
                }
            } else {
                seen_lower.insert(lower, rel.clone());
            }
        }
    }

    // Build case-aware lookup map for DST
    let mut dst_lookup: HashMap<String, ScannedEntry> = HashMap::with_capacity(dst.entries.len());
    for (rel, entry) in dst.entries {
        let key = if validated.dst_case_insensitive {
            rel.to_lowercase()
        } else {
            rel
        };
        dst_lookup.insert(key, entry);
    }

    let mut matched_dst_keys: HashSet<String> = HashSet::new();
    let mut type_conflict_dst_dirs: Vec<String> = Vec::new();
    let tolerance_ns = (validated.mtime_tolerance_secs as i128) * 1_000_000_000;

    // Load baseline ChangeTime cache (unless --no-state)
    let baseline = if !args.no_state {
        BaselineCache::load(
            &validated.canonical_src,
            &validated.canonical_dst,
            args.state_dir_override.as_deref(),
        )
    } else {
        BaselineCache::new(&validated.canonical_src, &validated.canonical_dst)
    };
    let mut changetime_rehashed = 0u64;
    let mut changetime_catches = 0u64;

    let sorted_src: BTreeMap<String, ScannedEntry> = src.entries.into_iter().collect();

    for (rel, s_entry) in sorted_src {
        if case_collisions.contains(&rel) {
            let mut it = DiffItem::new_simple(rel, DiffAction::SkipCaseCollision, s_entry.is_dir);
            it.src_size = s_entry.size;
            it.src_mtime = s_entry.mtime;
            it.src_readonly = s_entry.readonly;
            it.detail = Some("Case-collision on case-insensitive destination".to_string());
            items.push(it);
            continue;
        }

        if cfg!(windows) {
            if let Some(leaf) = rel.rsplit('/').next() {
                if let Some(reason) = validate_windows_filename(leaf) {
                    let mut it =
                        DiffItem::new_simple(rel, DiffAction::SkipInvalidName, s_entry.is_dir);
                    it.src_size = s_entry.size;
                    it.src_mtime = s_entry.mtime;
                    it.src_readonly = s_entry.readonly;
                    it.detail = Some(reason.to_string());
                    items.push(it);
                    continue;
                }
            }
        }

        let key = if validated.dst_case_insensitive {
            rel.to_lowercase()
        } else {
            rel.clone()
        };

        // CRITICAL SAFETY GUARD: Never write, create, move, or traverse into a path in DST
        // that equals or sits underneath an existing symlink/junction in DST!
        let traverses_dst_link = dst_symlink_prefixes.iter().any(|link| {
            key == *link || key.starts_with(&format!("{}/", link))
        });
        if traverses_dst_link {
            let mut it = DiffItem::new_simple(rel, DiffAction::SkipProtected, s_entry.is_dir);
            it.src_size = s_entry.size;
            it.src_mtime = s_entry.mtime;
            it.detail = Some(
                "Blocked: destination path traverses an existing symlink/junction (refusing to follow link)"
                    .to_string(),
            );
            items.push(it);
            continue;
        }

        if let Some(d_entry) = dst_lookup.get(&key) {
            matched_dst_keys.insert(key);

            if s_entry.is_dir && d_entry.is_dir {
                let mut it = DiffItem::new_simple(rel, DiffAction::Unchanged, true);
                it.src_mtime = s_entry.mtime;
                it.dst_mtime = d_entry.mtime;
                it.src_readonly = s_entry.readonly;
                it.dst_readonly = d_entry.readonly;
                items.push(it);
                continue;
            }

            if s_entry.is_dir != d_entry.is_dir {
                let mut del_it = DiffItem::new_simple(
                    d_entry.rel_path.clone(),
                    if d_entry.is_dir {
                        DiffAction::DeleteDir
                    } else {
                        DiffAction::DeleteFile
                    },
                    d_entry.is_dir,
                );
                del_it.dst_size = d_entry.size;
                del_it.dst_mtime = d_entry.mtime;
                del_it.dst_readonly = d_entry.readonly;
                del_it.is_type_conflict = true;
                del_it.detail = Some("Type changed (file <-> directory)".to_string());
                if d_entry.is_dir {
                    type_conflict_dst_dirs.push(d_entry.rel_path.clone());
                }
                items.push(del_it);

                let mut add_it = DiffItem::new_simple(rel, DiffAction::CopyNew, s_entry.is_dir);
                add_it.src_size = s_entry.size;
                add_it.src_mtime = s_entry.mtime;
                add_it.src_change_time = s_entry.change_time;
                add_it.src_readonly = s_entry.readonly;
                items.push(add_it);
                continue;
            }

            let (mut differs, dst_is_newer) = compare_files(
                &validated.canonical_src,
                &validated.canonical_dst,
                &s_entry,
                d_entry,
                args.compare,
                tolerance_ns,
            );
            let mut caught_by_changetime = false;

            // NTFS ChangeTime / Unix ctime anomaly guard:
            // If size & mtime appear unchanged in Meta mode, check if source ChangeTime moved since our
            // last completed mirror (catches tools like exiftool -P / VeraCrypt that forge mtime!).
            if !differs && args.compare == CompareMode::Meta {
                if let (Some(cur_ct), Some(prev)) = (s_entry.change_time, baseline.entries.get(&rel)) {
                    if cur_ct != 0 && prev.src_change_time != 0 && cur_ct != prev.src_change_time {
                        changetime_rehashed += 1;
                        let sp = join_rel(&validated.canonical_src, &s_entry.rel_path);
                        let dp = join_rel(&validated.canonical_dst, &d_entry.rel_path);
                        if let (Ok(h1), Ok(h2)) = (hash_file_blake3(&sp), hash_file_blake3(&dp)) {
                            if h1 != h2 {
                                differs = true;
                                caught_by_changetime = true;
                                changetime_catches += 1;
                            }
                        }
                    }
                }
            }

            let action = if !differs {
                DiffAction::Unchanged
            } else if dst_is_newer {
                DiffAction::UpdateDestNewer
            } else {
                DiffAction::UpdateNewer
            };

            let mut it = DiffItem::new_simple(rel, action, false);
            it.src_size = s_entry.size;
            it.dst_size = d_entry.size;
            it.src_mtime = s_entry.mtime;
            it.dst_mtime = d_entry.mtime;
            it.src_change_time = s_entry.change_time;
            it.src_readonly = s_entry.readonly;
            it.dst_readonly = d_entry.readonly;
            if dst_is_newer {
                it.detail = Some("Destination file is NEWER than source".to_string());
            } else if caught_by_changetime {
                it.detail = Some(
                    "Content changed despite unchanged size & mtime (caught via ChangeTime + BLAKE3)"
                        .to_string(),
                );
            }
            items.push(it);
        } else {
            let mut it = DiffItem::new_simple(rel, DiffAction::CopyNew, s_entry.is_dir);
            it.src_size = s_entry.size;
            it.src_mtime = s_entry.mtime;
            it.src_change_time = s_entry.change_time;
            it.src_readonly = s_entry.readonly;
            items.push(it);
        }
    }

    // Remaining DST entries not in SRC -> Delete (unless protected by unreadable SRC dir OR cloud-only SRC placeholder!)
    for (key, d_entry) in dst_lookup {
        if matched_dst_keys.contains(&key) {
            continue;
        }
        if protected_cloud_keys.contains(&key)
            || protected_cloud_dir_prefixes.iter().any(|p| {
                d_entry.rel_path == *p || d_entry.rel_path.starts_with(&format!("{}/", p))
            })
        {
            let mut it =
                DiffItem::new_simple(d_entry.rel_path, DiffAction::SkipProtected, d_entry.is_dir);
            it.dst_size = d_entry.size;
            it.dst_mtime = d_entry.mtime;
            it.dst_readonly = d_entry.readonly;
            it.detail = Some("Protected: matching source entry is a skipped cloud-only placeholder".to_string());
            items.push(it);
            continue;
        }

        let protected = unreadable_prefixes.iter().any(|prefix| {
            if prefix.is_empty() {
                true
            } else {
                d_entry.rel_path == *prefix
                    || d_entry.rel_path.starts_with(&format!("{}/", prefix))
            }
        });
        if protected {
            let mut it =
                DiffItem::new_simple(d_entry.rel_path, DiffAction::SkipProtected, d_entry.is_dir);
            it.dst_size = d_entry.size;
            it.dst_mtime = d_entry.mtime;
            it.dst_readonly = d_entry.readonly;
            it.detail = Some("Protected: parent folder unreadable in source".to_string());
            items.push(it);
            continue;
        }

        let in_conflict_dir = type_conflict_dst_dirs
            .iter()
            .any(|p| d_entry.rel_path.starts_with(&format!("{}/", p)));
        let mut it = DiffItem::new_simple(
            d_entry.rel_path,
            if d_entry.is_dir {
                DiffAction::DeleteDir
            } else {
                DiffAction::DeleteFile
            },
            d_entry.is_dir,
        );
        it.dst_size = d_entry.size;
        it.dst_mtime = d_entry.mtime;
        it.dst_readonly = d_entry.readonly;
        it.is_type_conflict = in_conflict_dir;
        items.push(it);
    }

    // Stage 2: Detect file & whole-directory moves/renames (unless disabled via --no-move-detect)
    let move_res = if !args.no_move_detect {
        moves::detect_moves(
            &mut items,
            &validated.canonical_src,
            &validated.canonical_dst,
            tolerance_ns,
            args.compare,
            args.verify,
        )
    } else {
        moves::MoveDetectionResult::default()
    };

    // Compute final rollup totals AFTER move detection (so moved items aren't counted as copy or delete!)
    let mut copy_new_files = 0u64;
    let mut copy_new_bytes = 0u64;
    let mut update_files = 0u64;
    let mut update_bytes = 0u64;
    let mut dest_newer_files = 0u64;
    let mut delete_files = 0u64;
    let mut delete_bytes = 0u64;
    let mut delete_dirs = 0u64;
    let mut unchanged_files = 0u64;
    let mut unchanged_bytes = 0u64;
    let mut warning_count = 0u64;
    let mut max_write_file = 0u64;

    for it in &items {
        match it.action {
            DiffAction::CopyNew if !it.is_dir => {
                copy_new_files += 1;
                copy_new_bytes += it.src_size;
                max_write_file = max_write_file.max(it.src_size);
            }
            DiffAction::UpdateNewer => {
                update_files += 1;
                update_bytes += it.src_size;
                max_write_file = max_write_file.max(it.src_size);
            }
            DiffAction::UpdateDestNewer => {
                update_files += 1;
                update_bytes += it.src_size;
                dest_newer_files += 1;
                warning_count += 1;
                max_write_file = max_write_file.max(it.src_size);
            }
            DiffAction::DeleteFile => {
                delete_files += 1;
                delete_bytes += it.dst_size;
            }
            DiffAction::DeleteDir => {
                delete_dirs += 1;
            }
            DiffAction::Unchanged if !it.is_dir => {
                unchanged_files += 1;
                unchanged_bytes += it.src_size;
            }
            DiffAction::SkipProtected
            | DiffAction::SkipSymlink
            | DiffAction::SkipCloudOnly
            | DiffAction::SkipInvalidName
            | DiffAction::SkipCaseCollision => {
                warning_count += 1;
            }
            _ => {}
        }
    }

    let empty_source_danger = src.total_files == 0 && cloud_skipped_count == 0 && dst.total_files > 0;
    let del_pct = if dst.total_files > 0 {
        (delete_files as f64 / dst.total_files as f64) * 100.0
    } else {
        0.0
    };
    const FIFTY_GB: u64 = 50 * 1024 * 1024 * 1024;
    let high_impact_delete = empty_source_danger
        || delete_files >= args.max_delete_count
        || (delete_files > 0 && del_pct >= args.max_delete_pct as f64)
        || delete_bytes >= FIFTY_GB
        || dest_newer_files > 0;

    let required_bytes = copy_new_bytes.saturating_add(max_write_file);
    let insufficient_space_bytes = validated.dst_free_bytes.and_then(|free| {
        if required_bytes > free {
            Some(required_bytes - free)
        } else {
            None
        }
    });

    MirrorPlan {
        validated,
        io_profile,
        items,
        dir_moves: move_res.dir_moves,
        scan_duration,
        src_total_files: src.total_files,
        src_total_bytes: src.total_bytes,
        dst_total_files: dst.total_files,
        dst_total_bytes: dst.total_bytes,
        copy_new_files,
        copy_new_bytes,
        update_files,
        update_bytes,
        dest_newer_files,
        moved_files: move_res.moved_files,
        moved_bytes: move_res.moved_bytes,
        delete_files,
        delete_bytes,
        delete_dirs,
        unchanged_files,
        unchanged_bytes,
        warning_count,
        cloud_skipped_count,
        stale_temp_count,
        changetime_rehashed,
        changetime_catches,
        empty_source_danger,
        high_impact_delete,
        insufficient_space_bytes,
        unreadable_src_dirs: unreadable_prefixes,
    }
}

fn compare_files(
    src_root: &Path,
    dst_root: &Path,
    s: &ScannedEntry,
    d: &ScannedEntry,
    mode: CompareMode,
    tolerance_ns: i128,
) -> (bool, bool) {
    let dst_is_newer = match (s.mtime, d.mtime) {
        (Some(sm), Some(dm)) => system_time_to_nanos(dm) - system_time_to_nanos(sm) > tolerance_ns,
        _ => false,
    };

    match mode {
        CompareMode::SizeOnly => (s.size != d.size, dst_is_newer),
        CompareMode::Meta => {
            if s.size != d.size {
                return (true, dst_is_newer);
            }
            match (s.mtime, d.mtime) {
                (Some(sm), Some(dm)) => {
                    let diff = (system_time_to_nanos(sm) - system_time_to_nanos(dm)).abs();
                    (diff > tolerance_ns, dst_is_newer)
                }
                _ => (true, dst_is_newer),
            }
        }
        CompareMode::Checksum => {
            if s.size != d.size {
                return (true, dst_is_newer);
            }
            let sp = join_rel(src_root, &s.rel_path);
            let dp = join_rel(dst_root, &d.rel_path);
            match (hash_file_blake3(&sp), hash_file_blake3(&dp)) {
                (Ok(h1), Ok(h2)) => (h1 != h2, dst_is_newer),
                _ => (true, dst_is_newer),
            }
        }
    }
}

pub fn hash_file_blake3(path: &Path) -> std::io::Result<blake3::Hash> {
    use std::io::Read;
    let ext = crate::util::to_extended_path(path);
    let mut file = std::fs::File::open(ext)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

pub fn join_rel(root: &Path, rel: &str) -> PathBuf {
    if rel.is_empty() {
        return root.to_path_buf();
    }
    #[cfg(windows)]
    {
        root.join(rel.replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        root.join(rel)
    }
}

// ============================================================================
// PARALLEL NATIVE DIRECTORY WALKER
// ============================================================================

fn walk_tree_parallel(
    root: &Path,
    is_src: bool,
    hydrate_cloud: bool,
    num_workers: usize,
    excludes: Arc<GlobSet>,
    counters: Arc<ScanLiveCounters>,
    cancel: Arc<AtomicBool>,
) -> TreeWalkResult {
    let injector: Arc<Injector<(PathBuf, String)>> = Arc::new(Injector::new());
    injector.push((root.to_path_buf(), String::new()));

    let active_jobs = Arc::new(AtomicU64::new(1));
    let shared_result = Arc::new(Mutex::new(TreeWalkResult::default()));

    let mut handles = Vec::with_capacity(num_workers);
    for _ in 0..num_workers {
        let inj = injector.clone();
        let active = active_jobs.clone();
        let res = shared_result.clone();
        let ex = excludes.clone();
        let c = counters.clone();
        let can = cancel.clone();

        handles.push(std::thread::spawn(move || {
            let mut local = TreeWalkResult::default();
            let mut batch_files = 0u64;
            let mut batch_bytes = 0u64;
            let mut batch_dirs = 0u64;

            loop {
                if can.load(Ordering::Relaxed) {
                    break;
                }
                match inj.steal() {
                    Steal::Success((abs_dir, rel_dir)) => {
                        if batch_dirs % 8 == 0 {
                            let label = if rel_dir.is_empty() {
                                "/".to_string()
                            } else {
                                rel_dir.clone()
                            };
                            if is_src {
                                *c.active_src_dir.lock() = label;
                            } else {
                                *c.active_dst_dir.lock() = label;
                            }
                        }

                        match enumerate_dir_native(&abs_dir) {
                            Ok(dir_entries) => {
                                for raw in dir_entries {
                                    if !is_src
                                        && rel_dir.is_empty()
                                        && raw.name == QUARANTINE_DIR_NAME
                                    {
                                        continue;
                                    }

                                    let child_rel = if rel_dir.is_empty() {
                                        raw.name.clone()
                                    } else {
                                        format!("{}/{}", rel_dir, raw.name)
                                    };

                                    if ex.is_match(&child_rel) {
                                        continue;
                                    }

                                    if !is_src
                                        && !raw.is_dir
                                        && raw.name.starts_with(STAGING_PREFIX)
                                        && raw.name.ends_with(STAGING_SUFFIX)
                                    {
                                        local.stale_temps.push((child_rel, raw.size));
                                        continue;
                                    }

                                    match raw.reparse_kind {
                                        ReparseKind::SymlinkOrJunction => {
                                            c.symlinks_skipped.fetch_add(1, Ordering::Relaxed);
                                            local.symlinks.push((
                                                child_rel,
                                                if raw.is_dir {
                                                    "Directory symlink/junction skipped".to_string()
                                                } else {
                                                    "File symlink skipped".to_string()
                                                },
                                            ));
                                            continue;
                                        }
                                        ReparseKind::CloudOnlyPlaceholder if !hydrate_cloud => {
                                            c.cloud_skipped.fetch_add(1, Ordering::Relaxed);
                                            local.cloud_only.push((
                                                child_rel,
                                                raw.is_dir,
                                                raw.size,
                                            ));
                                            continue;
                                        }
                                        _ => {}
                                    }

                                    if raw.is_dir {
                                        batch_dirs += 1;
                                        local.entries.insert(
                                            child_rel.clone(),
                                            ScannedEntry {
                                                rel_path: child_rel.clone(),
                                                is_dir: true,
                                                size: 0,
                                                mtime: raw.mtime,
                                                change_time: raw.change_time,
                                                readonly: raw.readonly,
                                            },
                                        );
                                        active.fetch_add(1, Ordering::AcqRel);
                                        inj.push((abs_dir.join(&raw.name), child_rel));
                                    } else {
                                        batch_files += 1;
                                        batch_bytes += raw.size;
                                        local.total_files += 1;
                                        local.total_bytes += raw.size;
                                        local.entries.insert(
                                            child_rel.clone(),
                                            ScannedEntry {
                                                rel_path: child_rel,
                                                is_dir: false,
                                                size: raw.size,
                                                mtime: raw.mtime,
                                                change_time: raw.change_time,
                                                readonly: raw.readonly,
                                            },
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                local.unreadable_dirs.push((rel_dir, e.to_string()));
                            }
                        }

                        if batch_files >= 64 || batch_dirs >= 16 {
                            if is_src {
                                c.src_files.fetch_add(batch_files, Ordering::Relaxed);
                                c.src_bytes.fetch_add(batch_bytes, Ordering::Relaxed);
                                c.src_dirs.fetch_add(batch_dirs, Ordering::Relaxed);
                            } else {
                                c.dst_files.fetch_add(batch_files, Ordering::Relaxed);
                                c.dst_bytes.fetch_add(batch_bytes, Ordering::Relaxed);
                                c.dst_dirs.fetch_add(batch_dirs, Ordering::Relaxed);
                            }
                            batch_files = 0;
                            batch_bytes = 0;
                            batch_dirs = 0;
                        }

                        active.fetch_sub(1, Ordering::AcqRel);
                    }
                    Steal::Retry => std::hint::spin_loop(),
                    Steal::Empty => {
                        if active.load(Ordering::Acquire) == 0 {
                            break;
                        }
                        std::thread::sleep(Duration::from_micros(250));
                    }
                }
            }

            if batch_files > 0 || batch_dirs > 0 {
                if is_src {
                    c.src_files.fetch_add(batch_files, Ordering::Relaxed);
                    c.src_bytes.fetch_add(batch_bytes, Ordering::Relaxed);
                    c.src_dirs.fetch_add(batch_dirs, Ordering::Relaxed);
                } else {
                    c.dst_files.fetch_add(batch_files, Ordering::Relaxed);
                    c.dst_bytes.fetch_add(batch_bytes, Ordering::Relaxed);
                    c.dst_dirs.fetch_add(batch_dirs, Ordering::Relaxed);
                }
            }

            let mut guard = res.lock();
            guard.entries.extend(local.entries);
            guard.symlinks.extend(local.symlinks);
            guard.cloud_only.extend(local.cloud_only);
            guard.unreadable_dirs.extend(local.unreadable_dirs);
            guard.stale_temps.extend(local.stale_temps);
            guard.total_files += local.total_files;
            guard.total_bytes += local.total_bytes;
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    Arc::try_unwrap(shared_result)
        .ok()
        .map(|m| m.into_inner())
        .unwrap_or_default()
}

struct RawDirEntry {
    name: String,
    is_dir: bool,
    reparse_kind: ReparseKind,
    size: u64,
    mtime: Option<SystemTime>,
    change_time: Option<i64>,
    readonly: bool,
}

/// High-speed Windows native directory enumeration:
/// Primary path uses `NtQueryDirectoryFile(FileFullDirectoryInformation)` with a 64 KB bulk buffer,
/// fetching `ChangeTime` (NTFS MFT change timestamp), `LastWriteTime`, `EndOfFile`, attributes,
/// and reparse tag in a single kernel call per ~500 entries (ZERO per-file syscalls!).
/// Automatically falls back to `FindFirstFileExW(FindExInfoBasic + LARGE_FETCH)` if needed.
#[cfg(windows)]
fn enumerate_dir_native(dir: &Path) -> std::io::Result<Vec<RawDirEntry>> {
    match enumerate_dir_ntquery(dir) {
        Ok(entries) => Ok(entries),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(e),
        Err(_) => enumerate_dir_findfirst(dir),
    }
}

#[cfg(windows)]
fn enumerate_dir_ntquery(dir: &Path) -> std::io::Result<Vec<RawDirEntry>> {
    use crate::util::to_wide_null;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        SYNCHRONIZE,
    };

    #[repr(C)]
    struct IoStatusBlock {
        status_or_ptr: usize,
        information: usize,
    }

    #[repr(C)]
    struct FileFullDirInfoHeader {
        next_entry_offset: u32, // 0
        file_index: u32,        // 4
        creation_time: i64,     // 8
        last_access_time: i64,  // 16
        last_write_time: i64,   // 24
        change_time: i64,       // 32
        end_of_file: i64,       // 40
        allocation_size: i64,   // 48
        file_attributes: u32,   // 56
        file_name_length: u32,  // 60
        ea_size: u32,           // 64
        // Note: WCHAR FileName[1] begins at exact byte offset 68 (NOT sizeof(Self) which pads to 72!)
    }
    const FILE_NAME_OFFSET: usize = 68;

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryDirectoryFile(
            file_handle: HANDLE,
            event: HANDLE,
            apc_routine: *mut std::ffi::c_void,
            apc_context: *mut std::ffi::c_void,
            io_status_block: *mut IoStatusBlock,
            file_information: *mut std::ffi::c_void,
            length: u32,
            file_information_class: u32,
            return_single_entry: u8,
            file_name: *mut std::ffi::c_void,
            restart_scan: u8,
        ) -> i32;
    }

    const FILE_FULL_DIRECTORY_INFORMATION: u32 = 2;
    const STATUS_SUCCESS: i32 = 0;
    const STATUS_NO_MORE_FILES: i32 = 0x8000_0006u32 as i32;
    const STATUS_NO_SUCH_FILE: i32 = 0xC000_000Fu32 as i32;

    let wide = to_wide_null(dir);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Access denied",
            ));
        }
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }

    struct DirHandle(HANDLE);
    impl Drop for DirHandle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let _guard = DirHandle(handle);

    // 64 KB 8-byte aligned bulk buffer
    let mut buf: Vec<u64> = vec![0u64; 8192];
    let buf_bytes = (buf.len() * 8) as u32;
    let mut out = Vec::with_capacity(64);
    let mut first = true;

    loop {
        let mut iosb = IoStatusBlock {
            status_or_ptr: 0,
            information: 0,
        };
        let status = unsafe {
            NtQueryDirectoryFile(
                handle,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut iosb,
                buf.as_mut_ptr() as *mut std::ffi::c_void,
                buf_bytes,
                FILE_FULL_DIRECTORY_INFORMATION,
                0, // return bulk entries
                std::ptr::null_mut(),
                if first { 1 } else { 0 },
            )
        };
        first = false;

        if status == STATUS_NO_MORE_FILES || status == STATUS_NO_SUCH_FILE {
            break;
        }
        if status != STATUS_SUCCESS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("NtQueryDirectoryFile status: 0x{:08X}", status as u32),
            ));
        }
        let valid_len = iosb.information.min(buf_bytes as usize);
        if valid_len < FILE_NAME_OFFSET {
            break;
        }

        let base = buf.as_ptr() as *const u8;
        let mut offset = 0usize;

        loop {
            if offset + FILE_NAME_OFFSET > valid_len {
                break;
            }
            let hdr = unsafe { &*(base.add(offset) as *const FileFullDirInfoHeader) };
            let name_bytes = hdr.file_name_length as usize;
            let name_u16_len = name_bytes / 2;
            let name_ptr = unsafe { base.add(offset + FILE_NAME_OFFSET) as *const u16 };
            if offset + FILE_NAME_OFFSET + name_bytes <= valid_len {
                let name_slice = unsafe { std::slice::from_raw_parts(name_ptr, name_u16_len) };
                let name = OsString::from_wide(name_slice).to_string_lossy().into_owned();
                if name != "." && name != ".." {
                    let attrs = hdr.file_attributes;
                    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    let readonly = (attrs & FILE_ATTRIBUTE_READONLY) != 0;
                    // For reparse points, Windows stores the reparse tag in EaSize!
                    let reparse_kind = classify_win32_reparse_entry(attrs, hdr.ea_size);
                    let size = hdr.end_of_file.max(0) as u64;
                    let mtime = filetime_i64_to_system_time(hdr.last_write_time);
                    let change_time = if hdr.change_time > 0 {
                        Some(hdr.change_time)
                    } else {
                        None
                    };
                    out.push(RawDirEntry {
                        name,
                        is_dir,
                        reparse_kind,
                        size,
                        mtime,
                        change_time,
                        readonly,
                    });
                }
            }

            if hdr.next_entry_offset == 0 {
                break;
            }
            let next = offset.saturating_add(hdr.next_entry_offset as usize);
            if next <= offset || next >= valid_len {
                break;
            }
            offset = next;
        }
    }

    Ok(out)
}

#[cfg(windows)]
fn enumerate_dir_findfirst(dir: &Path) -> std::io::Result<Vec<RawDirEntry>> {
    use crate::util::to_extended_path;
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FIND_FIRST_EX_LARGE_FETCH,
        WIN32_FIND_DATAW,
    };

    let ext = to_extended_path(dir);
    let mut pattern: Vec<u16> = ext.as_os_str().encode_wide().collect();
    if pattern.last().copied() != Some(b'\\' as u16) {
        pattern.push(b'\\' as u16);
    }
    pattern.push(b'*' as u16);
    pattern.push(0);

    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle = unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FindExInfoBasic,
            &mut data as *mut _ as *mut std::ffi::c_void,
            FindExSearchNameMatch,
            std::ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };

    if handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        return Err(std::io::Error::from_raw_os_error(err as i32));
    }

    let mut out = Vec::with_capacity(32);
    loop {
        let nul = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name = OsString::from_wide(&data.cFileName[..nul])
            .to_string_lossy()
            .into_owned();

        if name != "." && name != ".." {
            let attrs = data.dwFileAttributes;
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let readonly = (attrs & FILE_ATTRIBUTE_READONLY) != 0;
            let reparse_kind = classify_win32_reparse_entry(attrs, data.dwReserved0);
            let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
            let mtime = filetime_to_system_time(
                data.ftLastWriteTime.dwLowDateTime,
                data.ftLastWriteTime.dwHighDateTime,
            );

            out.push(RawDirEntry {
                name,
                is_dir,
                reparse_kind,
                size,
                mtime,
                change_time: None,
                readonly,
            });
        }

        let ok = unsafe { FindNextFileW(handle, &mut data) };
        if ok == 0 {
            break;
        }
    }
    unsafe { FindClose(handle) };
    Ok(out)
}

#[cfg(windows)]
fn filetime_i64_to_system_time(ticks: i64) -> Option<SystemTime> {
    if ticks <= 0 {
        return None;
    }
    let t = ticks as u64;
    filetime_to_system_time(t as u32, (t >> 32) as u32)
}

#[cfg(windows)]
fn filetime_to_system_time(low: u32, high: u32) -> Option<SystemTime> {
    const WINDOWS_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let ticks = ((high as u64) << 32) | (low as u64);
    if ticks < WINDOWS_EPOCH_DIFF_100NS {
        return None;
    }
    let unix_100ns = ticks - WINDOWS_EPOCH_DIFF_100NS;
    let secs = unix_100ns / 10_000_000;
    let nanos = ((unix_100ns % 10_000_000) * 100) as u32;
    Some(UNIX_EPOCH + Duration::new(secs, nanos))
}

#[cfg(not(windows))]
fn enumerate_dir_native(dir: &Path) -> std::io::Result<Vec<RawDirEntry>> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // Check file_type() BEFORE metadata() so broken symlinks never fail directory scanning
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            out.push(RawDirEntry {
                name,
                is_dir: false,
                reparse_kind: ReparseKind::SymlinkOrJunction,
                size: 0,
                mtime: None,
                change_time: None,
                readonly: false,
            });
            continue;
        }
        let meta = entry.metadata()?;
        let is_dir = ft.is_dir();
        let ct = meta
            .ctime()
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec());
        out.push(RawDirEntry {
            name,
            is_dir,
            reparse_kind: ReparseKind::NormalLocal,
            size: if is_dir { 0 } else { meta.len() },
            mtime: meta.modified().ok(),
            change_time: Some(ct),
            readonly: meta.permissions().readonly(),
        });
    }
    Ok(out)
}
