pub mod delete;
pub mod io_native;
pub mod metrics;
pub mod moves;

use crate::audit::AuditLogger;
use crate::config::{CliArgs, DeleteMode, DeleteOrder};
use crate::engine::delete::{delete_empty_dir_safe, delete_file_safe};
use crate::engine::io_native::{
    copy_file_atomic_with_retry, ensure_no_symlink_under_dst, CopyOptions, LARGE_FILE_THRESHOLD,
    SMALL_FILE_THRESHOLD,
};
use crate::engine::metrics::{ActiveTransfer, ExecPhase, IoLane, LiveMetrics};
use crate::engine::moves::{run_dir_moves, run_file_moves};
use crate::scan::{join_rel, BaselineCache, BaselineEntry, DiffAction, DiffItem, MirrorPlan};
use crate::util::{system_time_to_nanos, to_extended_path};
use crossbeam_channel::bounded;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct ExecutionSummary {
    pub cancelled: bool,
    pub audit_log_path: Option<PathBuf>,
}

pub fn execute_plan(
    plan: Arc<MirrorPlan>,
    args: CliArgs,
    delete_mode: DeleteMode,
    metrics: Arc<LiveMetrics>,
) -> ExecutionSummary {
    let logger = Arc::new(AuditLogger::open(args.log.as_deref()));
    let quarantine_stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let run_id = (std::process::id() ^ (chrono::Utc::now().timestamp() as u32)) & 0xFFFF_FFFF;

    logger.log(
        "start",
        None,
        None,
        Some(plan.total_write_bytes()),
        Some(&format!(
            "src={} dst={} delete_mode={:?} verify={}",
            plan.validated.canonical_src.display(),
            plan.validated.canonical_dst.display(),
            delete_mode,
            args.verify
        )),
    );

    let src_root = plan.validated.canonical_src.clone();
    let dst_root = plan.validated.canonical_dst.clone();

    // Ensure destination root itself exists
    if let Err(e) = std::fs::create_dir_all(to_extended_path(&dst_root)) {
        metrics.push_error("prepare", String::new(), format!("Cannot create destination root: {}", e));
        metrics.set_phase(ExecPhase::Complete);
        *metrics.finished_at.lock() = Some(metrics.started.elapsed());
        logger.flush();
        return ExecutionSummary {
            cancelled: false,
            audit_log_path: logger.path().map(PathBuf::from),
        };
    }

    // Clean up any stale .carve.*.tmp files from earlier interrupted runs
    for item in plan.items.iter().filter(|i| i.action == DiffAction::StaleTemp) {
        let abs = join_rel(&dst_root, &item.rel_path);
        if std::fs::remove_file(to_extended_path(&abs)).is_ok() {
            metrics.stale_temps_cleaned.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Optional --delete-order before
    let failed_dirs: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    if args.delete_order == DeleteOrder::Before && !metrics.cancel.load(Ordering::Relaxed) {
        metrics.set_phase(ExecPhase::DeletingBefore);
        run_delete_phase(
            &plan,
            &dst_root,
            delete_mode,
            &quarantine_stamp,
            &metrics,
            &logger,
            &failed_dirs,
        );
    }

    let copy_opts = CopyOptions {
        sector_size: plan.io_profile.sector_size,
        use_direct_io: plan.io_profile.use_direct_io,
        large_chunk_bytes: plan.io_profile.large_chunk_bytes,
        verify_hash: args.verify,
        run_id,
    };

    // Phase 0b: Resolve file <-> directory type conflicts BEFORE mkdir/copy so replacements succeed
    // (respects active delete_mode: Permanent / Quarantine / Recycle!)
    if !metrics.cancel.load(Ordering::Relaxed)
        && plan.items.iter().any(|i| i.is_type_conflict)
    {
        run_delete_subset(
            &plan,
            &dst_root,
            delete_mode,
            &quarantine_stamp,
            &metrics,
            &logger,
            &failed_dirs,
            true,
        );
    }

    // Phase 1a: Execute whole-directory moves FIRST (before mkdir creates those target dirs!)
    let mut succeeded_dir_moves = HashSet::new();
    if !plan.dir_moves.is_empty() && !metrics.cancel.load(Ordering::Relaxed) {
        metrics.set_phase(ExecPhase::Moving);
        succeeded_dir_moves = run_dir_moves(&plan.dir_moves, &dst_root, run_id, &metrics, &logger);
    }

    // Phase 1b: Create all remaining new destination directories top-down before worker fan-out
    if !metrics.cancel.load(Ordering::Relaxed) {
        metrics.set_phase(ExecPhase::Preparing);
        let mut new_dirs: Vec<&str> = plan
            .items
            .iter()
            .filter(|i| i.is_dir && i.action == DiffAction::CopyNew)
            .map(|i| i.rel_path.as_str())
            .collect();
        new_dirs.sort_by_key(|p| p.matches('/').count());

        for rel in new_dirs {
            if metrics.cancel.load(Ordering::Relaxed) {
                break;
            }
            if let Err(e) = ensure_no_symlink_under_dst(&dst_root, rel) {
                let msg = e.to_string();
                metrics.push_error("mkdir", rel.to_string(), msg.clone());
                logger.log("error", Some(rel), Some("mkdir"), None, Some(&msg));
                continue;
            }
            let abs = join_rel(&dst_root, rel);
            if let Err(e) = std::fs::create_dir_all(to_extended_path(&abs)) {
                let msg = format!("Failed to create directory: {}", e);
                metrics.push_error("mkdir", rel.to_string(), msg.clone());
                logger.log("error", Some(rel), Some("mkdir"), None, Some(&msg));
            }
        }
    }

    // Phase 1c: Execute remaining individual file moves (instant rename + cycle safe + copy fallback)
    if plan.moved_files > 0 && !metrics.cancel.load(Ordering::Relaxed) {
        metrics.set_phase(ExecPhase::Moving);
        run_file_moves(
            &plan,
            &succeeded_dir_moves,
            &src_root,
            &dst_root,
            copy_opts,
            &metrics,
            &logger,
            &failed_dirs,
        );
    }

    // Phase 2: Multi-lane Native IO Copy & Update
    if !metrics.cancel.load(Ordering::Relaxed) {
        metrics.set_phase(ExecPhase::Copying);
        run_copy_phase(
            &plan,
            &src_root,
            &dst_root,
            copy_opts,
            &metrics,
            &logger,
            &failed_dirs,
        );
    }

    // Phase 3 (Default): Delete orphans LAST — ONLY if not cancelled!
    if args.delete_order == DeleteOrder::After && !metrics.cancel.load(Ordering::Relaxed) {
        metrics.set_phase(ExecPhase::DeletingAfter);
        run_delete_phase(
            &plan,
            &dst_root,
            delete_mode,
            &quarantine_stamp,
            &metrics,
            &logger,
            &failed_dirs,
        );
    }

    let cancelled = metrics.cancel.load(Ordering::Relaxed);
    metrics.set_phase(if cancelled {
        ExecPhase::Cancelled
    } else {
        ExecPhase::Complete
    });
    *metrics.finished_at.lock() = Some(metrics.started.elapsed());

    // Persist updated ChangeTime baseline cache on completed (non-cancelled) mirror runs
    if !cancelled && !args.no_state {
        save_baseline_after_mirror(&plan, &args, &metrics);
    }

    logger.log(
        if cancelled { "cancelled" } else { "complete" },
        None,
        None,
        Some(metrics.bytes_copied.load(Ordering::Relaxed)),
        Some(&format!(
            "copied={} updated={} deleted={} errors={}",
            metrics.files_copied_new.load(Ordering::Relaxed),
            metrics.files_updated.load(Ordering::Relaxed),
            metrics.files_deleted.load(Ordering::Relaxed),
            metrics.error_count()
        )),
    );
    logger.flush();

    ExecutionSummary {
        cancelled,
        audit_log_path: logger.path().map(PathBuf::from),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_copy_phase(
    plan: &MirrorPlan,
    src_root: &PathBuf,
    dst_root: &PathBuf,
    opts: CopyOptions,
    metrics: &Arc<LiveMetrics>,
    logger: &Arc<AuditLogger>,
    failed_dirs: &Arc<Mutex<HashSet<String>>>,
) {
    let mut small_jobs: Vec<DiffItem> = Vec::new();
    let mut med_jobs: Vec<DiffItem> = Vec::new();
    let mut large_jobs: Vec<DiffItem> = Vec::new();

    for item in &plan.items {
        if item.is_dir {
            continue;
        }
        if matches!(
            item.action,
            DiffAction::CopyNew | DiffAction::UpdateNewer | DiffAction::UpdateDestNewer
        ) {
            if item.src_size < SMALL_FILE_THRESHOLD {
                small_jobs.push(item.clone());
            } else if item.src_size >= LARGE_FILE_THRESHOLD {
                large_jobs.push(item.clone());
            } else {
                med_jobs.push(item.clone());
            }
        }
    }

    // Sort small/med jobs by path for directory locality; sort large jobs largest-first so tail doesn't stall
    small_jobs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    med_jobs.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    large_jobs.sort_by(|a, b| b.src_size.cmp(&a.src_size));

    let mut handles = Vec::new();

    // Small-IO Lane
    if !small_jobs.is_empty() {
        let (tx, rx) = bounded::<DiffItem>(512);
        let workers = plan.io_profile.small_workers.min(small_jobs.len()).max(1);
        for _ in 0..workers {
            let rx = rx.clone();
            let src_r = src_root.clone();
            let dst_r = dst_root.clone();
            let m = metrics.clone();
            let l = logger.clone();
            let fdirs = failed_dirs.clone();
            handles.push(std::thread::spawn(move || {
                while let Ok(job) = rx.recv() {
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    m.wait_if_paused();
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    *m.active_small.lock() = Some(ActiveTransfer {
                        slot_id: 0,
                        lane: IoLane::Small,
                        rel_path: job.rel_path.clone(),
                        bytes_done: 0,
                        bytes_total: job.src_size,
                        direct_io: false,
                        started: Instant::now(),
                    });
                    execute_single_copy(&job, IoLane::Small, None, &src_r, &dst_r, opts, &m, &l, &fdirs);
                }
                *m.active_small.lock() = None;
            }));
        }
        handles.push(std::thread::spawn(move || {
            for j in small_jobs {
                if tx.send(j).is_err() {
                    break;
                }
            }
        }));
    }

    // Med-IO Lane
    if !med_jobs.is_empty() {
        let (tx, rx) = bounded::<DiffItem>(128);
        let workers = plan.io_profile.med_workers.min(med_jobs.len()).max(1);
        for _ in 0..workers {
            let rx = rx.clone();
            let src_r = src_root.clone();
            let dst_r = dst_root.clone();
            let m = metrics.clone();
            let l = logger.clone();
            let fdirs = failed_dirs.clone();
            handles.push(std::thread::spawn(move || {
                while let Ok(job) = rx.recv() {
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    m.wait_if_paused();
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    *m.active_med.lock() = Some(ActiveTransfer {
                        slot_id: 0,
                        lane: IoLane::Medium,
                        rel_path: job.rel_path.clone(),
                        bytes_done: 0,
                        bytes_total: job.src_size,
                        direct_io: false,
                        started: Instant::now(),
                    });
                    execute_single_copy(&job, IoLane::Medium, None, &src_r, &dst_r, opts, &m, &l, &fdirs);
                }
                *m.active_med.lock() = None;
            }));
        }
        handles.push(std::thread::spawn(move || {
            for j in med_jobs {
                if tx.send(j).is_err() {
                    break;
                }
            }
        }));
    }

    // Large-IO Lane (Direct IO with per-slot live progress tracking!)
    if !large_jobs.is_empty() {
        let (tx, rx) = bounded::<DiffItem>(64);
        let workers = plan.io_profile.large_workers.min(large_jobs.len()).max(1);
        for slot_idx in 0..workers {
            let rx = rx.clone();
            let src_r = src_root.clone();
            let dst_r = dst_root.clone();
            let m = metrics.clone();
            let l = logger.clone();
            let fdirs = failed_dirs.clone();
            handles.push(std::thread::spawn(move || {
                while let Ok(job) = rx.recv() {
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    m.wait_if_paused();
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    {
                        let mut slots = m.active_large.lock();
                        if slot_idx < slots.len() {
                            slots[slot_idx] = Some(ActiveTransfer {
                                slot_id: slot_idx,
                                lane: IoLane::Large,
                                rel_path: job.rel_path.clone(),
                                bytes_done: 0,
                                bytes_total: job.src_size,
                                direct_io: opts.use_direct_io,
                                started: Instant::now(),
                            });
                        }
                    }
                    execute_single_copy(
                        &job,
                        IoLane::Large,
                        Some(slot_idx),
                        &src_r,
                        &dst_r,
                        opts,
                        &m,
                        &l,
                        &fdirs,
                    );
                    {
                        let mut slots = m.active_large.lock();
                        if slot_idx < slots.len() {
                            slots[slot_idx] = None;
                        }
                    }
                }
            }));
        }
        handles.push(std::thread::spawn(move || {
            for j in large_jobs {
                if tx.send(j).is_err() {
                    break;
                }
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_single_copy(
    job: &DiffItem,
    lane: IoLane,
    large_slot: Option<usize>,
    src_root: &PathBuf,
    dst_root: &PathBuf,
    opts: CopyOptions,
    metrics: &LiveMetrics,
    logger: &AuditLogger,
    failed_dirs: &Mutex<HashSet<String>>,
) {
    let src_abs = join_rel(src_root, &job.rel_path);
    let dst_abs = join_rel(dst_root, &job.rel_path);

    if let Err(e) = ensure_no_symlink_under_dst(dst_root, &job.rel_path) {
        let msg = e.to_string();
        metrics.push_error("copy", job.rel_path.clone(), msg.clone());
        logger.log("error", Some(&job.rel_path), Some(lane.label()), None, Some(&msg));
        mark_ancestors_failed(&job.rel_path, failed_dirs);
        return;
    }

    let res = copy_file_atomic_with_retry(
        &src_abs,
        &dst_abs,
        job.src_size,
        job.src_mtime,
        job.src_readonly,
        opts,
        metrics,
        &metrics.cancel,
        |chunk_bytes| {
            metrics.bytes_copied.fetch_add(chunk_bytes, Ordering::Relaxed);
            if let Some(slot_idx) = large_slot {
                let mut slots = metrics.active_large.lock();
                if let Some(Some(slot)) = slots.get_mut(slot_idx) {
                    slot.bytes_done = slot.bytes_done.saturating_add(chunk_bytes);
                }
            } else if lane == IoLane::Medium {
                if let Some(slot) = metrics.active_med.lock().as_mut() {
                    slot.bytes_done = slot.bytes_done.saturating_add(chunk_bytes);
                }
            }
        },
    );

    match res {
        Ok(outcome) => {
            match job.action {
                DiffAction::CopyNew => {
                    metrics.files_copied_new.fetch_add(1, Ordering::Relaxed);
                }
                DiffAction::UpdateNewer | DiffAction::UpdateDestNewer => {
                    metrics.files_updated.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            match lane {
                IoLane::Small => {
                    metrics.small_files_done.fetch_add(1, Ordering::Relaxed);
                    metrics
                        .small_bytes_done
                        .fetch_add(outcome.bytes_written, Ordering::Relaxed);
                }
                IoLane::Medium => {
                    metrics.med_files_done.fetch_add(1, Ordering::Relaxed);
                    metrics
                        .med_bytes_done
                        .fetch_add(outcome.bytes_written, Ordering::Relaxed);
                }
                IoLane::Large => {
                    metrics.large_files_done.fetch_add(1, Ordering::Relaxed);
                    metrics
                        .large_bytes_done
                        .fetch_add(outcome.bytes_written, Ordering::Relaxed);
                    metrics.push_feed(format!(
                        "Copied {} ({}{})",
                        job.rel_path,
                        crate::util::format_bytes(outcome.bytes_written),
                        if outcome.used_direct_io { ", DirectIO" } else { "" }
                    ));
                }
                _ => {}
            }
            logger.log(
                if job.action == DiffAction::CopyNew {
                    "copy"
                } else {
                    "update"
                },
                Some(&job.rel_path),
                Some(lane.label()),
                Some(outcome.bytes_written),
                if outcome.used_direct_io {
                    Some("direct_io")
                } else {
                    None
                },
            );
        }
        Err(e) => {
            if metrics.cancel.load(Ordering::Relaxed) && e.kind() == std::io::ErrorKind::Interrupted
            {
                return;
            }
            let msg = e.to_string();
            metrics.push_error("copy", job.rel_path.clone(), msg.clone());
            logger.log("error", Some(&job.rel_path), Some(lane.label()), None, Some(&msg));
            mark_ancestors_failed(&job.rel_path, failed_dirs);
        }
    }
}

fn run_delete_phase(
    plan: &MirrorPlan,
    dst_root: &PathBuf,
    mode: DeleteMode,
    quarantine_stamp: &str,
    metrics: &Arc<LiveMetrics>,
    logger: &Arc<AuditLogger>,
    failed_dirs: &Arc<Mutex<HashSet<String>>>,
) {
    run_delete_subset(
        plan,
        dst_root,
        mode,
        quarantine_stamp,
        metrics,
        logger,
        failed_dirs,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn run_delete_subset(
    plan: &MirrorPlan,
    dst_root: &PathBuf,
    mode: DeleteMode,
    quarantine_stamp: &str,
    metrics: &Arc<LiveMetrics>,
    logger: &Arc<AuditLogger>,
    failed_dirs: &Arc<Mutex<HashSet<String>>>,
    only_type_conflicts: bool,
) {
    let del_files: Vec<DiffItem> = plan
        .items
        .iter()
        .filter(|i| {
            !i.is_dir
                && i.action == DiffAction::DeleteFile
                && i.is_type_conflict == only_type_conflicts
        })
        .cloned()
        .collect();

    let mut del_dirs: Vec<DiffItem> = plan
        .items
        .iter()
        .filter(|i| {
            i.is_dir
                && i.action == DiffAction::DeleteDir
                && i.is_type_conflict == only_type_conflicts
        })
        .cloned()
        .collect();

    // 1. Delete leaf files in parallel
    if !del_files.is_empty() {
        let workers = plan.io_profile.small_workers.min(8).min(del_files.len()).max(1);
        let (tx, rx) = bounded::<DiffItem>(256);
        let mut handles = Vec::with_capacity(workers + 1);

        for _ in 0..workers {
            let rx = rx.clone();
            let dst_r = dst_root.clone();
            let m = metrics.clone();
            let l = logger.clone();
            let fdirs = failed_dirs.clone();
            let stamp = quarantine_stamp.to_string();
            handles.push(std::thread::spawn(move || {
                while let Ok(job) = rx.recv() {
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    m.wait_if_paused();
                    if m.cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    *m.active_delete.lock() = Some(job.rel_path.clone());
                    let abs = join_rel(&dst_r, &job.rel_path);
                    match delete_file_safe(&dst_r, &abs, &job.rel_path, mode, &stamp) {
                        Ok(()) => {
                            m.files_deleted.fetch_add(1, Ordering::Relaxed);
                            m.bytes_deleted.fetch_add(job.dst_size, Ordering::Relaxed);
                            l.log(
                                "delete_file",
                                Some(&job.rel_path),
                                Some("DEL"),
                                Some(job.dst_size),
                                Some(mode.label()),
                            );
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            m.push_error("delete", job.rel_path.clone(), msg.clone());
                            l.log("error", Some(&job.rel_path), Some("DEL"), None, Some(&msg));
                            mark_ancestors_failed(&job.rel_path, &fdirs);
                        }
                    }
                }
            }));
        }

        handles.push(std::thread::spawn(move || {
            for j in del_files {
                if tx.send(j).is_err() {
                    break;
                }
            }
        }));

        for h in handles {
            let _ = h.join();
        }
    }

    // 2. Remove empty directories strictly bottom-up (deepest first!)
    //    NEVER remove a directory if any child deletion failed inside it.
    del_dirs.sort_by(|a, b| {
        b.rel_path
            .matches('/')
            .count()
            .cmp(&a.rel_path.matches('/').count())
            .then_with(|| b.rel_path.len().cmp(&a.rel_path.len()))
    });

    for dir in del_dirs {
        if metrics.cancel.load(Ordering::Relaxed) {
            break;
        }
        metrics.wait_if_paused();
        if failed_dirs.lock().contains(&dir.rel_path) {
            continue;
        }
        *metrics.active_delete.lock() = Some(format!("{}/", dir.rel_path));
        let abs = join_rel(dst_root, &dir.rel_path);
        match delete_empty_dir_safe(dst_root, &abs, &dir.rel_path, mode, quarantine_stamp) {
            Ok(()) => {
                metrics.dirs_deleted.fetch_add(1, Ordering::Relaxed);
                logger.log("delete_dir", Some(&dir.rel_path), Some("DEL"), None, Some(mode.label()));
            }
            Err(e) => {
                let msg = e.to_string();
                metrics.push_error("rmdir", dir.rel_path.clone(), msg.clone());
                logger.log("error", Some(&dir.rel_path), Some("DEL"), None, Some(&msg));
            }
        }
    }

    *metrics.active_delete.lock() = None;
}

fn save_baseline_after_mirror(plan: &MirrorPlan, args: &CliArgs, metrics: &LiveMetrics) {
    let failed_paths: HashSet<String> = metrics
        .errors
        .lock()
        .iter()
        .map(|e| e.rel_path.clone())
        .collect();

    let mut cache = BaselineCache::new(
        &plan.validated.canonical_src,
        &plan.validated.canonical_dst,
    );

    for it in &plan.items {
        if it.is_dir || failed_paths.contains(&it.rel_path) {
            continue;
        }
        if matches!(
            it.action,
            DiffAction::Unchanged
                | DiffAction::CopyNew
                | DiffAction::UpdateNewer
                | DiffAction::UpdateDestNewer
                | DiffAction::MoveFile
        ) {
            if let Some(ct) = it.src_change_time {
                let mtime_ns = it
                    .src_mtime
                    .map(|t| system_time_to_nanos(t).clamp(i64::MIN as i128, i64::MAX as i128) as i64)
                    .unwrap_or(0);
                cache.entries.insert(
                    it.rel_path.clone(),
                    BaselineEntry {
                        size: it.src_size,
                        mtime_ns,
                        src_change_time: ct,
                    },
                );
            }
        }
    }

    let _ = cache.save(
        &plan.validated.canonical_src,
        &plan.validated.canonical_dst,
        args.state_dir_override.as_deref(),
    );
}

fn mark_ancestors_failed(rel_path: &str, failed_dirs: &Mutex<HashSet<String>>) {
    let mut guard = failed_dirs.lock();
    let mut cur = rel_path;
    while let Some(idx) = cur.rfind('/') {
        cur = &cur[..idx];
        guard.insert(cur.to_string());
    }
}
