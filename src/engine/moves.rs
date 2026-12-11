use crate::audit::AuditLogger;
use crate::engine::io_native::{
    copy_file_atomic_with_retry, ensure_no_symlink_under_dst, set_readonly, CopyOptions,
};
use crate::engine::metrics::LiveMetrics;
use crate::scan::{join_rel, DiffAction, DiffItem, DirMoveOp, MirrorPlan};
use crate::util::to_extended_path;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static MOVE_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_move_path(dst_root: &Path, anchor: &Path, run_id: u32) -> PathBuf {
    let seq = MOVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let parent = anchor.parent().unwrap_or(dst_root);
    parent.join(format!(".carve.move.{:x}.{}.tmp", run_id, seq))
}

#[cfg(windows)]
pub fn rename_no_overwrite(src: &Path, dst: &Path) -> io::Result<()> {
    use crate::util::to_wide_null;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

    let src_w = to_wide_null(src);
    let dst_w = to_wide_null(dst);
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn rename_no_overwrite(src: &Path, dst: &Path) -> io::Result<()> {
    std::fs::rename(src, dst)
}

/// Execute pure whole-directory moves (instant O(1) rename) with cycle breaking (`A <-> B`).
/// Returns the set of `to_rel` directory prefixes whose directory-level move succeeded.
pub fn run_dir_moves(
    dir_moves: &[DirMoveOp],
    dst_root: &Path,
    run_id: u32,
    metrics: &LiveMetrics,
    logger: &AuditLogger,
) -> HashSet<String> {
    let mut succeeded = HashSet::new();
    if dir_moves.is_empty() {
        return succeeded;
    }

    // Detect swap cycles or overlapping targets (where a target is also a source of another dir move)
    let from_keys: HashSet<String> = dir_moves.iter().map(|d| d.from_rel.to_lowercase()).collect();
    let mut staged: Vec<(&DirMoveOp, PathBuf)> = Vec::new();
    let mut direct: Vec<&DirMoveOp> = Vec::new();

    for op in dir_moves {
        if from_keys.contains(&op.to_rel.to_lowercase()) || join_rel(dst_root, &op.to_rel).exists() {
            let from_abs = join_rel(dst_root, &op.from_rel);
            let tmp = temp_move_path(dst_root, &from_abs, run_id);
            staged.push((op, tmp));
        } else {
            direct.push(op);
        }
    }

    // Step A: Stage colliding sources into unique temp names first
    let mut ready_from_stage: Vec<(&DirMoveOp, PathBuf)> = Vec::new();
    for (op, tmp) in staged {
        if metrics.cancel.load(Ordering::Relaxed) {
            break;
        }
        metrics.wait_if_paused();
        let from_abs = join_rel(dst_root, &op.from_rel);
        if rename_no_overwrite(&from_abs, &tmp).is_ok() {
            ready_from_stage.push((op, tmp));
        }
    }

    // Step B: Move staged dirs to final targets
    for (op, tmp) in ready_from_stage {
        let to_abs = join_rel(dst_root, &op.to_rel);
        if let Some(p) = to_abs.parent() {
            let _ = std::fs::create_dir_all(to_extended_path(p));
        }
        *metrics.active_move.lock() = Some(format!("{}/ → {}/", op.from_rel, op.to_rel));
        match rename_no_overwrite(&tmp, &to_abs) {
            Ok(()) => {
                succeeded.insert(op.to_rel.clone());
                metrics.dirs_moved.fetch_add(1, Ordering::Relaxed);
                metrics.files_moved.fetch_add(op.moved_files, Ordering::Relaxed);
                metrics.bytes_moved.fetch_add(op.moved_bytes, Ordering::Relaxed);
                metrics.push_feed(format!(
                    "Moved dir {}/ → {}/ ({} files, instant)",
                    op.from_rel, op.to_rel, op.moved_files
                ));
                logger.log(
                    "move_dir",
                    Some(&op.to_rel),
                    Some("MOVE"),
                    Some(op.moved_bytes),
                    Some(&format!("from={}", op.from_rel)),
                );
            }
            Err(_) => {
                // Restore original directory name cleanly so fallback can copy from SRC
                let _ = rename_no_overwrite(&tmp, &join_rel(dst_root, &op.from_rel));
            }
        }
    }

    // Step C: Execute non-colliding directory renames directly
    for op in direct {
        if metrics.cancel.load(Ordering::Relaxed) {
            break;
        }
        metrics.wait_if_paused();
        if ensure_no_symlink_under_dst(dst_root, &op.to_rel).is_err()
            || ensure_no_symlink_under_dst(dst_root, &op.from_rel).is_err()
        {
            continue;
        }
        let from_abs = join_rel(dst_root, &op.from_rel);
        let to_abs = join_rel(dst_root, &op.to_rel);
        if let Some(p) = to_abs.parent() {
            let _ = std::fs::create_dir_all(to_extended_path(p));
        }
        *metrics.active_move.lock() = Some(format!("{}/ → {}/", op.from_rel, op.to_rel));
        if rename_no_overwrite(&from_abs, &to_abs).is_ok() {
            succeeded.insert(op.to_rel.clone());
            metrics.dirs_moved.fetch_add(1, Ordering::Relaxed);
            metrics.files_moved.fetch_add(op.moved_files, Ordering::Relaxed);
            metrics.bytes_moved.fetch_add(op.moved_bytes, Ordering::Relaxed);
            metrics.push_feed(format!(
                "Moved dir {}/ → {}/ ({} files, instant)",
                op.from_rel, op.to_rel, op.moved_files
            ));
            logger.log(
                "move_dir",
                Some(&op.to_rel),
                Some("MOVE"),
                Some(op.moved_bytes),
                Some(&format!("from={}", op.from_rel)),
            );
        }
    }

    *metrics.active_move.lock() = None;
    succeeded
}

/// Execute individual file moves (for files not already moved by a succeeded `DirMoveOp`).
/// Breaks swap cycles (`A <-> B`) automatically via temp staging, and falls back to safe atomic
/// copy from `SRC` if any OS rename fails (zero data loss!).
#[allow(clippy::too_many_arguments)]
pub fn run_file_moves(
    plan: &MirrorPlan,
    succeeded_dir_moves: &HashSet<String>,
    src_root: &Path,
    dst_root: &Path,
    opts: CopyOptions,
    metrics: &LiveMetrics,
    logger: &AuditLogger,
    failed_dirs: &Mutex<HashSet<String>>,
) {
    let pending: Vec<&DiffItem> = plan
        .items
        .iter()
        .filter(|it| {
            if it.is_dir || it.action != DiffAction::MoveFile {
                return false;
            }
            if it.covered_by_dir_move {
                // Skip only if its parent DirMove actually succeeded!
                let already_moved = succeeded_dir_moves
                    .iter()
                    .any(|new_d| it.rel_path.starts_with(&format!("{}/", new_d)));
                if already_moved {
                    return false;
                }
            }
            true
        })
        .collect();

    if pending.is_empty() {
        return;
    }

    // Identify cycle/collision moves where `to_rel` is also a pending `from_rel`
    let pending_froms: HashSet<String> = pending
        .iter()
        .filter_map(|it| it.moved_from.as_ref().map(|s| s.to_lowercase()))
        .collect();

    let mut staged: Vec<(&DiffItem, PathBuf)> = Vec::new();
    let mut direct: Vec<&DiffItem> = Vec::new();

    for it in pending {
        if pending_froms.contains(&it.rel_path.to_lowercase()) {
            if let Some(from_rel) = &it.moved_from {
                let from_abs = join_rel(dst_root, from_rel);
                let tmp = temp_move_path(dst_root, &from_abs, opts.run_id);
                staged.push((it, tmp));
            }
        } else {
            direct.push(it);
        }
    }

    // Stage cycle participants first
    let mut ready_staged: Vec<(&DiffItem, PathBuf)> = Vec::new();
    let mut fallback_items: Vec<&DiffItem> = Vec::new();

    for (it, tmp) in staged {
        if metrics.cancel.load(Ordering::Relaxed) {
            break;
        }
        metrics.wait_if_paused();
        let Some(from_rel) = &it.moved_from else {
            continue;
        };
        if ensure_no_symlink_under_dst(dst_root, &it.rel_path).is_err()
            || ensure_no_symlink_under_dst(dst_root, from_rel).is_err()
        {
            metrics.push_error(
                "move",
                it.rel_path.clone(),
                "Refusing to move through symlink/junction inside destination".to_string(),
            );
            continue;
        }
        let from_abs = join_rel(dst_root, from_rel);
        set_readonly(&from_abs, false);
        if rename_no_overwrite(&from_abs, &tmp).is_ok() {
            ready_staged.push((it, tmp));
        } else {
            fallback_items.push(it);
        }
    }

    // Promote staged cycle participants to final paths
    for (it, tmp) in ready_staged {
        let to_abs = join_rel(dst_root, &it.rel_path);
        if let Some(p) = to_abs.parent() {
            let _ = std::fs::create_dir_all(to_extended_path(p));
        }
        *metrics.active_move.lock() = Some(it.rel_path.clone());
        match rename_no_overwrite(&tmp, &to_abs) {
            Ok(()) => {
                if it.src_readonly {
                    set_readonly(&to_abs, true);
                }
                metrics.files_moved.fetch_add(1, Ordering::Relaxed);
                metrics.bytes_moved.fetch_add(it.src_size, Ordering::Relaxed);
                logger.log(
                    "move_file",
                    Some(&it.rel_path),
                    Some("MOVE"),
                    Some(it.src_size),
                    it.moved_from.as_deref(),
                );
            }
            Err(_) => {
                if let Some(from_rel) = &it.moved_from {
                    let _ = rename_no_overwrite(&tmp, &join_rel(dst_root, from_rel));
                }
                fallback_items.push(it);
            }
        }
    }

    // Direct non-colliding file moves
    for it in direct {
        if metrics.cancel.load(Ordering::Relaxed) {
            break;
        }
        metrics.wait_if_paused();
        let Some(from_rel) = &it.moved_from else {
            continue;
        };
        if ensure_no_symlink_under_dst(dst_root, &it.rel_path).is_err()
            || ensure_no_symlink_under_dst(dst_root, from_rel).is_err()
        {
            metrics.push_error(
                "move",
                it.rel_path.clone(),
                "Refusing to move through symlink/junction inside destination".to_string(),
            );
            continue;
        }
        let from_abs = join_rel(dst_root, from_rel);
        let to_abs = join_rel(dst_root, &it.rel_path);
        if let Some(p) = to_abs.parent() {
            let _ = std::fs::create_dir_all(to_extended_path(p));
        }
        *metrics.active_move.lock() = Some(format!("{} → {}", from_rel, it.rel_path));
        set_readonly(&from_abs, false);
        match rename_no_overwrite(&from_abs, &to_abs) {
            Ok(()) => {
                if it.src_readonly {
                    set_readonly(&to_abs, true);
                }
                metrics.files_moved.fetch_add(1, Ordering::Relaxed);
                metrics.bytes_moved.fetch_add(it.src_size, Ordering::Relaxed);
                logger.log(
                    "move_file",
                    Some(&it.rel_path),
                    Some("MOVE"),
                    Some(it.src_size),
                    Some(from_rel),
                );
            }
            Err(_) => {
                fallback_items.push(it);
            }
        }
    }

    // Zero-data-loss fallback: copy from SRC atomically if any rename failed
    for it in fallback_items {
        if metrics.cancel.load(Ordering::Relaxed) {
            break;
        }
        let src_abs = join_rel(src_root, &it.rel_path);
        let dst_abs = join_rel(dst_root, &it.rel_path);
        match copy_file_atomic_with_retry(
            &src_abs,
            &dst_abs,
            it.src_size,
            it.src_mtime,
            it.src_readonly,
            opts,
            metrics,
            &metrics.cancel,
            |n| {
                metrics.bytes_copied.fetch_add(n, Ordering::Relaxed);
            },
        ) {
            Ok(outcome) => {
                metrics.files_copied_new.fetch_add(1, Ordering::Relaxed);
                // Only remove the old path AFTER the fallback copy succeeded!
                if let Some(from_rel) = &it.moved_from {
                    let old_abs = join_rel(dst_root, from_rel);
                    if to_extended_path(&old_abs).exists() {
                        set_readonly(&old_abs, false);
                        let _ = std::fs::remove_file(to_extended_path(&old_abs));
                    }
                }
                logger.log(
                    "move_fallback_copy",
                    Some(&it.rel_path),
                    Some("COPY"),
                    Some(outcome.bytes_written),
                    it.moved_from.as_deref(),
                );
            }
            Err(e) => {
                let msg = format!("Move and fallback copy failed: {}", e);
                metrics.push_error("move", it.rel_path.clone(), msg.clone());
                logger.log("error", Some(&it.rel_path), Some("MOVE"), None, Some(&msg));
                let mut guard = failed_dirs.lock();
                if let Some(idx) = it.rel_path.rfind('/') {
                    guard.insert(it.rel_path[..idx].to_string());
                }
            }
        }
    }

    *metrics.active_move.lock() = None;
}
