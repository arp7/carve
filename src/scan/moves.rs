use crate::config::CompareMode;
use crate::scan::{hash_file_blake3, join_rel, DiffAction, DiffItem};
use crate::util::{system_time_to_nanos, to_extended_path};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const EDGE_HASH_FULL_LIMIT: u64 = 128 * 1024; // <= 128 KB: hash whole file
const EDGE_HEAD_LEN: usize = 32 * 1024;
const EDGE_MID_LEN: usize = 16 * 1024;
const EDGE_TAIL_LEN: usize = 16 * 1024;

#[derive(Debug, Clone)]
pub struct DirMoveOp {
    pub from_rel: String,
    pub to_rel: String,
    pub moved_files: u64,
    pub moved_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub struct MoveDetectionResult {
    pub dir_moves: Vec<DirMoveOp>,
    pub moved_files: u64,
    pub moved_bytes: u64,
}

/// Fast 64 KB edge fingerprint (`BLAKE3` of head 32 KB + middle 16 KB + tail 16 KB + file size),
/// or full-file `BLAKE3` for files <= 128 KB (or when `full_hash` is true).
pub fn file_fingerprint(path: &Path, size: u64, full_hash: bool) -> std::io::Result<blake3::Hash> {
    if full_hash || size <= EDGE_HASH_FULL_LIMIT {
        return hash_file_blake3(path);
    }

    let mut f = std::fs::File::open(to_extended_path(path))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut head = vec![0u8; EDGE_HEAD_LEN];
    f.read_exact(&mut head)?;
    hasher.update(&head);

    let mid_pos = (size / 2).saturating_sub((EDGE_MID_LEN / 2) as u64);
    f.seek(SeekFrom::Start(mid_pos))?;
    let mut mid = vec![0u8; EDGE_MID_LEN];
    f.read_exact(&mut mid)?;
    hasher.update(&mid);

    let tail_pos = size.saturating_sub(EDGE_TAIL_LEN as u64);
    f.seek(SeekFrom::Start(tail_pos))?;
    let mut tail = vec![0u8; EDGE_TAIL_LEN];
    f.read_exact(&mut tail)?;
    hasher.update(&tail);

    Ok(hasher.finalize())
}

/// Two-stage move & rename detector:
///   Stage 1: Index `DeleteFile` candidates by exact file size (and verify mtime within tolerance).
///   Stage 2: Confirm identity with a 64 KB `BLAKE3` edge hash (or full hash when `full_verify`).
///   Stage 3: Roll up pure directory renames (`old_dir -> new_dir`) so the engine can execute a
///            single O(1) OS directory rename instead of moving individual files.
pub fn detect_moves(
    items: &mut Vec<DiffItem>,
    src_root: &Path,
    dst_root: &Path,
    tolerance_ns: i128,
    compare_mode: CompareMode,
    full_verify: bool,
) -> MoveDetectionResult {
    // Fast exit: zero overhead if there aren't both DeleteFile and CopyNew items
    let has_del = items.iter().any(|i| !i.is_dir && i.action == DiffAction::DeleteFile);
    let has_new = items.iter().any(|i| !i.is_dir && i.action == DiffAction::CopyNew);
    if !has_del || !has_new {
        return MoveDetectionResult::default();
    }

    // Snapshot original DeleteFile counts per DeleteDir BEFORE removing matched deletes
    let delete_dir_set: HashSet<String> = items
        .iter()
        .filter(|i| i.is_dir && i.action == DiffAction::DeleteDir)
        .map(|i| i.rel_path.clone())
        .collect();

    let copy_new_dir_set: HashSet<String> = items
        .iter()
        .filter(|i| i.is_dir && i.action == DiffAction::CopyNew)
        .map(|i| i.rel_path.clone())
        .collect();

    let mut orig_del_files_in_dir: HashMap<String, usize> = HashMap::new();
    for it in items.iter().filter(|i| !i.is_dir && i.action == DiffAction::DeleteFile) {
        for anc in ancestor_dirs(&it.rel_path) {
            if delete_dir_set.contains(&anc) {
                *orig_del_files_in_dir.entry(anc).or_insert(0) += 1;
            }
        }
    }

    // Stage 1: Index DeleteFile candidates by exact byte size (skip 0-byte empty files)
    let mut del_by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, it) in items.iter().enumerate() {
        if !it.is_dir && it.action == DiffAction::DeleteFile && it.dst_size > 0 {
            del_by_size.entry(it.dst_size).or_default().push(idx);
        }
    }

    if del_by_size.is_empty() {
        return MoveDetectionResult::default();
    }

    let require_mtime = compare_mode == CompareMode::Meta;
    let use_full_hash = full_verify || compare_mode == CompareMode::Checksum;

    let mut consumed_del: HashSet<usize> = HashSet::new();
    let mut dst_hash_cache: HashMap<usize, Option<blake3::Hash>> = HashMap::new();
    let mut matched_pairs: Vec<(usize, usize)> = Vec::new(); // (copy_idx, del_idx)

    // Stage 2: Match each CopyNew file against unconsumed DeleteFile candidates
    for copy_idx in 0..items.len() {
        let (is_dir, action, src_size, src_mtime, src_rel) = {
            let it = &items[copy_idx];
            (
                it.is_dir,
                it.action.clone(),
                it.src_size,
                it.src_mtime,
                it.rel_path.clone(),
            )
        };
        if is_dir || action != DiffAction::CopyNew || src_size == 0 {
            continue;
        }

        let Some(cands) = del_by_size.get(&src_size) else {
            continue;
        };

        // Filter candidates by mtime (if Meta mode) and prefer exact same filename first
        let src_leaf = src_rel.rsplit('/').next().unwrap_or(&src_rel);
        let mut eligible: Vec<usize> = cands
            .iter()
            .copied()
            .filter(|&d_idx| {
                if consumed_del.contains(&d_idx) {
                    return false;
                }
                if !require_mtime {
                    return true;
                }
                match (src_mtime, items[d_idx].dst_mtime) {
                    (Some(sm), Some(dm)) => {
                        (system_time_to_nanos(sm) - system_time_to_nanos(dm)).abs() <= tolerance_ns
                    }
                    _ => false,
                }
            })
            .collect();

        if eligible.is_empty() {
            continue;
        }

        // Prioritize candidates with the same filename so folder renames match cleanly on the first hash check
        eligible.sort_by_key(|&d_idx| {
            let d_leaf = items[d_idx]
                .rel_path
                .rsplit('/')
                .next()
                .unwrap_or(&items[d_idx].rel_path);
            if d_leaf.eq_ignore_ascii_case(src_leaf) {
                0u8
            } else {
                1u8
            }
        });

        // Compute fast 64 KB edge fingerprint (or full BLAKE3) for source file
        let src_abs = join_rel(src_root, &src_rel);
        let Ok(src_fp) = file_fingerprint(&src_abs, src_size, use_full_hash) else {
            continue;
        };

        for d_idx in eligible {
            let d_fp = *dst_hash_cache.entry(d_idx).or_insert_with(|| {
                let d_abs = join_rel(dst_root, &items[d_idx].rel_path);
                file_fingerprint(&d_abs, items[d_idx].dst_size, use_full_hash).ok()
            });

            if d_fp == Some(src_fp) {
                consumed_del.insert(d_idx);
                matched_pairs.push((copy_idx, d_idx));
                break;
            }
        }
    }

    if matched_pairs.is_empty() {
        return MoveDetectionResult::default();
    }

    // Apply file moves to items
    let mut moved_files = 0u64;
    let mut moved_bytes = 0u64;
    let mut file_moves_list: Vec<(String, String, u64)> = Vec::with_capacity(matched_pairs.len());

    for &(copy_idx, del_idx) in &matched_pairs {
        let old_rel = items[del_idx].rel_path.clone();
        let old_mtime = items[del_idx].dst_mtime;
        let old_readonly = items[del_idx].dst_readonly;
        let sz = items[copy_idx].src_size;
        let new_rel = items[copy_idx].rel_path.clone();

        items[copy_idx].action = DiffAction::MoveFile;
        items[copy_idx].moved_from = Some(old_rel.clone());
        items[copy_idx].dst_size = sz;
        items[copy_idx].dst_mtime = old_mtime;
        items[copy_idx].dst_readonly = old_readonly;
        items[copy_idx].detail = Some(format!("Moved from {}", old_rel));

        moved_files += 1;
        moved_bytes += sz;
        file_moves_list.push((old_rel, new_rel, sz));
    }

    // Remove the consumed DeleteFile entries (they are moved, not deleted!)
    let mut keep_idx = 0usize;
    items.retain(|_| {
        let keep = !consumed_del.contains(&keep_idx);
        keep_idx += 1;
        keep
    });

    // Stage 3: Detect pure whole-directory moves (top-most DeleteDir -> CopyNew dir)
    // A DeleteDir `old_dir` qualifies as a pure directory move to `new_dir` iff:
    //   1. `old_dir` is a top-most DeleteDir (its parent is not a DeleteDir).
    //   2. `old_dir` originally contained >= 1 file, and ZERO DeleteFiles remain under `old_dir/`.
    //   3. Every moved file originally under `old_dir/<subpath>` landed at `<new_dir>/<subpath>`
    //      with the exact same `<new_dir>` prefix!
    //   4. `<new_dir>` is a brand-new directory (`CopyNew`, does not exist in DST yet) and is not
    //      already claimed by another DirMove.
    let mut remaining_del_files_in_dir: HashMap<String, usize> = HashMap::new();
    for it in items.iter().filter(|i| !i.is_dir && i.action == DiffAction::DeleteFile) {
        for anc in ancestor_dirs(&it.rel_path) {
            if delete_dir_set.contains(&anc) {
                *remaining_del_files_in_dir.entry(anc).or_insert(0) += 1;
            }
        }
    }

    let mut top_delete_dirs: Vec<String> = delete_dir_set
        .iter()
        .filter(|d| {
            parent_dir(d)
                .map(|p| !delete_dir_set.contains(p))
                .unwrap_or(true)
        })
        .cloned()
        .collect();
    top_delete_dirs.sort();

    let mut claimed_new_dirs: HashSet<String> = HashSet::new();
    let mut dir_moves: Vec<DirMoveOp> = Vec::new();
    let mut covered_old_dir_prefixes: Vec<String> = Vec::new();
    let mut covered_new_dir_prefixes: Vec<(String, String)> = Vec::new(); // (old_dir, new_dir)

    for old_dir in top_delete_dirs {
        let orig_count = *orig_del_files_in_dir.get(&old_dir).unwrap_or(&0);
        if orig_count == 0 {
            continue;
        }
        if *remaining_del_files_in_dir.get(&old_dir).unwrap_or(&0) > 0 {
            continue;
        }

        let old_prefix = format!("{}/", old_dir);
        let mut inferred_new_dir: Option<String> = None;
        let mut consistent = true;
        let mut cnt = 0u64;
        let mut bytes = 0u64;

        for (old_rel, new_rel, sz) in &file_moves_list {
            let Some(subpath) = old_rel.strip_prefix(&old_prefix) else {
                continue;
            };
            let suffix = format!("/{}", subpath);
            let Some(cand_new_dir) = new_rel.strip_suffix(&suffix) else {
                consistent = false;
                break;
            };
            if cand_new_dir.is_empty() {
                consistent = false;
                break;
            }
            match &inferred_new_dir {
                None => inferred_new_dir = Some(cand_new_dir.to_string()),
                Some(prev) if prev != cand_new_dir => {
                    consistent = false;
                    break;
                }
                _ => {}
            }
            cnt += 1;
            bytes += *sz;
        }

        if !consistent || cnt as usize != orig_count {
            continue;
        }
        let Some(new_dir) = inferred_new_dir else {
            continue;
        };
        if !copy_new_dir_set.contains(&new_dir) || claimed_new_dirs.contains(&new_dir) {
            continue;
        }

        // Verify no leftover empty subdirs inside old_dir that don't exist in new_dir
        // (If old_dir had an extra empty subdir not in SRC, moving old_dir would bring it along;
        //  skip pure dir rename in that rare case and let individual file moves + rmdir handle it!)
        let extra_empty_old_sub = delete_dir_set.iter().any(|sub| {
            if let Some(rel_sub) = sub.strip_prefix(&old_prefix) {
                let target_sub = format!("{}/{}", new_dir, rel_sub);
                !copy_new_dir_set.contains(&target_sub)
            } else {
                false
            }
        });
        if extra_empty_old_sub {
            continue;
        }

        claimed_new_dirs.insert(new_dir.clone());
        covered_old_dir_prefixes.push(old_dir.clone());
        covered_new_dir_prefixes.push((old_dir.clone(), new_dir.clone()));
        dir_moves.push(DirMoveOp {
            from_rel: old_dir,
            to_rel: new_dir,
            moved_files: cnt,
            moved_bytes: bytes,
        });
    }

    // Update items for pure directory moves:
    // - Remove covered DeleteDir items (old_dir and its subdirs move intact!)
    // - Convert `new_dir` (and matching moved subdirs) from CopyNew -> MoveDir so Phase 1 does NOT
    //   pre-create `new_dir` before MoveFileExW renames `old_dir -> new_dir`!
    // - Mark covered MoveFile items with `covered_by_dir_move = true` so Phase 1.5 skips redundant per-file renames.
    if !dir_moves.is_empty() {
        items.retain(|it| {
            if it.is_dir && it.action == DiffAction::DeleteDir {
                let covered = covered_old_dir_prefixes.iter().any(|old_d| {
                    it.rel_path == *old_d || it.rel_path.starts_with(&format!("{}/", old_d))
                });
                return !covered;
            }
            true
        });

        for it in items.iter_mut() {
            if it.is_dir && it.action == DiffAction::CopyNew {
                for (old_d, new_d) in &covered_new_dir_prefixes {
                    if it.rel_path == *new_d {
                        it.action = DiffAction::MoveDir;
                        it.moved_from = Some(old_d.clone());
                        it.detail = Some(format!("Directory moved from {}/", old_d));
                        break;
                    } else if let Some(sub) = it.rel_path.strip_prefix(&format!("{}/", new_d)) {
                        let old_sub = format!("{}/{}", old_d, sub);
                        if delete_dir_set.contains(&old_sub) {
                            it.action = DiffAction::MoveDir;
                            it.moved_from = Some(old_sub);
                            it.covered_by_dir_move = true;
                            break;
                        }
                    }
                }
            } else if !it.is_dir && it.action == DiffAction::MoveFile {
                if let Some(from) = &it.moved_from {
                    for (old_d, new_d) in &covered_new_dir_prefixes {
                        if let Some(sub) = from.strip_prefix(&format!("{}/", old_d)) {
                            if it.rel_path == format!("{}/{}", new_d, sub) {
                                it.covered_by_dir_move = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    MoveDetectionResult {
        dir_moves,
        moved_files,
        moved_bytes,
    }
}

fn parent_dir(rel: &str) -> Option<&str> {
    rel.rfind('/').map(|i| &rel[..i])
}

fn ancestor_dirs(rel: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = rel;
    while let Some(i) = cur.rfind('/') {
        cur = &cur[..i];
        out.push(cur.to_string());
    }
    out
}
