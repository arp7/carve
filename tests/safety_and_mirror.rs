use carve::config::{CliArgs, CompareMode, DeleteMode};
use carve::engine::execute_plan;
use carve::engine::metrics::LiveMetrics;
use carve::safety::{validate_paths, validate_windows_filename, ValidationError};
use carve::scan::{
    classify_win32_reparse_entry, hash_file_blake3, scan_and_plan, DiffAction, ReparseKind,
    ScanLiveCounters, QUARANTINE_DIR_NAME, WIN_ATTR_OFFLINE, WIN_ATTR_RECALL_ON_DATA_ACCESS,
    WIN_ATTR_REPARSE_POINT, WIN_REPARSE_TAG_MOUNT_POINT, WIN_REPARSE_TAG_SYMLINK,
};
use carve::tree::{DiffTree, FlatRow, ReviewTab};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

fn write_bytes(path: &Path, data: &[u8]) {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(path, data).unwrap();
}

fn plan_for(src: &Path, dst: &Path) -> carve::scan::MirrorPlan {
    let args = CliArgs::for_paths(src.to_path_buf(), dst.to_path_buf());
    let validated = validate_paths(&args).expect("paths should validate");
    scan_and_plan(
        validated,
        &args,
        Arc::new(ScanLiveCounters::default()),
        Arc::new(AtomicBool::new(false)),
    )
    .expect("scan should succeed")
}

// ============================================================================
// 1. SAFETY & PATH NESTING TESTS
// ============================================================================

#[test]
fn rejects_identical_source_and_dest() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("Photos");
    fs::create_dir_all(&dir).unwrap();

    let args = CliArgs::for_paths(dir.clone(), dir);
    let err = validate_paths(&args).unwrap_err();
    assert!(matches!(err, ValidationError::SameDirectory { .. }), "got {:?}", err);
}

#[test]
fn rejects_dest_inside_source_existing_and_missing() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("Master");
    let dst_existing = src.join("Sub").join("Backup");
    fs::create_dir_all(&dst_existing).unwrap();

    let args1 = CliArgs::for_paths(src.clone(), dst_existing);
    assert!(matches!(
        validate_paths(&args1),
        Err(ValidationError::DestinationInsideSource { .. })
    ));

    // Also when nested destination does NOT exist yet
    let dst_missing = src.join("FutureFolder").join("NestedBackup");
    let args2 = CliArgs::for_paths(src, dst_missing);
    assert!(matches!(
        validate_paths(&args2),
        Err(ValidationError::DestinationInsideSource { .. })
    ));
}

#[test]
fn rejects_source_inside_dest() {
    let tmp = TempDir::new().unwrap();
    let dst = tmp.path().join("BackupRoot");
    let src = dst.join("2026").join("Iceland");
    fs::create_dir_all(&src).unwrap();

    let args = CliArgs::for_paths(src, dst);
    assert!(matches!(
        validate_paths(&args),
        Err(ValidationError::SourceInsideDestination { .. })
    ));
}

#[cfg(windows)]
#[test]
fn rejects_dest_inside_source_via_ntfs_junction() {
    let tmp = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let src = tmp.path().join("MasterLibrary");
    let target_inside = src.join("_Staging").join("QuickBackup");
    fs::create_dir_all(&target_inside).unwrap();

    let disguised_dst = tmp.path().join("QuickBackupLink");
    let out = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            disguised_dst.to_str().unwrap(),
            target_inside.to_str().unwrap(),
        ])
        .output()
        .expect("mklink /J failed to run");
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("Access is denied") {
            eprintln!("Skipping junction creation test in restricted sandbox: {}", stderr.trim());
            return;
        }
        panic!("mklink /J failed: {}", stderr);
    }

    let args = CliArgs::for_paths(src, disguised_dst.clone());
    let err = validate_paths(&args).unwrap_err();
    assert!(
        matches!(err, ValidationError::DestinationInsideSource { .. }),
        "Expected DestinationInsideSource via junction, got {:?}",
        err
    );

    // Clean up junction cleanly
    let _ = fs::remove_dir(&disguised_dst);
}

#[test]
fn validates_windows_filename_portability() {
    assert!(validate_windows_filename("DSC01234.ARW").is_none());
    assert!(validate_windows_filename("CON").is_some());
    assert!(validate_windows_filename("nul.txt").is_some());
    assert!(validate_windows_filename("bad:name.jpg").is_some());
    assert!(validate_windows_filename("trailingdot.").is_some());
    assert!(validate_windows_filename("trailingspace ").is_some());
}

// ============================================================================
// 2. MAXIMALLY COLLAPSED FOLDER OVERVIEW TREE TESTS
// ============================================================================

#[test]
fn collapses_homogeneous_subtrees_and_compacts_single_child_chains() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // 1) All-new deep folder: 2026-Iceland/Day01/RAW/... + Day02/... -> collapses to 1 single row!
    for i in 0..10 {
        write_bytes(&src.join(format!("2026-Iceland/Day01/RAW/img_{}.arw", i)), b"rawdata");
        write_bytes(&src.join(format!("2026-Iceland/Day02/JPG/img_{}.jpg", i)), b"jpgdata");
    }

    // 2) Entirely deleted folder in DST: 2025-Old/A/B/... -> collapses to 1 single DEL DIR row!
    for i in 0..8 {
        write_bytes(&dst.join(format!("2025-Old/Print/Sub/old_{}.tif", i)), b"old-export-bytes");
    }

    // 3) Single-child chain with change only at deepest leaf: 2026-Kyoto/RAW/Selects/only.xmp
    write_bytes(&src.join("2026-Kyoto/RAW/Selects/only.xmp"), b"new-xmp");
    write_bytes(&dst.join("2026-Kyoto/RAW/Selects/orphan.xmp"), b"old-orphan");

    // 4) Unchanged folder: should be hidden by default
    let same_time = SystemTime::now() - Duration::from_secs(60);
    let s_same = src.join("2024-Archive/photo.jpg");
    let d_same = dst.join("2024-Archive/photo.jpg");
    write_bytes(&s_same, b"identical-content");
    write_bytes(&d_same, b"identical-content");
    fs::File::options().write(true).open(&s_same).unwrap().set_modified(same_time).unwrap();
    fs::File::options().write(true).open(&d_same).unwrap().set_modified(same_time).unwrap();

    let plan = plan_for(&src, &dst);
    let tree = DiffTree::from_plan(&plan);
    assert_eq!(tree.hidden_unchanged_dirs, 1);

    // Default collapsed overview: ONLY 3 rows total!
    let rows = tree.flatten(ReviewTab::Overview, &HashSet::new(), false, "", true);
    assert_eq!(rows.len(), 3, "Expected maximally collapsed 3 rows, got {:?}", rows);

    // Verify single-child path compaction
    let display_paths: Vec<String> = rows
        .iter()
        .filter_map(|r| match r {
            FlatRow::Dir { display_path, .. } => Some(display_path.clone()),
            _ => None,
        })
        .collect();
    assert!(display_paths.contains(&"2025-Old/".to_string()));
    assert!(display_paths.contains(&"2026-Iceland/".to_string()));
    assert!(display_paths.contains(&"2026-Kyoto/RAW/Selects/".to_string()));

    // Toggle show_unchanged -> 4 rows
    let rows_with_unch = tree.flatten(ReviewTab::Overview, &HashSet::new(), true, "", true);
    assert_eq!(rows_with_unch.len(), 4);

    // Deletions tab shows ONLY folders with deletions (2025-Old and 2026-Kyoto/RAW/Selects), sorted largest first
    let del_rows = tree.flatten(ReviewTab::Deletions, &HashSet::new(), false, "", true);
    assert_eq!(del_rows.len(), 2);
    if let FlatRow::Dir { display_path, delete_files, .. } = &del_rows[0] {
        assert_eq!(display_path, "2025-Old/");
        assert_eq!(*delete_files, 8);
    } else {
        panic!("Expected Dir row first in deletions tab");
    }
}

// ============================================================================
// 3. END-TO-END MIRROR, DIRECT IO LARGE FILE, QUARANTINE & SAFETY GUARDS
// ============================================================================

#[test]
fn mirrors_small_medium_and_large_direct_io_files_and_deletes_orphans() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // Small files (<256 KB)
    for i in 0..25 {
        write_bytes(&src.join(format!("Small/sidecar_{:02}.xmp", i)), format!("xmp-payload-{}", i).as_bytes());
    }

    // Medium file (512 KB)
    let med_data: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
    write_bytes(&src.join("Medium/preview.jpg"), &med_data);

    // Large file (>= 16 MB) with NON-sector-aligned trailing size (17 MB + 137 bytes) to stress Direct IO truncation!
    let large_len = 17 * 1024 * 1024 + 137;
    let mut large_data = vec![0u8; large_len];
    for (i, b) in large_data.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 8)) & 0xFF) as u8;
    }
    write_bytes(&src.join("Large/4k_clip.mp4"), &large_data);

    // Orphan files & nested folder in DST that MUST be deleted
    write_bytes(&dst.join("OrphanDir/Sub/stale.bin"), b"delete-me");
    write_bytes(&dst.join("Small/extra_orphan.xmp"), b"delete-me-too");

    // Stale staging temp file left behind from a prior crash
    write_bytes(&dst.join(".carve.deadbeef.1.tmp"), b"half-written-junk");

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.verify = true; // Exercise streaming BLAKE3 read-back verification too!
    let validated = validate_paths(&args).unwrap();
    let plan = Arc::new(
        scan_and_plan(
            validated,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );

    assert_eq!(plan.copy_new_files, 27);
    assert_eq!(plan.delete_files, 2);
    assert_eq!(plan.stale_temp_count, 1);

    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        plan.delete_files,
        plan.delete_bytes,
        plan.io_profile.large_workers,
    ));

    let summary = execute_plan(plan, args.clone(), DeleteMode::Permanent, metrics.clone());
    assert!(!summary.cancelled);
    assert_eq!(metrics.error_count(), 0, "errors: {:?}", metrics.errors.lock());

    // Byte-for-byte verification of large Direct IO file (including odd 137-byte tail!)
    let h_src = hash_file_blake3(&src.join("Large/4k_clip.mp4")).unwrap();
    let h_dst = hash_file_blake3(&dst.join("Large/4k_clip.mp4")).unwrap();
    assert_eq!(h_src, h_dst);
    assert_eq!(fs::metadata(dst.join("Large/4k_clip.mp4")).unwrap().len(), large_len as u64);

    // Verify orphans and stale temp were removed
    assert!(!dst.join("OrphanDir").exists());
    assert!(!dst.join("Small/extra_orphan.xmp").exists());
    assert!(!dst.join(".carve.deadbeef.1.tmp").exists());

    // Re-scan must report ZERO changes!
    let rescan = plan_for(&src, &dst);
    assert!(!rescan.has_any_changes(), "Expected 0 diffs after mirror");
}

#[test]
fn quarantine_mode_preserves_deleted_files_in_carve_trash() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    write_bytes(&src.join("keep.txt"), b"keep");
    write_bytes(&dst.join("Old/important_maybe.txt"), b"recoverable-data");

    let args = CliArgs::for_paths(src.clone(), dst.clone());
    let validated = validate_paths(&args).unwrap();
    let plan = Arc::new(
        scan_and_plan(
            validated,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );

    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        plan.delete_files,
        plan.delete_bytes,
        1,
    ));
    let summary = execute_plan(plan, args, DeleteMode::Quarantine, metrics.clone());
    assert!(!summary.cancelled);
    assert_eq!(metrics.error_count(), 0);

    // Original orphan path removed, but file exists intact inside .carve-trash/<stamp>/Old/important_maybe.txt!
    assert!(!dst.join("Old/important_maybe.txt").exists());
    let trash_root = dst.join(QUARANTINE_DIR_NAME);
    assert!(trash_root.exists());
    let stamp_dir = fs::read_dir(&trash_root).unwrap().next().unwrap().unwrap().path();
    assert_eq!(
        fs::read(stamp_dir.join("Old/important_maybe.txt")).unwrap(),
        b"recoverable-data"
    );

    // Re-scanning ignores .carve-trash and reports 0 diffs!
    let rescan = plan_for(&src, &dst);
    assert!(!rescan.has_any_changes());
}

#[test]
fn flags_dest_newer_regression_and_empty_source_danger() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // Case 1: Empty source vs populated destination -> empty_source_danger = true!
    write_bytes(&dst.join("precious.arw"), b"precious");
    let empty_plan = plan_for(&src, &dst);
    assert!(empty_plan.empty_source_danger);
    assert!(empty_plan.high_impact_delete);

    // Case 2: Destination file is newer than Source file -> UpdateDestNewer!
    let s_file = src.join("edit.drp");
    let d_file = dst.join("edit.drp");
    write_bytes(&s_file, b"older-source-version");
    write_bytes(&d_file, b"newer-destination-edit");
    let older = SystemTime::now() - Duration::from_secs(3600);
    let newer = SystemTime::now();
    fs::File::options().write(true).open(&s_file).unwrap().set_modified(older).unwrap();
    fs::File::options().write(true).open(&d_file).unwrap().set_modified(newer).unwrap();

    let mut args = CliArgs::for_paths(src, dst);
    args.compare = CompareMode::Meta;
    let validated = validate_paths(&args).unwrap();
    let plan = scan_and_plan(
        validated,
        &args,
        Arc::new(ScanLiveCounters::default()),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();

    assert_eq!(plan.dest_newer_files, 1);
    assert!(plan.high_impact_delete);
    assert!(plan
        .items
        .iter()
        .any(|i| i.rel_path == "edit.drp" && i.action == DiffAction::UpdateDestNewer));
}

#[test]
fn safe_cancel_skips_deletions_and_leaves_existing_files_intact() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    write_bytes(&src.join("new_file.txt"), b"hello-world");
    write_bytes(&dst.join("orphan_should_survive.txt"), b"do-not-delete-on-cancel");

    let args = CliArgs::for_paths(src, dst.clone());
    let validated = validate_paths(&args).unwrap();
    let plan = Arc::new(
        scan_and_plan(
            validated,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );

    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        plan.delete_files,
        plan.delete_bytes,
        1,
    ));
    // Trigger Safe Cancel before execution starts
    metrics.cancel.store(true, std::sync::atomic::Ordering::Relaxed);

    let summary = execute_plan(plan, args, DeleteMode::Permanent, metrics);
    assert!(summary.cancelled);
    // Crucial safety invariant: orphaned file MUST remain untouched when cancelled!
    assert_eq!(
        fs::read(dst.join("orphan_should_survive.txt")).unwrap(),
        b"do-not-delete-on-cancel"
    );
}

#[test]
fn atomic_update_overwrites_readonly_target_cleanly() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let s_file = src.join("catalog.dat");
    let d_file = dst.join("catalog.dat");
    write_bytes(&d_file, b"old-v1-data");
    // Make destination file read-only!
    let mut perms = fs::metadata(&d_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&d_file, perms).unwrap();

    write_bytes(&s_file, b"brand-new-v2-data-longer");

    let args = CliArgs::for_paths(src, dst.clone());
    let validated = validate_paths(&args).unwrap();
    let plan = Arc::new(
        scan_and_plan(
            validated,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );
    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        0,
        0,
        1,
    ));
    let summary = execute_plan(plan, args, DeleteMode::Permanent, metrics.clone());
    assert!(!summary.cancelled);
    assert_eq!(metrics.error_count(), 0);
    assert_eq!(fs::read(&d_file).unwrap(), b"brand-new-v2-data-longer");
}

// ============================================================================
// 4. MOVE / RENAME DETECTION & WINDOWS REPARSE-TAG HARDENING TESTS
// ============================================================================

fn set_mtime(path: &Path, t: SystemTime) {
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(t)
        .unwrap();
}

#[test]
fn detects_and_executes_pure_whole_directory_move_with_zero_bytes_copied() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let ts = SystemTime::now() - Duration::from_secs(300);

    // Same 12 files across 2 subdirs, renamed from "Iceland/" in DST to "2026/Iceland/" in SRC
    for i in 0..6 {
        let payload_a = format!("raw-photo-day1-payload-{:04}-{}", i, "X".repeat(2048));
        let payload_b = format!("raw-photo-day2-payload-{:04}-{}", i, "Y".repeat(2048));

        let s1 = src.join(format!("2026/Iceland/Day1/DSC_{:02}.arw", i));
        let d1 = dst.join(format!("Iceland/Day1/DSC_{:02}.arw", i));
        write_bytes(&s1, payload_a.as_bytes());
        write_bytes(&d1, payload_a.as_bytes());
        set_mtime(&s1, ts);
        set_mtime(&d1, ts);

        let s2 = src.join(format!("2026/Iceland/Day2/DSC_{:02}.arw", i));
        let d2 = dst.join(format!("Iceland/Day2/DSC_{:02}.arw", i));
        write_bytes(&s2, payload_b.as_bytes());
        write_bytes(&d2, payload_b.as_bytes());
        set_mtime(&s2, ts);
        set_mtime(&d2, ts);
    }

    let plan = Arc::new(plan_for(&src, &dst));
    assert_eq!(plan.dir_moves.len(), 1, "Expected 1 pure DirMove, got {:?}", plan.dir_moves);
    assert_eq!(plan.dir_moves[0].from_rel, "Iceland");
    assert_eq!(plan.dir_moves[0].to_rel, "2026/Iceland");
    assert_eq!(plan.moved_files, 12);
    assert_eq!(plan.delete_files, 0, "Moved files must NOT show as deletions!");
    assert_eq!(plan.copy_new_files, 0, "Moved files must NOT show as copies!");

    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        plan.delete_files,
        plan.delete_bytes,
        1,
    ));
    let args = CliArgs::for_paths(src.clone(), dst.clone());
    let summary = execute_plan(plan, args, DeleteMode::Permanent, metrics.clone());
    assert!(!summary.cancelled);
    assert_eq!(metrics.error_count(), 0, "errors: {:?}", metrics.errors.lock());
    assert_eq!(metrics.dirs_moved.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(metrics.files_moved.load(std::sync::atomic::Ordering::Relaxed), 12);
    assert_eq!(metrics.bytes_copied.load(std::sync::atomic::Ordering::Relaxed), 0);

    assert!(!dst.join("Iceland").exists());
    assert!(dst.join("2026/Iceland/Day1/DSC_00.arw").exists());
    assert!(dst.join("2026/Iceland/Day2/DSC_05.arw").exists());

    let rescan = plan_for(&src, &dst);
    assert!(!rescan.has_any_changes(), "Expected 0 diffs after pure dir move");
}

#[test]
fn handles_moved_directory_with_edits_inside() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let ts = SystemTime::now() - Duration::from_secs(600);

    // 5 moved files: Trip/ -> 2026-Trip/
    for i in 0..5 {
        let data = format!("unique-image-data-{}-{}", i, "Z".repeat(4096));
        let s = src.join(format!("2026-Trip/img_{}.jpg", i));
        let d = dst.join(format!("Trip/img_{}.jpg", i));
        write_bytes(&s, data.as_bytes());
        write_bytes(&d, data.as_bytes());
        set_mtime(&s, ts);
        set_mtime(&d, ts);
    }
    // 1 deleted file left behind in Trip/
    write_bytes(&dst.join("Trip/blurry_deleted.jpg"), b"delete-me-blurry");
    // 2 newly added files inside 2026-Trip/
    write_bytes(&src.join("2026-Trip/new_edit_1.jpg"), b"brand-new-edit-one");
    write_bytes(&src.join("2026-Trip/new_edit_2.jpg"), b"brand-new-edit-two");

    let plan = Arc::new(plan_for(&src, &dst));
    assert_eq!(plan.moved_files, 5);
    assert_eq!(plan.copy_new_files, 2);
    assert_eq!(plan.delete_files, 1);

    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        plan.delete_files,
        plan.delete_bytes,
        1,
    ));
    let args = CliArgs::for_paths(src.clone(), dst.clone());
    let summary = execute_plan(plan, args, DeleteMode::Permanent, metrics.clone());
    assert!(!summary.cancelled);
    assert_eq!(metrics.error_count(), 0);
    assert_eq!(metrics.files_moved.load(std::sync::atomic::Ordering::Relaxed), 5);
    assert_eq!(metrics.files_copied_new.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(metrics.files_deleted.load(std::sync::atomic::Ordering::Relaxed), 1);

    assert!(!dst.join("Trip").exists());
    assert!(dst.join("2026-Trip/new_edit_1.jpg").exists());
    assert!(!plan_for(&src, &dst).has_any_changes());
}

#[test]
fn move_detector_rejects_false_positive_same_size_and_mtime_different_bytes() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let ts = SystemTime::now() - Duration::from_secs(400);
    // Large enough (>128 KB) to exercise the 64 KB edge-hash path!
    let bytes_a = vec![0xAAu8; 300 * 1024];
    let mut bytes_b = vec![0xAAu8; 300 * 1024];
    bytes_b[150 * 1024] = 0x55; // Differ ONLY in the middle window!

    let s = src.join("new_loc/file.bin");
    let d = dst.join("old_loc/file.bin");
    write_bytes(&s, &bytes_a);
    write_bytes(&d, &bytes_b);
    set_mtime(&s, ts);
    set_mtime(&d, ts);

    let plan = plan_for(&src, &dst);
    assert_eq!(plan.moved_files, 0, "Different bytes must NEVER match as a move!");
    assert_eq!(plan.copy_new_files, 1);
    assert_eq!(plan.delete_files, 1);
}

#[test]
fn handles_file_swap_cycle_and_one_to_many_duplication_safely() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let ts = SystemTime::now() - Duration::from_secs(500);
    let data_a = b"file-alpha-unique-contents-111111";
    let data_b = b"file-beta-unique-contents-2222222222";
    let data_dup = b"duplicated-asset-payload-33333333333333";

    // Swap: in DST alpha.txt has A and beta.txt has B; in SRC alpha.txt has B and beta.txt has A
    // (Using distinct subdirs so neither exists at the target name yet, AND direct swap test via Delete+Copy)
    write_bytes(&dst.join("dir1/a.bin"), data_a);
    write_bytes(&dst.join("dir2/b.bin"), data_b);
    write_bytes(&src.join("dir2/a.bin"), data_a);
    write_bytes(&src.join("dir1/b.bin"), data_b);
    set_mtime(&dst.join("dir1/a.bin"), ts);
    set_mtime(&dst.join("dir2/b.bin"), ts);
    set_mtime(&src.join("dir2/a.bin"), ts);
    set_mtime(&src.join("dir1/b.bin"), ts);

    // One-to-many: 1 file in DST old/dup.bin, 2 copies in SRC copy1/dup.bin & copy2/dup.bin
    write_bytes(&dst.join("old/dup.bin"), data_dup);
    write_bytes(&src.join("copy1/dup.bin"), data_dup);
    write_bytes(&src.join("copy2/dup.bin"), data_dup);
    set_mtime(&dst.join("old/dup.bin"), ts);
    set_mtime(&src.join("copy1/dup.bin"), ts);
    set_mtime(&src.join("copy2/dup.bin"), ts);

    let plan = Arc::new(plan_for(&src, &dst));
    assert_eq!(plan.moved_files, 3); // a.bin, b.bin, and ONE of the dup.bin copies
    assert_eq!(plan.copy_new_files, 1); // the SECOND dup.bin copy must be copied!
    assert_eq!(plan.delete_files, 0);

    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        plan.delete_files,
        plan.delete_bytes,
        1,
    ));
    let args = CliArgs::for_paths(src.clone(), dst.clone());
    let summary = execute_plan(plan, args, DeleteMode::Permanent, metrics.clone());
    assert!(!summary.cancelled);
    assert_eq!(metrics.error_count(), 0);
    assert_eq!(fs::read(dst.join("dir2/a.bin")).unwrap(), data_a);
    assert_eq!(fs::read(dst.join("dir1/b.bin")).unwrap(), data_b);
    assert_eq!(fs::read(dst.join("copy1/dup.bin")).unwrap(), data_dup);
    assert_eq!(fs::read(dst.join("copy2/dup.bin")).unwrap(), data_dup);
    assert!(!plan_for(&src, &dst).has_any_changes());
}

#[test]
fn classifies_win32_reparse_tags_and_onedrive_placeholders_accurately() {
    // True symlink -> SymlinkOrJunction
    assert_eq!(
        classify_win32_reparse_entry(WIN_ATTR_REPARSE_POINT, WIN_REPARSE_TAG_SYMLINK),
        ReparseKind::SymlinkOrJunction
    );
    // NTFS Directory Junction -> SymlinkOrJunction
    assert_eq!(
        classify_win32_reparse_entry(WIN_ATTR_REPARSE_POINT, WIN_REPARSE_TAG_MOUNT_POINT),
        ReparseKind::SymlinkOrJunction
    );
    // OneDrive cloud-only dehydrated placeholder (IO_REPARSE_TAG_CLOUD = 0x9000_001A + RECALL_ON_DATA_ACCESS)
    assert_eq!(
        classify_win32_reparse_entry(
            WIN_ATTR_REPARSE_POINT | WIN_ATTR_RECALL_ON_DATA_ACCESS,
            0x9000_001A
        ),
        ReparseKind::CloudOnlyPlaceholder
    );
    // Offline attribute -> CloudOnlyPlaceholder
    assert_eq!(
        classify_win32_reparse_entry(WIN_ATTR_OFFLINE, 0),
        ReparseKind::CloudOnlyPlaceholder
    );
    // Locally hydrated OneDrive file (REPARSE_POINT + CLOUD tag, NO recall/offline) -> NormalLocal!
    assert_eq!(
        classify_win32_reparse_entry(WIN_ATTR_REPARSE_POINT, 0x9000_001A),
        ReparseKind::NormalLocal
    );
    // WOF-compressed Windows file (0x8000_0017) -> NormalLocal!
    assert_eq!(
        classify_win32_reparse_entry(WIN_ATTR_REPARSE_POINT, 0x8000_0017),
        ReparseKind::NormalLocal
    );
}

#[test]
fn accessible_and_mono_palettes_are_distinct_and_color_free() {
    use carve::config::ThemeMode;
    use carve::ui::Palette;
    use ratatui::style::Color;

    let acc = Palette::for_theme(ThemeMode::Accessible);
    assert!(!acc.mono);
    assert_ne!(acc.copy, acc.delete);
    assert_ne!(acc.delete, acc.warn);
    assert_ne!(acc.copy, acc.moved);

    let mono = Palette::for_theme(ThemeMode::Mono);
    assert!(mono.mono);
    assert_eq!(mono.copy, Color::Reset);
    assert_eq!(mono.delete, Color::Reset);
    assert_eq!(mono.warn, Color::Reset);
}

#[test]
fn catches_same_size_same_mtime_in_place_edit_via_ntfs_changetime() {
    use std::io::{Seek, SeekFrom, Write};

    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // 1. Create a 512 KB file and mirror it to establish the baseline cache
    let orig_mtime = SystemTime::now() - Duration::from_secs(600);
    let data = vec![0x42u8; 512 * 1024];
    let s_file = src.join("photo.arw");
    write_bytes(&s_file, &data);
    set_mtime(&s_file, orig_mtime);

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.state_dir_override = Some(state_dir.clone());

    let validated = validate_paths(&args).unwrap();
    let plan1 = Arc::new(
        scan_and_plan(
            validated,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );
    let m1 = Arc::new(LiveMetrics::new(
        plan1.total_write_bytes(),
        plan1.total_write_files(),
        0,
        0,
        1,
    ));
    let sum1 = execute_plan(plan1, args.clone(), DeleteMode::Permanent, m1.clone());
    assert!(!sum1.cancelled);
    assert_eq!(m1.error_count(), 0);

    // Pause briefly so NTFS ChangeTime advances distinctly
    std::thread::sleep(Duration::from_millis(50));

    // 2. Perform an in-place edit at offset 100 KB (NOT head, mid, or tail!), keeping EXACT same
    //    size, AND forge mtime back to orig_mtime (simulating exiftool -P / VeraCrypt)!
    {
        let mut f = fs::OpenOptions::new().write(true).open(&s_file).unwrap();
        f.seek(SeekFrom::Start(100 * 1024)).unwrap();
        f.write_all(b"SILENT_FORGED_MTIME_EDIT").unwrap();
        f.sync_all().unwrap();
    }
    set_mtime(&s_file, orig_mtime);

    // 3. Re-scan in default Meta mode -> NTFS ChangeTime anomaly triggers targeted BLAKE3 re-hash!
    let validated2 = validate_paths(&args).unwrap();
    let plan2 = Arc::new(
        scan_and_plan(
            validated2,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );
    assert_eq!(plan2.changetime_rehashed, 1, "Expected ChangeTime mismatch to trigger 1 targeted BLAKE3 hash");
    assert_eq!(plan2.changetime_catches, 1, "Expected silent interior edit to be caught!");
    assert_eq!(plan2.update_files, 1);

    // 4. Mirror the caught update and verify DST matches SRC byte-for-byte
    let m2 = Arc::new(LiveMetrics::new(
        plan2.total_write_bytes(),
        plan2.total_write_files(),
        0,
        0,
        1,
    ));
    execute_plan(plan2, args.clone(), DeleteMode::Permanent, m2.clone());
    assert_eq!(m2.error_count(), 0);
    assert_eq!(
        hash_file_blake3(&s_file).unwrap(),
        hash_file_blake3(&dst.join("photo.arw")).unwrap()
    );

    // 5. Third scan should do ZERO re-hashes and report 0 diffs!
    let validated3 = validate_paths(&args).unwrap();
    let plan3 = scan_and_plan(
        validated3,
        &args,
        Arc::new(ScanLiveCounters::default()),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert_eq!(plan3.changetime_rehashed, 0);
    assert!(!plan3.has_any_changes());
}

#[test]
fn refuses_to_write_through_symlink_or_junction_inside_destination() {
    use carve::engine::io_native::ensure_no_symlink_under_dst;

    let tmp = TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("Album")).unwrap();
    fs::create_dir_all(&dst).unwrap();

    write_bytes(&src.join("Album/master.arw"), b"precious-source-master");

    // Normal directory passes Layer 2 guard
    assert!(ensure_no_symlink_under_dst(&dst, "Album/master.arw").is_ok());

    // Create a symlink (Unix) or NTFS directory junction (Windows) inside DST pointing to SRC/Album!
    let link_in_dst = dst.join("Album");
    #[cfg(windows)]
    {
        let out = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                link_in_dst.to_str().unwrap(),
                src.join("Album").to_str().unwrap(),
            ])
            .output()
            .expect("mklink /J failed");
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("Access is denied") {
                eprintln!("Skipping live junction test in restricted sandbox: {}", stderr.trim());
                return;
            }
            panic!("mklink /J failed: {}", stderr);
        }
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src.join("Album"), &link_in_dst).unwrap();
    }

    // Layer 2 guard MUST reject traversing into DST/Album/master.arw!
    let err = ensure_no_symlink_under_dst(&dst, "Album/master.arw").unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

    // Layer 1 planner MUST NOT schedule Album/master.arw as CopyNew — MUST mark it SkipProtected!
    let plan = plan_for(&src, &dst);
    assert_eq!(plan.copy_new_files, 0, "Must never copy through a DST symlink/junction!");
    assert!(plan
        .items
        .iter()
        .any(|i| i.rel_path == "Album/master.arw" && i.action == DiffAction::SkipProtected));

    let _ = fs::remove_dir(&link_in_dst);
}

#[test]
fn preserves_both_created_and_modified_timestamps() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let s_file = src.join("dated_photo.jpg");
    write_bytes(&s_file, b"photo-bytes-with-distinct-dates");

    let created_time = SystemTime::now() - Duration::from_secs(30 * 86400);
    let modified_time = SystemTime::now() - Duration::from_secs(5 * 86400);

    {
        let f = fs::OpenOptions::new().write(true).open(&s_file).unwrap();
        let mut times = fs::FileTimes::new().set_modified(modified_time);
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileTimesExt;
            times = times.set_created(created_time);
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::macos::fs::FileTimesExt;
            times = times.set_created(created_time);
        }
        f.set_times(times).unwrap();
    }

    let args = CliArgs::for_paths(src.clone(), dst.clone());
    let validated = validate_paths(&args).unwrap();
    let plan = Arc::new(
        scan_and_plan(
            validated,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );
    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        0,
        0,
        1,
    ));
    let summary = execute_plan(plan, args, DeleteMode::Permanent, metrics.clone());
    assert!(!summary.cancelled);
    assert_eq!(metrics.error_count(), 0);

    let s_meta = fs::metadata(&s_file).unwrap();
    let d_meta = fs::metadata(dst.join("dated_photo.jpg")).unwrap();

    // Verify Modified time preserved within 1s
    let sm = s_meta.modified().unwrap();
    let dm = d_meta.modified().unwrap();
    let mdiff = sm.duration_since(dm).or_else(|_| dm.duration_since(sm)).unwrap();
    assert!(mdiff <= Duration::from_secs(1), "mtime diff too large: {:?}", mdiff);

    // Verify Created time preserved on Windows / macOS within 1s
    #[cfg(any(windows, target_os = "macos"))]
    {
        let sc = s_meta.created().unwrap();
        let dc = d_meta.created().unwrap();
        let cdiff = sc.duration_since(dc).or_else(|_| dc.duration_since(sc)).unwrap();
        assert!(cdiff <= Duration::from_secs(1), "created diff too large: {:?}", cdiff);
    }
}
