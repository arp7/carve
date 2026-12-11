use carve::app::{App, Screen};
use carve::config::{CliArgs, CompareMode, DeleteMode, DeleteOrder, ThemeMode};
use carve::engine::execute_plan;
use carve::engine::io_native::{copy_file_atomic_with_retry, CopyOptions};
use carve::engine::metrics::{ActiveTransfer, ExecPhase, IoLane, LiveMetrics};
use carve::safety::{is_filesystem_root, validate_paths, ValidationError};
use carve::scan::{hash_file_blake3, scan_and_plan, ScanLiveCounters, STAGING_PREFIX};
use carve::tree::{DiffTree, ReviewTab};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

fn write_bytes(path: &Path, data: &[u8]) {
    let ext = carve::util::to_extended_path(path);
    if let Some(p) = ext.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(ext, data).unwrap();
}

fn set_mtime(path: &Path, t: SystemTime) {
    let ext = carve::util::to_extended_path(path);
    fs::File::options()
        .write(true)
        .open(ext)
        .unwrap()
        .set_modified(t)
        .unwrap();
}

fn run_mirror(args: CliArgs, mode: DeleteMode) -> (Arc<carve::scan::MirrorPlan>, Arc<LiveMetrics>) {
    let validated = validate_paths(&args).expect("validate_paths should succeed");
    let plan = Arc::new(
        scan_and_plan(
            validated,
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("scan_and_plan should succeed"),
    );
    let metrics = Arc::new(LiveMetrics::new(
        plan.total_write_bytes(),
        plan.total_write_files(),
        plan.delete_files,
        plan.delete_bytes,
        plan.io_profile.large_workers,
    ));
    let summary = execute_plan(plan.clone(), args, mode, metrics.clone());
    assert!(!summary.cancelled);
    (plan, metrics)
}

// ============================================================================
// 1. SAFETY & FAILURE-INJECTION TESTS
// ============================================================================

#[test]
fn handles_file_to_dir_and_dir_to_file_type_collisions_cleanly() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // Case A: DST has directory "alpha/" with nested files; SRC has regular file "alpha"
    write_bytes(&dst.join("alpha/nested/old.txt"), b"old-dir-content");
    write_bytes(&src.join("alpha"), b"now-i-am-a-regular-file");

    // Case B: DST has regular file "beta"; SRC has directory "beta/" with a file inside
    write_bytes(&dst.join("beta"), b"old-file-content");
    write_bytes(&src.join("beta/inside.txt"), b"now-inside-a-directory");

    // Case C: DST has regular file "gamma"; SRC has an EMPTY directory "gamma/"
    write_bytes(&dst.join("gamma"), b"old-gamma-file");
    fs::create_dir_all(src.join("gamma")).unwrap();

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    let (_plan, metrics) = run_mirror(args.clone(), DeleteMode::Permanent);
    assert_eq!(metrics.error_count(), 0, "errors: {:?}", metrics.errors.lock());

    assert!(dst.join("alpha").is_file());
    assert_eq!(fs::read(dst.join("alpha")).unwrap(), b"now-i-am-a-regular-file");
    assert!(dst.join("beta").is_dir());
    assert_eq!(fs::read(dst.join("beta/inside.txt")).unwrap(), b"now-inside-a-directory");
    assert!(dst.join("gamma").is_dir());

    // Re-scan must report 0 diffs
    let validated = validate_paths(&args).unwrap();
    let rescan = scan_and_plan(
        validated,
        &args,
        Arc::new(ScanLiveCounters::default()),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert!(!rescan.has_any_changes(), "Expected 0 diffs after resolving type collisions");
}

#[test]
fn mid_copy_cancellation_preserves_existing_destination_and_cleans_tmp() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // 3 MB source file (multi-chunk streamed copy) overwriting an existing precious destination file
    let new_data = vec![0xBBu8; 3 * 1024 * 1024];
    let old_data = b"PRECIOUS_EXISTING_DESTINATION_CONTENT_MUST_SURVIVE".to_vec();

    let s_file = src.join("movie.bin");
    let d_file = dst.join("movie.bin");
    write_bytes(&s_file, &new_data);
    write_bytes(&d_file, &old_data);

    let cancel = AtomicBool::new(false);
    let metrics = LiveMetrics::new(new_data.len() as u64, 1, 0, 0, 1);
    let opts = CopyOptions {
        sector_size: 4096,
        use_direct_io: false,
        large_chunk_bytes: 1024 * 1024,
        verify_hash: false,
        run_id: 0x1234,
    };

    let res = copy_file_atomic_with_retry(
        &s_file,
        &d_file,
        new_data.len() as u64,
        None,
        false,
        opts,
        &metrics,
        &cancel,
        |_chunk| {
            // Cancel immediately after first chunk is written to staging temp file!
            cancel.store(true, Ordering::Relaxed);
        },
    );
    assert!(res.is_err(), "Cancelled copy must return Err");

    // CRITICAL INVARIANT: Existing destination file is 100% byte-for-byte untouched!
    assert_eq!(fs::read(&d_file).unwrap(), old_data);

    // CRITICAL INVARIANT: Zero leftover .carve.*.tmp files in destination!
    let leftover_tmps: Vec<_> = fs::read_dir(&dst)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(STAGING_PREFIX))
        .collect();
    assert!(leftover_tmps.is_empty(), "Leftover temp files found: {:?}", leftover_tmps);
}

#[cfg(windows)]
#[test]
fn locked_file_during_delete_isolates_error_and_preserves_parent_dir() {
    use std::os::windows::fs::OpenOptionsExt;

    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    write_bytes(&src.join("GoodDir/new.txt"), b"copied-fine");
    write_bytes(&dst.join("OtherOrphan/remove_me.txt"), b"orphan-ok");
    let locked_path = dst.join("LockedDir/busy.bin");
    write_bytes(&locked_path, b"currently-open");

    // Hold exclusive handle (share_mode = 0 -> no FILE_SHARE_DELETE) so delete fails cleanly
    let _lock_guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked_path)
        .unwrap();

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    let (_plan, metrics) = run_mirror(args, DeleteMode::Permanent);

    // Locked file error recorded, app did not crash, parent LockedDir preserved,
    // AND unrelated copy & delete both succeeded!
    assert!(metrics.error_count() >= 1);
    assert!(dst.join("LockedDir").exists());
    assert!(dst.join("GoodDir/new.txt").exists());
    assert!(!dst.join("OtherOrphan").exists());
}

#[test]
fn blocks_drive_and_unc_roots_unless_allow_root() {
    assert!(is_filesystem_root(Path::new(r"C:\")));
    assert!(is_filesystem_root(Path::new("D:")));
    assert!(is_filesystem_root(Path::new(r"\\server\share")));
    assert!(is_filesystem_root(Path::new("/")));
    assert!(!is_filesystem_root(Path::new(r"C:\Photos")));
    assert!(!is_filesystem_root(Path::new(r"\\server\share\Photos")));

    #[cfg(windows)]
    {
        let tmp = TempDir::new().unwrap();
        let dst = tmp.path().join("Backup");
        fs::create_dir_all(&dst).unwrap();
        let args = CliArgs::for_paths(Path::new(r"C:\").to_path_buf(), dst);
        assert!(matches!(
            validate_paths(&args),
            Err(ValidationError::RootPathBlocked { role: "SOURCE", .. })
        ));
    }
}

// ============================================================================
// 2. FILESYSTEM, LONG PATHS, UNICODE, SWAP CYCLE & EMPTY DIR TESTS
// ============================================================================

#[test]
fn mirrors_and_deletes_deep_long_paths_over_260_chars_and_unicode() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    // Build a 310+ character deep path with Unicode & spaces
    let seg = "2026-Café-東京-Über-LongSegmentName_1234567890";
    let mut rel_dir = String::new();
    for i in 0..7 {
        if !rel_dir.is_empty() {
            rel_dir.push('/');
        }
        rel_dir.push_str(&format!("{}_{}", seg, i));
    }
    let deep_src = carve::scan::join_rel(&src, &format!("{}/фото_01.jpg", rel_dir));
    let deep_orphan = carve::scan::join_rel(&dst, &format!("{}/удалить_old.jpg", rel_dir));
    assert!(deep_src.to_string_lossy().len() > 280, "Path should exceed MAX_PATH (260)");

    write_bytes(&deep_src, b"deep-unicode-photo-payload");
    write_bytes(&deep_orphan, b"deep-orphan-to-remove");

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    let (_plan, metrics) = run_mirror(args.clone(), DeleteMode::Permanent);
    assert_eq!(metrics.error_count(), 0, "errors: {:?}", metrics.errors.lock());

    let deep_dst = carve::scan::join_rel(&dst, &format!("{}/фото_01.jpg", rel_dir));
    assert_eq!(
        fs::read(carve::util::to_extended_path(&deep_dst)).unwrap(),
        b"deep-unicode-photo-payload"
    );
    assert!(!carve::util::to_extended_path(&deep_orphan).exists());

    // Re-scan must report 0 diffs
    let validated = validate_paths(&args).unwrap();
    let rescan = scan_and_plan(
        validated,
        &args,
        Arc::new(ScanLiveCounters::default()),
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert!(!rescan.has_any_changes());
}

#[test]
fn mirrors_into_brand_new_nonexistent_destination() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("brand_new_parent").join("PhotoBackup");
    fs::create_dir_all(&src).unwrap();
    // Intentionally do NOT create dst!

    write_bytes(&src.join("Album/shot.jpg"), b"fresh-mirror-payload");

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    let (_plan, metrics) = run_mirror(args.clone(), DeleteMode::Permanent);
    assert_eq!(metrics.error_count(), 0);
    assert_eq!(fs::read(dst.join("Album/shot.jpg")).unwrap(), b"fresh-mirror-payload");
}

#[test]
fn handles_true_directory_swap_cycle_a_to_b_and_b_to_a() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let ts = SystemTime::now() - Duration::from_secs(500);

    // In DST: Alpha/ has set_1, Beta/ has set_2
    // In SRC: Alpha/ has set_2, Beta/ has set_1 (exact directory name swap!)
    let set1 = b"set-one-unique-bytes-111111111111";
    let set2 = b"set-two-unique-bytes-2222222222222222";

    write_bytes(&dst.join("Alpha/photo_a.arw"), set1);
    write_bytes(&dst.join("Beta/photo_b.arw"), set2);
    write_bytes(&src.join("Beta/photo_a.arw"), set1);
    write_bytes(&src.join("Alpha/photo_b.arw"), set2);

    for p in [
        dst.join("Alpha/photo_a.arw"),
        dst.join("Beta/photo_b.arw"),
        src.join("Beta/photo_a.arw"),
        src.join("Alpha/photo_b.arw"),
    ] {
        set_mtime(&p, ts);
    }

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    let (plan, metrics) = run_mirror(args.clone(), DeleteMode::Permanent);
    assert_eq!(plan.moved_files, 2);
    assert_eq!(plan.copy_new_files, 0);
    assert_eq!(plan.delete_files, 0);
    assert_eq!(metrics.error_count(), 0, "errors: {:?}", metrics.errors.lock());
    assert_eq!(metrics.bytes_copied.load(Ordering::Relaxed), 0);

    assert_eq!(fs::read(dst.join("Beta/photo_a.arw")).unwrap(), set1);
    assert_eq!(fs::read(dst.join("Alpha/photo_b.arw")).unwrap(), set2);
}

#[test]
fn handles_empty_directories_and_zero_byte_files() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(src.join("EmptyAlbum/SubEmpty")).unwrap();
    fs::create_dir_all(dst.join("OrphanEmpty/SubOrphan")).unwrap();

    // 0-byte marker files at different paths must NOT falsely match as moves
    write_bytes(&src.join("Markers/new_empty.marker"), b"");
    write_bytes(&dst.join("OldMarkers/old_empty.marker"), b"");

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    let (plan, metrics) = run_mirror(args.clone(), DeleteMode::Permanent);
    assert_eq!(plan.moved_files, 0, "0-byte files must not trigger move detection");
    assert_eq!(metrics.error_count(), 0);

    assert!(dst.join("EmptyAlbum/SubEmpty").is_dir());
    assert!(!dst.join("OrphanEmpty").exists());
    assert!(dst.join("Markers/new_empty.marker").is_file());
    assert_eq!(fs::metadata(dst.join("Markers/new_empty.marker")).unwrap().len(), 0);
    assert!(!dst.join("OldMarkers").exists());
}

// ============================================================================
// 3. CLI MODES: --exclude, --compare checksum/size-only, --delete-order before, --no-move-detect
// ============================================================================

#[test]
fn exclude_globs_skip_both_source_copies_and_dest_deletions() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    write_bytes(&src.join("keep.jpg"), b"keep");
    write_bytes(&src.join("scratch.tmp"), b"ignored-src");
    write_bytes(&dst.join("Cache/thumbs.db"), b"ignored-dst-must-survive");
    write_bytes(&dst.join("delete_me.jpg"), b"real-orphan");

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    args.excludes = vec!["*.tmp".to_string(), "Cache/**".to_string(), "Cache".to_string()];

    let (_plan, metrics) = run_mirror(args, DeleteMode::Permanent);
    assert_eq!(metrics.error_count(), 0);

    assert!(dst.join("keep.jpg").exists());
    assert!(!dst.join("scratch.tmp").exists(), "Excluded src file must not be copied");
    assert!(dst.join("Cache/thumbs.db").exists(), "Excluded dst file must not be deleted");
    assert!(!dst.join("delete_me.jpg").exists());
}

#[test]
fn compare_checksum_mode_catches_forged_mtime_without_baseline() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let ts = SystemTime::now() - Duration::from_secs(300);
    write_bytes(&src.join("container.vc"), b"AAAA_NEW_SECRET_BYTES_1234");
    write_bytes(&dst.join("container.vc"), b"AAAA_OLD_SECRET_BYTES_1234");
    set_mtime(&src.join("container.vc"), ts);
    set_mtime(&dst.join("container.vc"), ts);

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.compare = CompareMode::Checksum;
    args.no_state = true;

    let (plan, metrics) = run_mirror(args, DeleteMode::Permanent);
    assert_eq!(plan.update_files, 1);
    assert_eq!(metrics.error_count(), 0);
    assert_eq!(
        hash_file_blake3(&src.join("container.vc")).unwrap(),
        hash_file_blake3(&dst.join("container.vc")).unwrap()
    );
}

#[test]
fn supports_size_only_no_move_detect_and_delete_order_before() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    let ts_old = SystemTime::now() - Duration::from_secs(1000);
    let ts_new = SystemTime::now() - Duration::from_secs(10);

    // Same size, different mtime -> unchanged in SizeOnly mode!
    write_bytes(&src.join("same_len.txt"), b"12345");
    write_bytes(&dst.join("same_len.txt"), b"abcde");
    set_mtime(&src.join("same_len.txt"), ts_new);
    set_mtime(&dst.join("same_len.txt"), ts_old);

    // Identical moved file -> must NOT be moved when --no-move-detect is set!
    write_bytes(&src.join("NewDir/moved.bin"), b"identical-move-payload");
    write_bytes(&dst.join("OldDir/moved.bin"), b"identical-move-payload");
    set_mtime(&src.join("NewDir/moved.bin"), ts_old);
    set_mtime(&dst.join("OldDir/moved.bin"), ts_old);

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.compare = CompareMode::SizeOnly;
    args.no_move_detect = true;
    args.delete_order = DeleteOrder::Before;
    args.no_state = true;

    let (plan, metrics) = run_mirror(args, DeleteMode::Permanent);
    assert_eq!(plan.unchanged_files, 1);
    assert_eq!(plan.moved_files, 0);
    assert_eq!(plan.copy_new_files, 1);
    assert_eq!(plan.delete_files, 1);
    assert_eq!(metrics.error_count(), 0);
    assert!(dst.join("NewDir/moved.bin").exists());
    assert!(!dst.join("OldDir").exists());
}

// ============================================================================
// 4. TUI RENDERING SMOKE TESTS ACROSS ALL SCREENS, THEMES & TERMINAL SIZES
// ============================================================================

#[test]
fn tui_renders_all_screens_without_panic_across_terminal_sizes() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&dst).unwrap();

    write_bytes(&src.join("2026-Iceland/shot.arw"), b"new-raw-data");
    write_bytes(&dst.join("2025-Old/orphan.jpg"), b"orphan-data");

    let mut args = CliArgs::for_paths(src.clone(), dst.clone());
    args.no_state = true;
    let validated = validate_paths(&args).unwrap();
    let plan = Arc::new(
        scan_and_plan(
            validated.clone(),
            &args,
            Arc::new(ScanLiveCounters::default()),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );
    let tree = DiffTree::from_plan(&plan);

    let mut app = App::new(args);
    app.validated = Some(validated);
    app.plan = Some(plan.clone());
    app.tree = Some(tree);
    app.refresh_flat_rows();

    // Populate live metrics for Running & Summary screens
    let metrics = Arc::new(LiveMetrics::new(1024, 1, 1, 512, 2));
    metrics.set_phase(ExecPhase::Copying);
    metrics.active_large.lock()[0] = Some(ActiveTransfer {
        slot_id: 0,
        lane: IoLane::Large,
        rel_path: "2026-Iceland/video.mp4".to_string(),
        bytes_done: 512,
        bytes_total: 1024,
        direct_io: true,
        started: Instant::now(),
    });
    *metrics.active_move.lock() = Some("Old/ -> New/".to_string());
    *metrics.active_delete.lock() = Some("2025-Old/orphan.jpg".to_string());
    metrics.push_feed("Copied 2026-Iceland/shot.arw".to_string());
    app.metrics = Some(metrics);

    let sizes = [(35u16, 10u16), (80, 24), (106, 30), (140, 40)];
    let themes = [ThemeMode::Default, ThemeMode::Accessible, ThemeMode::Mono];
    let screens = [
        Screen::ValidationError,
        Screen::Scanning,
        Screen::Review,
        Screen::Confirm,
        Screen::Running,
        Screen::Summary,
    ];

    app.validation_error = Some(ValidationError::DestinationInsideSource {
        canonical_src: r"D:\Photos".to_string(),
        canonical_dst: r"D:\Photos\Nested".to_string(),
        detail: "Nested path test".to_string(),
    });

    for &(w, h) in &sizes {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        for &theme in &themes {
            app.theme = theme;
            for &scr in &screens {
                app.screen = scr;
                if scr == Screen::Review {
                    for tab in [
                        ReviewTab::Overview,
                        ReviewTab::Deletions,
                        ReviewTab::Copies,
                        ReviewTab::Warnings,
                    ] {
                        app.review_tab = tab;
                        app.show_inspector = w >= 100;
                        app.refresh_flat_rows();
                        terminal.draw(|f| carve::ui::render(f, &mut app)).unwrap();
                    }
                } else {
                    terminal.draw(|f| carve::ui::render(f, &mut app)).unwrap();
                }
            }
        }
    }
}
