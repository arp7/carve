use crate::engine::metrics::LiveMetrics;
use crate::scan::{STAGING_PREFIX, STAGING_SUFFIX};
use crate::util::to_extended_path;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

pub const SMALL_FILE_THRESHOLD: u64 = 256 * 1024; // < 256 KB -> Small-IO Lane
pub const LARGE_FILE_THRESHOLD: u64 = 16 * 1024 * 1024; // >= 16 MB -> Large-IO DirectIO Lane

/// Execution-time defense-in-depth guard: walks every existing path component from `dst_root`
/// down to `rel_path` and rejects if any component is a symlink or NTFS directory junction.
/// Prevents writes/renames from ever escaping `dst_root` (including into `src_root`) even if
/// a symlink or junction was created after the pre-flight scan (TOCTOU protection).
pub fn ensure_no_symlink_under_dst(dst_root: &Path, rel_path: &str) -> io::Result<()> {
    let mut cur = dst_root.to_path_buf();
    for part in rel_path.split('/').filter(|p| !p.is_empty()) {
        cur.push(part);
        let ext = to_extended_path(&cur);
        match std::fs::symlink_metadata(&ext) {
            Ok(meta) => {
                if is_symlink_or_junction(&cur, &meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "Refusing to traverse symlink/junction inside destination: {}",
                            rel_path
                        ),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_symlink_or_junction(path: &Path, meta: &std::fs::Metadata) -> bool {
    use crate::scan::{classify_win32_reparse_entry, ReparseKind, WIN_ATTR_REPARSE_POINT};
    use std::os::windows::fs::MetadataExt;
    if meta.file_type().is_symlink() {
        return true;
    }
    let attrs = meta.file_attributes();
    if (attrs & WIN_ATTR_REPARSE_POINT) == 0 {
        return false;
    }
    // Inspect exact reparse tag via FindFirstFileW on the single entry so NTFS junctions are
    // caught while hydrated OneDrive/WOF/Dedup files remain allowed!
    use crate::util::to_wide_null;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};
    let wide = to_wide_null(path);
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let h = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
    if h == INVALID_HANDLE_VALUE {
        return true; // fail closed on reparse point if tag cannot be inspected
    }
    unsafe { FindClose(h) };
    classify_win32_reparse_entry(attrs, data.dwReserved0) == ReparseKind::SymlinkOrJunction
}

#[cfg(not(windows))]
fn is_symlink_or_junction(_path: &Path, meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

static SEQ_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy)]
pub struct CopyOptions {
    pub sector_size: usize,
    pub use_direct_io: bool,
    pub large_chunk_bytes: usize,
    pub verify_hash: bool,
    pub run_id: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct CopyOutcome {
    pub bytes_written: u64,
    pub used_direct_io: bool,
}

/// RAII cleanup guard: if a staging temp file is NOT explicitly disarmed after atomic rename,
/// dropping the guard removes the `.carve.<id>.tmp` file so half-written data is never left behind.
struct StagingTempGuard {
    path: PathBuf,
    armed: bool,
}

impl StagingTempGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StagingTempGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(to_extended_path(&self.path));
        }
    }
}

/// Generate a unique hidden staging file sibling in the destination's parent directory.
fn staging_path_for(dst: &Path, run_id: u32) -> PathBuf {
    let seq = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!("{}{:x}.{}{}", STAGING_PREFIX, run_id, seq, STAGING_SUFFIX))
}

/// Retry helper for transient Windows sharing/lock violations.
pub fn copy_file_atomic_with_retry<F>(
    src: &Path,
    dst: &Path,
    expected_size: u64,
    src_mtime: Option<SystemTime>,
    src_readonly: bool,
    opts: CopyOptions,
    metrics: &LiveMetrics,
    cancel: &AtomicBool,
    mut on_chunk: F,
) -> io::Result<CopyOutcome>
where
    F: FnMut(u64),
{
    let backoffs = [100u64, 300, 800];
    let mut attempt = 0usize;
    loop {
        match copy_file_atomic_once(
            src,
            dst,
            expected_size,
            src_mtime,
            src_readonly,
            opts,
            cancel,
            &mut on_chunk,
        ) {
            Ok(outcome) => return Ok(outcome),
            Err(e) if attempt < backoffs.len() && is_retryable_io_error(&e) && !cancel.load(Ordering::Relaxed) => {
                metrics.retries.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(backoffs[attempt]));
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

fn is_retryable_io_error(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::Interrupted {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_SHARING_VIOLATION (32) or ERROR_LOCK_VIOLATION (33)
        matches!(e.raw_os_error(), Some(32) | Some(33))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_file_atomic_once<F>(
    src: &Path,
    dst: &Path,
    expected_size: u64,
    src_mtime: Option<SystemTime>,
    src_readonly: bool,
    opts: CopyOptions,
    cancel: &AtomicBool,
    on_chunk: &mut F,
) -> io::Result<CopyOutcome>
where
    F: FnMut(u64),
{
    if cancel.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled"));
    }

    // Ensure parent directory exists
    if let Some(parent) = dst.parent() {
        let ext_parent = to_extended_path(parent);
        if !ext_parent.exists() {
            std::fs::create_dir_all(&ext_parent)?;
        }
    }

    // Record pre-copy source metadata to detect mid-copy source mutation
    let pre_meta = std::fs::metadata(to_extended_path(src))?;
    let actual_size = pre_meta.len();
    let actual_mtime = pre_meta.modified().ok().or(src_mtime);
    let actual_created = pre_meta.created().ok();

    let tmp_path = staging_path_for(dst, opts.run_id);
    let mut guard = StagingTempGuard::new(tmp_path.clone());

    let (bytes_written, src_hash, used_direct_io) = if actual_size < SMALL_FILE_THRESHOLD {
        copy_small_file(
            src,
            &tmp_path,
            actual_size,
            actual_mtime,
            actual_created,
            opts.verify_hash,
            on_chunk,
        )?
    } else if actual_size >= LARGE_FILE_THRESHOLD && opts.use_direct_io {
        match copy_large_file_direct(
            src,
            &tmp_path,
            actual_size,
            actual_mtime,
            actual_created,
            opts,
            cancel,
            on_chunk,
        ) {
            Ok(res) => res,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return Err(e),
            Err(_) => {
                // Seamless fallback to large buffered sequential copy if FS rejects Direct IO
                let _ = std::fs::remove_file(to_extended_path(&tmp_path));
                copy_streamed_buffered(
                    src,
                    &tmp_path,
                    actual_size,
                    actual_mtime,
                    actual_created,
                    opts.large_chunk_bytes.min(4 * 1024 * 1024),
                    opts.verify_hash,
                    cancel,
                    on_chunk,
                )?
            }
        }
    } else {
        let chunk = if actual_size >= LARGE_FILE_THRESHOLD {
            opts.large_chunk_bytes.min(4 * 1024 * 1024)
        } else {
            1024 * 1024 // 1 MB for Medium files
        };
        copy_streamed_buffered(
            src,
            &tmp_path,
            actual_size,
            actual_mtime,
            actual_created,
            chunk,
            opts.verify_hash,
            cancel,
            on_chunk,
        )?
    };

    if cancel.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled"));
    }

    // Verify written byte count matches source size
    if bytes_written != actual_size {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            format!(
                "Byte count mismatch: expected {} bytes (plan {}), wrote {}",
                actual_size, expected_size, bytes_written
            ),
        ));
    }

    // Source-mutation guard: re-check source size & mtime after reading EOF
    let post_meta = std::fs::metadata(to_extended_path(src))?;
    if post_meta.len() != actual_size || post_meta.modified().ok() != pre_meta.modified().ok() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Source file changed during copy; staging discarded",
        ));
    }

    // Optional post-copy read-back BLAKE3 verification before atomic commit
    if let Some(expected_hash) = src_hash {
        let dst_hash = crate::scan::hash_file_blake3(&tmp_path)?;
        if dst_hash != expected_hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Post-copy BLAKE3 verification failed; existing destination preserved",
            ));
        }
    }

    // Preserve readonly attribute on staging file before promote (if source is readonly)
    if src_readonly {
        set_readonly(&tmp_path, true);
    }

    // Atomic swap over destination (clears READONLY on existing destination first if present)
    atomic_replace(&tmp_path, dst)?;
    guard.disarm();

    Ok(CopyOutcome {
        bytes_written,
        used_direct_io,
    })
}

/// Tier 1: Small-file copier (< 256 KB) using reusable thread-local buffer,
/// single-read + single-write, and setting timestamps on the already-open handle.
fn copy_small_file<F>(
    src: &Path,
    tmp: &Path,
    size: u64,
    mtime: Option<SystemTime>,
    created: Option<SystemTime>,
    compute_hash: bool,
    on_chunk: &mut F,
) -> io::Result<(u64, Option<blake3::Hash>, bool)>
where
    F: FnMut(u64),
{
    thread_local! {
        static SMALL_BUF: std::cell::RefCell<Vec<u8>> =
            std::cell::RefCell::new(vec![0u8; SMALL_FILE_THRESHOLD as usize]);
    }

    let mut src_file = open_sequential_read(src)?;
    let mut dst_file = open_sequential_create(tmp, size)?;

    let (written, hash) = SMALL_BUF.with(|cell| -> io::Result<(u64, Option<blake3::Hash>)> {
        let mut buf = cell.borrow_mut();
        let target_len = size as usize;
        if buf.len() < target_len {
            buf.resize(target_len, 0);
        }

        let mut total_read = 0usize;
        while total_read < target_len {
            let n = src_file.read(&mut buf[total_read..target_len])?;
            if n == 0 {
                break;
            }
            total_read += n;
        }

        dst_file.write_all(&buf[..total_read])?;
        let hash = if compute_hash {
            Some(blake3::hash(&buf[..total_read]))
        } else {
            None
        };
        Ok((total_read as u64, hash))
    })?;

    let _ = set_handle_times(&dst_file, mtime, created);
    drop(dst_file);

    if written > 0 {
        on_chunk(written);
    }
    Ok((written, hash, false))
}

/// Tier 2 & fallback Tier 3: Pre-allocated, large-chunk buffered streaming copy.
#[allow(clippy::too_many_arguments)]
fn copy_streamed_buffered<F>(
    src: &Path,
    tmp: &Path,
    size: u64,
    mtime: Option<SystemTime>,
    created: Option<SystemTime>,
    chunk_size: usize,
    compute_hash: bool,
    cancel: &AtomicBool,
    on_chunk: &mut F,
) -> io::Result<(u64, Option<blake3::Hash>, bool)>
where
    F: FnMut(u64),
{
    let mut src_file = open_sequential_read(src)?;
    let mut dst_file = open_sequential_create(tmp, size)?;
    let _ = preallocate_file(&dst_file, size);

    let mut buf = vec![0u8; chunk_size.max(64 * 1024)];
    let mut hasher = if compute_hash {
        Some(blake3::Hasher::new())
    } else {
        None
    };

    let mut written = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled"));
        }
        let n = src_file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        dst_file.write_all(&buf[..n])?;
        if let Some(h) = hasher.as_mut() {
            h.update(&buf[..n]);
        }
        written += n as u64;
        on_chunk(n as u64);
    }

    let _ = set_handle_times(&dst_file, mtime, created);
    drop(dst_file);

    Ok((written, hasher.map(|h| h.finalize()), false))
}

/// Tier 3 (Windows): Native Direct Unbuffered IO (`FILE_FLAG_NO_BUFFERING`)
/// with VirtualAlloc page-aligned buffers, pre-allocated contiguous extents,
/// and zero OS page-cache pollution!
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn copy_large_file_direct<F>(
    src: &Path,
    tmp: &Path,
    size: u64,
    mtime: Option<SystemTime>,
    created: Option<SystemTime>,
    opts: CopyOptions,
    cancel: &AtomicBool,
    on_chunk: &mut F,
) -> io::Result<(u64, Option<blake3::Hash>, bool)>
where
    F: FnMut(u64),
{
    use crate::util::to_wide_null;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, SetEndOfFile, SetFilePointerEx, WriteFile, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_FLAG_SEQUENTIAL_SCAN,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    struct AlignedBuf {
        ptr: *mut u8,
        len: usize,
    }
    impl Drop for AlignedBuf {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe { VirtualFree(self.ptr as *mut std::ffi::c_void, 0, MEM_RELEASE) };
            }
        }
    }

    let sector = opts.sector_size.max(4096);
    let chunk_size = ((opts.large_chunk_bytes.max(1024 * 1024) + sector - 1) / sector) * sector;

    let src_w = to_wide_null(src);
    let tmp_w = to_wide_null(tmp);

    let h_src = unsafe {
        CreateFileW(
            src_w.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN,
            std::ptr::null_mut(),
        )
    };
    if h_src == INVALID_HANDLE_VALUE {
        return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
    }
    let _src_guard = HandleGuard(h_src);

    let h_dst = unsafe {
        CreateFileW(
            tmp_w.as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_NO_BUFFERING,
            std::ptr::null_mut(),
        )
    };
    if h_dst == INVALID_HANDLE_VALUE {
        return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
    }
    let dst_guard = HandleGuard(h_dst);

    // Pre-allocate sector-aligned extents upfront to prevent fragmentation & fail fast on ENOSPC
    let aligned_total = ((size + sector as u64 - 1) / sector as u64) * sector as u64;
    unsafe {
        let mut new_pos: i64 = 0;
        if SetFilePointerEx(h_dst, aligned_total as i64, &mut new_pos, FILE_BEGIN) != 0 {
            let _ = SetEndOfFile(h_dst);
            let _ = SetFilePointerEx(h_dst, 0, &mut new_pos, FILE_BEGIN);
        }
    }

    let raw_ptr = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            chunk_size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        ) as *mut u8
    };
    if raw_ptr.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "VirtualAlloc failed for Direct IO buffer",
        ));
    }
    let abuf = AlignedBuf {
        ptr: raw_ptr,
        len: chunk_size,
    };

    let mut hasher = if opts.verify_hash {
        Some(blake3::Hasher::new())
    } else {
        None
    };

    let mut total_written = 0u64;
    while total_written < size {
        if cancel.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Cancelled"));
        }

        let mut bytes_read: u32 = 0;
        let ok_r = unsafe {
            ReadFile(
                h_src,
                abuf.ptr,
                abuf.len as u32,
                &mut bytes_read,
                std::ptr::null_mut(),
            )
        };
        if ok_r == 0 {
            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        if bytes_read == 0 {
            break;
        }

        let valid_bytes = (bytes_read as u64).min(size - total_written) as usize;
        if let Some(h) = hasher.as_mut() {
            let slice = unsafe { std::slice::from_raw_parts(abuf.ptr, valid_bytes) };
            h.update(slice);
        }

        // Direct IO requires writes to be a multiple of sector_size
        let write_len = ((bytes_read as usize + sector - 1) / sector) * sector;
        if write_len > bytes_read as usize {
            unsafe {
                std::ptr::write_bytes(abuf.ptr.add(bytes_read as usize), 0, write_len - bytes_read as usize);
            }
        }

        let mut bytes_written: u32 = 0;
        let ok_w = unsafe {
            WriteFile(
                h_dst,
                abuf.ptr,
                write_len as u32,
                &mut bytes_written,
                std::ptr::null_mut(),
            )
        };
        if ok_w == 0 || bytes_written as usize != write_len {
            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }

        total_written += valid_bytes as u64;
        on_chunk(valid_bytes as u64);
    }

    // Close unbuffered handle, then open cached handle briefly to set exact EOF + mtime
    drop(dst_guard);

    let ext_tmp = to_extended_path(tmp);
    let final_file = std::fs::OpenOptions::new().write(true).open(&ext_tmp)?;
    final_file.set_len(size)?;
    let _ = set_handle_times(&final_file, mtime, created);
    drop(final_file);

    Ok((total_written, hasher.map(|h| h.finalize()), true))
}

#[cfg(not(windows))]
#[allow(clippy::too_many_arguments)]
fn copy_large_file_direct<F>(
    src: &Path,
    tmp: &Path,
    size: u64,
    mtime: Option<SystemTime>,
    created: Option<SystemTime>,
    opts: CopyOptions,
    cancel: &AtomicBool,
    on_chunk: &mut F,
) -> io::Result<(u64, Option<blake3::Hash>, bool)>
where
    F: FnMut(u64),
{
    copy_streamed_buffered(
        src,
        tmp,
        size,
        mtime,
        created,
        opts.large_chunk_bytes.min(4 * 1024 * 1024),
        opts.verify_hash,
        cancel,
        on_chunk,
    )
}

// ============================================================================
// OS-NATIVE FILE HELPERS
// ============================================================================

#[cfg(windows)]
fn open_sequential_read(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_SEQUENTIAL_SCAN;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(to_extended_path(path))
}

#[cfg(not(windows))]
fn open_sequential_read(path: &Path) -> io::Result<File> {
    File::open(path)
}

#[cfg(windows)]
fn open_sequential_create(path: &Path, _size: u64) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_SEQUENTIAL_SCAN;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
        .open(to_extended_path(path))
}

#[cfg(not(windows))]
fn open_sequential_create(path: &Path, _size: u64) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

#[cfg(windows)]
fn preallocate_file(file: &File, size: u64) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileAllocationInfo, SetFileInformationByHandle, FILE_ALLOCATION_INFO,
    };

    if size == 0 {
        return Ok(());
    }
    let info = FILE_ALLOCATION_INFO {
        AllocationSize: size as i64,
    };
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle() as HANDLE,
            FileAllocationInfo,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<FILE_ALLOCATION_INFO>() as u32,
        )
    };
    if ok == 0 {
        // Non-fatal fallback
        let _ = file.set_len(size);
    }
    Ok(())
}

#[cfg(not(windows))]
fn preallocate_file(file: &File, size: u64) -> io::Result<()> {
    let _ = file.set_len(size);
    Ok(())
}

fn set_handle_times(
    file: &File,
    mtime: Option<SystemTime>,
    created: Option<SystemTime>,
) -> io::Result<()> {
    let mut times = std::fs::FileTimes::new();
    let mut any = false;
    if let Some(mt) = mtime {
        times = times.set_modified(mt);
        any = true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTimesExt;
        if let Some(ct) = created {
            times = times.set_created(ct);
            any = true;
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::FileTimesExt;
        if let Some(ct) = created {
            times = times.set_created(ct);
            any = true;
        }
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = created;

    if any {
        file.set_times(times)?;
    }
    Ok(())
}

pub fn set_readonly(path: &Path, readonly: bool) {
    let ext = to_extended_path(path);
    if let Ok(meta) = std::fs::metadata(&ext) {
        let mut perms = meta.permissions();
        if perms.readonly() != readonly {
            perms.set_readonly(readonly);
            let _ = std::fs::set_permissions(&ext, perms);
        }
    }
}

/// Atomically promote `tmp` over `dst`.
#[cfg(windows)]
fn atomic_replace(tmp: &Path, dst: &Path) -> io::Result<()> {
    use crate::util::to_wide_null;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    // If destination exists and is read-only, clear readonly so MoveFileExW succeeds
    if to_extended_path(dst).exists() {
        set_readonly(dst, false);
    }

    let tmp_w = to_wide_null(tmp);
    let dst_w = to_wide_null(dst);
    let ok = unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_replace(tmp: &Path, dst: &Path) -> io::Result<()> {
    std::fs::rename(tmp, dst)
}
