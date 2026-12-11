use crate::config::DeleteMode;
use crate::engine::io_native::set_readonly;
use crate::scan::QUARANTINE_DIR_NAME;
use crate::util::to_extended_path;
use std::io;
use std::path::{Path, PathBuf};

pub fn quarantine_root_for(dst_root: &Path, stamp: &str) -> PathBuf {
    dst_root.join(QUARANTINE_DIR_NAME).join(stamp)
}

pub fn delete_file_safe(
    dst_root: &Path,
    abs_file: &Path,
    rel_path: &str,
    mode: DeleteMode,
    quarantine_stamp: &str,
) -> io::Result<()> {
    match mode {
        DeleteMode::Permanent => delete_file_permanent(abs_file),
        DeleteMode::Quarantine => {
            let q_target = crate::scan::join_rel(&quarantine_root_for(dst_root, quarantine_stamp), rel_path);
            if let Some(parent) = q_target.parent() {
                std::fs::create_dir_all(to_extended_path(parent))?;
            }
            move_to_quarantine(abs_file, &q_target)
        }
        DeleteMode::Recycle => {
            trash::delete(abs_file).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
        }
    }
}

pub fn delete_empty_dir_safe(
    dst_root: &Path,
    abs_dir: &Path,
    rel_path: &str,
    mode: DeleteMode,
    quarantine_stamp: &str,
) -> io::Result<()> {
    let ext = to_extended_path(abs_dir);
    if !ext.exists() {
        return Ok(());
    }
    set_readonly(abs_dir, false);
    match mode {
        DeleteMode::Permanent => std::fs::remove_dir(&ext),
        DeleteMode::Quarantine => {
            // Files were already moved; remove empty dir or ensure empty dir exists in quarantine
            let q_target = crate::scan::join_rel(&quarantine_root_for(dst_root, quarantine_stamp), rel_path);
            let _ = std::fs::create_dir_all(to_extended_path(&q_target));
            std::fs::remove_dir(&ext)
        }
        DeleteMode::Recycle => {
            // Only recycle empty dir if it still exists
            std::fs::remove_dir(&ext)
        }
    }
}

/// Fast permanent file deletion: clears read-only if set, then uses Win32 POSIX-semantics
/// disposition delete (immediate namespace removal even if AV/indexer holds a read handle)
/// with automatic fallback to `std::fs::remove_file`.
#[cfg(windows)]
fn delete_file_permanent(path: &Path) -> io::Result<()> {
    use crate::util::to_wide_null;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FileDispositionInfoEx, SetFileInformationByHandle, DELETE,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO_EX, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    set_readonly(path, false);

    let wide = to_wide_null(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle != INVALID_HANDLE_VALUE {
        let info = FILE_DISPOSITION_INFO_EX {
            Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfoEx,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
            )
        };
        unsafe { CloseHandle(handle) };
        if ok != 0 {
            return Ok(());
        }
    }

    std::fs::remove_file(to_extended_path(path))
}

#[cfg(not(windows))]
fn delete_file_permanent(path: &Path) -> io::Result<()> {
    set_readonly(path, false);
    std::fs::remove_file(path)
}

#[cfg(windows)]
fn move_to_quarantine(src: &Path, dst: &Path) -> io::Result<()> {
    use crate::util::to_wide_null;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING};

    set_readonly(src, false);
    let src_w = to_wide_null(src);
    let dst_w = to_wide_null(dst);
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING) };
    if ok == 0 {
        return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
    }
    Ok(())
}

#[cfg(not(windows))]
fn move_to_quarantine(src: &Path, dst: &Path) -> io::Result<()> {
    set_readonly(src, false);
    std::fs::rename(src, dst)
}
