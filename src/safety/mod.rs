use crate::config::CliArgs;
use crate::util::display_path;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume_id: u64,
    pub file_id: u128,
}

#[derive(Debug, Clone)]
pub struct ValidatedPaths {
    pub input_src: PathBuf,
    pub input_dst: PathBuf,
    pub canonical_src: PathBuf,
    pub canonical_dst: PathBuf,
    pub dst_exists: bool,
    pub src_identity: Option<FileIdentity>,
    pub dst_identity: Option<FileIdentity>,
    pub dst_free_bytes: Option<u64>,
    pub dst_total_bytes: Option<u64>,
    pub same_volume: bool,
    pub dst_case_insensitive: bool,
    pub mtime_tolerance_secs: u64,
}

#[derive(Debug, Error, Clone)]
pub enum ValidationError {
    #[error("Source path does not exist: {path}")]
    SourceMissing { path: String },

    #[error("Source path is not a directory: {path}")]
    SourceNotDirectory { path: String },

    #[error("Source directory is not readable: {path} ({reason})")]
    SourceUnreadable { path: String, reason: String },

    #[error("Destination exists but is a file, not a directory: {path}")]
    DestinationNotDirectory { path: String },

    #[error("Cannot resolve destination ancestor directory for {path}: {reason}")]
    DestinationInvalidAncestor { path: String, reason: String },

    #[error("Source and destination resolve to the exact same directory")]
    SameDirectory {
        canonical_src: String,
        canonical_dst: String,
        detail: String,
    },

    #[error("Destination is nested INSIDE Source — mirroring would cause infinite recursive copying")]
    DestinationInsideSource {
        canonical_src: String,
        canonical_dst: String,
        detail: String,
    },

    #[error("Source is nested INSIDE Destination — mirroring would attempt to DELETE your source directory")]
    SourceInsideDestination {
        canonical_src: String,
        canonical_dst: String,
        detail: String,
    },

    #[error("Refusing to mirror to/from a filesystem root ({role}: {path}). Pass --allow-root only if you truly intend this.")]
    RootPathBlocked { role: &'static str, path: String },
}

impl ValidationError {
    pub fn headline(&self) -> &'static str {
        match self {
            Self::SourceMissing { .. } => "SOURCE DIRECTORY NOT FOUND",
            Self::SourceNotDirectory { .. } => "SOURCE IS NOT A DIRECTORY",
            Self::SourceUnreadable { .. } => "SOURCE IS UNREADABLE",
            Self::DestinationNotDirectory { .. } => "DESTINATION IS A FILE, NOT A DIRECTORY",
            Self::DestinationInvalidAncestor { .. } => "DESTINATION PATH INVALID",
            Self::SameDirectory { .. } => "SOURCE AND DESTINATION ARE THE SAME DIRECTORY",
            Self::DestinationInsideSource { .. } => "NESTED PATHS: DESTINATION IS INSIDE SOURCE",
            Self::SourceInsideDestination { .. } => "NESTED PATHS: SOURCE IS INSIDE DESTINATION",
            Self::RootPathBlocked { .. } => "FILESYSTEM ROOT BLOCKED FOR SAFETY",
        }
    }
}

/// Run the full Phase 0 validation pipeline before any scan or IO begins.
pub fn validate_paths(args: &CliArgs) -> Result<ValidatedPaths, ValidationError> {
    let input_src = args.source.clone();
    let input_dst = args.destination.clone();

    // 1. Verify source exists, is a directory, and can be read
    let src_meta = std::fs::metadata(&input_src).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ValidationError::SourceMissing {
                path: display_path(&input_src),
            }
        } else {
            ValidationError::SourceUnreadable {
                path: display_path(&input_src),
                reason: e.to_string(),
            }
        }
    })?;

    if !src_meta.is_dir() {
        return Err(ValidationError::SourceNotDirectory {
            path: display_path(&input_src),
        });
    }

    // Verify we can actually enumerate source
    std::fs::read_dir(&input_src).map_err(|e| ValidationError::SourceUnreadable {
        path: display_path(&input_src),
        reason: e.to_string(),
    })?;

    let canonical_src = canonicalize_existing(&input_src).map_err(|e| {
        ValidationError::SourceUnreadable {
            path: display_path(&input_src),
            reason: e.to_string(),
        }
    })?;
    let src_identity = get_file_identity(&canonical_src);

    // 2. Verify destination (may not exist yet — canonicalize nearest existing ancestor)
    let (canonical_dst, dst_exists, dst_identity) = match std::fs::metadata(&input_dst) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(ValidationError::DestinationNotDirectory {
                    path: display_path(&input_dst),
                });
            }
            let canon = canonicalize_existing(&input_dst).map_err(|e| {
                ValidationError::DestinationInvalidAncestor {
                    path: display_path(&input_dst),
                    reason: e.to_string(),
                }
            })?;
            let id = get_file_identity(&canon);
            (canon, true, id)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let canon = canonicalize_maybe_missing(&input_dst).map_err(|err| {
                ValidationError::DestinationInvalidAncestor {
                    path: display_path(&input_dst),
                    reason: err.to_string(),
                }
            })?;
            (canon, false, None)
        }
        Err(e) => {
            return Err(ValidationError::DestinationInvalidAncestor {
                path: display_path(&input_dst),
                reason: e.to_string(),
            });
        }
    };

    // 3. Root path guardrail (unless --allow-root)
    if !args.allow_root {
        if is_filesystem_root(&canonical_src) {
            return Err(ValidationError::RootPathBlocked {
                role: "SOURCE",
                path: display_path(&canonical_src),
            });
        }
        if is_filesystem_root(&canonical_dst) {
            return Err(ValidationError::RootPathBlocked {
                role: "DESTINATION",
                path: display_path(&canonical_dst),
            });
        }
    }

    // 4. Identity & Nesting containment checks
    check_disjoint(
        &canonical_src,
        &canonical_dst,
        src_identity.as_ref(),
        dst_identity.as_ref(),
    )?;

    // 5. Also verify no existing ancestor of destination shares identity with source (and vice versa)
    check_ancestor_identities(&canonical_src, &canonical_dst, src_identity.as_ref(), dst_identity.as_ref())?;

    // 6. Query volume properties & free disk space
    let space_probe = if dst_exists {
        canonical_dst.clone()
    } else {
        nearest_existing_ancestor(&canonical_dst).unwrap_or_else(|| canonical_dst.clone())
    };
    let (dst_free_bytes, dst_total_bytes) = get_disk_space(&space_probe);
    let same_volume = match (&src_identity, &dst_identity) {
        (Some(s), Some(d)) => s.volume_id == d.volume_id,
        (Some(s), None) => get_file_identity(&space_probe)
            .map(|d| s.volume_id == d.volume_id)
            .unwrap_or(false),
        _ => false,
    };

    let (dst_case_insensitive, mtime_tolerance_secs) = probe_fs_quirks(&space_probe);

    Ok(ValidatedPaths {
        input_src,
        input_dst,
        canonical_src,
        canonical_dst,
        dst_exists,
        src_identity,
        dst_identity,
        dst_free_bytes,
        dst_total_bytes,
        same_volume,
        dst_case_insensitive,
        mtime_tolerance_secs,
    })
}

/// Normalize a path into comparable segments for prefix/equality checks.
fn normalized_segments(path: &Path) -> Vec<String> {
    let s = display_path(path);
    let trimmed = s.trim_end_matches(|c| c == '\\' || c == '/');
    let case_fold = cfg!(windows) || cfg!(target_os = "macos");

    let mut segs = Vec::new();
    // Preserve UNC prefix distinctly
    if let Some(rest) = trimmed.strip_prefix(r"\\") {
        segs.push("__UNC__".to_string());
        for part in rest.split(|c| c == '\\' || c == '/').filter(|p| !p.is_empty()) {
            segs.push(if case_fold {
                part.to_lowercase()
            } else {
                part.to_string()
            });
        }
        return segs;
    }

    for part in trimmed.split(|c| c == '\\' || c == '/').filter(|p| !p.is_empty()) {
        segs.push(if case_fold {
            part.to_lowercase()
        } else {
            part.to_string()
        });
    }
    segs
}

fn check_disjoint(
    canonical_src: &Path,
    canonical_dst: &Path,
    src_id: Option<&FileIdentity>,
    dst_id: Option<&FileIdentity>,
) -> Result<(), ValidationError> {
    // Check OS-level (volume_id, file_id) identity first — catches hardlinks, subst, mapped drives, junctions
    if let (Some(s), Some(d)) = (src_id, dst_id) {
        if s == d {
            return Err(ValidationError::SameDirectory {
                canonical_src: display_path(canonical_src),
                canonical_dst: display_path(canonical_dst),
                detail: format!(
                    "Identical OS file identity (volume 0x{:X}, id 0x{:X})",
                    s.volume_id, s.file_id
                ),
            });
        }
    }

    let src_segs = normalized_segments(canonical_src);
    let dst_segs = normalized_segments(canonical_dst);

    if src_segs == dst_segs {
        return Err(ValidationError::SameDirectory {
            canonical_src: display_path(canonical_src),
            canonical_dst: display_path(canonical_dst),
            detail: "Both paths canonicalize to the exact same directory".to_string(),
        });
    }

    if dst_segs.len() > src_segs.len() && dst_segs[..src_segs.len()] == src_segs[..] {
        return Err(ValidationError::DestinationInsideSource {
            canonical_src: display_path(canonical_src),
            canonical_dst: display_path(canonical_dst),
            detail: "Canonical destination is a strict descendant of source".to_string(),
        });
    }

    if src_segs.len() > dst_segs.len() && src_segs[..dst_segs.len()] == dst_segs[..] {
        return Err(ValidationError::SourceInsideDestination {
            canonical_src: display_path(canonical_src),
            canonical_dst: display_path(canonical_dst),
            detail: "Canonical source is a strict descendant of destination".to_string(),
        });
    }

    Ok(())
}

/// Walk existing ancestors of DST checking against SRC's OS file identity (and vice versa).
/// Catches exotic mount points / bind mounts / junctions where path strings differ across mount points.
fn check_ancestor_identities(
    canonical_src: &Path,
    canonical_dst: &Path,
    src_id: Option<&FileIdentity>,
    dst_id: Option<&FileIdentity>,
) -> Result<(), ValidationError> {
    if let Some(sid) = src_id {
        let mut cur = canonical_dst.parent();
        while let Some(anc) = cur {
            if let Some(aid) = get_file_identity(anc) {
                if &aid == sid {
                    return Err(ValidationError::DestinationInsideSource {
                        canonical_src: display_path(canonical_src),
                        canonical_dst: display_path(canonical_dst),
                        detail: format!(
                            "Destination ancestor {} shares OS volume+file identity with Source",
                            display_path(anc)
                        ),
                    });
                }
            }
            cur = anc.parent();
        }
    }

    if let Some(did) = dst_id {
        let mut cur = canonical_src.parent();
        while let Some(anc) = cur {
            if let Some(aid) = get_file_identity(anc) {
                if &aid == did {
                    return Err(ValidationError::SourceInsideDestination {
                        canonical_src: display_path(canonical_src),
                        canonical_dst: display_path(canonical_dst),
                        detail: format!(
                            "Source ancestor {} shares OS volume+file identity with Destination",
                            display_path(anc)
                        ),
                    });
                }
            }
            cur = anc.parent();
        }
    }

    Ok(())
}

pub fn is_filesystem_root(path: &Path) -> bool {
    let s = display_path(path);
    let trimmed = s.trim_end_matches(|c| c == '\\' || c == '/');
    if trimmed.is_empty() {
        return true; // POSIX "/"
    }
    // Windows drive root: "C:" or "D:"
    if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
        return true;
    }
    // Windows UNC share root: "\\server\share"
    if let Some(rest) = trimmed.strip_prefix(r"\\") {
        let parts: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
        if parts.len() <= 2 {
            return true;
        }
    }
    false
}

fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

/// Canonicalize a path that may not exist yet by resolving its nearest existing ancestor
/// and re-appending normalized trailing components.
pub fn canonicalize_maybe_missing(path: &Path) -> std::io::Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };

    // Lexically collapse `.` and `..` before splitting missing suffix
    let lex = lexical_normalize(&abs);

    let mut cur = lex.as_path();
    let mut missing_tail = Vec::new();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            missing_tail.push(name.to_os_string());
            if let Some(parent) = cur.parent() {
                cur = parent;
            } else {
                break;
            }
        } else {
            break;
        }
    }

    let mut base = canonicalize_existing(cur)?;
    for part in missing_tail.into_iter().rev() {
        base.push(part);
    }
    Ok(base)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Validate a filename for Windows NTFS/exFAT portability issues.
pub fn validate_windows_filename(name: &str) -> Option<&'static str> {
    if name.is_empty() {
        return Some("Empty filename");
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return Some("Trailing space or dot is invalid on Windows");
    }
    const INVALID_CHARS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];
    if name.chars().any(|c| INVALID_CHARS.contains(&c) || (c as u32) < 32) {
        return Some("Contains character invalid on Windows filesystems");
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Some("Windows reserved device filename");
    }
    None
}

// ============================================================================
// OS-NATIVE IMPLEMENTATIONS (Windows & Unix)
// ============================================================================

#[cfg(windows)]
pub fn canonicalize_existing(path: &Path) -> std::io::Result<PathBuf> {
    use crate::util::to_wide_null;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, VOLUME_NAME_DOS,
    };

    let wide = to_wide_null(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0, // metadata-only handle, works even with restrictive ACLs
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return std::fs::canonicalize(path);
    }

    let mut buf = vec![0u16; 512];
    let len = unsafe {
        let n = GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        );
        if n as usize >= buf.len() {
            buf.resize(n as usize + 1, 0);
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        } else {
            n
        }
    };
    unsafe { CloseHandle(handle) };

    if len == 0 {
        return std::fs::canonicalize(path);
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
}

#[cfg(not(windows))]
pub fn canonicalize_existing(path: &Path) -> std::io::Result<PathBuf> {
    std::fs::canonicalize(path)
}

#[cfg(windows)]
pub fn get_file_identity(path: &Path) -> Option<FileIdentity> {
    use crate::util::to_wide_null;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    let wide = to_wide_null(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe { CloseHandle(handle) };

    if ok == 0 {
        return None;
    }
    let file_id = ((info.nFileIndexHigh as u128) << 32) | (info.nFileIndexLow as u128);
    Some(FileIdentity {
        volume_id: info.dwVolumeSerialNumber as u64,
        file_id,
    })
}

#[cfg(unix)]
pub fn get_file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some(FileIdentity {
        volume_id: meta.dev(),
        file_id: meta.ino() as u128,
    })
}

#[cfg(windows)]
pub fn get_disk_space(path: &Path) -> (Option<u64>, Option<u64>) {
    use crate::util::to_wide_null;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let wide = to_wide_null(path);
    let mut free_avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_avail,
            &mut total,
            &mut total_free,
        )
    };
    if ok != 0 {
        (Some(free_avail), Some(total))
    } else {
        (None, None)
    }
}

#[cfg(unix)]
pub fn get_disk_space(path: &Path) -> (Option<u64>, Option<u64>) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return (None, None);
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc == 0 {
        let free = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
        let total = (stat.f_blocks as u64).saturating_mul(stat.f_frsize as u64);
        (Some(free), Some(total))
    } else {
        (None, None)
    }
}

#[cfg(windows)]
fn probe_fs_quirks(path: &Path) -> (bool, u64) {
    use crate::util::to_wide_null;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetVolumeInformationByHandleW, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = to_wide_null(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return (true, 2);
    }

    let mut fs_name = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            handle,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    unsafe { CloseHandle(handle) };

    if ok != 0 {
        let nul = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
        let name = OsString::from_wide(&fs_name[..nul])
            .to_string_lossy()
            .to_uppercase();
        let tolerance = if name.contains("FAT") { 2 } else { 1 };
        (true, tolerance)
    } else {
        (true, 2)
    }
}

#[cfg(not(windows))]
fn probe_fs_quirks(_path: &Path) -> (bool, u64) {
    (cfg!(target_os = "macos"), 1)
}
