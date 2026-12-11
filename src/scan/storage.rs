use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    Ssd,
    Hdd,
    Network,
    Unknown,
}

impl StorageKind {
    pub fn label(&self) -> &'static str {
        match self {
            StorageKind::Ssd => "SSD/NVMe",
            StorageKind::Hdd => "HDD",
            StorageKind::Network => "Network/SMB",
            StorageKind::Unknown => "Local Disk",
        }
    }
}

#[derive(Debug, Clone)]
pub struct IoProfile {
    pub src_kind: StorageKind,
    pub dst_kind: StorageKind,
    pub sector_size: usize,
    pub scan_workers: usize,
    pub small_workers: usize,
    pub med_workers: usize,
    pub large_workers: usize,
    pub use_direct_io: bool,
    pub large_chunk_bytes: usize,
}

impl IoProfile {
    pub fn detect(
        src: &Path,
        dst: &Path,
        same_volume: bool,
        thread_override: Option<usize>,
        no_direct_io: bool,
    ) -> Self {
        let src_kind = detect_storage_kind(src);
        let dst_kind = detect_storage_kind(dst);
        let sector_size = detect_sector_size(dst).max(detect_sector_size(src)).max(4096);

        let (mut scan_workers, mut small_workers, mut med_workers, mut large_workers, mut use_direct_io, large_chunk_bytes) =
            match (src_kind, dst_kind) {
                (StorageKind::Network, _) | (_, StorageKind::Network) => {
                    // Network SMB benefits from higher concurrency to hide RTT, and buffered/OS copy instead of unbuffered DirectIO
                    (12, 16, 6, 2, false, 4 * 1024 * 1024)
                }
                (StorageKind::Hdd, StorageKind::Hdd) if same_volume => {
                    // Same spinning disk: serialize IO with large chunks to minimize head seeks
                    (2, 2, 1, 1, false, 16 * 1024 * 1024)
                }
                (StorageKind::Hdd, _) | (_, StorageKind::Hdd) => {
                    (4, 4, 2, 1, true, 8 * 1024 * 1024)
                }
                _ => {
                    // SSD/NVMe -> SSD/NVMe (or Unknown local assumed modern flash)
                    let cpus = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(8);
                    let scan = cpus.clamp(4, 16);
                    let small = (cpus * 2).clamp(8, 24);
                    (scan, small, 4, 2, true, 8 * 1024 * 1024)
                }
            };

        if let Some(t) = thread_override {
            let t = t.max(1);
            scan_workers = t;
            small_workers = t;
            med_workers = (t / 2).max(1);
            large_workers = (t / 4).max(1);
        }

        if no_direct_io {
            use_direct_io = false;
        }

        Self {
            src_kind,
            dst_kind,
            sector_size,
            scan_workers,
            small_workers,
            med_workers,
            large_workers,
            use_direct_io,
            large_chunk_bytes,
        }
    }
}

#[cfg(windows)]
fn detect_storage_kind(path: &Path) -> StorageKind {
    use crate::util::display_path;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetDriveTypeW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, StorageDeviceSeekPenaltyProperty,
        DEVICE_SEEK_PENALTY_DESCRIPTOR, STORAGE_PROPERTY_QUERY,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let disp = display_path(path);
    if disp.starts_with(r"\\") {
        return StorageKind::Network;
    }

    let drive_letter = disp.as_bytes().first().copied().filter(|b| b.is_ascii_alphabetic());
    let Some(letter) = drive_letter else {
        return StorageKind::Unknown;
    };

    let root = format!("{}:\\", letter as char);
    let root_wide: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    const DRIVE_REMOTE: u32 = 4;
    let dt = unsafe { GetDriveTypeW(root_wide.as_ptr()) };
    if dt == DRIVE_REMOTE {
        return StorageKind::Network;
    }

    // Query seek penalty via \\.\X:
    let vol = format!(r"\\.\{}:", letter as char);
    let vol_wide: Vec<u16> = std::ffi::OsStr::new(&vol)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let handle = unsafe {
        CreateFileW(
            vol_wide.as_ptr(),
            0, // zero access suffices for IOCTL_STORAGE_QUERY_PROPERTY
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return StorageKind::Unknown;
    }

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let mut bytes_returned: u32 = 0;

    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut desc as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            &mut bytes_returned,
            std::ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(handle) };

    if ok != 0 {
        if desc.IncursSeekPenalty != 0 {
            StorageKind::Hdd
        } else {
            StorageKind::Ssd
        }
    } else {
        StorageKind::Unknown
    }
}

#[cfg(not(windows))]
fn detect_storage_kind(_path: &Path) -> StorageKind {
    StorageKind::Unknown
}

#[cfg(windows)]
fn detect_sector_size(path: &Path) -> usize {
    use crate::util::display_path;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceW;

    let disp = display_path(path);
    let Some(letter) = disp.as_bytes().first().copied().filter(|b| b.is_ascii_alphabetic()) else {
        return 4096;
    };
    let root = format!("{}:\\", letter as char);
    let root_wide: Vec<u16> = std::ffi::OsStr::new(&root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut spc = 0u32;
    let mut bps = 0u32;
    let mut free_c = 0u32;
    let mut total_c = 0u32;
    let ok = unsafe { GetDiskFreeSpaceW(root_wide.as_ptr(), &mut spc, &mut bps, &mut free_c, &mut total_c) };
    if ok != 0 && bps >= 512 && bps.is_power_of_two() {
        (bps as usize).max(4096)
    } else {
        4096
    }
}

#[cfg(not(windows))]
fn detect_sector_size(_path: &Path) -> usize {
    4096
}
