# `carve` — Safety, Native IO Architecture & Build Guide

This document covers how `carve` protects against accidental data loss, how its native IO engine stays fast for both small and large files, and how to build and test from source.

---

## Safety Guarantees

Data loss is treated as the worst possible failure mode:

- **Always Review First**: Every run performs a read-only pre-flight scan and opens the interactive review TUI before writing or deleting anything.
- **Strict Path & Nesting Protection**: Canonicalizes paths using Win32 `GetFinalPathNameByHandleW` and OS `(volume_id, file_id)` / ancestor identity checks to block identical or nested source/destination paths—even when disguised via NTFS directory junctions, symlinks, `subst`, mapped drives, or missing nested targets. Drive and UNC share roots are also blocked unless `--allow-root` is passed.
- **Atomic Copy-and-Swap**: Every file is written to a hidden sibling staging file (`.carve.<id>.<seq>.tmp`), size-checked (and optionally BLAKE3-verified with `--verify`), checked for mid-copy source mutations, and atomically promoted via `MoveFileExW` / `rename`. An interrupted copy never leaves a half-written or truncated destination file.
- **Copy-First, Delete-Last**: All moves, copies, and updates finish before any orphaned destination files are removed. Pressing `Esc` during execution triggers a **Safe Cancel** that skips all pending deletions.
- **High-Impact Confirmation Gate**: Large deletions, empty-source wipe hazards (e.g., an unmounted drive appearing empty), and destination-newer overwrites require typing the destination folder name (or `WIPE <N>`) to unlock execution.
- **Destination-Newer Regression Detection**: Existing destination files whose modification time is newer than the source file are explicitly flagged as `▲ NEWER IN DEST` in the Overview, Deletions tab, Warnings tab, and Confirmation modal.
- **Protected Unreadable Subtrees & Cloud-Only Files**:
  - If a source folder cannot be read (`Access Denied`), matching destination entries under it are marked **protected** and never deleted.
  - On Windows, `WIN32_FIND_DATAW.dwReserved0` is inspected to distinguish true symlinks/junctions (skipped safely) from locally hydrated OneDrive/WOF/Dedup files (mirrored normally) and cloud-only placeholders (`RECALL_ON_DATA_ACCESS` / `OFFLINE`, skipped by default while protecting any existing local destination copy).
- **Quarantine & Recycle Bin Modes**: Press `d` in the review screen (or pass `--delete-mode quarantine` / `--delete-mode recycle`) to move removed files to `<DST>\.carve-trash\<timestamp>\` or the OS Recycle Bin instead of permanent deletion.
- **Structured Audit Logs**: Every run records actions and errors to a JSONL log under `%USERPROFILE%\.carve\logs\`.

---

## Native IO Architecture

Small files and large files have different bottlenecks—small files are syscall/metadata-bound, while large files are sequential-bandwidth and page-cache-bound. `carve` probes source and destination storage types (`SSD/NVMe`, `HDD`, `Network/SMB`) and routes work across specialized lanes:

- **Parallel Native Directory Scanner & `ChangeTime` Anomaly Guard**:
  - **Windows**: Uses `NtQueryDirectoryFile(FileFullDirectoryInformation)` with a 64 KB bulk buffer (falling back to `FindFirstFileExW` + `FIND_FIRST_EX_LARGE_FETCH`) across a work-stealing thread pool. This retrieves file size, `LastWriteTime`, NTFS **`ChangeTime`**, attributes, and reparse tags for hundreds of entries in a single kernel call—zero per-file `stat()` calls.
  - **Forged-`mtime` Detection (Zero Scan Overhead)**: After each completed mirror, `carve` saves a compact per-pair baseline cache under `%USERPROFILE%\.carve\state\`. On future runs, if a source file's NTFS `ChangeTime` (or Unix `ctime`) moved since the last mirror even though its `size` and `mtime` appear unchanged (e.g., `exiftool -P` or VeraCrypt preserve-timestamp edits), `carve` automatically triggers a targeted full-file `BLAKE3` check on *only* that touched file.
  - **Storage Auto-Tuning**: Probes `GetDriveTypeW` and `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceSeekPenaltyProperty`) to tune concurrency automatically for SSD/NVMe, spinning HDDs, or SMB shares.
- **Two-Stage Move & Rename Lane**:
  - Matches `CopyNew` + `DeleteFile` candidates by `(size, mtime)` and verifies identity with a fast **64 KB `BLAKE3` edge hash** (head 32 KB + middle 16 KB + tail 16 KB + file size, or full-file `BLAKE3` for files `<= 128 KB` or when `--verify` is set).
  - Pure whole-directory moves execute as a single instant `O(1)` OS rename (`MoveFileExW`); individual file moves break swap cycles (`A ↔ B`) automatically and fall back to atomic copy if a rename fails.
- **Small-IO Lane (`< 256 KB`)**: High-concurrency worker pool with reusable thread-local buffers, single-open `FILE_FLAG_SEQUENTIAL_SCAN`, and timestamps applied on the open handle before closing.
- **Med-IO Lane (`256 KB – 16 MB`)**: Pre-allocated destination extents (`FileAllocationInfo`) + 1 MB chunked streaming.
- **Large-IO Lane (`>= 16 MB`)**: Win32 Direct Unbuffered IO (`FILE_FLAG_NO_BUFFERING`) using `VirtualAlloc` sector-aligned buffers and extent pre-allocation to avoid OS page-cache thrashing, with exact tail truncation and seamless buffered fallback on filesystems that reject Direct IO.
- **Fast POSIX-Semantics Deletion (Windows)**: Uses `SetFileInformationByHandle(FileDispositionInfoEx)` with `FILE_DISPOSITION_FLAG_POSIX_SEMANTICS` for immediate namespace removal, falling back cleanly when unavailable.

---

## Building & Testing

### Standard (MSVC on Windows, Linux, or macOS)

Requires Rust **1.88+** (and Visual Studio C++ Build Tools on Windows):

```powershell
cargo test --locked
cargo build --release --locked
```

### Windows without Visual Studio Build Tools (`x86_64-pc-windows-gnullvm`)

If you do not have Visual Studio C++ Build Tools (or MSYS2/MinGW-w64) installed, you can build using Rust's `x86_64-pc-windows-gnu` toolchain with the `x86_64-pc-windows-gnullvm` target and `rust-lld.exe`.

Because `winapi` links against a few Windows import libraries not bundled in `gnullvm`'s `self-contained` folder, the snippet below stages them directly from Cargo's crate cache into `target\gnullvm-libs` before building:

```powershell
# 1. Install the GNU toolchain and gnullvm target (one-time)
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup +stable-x86_64-pc-windows-gnu target add x86_64-pc-windows-gnullvm

# 2. Fetch crates and stage the 6 winapi import libraries into target\gnullvm-libs
cargo fetch --locked --target x86_64-pc-windows-gnullvm
New-Item -ItemType Directory -Force target\gnullvm-libs | Out-Null
$winapiLib = (Get-ChildItem "$env:USERPROFILE\.cargo\registry\src\*\winapi-x86_64-pc-windows-gnu-*\lib" | Select-Object -First 1).FullName
foreach ($lib in @("advapi32", "cfgmgr32", "gdi32", "msimg32", "opengl32", "winspool")) {
    Copy-Item "$winapiLib\libwinapi_$lib.a" "target\gnullvm-libs\lib$lib.a"
}

# 3. Run tests and build the release binary
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:USERPROFILE\.rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin;" + $env:PATH
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER = "rust-lld.exe"
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_RUSTFLAGS = "-C link-self-contained=yes -L native=target\gnullvm-libs"

cargo +stable-x86_64-pc-windows-gnu test --locked --target x86_64-pc-windows-gnullvm
cargo +stable-x86_64-pc-windows-gnu build --release --locked --target x86_64-pc-windows-gnullvm
```

---

## Related Docs

- [README.md](README.md) — Quick start and UI color guide
- [SPEC.md](SPEC.md) — Full design specification
