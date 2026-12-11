# `carve` — High-Performance, Safety-First Directory Mirroring TUI

**Status:** Draft Specification v1.0  
**Target Stack:** Rust (`ratatui` + `crossterm` + native Win32 / POSIX IO)  
**Primary Platform:** Windows 10/11 (NTFS, ReFS, exFAT, SMB 3.x)  
**Secondary Platforms:** macOS (APFS, SMB), Linux (ext4, XFS, Btrfs, NFS/SMB)  

---

## 1. Executive Summary & Design Philosophy

`carve` is a fast, native terminal user interface (TUI) application for one-way directory mirroring (`SRC -> DST`) that brings the destination directory into exact alignment with the source—copying new files, updating changed files, and deleting destination files/folders that no longer exist in the source.

`carve` is built around four non-negotiable pillars:

1. **Zero Unintentional Data Loss**: Every run performs a read-only pre-flight diff and presents a human-friendly, reviewable plan before a single byte is written or deleted. Destructive actions require explicit confirmation, use atomic file staging so interrupted copies never corrupt existing files, and enforce circuit breakers against common catastrophes (nested paths, unmounted/empty source drives, mass deletions, and destination-newer regressions).
2. **Maximally Collapsed Folder-Level Visibility**: Users should understand the impact of mirroring 100,000 files in 5 seconds, not by scrolling through 100,000 lines. Homogeneous subtrees collapse to their highest ancestor, unchanged folders are hidden by default, single-child directory chains compress automatically, and deletions get a dedicated audit view.
3. **Live, Actionable Execution Telemetry**: During execution, users see exactly which files and folders are actively being copied across each IO lane, total bytes/files copied, exact remaining bytes/files, live throughput (with sparkline), and ETA.
4. **Native Workload-Aware IO Performance**: Small files (e.g., XMP sidecars, configs, thumbnails) are metadata- and latency-bound; large files (e.g., RAW photos, 4K/8K video, disk images) are bandwidth- and cache-bound. `carve` detects underlying storage characteristics and splits transfers across specialized native OS IO pipelines.

---

## 2. CLI Interface & Invocation

While `carve` is primarily an interactive TUI, it accepts clean CLI flags for launching directly into a scan or configuring safety defaults.

```text
carve <SOURCE> <DESTINATION> [OPTIONS]
```

### Arguments & Flags

| Flag | Default | Description |
|---|---|---|
| `<SOURCE>` | *(required)* | Source directory to mirror from. |
| `<DESTINATION>` | *(required)* | Destination directory to mirror into. Created only after confirmation if it does not yet exist. |
| `--compare <mode>` | `meta` | Diff strategy: `meta` (size + mtime), `checksum` (size + BLAKE3 hash), `size-only`. |
| `--verify` | `false` | Read back and verify BLAKE3 hash of every copied/updated file before atomic commit. |
| `--delete-mode <mode>` | `permanent` | How orphaned destination files are removed: `permanent`, `quarantine` (move to `<DST>/.carve-trash/<timestamp>/`), or `recycle` (OS Recycle Bin / Trash). |
| `--delete-order <order>` | `after` | `after` (default: copy/update all files first, delete orphans last) or `before` (delete orphans first to free space; shows extra warning). |
| `--max-delete-pct <N>` | `20` | Deletion percentage of destination files that triggers the High-Impact Confirmation Gate (`0`–`100`). |
| `--max-delete-count <N>` | `500` | Deletion file count that triggers the High-Impact Confirmation Gate. |
| `--exclude <glob>` | *(none)* | Repeatable `.gitignore`-style exclusion pattern (matched against relative paths). |
| `--symlinks <mode>` | `skip` | Reparse point / symlink handling: `skip` (default and only mode in v1; symlinks and directory junctions are skipped safely). |
| `--threads <N>` | `auto` | Override automatic IO concurrency tuning. |
| `--no-direct-io` | `false` | Disable unbuffered Direct IO (`FILE_FLAG_NO_BUFFERING` / `O_DIRECT`) for large files. |
| `--no-move-detect` | `false` | Disable automatic move/rename detection (treat moves as delete + copy). |
| `--hydrate-cloud` | `false` | Allow reading cloud-only placeholder files (e.g., OneDrive Files On-Demand) instead of skipping them. |
| `--theme <mode>` | `default` | Color palette theme: `default`, `accessible` (Okabe-Ito colorblind-safe), or `mono`. |
| `--no-color` | `false` | Disable all ANSI colors (equivalent to `--theme mono`; also honors `NO_COLOR`). |
| `--no-state` | `false` | Disable NTFS `ChangeTime` / baseline state cache (pure stateless comparison). |
| `--log <path>` | auto | Write structured JSONL audit log of every action and error. |
| `--dry-run` | `false` | Run pre-flight scan and open TUI review in read-only mode (execution disabled). |
| `--allow-root` | `false` | Explicitly permit a filesystem/drive root as source or destination (still subject to nesting checks). |

> **Design Rule:** There is intentionally **no `--yes` / `--force` flag** in v1 interactive mode that bypasses the deletion summary and confirmation gate. Unattended/headless automation (if added later) must require an explicit manifest hash or signed policy file rather than a blind `-y`.

---

## 3. Data Safety, Validation & Error Checking

Data loss is the worst possible failure mode. Every check below runs during **Phase 0 (Pre-Flight Validation)** and is enforced continuously during scanning and execution.

### 3.1 Path Canonicalization & Nesting Prevention

`carve` **MUST reject** any invocation where `SOURCE` and `DESTINATION` are identical or nested within each other—even when disguised via relative paths, symlinks, NTFS directory junctions, volume mount points, `subst` drives, mapped network drives, 8.3 short names, or mixed casing.

#### Canonicalization Pipeline
1. **Existence & Type Check**:
   - `SOURCE` must exist, be a directory (not a file or broken symlink), and be readable.
   - If `DESTINATION` exists, it must be a directory (not a regular file). If `DESTINATION` does not exist yet, canonicalize its nearest existing ancestor directory and re-append the remaining normalized path components.
2. **OS-Native Canonical Resolution**:
   - **Windows**:
     - Open handle with `CreateFileW(..., FILE_FLAG_BACKUP_SEMANTICS)` and call `GetFinalPathNameByHandleW(..., FILE_NAME_NORMALIZED | VOLUME_NAME_GUID)` AND `VOLUME_NAME_DOS`.
     - This transparently resolves: symlinks, NTFS junctions, `subst` drives, mapped SMB drives (`Z:\photos` → `\\?\UNC\nas\media\photos`), 8.3 short names (`PHOTOL~1` → `PhotoLibrary`), and `..` traversal.
     - Extract Volume Identity (`GetFileInformationByHandle` → `dwVolumeSerialNumber`, `nFileIndexHigh`, `nFileIndexLow`, or `GetFileInformationByHandleEx` `FileIdInfo` 128-bit ID on NTFS/ReFS).
   - **macOS / Linux**:
     - Resolve via `realpath()` / `std::fs::canonicalize()` and extract `(st_dev, st_ino)`.
3. **Containment / Overlap Rules** (normalized component-by-component comparison; case-insensitive on case-insensitive volumes, case-sensitive on case-sensitive volumes):
   - **Same Directory**: `canon(SRC) == canon(DST)` OR `(vol_id, file_id)` match → **HARD BLOCK**.
   - **Destination inside Source**: `canon(DST)` starts with `canon(SRC) + SEP` → **HARD BLOCK** (would cause infinite recursive self-copy).
   - **Source inside Destination**: `canon(SRC)` starts with `canon(DST) + SEP` → **HARD BLOCK** (mirroring would attempt to delete the source folder itself!).
   - **Ancestor Symlink Escape**: Walk every ancestor of both `SRC` and `DST` and verify no reparse point causes an indirect containment loop.
   - **In-Tree Reparse Point Guard**: During scanning, any symlink/junction found inside `SRC` or `DST` is inspected; directory symlinks/junctions are **never followed** by default and are surfaced in the `Warnings` tab.

### 3.2 Destructive-Event Circuit Breakers

| Guardrail | Trigger Condition | System Behavior |
|---|---|---|
| **Root Path Guard** | `SRC` or `DST` is a drive/volume root (`C:\`, `/`, `\\server\share`) without `--allow-root` | **Hard Block** with clear explanation. |
| **Empty Source Guard** | `SRC` contains `0` files while `DST` contains `>= 1` files | **Critical Danger Lock**: Banner warns that source may be an unmounted drive/NAS or wrong folder. Requires explicit unlock phrase `WIPE <N>`. |
| **Destination-Newer Regression** | An existing destination file has a strictly newer `mtime` than the source file (beyond filesystem timestamp granularity tolerance) | Flagged separately with `⚠ DEST NEWER` badge in Review, listed in Warnings & Deletions audit, and highlighted in Confirmation Modal. |
| **High-Impact Deletion Gate** | Deletions exceed `--max-delete-pct` (default `20%`) OR `--max-delete-count` (default `500`) OR `> 50 GB` | Confirmation modal escalates from simple confirm to typing the exact destination folder name (e.g., `PhotoBackup`). |
| **Free Space Preflight** | Required disk headroom exceeds destination volume free space (`GetDiskFreeSpaceExW` / `statvfs`) | Displays exact shortfall in Review; blocks start unless space is freed or user opts into `--delete-order before` (if net delta fits). |
| **Source Unreadable Subtree Protection** | A folder in `SRC` returns `Access Denied` or IO error during scan | **CRITICAL SAFETY RULE:** Never infer that files inside an unreadable source folder were "deleted"! All corresponding destination entries under that unreadable folder are marked **PROTECTED (SKIPPED)**, never scheduled for deletion. |

### 3.3 Atomic Writes, Crash Safety & Cancellation

1. **Staging Temp Files (Copy-and-Swap)**:
   - Every new or updated file is written to a hidden sibling staging file: `<dst_dir>/.carve.<run_id>.<seq>.tmp`.
   - File timestamps (`mtime`), attributes, and size verification are applied to the staging handle before closing.
   - Only after `bytes_written == expected_src_size` (and optional BLAKE3 read-back verification if `--verify` is enabled) is the staging file atomically promoted over the target via:
     - **Windows**: `SetFileInformationByHandle` (`FileRenameInfoEx` with `FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS`, falling back to `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`).
     - **Unix**: `rename(2)` (atomic on POSIX filesystems).
   - **Result**: If power fails, a USB cable is yanked, or the user cancels mid-copy, existing destination files are **never** left half-written or truncated.
2. **Stale Staging Cleanup**:
   - On startup scan, any leftover `.carve.*.tmp` files from an earlier crashed run are detected, flagged separately as `Stale Temp File`, and cleaned up safely.
3. **Source-Mutation Detection**:
   - Record `(size, mtime)` before opening a source file and re-check after reading EOF. If the source file changed while being copied, discard the staging file, retry once, and if still changing, record a warning/error without corrupting the destination.
4. **Copy-First, Delete-Last Ordering (Default)**:
   - Phase 1 creates all needed directories.
   - Phase 2 copies new files and atomically replaces updated files.
   - Phase 3 deletes orphaned destination files and empty directories **only if Phase 2 succeeded for that subtree**.
   - If the user hits `Esc` (Safe Cancel) during Phase 2, in-flight writes finish or clean up their `.tmp` files and **zero deletions are executed**.
5. **Filesystem Portability & Edge-Case Checks (Windows-Primary)**:
   - **Long Paths (> 260 chars)**: All Win32 API calls use canonical `\\?\` or `\\?\UNC\` extended-length paths internally (supporting up to 32,767 UTF-16 code units regardless of Windows Registry `LongPathsEnabled`).
   - **Invalid Names / Reserved Device Names**: Detect filenames containing `< > : " | ? *`, trailing dots/spaces, or Windows reserved names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`) when targeting Windows/NTFS/exFAT and flag during pre-flight.
   - **Case Collisions**: When mirroring from a case-sensitive source to a case-insensitive destination, detect collisions (e.g., `Photo.jpg` and `photo.jpg` in the same folder) during pre-flight and block execution for those paths rather than silently overwriting one with the other.
   - **Timestamp Granularity**: Automatically detect destination filesystem type (`GetVolumeInformationByHandleW` / `statfs`). Apply 2-second mtime comparison tolerance on FAT32/exFAT and 100ns/1s tolerance on NTFS/SMB to prevent unnecessary re-copies.
   - **Transient File Locks**: Retry `ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION` up to 3 times with backoff (`100ms`, `400ms`, `1000ms`), then log cleanly and continue without crashing.

---

## 4. Diff Engine & Maximally Collapsed Folder Overview

### 4.1 Diff Classification

Every relative path across `SRC` and `DST` is classified into one of the following actions:

| Action | Badge | Meaning |
|---|---|---|
| `CopyNew` | `+ NEW` | Exists in `SRC`, absent in `DST`. |
| `UpdateNewer` | `~ UPD` | Exists in both; `SRC` differs (newer mtime, size, or checksum). |
| `UpdateDestNewer` | `! D>S` | Exists in both; differs, **and `DST` has a newer mtime than `SRC`**. Requires explicit visibility! |
| `DeleteFile` | `- DEL` | Exists in `DST`, absent in `SRC`. |
| `DeleteDir` | `- DIR` | Entire directory subtree exists in `DST`, absent in `SRC`. |
| `SkipProtected` | `? ERR` | Source subtree unreadable or path invalid; destination untouched. |
| `SkipSymlink` | `↗ LNK` | Symlink/junction skipped per policy. |
| `Unchanged` | `= OK ` | Identical per active comparison mode. |

### 4.2 Tree Rollup & Maximum-Collapse Algorithm

To satisfy *"show a folder level overview of which files will be copied and which ones will be deleted before the copy runs; overviews should be collapsed up as much as possible"*, `carve` builds an in-memory **Diff Summary Tree** where every directory node stores rolled-up aggregates of its entire subtree:

```rust
struct DirSummaryNode {
    rel_path: RelativePath,
    display_label: String,        // Supports single-child path compression
    state: CollapseState,         // Collapsed | Expanded
    homogeneity: SubtreeKind,     // AllNew | AllDelete | AllUpdate | Unchanged | Mixed
    // Recursive aggregates across entire subtree:
    new_files: u64,        new_bytes: u64,
    update_files: u64,     update_bytes: u64,
    dest_newer_files: u64,
    delete_files: u64,     delete_bytes: u64,
    unchanged_files: u64,  unchanged_bytes: u64,
    warning_count: u64,
    subdir_count: u64,
    children: Vec<TreeEntry>,
}
```

#### Collapsing Rules (Applied Bottom-Up Before Rendering)

1. **Rule 1 — Prune Unchanged Subtrees by Default**:
   - Any directory with `new_files == 0 && update_files == 0 && delete_files == 0 && warning_count == 0` is omitted from the default Overview tree.
   - A compact footer/pill summarizes them: `14 unchanged folders (18,420 files · 612 GB) hidden — press [u] to show`.
2. **Rule 2 — Collapse Homogeneous Subtrees to Highest Ancestor**:
   - If a directory is `AllNew` (`new_files > 0` and zero deletes/updates/unchanged/warnings), it renders as **one single collapsed row**:
     `▸ 2026-08-Iceland/           [ALL NEW]   +1,240 files (48.2 GB)   · 4 subdirs`
   - If a directory is `AllDelete` (`delete_files > 0` and absent from `SRC`), it renders as **one single collapsed row**:
     `▸ 2025-Old-Exports/          [DEL DIR]   -312 files (14.6 GB)     · 8 subdirs`
   - Expanding (`→` / `Enter`) lazily reveals its immediate children, which themselves remain collapsed at their subfolder level.
3. **Rule 3 — Single-Child Path Compression (Chain Compaction)**:
   - If a directory `A` has zero direct file changes of its own and exactly **one** visible child directory `B` (after Rule 1 pruning), compact them into a single row `A/B/` (repeating recursively: e.g., `2026-10-Kyoto/RAW/Selects/`).
   - This eliminates deep ladders of empty wrapper folders when only a nested subfolder changed.
4. **Rule 4 — Default Depth = Collapsed Folder Level**:
   - Even `Mixed` directories (containing both copies and deletions) start **collapsed at the folder level**, displaying a compact triple badge: `+42  ~17  -29` and net bytes, with an amber/red indicator whenever `delete_files > 0` or `dest_newer_files > 0`.
   - Individual file rows are **never** shown until the user expands a folder, ensuring the initial overview stays maximally compact.
5. **Rule 5 — Dedicated Deletions Audit View (`Tab 2`)**:
   - Filters the tree strictly to nodes where `delete_files > 0 || dest_newer_files > 0` and re-runs Rules 1–4 on the filtered tree!
   - Result: Even if 50,000 files are being copied across 80 folders, the user can press `2` and immediately see every single folder/file facing deletion or `DEST NEWER` overwrite, maximally collapsed and impossible to miss.
   - Sorting in Deletions Audit defaults to **Largest Deleted Bytes First** (toggleable to alphabetical or most files).

---

## 5. High-Performance Native IO Engine

Small files and large files exhibit fundamentally different bottlenecks:
- **Small files (< 256 KB)**: Dominated by syscall latency, directory/MFT lock contention, handle open/close overhead, and network round-trip time (RTT).
- **Large files (>= 16 MB)**: Dominated by sequential disk/bus throughput, OS page cache thrashing (evicting working set RAM), fragmentation, and single-file stall time.

`carve` addresses both via a **Storage-Aware, Multi-Lane Native IO Architecture**.

### 5.1 Storage Topology Auto-Detection

Before planning worker counts, `carve` probes both `SOURCE` and `DESTINATION` volumes:

- **Windows**:
  - `GetDriveTypeW` → detects `DRIVE_REMOTE` (SMB/NAS) vs local fixed/removable.
  - `DeviceIoControl` with `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceSeekPenaltyProperty`) → distinguishes **SSD/NVMe** (`IncursSeekPenalty == false`) from **Spinning HDD** (`IncursSeekPenalty == true`).
  - `GetVolumeInformationByHandleW` → filesystem type (`NTFS`, `ReFS`, `exFAT`, `FAT32`) & sector size (`FileFsSectorSizeInformation` → physical & logical sector sizes for Direct IO alignment).
- **Linux**: `/sys/block/<dev>/queue/rotational` + `statfs()` (`SMB2_SUPER_MAGIC`, `NFS_SUPER_MAGIC`, `BTRFS_SUPER_MAGIC`, `XFS_SUPER_MAGIC`).
- **macOS**: `statfs()` + `IOKit` solid-state property (`kIOPropertyMediumTypeSolidStateKey`).

#### Automatic Concurrency Profiles

| Source → Destination Profile | Scanner Workers | Small-File Lane | Medium-File Lane | Large-File Lane | Large-File IO Mode |
|---|---:|---:|---:|---:|---|
| **NVMe / SSD → NVMe / SSD** | 16 | 16–24 | 4–6 | 2–3 | Overlapped Direct IO (8 MB × 3 buffers) |
| **SSD ↔ Spinning HDD** | 4 | 4 | 2 | 1 | Overlapped Direct IO (16 MB × 2 buffers) |
| **HDD → HDD (different disks)** | 4 | 4 | 2 | 1 | Overlapped Direct IO (16 MB × 2 buffers) |
| **HDD → HDD (same physical disk)** | 2 | 2 | 1 | 1 | Sequential Buffered (32 MB chunks to cut seeks) |
| **Local ↔ SMB 3.x / NAS** | 16 | 16–32 (hide RTT) | 4–8 | 2 | `CopyFile2` / Server-Side Copy (`FSCTL_SRV_COPYCHUNK`) or 4 MB pipelined async |

### 5.2 Fast Parallel Directory Enumeration (Scanner)

- **Windows**:
  - Uses `FindFirstFileExW` with `FindExInfoBasic` (omits 8.3 short-name generation/lookup) and `FIND_FIRST_EX_LARGE_FETCH` (increases kernel buffer size, cutting directory enumeration time by 2–4× on NTFS and up to 10× over SMB).
  - Work-stealing directory queue scans `SRC` and `DST` concurrently in parallel.
  - Avoids per-file `stat()` calls entirely because `WIN32_FIND_DATAW` already provides file size, `ftLastWriteTime`, attributes, and reparse tag!
- **macOS**:
  - Uses `getattrlistbulk()` to fetch directory entries + type + size + mtime in bulk syscalls.
- **Linux**:
  - Uses `getdents64` + `d_type` + batched `statx()` only for regular files.

### 5.3 Three-Tier Native Copy Pipelines

Every file scheduled for copy/update is routed into one of three lanes based on size:

#### Tier 1: Small Files (`< 256 KB`) — Latency & Metadata Optimized
- **Pre-created Directories**: All destination directories are created in topological order before workers start, eliminating redundant directory existence checks.
- **Zero-Extra-Open Metadata Preservation**: Open destination handle once (`CreateFileW` with `FILE_FLAG_SEQUENTIAL_SCAN`), pre-allocate size via `SetFileInformationByHandle(FileEndOfFileInfo)` if > 4 KB, write entire buffer in a single `WriteFile` syscall, set `SetFileTime` on the **same open handle**, and close once.
- **Reusable Thread-Local Buffers**: Zero heap allocations per file in the hot loop.
- **High Pipeline Concurrency**: Runs 16–32 workers on SSD/SMB to saturate IOPS and hide per-open metadata/network latency.

#### Tier 2: Medium Files (`256 KB – 16 MB`) — Balanced Throughput
- Uses pre-allocated destination extents + double-buffered 1 MB–2 MB sequential reads/writes (or `copy_file_range` on Linux, `fcopyfile` on macOS).
- Moderate concurrency (4–8 workers on SSD) to maximize bandwidth without causing excessive fragmentation.

#### Tier 3: Large Files (`>= 16 MB`) — Zero-Cache-Pollution Direct Async IO
- **Fast-Path Zero-Copy / Offload Checks (Attempted First)**:
  - **Windows ReFS / Dev Drive (same volume)**: `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (instant metadata CoW clone).
  - **Windows SMB 3.x (same server/share)**: `FSCTL_SRV_COPYCHUNK` / `CopyFile2` server-side offload.
  - **macOS APFS (same volume)**: `clonefile(2)`.
  - **Linux (same FS / Btrfs / XFS / NFS 4.2)**: `copy_file_range(2)` / `FICLONE` ioctl.
- **Windows Native Overlapped Direct IO Pipeline** (primary cross-volume large-file path):
  - Opens source and staging destination with `FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED` (bypasses Windows System File Cache so mirroring 200 GB of video never evicts desktop apps from RAM!).
  - Allocates page- and physical-sector-aligned ring buffers (`VirtualAlloc`, 4 MB–16 MB per slot, 2–4 buffers in flight per file).
  - Pre-allocates contiguous extents on destination via `SetFileInformationByHandle(FileAllocationInfo)` before streaming.
  - Drives concurrent overlapping reads from `SRC` and writes to `DST` via Windows **I/O Completion Ports (IOCP)** — while buffer `N` is writing to destination, buffer `N+1` is simultaneously reading from source!
  - Handles non-sector-aligned trailing bytes cleanly: writes aligned final block, then truncates to exact source byte length via `SetFileInformationByHandle(FileEndOfFileInfo)` on a cached handle (or `SetFileValidData` / buffered tail write).
  - Emits atomic progress updates on every completed chunk (e.g., every 4–8 MB), powering smooth real-time speed and progress reporting even on 50 GB single files.
  - Optional `--verify` / streaming hash: computes `BLAKE3` on the in-memory chunk buffer *while* it's hot in CPU L2/L3 cache (zero extra read pass for source!), then verifies destination read-back if `--verify` is enabled.
- **Linux / macOS Large-File Fallback**:
  - Linux: `fallocate()` + `O_DIRECT` (or `posix_fadvise(POSIX_FADV_DONTNEED)` after each 8 MB window) double-buffered pipeline.
  - macOS: `F_PREALLOCATE` + `F_NOCACHE` double-buffered 8 MB pipeline.

#### Hybrid Lane Scheduling
- On **SSD/NVMe**, the Small-File Lane and Large-File Lane run **concurrently** with bounded IO budgets so a single 30 GB video file never blocks thousands of 12 KB XMP files (and vice versa).
- On **Spinning HDDs**, `carve` switches to **Sequential Lane Mode**: sorts files by parent directory / physical locality and serializes large-file writes with minimal concurrency (`1` active large file) to avoid mechanical seek thrashing.

### 5.4 Fast & Safe Deletion Engine

- **Permanent Delete (Windows)**: Uses `SetFileInformationByHandle` with `FileDispositionInfoEx` (`FILE_DISPOSITION_DELETE | FILE_DISPOSITION_POSIX_SEMANTICS`, Win10 1809+) so deleted filenames vanish immediately from the namespace even if Windows Defender or Search Indexer briefly holds a read handle (prevents spurious `ERROR_DIR_NOT_EMPTY` when removing the parent folder!). Falls back to `DeleteFileW` / `RemoveDirectoryW`.
- **Quarantine Mode (`--delete-mode quarantine`)**: Atomically moves orphaned files/folders into `<DST>/.carve-trash/<YYYYMMDD-HHMMSS>/<rel_path>` via same-volume rename (O(1) instant, zero extra disk writes!).
- **Recycle Bin Mode (`--delete-mode recycle`)**: Batches deletions through Windows `IFileOperation` (or `trash` crate on macOS/Linux) so files remain recoverable from OS Trash.
- **Parallel Bottom-Up Removal**: Deletes leaf files concurrently (bounded pool), then removes now-empty directories strictly bottom-up. Never deletes a directory if any child deletion failed.

---

## 6. TUI Architecture & User Experience Flow

### 6.1 Application State Machine

```text
  [CLI Launch]
       │
       ▼
  ┌─────────────────────────┐    error    ┌──────────────────────────┐
  │ 1. Validate & Scan      │────────────▶│ 1b. Validation Blocked   │ (Exit)
  │ (Path safety + parallel │             │ (Nesting/Root/IO Error)  │
  │  metadata tree diff)    │             └──────────────────────────┘
  └───────────┬─────────────┘
              │ scan complete
              ▼
  ┌─────────────────────────┐
  │ 2. Pre-Flight Review    │◀── Tab 1: Overview (Collapsed)
  │    (Read-Only Plan)     │◀── Tab 2: Deletions Audit (Focused)
  │                         │◀── Tab 3: Copies & Updates
  │                         │◀── Tab 4: Warnings & Skipped
  └───────────┬─────────────┘
              │ user presses [P] Proceed
              ▼
  ┌─────────────────────────┐
  │ 3. Safety Confirmation  │ (Standard confirm OR High-Impact typed gate
  │    Modal                │  when deletions / dest-newer exceed thresholds)
  └───────────┬─────────────┘
              │ confirmed
              ▼
  ┌─────────────────────────┐
  │ 4. Live Execution       │ (Overall bar, Copied/Remaining bytes & files,
  │    Dashboard            │  Throughput sparkline, Active Small/Large IO
  │                         │  lanes, Folder feed, Pause / Safe-Cancel)
  └───────────┬─────────────┘
              │ complete or cancelled
              ▼
  ┌─────────────────────────┐
  │ 5. Completion & Audit   │ (Final totals, lane metrics, error inspector,
  │    Summary              │  JSONL audit log path, re-scan or quit)
  └─────────────────────────┘
```

### 6.2 Visual Design & Accessibility Rules

- **Semantic Color + Symbol Redundancy**: Every status has BOTH a distinct ASCII/Unicode glyph AND a semantic color, so the interface remains 100% legible on monochrome terminals or for colorblind users:
  - `+` Green (`#3FB950`): New Copy
  - `~` Blue/Cyan (`#58A6FF`): Update / Overwrite
  - `!` Amber (`#D29922`): Warning / `DEST NEWER` / Skipped
  - `-` Red (`#F85149`): Delete File / Delete Directory
  - `=` Muted Gray (`#6E7681`): Unchanged / Secondary Metadata
- **Responsive Terminal Sizing**:
  - Minimum supported terminal size: `80 × 24`.
  - Optimal layout: `>= 108 × 32` (enables the side Inspector pane in Review and full 2-column lane telemetry in Live Execution; gracefully collapses Inspector into a bottom drawer or toggle on narrow terminals).
- **Decoupled 30 FPS Render Loop**:
  - The IO engine NEVER blocks on UI rendering, and UI rendering NEVER waits on IO locks.
  - Workers update lock-free `AtomicU64` byte/file counters and a bounded `crossbeam` ring buffer for active-file slots and log events; the TUI polls snapshots every `33ms`–`50ms` (20–30 FPS) with EMA-smoothed throughput and ETA calculations.

### 6.3 Keybindings

| Context | Keys | Action |
|---|---|---|
| **Global** | `q` / `Ctrl+C` | Quit (during execution, triggers Safe Cancel confirmation) |
| **Global** | `?` | Toggle help overlay |
| **Review** | `1` `2` `3` `4` / `Tab` | Switch tabs: Overview, Deletions, Copies & Updates, Warnings |
| **Review** | `↑`/`↓` or `j`/`k` | Move selection |
| **Review** | `→`/`Enter` / `←` | Expand / Collapse selected folder |
| **Review** | `c` / `e` | Collapse all to maximum rollup / Expand one level |
| **Review** | `u` | Toggle visibility of Unchanged folders |
| **Review** | `d` | Cycle Deletion Mode (`Permanent` ↔ `Quarantine` ↔ `Recycle Bin`) |
| **Review** | `/` | Filter tree by path/extension substring |
| **Review** | `i` | Toggle right-hand Detail Inspector pane |
| **Review** | `P` (Shift+P) | Open Safety Confirmation Modal to begin mirror |
| **Live** | `p` | Pause / Resume scheduling new files (active atomic ops finish cleanly) |
| **Live** | `e` | Toggle Live Errors & Warnings drawer |
| **Live** | `Esc` | Safe Cancel (abort pending work, clean `.tmp` files, skip deletion phase) |

---

## 7. Crate & Module Architecture (Rust)

```text
carve/
├── Cargo.toml
├── src/
│   ├── main.rs                  # CLI parsing (clap), terminal init/restore panic hook
│   ├── app.rs                   # TUI state machine & event loop (ratatui + crossterm)
│   ├── safety/
│   │   ├── mod.rs               # Validation pipeline coordinator
│   │   ├── canonical.rs         # OS-native canonical paths, Volume+FileId identity
│   │   ├── nesting.rs           # Ancestor/descendant/equal/reparse overlap checks
│   │   └── guards.rs            # Root guard, empty-source lock, disk space, name checks
│   ├── scan/
│   │   ├── mod.rs               # Parallel work-stealing scanner & diff classifier
│   │   ├── win32.rs             # FindFirstFileExW (FindExInfoBasic + LARGE_FETCH)
│   │   ├── unix.rs              # getattrlistbulk (macOS) / getdents64 (Linux)
│   │   └── storage.rs           # SSD/HDD/SMB/FS detection & concurrency auto-tuner
│   ├── tree/
│   │   ├── mod.rs               # DiffSummaryTree data structures
│   │   └── collapse.rs          # Homogeneous rollup, unchanged pruning, path compaction
│   ├── engine/
│   │   ├── mod.rs               # Hybrid multi-lane scheduler & phase orchestration
│   │   ├── small_io.rs          # Low-latency single-open cached small-file copier
│   │   ├── large_io_win.rs      # Win32 Overlapped Direct IO (IOCP) + CopyFile2 + ReFS/SMB offload
│   │   ├── large_io_unix.rs     # copy_file_range / clonefile / O_DIRECT / F_NOCACHE
│   │   ├── atomic.rs            # .carve.<id>.tmp staging, verify, atomic rename/replace
│   │   ├── delete.rs            # POSIX-semantics Win32 delete, Quarantine, Recycle Bin
│   │   └── metrics.rs           # Lock-free AtomicU64 counters, EMA speed, sparkline ring
│   ├── ui/
│   │   ├── mod.rs               # Theme, glyphs, responsive layout helpers
│   │   ├── scanning.rs          # Screen 1 & 1b (Scan + Blocked Error)
│   │   ├── review.rs            # Screen 2 & 3 (Overview, Deletions, Copies, Warnings)
│   │   ├── confirm.rs           # Screen 4 (Standard & High-Impact Safety Gate)
│   │   ├── progress.rs          # Screen 5 (Live Execution Dashboard)
│   │   └── summary.rs           # Screen 6 (Completion & Audit Log view)
│   └── audit/
│       └── log.rs               # Structured JSONL audit log writer
└── tests/
    ├── safety_nesting.rs        # Junctions, symlinks, UNC, subst, case, root tests
    ├── collapse_tree.rs         # Rollup, path compaction, deletions-only filter tests
    ├── atomic_copy.rs           # Crash/cancel integrity, dest-newer, small+large IO tests
    └── benches/
        └── io_throughput.rs     # Benchmarks: 10k small files & multi-GB large files
```

### Key Rust Dependencies
- **TUI**: `ratatui`, `crossterm`
- **CLI**: `clap` (derive)
- **Win32 Native IO**: `windows-sys` (minimal features: `Win32_Storage_FileSystem`, `Win32_System_IO`, `Win32_System_Ioctl`, `Win32_Foundation`)
- **Unix Native IO**: `rustix` / `libc`
- **Concurrency**: `crossbeam-channel`, `crossbeam-deque`, `parking_lot`
- **Hashing**: `blake3` (SIMD-accelerated AVX2/AVX-512/NEON)
- **Trash (Optional Recycle Mode)**: `trash`
- **Serialization / Audit Log**: `serde`, `serde_json`

---

## 8. Verification & Test Plan

Before any v1.0 release, `carve` must pass automated verification covering every safety and performance requirement:

1. **Path Nesting & Escape Test Suite (Windows + Unix)**:
   - Direct nesting (`A` vs `A\B`, `A\B` vs `A`), identical paths (`A` vs `A\.\`), case differences (`C:\Photos` vs `c:\photos`), relative paths, NTFS directory junctions pointing inside `SRC` or `DST`, `subst` virtual drives, `\\?\` prefixed paths, and UNC loopback (`\\localhost\C$\...`).
2. **Zero-Data-Loss Failure Injection Tests**:
   - Simulate write error / disk full mid-copy → assert existing destination file is byte-for-byte untouched and `.carve.*.tmp` is cleaned up.
   - Simulate unreadable source subdirectory (`Access Denied`) → assert corresponding destination files are **not** deleted.
   - Simulate user cancel during Copy phase → assert zero orphaned files are deleted.
   - Verify empty source against populated destination triggers Critical Danger Lock.
   - Verify `DEST NEWER` file is flagged distinctly and surfaced in both Warnings and Confirm modal.
3. **Tree Collapsing Unit Tests**:
   - 10,000 new files across 50 nested folders collapse to **1 row** (`[ALL NEW]`).
   - Entire orphaned subtree collapses to **1 row** (`[DEL DIR]`).
   - Single-child chains (`a/b/c/d`) with no sibling diffs compress to `a/b/c/d/`.
   - Mixed folders remain collapsed at folder level with exact rolled-up counts and expand cleanly on demand.
4. **Performance Benchmarks**:
   - **Small-File Benchmark**: 25,000 × 16 KB files (XMP/metadata workload) — verify Small-File Lane achieves >= 3× speedup over naive single-threaded `std::fs::copy`.
   - **Large-File Benchmark**: 4 × 4 GB files (video/RAW workload) — verify Overlapped Direct IO approaches hardware sequential ceiling while keeping OS page cache growth near zero.
   - **Hybrid Benchmark**: Mixed 10,000 small files + 10 GB large files — verify small files complete without head-of-line blocking behind large files.
