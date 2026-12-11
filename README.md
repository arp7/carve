# `carve`

A fast, safety-first terminal UI (TUI) for mirroring one folder to another (`SOURCE -> DESTINATION`).

`carve` copies new and updated files, detects moved folders/files to rename them instantly, and deletes destination files that no longer exist in the source—always showing you a collapsed folder overview before making any changes.

---

## Download & Install

Grab the standalone **`carve.exe`** (Windows) or macOS/Linux archive from the **[Releases](https://github.com/arp7/carve/releases)** page—no installation or runtime required. *(Prebuilt binaries are unsigned, so Windows SmartScreen may ask you to click **More info → Run anyway**.)*

Or build from source (requires Rust 1.88+):

```powershell
cargo install --git https://github.com/arp7/carve --locked
```

## Usage

```powershell
carve "D:\Photos\MasterLibrary" "E:\PhotoBackup"
```

Want a read-only preview first? Add `--dry-run`:

```powershell
carve "D:\Photos\MasterLibrary" "E:\PhotoBackup" --dry-run
```

Run `carve --help` for the full list of command-line options (such as Quarantine mode, `--verify`, and `--exclude`).

---

## Overview

![carve TUI Pre-Flight Plan Preview](docs/ui-preview.svg)

### What the Symbols & Colors Mean

Every status uses both a **distinct symbol/label** and a **color**, and destructive rows are shown in **bold** so the interface stays readable without relying on color alone:

- **`+` / `ALL NEW`** *(Green)* — New files or folders that don't exist in the destination yet. Safe pure additions.
- **`↪` / `MOVE`** *(Purple)* — Verified moved or renamed files/folders (matched by size, timestamp, and `BLAKE3` content hash). Renamed instantly in place with zero bytes re-copied.
- **`~` / `UPDATE`** *(Blue)* — Existing destination files that will be updated with a newer or changed version from the source.
- **`-` / `DEL DIR` / `MIXED -`** *(Bold Red)* — Destination files or folders that will be **deleted** (and `MIXED -` folders that contain deletions). Press `2` to review all deletions in one place.
- **`▲ NEWER IN DEST`** *(Bold Amber)* — **Attention required**: a file in the *destination* is newer than the *source* and would be overwritten. Also used for skipped cloud-only files (`☁ CLOUD`) and symlinks (`↗ SYMLINK`).

> **Accessibility:** Pass `--theme accessible` (high-contrast colorblind-safe Okabe-Ito palette), `--no-color`, or set the standard `NO_COLOR` environment variable—or press `t` in the review screen to switch themes live.

---

## Basic Controls

- `↑` / `↓` (or `j` / `k`) — Move selection
- `Enter` / `→` / `←` — Expand or collapse a folder (`c` collapses all)
- `1` `2` `3` `4` — Switch tabs (Overview, Deletions, Copies/Moves, Warnings)
- `d` — Switch delete mode (Delete Mode / Quarantine Mode / Recycle-Bin Mode)
- `i` — Toggle the detail sidebar for the selected folder or file
- `P` (`Shift+P`) — Open the confirmation prompt to start mirroring
- `Esc` — Safe cancel during a run (skips pending deletions)
- `?` / `q` — Help / Quit

---

## Safety & Architecture

`carve` never writes or deletes without showing you the plan first, blocks nested or identical source/destination paths (including via symlinks and NTFS junctions), stages every copy atomically before swapping, and runs deletions last.

For full details on **Safety Guarantees**, **Native IO Architecture**, and **Building & Testing**, see **[ARCHITECTURE.md](ARCHITECTURE.md)**.

---

## License

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE.txt](LICENSE.txt) for details.
