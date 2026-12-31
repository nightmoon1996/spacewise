# Spacewise

See what is taking space on a Windows 11 PC, and remove only what you tick and confirm.

[![CI](https://github.com/nightmoon1996/spacewise/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/nightmoon1996/spacewise/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/nightmoon1996/spacewise?include_prereleases)](https://github.com/nightmoon1996/spacewise/releases)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)
![Platform: Windows 11](https://img.shields.io/badge/platform-Windows%2011-0078D4)
[![Rust 1.96+](https://img.shields.io/badge/rust-1.96%2B-orange)](Cargo.toml)

![Spacewise showing the biggest items in a made-up demo folder](docs/screenshot.png)

It explains things in plain words. No administrator rights, no network, no telemetry. It never asks you to close your apps.

## Download

Get the Windows x64 zip from the [releases page](https://github.com/nightmoon1996/spacewise/releases), unzip it and run `spacewise.exe`. It is not code-signed, so Windows SmartScreen may warn. You can check the zip against `SHA256SUMS.txt` with `Get-FileHash <zip>`.

**This is an early version** that has not yet cleaned real data, and some cleanup is permanent. Read [limits and warning](#limits-and-warning) first.

## What it does

- **Biggest items**: whole things (a game, a cache, a `node_modules`) ranked by size.
- **Folders**: a tree sorted by size, with Show in Explorer.
- **What grew**: compares with the previous scan of the same drive or folder. Snapshots are kept in `%LOCALAPPDATA%\Spacewise`.
- Three groups: **Safe to delete** (circle), **Your call** (triangle), **Don't touch** (square). Anything unrecognised is "Unknown" under Your call.

## How it decides what is safe

| Kind | What happens |
|---|---|
| Recognised caches, lock-file `node_modules`, Rust `target` carrying Cargo's own marker files | Deleted permanently, only after a confirmation that says so |
| Everything else you tick, including a `target` that only sits beside `Cargo.toml` | Recycle Bin. If it cannot go there, it stays where it is |
| Installed programs | Their own uninstaller (program and command shown first), or Windows Installed apps when several share a folder |
| Windows.old, update cache, WinSxS, hibernation file, Recycle Bin | Opens the Windows page; Spacewise deletes nothing |

Files in use are skipped and everything else is cleaned. You are never asked to close an app.

**Temporary files.** Temp is not only scratch space (Git Bash's `/tmp` is this folder), so anything Spacewise does not positively know to be disposable is kept. The confirmation lists every top-level entry, those to be deleted first, then those that stay with the reason. Nothing that is not marked "will be deleted" on that list is removed, and a list older than five minutes is made again before you can confirm.

- A loose file is deleted only if it is `.tmp`, `.temp`, `.log`, `.etl`, `.dmp`, `.mdmp` or `.hdmp`.
- **A folder is kept unless its structure proves it disposable.** What it merely contains is not enough. The only proofs are:
  - a program unpacked by PyInstaller: `_MEI` plus digits, holding `base_library.zip` or a `python*.dll`. Documents, videos or a project file at its top keep it anyway;
  - a browser profile left by a script: it has `Local State` and `Default\Preferences`, holds only what a Chromium browser puts there, is not signed in to an account, has no bookmarks, saved passwords or extension that someone added, and nothing in it was written more than a day after it was made;
  - a download of installer packages: at least 95% of its bytes are `.vsix`, `.msi`, `.msp`, `.msu`, `.cab`, `.msix`, `.appx` (or bundle) or `.nupkg` files, and everything else is a log, a `.tmp`, or an `.exe` or `.zip` inside a Visual Studio payload folder (`name.<20 hex digits>`);
  - nothing but empty folders.
- On top of that, a folder stays if it holds a `.git`, `.hg` or `.svn` repository, cannot be read completely, is online-only, or anything in it is in use, changed in the last 24 hours or queued for the next restart.
- A link to a folder in Temp is kept.

The rules are in `src/userwork.rs`. What can still be lost: whatever is inside a folder that matches one of the proofs, for example a file a script saved into its browser profile's cache.

**Whole or nothing.** Just before the first file of such a folder is deleted, every file in it is marked for deletion and the mark is taken straight back. Windows refuses the mark for a mapped or running file even when nothing has it open, and then the whole folder is left as it was. `node_modules`, `target`, package folders (NuGet, Cargo sources, Yarn, Gradle), Temp entries and Chromium's linked cache files are checked first, then renamed to `name.spacewise-removing-N`, then checked again for anything written since the first check, and only then deleted. If something stops the deletion, the name is put back and the result says what is left and where. Closing the window during a cleanup asks it to stop, finishes the folder it is on, then closes. If Spacewise is killed or the PC dies mid-delete, a folder with that suffix can remain. The next scan lists it; Spacewise never deletes it on its own.

**Cancel** stops at the next safe point. What is already removed stays removed, and a folder that is being deleted is finished first.

**Protected content.** A folder is refused if it sits inside, or contains, a game, an installed program, a Docker/WSL disk or anything else in Don't touch (including `ProgramData\Microsoft`), or if it cannot be read completely.

**Recycle Bin.** Before each item, Spacewise asks Windows how full that drive's bin is. If adding the item would pass the limit (which would make Windows discard older things), it is left in place.

**OneDrive.** Removing a synced item also removes it from the cloud and your other devices; the screen says so before you confirm.

The rules are one table in `src/rules.rs`. Protected places are enforced in `src/safety.rs` and `src/survey.rs` and re-checked just before deletion.

## Limits and warning

- This is an early version. It has been tested on throwaway files, but it has not yet cleaned real data.
- Some cleanup is permanent and cannot be undone (see [How removal works](#how-it-decides-what-is-safe)). Read the confirmation screen, and keep a backup of anything you cannot lose.
- It comes with no warranty (see [LICENSE](LICENSE)).
- Windows only.

### Known limits

- If Spacewise is killed in the instant between marking a file and taking the mark back, that one file is deleted. If Windows ever refused to take a mark back, Spacewise says so, deletes nothing else there, and that one file goes when Spacewise closes.
- A file mapped after that check, before it is reached, is skipped, and the folder is then only partly removed. The result says where the rest is.
- A normal account cannot see everything (restore points, file system records, locked folders), so the total is lower than what Windows reports. The difference and the unreadable folders are shown.
- The age and contents rules for Temp are a judgement, not proof that nothing inside is wanted. Read the list before confirming.
- A folder is kept if the PC clock was changed while it was being checked, or if a program file in it has a path too long for Windows to be asked about.
- The checks are not a lock. A cache emptied file by file can gain files while it is being emptied, and those not held open are deleted with the rest. A whole folder is checked again after being renamed, so a late writer would need to find its new name. A folder going to the Recycle Bin is checked, then moved: something written between the two goes to the bin with it, and can be restored from there.
- A held file is found by trying to open it exclusively. A running program or loaded library can have no open handle, so Windows' Restart Manager is also asked, only about read-only program files (`.exe`, `.dll`, `.pyd`, `.node`, `.sys` and similar, or anything starting with the Windows program header). It reports what it can see from a normal account.
- Programs are found from the registry (install location, icon and uninstaller paths) and `AppData\Local\Programs`. A portable program that is registered nowhere shows as Unknown. A registered path inside one of your own project folders protects that project from removal.
- Synced SharePoint and Teams libraries are found from the OneDrive client's registry entries; this has not been tried against a real one.
- Skipping cloud-only files is by file attributes and has not been tested against a real OneDrive folder.
- Hard-linked files are counted once, under whichever folder is read first, so WinSxS and Windows may split differently from other tools.
- Deleting a pnpm store may free less than shown, because projects link to the same files.
- Steam, Epic, Docker and WSL are recognised by folder layout and file names.
- A scan is held in memory and is not updated live; scan again after changes.
- A built exe is not code-signed, so Windows SmartScreen may warn if it is copied from elsewhere.

## Build from source

You need [Rust](https://rustup.rs) (1.96 or newer, with the default MSVC toolchain). In PowerShell, from the project folder:

```
cargo build --release
.\target\release\spacewise.exe
```

If you have set `CARGO_TARGET_DIR`, the exe is under that folder instead of `target`.

Optional arguments: `--scan C:\`, `--theme dark|light`, `--tab folders|grew`.

`cargo test` runs the tests. They work in a throwaway fake PC under your temp folder. One test sends a few tiny files of its own to the real Recycle Bin.

`cargo run --release --example scanbench -- C:\` times a read-only scan and prints totals per rule. With `--temp` it reports what the Temp rules would delete and keep, by reason and file type, without file names.

## Contributing

Bug reports and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); report security problems as described in [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE). Dependencies keep their own licences. A built exe embeds the default fonts from `egui` (`epaint_default_fonts`, under the SIL Open Font License 1.1 and the Ubuntu Font Licence 1.0), so include those notices if you distribute one.
