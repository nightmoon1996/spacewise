//! Parallel, read-only folder scan. Links are never followed.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rayon::prelude::*;

use crate::winfs::{self, ATTR_CLOUD, Entry};

/// Files at least this big are kept individually; smaller ones are summed per folder.
pub const BIG_FILE: u64 = 1024 * 1024;

pub const HAS_CARGO_TOML: u8 = 1;
pub const HAS_CACHEDIR_TAG: u8 = 2;
pub const HAS_PACKAGE_JSON: u8 = 4;
pub const HAS_LOCKFILE: u8 = 8;
pub const HAS_EGSTORE: u8 = 16;
pub const HAS_RUSTC_INFO: u8 = 32;

#[derive(Debug, Default)]
pub struct Dir {
    pub name: String,
    /// Bytes on disk, including everything below.
    pub size: u64,
    pub files: u64,
    pub id: u64,
    pub markers: u8,
    /// This folder itself could not be listed.
    pub unreadable: bool,
    pub dirs: Vec<Dir>,
    pub big_files: Vec<File>,
    pub small_size: u64,
    pub small_count: u64,
    pub unreadable_total: u64,
    pub links_total: u64,
    /// Online-only cloud folders that were not opened.
    pub cloud_total: u64,
}

#[derive(Debug)]
pub struct File {
    pub name: String,
    pub size: u64,
    pub id: u64,
}

#[derive(Debug)]
pub struct Scan {
    pub root_path: PathBuf,
    pub root: Dir,
    pub cancelled: bool,
}

#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub cancel: AtomicBool,
    pub current: Mutex<String>,
}

struct Ctx<'a> {
    progress: &'a Progress,
    seen: Vec<Mutex<HashSet<u64>>>,
}

impl Ctx<'_> {
    /// False if this file was already counted through another hard link.
    fn first_sighting(&self, id: u64) -> bool {
        id == 0
            || self.seen[(id % self.seen.len() as u64) as usize]
                .lock()
                .unwrap()
                .insert(id)
    }
}

pub fn scan(root: &Path, progress: &Progress) -> Result<Scan, String> {
    // Resolve the chosen folder once, so picking a junction scans its target.
    let handle =
        std::fs::canonicalize(root).map_err(|e| format!("Cannot open {}: {e}", root.display()))?;
    let mut text = winfs::strip_verbatim(&handle.to_string_lossy()).to_string();
    if text.len() == 2 {
        text.push('\\');
    }
    let root_path = PathBuf::from(text);
    let info = winfs::stat(&root_path)
        .map_err(|e| format!("Cannot read {} (error {e})", root_path.display()))?;
    let ctx = Ctx {
        progress,
        seen: (0..64).map(|_| Mutex::new(HashSet::new())).collect(),
    };
    let name = root_path.to_string_lossy().into_owned();
    let root = walk(&ctx, &root_path, name, info.id);
    if root.unreadable {
        return Err(format!("{} could not be read.", root_path.display()));
    }
    Ok(Scan {
        root_path,
        root,
        cancelled: progress.cancel.load(Ordering::Relaxed),
    })
}

fn valid_cachedir_tag(path: &Path) -> bool {
    const SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
    let mut buf = [0u8; SIGNATURE.len()];
    std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok()
        && buf == SIGNATURE
}

fn marker(dir: &Path, entry: &Entry, name: &str) -> u8 {
    if entry.is_dir() {
        return if name == ".egstore" { HAS_EGSTORE } else { 0 };
    }
    match name {
        "cargo.toml" => HAS_CARGO_TOML,
        ".rustc_info.json" => HAS_RUSTC_INFO,
        "package.json" => HAS_PACKAGE_JSON,
        "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "bun.lockb" | "bun.lock" => {
            HAS_LOCKFILE
        }
        "cachedir.tag"
            if entry.attributes & (ATTR_CLOUD | winfs::ATTR_REPARSE) == 0
                && valid_cachedir_tag(&dir.join(&entry.name)) =>
        {
            HAS_CACHEDIR_TAG
        }
        _ => 0,
    }
}

/// Evidence markers for one folder, read fresh from disk.
pub fn markers_of(path: &Path) -> u8 {
    winfs::list(path)
        .map(|entries| markers_in(path, &entries))
        .unwrap_or(0)
}

/// Evidence markers from a listing already read.
pub fn markers_in(path: &Path, entries: &[Entry]) -> u8 {
    entries.iter().fold(0, |m, e| {
        m | marker(path, e, &e.name.to_string_lossy().to_lowercase())
    })
}

fn walk(ctx: &Ctx, path: &Path, name: String, id: u64) -> Dir {
    let mut dir = Dir {
        name,
        id,
        ..Default::default()
    };
    if ctx.progress.cancel.load(Ordering::Relaxed) {
        return dir;
    }
    let Ok(entries) = winfs::list(path) else {
        dir.unreadable = true;
        dir.unreadable_total = 1;
        return dir;
    };
    if let Ok(mut current) = ctx.progress.current.try_lock() {
        *current = path.to_string_lossy().into_owned();
    }
    let mut subdirs = Vec::new();
    let mut bytes = 0;
    let mut count = 0;
    for entry in entries {
        let name = entry.name.to_string_lossy().into_owned();
        dir.markers |= marker(path, &entry, &name.to_lowercase());
        if entry.is_dir() {
            if entry.attributes & ATTR_CLOUD != 0
                && entry.attributes & winfs::ATTR_RECALL_ON_OPEN != 0
            {
                dir.cloud_total += 1;
                continue;
            }
            // Unpopulated cloud folders would have to be fetched to be listed.
            if entry.is_reparse() {
                dir.links_total += 1;
            } else {
                subdirs.push((path.join(&entry.name), name, entry.id));
            }
            continue;
        }
        count += 1;
        // A second hard link to the same data takes no extra room.
        let size = if entry.allocated > 0 && !ctx.first_sighting(entry.id) {
            0
        } else {
            entry.allocated
        };
        bytes += size;
        if size >= BIG_FILE {
            dir.big_files.push(File {
                name,
                size,
                id: entry.id,
            });
        } else {
            dir.small_size += size;
            dir.small_count += 1;
        }
    }
    ctx.progress.files.fetch_add(count, Ordering::Relaxed);
    ctx.progress.bytes.fetch_add(bytes, Ordering::Relaxed);
    dir.dirs = subdirs
        .into_par_iter()
        .map(|(p, n, id)| walk(ctx, &p, n, id))
        .collect();
    dir.size = bytes;
    dir.files = count;
    for child in &dir.dirs {
        dir.size += child.size;
        dir.files += child.files;
        dir.unreadable_total += child.unreadable_total;
        dir.links_total += child.links_total;
        dir.cloud_total += child.cloud_total;
    }
    dir.dirs.sort_unstable_by_key(|d| std::cmp::Reverse(d.size));
    dir.big_files
        .sort_unstable_by_key(|f| std::cmp::Reverse(f.size));
    dir
}
