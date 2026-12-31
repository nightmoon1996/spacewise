//! A compact record of folder sizes per scanned place, to show what grew.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::env::key;
use crate::scan::{Dir, Scan};

const KEEP_DIR: u64 = 20 * 1024 * 1024;
const KEEP_FILE: u64 = 100 * 1024 * 1024;

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct Snapshot {
    pub root: String,
    pub taken: u64,
    pub total: u64,
    /// Path relative to the root, to bytes on disk.
    pub entries: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Growth {
    pub path: String,
    /// `None`: not recorded last time (new, or too small to be kept).
    pub before: Option<u64>,
    pub after: u64,
}

impl Growth {
    pub fn delta(&self) -> u64 {
        self.after - self.before.unwrap_or(0)
    }
}

fn collect(dir: &Dir, prefix: &str, out: &mut BTreeMap<String, u64>) {
    let join = |name: &str| {
        if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}\\{name}")
        }
    };
    for d in dir.dirs.iter().filter(|d| d.size >= KEEP_DIR) {
        let p = join(&d.name);
        collect(d, &p, out);
        out.insert(p, d.size);
    }
    for f in dir.big_files.iter().filter(|f| f.size >= KEEP_FILE) {
        out.insert(join(&f.name), f.size);
    }
}

pub fn take(scan: &Scan) -> Snapshot {
    let mut entries = BTreeMap::new();
    collect(&scan.root, "", &mut entries);
    Snapshot {
        root: key(&scan.root_path),
        taken: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        total: scan.root.size,
        entries,
    }
}

/// Biggest growth first. A folder is left out when one item inside explains most of it.
pub fn diff(old: &Snapshot, new: &Snapshot, at_least: u64) -> Vec<Growth> {
    let grown: Vec<Growth> = new
        .entries
        .iter()
        .filter_map(|(path, &after)| {
            let before = old.entries.get(path).copied();
            (after.saturating_sub(before.unwrap_or(0)) >= at_least).then(|| Growth {
                path: path.clone(),
                before,
                after,
            })
        })
        .collect();
    let mut out: Vec<Growth> = grown
        .iter()
        .filter(|parent| {
            let prefix = format!("{}\\", parent.path);
            !grown.iter().any(|child| {
                child.path.starts_with(&prefix) && child.delta() >= parent.delta() / 5 * 4
            })
        })
        .cloned()
        .collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.delta()));
    out.truncate(200);
    out
}

fn file_for(data_dir: &Path, root: &str) -> PathBuf {
    // FNV-1a: stable across versions, unlike the standard hasher.
    let hash = root.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    data_dir.join("snapshots").join(format!("{hash:016x}.json"))
}

pub fn load(data_dir: &Path, root: &Path) -> Option<Snapshot> {
    let k = key(root);
    let text = std::fs::read(file_for(data_dir, &k)).ok()?;
    let s: Snapshot = serde_json::from_slice(&text).ok()?;
    (s.root == k).then_some(s)
}

pub fn save(data_dir: &Path, snapshot: &Snapshot) -> std::io::Result<()> {
    let file = file_for(data_dir, &snapshot.root);
    std::fs::create_dir_all(data_dir.join("snapshots"))?;
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(snapshot)?)?;
    std::fs::rename(tmp, file)
}
