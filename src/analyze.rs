//! Turn the scanned tree into the "Biggest items" list: things, not thousands of files.

use std::path::{Path, PathBuf};

use crate::env::key;
use crate::rules::{Classifier, Hit, Info, Listing, Subject, UNKNOWN};
use crate::safety::Guard;
use crate::scan::{Dir, File, Scan};

#[derive(Clone)]
pub struct Item {
    pub path: PathBuf,
    pub size: u64,
    pub files: u64,
    pub id: u64,
    pub is_dir: bool,
    pub info: &'static Info,
    pub program: Option<usize>,
}

#[derive(Clone, Copy)]
pub struct Limits {
    /// Smallest unrecognised folder or file worth listing.
    pub unknown: u64,
    /// Smallest recognised thing worth listing.
    pub known: u64,
}

impl Limits {
    pub fn for_total(total: u64) -> Self {
        const MB: u64 = 1024 * 1024;
        Limits {
            unknown: (total / 1000).clamp(50 * MB, 500 * MB),
            known: 10 * MB,
        }
    }
}

struct Lister<'a> {
    classifier: &'a Classifier,
    guard: &'a Guard,
    limits: Limits,
    items: Vec<Item>,
}

impl Lister<'_> {
    fn push(
        &mut self,
        path: &Path,
        size: u64,
        files: u64,
        id: u64,
        is_dir: bool,
        hit: Option<Hit>,
    ) {
        self.items.push(Item {
            path: path.to_path_buf(),
            size,
            files,
            id,
            is_dir,
            info: hit.map_or(&UNKNOWN, |h| h.info),
            program: hit.and_then(|h| h.program),
        });
    }

    /// Returns how many of the folder's bytes are covered by listed items.
    fn folder(&mut self, dir: &Dir, path: &Path, parent_markers: u8, is_root: bool) -> u64 {
        let lower = key(path);
        let hit = self.classifier.classify(&Subject {
            path: &lower,
            is_dir: true,
            size: dir.size,
            markers: dir.markers,
            parent_markers,
        });
        let listing = hit.map(|h| h.info.listing);
        if listing == Some(Listing::Whole) && !is_root {
            if dir.size >= self.limits.known {
                self.push(path, dir.size, dir.files, dir.id, true, hit);
            }
            return dir.size;
        }
        let mut covered = 0;
        for child in &dir.dirs {
            covered += self.folder(child, &path.join(&child.name), dir.markers, false);
        }
        for file in &dir.big_files {
            covered += self.file(file, &path.join(&file.name), dir.markers);
        }
        match listing {
            Some(Listing::Remainder) => {
                let rest = dir.size.saturating_sub(covered);
                if rest >= self.limits.known {
                    self.push(path, rest, dir.files, dir.id, true, hit);
                    return dir.size;
                }
            }
            None if !is_root
                && covered == 0
                && dir.size >= self.limits.unknown
                && self.guard.check(&lower, false).is_ok() =>
            {
                self.push(path, dir.size, dir.files, dir.id, true, None);
                return dir.size;
            }
            _ => {}
        }
        covered
    }

    fn file(&mut self, file: &File, path: &Path, parent_markers: u8) -> u64 {
        let lower = key(path);
        let hit = self.classifier.classify(&Subject {
            path: &lower,
            is_dir: false,
            size: file.size,
            markers: 0,
            parent_markers,
        });
        let listed = match hit {
            Some(h) => h.info.listing == Listing::Whole && file.size >= self.limits.known,
            None => file.size >= self.limits.unknown && self.guard.check(&lower, false).is_ok(),
        };
        if listed {
            self.push(path, file.size, 1, file.id, false, hit);
            file.size
        } else {
            0
        }
    }
}

pub fn biggest(scan: &Scan, classifier: &Classifier, guard: &Guard, limits: Limits) -> Vec<Item> {
    let mut lister = Lister {
        classifier,
        guard,
        limits,
        items: Vec::new(),
    };
    let parent = scan
        .root_path
        .parent()
        .map(crate::scan::markers_of)
        .unwrap_or(0);
    // Scanning a recognised folder itself (say, a cache) should still list it.
    let root_is_item = classifier
        .classify(&Subject {
            path: &key(&scan.root_path),
            is_dir: true,
            size: scan.root.size,
            markers: scan.root.markers,
            parent_markers: parent,
        })
        .is_some_and(|h| h.info.listing == Listing::Whole);
    lister.folder(&scan.root, &scan.root_path, parent, !root_is_item);
    lister.items.sort_by_key(|i| std::cmp::Reverse(i.size));
    lister.items.truncate(500);
    lister.items
}
