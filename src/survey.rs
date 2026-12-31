//! Look through a file or folder before anything is removed. Changes nothing that lasts.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use crate::clean::CleanProgress;
use crate::env::key;
use crate::rules::{Classifier, Group, Hit, Method, Subject};
use crate::safety::Guard;
use crate::scan;
use crate::userwork;
use crate::winfs::{
    self, ATTR_CLOUD, ATTR_DIRECTORY, ATTR_REPARSE, ERR_ACCESS_DENIED, ERR_LOCK, ERR_SHARING,
};

/// Temp entries touched more recently than this are left alone.
pub const RECENT_HOURS: i64 = 24;

pub fn is_busy(code: u32) -> bool {
    code == ERR_SHARING || code == ERR_LOCK
}

/// Is this the kind of thing Spacewise must never delete?
pub fn protected_title(hit: Option<Hit>) -> Option<&'static str> {
    let info = hit?.info;
    let guarded = info.group == Group::DontTouch
        || matches!(
            info.method,
            Method::Open(_) | Method::Uninstall | Method::Nothing
        );
    guarded.then_some(info.title)
}

/// Why nothing inside `path` may be removed: something above it is protected.
pub fn protected_ancestor(classifier: &Classifier, path: &Path) -> Option<String> {
    path.ancestors()
        .skip(1)
        .take_while(|a| a.parent().is_some())
        .find_map(|a| {
            protected_title(classifier.classify_on_disk(a))
                .map(|t| format!("It is inside something protected ({t}): {}", a.display()))
        })
}

/// Created, last written and metadata changed, read from an open handle. Unreadable or
/// future times count as recent.
pub fn recently_touched(handle: &winfs::Handle) -> bool {
    let Ok(times) = winfs::times(handle) else {
        return true;
    };
    let now = winfs::now();
    let newest = times.into_iter().max().unwrap_or(0);
    times.iter().any(|&t| t <= 0) || now - newest < RECENT_HOURS * 3600 * 10_000_000
}

/// Was anything in this folder created, written or changed after `since`? The folder's own
/// change time is ignored, because renaming it sets that. `None` if it cannot all be seen.
pub fn changed_since(root: &Path, since: i64) -> Option<bool> {
    fn look(path: &Path, since: i64, top: bool) -> Option<bool> {
        let handle = winfs::open(path, winfs::ACCESS_READ_ATTRIBUTES, winfs::SHARE_ALL).ok()?;
        let [created, written, changed] = winfs::times(&handle).ok()?;
        // A little slack upwards; a date far in the future was not written just now.
        let until = winfs::now() + 10_000_000;
        let fresh = |t: i64| t >= since && t <= until;
        if fresh(created) || fresh(written) || (!top && fresh(changed)) {
            return Some(true);
        }
        let info = winfs::handle_info(&handle).ok()?;
        if info.attributes & ATTR_DIRECTORY == 0 || info.attributes & ATTR_REPARSE != 0 {
            return Some(false);
        }
        for e in winfs::list(path).ok()? {
            if look(&path.join(&e.name), since, false)? {
                return Some(true);
            }
        }
        Some(false)
    }
    look(root, since, true)
}

#[derive(Default, Debug)]
pub struct Survey {
    /// Bytes on disk.
    pub allocated: u64,
    /// File lengths.
    pub logical: u64,
    pub busy_files: u64,
    pub busy_bytes: u64,
    pub denied: u64,
    pub unreadable: u64,
    pub cloud: u64,
    pub recent: bool,
    pub protected: Option<String>,
    /// Why this Temp entry looks like someone's own work.
    pub own_work: Option<&'static str>,
    pub cancelled: bool,
    /// Read-only program files, which only Windows can say are running or not.
    read_only: Vec<PathBuf>,
    /// Windows could not be asked about one of them.
    pub unchecked: u64,
}

impl Survey {
    pub fn incomplete(&self) -> bool {
        self.denied + self.unreadable + self.cloud + self.unchecked > 0
    }
}

/// Longest path the in-use question can be asked about.
const LONGEST_QUERY: usize = 259;
/// Files asked about at once, so progress shows and Cancel works in between.
const BATCH: usize = 32;

/// Could this file be running or loaded without anyone holding it open?
fn is_program(path: &Path) -> bool {
    const EXTENSIONS: &[&str] = &[
        "exe", "dll", "pyd", "node", "sys", "ocx", "cpl", "scr", "com", "drv", "ax", "mui",
    ];
    let by_name = path
        .extension()
        .is_some_and(|e| EXTENSIONS.contains(&e.to_string_lossy().to_lowercase().as_str()));
    by_name || {
        // Any other name, but a Windows program inside; unreadable counts as one.
        let mut head = [0u8; 2];
        match std::fs::File::open(path).and_then(|mut f| f.read(&mut head)) {
            Ok(n) => n == 2 && &head == b"MZ",
            Err(_) => true,
        }
    }
}

pub struct Surveyor<'a> {
    pub classifier: &'a Classifier,
    pub guard: &'a Guard,
    /// A Temp entry: also look at how recently everything was touched and whether it is
    /// someone's work.
    pub age: bool,
    pub progress: Option<&'a CleanProgress>,
}

impl Surveyor<'_> {
    pub fn run(&self, path: &Path) -> Survey {
        let mut out = Survey::default();
        match winfs::stat(path) {
            Ok(info) if info.attributes & ATTR_DIRECTORY != 0 => {
                self.check_age(path, &mut out);
                let parent = path.parent().map_or(0, scan::markers_of);
                self.folder(path, parent, true, &mut out);
                if self.age && out.protected.is_none() && out.busy_files == 0 && !out.incomplete() {
                    out.own_work = userwork::folder_reason(path);
                }
            }
            Ok(info) => {
                let len = std::fs::symlink_metadata(path).map_or(0, |m| m.len());
                self.file(path, info.attributes, len, len, &mut out);
            }
            Err(_) => out.unreadable += 1,
        }
        // Pointless once something else already keeps it.
        let kept = out.busy_files > 0
            || out.protected.is_some()
            || out.own_work.is_some()
            || out.recent
            || out.incomplete()
            || out.cancelled;
        if !kept {
            self.ask_windows(&mut out);
        }
        out
    }

    fn ask_windows(&self, out: &mut Survey) {
        for batch in std::mem::take(&mut out.read_only).chunks(BATCH) {
            if let Some(p) = self.progress {
                p.files.fetch_add(batch.len() as u64, Ordering::Relaxed);
                if p.cancel.load(Ordering::Relaxed) {
                    out.cancelled = true;
                    return;
                }
            }
            match winfs::in_use_by_any(batch) {
                Ok(false) => {}
                Ok(true) => {
                    out.busy_files += 1;
                    return;
                }
                Err(_) => {
                    out.unchecked += 1;
                    return;
                }
            }
        }
    }

    fn check_age(&self, path: &Path, out: &mut Survey) {
        if self.age {
            out.recent |= winfs::open(path, winfs::ACCESS_READ_ATTRIBUTES, winfs::SHARE_ALL)
                .map_or(true, |h| recently_touched(&h));
        }
    }

    fn refuse(&self, path: &Path, title: Option<&str>, out: &mut Survey) {
        if out.protected.is_some() {
            return;
        }
        if let Some(t) = title {
            out.protected = Some(format!(
                "It contains something protected ({t}): {}",
                path.display()
            ));
        } else if let Err(why) = self.guard.check(&key(path), true) {
            out.protected = Some(format!("It contains {}: {why}", path.display()));
        }
    }

    fn file(&self, path: &Path, attributes: u32, len: u64, allocated: u64, out: &mut Survey) {
        out.allocated += allocated;
        out.logical += len;
        self.check_age(path, out);
        if attributes & ATTR_CLOUD != 0 {
            out.cloud += 1;
            return;
        }
        if attributes & ATTR_REPARSE != 0 {
            return;
        }
        // Asking for write access as well catches programs that are running from the file.
        let write = winfs::ACCESS_DELETE | winfs::ACCESS_GENERIC_WRITE;
        let result = match winfs::open(path, write, winfs::SHARE_NONE) {
            Ok(_) => return,
            Err(ERR_ACCESS_DENIED) => {
                let access = winfs::ACCESS_DELETE | winfs::ACCESS_READ_ATTRIBUTES;
                match winfs::open(path, access, winfs::SHARE_NONE) {
                    Ok(handle) => {
                        // Nobody has it open (we were allowed to share nothing), so only a
                        // running or loaded program could still be using it.
                        drop(handle);
                        if is_program(path) {
                            if path.as_os_str().len() > LONGEST_QUERY {
                                out.unchecked += 1;
                            } else {
                                out.read_only.push(path.to_path_buf());
                            }
                        }
                        return;
                    }
                    Err(e) => e,
                }
            }
            Err(e) => e,
        };
        if is_busy(result) {
            out.busy_files += 1;
            out.busy_bytes += allocated;
        } else {
            out.denied += 1;
        }
    }

    fn folder(&self, path: &Path, parent_markers: u8, is_top: bool, out: &mut Survey) {
        let Ok(entries) = winfs::list(path) else {
            out.unreadable += 1;
            return;
        };
        let markers = scan::markers_in(path, &entries);
        if !is_top {
            let hit = self.classifier.classify(&Subject {
                path: &key(path),
                is_dir: true,
                size: 0,
                markers,
                parent_markers,
            });
            self.refuse(path, protected_title(hit), out);
        }
        for e in entries {
            if let Some(p) = self.progress {
                p.files.fetch_add(1, Ordering::Relaxed);
                if p.cancel.load(Ordering::Relaxed) {
                    out.cancelled = true;
                }
            }
            if out.cancelled {
                return;
            }
            let child = path.join(&e.name);
            if e.is_dir() && userwork::is_leftover(&e.name.to_string_lossy()) {
                out.protected.get_or_insert_with(|| {
                    format!(
                        "It contains a folder left over from an interrupted cleanup: {}",
                        child.display()
                    )
                });
            }
            if e.attributes & ATTR_CLOUD != 0 {
                out.cloud += 1;
            } else if e.is_reparse() {
                self.check_age(&child, out);
            } else if e.is_dir() {
                self.check_age(&child, out);
                // A folder someone is working in cannot be opened for deleting.
                let access = winfs::ACCESS_DELETE | winfs::ACCESS_LIST;
                match winfs::open(&child, access, winfs::SHARE_READ_WRITE) {
                    Ok(_) => {}
                    Err(c) if is_busy(c) => out.busy_files += 1,
                    Err(_) => out.denied += 1,
                }
                self.folder(&child, markers, false, out);
            } else {
                let hit = self.classifier.classify(&Subject {
                    path: &key(&child),
                    is_dir: false,
                    size: e.len,
                    markers: 0,
                    parent_markers: markers,
                });
                self.refuse(&child, protected_title(hit), out);
                self.file(&child, e.attributes, e.len, e.allocated, out);
            }
        }
    }
}
