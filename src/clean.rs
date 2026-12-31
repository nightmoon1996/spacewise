//! The deletion layer. Every request is re-checked here against the disk as it is now.
//! Files in use are skipped; nothing is forced, scheduled for reboot, or closed.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::env::{is_within, key};
use crate::programs::{self, Program, split_command};
use crate::recycle::{self, Bin};
use crate::rules::{Classifier, INSTALLED_APPS, Method, RECYCLE_BIN, STORAGE_SETTINGS, Subject};
use crate::safety::{self, Guard};
use crate::scan;
use crate::survey::{
    Surveyor, changed_since, is_busy, protected_ancestor, protected_title, recently_touched,
};
use crate::userwork;
use crate::winfs::{self, ATTR_CLOUD, ATTR_DIRECTORY, ATTR_REPARSE, ERR_ACCESS_DENIED};

#[derive(Clone, Debug)]
pub struct Request {
    pub path: PathBuf,
    /// File ID seen by the scan (0 if unknown); a different file at the same path is refused.
    pub id: u64,
    pub method: Method,
    pub size: u64,
    pub title: String,
    pub program: Option<Program>,
}

/// Shared with the window while a cleanup runs.
#[derive(Default)]
pub struct CleanProgress {
    /// Items finished.
    pub item: AtomicUsize,
    /// Files and folders checked or removed so far.
    pub files: AtomicU64,
    pub current: Mutex<String>,
    /// Ask to stop at the next safe point.
    pub cancel: AtomicBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Cleaned,
    /// Some was removed, some was left.
    Partly,
    Skipped,
    Failed,
    Recycled,
    Opened,
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub path: PathBuf,
    pub title: String,
    pub status: Status,
    pub freed: u64,
    pub recycled: u64,
    pub removed_files: u64,
    pub in_use_files: u64,
    pub in_use_bytes: u64,
    /// Temp entries under 24 hours old.
    pub recent_items: u64,
    pub recent_bytes: u64,
    /// Temp entries Windows has queued to change at the next restart.
    pub restart_items: u64,
    /// Folders not split up because part of them could not go.
    pub kept_folders: u64,
    pub kept_bytes: u64,
    pub denied: u64,
    pub other_skipped: u64,
    /// Folders only partly removed; the note says where the rest is.
    pub stopped_part_way: u64,
    /// Temp entries that look like the user's own work.
    pub kept_work: Vec<PathBuf>,
    /// Temp entries the confirmation did not show as going.
    pub not_shown: u64,
    pub cancelled: bool,
    pub note: String,
}

impl Outcome {
    fn new(request: &Request) -> Self {
        Outcome {
            path: request.path.clone(),
            title: request.title.clone(),
            status: Status::Failed,
            freed: 0,
            recycled: 0,
            removed_files: 0,
            in_use_files: 0,
            in_use_bytes: 0,
            recent_items: 0,
            recent_bytes: 0,
            restart_items: 0,
            kept_folders: 0,
            kept_bytes: 0,
            denied: 0,
            other_skipped: 0,
            stopped_part_way: 0,
            kept_work: Vec::new(),
            not_shown: 0,
            cancelled: false,
            note: String::new(),
        }
    }

    fn left_behind(&self) -> u64 {
        self.in_use_files
            + self.recent_items
            + self.restart_items
            + self.kept_folders
            + self.denied
            + self.other_skipped
            + self.stopped_part_way
            + self.kept_work.len() as u64
            + self.not_shown
            + u64::from(self.cancelled)
    }

    fn add_note(&mut self, text: &str) {
        if !self.note.contains(text) {
            if !self.note.is_empty() {
                self.note.push(' ');
            }
            self.note.push_str(text);
        }
    }
}

pub trait Launcher {
    fn open(&self, target: &str, arguments: &str) -> Result<(), String>;
}

/// Opens things the way Explorer would (Windows asks for permission itself if needed).
pub struct ShellLauncher;

impl Launcher for ShellLauncher {
    fn open(&self, target: &str, arguments: &str) -> Result<(), String> {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::{PCWSTR, w};
        let (file, args) = (winfs::wide(target), winfs::wide(arguments));
        let result = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(file.as_ptr()),
                PCWSTR(args.as_ptr()),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if result.0 as usize > 32 {
            Ok(())
        } else {
            Err(format!(
                "Windows could not open it (code {}).",
                result.0 as usize
            ))
        }
    }
}

/// What "Uninstall" will really start: a registered command, or (`None`) Installed apps.
pub fn uninstall_command(
    classifier: &Classifier,
    request: &Request,
) -> Result<Option<(String, String)>, String> {
    let Some(wanted) = &request.program else {
        return Ok(None);
    };
    // Only commands Windows itself has on record are ever started.
    let program = classifier
        .programs
        .iter()
        .find(|p| p.location == wanted.location && p.uninstall == wanted.uninstall)
        .ok_or("This program is not registered with Windows.")?;
    if classifier.programs_at(&program.location).len() > 1 {
        return Ok(None);
    }
    Ok(split_command(&program.uninstall))
}

pub struct Cleaner<'a> {
    pub guard: &'a Guard,
    pub classifier: &'a Classifier,
    pub launcher: &'a dyn Launcher,
    /// Paths Windows will move or delete at the next restart; an error leaves Temp alone.
    pub pending_restart: Result<Vec<String>, String>,
    /// How full the Recycle Bin of a drive is.
    pub bin: &'a dyn Fn(&Path) -> Bin,
    pub progress: Option<&'a CleanProgress>,
    /// Names (lower case) of the Temp entries shown as going; nothing else in Temp goes.
    pub shown: Option<&'a HashSet<String>>,
    /// The wall clock that file times are compared with.
    pub clock: &'a dyn Fn() -> i64,
    /// Takes back the trial deletion mark.
    pub unmark: &'a dyn Fn(&winfs::Handle) -> Result<(), u32>,
    /// Lets tests interfere just before the trial deletion marks.
    pub before_mark: Option<&'a dyn Fn(&Path)>,
    /// Lets tests interfere between checking a folder and setting it aside.
    pub after_survey: Option<&'a dyn Fn(&Path)>,
    /// Lets tests interfere after a folder has been set aside and checked again.
    pub after_set_aside: Option<&'a dyn Fn(&Path)>,
}

struct Walk<'a> {
    cleaner: &'a Cleaner<'a>,
    /// Folders this many levels down go completely or not at all.
    unit: Option<u8>,
    temp: bool,
    /// When this request started; anything newer inside a folder keeps it.
    since: i64,
    /// The same moment on a timer that nobody can set.
    started: Instant,
    /// A set-aside folder is being removed: finish it even if cancelled.
    committed: bool,
    out: &'a mut Outcome,
}

const UNCHECKED_NOTE: &str = "Windows could not check whether a program file in it is running \
                              (its path may be too long), so it was left whole.";

const STUCK_NOTE: &str = "A trial deletion mark on a file could not be taken back. That one file \
                          will be removed when Spacewise closes; nothing else was deleted.";

/// What trying every file in a folder found.
enum Trial {
    Clear,
    InUse(u64),
    Unreadable,
    Cancelled,
    /// A mark stayed on; its handle is deliberately never closed.
    Stuck,
}

/// Has the wall clock been set since the check began? Then file times prove nothing.
fn clock_moved(clock: &dyn Fn() -> i64, since: i64, started: Instant) -> bool {
    let wall = (clock() - since) as f64 / 10_000_000.0;
    (wall - started.elapsed().as_secs_f64()).abs() > Duration::from_secs(2).as_secs_f64()
}

const CLOCK_NOTE: &str = "The computer's clock changed during the check, so this was left alone.";

/// Give a set-aside folder its own name back. Returns where it really is now, or `None` if
/// it no longer exists.
fn restore(aside: &Path, path: &Path, id: u64, tracker: Option<&winfs::Handle>) -> Option<String> {
    let ours = |p: &Path| winfs::stat(p).is_ok_and(|i| i.id == id);
    if ours(aside) {
        if !path.exists() && std::fs::rename(aside, path).is_ok() {
            return Some(path.display().to_string());
        }
        return Some(format!("{} (it was {})", aside.display(), path.display()));
    }
    // Something else moved it; the handle knows where it went.
    let moved = winfs::final_path(tracker?).ok()?;
    ours(&moved).then(|| format!("{} (it was {})", moved.display(), path.display()))
}

/// Chromium's "block file" cache (`index` + `data_0`..) only works as a set.
fn is_interlinked(entries: &[winfs::Entry]) -> bool {
    let has = |name: &str| {
        entries
            .iter()
            .any(|e| e.name.to_string_lossy().eq_ignore_ascii_case(name))
    };
    has("index") && has("data_0")
}

impl Walk<'_> {
    fn cancelled(&mut self) -> bool {
        let stop = !self.committed
            && self
                .cleaner
                .progress
                .is_some_and(|p| p.cancel.load(Ordering::Relaxed));
        self.out.cancelled |= stop;
        stop
    }

    fn keep_work(&mut self, path: &Path, why: &str) {
        self.out.kept_work.push(path.to_path_buf());
        self.out
            .add_note(&format!("Kept in Temp because it may be yours ({why})."));
    }
    /// One file, deleted through the same handle that proved nobody else has it open.
    fn file(&mut self, path: &Path, allocated: u64, check_age: bool) {
        let access = winfs::ACCESS_DELETE | winfs::ACCESS_READ_ATTRIBUTES;
        let handle = winfs::open(
            path,
            access | winfs::ACCESS_WRITE_ATTRIBUTES,
            winfs::SHARE_NONE,
        )
        .or_else(|e| match e {
            ERR_ACCESS_DENIED => winfs::open(path, access, winfs::SHARE_NONE),
            other => Err(other),
        });
        let handle = match handle {
            Ok(h) => h,
            Err(code) if is_busy(code) => return self.busy(allocated),
            Err(ERR_ACCESS_DENIED) => return self.out.denied += 1,
            Err(_) => return self.out.other_skipped += 1,
        };
        match winfs::handle_info(&handle) {
            Ok(i) if i.attributes & (ATTR_DIRECTORY | ATTR_REPARSE) == 0 => {}
            _ => return self.out.other_skipped += 1,
        }
        if check_age && recently_touched(&handle) {
            self.out.recent_items += 1;
            self.out.recent_bytes += allocated;
            return;
        }
        let (size, links) = winfs::standard_info(&handle).unwrap_or((allocated, 1));
        match winfs::delete_by_handle(&handle) {
            Ok(()) => {
                self.out.removed_files += 1;
                // Another hard link keeps the data alive, so nothing is freed.
                if links <= 1 {
                    self.out.freed += size;
                }
            }
            // Access was granted above, so a refusal means a program has the file mapped.
            Err(code) if is_busy(code) || code == ERR_ACCESS_DENIED => self.busy(allocated),
            Err(_) => self.out.other_skipped += 1,
        }
    }

    fn busy(&mut self, bytes: u64) {
        self.out.in_use_files += 1;
        self.out.in_use_bytes += bytes;
    }

    /// Remove a link itself; what it points to is never visited.
    fn link(&mut self, path: &Path, check_age: bool) {
        let access = winfs::ACCESS_DELETE | winfs::ACCESS_READ_ATTRIBUTES;
        let Ok(handle) = winfs::open(path, access, winfs::SHARE_NONE) else {
            return self.out.other_skipped += 1;
        };
        if check_age && recently_touched(&handle) {
            return self.out.recent_items += 1;
        }
        let is_link = winfs::handle_info(&handle).is_ok_and(|i| i.attributes & ATTR_REPARSE != 0);
        if !is_link || winfs::delete_by_handle(&handle).is_err() {
            self.out.other_skipped += 1;
        }
    }

    /// Would anything stop this folder from going as a whole? Records why; otherwise its size.
    fn blocked(&mut self, path: &Path) -> Result<u64, ()> {
        let survey = Surveyor {
            classifier: self.cleaner.classifier,
            guard: self.cleaner.guard,
            age: self.temp,
            progress: self.cleaner.progress,
        }
        .run(path);
        if survey.cancelled {
            self.out.cancelled = true;
            return Err(());
        }
        if let Some(why) = &survey.protected {
            self.out.add_note(why);
        } else if survey.busy_files > 0 {
            self.out.in_use_files += survey.busy_files;
            self.out.in_use_bytes += survey.busy_bytes;
            self.out
                .add_note("Folders with something in use were left whole.");
        } else if survey.unchecked > 0 {
            self.out.add_note(UNCHECKED_NOTE);
        } else if survey.incomplete() {
            self.out.add_note(
                "Folders with parts that cannot be read, are online-only or are not permitted \
                 were left whole.",
            );
        } else if let Some(why) = survey.own_work {
            self.keep_work(path, why);
            return Err(());
        } else if survey.recent {
            self.out.recent_items += 1;
            self.out.recent_bytes += survey.allocated;
            return Err(());
        } else {
            return Ok(survey.allocated);
        }
        self.out.kept_folders += 1;
        self.out.kept_bytes += survey.allocated;
        Err(())
    }

    /// Mark every file for deletion and take the mark straight back. Windows refuses the
    /// mark for a mapped or running file even when nothing has it open, which the other
    /// checks cannot see. Nothing is deleted.
    fn trial(&mut self, dir: &Path) -> Trial {
        let Ok(entries) = winfs::list(dir) else {
            return Trial::Unreadable;
        };
        for e in entries {
            if self.cancelled() {
                return Trial::Cancelled;
            }
            if e.is_reparse() {
                continue;
            }
            let child = dir.join(&e.name);
            if e.is_dir() {
                match self.trial(&child) {
                    Trial::Clear => continue,
                    other => return other,
                }
            }
            let access = winfs::ACCESS_DELETE | winfs::ACCESS_READ_ATTRIBUTES;
            let handle = match winfs::open(&child, access, winfs::SHARE_NONE) {
                Ok(h) => h,
                Err(c) if is_busy(c) || c == ERR_ACCESS_DENIED => return Trial::InUse(e.allocated),
                Err(_) => return Trial::Unreadable,
            };
            if winfs::mark_for_delete(&handle, true).is_err() {
                return Trial::InUse(e.allocated);
            }
            let unmark = self.cleaner.unmark;
            if unmark(&handle).is_err() && unmark(&handle).is_err() {
                // Closing would delete it now.
                std::mem::forget(handle);
                return Trial::Stuck;
            }
        }
        Trial::Clear
    }

    /// Run the trial and record why the folder stays, if it does.
    fn passes_trial(&mut self, dir: &Path, bytes: u64) -> bool {
        if let Some(hook) = self.cleaner.before_mark {
            hook(dir);
        }
        match self.trial(dir) {
            Trial::Clear => return true,
            Trial::InUse(size) => {
                self.busy(size);
                self.out
                    .add_note("Folders with something in use were left whole.");
            }
            Trial::Unreadable => {
                self.out.kept_folders += 1;
                self.out.kept_bytes += bytes;
                self.out
                    .add_note("A folder could not be checked again, so it was left whole.");
            }
            Trial::Cancelled => {}
            Trial::Stuck => {
                self.out.other_skipped += 1;
                self.out.add_note(STUCK_NOTE);
            }
        }
        false
    }

    /// Delete a folder completely or leave it completely: check it, set it aside under a
    /// temporary name (which fails if anyone is inside), then delete.
    fn whole(&mut self, path: &Path, expected_id: u64) {
        let Ok(info) = winfs::stat(path) else {
            return self.out.other_skipped += 1;
        };
        if info.attributes & ATTR_REPARSE != 0 || (expected_id != 0 && info.id != expected_id) {
            return self.out.other_skipped += 1;
        }
        if self.cancelled() {
            return;
        }
        let Ok(bytes) = self.blocked(path) else {
            return;
        };
        if let Some(hook) = self.cleaner.after_survey {
            hook(path);
        }
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let aside =
            path.with_file_name(format!("{name}.spacewise-removing-{}", std::process::id()));
        if aside.exists() || std::fs::rename(path, &aside).is_err() {
            self.out.kept_folders += 1;
            self.out.kept_bytes += bytes;
            self.out
                .add_note("A folder is being used, so it was left whole.");
            return;
        }
        // Follows the folder wherever it goes, so it can always be reported truthfully.
        let tracker = winfs::open(&aside, winfs::ACCESS_READ_ATTRIBUTES, winfs::SHARE_ALL).ok();
        // Nothing can reach it by its old name now. Look once more for new work.
        let jumped = clock_moved(self.cleaner.clock, self.since, self.started);
        if jumped {
            self.out.add_note(CLOCK_NOTE);
        }
        let changed = if jumped {
            None
        } else {
            changed_since(&aside, self.since)
        };
        let go = changed == Some(false) && !self.cancelled() && self.passes_trial(&aside, bytes);
        if !go {
            match changed {
                Some(true) => {
                    self.out.recent_items += 1;
                    self.out.recent_bytes += bytes;
                    self.out.add_note(
                        "Something was written in a folder while it was being checked, so it \
                         was left alone.",
                    );
                }
                None => {
                    self.out.kept_folders += 1;
                    self.out.kept_bytes += bytes;
                    self.out
                        .add_note("A folder could not be checked again, so it was left whole.");
                }
                Some(false) => {}
            }
            let place = restore(&aside, path, info.id, tracker.as_ref());
            if let Some(place) = place.filter(|p| *p != path.display().to_string()) {
                self.out.stopped_part_way += 1;
                self.out.add_note(&format!(
                    "Its name could not be put back; it is in {place}."
                ));
            }
            return;
        }
        if let Some(hook) = self.cleaner.after_set_aside {
            hook(&aside);
        }
        let unit = self.unit.take();
        let temp = std::mem::take(&mut self.temp);
        let committed = std::mem::replace(&mut self.committed, true);
        // Nothing inside `aside` is skipped for being part of a program: it was surveyed.
        self.folder(&aside, 0, false, info.id);
        self.unit = unit;
        self.temp = temp;
        self.committed = committed;

        // Something stayed behind, or it was moved: put the name back and say so.
        let Some(place) = restore(&aside, path, info.id, tracker.as_ref()) else {
            return;
        };
        self.out.stopped_part_way += 1;
        self.out.add_note(&format!(
            "Stopped part way. What could not be removed is in {place}."
        ));
    }

    fn folder(&mut self, path: &Path, depth: u8, keep: bool, expected_id: u64) {
        // Without delete sharing, nobody can swap this folder while we are inside it.
        let access = winfs::ACCESS_LIST | winfs::ACCESS_READ_ATTRIBUTES;
        let removable = (!keep)
            .then(|| winfs::open(path, access | winfs::ACCESS_DELETE, winfs::SHARE_READ_WRITE).ok())
            .flatten();
        let can_remove = removable.is_some();
        let handle = match removable
            .map_or_else(|| winfs::open(path, access, winfs::SHARE_READ_WRITE), Ok)
        {
            Ok(h) => h,
            Err(code) if is_busy(code) => return self.busy(0),
            Err(ERR_ACCESS_DENIED) => return self.out.denied += 1,
            Err(_) => return self.out.other_skipped += 1,
        };
        match winfs::handle_info(&handle) {
            Ok(i)
                if i.attributes & ATTR_REPARSE == 0
                    && (expected_id == 0 || i.id == expected_id) => {}
            _ => return self.out.other_skipped += 1,
        }
        let Ok(entries) = winfs::list_handle(&handle) else {
            return self.out.denied += 1;
        };
        // The cache folder itself can be a linked set.
        if depth == 0 && keep && is_interlinked(&entries) {
            match self.blocked(path) {
                Ok(bytes) if self.passes_trial(path, bytes) => {}
                _ => return,
            }
        }
        let markers = scan::markers_in(path, &entries);
        // Only the top level of Temp is judged by age and pending restarts.
        let top_of_temp = self.temp && depth == 0;
        for e in entries {
            if self.cancelled() {
                break;
            }
            let child = path.join(&e.name);
            let lower = key(&child);
            if let Some(p) = self.cleaner.progress {
                p.files.fetch_add(1, Ordering::Relaxed);
                if let Ok(mut current) = p.current.try_lock() {
                    *current = child.display().to_string();
                }
            }
            if e.is_dir() && userwork::is_leftover(&e.name.to_string_lossy()) {
                self.out.other_skipped += 1;
                self.out.add_note(&format!(
                    "Left {} alone: it is left over from an interrupted cleanup.",
                    child.display()
                ));
                continue;
            }
            if self.cleaner.guard.check(&lower, true).is_err() || e.attributes & ATTR_CLOUD != 0 {
                self.out.other_skipped += 1;
                continue;
            }
            if top_of_temp {
                match &self.cleaner.pending_restart {
                    Ok(list)
                        if !list
                            .iter()
                            .any(|p| is_within(p, &lower) || is_within(&lower, p)) => {}
                    _ => {
                        self.out.restart_items += 1;
                        continue;
                    }
                }
            }
            if top_of_temp {
                let name = e.name.to_string_lossy().to_lowercase();
                if self.cleaner.shown.is_some_and(|s| !s.contains(&name)) {
                    self.out.not_shown += 1;
                    continue;
                }
            }
            if top_of_temp && userwork::is_repository(&e.name.to_string_lossy()) {
                self.keep_work(&child, "it is a code repository");
                continue;
            }
            if top_of_temp && e.is_reparse() && e.is_dir() {
                self.keep_work(&child, LINK_REASON);
                continue;
            }
            if e.is_reparse() {
                self.link(&child, top_of_temp);
                continue;
            }
            let inner = if e.is_dir() {
                winfs::list(&child).ok()
            } else {
                None
            };
            let hit = self.cleaner.classifier.classify(&Subject {
                path: &lower,
                is_dir: e.is_dir(),
                size: e.len,
                markers: inner.as_ref().map_or(0, |i| scan::markers_in(&child, i)),
                parent_markers: markers,
            });
            if let Some(title) = protected_title(hit) {
                self.out.other_skipped += 1;
                self.out
                    .add_note(&format!("Left {} alone ({title}).", child.display()));
            } else if e.is_dir() {
                let linked = inner.as_deref().is_some_and(is_interlinked);
                if linked || self.unit == Some(depth.saturating_add(1)) {
                    self.whole(&child, e.id);
                } else {
                    self.folder(&child, depth.saturating_add(1), false, e.id);
                }
            } else if let Some(why) =
                userwork::loose_reason(&e.name.to_string_lossy()).filter(|_| top_of_temp)
            {
                self.keep_work(&child, why);
            } else {
                self.file(&child, e.allocated, top_of_temp);
            }
        }
        // Fails harmlessly if something was skipped and the folder is not empty.
        if can_remove && !self.cancelled() {
            let _ = winfs::delete_by_handle(&handle);
        }
    }
}

impl<'a> Cleaner<'a> {
    pub fn new(guard: &'a Guard, classifier: &'a Classifier, launcher: &'a dyn Launcher) -> Self {
        Cleaner {
            guard,
            classifier,
            launcher,
            pending_restart: programs::pending_restart_paths(),
            bin: &recycle::bin_state,
            progress: None,
            shown: None,
            clock: &winfs::now,
            unmark: &|h| winfs::mark_for_delete(h, false),
            before_mark: None,
            after_survey: None,
            after_set_aside: None,
        }
    }

    pub fn run(&self, requests: &[Request]) -> Vec<Outcome> {
        requests
            .iter()
            .enumerate()
            .map(|(i, r)| {
                if let Some(p) = self.progress {
                    p.item.store(i, Ordering::Relaxed);
                    if p.cancel.load(Ordering::Relaxed) {
                        let mut out = Outcome::new(r);
                        out.status = Status::Skipped;
                        out.cancelled = true;
                        out.add_note("Not started: you cancelled.");
                        return out;
                    }
                }
                self.one(r)
            })
            .collect()
    }

    pub fn one(&self, request: &Request) -> Outcome {
        let mut out = Outcome::new(request);
        if let Err(note) = self.attempt(request, &mut out) {
            out.add_note(&note);
        }
        out
    }

    fn attempt(&self, request: &Request, out: &mut Outcome) -> Result<(), String> {
        match request.method {
            Method::Open(target) => {
                if ![
                    STORAGE_SETTINGS,
                    INSTALLED_APPS,
                    RECYCLE_BIN,
                    "ms-settings:powersleep",
                ]
                .contains(&target)
                {
                    return Err("That page is not on the allowed list.".into());
                }
                self.launcher.open(target, "")?;
                out.status = Status::Opened;
                out.add_note("Opened Windows. Nothing was deleted by Spacewise.");
                Ok(())
            }
            Method::Uninstall => {
                match uninstall_command(self.classifier, request)? {
                    Some((exe, args)) => {
                        self.launcher.open(&exe, &args)?;
                        out.add_note(
                            "Started the program's uninstaller. Finish it in its own window.",
                        );
                    }
                    None => {
                        self.launcher.open(INSTALLED_APPS, "")?;
                        out.add_note("Opened Installed apps; uninstall it from there.");
                    }
                }
                out.status = Status::Opened;
                Ok(())
            }
            Method::Nothing => Err("Spacewise never deletes this.".into()),
            Method::EmptyCache | Method::DeleteFolder | Method::Recycle => {
                self.delete(request, out)
            }
        }
    }

    fn delete(&self, request: &Request, out: &mut Outcome) -> Result<(), String> {
        if self.guard.elevated {
            return Err("Cleaning is off while Spacewise runs as administrator.".into());
        }
        let target = safety::verify(&request.path)?;
        let permanent = request.method != Method::Recycle;
        self.guard
            .check(&key(&target.path), request.method == Method::EmptyCache)?;
        if request.id != 0 && target.info.id != request.id {
            return Err("It was replaced since the scan. Scan again.".into());
        }
        let hit = self.classifier.classify_on_disk(&target.path);
        if let Some(title) = protected_title(hit) {
            return Err(format!(
                "{title} is not removed by deleting it. Use Windows or its own uninstaller."
            ));
        }
        if let Some(why) = protected_ancestor(self.classifier, &target.path) {
            return Err(why);
        }
        // Permanent deletion is only for things recognised again, right now, as such.
        if permanent && hit.map(|h| h.info.method) != Some(request.method) {
            return Err(
                "It no longer looks like the cache that was scanned, so it was left alone.".into(),
            );
        }
        let _pins = safety::pin_parents(&target.path)?;
        // Wait for the file clock to tick, so "newer than this" means newer than the check.
        let started = winfs::now();
        while winfs::now() <= started {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let (since, started) = ((self.clock)(), Instant::now());
        let is_dir = target.info.attributes & ATTR_DIRECTORY != 0;
        out.path = target.path.clone();

        if !permanent {
            return self.recycle(request, &target.path, (since, started), out);
        }
        if !is_dir {
            return Err("Expected a folder.".into());
        }
        let info = hit.map(|h| h.info);
        let mut walk = Walk {
            cleaner: self,
            unit: info.and_then(|i| i.unit),
            temp: info.is_some_and(|i| i.id == "usertemp"),
            since,
            started,
            committed: false,
            out,
        };
        let remove_it = request.method == Method::DeleteFolder;
        if remove_it {
            walk.whole(&target.path, target.info.id);
        } else {
            walk.folder(&target.path, 0, true, target.info.id);
        }
        let stayed = remove_it && target.path.exists();
        if stayed && winfs::stat(&target.path).is_ok_and(|i| i.id != target.info.id) {
            out.add_note(
                "An app created this folder again while it was being cleaned. The new one \
                 was left alone.",
            );
        }
        if out.cancelled {
            out.add_note("Stopped because you cancelled.");
        }
        out.status = if out.left_behind() == 0 && !stayed {
            Status::Cleaned
        } else if out.removed_files > 0 {
            Status::Partly
        } else {
            Status::Skipped
        };
        Ok(())
    }

    fn recycle(
        &self,
        request: &Request,
        path: &Path,
        (since, started): (i64, Instant),
        out: &mut Outcome,
    ) -> Result<(), String> {
        let survey = Surveyor {
            classifier: self.classifier,
            guard: self.guard,
            age: false,
            progress: self.progress,
        }
        .run(path);
        let cancel = self
            .progress
            .is_some_and(|p| p.cancel.load(Ordering::Relaxed));
        if survey.cancelled || cancel {
            out.status = Status::Skipped;
            out.cancelled = true;
            out.add_note("Stopped because you cancelled. This item was not touched.");
            return Ok(());
        }
        if let Some(why) = survey.protected {
            return Err(why);
        }
        if survey.busy_files > 0 {
            out.status = Status::Skipped;
            out.in_use_files = survey.busy_files;
            out.in_use_bytes = survey.busy_bytes;
            out.add_note("Something in it is in use, so it was left whole.");
            return Ok(());
        }
        if survey.unchecked > 0 {
            return Err(UNCHECKED_NOTE.into());
        }
        if survey.cloud > 0 {
            return Err("It contains online-only cloud files, so it was left alone.".into());
        }
        if survey.unreadable + survey.denied > 0 {
            return Err(
                "Part of it cannot be read or changed by you, so it was left whole.".into(),
            );
        }
        let bytes = survey.logical.max(survey.allocated).max(request.size);
        if let Some(hook) = self.after_survey {
            hook(path);
        }
        if clock_moved(self.clock, since, started) {
            out.status = Status::Skipped;
            out.add_note(CLOCK_NOTE);
            return Ok(());
        }
        // The bin is recoverable, but say no if it changed while being checked.
        if path.is_dir() && changed_since(path, since) != Some(false) {
            out.status = Status::Skipped;
            out.recent_items = 1;
            out.recent_bytes = survey.allocated;
            out.add_note("Something in it changed while it was being checked, so it stayed.");
            return Ok(());
        }
        match recycle::recycle(path, bytes, &(self.bin)(path)) {
            Err(why) if why == recycle::IN_USE => {
                out.status = Status::Skipped;
                out.in_use_files = 1;
                out.in_use_bytes = survey.allocated;
                out.add_note(&why);
                return Ok(());
            }
            other => other?,
        }
        out.status = Status::Recycled;
        out.recycled = request.size;
        Ok(())
    }
}

const LINK_REASON: &str = "it is a link to a folder";

/// One top-level thing in Temp, as the confirmation lists it.
#[derive(Clone, Debug)]
pub struct TempEntry {
    pub name: String,
    pub size: u64,
    /// Why it will stay, as far as can be told before trying.
    pub keep: Option<&'static str>,
}

/// What emptying Temp would meet, biggest first. Reads only.
pub fn temp_preview(temp: &Path, pending_restart: &Result<Vec<String>, String>) -> Vec<TempEntry> {
    struct Seen {
        size: u64,
        recent: bool,
        incomplete: bool,
    }
    fn recent(times: [i64; 3], now: i64) -> bool {
        let day = crate::survey::RECENT_HOURS * 3600 * 10_000_000;
        times.iter().any(|&t| t <= 0 || now - t < day)
    }
    fn walk(dir: &Path, now: i64, seen: &mut Seen) {
        let Ok(entries) = winfs::list(dir) else {
            seen.incomplete = true;
            return;
        };
        for e in entries {
            seen.recent |= recent(e.times, now);
            seen.incomplete |= e.attributes & ATTR_CLOUD != 0;
            if e.is_dir() && !e.is_reparse() {
                walk(&dir.join(&e.name), now, seen);
            } else if !e.is_dir() {
                seen.size += e.allocated;
            }
        }
    }
    let now = winfs::now();
    let mut out: Vec<TempEntry> = winfs::list(temp)
        .unwrap_or_default()
        .into_iter()
        .map(|e| {
            let name = e.name.to_string_lossy().into_owned();
            let path = temp.join(&e.name);
            let mut seen = Seen {
                size: 0,
                recent: recent(e.times, now),
                incomplete: e.attributes & ATTR_CLOUD != 0,
            };
            let folder = e.is_dir() && !e.is_reparse();
            if folder {
                walk(&path, now, &mut seen);
            } else {
                seen.size = e.allocated;
            }
            let work = if userwork::is_repository(&name) {
                Some("it is a code repository")
            } else if folder {
                userwork::folder_reason(&path)
            } else if e.is_reparse() {
                // A file link is only a shortcut; removing it leaves what it points at.
                e.is_dir().then_some(LINK_REASON)
            } else {
                userwork::loose_reason(&name)
            };
            let lower = key(&path);
            let queued = match pending_restart {
                Ok(list) => list
                    .iter()
                    .any(|p| is_within(p, &lower) || is_within(&lower, p)),
                Err(_) => true,
            };
            let keep = if userwork::is_leftover(&name) {
                Some("left over from an interrupted cleanup")
            } else if seen.incomplete {
                Some("it could not be read completely, or is online-only")
            } else if work.is_some() {
                work
            } else if queued {
                Some("waiting for a restart")
            } else if seen.recent {
                Some("touched in the last 24 hours")
            } else {
                None
            };
            TempEntry {
                name,
                size: seen.size,
                keep,
            }
        })
        .collect();
    // What will go first, then what stays.
    out.sort_by_key(|e| (e.keep.is_some(), std::cmp::Reverse(e.size)));
    out
}
