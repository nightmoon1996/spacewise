//! The window. It only asks; `clean` decides what may actually be removed.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Layout, RichText, Sense, Ui};

use crate::analyze::{self, Item, Limits};
use crate::clean::{
    CleanProgress, Cleaner, Launcher, Outcome, Request, ShellLauncher, Status, TempEntry,
    temp_preview, uninstall_command,
};
use crate::env::{Env, is_within, key};
use crate::programs::{self, Program};
use crate::rules::{Classifier, Group, Method, Subject, UNKNOWN};
use crate::safety::Guard;
use crate::scan::{self, Dir, Progress, Scan};
use crate::snapshot::{self, Growth};
use crate::survey::{protected_ancestor, protected_title};
use crate::theme::{self, accent, bar, group_colour, group_mark, strong};
use crate::userwork;
use crate::winfs;

#[derive(Default)]
pub struct StartOptions {
    pub scan: Option<PathBuf>,
    pub theme: Option<egui::Theme>,
    pub tab: Option<String>,
}

impl StartOptions {
    pub fn from_args(mut args: impl Iterator<Item = String>) -> Self {
        let mut o = StartOptions::default();
        while let Some(a) = args.next() {
            match a.as_str() {
                "--scan" => o.scan = args.next().map(PathBuf::from),
                "--tab" => o.tab = args.next(),
                "--theme" => {
                    o.theme = match args.next().as_deref() {
                        Some("dark") => Some(egui::Theme::Dark),
                        Some("light") => Some(egui::Theme::Light),
                        _ => None,
                    }
                }
                _ => {}
            }
        }
        o
    }
}

struct Core {
    env: Env,
    classifier: Classifier,
    guard: Guard,
}

/// Answers from the background content check; `None` while still working.
type Checks = Arc<Mutex<HashMap<String, Option<Option<String>>>>>;
/// The Temp listing and when it was ready.
type TempList = Arc<Mutex<Option<(Instant, Vec<TempEntry>)>>>;

/// A Temp listing older than this is made again before it can be confirmed.
const LIST_MAX_AGE: Duration = Duration::from_secs(5 * 60);

struct Results {
    scan: Arc<Scan>,
    /// Folders an interrupted cleanup left behind.
    leftovers: Vec<String>,
    items: Vec<Item>,
    /// `None` on the first scan of this place; otherwise (age in seconds, growth).
    growth: Option<(u64, Vec<Growth>)>,
    unreadable: Vec<String>,
}

enum Screen {
    Home,
    Scanning(Arc<Progress>, Receiver<Result<Option<Results>, String>>),
    Error(String),
    Results,
    Confirm(Vec<Request>),
    Cleaning(Arc<CleanProgress>, usize, Receiver<Report>),
    Finished(Report),
}

pub struct Report {
    pub outcomes: Vec<Outcome>,
    /// (drive, free before, free after)
    pub free: Vec<(PathBuf, u64, u64)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Biggest,
    Folders,
    Grew,
}

pub struct App {
    core: Arc<Core>,
    launcher: Arc<dyn Launcher + Send + Sync>,
    screen: Screen,
    results: Option<Results>,
    tab: Tab,
    filter: Option<Group>,
    ticked: BTreeMap<String, Request>,
    selected: Option<Item>,
    expanded: HashSet<PathBuf>,
    notice: Option<String>,
    root: Option<PathBuf>,
    /// Why a folder may not be ticked, worked out once per scan.
    blocked: Checks,
    /// What Temp holds, listed for the confirmation screen.
    temp_list: Option<TempList>,
    pub list_max_age: Duration,
    list_refreshed: bool,
    /// The window was closed during a cleanup; close once it has stopped safely.
    close_pending: bool,
}

pub fn size_text(bytes: u64) -> String {
    let mut value = bytes as f64;
    let mut unit = "bytes";
    for next in ["KB", "MB", "GB", "TB"] {
        if value < 1024.0 {
            break;
        }
        value /= 1024.0;
        unit = next;
    }
    if unit == "bytes" {
        format!("{bytes} bytes")
    } else if value < 100.0 {
        format!("{value:.1} {unit}")
    } else {
        format!("{value:.0} {unit}")
    }
}

fn plural(n: u64, one: &str) -> String {
    match (n, one) {
        (1, _) => format!("1 {one}"),
        (_, "entry") => format!("{n} entries"),
        _ => format!("{n} {one}s"),
    }
}

pub fn method_text(method: Method) -> &'static str {
    match method {
        Method::EmptyCache => "Permanently delete the cached files inside (the folder stays)",
        Method::DeleteFolder => "Permanently delete this folder",
        Method::Recycle => "Move to the Recycle Bin",
        Method::Uninstall => "Run the program's own uninstaller",
        Method::Open(_) => "Open Windows; you remove it there",
        Method::Nothing => "Leave it alone",
    }
}

fn going_in(entries: &[TempEntry]) -> u64 {
    entries
        .iter()
        .filter(|e| e.keep.is_none())
        .map(|e| e.size)
        .sum()
}

fn is_permanent(method: Method) -> bool {
    matches!(method, Method::EmptyCache | Method::DeleteFolder)
}

fn unreadable_paths(dir: &Dir, path: &Path, out: &mut Vec<String>) {
    if out.len() >= 200 || dir.unreadable_total == 0 {
        return;
    }
    if dir.unreadable {
        out.push(path.display().to_string());
    }
    for d in &dir.dirs {
        unreadable_paths(d, &path.join(&d.name), out);
    }
}

fn leftover_paths(dir: &Dir, path: &Path, out: &mut Vec<String>) {
    for d in &dir.dirs {
        let child = path.join(&d.name);
        if userwork::is_leftover(&d.name) {
            out.push(child.display().to_string());
        } else {
            leftover_paths(d, &child, out);
        }
    }
}

fn run_scan(core: &Core, root: &Path, progress: &Progress) -> Result<Option<Results>, String> {
    let scan = scan::scan(root, progress)?;
    if scan.cancelled {
        return Ok(None);
    }
    let limits = Limits::for_total(scan.root.size);
    let items = analyze::biggest(&scan, &core.classifier, &core.guard, limits);
    let data = core.env.data_dir();
    let new = snapshot::take(&scan);
    let growth = snapshot::load(&data, &scan.root_path).map(|old| {
        (
            new.taken.saturating_sub(old.taken),
            snapshot::diff(&old, &new, 50 * 1024 * 1024),
        )
    });
    // A failed save only means no comparison next time.
    let _ = snapshot::save(&data, &new);
    let mut unreadable = Vec::new();
    unreadable_paths(&scan.root, &scan.root_path, &mut unreadable);
    let mut leftovers = Vec::new();
    leftover_paths(&scan.root, &scan.root_path, &mut leftovers);
    Ok(Some(Results {
        scan: Arc::new(scan),
        leftovers,
        items,
        growth,
        unreadable,
    }))
}

/// Drop ticks that are already inside another ticked folder.
fn plan(ticked: &BTreeMap<String, Request>) -> Vec<Request> {
    let mut out: Vec<Request> = ticked
        .iter()
        .filter(|(k, _)| {
            !ticked
                .keys()
                .any(|other| *k != other && is_within(k, other))
        })
        .map(|(_, r)| r.clone())
        .collect();
    out.sort_by_key(|r| std::cmp::Reverse(r.size));
    out
}

fn open_in_explorer(env: &Env, path: &Path) {
    use std::os::windows::process::CommandExt;
    // Windows file names cannot contain quotes, so this quoting is safe.
    let _ = std::process::Command::new(env.windir.join("explorer.exe"))
        .raw_arg(format!("/select,\"{}\"", path.display()))
        .spawn();
}

impl App {
    pub fn new(ctx: &egui::Context, start: StartOptions) -> Self {
        let env = Env::detect();
        let programs = programs::installed();
        let elevated = winfs::is_elevated();
        let mut app = App::with(ctx, env, programs, elevated, Arc::new(ShellLauncher));
        if let Some(theme) = start.theme {
            ctx.set_theme(theme);
        }
        app.tab = match start.tab.as_deref() {
            Some("folders") => Tab::Folders,
            Some("grew") => Tab::Grew,
            _ => Tab::Biggest,
        };
        if let Some(root) = start.scan {
            app.start_scan(root);
        }
        app
    }

    /// Everything injected, so tests can run the real window against a fake PC.
    pub fn with(
        ctx: &egui::Context,
        env: Env,
        programs: Vec<Program>,
        elevated: bool,
        launcher: Arc<dyn Launcher + Send + Sync>,
    ) -> Self {
        theme::apply(ctx);
        let classifier = Classifier::new(&env, programs);
        let guard = Guard::new(&env, classifier.program_locations(), elevated);
        App {
            core: Arc::new(Core {
                env,
                classifier,
                guard,
            }),
            launcher,
            screen: Screen::Home,
            results: None,
            tab: Tab::Biggest,
            filter: None,
            ticked: BTreeMap::new(),
            selected: None,
            expanded: HashSet::new(),
            notice: None,
            root: None,
            blocked: Checks::default(),
            temp_list: None,
            list_max_age: LIST_MAX_AGE,
            list_refreshed: false,
            close_pending: false,
        }
    }

    pub fn start_scan(&mut self, root: PathBuf) {
        let progress = Arc::new(Progress::default());
        let (tx, rx) = channel();
        let (core, p, r) = (self.core.clone(), progress.clone(), root.clone());
        std::thread::spawn(move || {
            let _ = tx.send(run_scan(&core, &r, &p));
        });
        self.root = Some(root);
        self.ticked.clear();
        self.selected = None;
        self.expanded.clear();
        self.results = None;
        self.notice = None;
        self.blocked = Checks::default();
        self.screen = Screen::Scanning(progress, rx);
    }

    fn start_cleaning(&mut self, requests: Vec<Request>, shown: HashSet<String>) {
        let progress = Arc::new(CleanProgress::default());
        let total = requests.len();
        let (tx, rx) = channel();
        let (core, launcher, p) = (self.core.clone(), self.launcher.clone(), progress.clone());
        std::thread::spawn(move || {
            let drives: HashSet<PathBuf> = requests
                .iter()
                .filter_map(|r| r.path.ancestors().last().map(Path::to_path_buf))
                .collect();
            let before: Vec<_> = drives
                .into_iter()
                .filter_map(|p| winfs::free_and_total(&p).map(|(f, _)| (p, f)))
                .collect();
            let mut cleaner = Cleaner::new(&core.guard, &core.classifier, launcher.as_ref());
            cleaner.progress = Some(&p);
            // Only what was on the screen as going may go.
            cleaner.shown = Some(&shown);
            let outcomes = cleaner.run(&requests);
            let free = before
                .into_iter()
                .filter_map(|(p, b)| winfs::free_and_total(&p).map(|(a, _)| (p, b, a)))
                .collect();
            let _ = tx.send(Report { outcomes, free });
        });
        self.ticked.clear();
        self.selected = None;
        self.screen = Screen::Cleaning(progress, total, rx);
    }

    /// Can this be ticked? If not, why not.
    fn tickable(&self, item: &Item) -> Result<(), String> {
        if item.info.group == Group::DontTouch {
            return Err("This one should stay.".into());
        }
        match item.info.method {
            Method::EmptyCache | Method::DeleteFolder | Method::Recycle => {
                if self.core.guard.elevated {
                    return Err("Cleaning is off while running as administrator.".into());
                }
                self.core
                    .guard
                    .check(&key(&item.path), item.info.method == Method::EmptyCache)?;
                match self.blocked_reason(item) {
                    Some(why) => Err(why),
                    None => Ok(()),
                }
            }
            _ => Err("Removed through Windows, not by ticking.".into()),
        }
    }

    /// Protected things above, or (for whole removals) inside, this item. Looking takes
    /// disk reads, so it happens off the window's thread.
    fn blocked_reason(&self, item: &Item) -> Option<String> {
        const CHECKING: &str = "Checking what is inside…";
        let k = key(&item.path);
        let Ok(mut known) = self.blocked.lock() else {
            return Some(CHECKING.into());
        };
        if let Some(answer) = known.get(&k) {
            return answer.clone().unwrap_or_else(|| Some(CHECKING.into()));
        }
        let Some(scan) = self.results.as_ref().map(|r| r.scan.clone()) else {
            return Some(CHECKING.into());
        };
        known.insert(k.clone(), None);
        let (core, checks) = (self.core.clone(), self.blocked.clone());
        let (path, is_dir, method) = (item.path.clone(), item.is_dir, item.info.method);
        std::thread::spawn(move || {
            let why = protected_ancestor(&core.classifier, &path).or_else(|| {
                // Caches are checked entry by entry while they are emptied.
                if method == Method::EmptyCache || !is_dir {
                    return None;
                }
                let relative = path.strip_prefix(&scan.root_path).ok()?;
                let mut dir = &scan.root;
                for part in relative.components() {
                    let name = part.as_os_str().to_string_lossy();
                    dir = dir.dirs.iter().find(|d| d.name == name)?;
                }
                if dir.unreadable_total > 0 {
                    return Some("Part of it cannot be read, so it stays.".to_string());
                }
                protected_inside(&core.classifier, dir, &path)
            });
            if let Ok(mut checks) = checks.lock() {
                checks.insert(k, Some(why));
            }
        });
        Some(CHECKING.into())
    }

    fn checking(&self) -> bool {
        self.blocked
            .lock()
            .is_ok_and(|c| c.values().any(Option::is_none))
    }

    /// The program to uninstall, unless several share the folder.
    fn program_of(&self, item: &Item) -> Option<Program> {
        let program = &self.core.classifier.programs[item.program?];
        let shared = self.core.classifier.programs_at(&program.location).len() > 1;
        (!shared).then(|| program.clone())
    }

    fn request(&self, item: &Item) -> Request {
        Request {
            path: item.path.clone(),
            id: item.id,
            method: item.info.method,
            size: item.size,
            title: self.title_of(item),
            program: self.program_of(item),
        }
    }

    fn title_of(&self, item: &Item) -> String {
        let name = item.path.file_name().map_or_else(
            || item.path.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        if let Some(i) = item.program {
            let program = &self.core.classifier.programs[i];
            return match self.core.classifier.programs_at(&program.location).len() {
                0 | 1 => program.name.clone(),
                n => format!("{} and {} more", program.name, n - 1),
            };
        }
        match item.info.id {
            "unknown" | "download" | "bigmedia" | "steamgame" | "epicgame" => name,
            "nodemodules" | "nodemodules-nolock" | "rusttarget" | "rusttarget-unproven" => {
                let project = item
                    .path
                    .parent()
                    .and_then(Path::file_name)
                    .unwrap_or_default()
                    .to_string_lossy();
                format!("{name} of {project}")
            }
            _ => item.info.title.to_string(),
        }
    }

    fn tick_box(&mut self, ui: &mut Ui, item: &Item) {
        let k = key(&item.path);
        let allowed = self.tickable(item);
        // No box at all for things that cannot be ticked; the side panel says why.
        if allowed.is_err() {
            ui.add_space(ui.spacing().icon_width + ui.spacing().item_spacing.x);
            return;
        }
        let mut on = self.ticked.contains_key(&k);
        let label = format!("Select {}", self.title_of(item));
        let response = ui.add(egui::Checkbox::without_text(&mut on));
        response.widget_info(|| egui::WidgetInfo::selected(egui::Role::CheckBox, true, on, &label));
        if response.changed() {
            if on {
                self.ticked.insert(k, self.request(item));
            } else {
                self.ticked.remove(&k);
            }
        }
    }

    fn poll(&mut self) {
        match &self.screen {
            Screen::Scanning(_, rx) => match rx.try_recv() {
                Ok(Ok(Some(results))) => {
                    self.results = Some(results);
                    self.screen = Screen::Results;
                }
                Ok(Ok(None)) => {
                    self.notice = Some("Scan cancelled. Nothing was changed.".into());
                    self.screen = Screen::Home;
                }
                Ok(Err(e)) => self.screen = Screen::Error(e),
                Err(TryRecvError::Disconnected) => {
                    self.screen =
                        Screen::Error("The scan stopped unexpectedly. Nothing was changed.".into());
                }
                Err(TryRecvError::Empty) => {}
            },
            Screen::Cleaning(_, _, rx) => match rx.try_recv() {
                Ok(report) => {
                    // Do not keep listing things that are gone.
                    if let Some(r) = &mut self.results {
                        r.items.retain(|i| winfs::stat(&i.path).is_ok());
                    }
                    self.blocked = Checks::default();
                    self.screen = Screen::Finished(report);
                }
                Err(TryRecvError::Disconnected) => {
                    // The close asked for during this cleanup is not carried to the next.
                    self.close_pending = false;
                    self.results = None;
                    self.screen = Screen::Error(
                        "Cleaning stopped unexpectedly. Some items may already have been \
                         removed; scan again to see what is left."
                            .into(),
                    );
                }
                Err(TryRecvError::Empty) => {}
            },
            _ => {}
        }
    }

    fn top_bar(&mut self, ui: &mut Ui) {
        let busy = matches!(self.screen, Screen::Scanning(..) | Screen::Cleaning(..));
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Spacewise")
                    .font(strong(20.0))
                    .color(accent(ui.visuals().dark_mode)),
            );
            ui.add_space(12.0);
            ui.add_enabled_ui(!busy, |ui| {
                if ui.button("Drives").clicked() {
                    self.screen = Screen::Home;
                }
                if ui.button("Choose folder…").clicked()
                    && let Some(folder) = rfd::FileDialog::new().pick_folder()
                {
                    self.start_scan(folder);
                }
                if let Some(root) = self.root.clone()
                    && ui.button("Scan again").clicked()
                {
                    self.start_scan(root);
                }
                if self.results.is_some()
                    && !matches!(self.screen, Screen::Results)
                    && ui.button("Back to results").clicked()
                {
                    self.screen = Screen::Results;
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let dark = ui.visuals().dark_mode;
                if ui
                    .button(if dark { "Light look" } else { "Dark look" })
                    .clicked()
                {
                    ui.ctx().set_theme(if dark {
                        egui::Theme::Light
                    } else {
                        egui::Theme::Dark
                    });
                }
            });
        });
    }

    fn home(&mut self, ui: &mut Ui) {
        ui.add_space(24.0);
        ui.heading("What is taking your space?");
        ui.label("Scanning only reads. Nothing is removed until you tick it and confirm.");
        if let Some(n) = &self.notice {
            ui.add_space(4.0);
            ui.label(RichText::new(n).italics());
        }
        ui.add_space(16.0);
        for drive in self.core.env.drives.clone() {
            let Some((free, total)) = winfs::free_and_total(&drive) else {
                continue;
            };
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    // Fixed width so the bars line up.
                    let name = RichText::new(format!("Drive {}", drive.display()));
                    ui.add_sized([96.0, 24.0], egui::Label::new(name.font(strong(17.0))));
                    bar(
                        ui,
                        260.0,
                        (total - free) as f32 / total.max(1) as f32,
                        accent(ui.visuals().dark_mode),
                    );
                    ui.label(format!("{} free of {}", size_text(free), size_text(total)));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button(format!("Scan {}", drive.display())).clicked() {
                            self.start_scan(drive.clone());
                        }
                    });
                });
            });
        }
        ui.add_space(8.0);
        ui.label(RichText::new("Or use Choose folder… to look at just one folder.").weak());
    }

    fn scanning(&mut self, ui: &mut Ui, progress: &Progress) {
        ui.add_space(60.0);
        ui.vertical_centered(|ui| {
            ui.add(egui::Spinner::new().size(36.0));
            ui.add_space(8.0);
            ui.heading("Looking through your files");
            ui.label(format!(
                "{} files, {} so far",
                progress.files.load(Ordering::Relaxed),
                size_text(progress.bytes.load(Ordering::Relaxed))
            ));
            let current = progress
                .current
                .lock()
                .map(|c| c.clone())
                .unwrap_or_default();
            ui.add(egui::Label::new(RichText::new(current).weak().small()).truncate());
            ui.add_space(12.0);
            if ui.button("Cancel scan").clicked() {
                progress.cancel.store(true, Ordering::Relaxed);
            }
        });
    }

    fn summary(&mut self, ui: &mut Ui) {
        let Some(r) = &self.results else { return };
        let dark = ui.visuals().dark_mode;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(size_text(r.scan.root.size)).font(strong(26.0)));
            ui.label(format!(
                "in {} files under {}",
                r.scan.root.files,
                r.scan.root_path.display()
            ));
        });
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.filter.is_none(), "Everything")
                .clicked()
            {
                self.filter = None;
            }
            for g in [Group::Safe, Group::YourCall, Group::DontTouch] {
                let total: u64 = r
                    .items
                    .iter()
                    .filter(|i| i.info.group == g)
                    .map(|i| i.size)
                    .sum();
                ui.add_space(8.0);
                group_mark(ui, g);
                let text = RichText::new(format!("{}  {}", g.label(), size_text(total)))
                    .color(group_colour(g, dark));
                if ui.selectable_label(self.filter == Some(g), text).clicked() {
                    self.filter = Some(g);
                    self.tab = Tab::Biggest;
                }
            }
        });
        // For a whole drive, say how much Windows reports as used that the scan did not see.
        if r.scan.root_path.parent().is_none()
            && let Some((free, total)) = winfs::free_and_total(&r.scan.root_path)
        {
            let unseen = (total - free).saturating_sub(r.scan.root.size);
            if unseen > 1024 * 1024 * 1024 {
                ui.label(format!(
                    "Windows says {} is used. The other {} is in places a normal account cannot see (restore points, file system records, locked folders).",
                    size_text(total - free),
                    size_text(unseen)
                ));
            }
        }
        if r.scan.root.unreadable_total > 0 {
            egui::CollapsingHeader::new(format!(
                "{} could not be read, so their size is not counted",
                plural(r.scan.root.unreadable_total, "folder")
            ))
            .id_salt("unreadable")
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .max_height(120.0)
                    .show(ui, |ui| {
                        for p in &r.unreadable {
                            ui.label(RichText::new(p).small());
                        }
                        let listed = r.unreadable.len() as u64;
                        if r.scan.root.unreadable_total > listed {
                            ui.label(format!(
                                "…and {} more not listed here.",
                                r.scan.root.unreadable_total - listed
                            ));
                        }
                    });
            });
        }
        if !r.leftovers.is_empty() {
            egui::CollapsingHeader::new(format!(
                "{} left over from an interrupted cleanup",
                plural(r.leftovers.len() as u64, "folder")
            ))
            .id_salt("leftovers")
            .show(ui, |ui| {
                ui.label(
                    "Spacewise renames a folder before deleting it, and these were not \
                     finished. They may be only part of the original. Spacewise never \
                     deletes them on its own.",
                );
                egui::ScrollArea::vertical()
                    .id_salt("leftover-list")
                    .max_height(100.0)
                    .show(ui, |ui| {
                        for p in &r.leftovers {
                            ui.label(RichText::new(p).monospace());
                        }
                    });
            });
        }
        let (links, cloud) = (r.scan.root.links_total, r.scan.root.cloud_total);
        if links + cloud > 0 {
            ui.label(
                RichText::new(format!(
                    "Not followed: {} and {}.",
                    plural(links, "shortcut link"),
                    plural(cloud, "online-only cloud folder")
                ))
                .weak()
                .small(),
            );
        }
        ui.horizontal(|ui| {
            for (tab, label) in [
                (Tab::Biggest, "Biggest items"),
                (Tab::Folders, "Folders"),
                (Tab::Grew, "What grew"),
            ] {
                if ui
                    .selectable_label(self.tab == tab, RichText::new(label).font(strong(15.0)))
                    .clicked()
                {
                    self.tab = tab;
                }
            }
        });
    }

    fn biggest(&mut self, ui: &mut Ui) {
        let Some(r) = &self.results else { return };
        let items: Vec<Item> = r
            .items
            .iter()
            .filter(|i| self.filter.is_none_or(|g| i.info.group == g))
            .cloned()
            .collect();
        if items.is_empty() {
            ui.add_space(30.0);
            ui.label("Nothing large in this group. Try Everything, or the Folders view.");
            return;
        }
        let largest = items[0].size.max(1);
        egui::ScrollArea::vertical().auto_shrink(false).show_rows(
            ui,
            52.0,
            items.len(),
            |ui, range| {
                for item in &items[range] {
                    self.item_row(ui, item, largest);
                }
            },
        );
    }

    fn item_row(&mut self, ui: &mut Ui, item: &Item, largest: u64) {
        let selected = self.selected.as_ref().is_some_and(|s| s.path == item.path);
        let fill = if selected {
            ui.visuals().selection.bg_fill
        } else {
            ui.visuals().faint_bg_color
        };
        let width = ui.available_width();
        let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 52.0), Sense::click());
        ui.painter().rect_filled(rect, 6.0, fill);
        if response.clicked() {
            self.selected = Some(item.clone());
        }
        let mut row = ui.new_child(
            egui::UiBuilder::new()
                .max_rect(rect.shrink2(egui::vec2(10.0, 4.0)))
                .layout(Layout::left_to_right(Align::Center)),
        );
        let ui = &mut row;
        self.tick_box(ui, item);
        group_mark(ui, item.info.group);
        let text_width = (ui.available_width() - 210.0).max(120.0);
        ui.allocate_ui_with_layout(
            egui::vec2(text_width, 44.0),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_min_width(text_width);
                ui.spacing_mut().item_spacing.y = 1.0;
                let title = RichText::new(self.title_of(item)).font(strong(14.5));
                if ui
                    .add(egui::Label::new(title).truncate().sense(Sense::click()))
                    .clicked()
                {
                    self.selected = Some(item.clone());
                }
                let line = format!("{}  ·  {}", item.info.group.label(), item.path.display());
                ui.add(egui::Label::new(RichText::new(line).weak().small()).truncate());
            },
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let colour = group_colour(item.info.group, ui.visuals().dark_mode);
            bar(ui, 110.0, item.size as f32 / largest as f32, colour);
            ui.label(RichText::new(size_text(item.size)).font(strong(14.5)));
        });
    }

    fn tree(&mut self, ui: &mut Ui) {
        let Some(r) = self.results.take() else { return };
        let mut rows = Vec::new();
        tree_rows(
            &r.scan.root,
            &r.scan.root_path,
            0,
            &self.expanded,
            &mut rows,
        );
        egui::ScrollArea::vertical().auto_shrink(false).show_rows(
            ui,
            26.0,
            rows.len(),
            |ui, range| {
                for row in &rows[range] {
                    ui.horizontal(|ui| {
                        ui.set_height(26.0);
                        ui.add_space(row.depth as f32 * 18.0);
                        let open = self.expanded.contains(&row.path);
                        if row.has_children {
                            if ui
                                .add_sized(
                                    [24.0, 22.0],
                                    egui::Button::new(if open { "−" } else { "+" }),
                                )
                                .clicked()
                            {
                                if open {
                                    self.expanded.remove(&row.path);
                                } else {
                                    self.expanded.insert(row.path.clone());
                                }
                            }
                        } else {
                            ui.add_space(34.0);
                        }
                        bar(
                            ui,
                            80.0,
                            row.size as f32 / row.parent_size.max(1) as f32,
                            accent(ui.visuals().dark_mode),
                        );
                        ui.add_sized([74.0, 20.0], egui::Label::new(size_text(row.size)));
                        if row.summary {
                            ui.label(RichText::new(&row.name).weak());
                            return;
                        }
                        let selected = self.selected.as_ref().is_some_and(|s| s.path == row.path);
                        if ui.selectable_label(selected, &row.name).clicked() {
                            self.selected = Some(self.describe(row));
                        }
                        if row.unreadable {
                            ui.label(RichText::new("(could not be read)").weak());
                        }
                    });
                }
            },
        );
        self.results = Some(r);
    }

    fn describe(&self, row: &TreeRow) -> Item {
        let hit = self.core.classifier.classify(&Subject {
            path: &key(&row.path),
            is_dir: row.is_dir,
            size: row.size,
            markers: row.markers,
            parent_markers: row.parent_markers,
        });
        Item {
            path: row.path.clone(),
            size: row.size,
            files: row.files,
            id: row.id,
            is_dir: row.is_dir,
            info: hit.map_or(&UNKNOWN, |h| h.info),
            program: hit.and_then(|h| h.program),
        }
    }

    fn grew(&mut self, ui: &mut Ui) {
        let Some(r) = &self.results else { return };
        let Some((age, growth)) = &r.growth else {
            ui.add_space(30.0);
            ui.label("This is the first scan of this place. Scan it again later to see what grew.");
            return;
        };
        let ago = match age {
            0..60 => "less than a minute".into(),
            60..3600 => plural(age / 60, "minute"),
            3600..86400 => plural(age / 3600, "hour"),
            _ => plural(age / 86400, "day"),
        };
        ui.label(format!("Compared with the scan {ago} ago."));
        if growth.is_empty() {
            ui.label("Nothing grew by more than 50 MB.");
            return;
        }
        let largest = growth[0].delta().max(1);
        egui::ScrollArea::vertical().auto_shrink(false).show_rows(
            ui,
            24.0,
            growth.len(),
            |ui, range| {
                for g in &growth[range] {
                    ui.horizontal(|ui| {
                        bar(
                            ui,
                            100.0,
                            g.delta() as f32 / largest as f32,
                            accent(ui.visuals().dark_mode),
                        );
                        ui.label(
                            RichText::new(format!("+{}", size_text(g.delta()))).font(strong(14.0)),
                        );
                        ui.label(RichText::new(if g.before.is_none() { "new" } else { "" }).weak());
                        ui.add(egui::Label::new(&g.path).truncate());
                    });
                }
            },
        );
    }

    fn details(&mut self, ui: &mut Ui) {
        let Some(item) = self.selected.clone() else {
            ui.add_space(20.0);
            ui.label(
                RichText::new("Click an item to see what it is and what happens if you remove it.")
                    .weak(),
            );
            return;
        };
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(6.0);
            ui.label(RichText::new(self.title_of(&item)).font(strong(18.0)));
            ui.horizontal(|ui| {
                group_mark(ui, item.info.group);
                let colour = group_colour(item.info.group, ui.visuals().dark_mode);
                ui.label(RichText::new(item.info.group.label()).color(colour));
                ui.label(format!("· {}", size_text(item.size)));
                if item.is_dir {
                    ui.label(format!("· {}", plural(item.files, "file")));
                }
            });
            let maker = item.program.map_or_else(
                || item.info.maker.to_string(),
                |i| self.core.classifier.programs[i].publisher.clone(),
            );
            for (heading, text) in [
                ("What it is", item.info.what.to_string()),
                ("Made by", maker),
                ("If you remove it", item.info.removal.to_string()),
                (
                    "How it is removed",
                    method_text(item.info.method).to_string(),
                ),
                ("Where", item.path.display().to_string()),
            ] {
                if !text.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new(heading).weak().small());
                    ui.add(egui::Label::new(text).wrap());
                }
            }
            if self.core.env.is_synced(&item.path) {
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(ONEDRIVE_WARNING).font(strong(14.0))).wrap());
            }
            ui.add_space(14.0);
            if ui.button("Show in Explorer").clicked() {
                open_in_explorer(&self.core.env, &item.path);
            }
            match item.info.method {
                Method::Open(target) => {
                    if ui.button("Open the Windows page").clicked()
                        && let Err(e) = self.launcher.open(target, "")
                    {
                        self.notice = Some(e);
                    }
                }
                Method::Uninstall => {
                    if ui.button("Uninstall…").clicked() {
                        self.screen = Screen::Confirm(vec![self.request(&item)]);
                    }
                }
                _ => {
                    if let Err(why) = self.tickable(&item) {
                        ui.label(RichText::new(why).italics());
                    } else {
                        let k = key(&item.path);
                        let ticked = self.ticked.contains_key(&k);
                        if ui
                            .button(if ticked { "Untick" } else { "Tick for cleanup" })
                            .clicked()
                        {
                            if ticked {
                                self.ticked.remove(&k);
                            } else {
                                self.ticked.insert(k, self.request(&item));
                            }
                        }
                    }
                }
            }
            if let Some(n) = &self.notice {
                ui.label(RichText::new(n).italics());
            }
        });
    }

    fn selection_bar(&mut self, ui: &mut Ui) {
        let requests = plan(&self.ticked);
        let total: u64 = requests.iter().map(|r| r.size).sum();
        ui.horizontal(|ui| {
            ui.label(if requests.is_empty() {
                "Nothing ticked".to_string()
            } else {
                format!(
                    "{} ticked, {}",
                    plural(requests.len() as u64, "item"),
                    size_text(total)
                )
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let button =
                    egui::Button::new(RichText::new("Review and clean…").font(strong(15.0)));
                if ui.add_enabled(!requests.is_empty(), button).clicked() {
                    self.screen = Screen::Confirm(requests.clone());
                }
                if !requests.is_empty() && ui.button("Untick all").clicked() {
                    self.ticked.clear();
                }
            });
        });
    }

    fn confirm(&mut self, ui: &mut Ui, requests: &[Request]) {
        // For Temp only what is listed as going counts, not the whole folder.
        let going = self.temp_going();
        let temp = requests.iter().any(|r| self.is_temp(r));
        if temp && going.is_none() {
            // The list can arrive half way through a frame; come back for the total.
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(100));
        }
        let permanent: u64 = requests
            .iter()
            .filter(|r| is_permanent(r.method))
            .map(|r| {
                if self.is_temp(r) {
                    going.unwrap_or(0)
                } else {
                    r.size
                }
            })
            .sum();
        let binned: u64 = requests
            .iter()
            .filter(|r| r.method == Method::Recycle)
            .map(|r| r.size)
            .sum();
        let dark = ui.visuals().dark_mode;
        ui.add_space(8.0);
        ui.heading("Check this list before anything happens");
        if requests.iter().any(|r| is_permanent(r.method)) {
            let size = size_text(permanent);
            let headline = if temp && going.is_none() {
                "Working out what will be deleted permanently…".to_string()
            } else if temp {
                format!(
                    "Up to {size} will be deleted permanently. It does not go to the Recycle Bin."
                )
            } else {
                format!(
                    "{size} of caches and rebuildable files will be deleted permanently. They do not go to the Recycle Bin."
                )
            };
            ui.label(
                RichText::new(headline)
                    .font(strong(14.5))
                    .color(group_colour(Group::DontTouch, dark)),
            );
        }
        if requests.iter().any(|r| r.method == Method::Recycle) {
            ui.label(format!(
                "{} will go to the Recycle Bin. That frees no space until you empty the bin.",
                size_text(binned)
            ));
        }
        if requests
            .iter()
            .any(|r| r.method == Method::Recycle && self.core.env.is_synced(&r.path))
        {
            ui.label(
                RichText::new(ONEDRIVE_WARNING)
                    .font(strong(14.5))
                    .color(group_colour(Group::DontTouch, dark)),
            );
        }
        ui.label("Files that are in use are skipped. You can keep your apps open.");
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Cancel").clicked() {
                self.screen = Screen::Results;
            }
            let label = match requests {
                [r] if r.method == Method::Uninstall => "Start the uninstaller".to_string(),
                _ => format!("Yes, clean {}", plural(requests.len() as u64, "item")),
            };
            let needs_list = requests.iter().any(|r| self.is_temp(r));
            let ready = !needs_list || self.shown_as_going().is_some();
            let yes = egui::Button::new(RichText::new(label).font(strong(15.0)));
            if ui.add_enabled(ready, yes).clicked() {
                let stale = needs_list && self.list_age().is_none_or(|a| a > self.list_max_age);
                if !stale {
                    let shown = self.shown_as_going().unwrap_or_default();
                    self.start_cleaning(requests.to_vec(), shown);
                }
            }
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                for r in requests {
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (size, what) = if self.is_temp(r) {
                                let size = going.map(|g| format!("up to {}", size_text(g)));
                                (
                                    size.unwrap_or_default(),
                                    "Permanently delete what is marked below (the folder stays)",
                                )
                            } else {
                                (size_text(r.size), method_text(r.method))
                            };
                            ui.label(RichText::new(size).font(strong(15.0)));
                            ui.label(what);
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(r.path.display().to_string()).monospace(),
                            )
                            .wrap(),
                        );
                        if self.core.env.is_synced(&r.path) && r.method == Method::Recycle {
                            ui.label("Synced with OneDrive.");
                        }
                        if r.method == Method::Uninstall {
                            self.uninstall_lines(ui, r);
                        } else if self.is_temp(r) {
                            self.temp_lines(ui);
                        }
                    });
                }
            });
    }

    fn is_temp(&self, r: &Request) -> bool {
        r.method == Method::EmptyCache && key(&r.path) == key(&self.core.env.temp)
    }

    fn temp_lines(&self, ui: &mut Ui) {
        let warning = "Whatever is marked \"will be deleted\" will be permanently lost, including \
                       anything you saved there yourself.";
        let colour = group_colour(Group::DontTouch, ui.visuals().dark_mode);
        ui.label(RichText::new(warning).font(strong(14.5)).color(colour));
        if self.list_refreshed {
            ui.label("The list was getting old, so it was made again. Check it once more.");
        }
        let list = self.temp_list.as_ref().and_then(|l| l.lock().ok());
        let Some((_, entries)) = list.as_ref().and_then(|l| l.as_ref()) else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Listing what is in Temp…");
            });
            return;
        };
        ui.label(
            "A single file goes only if it is a temporary, log, trace or crash-dump file. A \
             folder stays unless it is one of these: a program unpacked by PyInstaller (_MEI, \
             which may hold code or images); a browser profile left by a script (not signed in, \
             no bookmarks, passwords or added extensions, used within one day); a download of \
             installer packages; or nothing but empty folders. It also stays if it holds a \
             code repository or was touched in the last 24 hours. Anything in use when \
             cleaning starts stays, as does anything not listed here.",
        );
        ui.label(format!(
            "{} entries; up to {} to be deleted.",
            entries.len(),
            size_text(going_in(entries))
        ));
        egui::ScrollArea::vertical()
            .id_salt("temp-entries")
            .max_height(260.0)
            .auto_shrink([false, true])
            .show_rows(ui, 20.0, entries.len(), |ui, range| {
                for e in &entries[range] {
                    let verdict = match e.keep {
                        Some(why) => format!("stays: {why}"),
                        None => "will be deleted".to_string(),
                    };
                    let line = format!("{:>9}   {}   ({verdict})", size_text(e.size), e.name);
                    ui.add(egui::Label::new(RichText::new(line).monospace()).truncate());
                }
            });
    }

    /// How long ago the Temp listing was finished, if it has been.
    fn list_age(&self) -> Option<Duration> {
        let list = self.temp_list.as_ref()?.lock().ok()?;
        Some(list.as_ref()?.0.elapsed())
    }

    /// Size of what the Temp listing marks as going, once it is there.
    fn temp_going(&self) -> Option<u64> {
        let list = self.temp_list.as_ref()?.lock().ok()?;
        Some(going_in(&list.as_ref()?.1))
    }

    /// Names of the Temp entries listed as going, once the listing is there.
    fn shown_as_going(&self) -> Option<HashSet<String>> {
        let list = self.temp_list.as_ref()?.lock().ok()?;
        Some(
            list.as_ref()?
                .1
                .iter()
                .filter(|e| e.keep.is_none())
                .map(|e| e.name.to_lowercase())
                .collect(),
        )
    }

    fn uninstall_lines(&self, ui: &mut Ui, r: &Request) {
        ui.label(RichText::new(format!("Program: {}", r.title)).font(strong(14.5)));
        match uninstall_command(&self.core.classifier, r) {
            Ok(Some((exe, args))) => {
                ui.label("This command will be started:");
                let command = format!("\"{exe}\" {args}");
                ui.add(egui::Label::new(RichText::new(command).monospace()).wrap());
            }
            Ok(None) => {
                ui.label(
                    "Windows Installed apps will open, and you choose there. \
                     (Several programs share this folder, or it has no uninstall command.)",
                );
            }
            Err(e) => {
                ui.label(e);
            }
        }
    }

    fn finished(&mut self, ui: &mut Ui, report: &Report) {
        ui.add_space(8.0);
        ui.heading("Done");
        ui.label(RichText::new(summary_line(&report.outcomes)).font(strong(17.0)));
        for (drive, before, after) in &report.free {
            let change = if after >= before {
                format!("{} more", size_text(after - before))
            } else {
                format!("{} less", size_text(before - after))
            };
            ui.label(format!(
                "Measured on {}: {} free before, {} after ({change}). Other programs can change this too.",
                drive.display(),
                size_text(*before),
                size_text(*after)
            ));
        }
        ui.horizontal(|ui| {
            if ui.button("Scan again to refresh").clicked()
                && let Some(root) = self.root.clone()
            {
                self.start_scan(root);
            }
            if report.outcomes.iter().any(|o| o.status == Status::Recycled)
                && ui.button("Open Recycle Bin").clicked()
            {
                let _ = self.launcher.open(crate::rules::RECYCLE_BIN, "");
            }
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                for o in &report.outcomes {
                    card(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(status_text(o.status)).font(strong(14.5)));
                            ui.label(&o.title);
                            if o.freed > 0 {
                                ui.label(format!("freed {}", size_text(o.freed)));
                            }
                            if o.recycled > 0 {
                                ui.label(format!("{} now in the bin", size_text(o.recycled)));
                            }
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(o.path.display().to_string()).monospace(),
                            )
                            .wrap(),
                        );
                        for line in outcome_lines(o) {
                            ui.label(line);
                        }
                        if !o.note.is_empty() {
                            ui.label(&o.note);
                        }
                    });
                }
            });
    }
}

fn cleaning(ui: &mut Ui, progress: &CleanProgress, total: usize) {
    ui.add_space(60.0);
    ui.vertical_centered(|ui| {
        ui.add(egui::Spinner::new().size(36.0));
        ui.heading("Cleaning");
        ui.label(format!(
            "Item {} of {total}, {} files and folders looked at",
            progress.item.load(Ordering::Relaxed) + 1,
            progress.files.load(Ordering::Relaxed)
        ));
        let current = progress
            .current
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();
        ui.add(egui::Label::new(RichText::new(current).weak().small()).truncate());
        ui.add_space(12.0);
        if progress.cancel.load(Ordering::Relaxed) {
            ui.label("Stopping at the next safe point…");
        } else if ui.button("Cancel cleanup").clicked() {
            progress.cancel.store(true, Ordering::Relaxed);
        }
        ui.label(
            RichText::new(
                "What is already removed stays removed. A folder that is being deleted is \
                 finished first.",
            )
            .weak()
            .small(),
        );
    });
}

pub fn status_text(s: Status) -> &'static str {
    match s {
        Status::Cleaned => "Cleaned",
        Status::Partly => "Partly cleaned",
        Status::Skipped => "Skipped",
        Status::Failed => "Not done",
        Status::Recycled => "Recycled",
        Status::Opened => "Opened",
    }
}

fn outcome_lines(o: &Outcome) -> Vec<String> {
    let mut lines = Vec::new();
    if o.in_use_files > 0 {
        lines.push(format!(
            "Skipped {} ({}) in use.",
            plural(o.in_use_files, "file"),
            size_text(o.in_use_bytes)
        ));
    }
    if o.recent_items > 0 {
        lines.push(format!(
            "Recent, left alone: {} ({}), newer than 24 hours or written during the check.",
            plural(o.recent_items, "item"),
            size_text(o.recent_bytes)
        ));
    }
    if o.restart_items > 0 {
        lines.push(format!(
            "Left {} that Windows is waiting to change at the next restart.",
            plural(o.restart_items, "item")
        ));
    }
    if o.kept_folders > 0 {
        lines.push(format!(
            "Left {} whole ({}).",
            plural(o.kept_folders, "folder"),
            size_text(o.kept_bytes)
        ));
    }
    if o.denied > 0 {
        lines.push(format!("Not permitted: {}.", plural(o.denied, "item")));
    }
    if !o.kept_work.is_empty() {
        lines.push(format!(
            "Kept because it may be yours ({}):",
            plural(o.kept_work.len() as u64, "entry")
        ));
        lines.extend(
            o.kept_work
                .iter()
                .take(50)
                .map(|p| format!("    {}", p.display())),
        );
        if o.kept_work.len() > 50 {
            lines.push(format!("    …and {} more.", o.kept_work.len() - 50));
        }
    }
    if o.not_shown > 0 {
        lines.push(format!(
            "Left {} that the list did not show as going.",
            plural(o.not_shown, "entry")
        ));
    }
    if o.other_skipped > 0 {
        lines.push(format!(
            "Left {} alone (protected, a link, or cloud-only).",
            plural(o.other_skipped, "item")
        ));
    }
    lines
}

pub fn summary_line(outcomes: &[Outcome]) -> String {
    let sum = |f: fn(&Outcome) -> u64| outcomes.iter().map(f).sum::<u64>();
    let mut text = format!("Freed {}.", size_text(sum(|o| o.freed)));
    let recycled = sum(|o| o.recycled);
    if recycled > 0 {
        text += &format!(" Moved {} to the Recycle Bin.", size_text(recycled));
    }
    let busy = sum(|o| o.in_use_files);
    if busy > 0 {
        text += &format!(
            " Skipped {} ({}) that {} in use.",
            plural(busy, "file"),
            size_text(sum(|o| o.in_use_bytes)),
            if busy == 1 { "is" } else { "are" }
        );
    }
    let recent = sum(|o| o.recent_items);
    if recent > 0 {
        text += &format!(
            " Left {} ({}) alone as recent.",
            plural(recent, "item"),
            size_text(sum(|o| o.recent_bytes))
        );
    }
    if outcomes.iter().any(|o| o.cancelled) {
        text += " You cancelled, so the rest was not done.";
    }
    let failed = outcomes
        .iter()
        .filter(|o| o.status == Status::Failed)
        .count() as u64;
    if failed > 0 {
        text += &format!(" {} could not be done; see below.", plural(failed, "item"));
    }
    text
}

struct TreeRow {
    path: PathBuf,
    name: String,
    depth: usize,
    size: u64,
    parent_size: u64,
    files: u64,
    id: u64,
    is_dir: bool,
    has_children: bool,
    unreadable: bool,
    summary: bool,
    markers: u8,
    parent_markers: u8,
}

fn tree_rows(
    dir: &Dir,
    path: &Path,
    depth: usize,
    expanded: &HashSet<PathBuf>,
    out: &mut Vec<TreeRow>,
) {
    let row = |name: &str, path: PathBuf, size: u64| TreeRow {
        path,
        name: name.to_string(),
        depth,
        size,
        parent_size: dir.size,
        files: 1,
        id: 0,
        is_dir: false,
        has_children: false,
        unreadable: false,
        summary: false,
        markers: 0,
        parent_markers: dir.markers,
    };
    let (mut d, mut f) = (0, 0);
    while d < dir.dirs.len() || f < dir.big_files.len() {
        let take_dir = d < dir.dirs.len()
            && (f >= dir.big_files.len() || dir.dirs[d].size >= dir.big_files[f].size);
        if take_dir {
            let child = &dir.dirs[d];
            d += 1;
            let child_path = path.join(&child.name);
            out.push(TreeRow {
                files: child.files,
                id: child.id,
                is_dir: true,
                has_children: !child.dirs.is_empty()
                    || !child.big_files.is_empty()
                    || child.small_count > 0,
                unreadable: child.unreadable,
                markers: child.markers,
                ..row(&child.name, child_path.clone(), child.size)
            });
            if expanded.contains(&child_path) {
                tree_rows(child, &child_path, depth + 1, expanded, out);
            }
        } else {
            let file = &dir.big_files[f];
            f += 1;
            out.push(TreeRow {
                id: file.id,
                ..row(&file.name, path.join(&file.name), file.size)
            });
        }
    }
    if dir.small_count > 0 {
        out.push(TreeRow {
            summary: true,
            ..row(
                &format!("{} under 1 MB each", plural(dir.small_count, "file")),
                path.to_path_buf(),
                dir.small_size,
            )
        });
    }
}

const ONEDRIVE_WARNING: &str = "OneDrive syncs this: removing it also removes it from the cloud \
                                and from your other devices.";

/// The first thing inside `dir` that must never be deleted, going by the scan.
fn protected_inside(classifier: &Classifier, dir: &Dir, path: &Path) -> Option<String> {
    let check = |name: &str, is_dir: bool, size: u64, markers: u8| {
        let child = path.join(name);
        let hit = classifier.classify(&Subject {
            path: &key(&child),
            is_dir,
            size,
            markers,
            parent_markers: dir.markers,
        });
        protected_title(hit)
            .map(|t| format!("It contains something protected ({t}): {}", child.display()))
    };
    dir.big_files
        .iter()
        .find_map(|f| check(&f.name, false, f.size, 0))
        .or_else(|| {
            dir.dirs.iter().find_map(|d| {
                check(&d.name, true, d.size, d.markers)
                    .or_else(|| protected_inside(classifier, d, &path.join(&d.name)))
            })
        })
}

fn card(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .corner_radius(8)
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            contents(ui);
        });
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll();
        if ctx.input(|i| i.viewport().close_requested())
            && let Screen::Cleaning(progress, ..) = &self.screen
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            progress.cancel.store(true, Ordering::Relaxed);
            self.close_pending = true;
        }
        if self.close_pending
            && let Screen::Finished(report) = &self.screen
        {
            self.close_pending = false;
            // Stay open if there is something the user needs to read.
            if report.outcomes.iter().all(|o| o.stopped_part_way == 0) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
        match &self.screen {
            Screen::Confirm(requests) => {
                let old = self.list_age().is_some_and(|a| a > self.list_max_age);
                if old {
                    self.temp_list = None;
                    self.list_refreshed = true;
                }
                if self.temp_list.is_none() && requests.iter().any(|r| self.is_temp(r)) {
                    let list = TempList::default();
                    let (out, temp) = (list.clone(), self.core.env.temp.clone());
                    std::thread::spawn(move || {
                        let entries = temp_preview(&temp, &programs::pending_restart_paths());
                        if let Ok(mut out) = out.lock() {
                            *out = Some((Instant::now(), entries));
                        }
                    });
                    self.temp_list = Some(list);
                }
            }
            _ => {
                self.temp_list = None;
                self.list_refreshed = false;
            }
        }
        let listing = self
            .temp_list
            .as_ref()
            .is_some_and(|l| l.lock().is_ok_and(|l| l.is_none()));
        if listing
            || self.checking()
            || matches!(self.screen, Screen::Scanning(..) | Screen::Cleaning(..))
        {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let margin = egui::Margin::symmetric(16, 10);
        let frame = egui::Frame::new()
            .fill(ui.visuals().panel_fill)
            .inner_margin(margin);
        egui::Panel::top("top")
            .frame(frame)
            .show(ui, |ui| self.top_bar(ui));
        if self.core.guard.elevated {
            egui::Panel::top("elevated").frame(frame).show(ui, |ui| {
                ui.label(
                    "Running as administrator: cleaning is switched off. Start Spacewise normally.",
                );
            });
        }
        // Screens own their data while drawing, then hand it back unless they moved on.
        let screen = std::mem::replace(&mut self.screen, Screen::Home);
        let is_results = matches!(screen, Screen::Results);
        if is_results {
            self.screen = Screen::Results;
            egui::Panel::bottom("ticks")
                .frame(frame)
                .show(ui, |ui| self.selection_bar(ui));
            egui::Panel::right("details")
                .frame(frame)
                .default_size(300.0)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    self.details(ui);
                });
        }
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            if is_results {
                self.summary(ui);
                ui.separator();
                match self.tab {
                    Tab::Biggest => self.biggest(ui),
                    Tab::Folders => self.tree(ui),
                    Tab::Grew => self.grew(ui),
                }
                return;
            }
            // A button below may replace `self.screen`; keep ours only if none did.
            self.screen = Screen::Error(String::new());
            let marker = |s: &Screen| matches!(s, Screen::Error(e) if e.is_empty());
            match &screen {
                Screen::Home => self.home(ui),
                Screen::Scanning(progress, _) => self.scanning(ui, progress),
                Screen::Error(message) => {
                    ui.add_space(40.0);
                    ui.heading("That did not work");
                    ui.label(message);
                    ui.label("Pick another drive or folder.");
                    if ui.button("Back to drives").clicked() {
                        self.screen = Screen::Home;
                    }
                }
                Screen::Confirm(requests) => self.confirm(ui, requests),
                Screen::Cleaning(progress, total, _) => {
                    cleaning(ui, progress, *total);
                    if self.close_pending {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(
                                    "Closing: finishing the current folder first, so nothing is \
                                     left half done.",
                                )
                                .font(strong(15.0)),
                            );
                        });
                    }
                }
                Screen::Finished(report) => self.finished(ui, report),
                Screen::Results => {}
            }
            if marker(&self.screen) {
                self.screen = screen;
            }
        });
    }
}
