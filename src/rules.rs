//! What each recognised thing is. To teach Spacewise something new, add a `Rule` to `RULES`.
//! The first matching rule wins, so keep specific rules above general ones.

use std::path::Path;

use crate::env::{Env, is_within, key};
use crate::programs::Program;
use crate::scan::{
    self, HAS_CACHEDIR_TAG, HAS_CARGO_TOML, HAS_EGSTORE, HAS_LOCKFILE, HAS_PACKAGE_JSON,
    HAS_RUSTC_INFO,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    Safe,
    YourCall,
    DontTouch,
}

impl Group {
    pub fn label(self) -> &'static str {
        match self {
            Group::Safe => "Safe to delete",
            Group::YourCall => "Your call",
            Group::DontTouch => "Don't touch",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Permanently delete what is inside; keep the folder.
    EmptyCache,
    /// Permanently delete the folder.
    DeleteFolder,
    Recycle,
    Uninstall,
    /// Open a Windows page. Spacewise deletes nothing.
    Open(&'static str),
    Nothing,
}

/// How a match appears in the "Biggest items" list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listing {
    /// One row for the whole thing.
    Whole,
    /// Look inside first; list what is left over under this rule.
    Remainder,
    /// Look inside, but never list this match itself.
    Hidden,
}

#[derive(Debug)]
pub struct Info {
    pub id: &'static str,
    pub title: &'static str,
    pub maker: &'static str,
    pub what: &'static str,
    pub removal: &'static str,
    pub group: Group,
    pub method: Method,
    pub listing: Listing,
    /// `Some(n)`: folders `n` levels down are removed completely or left completely alone,
    /// because a half-deleted one confuses the program that owns it. `None`: file by file.
    pub unit: Option<u8>,
}

/// How a rule finds its matches. Patterns use `{local}`, `{roaming}`, `{home}`, `{windir}`,
/// `{programdata}`, `{downloads}`, `{pf}`, `{pf86}` and `*` for one folder or drive.
pub enum Find {
    Dirs(&'static [&'static str]),
    Files(&'static [&'static str]),
    /// A file or folder directly inside a match.
    ChildOf(&'static [&'static str]),
    /// Anything below a match.
    Inside(&'static [&'static str]),
    Program,
    InsideProgram,
    SteamGame,
    EpicGame,
    /// `node_modules` next to a package.json; `true` if a lock file is there too.
    NodeModules(bool),
    /// A `target` folder; `true` if Cargo's own marker files are inside it.
    RustTarget(bool),
    VirtualDisk,
    BigMedia,
    /// A folder an interrupted cleanup set aside.
    Leftover,
}

pub struct Rule {
    pub find: Find,
    pub info: Info,
}

use Find::*;
use Group::{DontTouch, Safe, YourCall};
use Listing::{Hidden, Remainder, Whole};
use Method::{DeleteFolder, EmptyCache, Nothing, Open, Recycle, Uninstall};

pub const STORAGE_SETTINGS: &str = "ms-settings:storagesense";
pub const INSTALLED_APPS: &str = "ms-settings:appsfeatures";
pub const RECYCLE_BIN: &str = "shell:RecycleBinFolder";

macro_rules! rule {
    ($find:expr, $id:literal, $title:literal, $maker:literal, $group:ident, $method:expr, $listing:ident, $unit:expr,
     $what:literal, $removal:literal) => {
        Rule {
            find: $find,
            info: Info {
                id: $id,
                title: $title,
                maker: $maker,
                what: $what,
                removal: $removal,
                group: $group,
                method: $method,
                listing: $listing,
                unit: $unit,
            },
        }
    };
}

pub static RULES: &[Rule] = &[
    // --- Windows' own big files ---
    rule!(
        Files(&[r"*\pagefile.sys", r"*\swapfile.sys"]),
        "pagefile",
        "Page file",
        "Windows",
        DontTouch,
        Nothing,
        Whole,
        None,
        "Windows uses this as extra memory when your RAM is full.",
        "Programs can crash without it. Windows manages its size by itself."
    ),
    rule!(
        Files(&[r"*\hiberfil.sys"]),
        "hiberfil",
        "Hibernation file",
        "Windows",
        YourCall,
        Open("ms-settings:powersleep"),
        Whole,
        None,
        "Holds your open work while the PC hibernates; also used by Fast Startup.",
        "Spacewise does not remove it. Turning hibernation off (run 'powercfg /hibernate off' as administrator) removes it, and you lose Hibernate and Fast Startup."
    ),
    rule!(
        Dirs(&[r"*\$recycle.bin"]),
        "recyclebin",
        "Recycle Bin",
        "Windows",
        YourCall,
        Open(RECYCLE_BIN),
        Whole,
        None,
        "Things you already deleted but can still restore.",
        "Emptying the bin frees this space for good. Check the contents first; Spacewise never empties it."
    ),
    rule!(
        Dirs(&[r"*\system volume information", r"*\recovery"]),
        "sysvol",
        "System restore and recovery data",
        "Windows",
        DontTouch,
        Nothing,
        Whole,
        None,
        "Restore points and tools Windows needs to repair itself.",
        "Removing it can leave you unable to recover the PC."
    ),
    rule!(
        Dirs(&[r"*\windows.old"]),
        "windowsold",
        "Previous Windows installation",
        "Windows Update",
        YourCall,
        Open(STORAGE_SETTINGS),
        Whole,
        None,
        "A copy of the Windows you had before the last big upgrade.",
        "You can no longer roll back. Remove it in Storage settings under Temporary files."
    ),
    rule!(
        Dirs(&[r"{windir}\softwaredistribution\download"]),
        "wudownload",
        "Windows Update downloads",
        "Windows Update",
        Safe,
        Open(STORAGE_SETTINGS),
        Whole,
        None,
        "Update packages Windows has already downloaded.",
        "Windows downloads them again if needed. Clean it in Storage settings under Temporary files."
    ),
    rule!(
        Dirs(&[r"{windir}\temp"]),
        "wintemp",
        "Windows temporary files",
        "Windows and installers",
        Safe,
        Open(STORAGE_SETTINGS),
        Whole,
        None,
        "Scratch files left behind by Windows and installers.",
        "Nothing you need is lost. Clean it in Storage settings under Temporary files."
    ),
    rule!(
        Dirs(&[r"{windir}\minidump", r"{windir}\livekernelreports"]),
        "windumps",
        "Windows crash dumps",
        "Windows",
        Safe,
        Open(STORAGE_SETTINGS),
        Whole,
        None,
        "Records of past blue screens, only useful for troubleshooting.",
        "Past crashes can no longer be analysed. Clean it in Storage settings."
    ),
    rule!(
        Files(&[r"{windir}\memory.dmp"]),
        "memorydmp",
        "Full memory dump",
        "Windows",
        Safe,
        Open(STORAGE_SETTINGS),
        Whole,
        None,
        "A snapshot of memory from the last blue screen.",
        "That crash can no longer be analysed. Clean it in Storage settings."
    ),
    rule!(
        Dirs(&[r"{windir}\winsxs"]),
        "winsxs",
        "Windows component store (WinSxS)",
        "Windows",
        DontTouch,
        Open(STORAGE_SETTINGS),
        Whole,
        None,
        "Windows' own parts, used for updates and repairs. It looks bigger than it really is because files are shared with System32.",
        "Deleting anything here by hand breaks Windows. Storage settings can clean old updates safely."
    ),
    rule!(
        Dirs(&[r"{windir}\installer"]),
        "wininstaller",
        "Windows Installer files",
        "Windows Installer",
        DontTouch,
        Open(INSTALLED_APPS),
        Whole,
        None,
        "Needed to update, repair and uninstall your programs.",
        "Deleting these stops programs from updating or uninstalling."
    ),
    rule!(
        Dirs(&[r"{programdata}\microsoft"]),
        "programdatamicrosoft",
        "Windows and Office shared data",
        "Microsoft",
        DontTouch,
        Nothing,
        Whole,
        None,
        "Data Windows, Office and other Microsoft parts keep for every account.",
        "Deleting it can break Windows features, licences and updates."
    ),
    rule!(
        Inside(&[r"{programdata}\microsoft"]),
        "insideprogramdatamicrosoft",
        "Part of Windows and Office shared data",
        "Microsoft",
        DontTouch,
        Nothing,
        Hidden,
        None,
        "Data Windows or Office relies on.",
        "Deleting it can break Windows features."
    ),
    rule!(
        Dirs(&[r"{windir}"]),
        "windows",
        "Windows itself",
        "Microsoft",
        DontTouch,
        Nothing,
        Remainder,
        None,
        "The operating system.",
        "Deleting anything here can stop the PC from starting."
    ),
    rule!(
        Inside(&[r"{windir}"]),
        "insidewindows",
        "Part of Windows",
        "Microsoft",
        DontTouch,
        Nothing,
        Hidden,
        None,
        "Part of the operating system.",
        "Deleting it can stop the PC from starting."
    ),
    // --- Games and installed programs ---
    rule!(
        SteamGame,
        "steamgame",
        "Steam game",
        "Steam",
        YourCall,
        Open(INSTALLED_APPS),
        Whole,
        None,
        "An installed game.",
        "Uninstall it from your Steam library (or Windows Installed apps). Saves may be kept in the cloud or elsewhere."
    ),
    rule!(
        EpicGame,
        "epicgame",
        "Epic Games title",
        "Epic Games",
        YourCall,
        Open(INSTALLED_APPS),
        Whole,
        None,
        "An installed game.",
        "Uninstall it from the Epic Games Launcher (or Windows Installed apps)."
    ),
    rule!(
        Program,
        "program",
        "Installed program",
        "See name",
        YourCall,
        Uninstall,
        Remainder,
        None,
        "A program registered with Windows.",
        "Use its uninstaller. Deleting the folder by hand leaves broken entries behind."
    ),
    rule!(
        InsideProgram,
        "insideprogram",
        "Part of an installed program",
        "See program",
        DontTouch,
        Nothing,
        Hidden,
        None,
        "A file or folder belonging to an installed program.",
        "Deleting it can break the program. Uninstall the program instead."
    ),
    rule!(
        Dirs(&[r"{local}\package cache", r"{programdata}\package cache"]),
        "packagecache",
        "Installer package cache",
        "Visual Studio and other installers",
        DontTouch,
        Nothing,
        Whole,
        None,
        "Installers kept so programs can be repaired, updated and removed.",
        "Deleting these stops those programs from updating or uninstalling."
    ),
    rule!(
        Inside(&[r"{local}\package cache", r"{programdata}\package cache"]),
        "insidepackagecache",
        "Part of the installer package cache",
        "Various",
        DontTouch,
        Nothing,
        Hidden,
        None,
        "An installer kept for repair and removal.",
        "Deleting it can stop a program from uninstalling."
    ),
    rule!(
        ChildOf(&[r"{local}\programs"]),
        "localprogram",
        "Program installed for you",
        "Various",
        YourCall,
        Open(INSTALLED_APPS),
        Whole,
        None,
        "A program installed just for your account.",
        "Remove it through Installed apps, never by deleting the folder."
    ),
    rule!(
        Inside(&[r"{local}\programs"]),
        "insidelocalprogram",
        "Part of a program installed for you",
        "Various",
        DontTouch,
        Nothing,
        Hidden,
        None,
        "A file or folder belonging to a program.",
        "Deleting it can break the program."
    ),
    rule!(
        ChildOf(&[r"{pf}", r"{pf86}"]),
        "programfiles",
        "Installed software",
        "Various",
        DontTouch,
        Open(INSTALLED_APPS),
        Remainder,
        None,
        "Software installed for all users of this PC.",
        "Remove programs through Installed apps, never by deleting folders."
    ),
    rule!(
        Inside(&[r"{pf}", r"{pf86}"]),
        "insidepf",
        "Part of installed software",
        "Various",
        DontTouch,
        Nothing,
        Hidden,
        None,
        "Part of an installed program.",
        "Remove programs through Installed apps."
    ),
    // --- Temporary files and caches ---
    rule!(
        Dirs(&[r"{local}\temp"]),
        "usertemp",
        "Your temporary files",
        "Many programs",
        Safe,
        EmptyCache,
        Whole,
        Some(1),
        "Scratch files programs leave behind.",
        "Only old temporary, log and dump files, and old folders proven disposable (unpacked programs, script-made browser profiles, installer downloads, empty folders), are removed, so much less than shown may be freed. The confirmation lists what goes and what stays."
    ),
    rule!(
        Dirs(&[
            r"{local}\google\chrome\user data\*\cache",
            r"{local}\google\chrome\user data\*\code cache",
            r"{local}\google\chrome\user data\*\gpucache"
        ]),
        "chromecache",
        "Chrome cache",
        "Google Chrome",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Copies of web pages and images, kept to load sites faster.",
        "Sites load a little slower once. You stay signed in and keep history and passwords."
    ),
    rule!(
        Dirs(&[
            r"{local}\microsoft\edge\user data\*\cache",
            r"{local}\microsoft\edge\user data\*\code cache",
            r"{local}\microsoft\edge\user data\*\gpucache"
        ]),
        "edgecache",
        "Edge cache",
        "Microsoft Edge",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Copies of web pages and images, kept to load sites faster.",
        "Sites load a little slower once. You stay signed in and keep history and passwords."
    ),
    rule!(
        Dirs(&[r"{local}\mozilla\firefox\profiles\*\cache2"]),
        "firefoxcache",
        "Firefox cache",
        "Mozilla Firefox",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Copies of web pages and images, kept to load sites faster.",
        "Sites load a little slower once. You stay signed in and keep history and passwords."
    ),
    rule!(
        Dirs(&[r"{local}\npm-cache\_cacache"]),
        "npmcache",
        "npm cache",
        "Node.js / npm",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Downloaded JavaScript packages.",
        "npm downloads them again when needed."
    ),
    rule!(
        Dirs(&[r"{local}\pnpm-cache"]),
        "pnpmcache",
        "pnpm cache",
        "pnpm",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Downloaded package information.",
        "pnpm downloads it again when needed."
    ),
    rule!(
        Dirs(&[r"{local}\pnpm\store", r"*\.pnpm-store"]),
        "pnpmstore",
        "pnpm package store",
        "pnpm",
        YourCall,
        DeleteFolder,
        Whole,
        Some(0),
        "The shared copy of every package your pnpm projects use. Projects link to these files, so removing them may free less than shown.",
        "pnpm downloads packages again on the next install."
    ),
    rule!(
        Dirs(&[r"{local}\yarn\cache"]),
        "yarncache",
        "Yarn cache",
        "Yarn",
        Safe,
        EmptyCache,
        Whole,
        Some(2),
        "Downloaded JavaScript packages.",
        "Yarn downloads them again when needed."
    ),
    rule!(
        Dirs(&[r"{local}\yarn\berry\cache"]),
        "yarnberry",
        "Yarn cache",
        "Yarn",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Downloaded JavaScript packages.",
        "Yarn downloads them again when needed."
    ),
    rule!(
        Dirs(&[r"{local}\pip\cache"]),
        "pipcache",
        "pip cache",
        "Python / pip",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Downloaded Python packages.",
        "pip downloads them again when needed."
    ),
    rule!(
        Dirs(&[r"{home}\.cargo\registry\cache"]),
        "cargocache",
        "Cargo download cache",
        "Rust / Cargo",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Downloaded Rust packages.",
        "Cargo downloads them again when needed."
    ),
    rule!(
        Dirs(&[r"{home}\.cargo\registry\src"]),
        "cargosrc",
        "Cargo unpacked sources",
        "Rust / Cargo",
        Safe,
        EmptyCache,
        Whole,
        Some(2),
        "Unpacked source code of Rust packages.",
        "Cargo unpacks or downloads them again on the next build."
    ),
    rule!(
        Dirs(&[r"{home}\.gradle\caches"]),
        "gradlecache",
        "Gradle cache",
        "Gradle / Android Studio",
        Safe,
        EmptyCache,
        Whole,
        Some(1),
        "Libraries and build results for Java and Android projects.",
        "The next build downloads them again and takes longer."
    ),
    rule!(
        Dirs(&[r"{home}\.nuget\packages"]),
        "nugetpackages",
        "NuGet packages",
        ".NET / NuGet",
        Safe,
        EmptyCache,
        Whole,
        Some(2),
        "Libraries used by your .NET projects.",
        "Restored again on the next build (packages from private or removed feeds may not be)."
    ),
    rule!(
        Dirs(&[r"{local}\nuget\v3-cache"]),
        "nugethttp",
        "NuGet download cache",
        ".NET / NuGet",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Cached package listings and downloads.",
        "Downloaded again when needed."
    ),
    rule!(
        Dirs(&[
            r"{local}\nvidia\dxcache",
            r"{local}\nvidia\glcache",
            r"{roaming}\nvidia\computecache",
            r"{home}\appdata\locallow\nvidia\perdriverversion\dxcache",
            r"{local}\amd\dxcache",
            r"{local}\amd\dxccache",
            r"{local}\amd\vkcache",
            r"{local}\d3dscache"
        ]),
        "shadercache",
        "GPU shader cache",
        "Graphics driver",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Pre-built graphics instructions for games and apps.",
        "Rebuilt automatically. Games may stutter briefly the first time."
    ),
    rule!(
        Dirs(&[r"{local}\crashdumps"]),
        "crashdumps",
        "App crash dumps",
        "Windows Error Reporting",
        Safe,
        EmptyCache,
        Whole,
        None,
        "Records of past app crashes, only useful for troubleshooting.",
        "Past crashes can no longer be analysed."
    ),
    // --- Virtual machines ---
    rule!(
        VirtualDisk,
        "vdisk",
        "Docker / WSL virtual disk",
        "Docker Desktop or WSL",
        DontTouch,
        Nothing,
        Whole,
        None,
        "A whole Linux system, including your containers, images and files, stored as one disk.",
        "Deleting it destroys everything inside. To shrink it, use 'docker system prune' or clean up from inside Linux."
    ),
    rule!(
        Leftover,
        "leftover",
        "Left over from an interrupted cleanup",
        "Spacewise",
        YourCall,
        Recycle,
        Whole,
        Some(0),
        "Spacewise renames a folder before deleting it. This one was not finished, perhaps because the PC or the app stopped. It may be only part of the original.",
        "It goes to the Recycle Bin. If you still need the original, take away the '.spacewise-removing' ending instead and reinstall or rebuild what is missing."
    ),
    // --- Developer build folders ---
    rule!(
        NodeModules(true),
        "nodemodules",
        "JavaScript dependencies (node_modules)",
        "npm / yarn / pnpm",
        Safe,
        DeleteFolder,
        Whole,
        Some(0),
        "Libraries downloaded for one project. A lock file beside it records the exact versions.",
        "The project will not run until you install again (npm install, or your usual tool)."
    ),
    rule!(
        NodeModules(false),
        "nodemodules-nolock",
        "JavaScript dependencies (node_modules)",
        "npm / yarn / pnpm",
        YourCall,
        Recycle,
        Whole,
        Some(0),
        "Libraries downloaded for one project. There is no lock file, so a reinstall may pick different versions.",
        "The project will not run until you install again."
    ),
    rule!(
        RustTarget(true),
        "rusttarget",
        "Rust build output (target)",
        "Rust / Cargo",
        Safe,
        DeleteFolder,
        Whole,
        Some(0),
        "Compiled files for one Rust project.",
        "Rebuilt by the next 'cargo build', which takes longer once."
    ),
    rule!(
        RustTarget(false),
        "rusttarget-unproven",
        "Possibly Rust build output (target)",
        "Rust / Cargo",
        YourCall,
        Recycle,
        Whole,
        Some(0),
        "A folder called target in a Rust project, without the marks Cargo leaves in its own output.",
        "It goes to the Recycle Bin. Look inside first: it may hold something of yours."
    ),
    // --- Your own files ---
    rule!(
        ChildOf(&[r"{downloads}"]),
        "download",
        "In your Downloads",
        "You",
        YourCall,
        Recycle,
        Whole,
        Some(0),
        "Something you downloaded.",
        "It goes to the Recycle Bin. Download it again if you need it."
    ),
    rule!(
        BigMedia,
        "bigmedia",
        "Large video, archive or disk image",
        "Unknown",
        YourCall,
        Recycle,
        Whole,
        None,
        "A big video, compressed archive or installer image.",
        "It goes to the Recycle Bin. Keep it if it is your only copy."
    ),
];

pub static UNKNOWN: Info = Info {
    id: "unknown",
    title: "Unknown",
    maker: "Unknown",
    what: "Spacewise does not recognise this. Look inside before deciding.",
    removal: "It goes to the Recycle Bin. A program may stop working if it needed these files.",
    group: YourCall,
    method: Recycle,
    listing: Whole,
    unit: Some(0),
};

/// Facts about one file or folder.
pub struct Subject<'a> {
    /// Lower-case full path, see [`key`].
    pub path: &'a str,
    pub is_dir: bool,
    pub size: u64,
    pub markers: u8,
    pub parent_markers: u8,
}

#[derive(Clone, Copy)]
pub struct Hit {
    pub info: &'static Info,
    /// Index into [`Classifier::programs`].
    pub program: Option<usize>,
}

pub struct Classifier {
    pub programs: Vec<Program>,
    program_keys: Vec<String>,
    patterns: Vec<Vec<Vec<String>>>,
    temp: String,
    /// App data and install folders, where `node_modules` belongs to a tool, not a project.
    tool_areas: Vec<String>,
}

const MEDIA: &[&str] = &[
    "mp4", "mkv", "mov", "avi", "wmv", "webm", "zip", "7z", "rar", "tar", "gz", "xz", "zst", "iso",
    "img",
];
pub const BIG_MEDIA: u64 = 100 * 1024 * 1024;

fn segments_match(pattern: &[String], path: &[&str]) -> bool {
    pattern.len() == path.len() && pattern.iter().zip(path).all(|(p, s)| p == "*" || p == s)
}

impl Classifier {
    pub fn new(env: &Env, programs: Vec<Program>) -> Self {
        let expand = |p: &str| -> Vec<String> {
            let mut s = p.to_string();
            for (token, value) in [
                ("{local}", &env.local),
                ("{roaming}", &env.roaming),
                ("{home}", &env.home),
                ("{windir}", &env.windir),
                ("{programdata}", &env.program_data),
                ("{downloads}", &env.downloads),
                ("{pf}", &env.program_files),
                ("{pf86}", &env.program_files_x86),
            ] {
                s = s.replace(token, &key(value));
            }
            s.to_lowercase().split('\\').map(str::to_string).collect()
        };
        let patterns = RULES
            .iter()
            .map(|r| match r.find {
                Dirs(p) | Files(p) | ChildOf(p) | Inside(p) => {
                    p.iter().map(|p| expand(p)).collect()
                }
                _ => Vec::new(),
            })
            .collect();
        // Ignore install locations so broad that they would swallow unrelated files.
        let broad: Vec<String> = [
            &env.home,
            &env.local,
            &env.roaming,
            &env.windir,
            &env.program_files,
            &env.program_files_x86,
            &env.program_data,
            &env.downloads,
            &env.temp,
            &env.local.join("Programs"),
        ]
        .into_iter()
        .chain(&env.known_folders)
        .map(|p| key(p))
        .collect();
        let programs: Vec<Program> = programs
            .into_iter()
            .filter(|p| {
                let k = key(&p.location);
                k.len() > 3
                    && !broad.iter().any(|b| is_within(b, &k))
                    && !is_within(&k, &key(&env.windir))
                    && !is_within(&k, &key(&env.temp))
            })
            .collect();
        let program_keys = programs.iter().map(|p| key(&p.location)).collect();
        Classifier {
            programs,
            program_keys,
            patterns,
            temp: key(&env.temp),
            tool_areas: [
                &env.home.join("AppData"),
                &env.local,
                &env.roaming,
                &env.program_data,
                &env.program_files,
                &env.program_files_x86,
                &env.windir,
            ]
            .into_iter()
            .map(|p| key(p))
            .filter(|k| !k.is_empty())
            .collect(),
        }
    }

    /// Every registered program sharing this folder.
    pub fn programs_at(&self, location: &Path) -> Vec<&Program> {
        let wanted = key(location);
        self.programs
            .iter()
            .zip(&self.program_keys)
            .filter(|(_, k)| **k == wanted)
            .map(|(p, _)| p)
            .collect()
    }

    pub fn program_locations(&self) -> &[String] {
        &self.program_keys
    }

    pub fn classify(&self, s: &Subject) -> Option<Hit> {
        let parts: Vec<&str> = s.path.split('\\').collect();
        let name = parts.last().copied().unwrap_or("");
        let n = parts.len();
        for (i, rule) in RULES.iter().enumerate() {
            let pats = &self.patterns[i];
            let mut program = None;
            let found = match rule.find {
                Dirs(_) => s.is_dir && pats.iter().any(|p| segments_match(p, &parts)),
                Files(_) => !s.is_dir && pats.iter().any(|p| segments_match(p, &parts)),
                ChildOf(_) => n > 1 && pats.iter().any(|p| segments_match(p, &parts[..n - 1])),
                Inside(_) => pats
                    .iter()
                    .any(|p| n > p.len() && segments_match(p, &parts[..p.len()])),
                Program => {
                    program = self.program_keys.iter().position(|k| k == s.path);
                    s.is_dir && program.is_some()
                }
                InsideProgram => {
                    program = self
                        .program_keys
                        .iter()
                        .position(|k| s.path != k && is_within(s.path, k));
                    program.is_some()
                }
                SteamGame => {
                    s.is_dir && n >= 4 && parts[n - 3] == "steamapps" && parts[n - 2] == "common"
                }
                EpicGame => s.is_dir && s.markers & HAS_EGSTORE != 0,
                NodeModules(lock) => {
                    s.is_dir
                        && name == "node_modules"
                        && s.parent_markers & HAS_PACKAGE_JSON != 0
                        && (!lock || s.parent_markers & HAS_LOCKFILE != 0)
                        && self.is_project_location(s.path)
                }
                RustTarget(proven) => {
                    s.is_dir
                        && name == "target"
                        && if proven {
                            s.markers & (HAS_CACHEDIR_TAG | HAS_RUSTC_INFO) != 0
                        } else {
                            s.parent_markers & HAS_CARGO_TOML != 0
                        }
                }
                VirtualDisk => {
                    !s.is_dir
                        && (name.ends_with(".vhdx") || name.ends_with(".vhd"))
                        && (name == "ext4.vhdx"
                            || name == "docker_data.vhdx"
                            || parts[..n - 1]
                                .iter()
                                .any(|p| matches!(*p, "docker" | "wsl" | "localstate")))
                }
                Leftover => s.is_dir && crate::userwork::is_leftover(name),
                BigMedia => {
                    !s.is_dir
                        && s.size >= BIG_MEDIA
                        && name
                            .rsplit_once('.')
                            .is_some_and(|(_, e)| MEDIA.contains(&e))
                }
            };
            if found {
                return Some(Hit {
                    info: &rule.info,
                    program,
                });
            }
        }
        None
    }

    /// Not inside app data, installed software or a tool's dot-folder.
    fn is_project_location(&self, path: &str) -> bool {
        // A project cloned into the temp folder is still a project.
        if !is_within(path, &self.temp) && self.tool_areas.iter().any(|a| is_within(path, a)) {
            return false;
        }
        let mut above: Vec<&str> = path.split('\\').collect();
        above.pop();
        !above
            .iter()
            .any(|p| *p == "node_modules" || (p.len() > 1 && p.starts_with('.')))
    }

    /// Classify using evidence read from disk right now. Used by the deletion layer.
    pub fn classify_on_disk(&self, path: &Path) -> Option<Hit> {
        let meta = crate::winfs::stat(path).ok()?;
        let is_dir = meta.attributes & crate::winfs::ATTR_DIRECTORY != 0;
        let size = std::fs::symlink_metadata(path)
            .map(|m| m.len())
            .unwrap_or(0);
        self.classify(&Subject {
            path: &key(path),
            is_dir,
            size,
            markers: if is_dir { scan::markers_of(path) } else { 0 },
            parent_markers: path.parent().map(scan::markers_of).unwrap_or(0),
        })
    }
}
