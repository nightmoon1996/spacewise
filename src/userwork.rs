//! What in the temp folder may be something a person made or wants back.
//! Temp is not only scratch space: Git Bash's `/tmp` is this folder, for example.
//! Folders are kept unless they have a structure that proves them disposable.

use std::path::Path;

use crate::winfs::{self, ATTR_CLOUD, Entry};

/// The only loose files in Temp that are deleted.
const JUNK: &[&str] = &["tmp", "temp", "log", "etl", "dmp", "mdmp", "hdmp"];

/// Source code.
const CODE: &[&str] = &[
    "py", "pyw", "cs", "rs", "js", "jsx", "mjs", "ts", "tsx", "c", "h", "cpp", "hpp", "cc", "java",
    "kt", "go", "rb", "php", "lua", "swift", "ps1", "psm1", "sh", "bat", "cmd", "sql", "r", "diff",
    "patch",
];

/// Documents and designs: these keep even a proven folder.
const DOCUMENTS: &[&str] = &[
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "xlsb", "ppt", "pptx", "pptm", "odt", "ods",
    "odp", "pdf", "ipynb", "psd", "ai", "blend", "kra", "ase", "aseprite", "drawio", "one",
    "pages",
];

/// Keys, password stores and mail.
const PRIVATE: &[&str] = &[
    "kdbx", "kdb", "key", "pem", "pfx", "p12", "ppk", "gpg", "asc", "pst", "ost", "eml", "msg",
    "mbox",
];

/// Camera photos.
const PHOTOS: &[&str] = &[
    "jpg", "jpeg", "heic", "heif", "raw", "cr2", "cr3", "nef", "arw", "dng",
];

/// Recordings and clips. Some capture tools (NVIDIA Highlights, for one) save into Temp.
const VIDEO: &[&str] = &["mp4", "mkv", "mov", "avi", "wmv", "webm"];

/// Also yours.
const AT_TOP: &[&str] = &[
    // Writing and data.
    "rtf", "txt", "md", "csv", "tsv", "json", "xml", "yaml", "yml", "toml", "html", "htm", "css",
    // Images, audio and 3D.
    "png", "gif", "bmp", "tif", "tiff", "webp", "svg", "mp3", "wav", "flac", "m4a", "ogg", "aac",
    "stl", "fbx", "gltf", "glb", "step", "stp", "dwg", "dxf", "3mf",
    // Archives, databases, saves.
    "zip", "7z", "rar", "tar", "gz", "xz", "iso", "db", "sqlite", "sqlite3", "mdb", "accdb", "sav",
    "save", "bak",
];

/// Installer packages, as downloaded by installers and updaters.
const PACKAGES: &[&str] = &[
    "vsix",
    "msi",
    "msp",
    "msu",
    "cab",
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
    "nupkg",
];

/// Share of an installer download, in percent of its bytes, that must be packages.
const PACKAGE_SHARE: u64 = 95;

/// Everything a Chromium-based browser puts at the top of its user-data folder.
const BROWSER_TOP: &[&str] = &[
    "ad blocking",
    "browsermetrics",
    "browsermetrics-spare.pma",
    "certificaterevocation",
    "component_crx_cache",
    "crashpad",
    "crashpadmetrics-active.pma",
    "crashpadmetrics.pma",
    "crowd deny",
    "default",
    "devtoolsactiveport",
    "edgeoptimizationguidemodelsmanifest",
    "extensions_crx_cache",
    "filetypepolicies",
    "first run",
    "firstlaunchafterinstallation",
    "gpupersistentcache",
    "graphitedawncache",
    "grshadercache",
    "hyphen-data",
    "last browser",
    "last version",
    "local state",
    "lockfile",
    "meipreload",
    "module info cache",
    "nurturing",
    "ondeviceheadsuggestmodel",
    "optimization_guide_model_store",
    "optimizationhints",
    "origintrials",
    "pkimetadata",
    "safe browsing",
    "safetytips",
    "segmentation_platform",
    "shadercache",
    "smartscreen",
    "sslerrorassistant",
    "subresource filter",
    "trusttokenkeycommitments",
    "variations",
    "variationsruntimeseedv1",
    "variationsruntimeseedv2",
    "variationssafeseedv1",
    "variationssafeseedv2",
    "variationsseedv1",
    "variationsseedv2",
    "widevinecdm",
    "zxcvbndata",
];

fn extension_in(name: &str, list: &[&str]) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, e)| list.contains(&e.to_lowercase().as_str()))
}

/// Why a single file in Temp stays, or `None` if it is known junk.
pub fn loose_reason(name: &str) -> Option<&'static str> {
    if extension_in(name, JUNK) {
        return None;
    }
    let yours = [CODE, DOCUMENTS, PRIVATE, PHOTOS, VIDEO, AT_TOP]
        .iter()
        .any(|list| extension_in(name, list));
    Some(if yours {
        "a file of yours (document, code, media and the like)"
    } else {
        "not a temporary, log or dump file"
    })
}

pub fn is_repository(name: &str) -> bool {
    matches!(name.to_lowercase().as_str(), ".git" | ".hg" | ".svn")
}

/// A PyInstaller program's unpacked files: the name alone is not enough, it must also hold
/// the Python runtime it unpacks.
pub fn is_unpack_folder(name: &str, entries: &[Entry]) -> bool {
    let numbered = name
        .strip_prefix("_MEI")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    numbered
        && entries.iter().any(|e| {
            let n = e.name.to_string_lossy().to_lowercase();
            !e.is_dir()
                && (n == "base_library.zip" || (n.starts_with("python") && n.ends_with(".dll")))
        })
}

pub const UNPROVEN: &str = "not a folder Spacewise can prove is disposable";
const UNREAD: &str = "it could not be read completely, or is online-only";

/// Something inside the folder being judged.
struct Item {
    /// Path below the folder, lower case.
    parts: Vec<String>,
    dir: bool,
    link: bool,
    len: u64,
    written: i64,
}

impl Item {
    fn name(&self) -> &str {
        self.parts.last().map_or("", String::as_str)
    }
}

fn collect(path: &Path, above: &[String], out: &mut Vec<Item>) -> Option<()> {
    for e in winfs::list(path).ok()? {
        if e.attributes & ATTR_CLOUD != 0 {
            return None;
        }
        let mut parts = above.to_vec();
        parts.push(e.name.to_string_lossy().to_lowercase());
        let walk = e.is_dir() && !e.is_reparse();
        out.push(Item {
            parts: parts.clone(),
            dir: e.is_dir(),
            link: e.is_reparse(),
            len: e.len,
            written: e.times[1],
        });
        if walk {
            collect(&path.join(&e.name), &parts, out)?;
        }
    }
    Some(())
}

/// Why a folder in Temp stays, or `None` if its structure proves it disposable.
pub fn folder_reason(path: &Path) -> Option<&'static str> {
    let mut items = Vec::new();
    if collect(path, &[], &mut items).is_none() {
        return Some(UNREAD);
    }
    if items.iter().any(|i| is_repository(i.name())) {
        return Some("it holds a code repository");
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    if winfs::list(path).is_ok_and(|top| is_unpack_folder(&name, &top)) {
        return unpacked_reason(&items);
    }
    let file = |parts: &[&str]| items.iter().any(|i| !i.dir && i.parts == parts);
    if file(&["local state"]) && file(&["default", "preferences"]) {
        return profile_reason(path, &items);
    }
    // Nothing but empty folders.
    if items.iter().all(|i| i.dir && !i.link) {
        return None;
    }
    installer_reason(&items)
}

fn unpacked_reason(items: &[Item]) -> Option<&'static str> {
    items.iter().filter(|i| !i.dir).find_map(|i| {
        let name = i.name();
        let own_project = i.parts.len() == 1
            && (["cargo.toml", "pyproject.toml"].contains(&name)
                || extension_in(name, &["sln", "csproj"]));
        if extension_in(name, DOCUMENTS) {
            Some("it holds documents or designs")
        } else if extension_in(name, VIDEO) {
            Some("it holds videos")
        } else {
            own_project.then_some("it holds a code project")
        }
    })
}

fn json(path: &Path) -> Option<serde_json::Value> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// A browser profile made by a script and dropped, as opposed to one somebody uses.
fn profile_reason(path: &Path, items: &[Item]) -> Option<&'static str> {
    const BROKEN: &str = "it is a browser profile whose settings cannot be read";
    if items
        .iter()
        .any(|i| i.link || !BROWSER_TOP.contains(&i.parts[0].as_str()))
    {
        return Some("it holds files a browser does not make");
    }
    if items.iter().any(|i| {
        !i.dir
            && [DOCUMENTS, VIDEO, PRIVATE, PHOTOS]
                .iter()
                .any(|list| extension_in(i.name(), list))
    }) {
        return Some("it holds files a browser does not make");
    }
    let default = path.join("Default");
    let (Some(state), Some(preferences)) = (
        json(&path.join("Local State")),
        json(&default.join("Preferences")),
    ) else {
        return Some(BROKEN);
    };
    let filled = |v: &serde_json::Value| v.as_str().is_some_and(|s| !s.is_empty());
    let signed_in = preferences["account_info"]
        .as_array()
        .is_some_and(|a| !a.is_empty())
        || state["profile"]["info_cache"]
            .as_object()
            .is_some_and(|all| {
                all.values()
                    .any(|p| filled(&p["user_name"]) || filled(&p["gaia_id"]))
            });
    if signed_in {
        return Some("it is a browser profile signed in to an account");
    }
    if items
        .iter()
        .any(|i| matches!(i.name(), "bookmarks" | "bookmarks.bak"))
    {
        return Some("it is a browser profile with bookmarks");
    }
    // Location 1 is installed by someone, 4 loaded unpacked by hand; the browser's own and
    // ones a script passes on the command line have other numbers.
    let secure = default.join("Secure Preferences");
    let secure = if secure.exists() {
        match json(&secure) {
            Some(v) => v,
            None => return Some(BROKEN),
        }
    } else {
        serde_json::Value::Null
    };
    let own_extension = [&preferences, &secure].iter().any(|p| {
        p["extensions"]["settings"].as_object().is_some_and(|all| {
            all.values().any(|x| {
                (x["location"] == 1 || x["location"] == 4)
                    && x["was_installed_by_default"].as_bool() != Some(true)
            })
        })
    });
    if own_extension {
        return Some("it is a browser profile with an added extension");
    }
    // A saved login keeps its web address in the clear; an empty store has none.
    for name in ["Login Data", "Login Data For Account"] {
        match std::fs::read(default.join(name)) {
            Ok(bytes) if bytes.windows(3).any(|w| w == b"://") => {
                return Some("it is a browser profile with saved passwords");
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Some(BROKEN),
        }
    }
    // A throwaway one is made and finished with in one go.
    let created = winfs::open(path, winfs::ACCESS_READ_ATTRIBUTES, winfs::SHARE_ALL)
        .ok()
        .and_then(|h| winfs::times(&h).ok())
        .map(|t| t[0]);
    let newest = items.iter().filter(|i| !i.dir).map(|i| i.written).max();
    let day = crate::survey::RECENT_HOURS * 3600 * 10_000_000;
    match (created, newest) {
        (Some(made), Some(used)) if used - made <= day => None,
        _ => Some("it is a browser profile used over more than a day"),
    }
}

/// Visual Studio keeps each download in a folder named after it and its digest.
fn is_payload_folder(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, d)| d.len() == 20 && d.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn installer_reason(items: &[Item]) -> Option<&'static str> {
    let (mut packages, mut total, mut other) = (0u64, 0u64, false);
    let mut any = false;
    for i in items {
        other |= i.link;
        if i.dir {
            continue;
        }
        total += i.len;
        if extension_in(i.name(), PACKAGES) {
            any = true;
            packages += i.len;
        } else if !extension_in(i.name(), &["log", "tmp"]) {
            let payload = i.parts.len() == 2 && is_payload_folder(&i.parts[0]);
            other |= !(payload && extension_in(i.name(), &["exe", "zip"]));
        }
    }
    if !any {
        Some(UNPROVEN)
    } else if other || packages * 100 < total * PACKAGE_SHARE {
        Some("it holds more than installer downloads")
    } else {
        None
    }
}

/// A folder Spacewise set aside and could not finish removing.
pub fn is_leftover(name: &str) -> bool {
    name.rsplit_once(".spacewise-removing-")
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}
