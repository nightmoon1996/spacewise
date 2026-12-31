//! Refusal rules enforced by the deletion layer, whatever the UI asks for.

use std::path::{Path, PathBuf};

use crate::env::{Env, is_within, key};
use crate::winfs::{self, ATTR_REPARSE, HandleInfo};

/// Folders directly under a drive that are never touched, on any drive.
const DRIVE_TREES: &[&str] = &[
    "windows",
    "windows.old",
    "program files",
    "program files (x86)",
    "$recycle.bin",
    "system volume information",
    "recovery",
    "$winreagent",
    "boot",
    "efi",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
];

/// Folders inside any user profile that may not be removed themselves.
const PROFILE_FOLDERS: &[&str] = &[
    "desktop",
    "documents",
    "downloads",
    "pictures",
    "music",
    "videos",
    "favorites",
    "contacts",
    "links",
    "searches",
    "saved games",
    "3d objects",
    "onedrive",
    r"onedrive\desktop",
    r"onedrive\documents",
    r"onedrive\pictures",
    "appdata",
    r"appdata\local",
    r"appdata\roaming",
    r"appdata\locallow",
    r"appdata\local\microsoft",
    r"appdata\roaming\microsoft",
    r"appdata\local\programs",
    r"appdata\local\packages",
];

/// Folders inside a profile that hold keys and passwords: nothing in them is removable.
const PROFILE_SECRETS: &[&str] = &[
    r"appdata\roaming\microsoft\protect",
    r"appdata\roaming\microsoft\credentials",
    r"appdata\roaming\microsoft\crypto",
    r"appdata\roaming\microsoft\vault",
    r"appdata\local\microsoft\credentials",
    r"appdata\local\microsoft\vault",
    ".ssh",
    ".gnupg",
];

/// Folders inside a profile where programs live: nothing in them is removable.
const PROFILE_INSTALLS: &[&str] = &[r"appdata\local\programs", r"appdata\local\package cache"];

/// `rel` is a path below a users folder, starting with the account name.
fn check_profile(rel: &[&str]) -> Result<(), String> {
    if rel.len() == 1 {
        return Err("This is a user account's folder.".into());
    }
    let inside = rel[1..].join("\\");
    let onedrive = rel[1] == "onedrive" || rel[1].starts_with("onedrive - ");
    let onedrive_folder = onedrive
        && (rel.len() == 2
            || (rel.len() == 3 && ["desktop", "documents", "pictures"].contains(&rel[2])));
    if PROFILE_FOLDERS.contains(&inside.as_str()) || onedrive_folder {
        return Err("This is a standard folder of your account.".into());
    }
    if PROFILE_SECRETS.iter().any(|s| is_within(&inside, s)) {
        return Err("This holds passwords or security keys.".into());
    }
    if PROFILE_INSTALLS.iter().any(|s| is_within(&inside, s)) {
        return Err("This is where programs and their installers live.".into());
    }
    Ok(())
}

#[derive(Clone)]
pub struct Guard {
    exact: Vec<String>,
    trees: Vec<String>,
    programs: Vec<String>,
    users: String,
    pub elevated: bool,
}

impl Guard {
    pub fn new(env: &Env, program_locations: &[String], elevated: bool) -> Self {
        let onedrive: Vec<PathBuf> = env
            .onedrive
            .iter()
            .flat_map(|root| ["", "Desktop", "Documents", "Pictures"].map(|sub| root.join(sub)))
            .collect();
        let exact = [
            &env.users_dir(),
            &env.home,
            &env.program_data,
            &env.downloads,
        ]
        .into_iter()
        .chain(&env.known_folders)
        .chain(&onedrive)
        .map(|p| key(p))
        .filter(|k| !k.is_empty())
        .collect();
        let installs = [
            (&env.local, "Programs"),
            (&env.local, "Package Cache"),
            (&env.program_data, "Package Cache"),
            (&env.program_data, "Microsoft"),
        ]
        .into_iter()
        .filter(|(base, _)| !base.as_os_str().is_empty())
        .map(|(base, sub)| base.join(sub));
        let trees = [&env.windir, &env.program_files, &env.program_files_x86]
            .into_iter()
            .cloned()
            .chain(installs)
            .map(|p| key(&p))
            .filter(|k| !k.is_empty())
            .collect();
        Guard {
            exact,
            trees,
            programs: program_locations.to_vec(),
            users: key(&env.users_dir()),
            elevated,
        }
    }

    /// `may_contain_program` is only for walking into a recognised cache, where every
    /// entry is checked again on its own.
    pub fn check(&self, path: &str, may_contain_program: bool) -> Result<(), String> {
        let parts: Vec<&str> = path.split('\\').filter(|p| !p.is_empty()).collect();
        if parts.len() < 2 {
            return Err("A whole drive is never deleted.".into());
        }
        if DRIVE_TREES.contains(&parts[1]) || self.trees.iter().any(|t| is_within(path, t)) {
            return Err("This belongs to Windows or installed software.".into());
        }
        if self
            .exact
            .iter()
            .chain(&self.trees)
            .any(|e| is_within(e, path))
        {
            return Err("This is, or contains, a folder Windows or your account relies on.".into());
        }
        for p in &self.programs {
            if is_within(path, p) {
                return Err("This is part of an installed program. Uninstall it instead.".into());
            }
            if !may_contain_program && is_within(p, path) {
                return Err("An installed program lives inside this folder.".into());
            }
        }
        // The same folders on other drives, and C:\Users if the profile has moved.
        if parts.len() == 2 && ["users", "programdata"].contains(&parts[1]) {
            return Err("This is a folder Windows or your accounts rely on.".into());
        }
        if parts.len() > 2 && parts[1] == "programdata" && parts[2] == "microsoft" {
            return Err("This holds data Windows and Office rely on.".into());
        }
        if parts[1] == "users" && parts.len() > 2 {
            check_profile(&parts[2..])?;
        }
        if is_within(path, &self.users) && path != self.users {
            let rel: Vec<&str> = path[self.users.len() + 1..].split('\\').collect();
            check_profile(&rel)?;
        }
        Ok(())
    }
}

/// Turn a path into plain `C:\a\b` form, refusing anything ambiguous.
pub fn normalize(input: &Path) -> Result<PathBuf, String> {
    let text = input.to_str().ok_or("The name is not valid text.")?;
    let text = text.replace('/', "\\");
    let text = winfs::strip_verbatim(&text);
    let bytes = text.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err("Only full paths on a local drive are accepted.".into());
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in text[3..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop().ok_or("The path climbs above the drive.")?;
            }
            p if p.contains([':', '*', '?', '"', '<', '>', '|']) || p.ends_with(['.', ' ']) => {
                return Err("The path contains an ambiguous name.".into());
            }
            p => parts.push(p),
        }
    }
    Ok(PathBuf::from(format!("{}{}", &text[..3], parts.join("\\"))))
}

pub struct Verified {
    pub path: PathBuf,
    pub info: HandleInfo,
}

/// Look at the path as it is on disk right now: expand short names, and refuse links or
/// anything reached through one.
pub fn verify(input: &Path) -> Result<Verified, String> {
    let normal = normalize(input)?;
    let long = winfs::long_path(&normal).map_err(|_| "It no longer exists.".to_string())?;
    let handle = winfs::open(&long, winfs::ACCESS_READ_ATTRIBUTES, winfs::SHARE_ALL)
        .map_err(|e| format!("It cannot be opened (error {e})."))?;
    let info =
        winfs::handle_info(&handle).map_err(|e| format!("It cannot be read (error {e})."))?;
    if info.attributes & ATTR_REPARSE != 0 {
        return Err("It is a link or cloud item, so it was left alone.".into());
    }
    let real =
        winfs::final_path(&handle).map_err(|e| format!("It cannot be resolved (error {e})."))?;
    if key(&real) != key(&long) {
        return Err("It is reached through a link to somewhere else, so it was left alone.".into());
    }
    Ok(Verified { path: long, info })
}

/// Hold every parent folder open without delete sharing, so none can be renamed or swapped
/// for a link while we work below it.
pub fn pin_parents(path: &Path) -> Result<Vec<winfs::Handle>, String> {
    let mut held = Vec::new();
    for dir in path.ancestors().skip(1) {
        if dir.parent().is_none() {
            break;
        }
        let handle = winfs::open(dir, winfs::ACCESS_LIST, winfs::SHARE_READ_WRITE)
            .map_err(|e| format!("A parent folder is busy or unreadable (error {e})."))?;
        let info =
            winfs::handle_info(&handle).map_err(|e| format!("Parent unreadable (error {e})."))?;
        if info.attributes & ATTR_REPARSE != 0 {
            return Err("A parent folder is now a link.".into());
        }
        held.push(handle);
    }
    Ok(held)
}
