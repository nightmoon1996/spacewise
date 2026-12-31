//! Installed programs, read from the registry's Uninstall keys (read-only).

use std::path::{Path, PathBuf};

use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};

#[derive(Clone, Debug)]
pub struct Program {
    pub name: String,
    pub publisher: String,
    pub location: PathBuf,
    pub uninstall: String,
}

pub fn installed() -> Vec<Program> {
    const PATHS: [&str; 2] = [
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ];
    let mut out: Vec<Program> = Vec::new();
    for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        for path in PATHS {
            let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(path, KEY_READ) else {
                continue;
            };
            for sub in root.enum_keys().flatten() {
                let Ok(k) = root.open_subkey_with_flags(&sub, KEY_READ) else {
                    continue;
                };
                let text = |n: &str| k.get_value::<String, _>(n).unwrap_or_default();
                let name = text("DisplayName");
                if name.is_empty() {
                    continue;
                }
                let uninstall = text("UninstallString");
                for folder in
                    program_folders(&text("InstallLocation"), &text("DisplayIcon"), &uninstall)
                {
                    // Some entries use short 8.3 names; compare by the real ones.
                    let location = crate::winfs::long_path(&folder).unwrap_or(folder);
                    out.push(Program {
                        name: name.clone(),
                        publisher: text("Publisher"),
                        location,
                        uninstall: uninstall.clone(),
                    });
                }
            }
        }
    }
    out.sort_by_key(|p| {
        (
            p.name.to_lowercase(),
            p.location.clone(),
            p.uninstall.clone(),
        )
    });
    out.dedup_by(|a, b| a.location == b.location && a.uninstall == b.uninstall);
    out
}

/// Programs that start other programs' uninstallers, so their folder says nothing.
const SHARED_LAUNCHERS: &[&str] = &[
    "msiexec.exe",
    "rundll32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "explorer.exe",
    "steam.exe",
    "epicgameslauncher.exe",
    "battle.net.exe",
    "upc.exe",
    "ubisoftconnect.exe",
    "eadesktop.exe",
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
];

/// The folder of the program a command or icon path points at, if it tells us anything.
fn folder_of(file: &str) -> Option<PathBuf> {
    let file = file.trim().trim_matches('"');
    let path = Path::new(file);
    if file.as_bytes().get(1..3) != Some(br":\") {
        return None;
    }
    let name = path.file_name()?.to_str()?.to_lowercase();
    let lower = file.to_lowercase();
    if SHARED_LAUNCHERS.contains(&name.as_str())
        || lower.get(2..).is_some_and(|l| l.starts_with(r"\windows\"))
        || lower.contains(r"\package cache\")
        || lower.contains(r"\user data\")
    {
        return None;
    }
    let mut folder = path.parent()?;
    let parent_name = folder.file_name()?.to_str()?.to_lowercase();
    if ["uninstall", "uninstaller", "_uninst", "uninst"].contains(&parent_name.as_str()) {
        folder = folder.parent()?;
    }
    folder.parent()?;
    Some(folder.to_path_buf())
}

/// Every folder a registry entry points to: the install location, and where its icon and
/// uninstaller are (many programs leave the location empty).
pub fn program_folders(location: &str, icon: &str, uninstall: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let location = location.trim().trim_matches('"').trim_end_matches('\\');
    if location.len() >= 4 {
        out.push(PathBuf::from(location));
    }
    // DisplayIcon is "file" or "file,index".
    let icon = match icon.rsplit_once(',') {
        Some((file, index)) if index.trim().parse::<i32>().is_ok() => file,
        _ => icon,
    };
    out.extend(folder_of(icon));
    if let Some((exe, _)) = split_command(uninstall) {
        out.extend(folder_of(&exe));
    }
    out.sort();
    out.dedup();
    // An icon in `bin` under the install folder is the same program, not a second one.
    let all = out.clone();
    out.retain(|f| !all.iter().any(|other| f != other && f.starts_with(other)));
    out
}

/// Files Windows has been told to move or delete at the next restart (read-only query).
pub fn pending_restart_paths() -> Result<Vec<String>, String> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager",
            KEY_READ,
        )
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for value in [
        "PendingFileRenameOperations",
        "PendingFileRenameOperations2",
    ] {
        match key.get_raw_value(value) {
            Ok(raw) => {
                let units: Vec<u16> = raw
                    .bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                out.extend(units.split(|&u| u == 0).filter_map(|entry| {
                    let text = String::from_utf16_lossy(entry);
                    let (_, path) = text.split_once(r"\??\")?;
                    let path = PathBuf::from(path);
                    let long = crate::winfs::long_path(&path).unwrap_or(path);
                    Some(crate::env::key(&long))
                }));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(out)
}

/// Split a registered uninstall command into program and arguments.
pub fn split_command(command: &str) -> Option<(String, String)> {
    let c = command.trim();
    let (exe, args) = if let Some(rest) = c.strip_prefix('"') {
        let end = rest.find('"')?;
        (&rest[..end], rest[end + 1..].trim())
    } else if let Some(i) = c.to_ascii_lowercase().find(".exe") {
        (&c[..i + 4], c[i + 4..].trim())
    } else {
        match c.split_once(' ') {
            Some((a, b)) => (a, b.trim()),
            None => (c, ""),
        }
    };
    if exe.is_empty() {
        return None;
    }
    let mut args = args.to_string();
    // "MsiExec /I{guid}" means modify/repair; Windows' own Uninstall button uses /X.
    if exe.to_ascii_lowercase().ends_with("msiexec.exe") || exe.eq_ignore_ascii_case("msiexec") {
        args = args.replacen("/I{", "/X{", 1);
    }
    Some((exe.to_string(), args))
}
