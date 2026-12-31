//! The locations on this PC that rules and safety checks refer to. Tests build fake ones.

use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default)]
pub struct Env {
    pub home: PathBuf,
    pub local: PathBuf,
    pub roaming: PathBuf,
    pub temp: PathBuf,
    pub windir: PathBuf,
    pub program_files: PathBuf,
    pub program_files_x86: PathBuf,
    pub program_data: PathBuf,
    pub system_drive: PathBuf,
    pub downloads: PathBuf,
    /// Standard folders, including ones the user moved (e.g. Documents on D:).
    pub known_folders: Vec<PathBuf>,
    pub drives: Vec<PathBuf>,
    /// Synced OneDrive folders, personal and work.
    pub onedrive: Vec<PathBuf>,
}

fn var(name: &str, fallback: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(fallback))
}

fn onedrive_roots() -> Vec<PathBuf> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    let mut roots: Vec<PathBuf> = ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    if let Ok(accounts) =
        RegKey::predef(HKEY_CURRENT_USER).open_subkey(r"Software\Microsoft\OneDrive\Accounts")
    {
        for name in accounts.enum_keys().flatten() {
            if let Ok(folder) = accounts
                .open_subkey(name)
                .and_then(|k| k.get_value::<String, _>("UserFolder"))
            {
                roots.push(folder.into());
            }
        }
    }
    // Libraries synced from SharePoint and Teams can have any folder name.
    if let Ok(providers) =
        RegKey::predef(HKEY_CURRENT_USER).open_subkey(r"Software\SyncEngines\Providers\OneDrive")
    {
        for name in providers.enum_keys().flatten() {
            if let Ok(folder) = providers
                .open_subkey(name)
                .and_then(|k| k.get_value::<String, _>("MountPoint"))
            {
                roots.push(folder.into());
            }
        }
    }
    roots.retain(|p| p.parent().is_some() && p.is_absolute());
    roots.sort();
    roots.dedup();
    roots
}

fn known(id: &windows::core::GUID) -> Option<PathBuf> {
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{KF_FLAG_DONT_VERIFY, SHGetKnownFolderPath};
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, None).ok()?;
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.0 as *const _));
        s.map(PathBuf::from)
    }
}

impl Env {
    pub fn detect() -> Self {
        use windows::Win32::UI::Shell as sh;
        let home = var("USERPROFILE", r"C:\Users\Default");
        let local = var(
            "LOCALAPPDATA",
            &home.join(r"AppData\Local").to_string_lossy(),
        );
        let ids = [
            sh::FOLDERID_Desktop,
            sh::FOLDERID_Documents,
            sh::FOLDERID_Downloads,
            sh::FOLDERID_Pictures,
            sh::FOLDERID_Music,
            sh::FOLDERID_Videos,
            sh::FOLDERID_RoamingAppData,
            sh::FOLDERID_LocalAppData,
            sh::FOLDERID_SavedGames,
            sh::FOLDERID_Favorites,
            sh::FOLDERID_SkyDrive,
        ];
        Env {
            roaming: var("APPDATA", &home.join(r"AppData\Roaming").to_string_lossy()),
            temp: local.join("Temp"),
            windir: var("windir", r"C:\Windows"),
            program_files: var("ProgramW6432", r"C:\Program Files"),
            program_files_x86: var("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            program_data: var("ProgramData", r"C:\ProgramData"),
            system_drive: PathBuf::from(format!(
                "{}\\",
                var("SystemDrive", "C:").to_string_lossy()
            )),
            downloads: known(&sh::FOLDERID_Downloads).unwrap_or_else(|| home.join("Downloads")),
            known_folders: ids.iter().filter_map(known).collect(),
            drives: crate::winfs::drives(),
            onedrive: onedrive_roots(),
            home,
            local,
        }
    }

    pub fn users_dir(&self) -> PathBuf {
        self.home
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.system_drive.join("Users"))
    }

    /// Is removing `path` also removing it from the cloud?
    pub fn is_synced(&self, path: &Path) -> bool {
        let k = key(path);
        self.onedrive.iter().any(|r| is_within(&k, &key(r)))
            || k.split('\\')
                .any(|part| part == "onedrive" || part.starts_with("onedrive - "))
    }

    pub fn data_dir(&self) -> PathBuf {
        self.local.join("Spacewise")
    }
}

/// Lower-case form without a trailing backslash, used for all path comparisons.
pub fn key(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('/', "\\").to_lowercase();
    while s.ends_with('\\') {
        s.pop();
    }
    s
}

/// True if `child` is `parent` or inside it. Both must be [`key`] strings.
pub fn is_within(child: &str, parent: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
}
