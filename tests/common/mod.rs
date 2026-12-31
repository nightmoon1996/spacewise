//! A throwaway fake PC inside the temp folder. Tests only ever delete inside it.
#![allow(dead_code)]

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use spacewise::clean::{Cleaner, Launcher, Outcome, Request};
use spacewise::env::Env;
use spacewise::programs::Program;
use spacewise::rules::{Classifier, Method};
use spacewise::safety::Guard;

pub const MB: usize = 1024 * 1024;

pub struct Pc {
    _tmp: tempfile::TempDir,
    pub root: PathBuf,
    pub env: Env,
}

impl Pc {
    pub fn new() -> Self {
        let tmp = tempfile::Builder::new()
            .prefix("spacewise-test-")
            .tempdir()
            .unwrap();
        let root = spacewise::winfs::long_path(tmp.path()).unwrap();
        let home = root.join(r"Users\me");
        let local = home.join(r"AppData\Local");
        let env = Env {
            roaming: home.join(r"AppData\Roaming"),
            temp: local.join("Temp"),
            windir: root.join("Windows"),
            program_files: root.join("Program Files"),
            program_files_x86: root.join("Program Files (x86)"),
            program_data: root.join("ProgramData"),
            system_drive: root.clone(),
            downloads: home.join("Downloads"),
            known_folders: vec![home.join("Documents"), home.join("Downloads")],
            drives: vec![],
            onedrive: vec![home.join("OneDrive - Company")],
            home,
            local,
        };
        fs::create_dir_all(&env.temp).unwrap();
        fs::create_dir_all(&env.downloads).unwrap();
        fs::create_dir_all(&env.windir).unwrap();
        Pc {
            _tmp: tmp,
            root,
            env,
        }
    }

    pub fn file(&self, relative: &str, size: usize) -> PathBuf {
        write(&self.root.join(relative), size)
    }

    pub fn parts(&self) -> (Classifier, Guard) {
        self.parts_with(vec![])
    }

    pub fn parts_with(&self, programs: Vec<Program>) -> (Classifier, Guard) {
        let c = Classifier::new(&self.env, programs);
        let g = Guard::new(&self.env, c.program_locations(), false);
        (c, g)
    }

    pub fn clean(&self, path: &Path, method: Method) -> Outcome {
        let (classifier, guard) = self.parts();
        let launcher = FakeLauncher::default();
        Cleaner::new(&guard, &classifier, &launcher).one(&request(path, method))
    }
}

pub fn write(path: &Path, size: usize) -> PathBuf {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, vec![7u8; size]).unwrap();
    path.to_path_buf()
}

pub fn request(path: &Path, method: Method) -> Request {
    Request {
        path: path.to_path_buf(),
        id: 0,
        method,
        size: 1,
        title: "test".into(),
        program: None,
    }
}

/// Hold a file open. `share` is the Win32 share mode: 0 = none, 7 = read, write and delete.
pub fn hold(path: &Path, share: u32) -> fs::File {
    fs::OpenOptions::new()
        .read(true)
        .share_mode(share)
        .open(path)
        .unwrap()
}

pub fn junction(link: &Path, target: &Path) {
    use std::os::windows::process::CommandExt;
    let status = std::process::Command::new("cmd")
        .raw_arg(format!(
            "/c mklink /J \"{}\" \"{}\"",
            link.display(),
            target.display()
        ))
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "could not create junction");
}

#[derive(Default)]
pub struct FakeLauncher(pub Mutex<Vec<(String, String)>>);

impl Launcher for FakeLauncher {
    fn open(&self, target: &str, arguments: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .push((target.into(), arguments.into()));
        Ok(())
    }
}

/// Set creation, last-write and change time of `path` to `hours` ago (negative = future).
pub fn set_age(path: &Path, hours: i64) {
    set_times(path, hours, hours, hours);
}

pub fn set_times(path: &Path, created: i64, written: i64, changed: i64) {
    use windows::Win32::Storage::FileSystem::*;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let at = |hours: i64| (now - hours * 3600 + 11_644_473_600) * 10_000_000;
    let h = spacewise::winfs::open(path, 0x100 | 0x80, 7).unwrap();
    let info = FILE_BASIC_INFO {
        CreationTime: at(created),
        LastAccessTime: at(written),
        LastWriteTime: at(written),
        ChangeTime: at(changed),
        FileAttributes: 0,
    };
    unsafe {
        SetFileInformationByHandle(
            h.0,
            FileBasicInfo,
            (&raw const info).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    }
    .unwrap();
}

/// Make everything below (and including) `path` look three days old.
pub fn age_tree(path: &Path) {
    let meta = fs::symlink_metadata(path).unwrap();
    if meta.is_dir() && !meta.file_type().is_symlink() {
        for e in fs::read_dir(path).unwrap() {
            age_tree(&e.unwrap().path());
        }
    }
    set_age(path, 72);
}
