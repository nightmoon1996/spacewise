//! One test per finding of the independent review.
mod common;

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};

use common::*;
use spacewise::clean::{Cleaner, Outcome, Status, uninstall_command};
use spacewise::env::key;
use spacewise::programs::{Program, pending_restart_paths, program_folders};
use spacewise::recycle::{Bin, bin_accepts, bin_state};
use spacewise::rules::{INSTALLED_APPS, Method};

const TEMP: &str = r"Users\me\AppData\Local\Temp";

#[test]
fn h1_an_unpacked_running_app_stays_whole() {
    let pc = Pc::new();
    let dll = pc.file(&format!(r"{TEMP}\_MEI123\lib.dll"), 1000);
    let data = pc.file(&format!(r"{TEMP}\_MEI123\base\data.bin"), 1000);
    let junk = pc.file(&format!(r"{TEMP}\junk.tmp"), 1000);
    age_tree(&pc.env.temp);
    let _h = hold(&dll, 7);
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    assert!(dll.exists() && data.exists(), "{out:?}");
    assert!(!junk.exists());
}

#[test]
fn h1_recent_temp_entries_are_left_alone() {
    let pc = Pc::new();
    let old = pc.file(&format!(r"{TEMP}\old.tmp"), 100);
    let new = pc.file(&format!(r"{TEMP}\new.tmp"), 100);
    let old_in_mixed = pc.file(&format!(r"{TEMP}\mixed\old.bin"), 100);
    pc.file(&format!(r"{TEMP}\mixed\sub\new.bin"), 100);
    let empty_new = pc.env.temp.join(r"with-folder\just-made");
    let beside = pc.file(&format!(r"{TEMP}\with-folder\old.bin"), 100);
    fs::create_dir_all(&empty_new).unwrap();
    let changed = pc.file(&format!(r"{TEMP}\changed.tmp"), 100);
    let future = pc.file(&format!(r"{TEMP}\future.tmp"), 100);
    age_tree(&pc.env.temp);
    set_age(&new, 1);
    set_age(&pc.env.temp.join(r"mixed\sub\new.bin"), 1);
    set_age(&empty_new, 1);
    set_times(&changed, 72, 72, 1);
    set_age(&future, -100);
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    assert!(!old.exists(), "{out:?}");
    for keep in [&new, &old_in_mixed, &beside, &changed, &future] {
        assert!(keep.exists(), "{} {out:?}", keep.display());
    }
}

#[test]
fn h4_targets_with_protected_surroundings_are_refused() {
    let pc = Pc::new();
    let lib = r"lib\steamapps\common\Game";
    pc.file(&format!(r"{lib}\data\level.bin"), 100);
    pc.file(r"vm\docker\disk.vhdx", 100);
    for target in [
        format!(r"{lib}\data"),
        r"lib\steamapps\common".into(),
        r"lib\steamapps".into(),
        "lib".into(),
        "vm".into(),
    ] {
        let path = pc.root.join(&target);
        let out = pc.clean(&path, Method::Recycle);
        assert_eq!(out.status, Status::Failed, "{target}: {out:?}");
        assert!(path.exists(), "{target}");
    }
}

#[test]
fn m1_cargo_toml_alone_does_not_allow_permanent_deletion() {
    let pc = Pc::new();
    pc.file(r"proj\Cargo.toml", 1);
    let notes = pc.file(r"proj\target\notes.txt", 100);
    let out = pc.clean(&pc.root.join(r"proj\target"), Method::DeleteFolder);
    assert_eq!(out.status, Status::Failed, "{out:?}");
    assert!(notes.exists());
}

fn rust_target(pc: &Pc) -> std::path::PathBuf {
    pc.file(r"proj\Cargo.toml", 1);
    pc.file(r"proj\target\.rustc_info.json", 10);
    pc.root.join(r"proj\target")
}

#[test]
fn m2_an_unreadable_subfolder_keeps_the_unit_whole() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    let a = pc.file(r"proj\target\a.bin", 100);
    pc.file(r"proj\target\locked\b.bin", 100);
    let locked = target.join("locked");
    let user = std::env::var("USERNAME").unwrap();
    let icacls = |args: &[&str]| {
        std::process::Command::new("icacls")
            .arg(&locked)
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
    };
    assert!(icacls(&["/deny", &format!("{user}:(RD)")]).success());
    let out = pc.clean(&target, Method::DeleteFolder);
    icacls(&["/remove:d", &user]);
    assert!(a.exists(), "{out:?}");
    assert!(locked.join("b.bin").exists());
}

#[test]
fn m2_a_running_read_only_program_keeps_the_unit_whole() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    let a = pc.file(r"proj\target\a.bin", 100);
    let exe = target.join(r"debug\app.exe");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    let windir = std::env::var("windir").unwrap();
    fs::copy(format!(r"{windir}\System32\PING.EXE"), &exe).unwrap();
    let mut p = fs::metadata(&exe).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(&exe, p).unwrap();
    let mut child = std::process::Command::new(&exe)
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let out = pc.clean(&target, Method::DeleteFolder);
    let still_running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(still_running);
    assert!(a.exists() && exe.exists(), "{out:?}");
}

#[test]
fn low_a_folder_that_remains_is_not_reported_as_cleaned() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    // A handle on the folder itself stops it being removed.
    let _h = spacewise::winfs::open(&target, 0x80 | 0x1, 3).unwrap();
    let out = pc.clean(&target, Method::DeleteFolder);
    assert!(
        !(target.exists() && out.status == Status::Cleaned),
        "{out:?}"
    );
}

#[test]
fn h1_temp_entries_queued_for_restart_are_left_alone() {
    let pc = Pc::new();
    let queued = pc.file(&format!(r"{TEMP}\setup\stage2.dll"), 100);
    let other = pc.file(&format!(r"{TEMP}\other.tmp"), 100);
    age_tree(&pc.env.temp);
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.pending_restart = Ok(vec![key(&queued)]);
    let out = cleaner.one(&request(&pc.env.temp, Method::EmptyCache));
    assert!(queued.exists() && !other.exists(), "{out:?}");
    assert_eq!(out.restart_items, 1);

    // If the list cannot be read, nothing in Temp is touched.
    pc.file(&format!(r"{TEMP}\other.tmp"), 100);
    age_tree(&pc.env.temp);
    cleaner.pending_restart = Err("no access".into());
    cleaner.one(&request(&pc.env.temp, Method::EmptyCache));
    assert!(other.exists() && queued.exists());
    // The real query is read-only and works without administrator rights.
    assert!(pending_restart_paths().is_ok());
}

#[test]
fn h1_recent_and_in_use_are_reported_apart() {
    let pc = Pc::new();
    let held = pc.file(&format!(r"{TEMP}\held\lock"), 100);
    pc.file(&format!(r"{TEMP}\held\big.bin"), MB);
    age_tree(&pc.env.temp);
    pc.file(&format!(r"{TEMP}\fresh.tmp"), 100);
    let _h = hold(&held, 0);
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    assert_eq!((out.recent_items, out.in_use_files), (1, 1), "{out:?}");
    // Only the busy file counts as in use, not the whole folder.
    assert!(out.in_use_bytes < MB as u64, "{out:?}");
    assert_eq!(out.kept_folders, 1);
    let line = spacewise::app::summary_line(&[out]);
    assert!(
        line.contains("as recent") && line.contains("in use"),
        "{line}"
    );
}

fn cleaner_with_bin(pc: &Pc, path: &Path, bin: Bin) -> Outcome {
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let query = move |_: &Path| bin;
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.bin = &query;
    cleaner.one(&request(path, Method::Recycle))
}

#[test]
fn h2_a_nearly_full_bin_refuses_instead_of_evicting() {
    let pc = Pc::new();
    let f = pc.file(r"stuff\big.bin", 2 * MB);
    let capacity = 100 * MB as u64;
    for used in [Some(99 * MB as u64), None] {
        let bin = Bin {
            disabled: false,
            capacity,
            used,
        };
        let out = cleaner_with_bin(&pc, &f, bin);
        assert_eq!(out.status, Status::Failed, "{out:?}");
        assert!(out.note.contains("left in place"), "{}", out.note);
        assert!(f.exists());
    }
    let room = |used| Bin {
        disabled: false,
        capacity: 100,
        used: Some(used),
    };
    assert!(bin_accepts(&room(60), 40).is_ok());
    assert!(bin_accepts(&room(61), 40).is_err());
    assert!(
        bin_accepts(
            &Bin {
                disabled: true,
                ..room(0)
            },
            1
        )
        .is_err()
    );
    assert!(bin_accepts(&room(0), 101).is_err());
    // The real query only reads.
    assert!(bin_state(&pc.root).used.is_some());
}

#[test]
fn h3_programs_are_found_without_an_install_location() {
    let f = |icon: &str, un: &str| program_folders("", icon, un);
    let one = |p: &str| vec![PathBuf::from(p)];
    assert_eq!(f(r"D:\BigEditor\BigEditor.exe,0", ""), one(r"D:\BigEditor"));
    assert_eq!(
        f("", r#""D:\Tuner Tool\Uninstall.exe" /x"#),
        one(r"D:\Tuner Tool")
    );
    assert_eq!(f("", r"D:\Tool\uninstall\helper.exe"), one(r"D:\Tool"));
    assert_eq!(
        program_folders(r"D:\App", r"D:\App\bin\app.exe,0", ""),
        one(r"D:\App")
    );
    for (icon, un) in [
        ("", "MsiExec.exe /X{1}"),
        ("", r"C:\Windows\System32\rundll32.exe x"),
        (
            "",
            r#""C:\Program Files (x86)\Steam\steam.exe" steam://uninstall/1"#,
        ),
        (r"C:\Windows\Installer\{1}\icon.exe", ""),
        (
            "",
            r#""C:\ProgramData\Package Cache\{1}\setup.exe" /uninstall"#,
        ),
        (r"D:\setup.exe", ""),
    ] {
        assert!(f(icon, un).is_empty(), "{icon} {un}");
    }
}

#[test]
fn h3_per_user_programs_and_package_caches_are_refused() {
    let pc = Pc::new();
    for rel in [
        r"Users\me\AppData\Local\Programs\NoteApp\app.asar",
        r"Users\me\AppData\Local\Package Cache\{1}\setup.exe",
        r"ProgramData\Package Cache\{2}\setup.exe",
    ] {
        let file = pc.file(rel, 10);
        for path in [
            file.parent().unwrap(),
            file.parent().unwrap().parent().unwrap(),
        ] {
            let out = pc.clean(path, Method::Recycle);
            assert_eq!(out.status, Status::Failed, "{rel} {out:?}");
        }
        assert!(file.exists());
    }
}

#[test]
fn h4_protected_content_that_the_path_alone_does_not_show() {
    let pc = Pc::new();
    let program = Program {
        name: "Thing".into(),
        publisher: String::new(),
        location: pc.root.join(r"apps\Thing"),
        uninstall: String::new(),
    };
    pc.file(r"apps\Thing\thing.exe", 10);
    let (classifier, guard) = pc.parts_with(vec![program]);
    let launcher = FakeLauncher::default();
    let out = Cleaner::new(&guard, &classifier, &launcher)
        .one(&request(&pc.root.join("apps"), Method::Recycle));
    assert_eq!(out.status, Status::Failed, "{out:?}");

    // An unreadable corner means we cannot know, so the answer is no.
    let data = pc.file(r"box\a.bin", 10);
    pc.file(r"box\locked\b.bin", 10);
    let user = std::env::var("USERNAME").unwrap();
    let icacls = |args: &[&str]| {
        std::process::Command::new("icacls")
            .arg(pc.root.join(r"box\locked"))
            .args(args)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
    };
    assert!(icacls(&["/deny", &format!("{user}:(RD)")]).success());
    let out = pc.clean(&pc.root.join("box"), Method::Recycle);
    icacls(&["/remove:d", &user]);
    assert_eq!(out.status, Status::Failed, "{out:?}");
    assert!(data.exists());
}

#[test]
fn m2_a_unit_that_cannot_be_set_aside_is_left_whole() {
    use std::os::windows::fs::OpenOptionsExt;
    let pc = Pc::new();
    let target = rust_target(&pc);
    let a = pc.file(r"proj\target\a.bin", 100);
    // Attribute-only access passes the in-use check but still pins the folder.
    let _h = fs::OpenOptions::new()
        .access_mode(0x80)
        .share_mode(7)
        .open(&a)
        .unwrap();
    let out = pc.clean(&target, Method::DeleteFolder);
    assert!(a.exists(), "{out:?}");
    assert_eq!(out.removed_files, 0, "{out:?}");
    assert_ne!(out.status, Status::Cleaned);
}

fn names_in(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// Runs a whole-folder delete where `interfere` acts after the folder is set aside.
fn delete_with(pc: &Pc, target: &Path, interfere: &dyn Fn(&Path)) -> Outcome {
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.after_set_aside = Some(interfere);
    cleaner.one(&request(target, Method::DeleteFolder))
}

fn icacls(path: &Path, args: &[&str]) {
    let ok = std::process::Command::new("icacls")
        .arg(path)
        .args(args)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok);
}

#[test]
fn m2_stopping_part_way_puts_the_name_back() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    let stuck = pc.file(r"proj\target\sub\stuck.bin", 100);
    let gone = pc.file(r"proj\target\gone.bin", 100);
    let user = std::env::var("USERNAME").unwrap();
    // Permission is taken away only after the checks have passed.
    let deny = |aside: &Path| {
        icacls(
            &aside.join(r"sub\stuck.bin"),
            &["/deny", &format!("{user}:(DE)")],
        );
        icacls(&aside.join("sub"), &["/deny", &format!("{user}:(DC)")]);
    };
    let out = delete_with(&pc, &target, &deny);
    icacls(stuck.parent().unwrap(), &["/remove:d", &user]);
    icacls(&stuck, &["/remove:d", &user]);
    assert_eq!(out.status, Status::Partly, "{out:?}");
    assert!(stuck.exists() && !gone.exists(), "{out:?}");
    assert!(out.note.contains("Stopped part way"), "{}", out.note);
    assert!(
        out.note.contains(&target.display().to_string()),
        "{}",
        out.note
    );
    assert_eq!(names_in(&pc.root.join("proj")).len(), 2);
    assert_eq!(out.kept_folders, 0);
}

#[test]
fn m2_if_the_name_cannot_be_put_back_both_places_are_reported() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    pc.file(r"proj\target\sub\stuck.bin", 100);
    let held = RefCell::new(None);
    let grab = |aside: &Path| *held.borrow_mut() = Some(hold(&aside.join(r"sub\stuck.bin"), 0));
    let out = delete_with(&pc, &target, &grab);
    drop(held.take());
    let aside = names_in(&pc.root.join("proj"))
        .into_iter()
        .find(|n| n.contains("spacewise-removing"))
        .expect("the folder could not be renamed back");
    assert!(out.note.contains(&aside), "{}", out.note);
    assert!(
        out.note.contains(&format!("it was {}", target.display())),
        "{}",
        out.note
    );
    assert_ne!(out.status, Status::Cleaned);
}

#[test]
fn m3_shared_folders_open_installed_apps_and_single_ones_show_the_command() {
    let pc = Pc::new();
    let program = |name: &str, dir: &str| Program {
        name: name.into(),
        publisher: String::new(),
        location: pc.root.join(dir),
        uninstall: format!(r#""C:\x\{name}.exe" /u"#),
    };
    let all = vec![
        program("a", "shared"),
        program("b", "shared"),
        program("c", "alone"),
    ];
    let (classifier, guard) = pc.parts_with(all.clone());
    let launcher = FakeLauncher::default();
    let cleaner = Cleaner::new(&guard, &classifier, &launcher);
    let mut r = request(&all[0].location, Method::Uninstall);
    for p in [&all[0], &all[2]] {
        r.program = Some(p.clone());
        let shown = uninstall_command(&classifier, &r).unwrap();
        assert_eq!(shown.is_some(), p.name == "c");
        assert_eq!(cleaner.one(&r).status, Status::Opened);
    }
    let calls = launcher.0.lock().unwrap();
    assert_eq!(calls[0].0, INSTALLED_APPS);
    assert_eq!(calls[1], (r"C:\x\c.exe".into(), "/u".into()));
}

#[test]
fn m4_onedrive_roots_are_protected_and_synced_items_are_known() {
    let pc = Pc::new();
    for rel in [
        r"Users\me\OneDrive - Company\a.txt",
        r"Users\me\OneDrive - Company\Documents\a.txt",
        r"Users\me\OneDrive - Other Co\a.txt",
    ] {
        let file = pc.file(rel, 10);
        let folder = file.parent().unwrap();
        assert_eq!(
            pc.clean(folder, Method::Recycle).status,
            Status::Failed,
            "{rel}"
        );
        assert!(file.exists());
        assert!(pc.env.is_synced(&file));
    }
    assert!(!pc.env.is_synced(&pc.env.downloads));
}

#[test]
fn low_profiles_on_other_drives_are_protected() {
    let pc = Pc::new();
    let (_, guard) = pc.parts();
    for p in [
        r"d:\users",
        r"d:\programdata",
        r"d:\users\old",
        r"d:\users\old\documents",
        r"c:\users\old\appdata\local\programs\x",
        r"d:\users\old\onedrive - firm",
    ] {
        assert!(guard.check(p, false).is_err(), "{p}");
    }
    assert!(guard.check(r"d:\users\old\downloads\a.iso", false).is_ok());
}

#[test]
fn low_access_denied_is_not_called_in_use() {
    let pc = Pc::new();
    let base = r"Users\me\AppData\Local\pip\Cache";
    let f = pc.file(&format!(r"{base}\sub\denied.bin"), 10);
    let user = std::env::var("USERNAME").unwrap();
    let parent = f.parent().unwrap();
    icacls(&f, &["/deny", &format!("{user}:(DE)")]);
    icacls(parent, &["/deny", &format!("{user}:(DC)")]);
    let out = pc.clean(&pc.root.join(base), Method::EmptyCache);
    icacls(parent, &["/remove:d", &user]);
    icacls(&f, &["/remove:d", &user]);
    assert!(f.exists());
    assert_eq!((out.in_use_files, out.denied), (0, 1), "{out:?}");
}
