//! One test per finding of the second review.
mod common;

use std::cell::RefCell;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use common::*;
use spacewise::clean::{CleanProgress, Cleaner, Outcome, Status, temp_preview};
use spacewise::env::key;
use spacewise::rules::Method;
use spacewise::safety::Guard;

const TEMP: &str = r"Users\me\AppData\Local\Temp";

#[test]
fn ma_a_file_written_while_a_unit_is_checked_survives() {
    let pc = Pc::new();
    pc.file(r"proj\target\.rustc_info.json", 10);
    let target = pc.root.join(r"proj\target");
    for i in 0..10_000 {
        pc.file(&format!(r"proj\target\d{}\f{i}", i / 500), 1);
    }
    let late = target.join(r"d0\written-meanwhile.txt");
    let writer = {
        let late = late.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            // Only write if the folder is still under its own name.
            fs::write(&late, b"new work").is_ok()
        })
    };
    let out = pc.clean(&target, Method::DeleteFolder);
    if writer.join().unwrap() {
        assert!(
            late.exists(),
            "a file written during the check was deleted: {out:?}"
        );
    }
}

#[test]
fn mb_the_users_own_work_in_temp_is_left_alone() {
    let pc = Pc::new();
    let repo = pc.file(&format!(r"{TEMP}\oldproject\.git\HEAD"), 10);
    let loose = pc.file(&format!(r"{TEMP}\report.docx"), 10);
    let script = pc.file(&format!(r"{TEMP}\fix.py"), 10);
    let inside = pc.file(&format!(r"{TEMP}\scratch\budget.xlsx"), 10);
    let extracted = pc.file(&format!(r"{TEMP}\_MEI9\lib\helper.py"), 10);
    pc.file(&format!(r"{TEMP}\_MEI9\base_library.zip"), 10);
    let junk = pc.file(&format!(r"{TEMP}\x.tmp"), 10);
    age_tree(&pc.env.temp);
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    for keep in [&repo, &loose, &script, &inside] {
        assert!(keep.exists(), "{} {out:?}", keep.display());
    }
    assert!(!extracted.exists() && !junk.exists(), "{out:?}");
}

#[derive(Default)]
struct Hooks<'a> {
    after_survey: Option<&'a dyn Fn(&Path)>,
    after_set_aside: Option<&'a dyn Fn(&Path)>,
    progress: Option<&'a CleanProgress>,
}

fn clean_with(pc: &Pc, path: &Path, method: Method, hooks: Hooks) -> Outcome {
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.after_survey = hooks.after_survey;
    cleaner.after_set_aside = hooks.after_set_aside;
    cleaner.progress = hooks.progress;
    cleaner.one(&request(path, method))
}

fn rust_target(pc: &Pc) -> PathBuf {
    pc.file(r"proj\Cargo.toml", 1);
    pc.file(r"proj\target\.rustc_info.json", 10);
    pc.root.join(r"proj\target")
}

#[test]
fn ma_anything_touched_after_the_check_keeps_every_kind_of_unit() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    let old = pc.file(r"proj\target\deep\er\old.bin", 100);
    // A new file, and a change to an existing one.
    let add: &dyn Fn(&Path) = &|unit| fs::write(unit.join(r"deep\er\new.txt"), b"x").unwrap();
    let modify: &dyn Fn(&Path) = &|unit| fs::write(unit.join(r"deep\er\old.bin"), b"y").unwrap();
    for hook in [add, modify] {
        let hooks = Hooks {
            after_survey: Some(hook),
            ..Default::default()
        };
        let out = clean_with(&pc, &target, Method::DeleteFolder, hooks);
        assert!(old.exists(), "{out:?}");
        assert_eq!((out.removed_files, out.recent_items), (0, 1), "{out:?}");
        assert!(target.is_dir(), "the name is put back");
    }

    pc.file(&format!(r"{TEMP}\_MEI5\base_library.zip"), 10);
    let cases = [
        (TEMP, r"_MEI5\lib\a.dll", "_MEI5"),
        (r"Users\me\.nuget\packages", r"pkg\1.0\a.dll", r"pkg\1.0"),
    ];
    for (cache, file, unit) in cases {
        let kept = pc.file(&format!(r"{cache}\{file}"), 100);
        age_tree(&pc.root.join(cache));
        let late = pc.root.join(cache).join(unit).join("late.bin");
        let write = |_: &Path| fs::write(&late, b"x").unwrap();
        let hooks = Hooks {
            after_survey: Some(&write),
            ..Default::default()
        };
        let out = clean_with(&pc, &pc.root.join(cache), Method::EmptyCache, hooks);
        assert!(kept.exists() && late.exists(), "{cache} {out:?}");
        assert_eq!(out.recent_items, 1, "{out:?}");
    }
}

#[test]
fn mb_work_is_listed_before_and_after() {
    let pc = Pc::new();
    pc.file(&format!(r"{TEMP}\oldproject\.git\HEAD"), 10);
    pc.file(&format!(r"{TEMP}\tool\Cargo.toml"), 10);
    pc.file(&format!(r"{TEMP}\notes.md"), 10);
    pc.file(&format!(r"{TEMP}\Highlights\Game\clip.mp4"), 10);
    pc.file(&format!(r"{TEMP}\.git\HEAD"), 10);
    pc.file(&format!(r"{TEMP}\unpacked\lib\a.js"), 10);
    pc.file(&format!(r"{TEMP}\unpacked\package.json"), 10);
    pc.file(&format!(r"{TEMP}\x.tmp"), 10);
    pc.file(&format!(r"{TEMP}\_MEI8\base_library.zip"), 10);
    age_tree(&pc.env.temp);
    let kept = |name: &str| {
        [
            "oldproject",
            "tool",
            "notes.md",
            ".git",
            "Highlights",
            "unpacked",
        ]
        .contains(&name)
    };
    let preview = temp_preview(&pc.env.temp, &Ok(vec![]));
    assert_eq!(preview.len(), 8);
    for e in &preview {
        assert_eq!(e.keep.is_some(), kept(&e.name), "{e:?}");
        assert!(e.size > 0, "{e:?}");
    }
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    assert_eq!(out.kept_work.len(), 6, "{out:?}");
    for e in &preview {
        assert_eq!(pc.env.temp.join(&e.name).exists(), kept(&e.name), "{e:?}");
    }
}

#[test]
fn low_read_only_files_are_checked_without_marking_them_for_deletion() {
    let pc = Pc::new();
    let read_only = |p: &Path| {
        let mut perm = fs::metadata(p).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(p, perm).unwrap();
    };
    // Idle read-only files (git objects, for one) do not stop a delete.
    let target = rust_target(&pc);
    for i in 0..30 {
        read_only(&pc.file(&format!(r"proj\target\obj\{i}"), 10));
    }
    let out = pc.clean(&target, Method::DeleteFolder);
    assert_eq!(out.status, Status::Cleaned, "{out:?}");

    // A running read-only program stops a move to the Recycle Bin.
    let exe = pc.root.join(r"folder\app.exe");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    let windir = std::env::var("windir").unwrap();
    fs::copy(format!(r"{windir}\System32\PING.EXE"), &exe).unwrap();
    read_only(&exe);
    let mut child = std::process::Command::new(&exe)
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let out = pc.clean(&pc.root.join("folder"), Method::Recycle);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(out.status, Status::Skipped, "{out:?}");
    assert!(exe.exists());
}

#[test]
fn low_leftovers_are_recognised_and_never_cleared_automatically() {
    let pc = Pc::new();
    let left = pc.file(&format!(r"{TEMP}\pkg.spacewise-removing-77\a.bin"), 10);
    let inside = pc.file(r"proj\target\dep.spacewise-removing-5\b.bin", 10);
    pc.file(r"proj\target\.rustc_info.json", 10);
    age_tree(&pc.env.temp);
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    assert!(left.exists() && out.note.contains("interrupted"), "{out:?}");
    let out = pc.clean(&pc.root.join(r"proj\target"), Method::DeleteFolder);
    assert!(inside.exists() && out.status == Status::Skipped, "{out:?}");
    let (classifier, _) = pc.parts();
    let hit = classifier.classify_on_disk(left.parent().unwrap()).unwrap();
    assert_eq!(hit.info.id, "leftover");
    assert_eq!(hit.info.method, Method::Recycle);
}

#[test]
fn low_a_folder_recreated_during_cleaning_is_explained() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    let recreate = |_: &Path| fs::create_dir(&target).unwrap();
    let hooks = Hooks {
        after_set_aside: Some(&recreate),
        ..Default::default()
    };
    let out = clean_with(&pc, &target, Method::DeleteFolder, hooks);
    assert!(out.note.contains("created this folder again"), "{out:?}");
    assert!(target.is_dir());
}

#[test]
fn low_a_moved_folder_is_reported_where_it_is_and_an_impostor_is_left() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    pc.file(r"proj\target\a.bin", 10);
    let elsewhere = pc.root.join(r"proj\moved-by-someone");
    let impostor = RefCell::new(PathBuf::new());
    let swap = |aside: &Path| {
        fs::rename(aside, &elsewhere).unwrap();
        fs::create_dir(aside).unwrap();
        fs::write(aside.join("not-ours.txt"), b"x").unwrap();
        *impostor.borrow_mut() = aside.to_path_buf();
    };
    let hooks = Hooks {
        after_set_aside: Some(&swap),
        ..Default::default()
    };
    let out = clean_with(&pc, &target, Method::DeleteFolder, hooks);
    assert!(impostor.borrow().join("not-ours.txt").exists(), "{out:?}");
    assert!(!target.exists(), "the impostor must not take the name");
    assert!(elsewhere.join("a.bin").exists());
    assert!(out.note.contains("moved-by-someone"), "{}", out.note);
}

#[test]
fn low_programdata_microsoft_is_protected() {
    let pc = Pc::new();
    let f = pc.file(r"ProgramData\Microsoft\Thing\state.bin", 10);
    let out = pc.clean(f.parent().unwrap(), Method::Recycle);
    assert_eq!(out.status, Status::Failed, "{out:?}");
    assert!(f.exists());
    let guard = Guard::new(&pc.env, &[], false);
    for p in [r"d:\programdata\microsoft", r"c:\programdata\microsoft\x\y"] {
        assert!(guard.check(p, true).is_err(), "{p}");
    }
}

#[test]
fn low_cancel_stops_only_at_safe_points() {
    let pc = Pc::new();
    let target = rust_target(&pc);
    let a = pc.file(r"proj\target\a.bin", 10);
    let b = pc.file(r"proj\target\sub\b.bin", 10);
    let cancel = CleanProgress::default();
    let stop = |_: &Path| cancel.cancel.store(true, Ordering::Relaxed);

    // Cancelled between the check and the rename: untouched.
    let hooks = Hooks {
        after_survey: Some(&stop),
        progress: Some(&cancel),
        ..Default::default()
    };
    let out = clean_with(&pc, &target, Method::DeleteFolder, hooks);
    assert!(a.exists() && b.exists(), "{out:?}");
    assert!(out.cancelled && out.status == Status::Skipped, "{out:?}");

    // Items after a cancel are not started.
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.progress = Some(&cancel);
    let out = &cleaner.run(&[request(&target, Method::DeleteFolder)])[0];
    assert!(out.note.contains("Not started"), "{out:?}");
    assert!(a.exists());

    // Cancelled once deletion has begun: the folder is finished, not left half done.
    cancel.cancel.store(false, Ordering::Relaxed);
    let hooks = Hooks {
        after_set_aside: Some(&stop),
        progress: Some(&cancel),
        ..Default::default()
    };
    let out = clean_with(&pc, &target, Method::DeleteFolder, hooks);
    assert!(!target.exists(), "{out:?}");
    assert_eq!(out.status, Status::Cleaned);
    assert!(cancel.files.load(Ordering::Relaxed) > 0);
}

#[test]
fn low_synced_libraries_with_any_name_are_protected() {
    let mut pc = Pc::new();
    let file = pc.file(r"Users\me\Contoso\Team Site - Documents\plan.bin", 10);
    let library = file.parent().unwrap().to_path_buf();
    pc.env.onedrive.push(library.clone());
    assert!(pc.env.is_synced(&file));
    assert!(
        Guard::new(&pc.env, &[], false)
            .check(&key(&library), false)
            .is_err()
    );
}
