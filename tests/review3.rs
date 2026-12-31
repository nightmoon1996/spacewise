//! One test per finding of the third review.
mod common;

use std::cell::Cell;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use spacewise::clean::{Cleaner, Outcome, Status, temp_preview};
use spacewise::rules::Method;

const TEMP: &str = r"Users\me\AppData\Local\Temp";

/// The things the reviewer lost.
const USER_WORK: &[&str] = &[
    r"scripts\analyse.py",
    r"work2\src\main.cpp",
    r"site\index.html",
    r"deep\proj\Cargo.toml",
    r"gopro\go.mod",
    r"mvn\app\pom.xml",
    r"cmk\CMakeLists.txt",
    r"sln\x.sln",
    r"album\2025\summer\img_1.jpg",
    r"vaultdir\keys.kdbx",
    r"mailbox\archive\old.pst",
    "photo.jpg",
    "data.sqlite",
    "backup.zip",
    "key.pem",
    "changes.diff",
    "letter.eml",
    "something.unknownext",
    "noextension",
    r"cache-folder\blob.bin",
];

const JUNK: &[&str] = &[
    "a.tmp",
    "b.log",
    "c.etl",
    "d.dmp",
    r"_MEI4242\base_library.zip",
    r"_MEI4242\lib\helper.py",
    r"_MEI4242\icon.png",
];

#[test]
fn m1_unknown_content_in_temp_is_kept() {
    let pc = Pc::new();
    for rel in USER_WORK.iter().chain(JUNK) {
        pc.file(&format!(r"{TEMP}\{rel}"), 10);
    }
    // A name alone is not proof of an unpacked program.
    let fake = pc.file(&format!(r"{TEMP}\_MEI7\mine.py"), 10);
    age_tree(&pc.env.temp);
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    let lost: Vec<_> = USER_WORK
        .iter()
        .filter(|rel| !pc.env.temp.join(rel).exists())
        .collect();
    assert!(lost.is_empty(), "lost {lost:?} {out:?}");
    assert!(fake.exists());
    for rel in JUNK {
        assert!(!pc.env.temp.join(rel).exists(), "{rel} {out:?}");
    }
}

#[test]
fn m1_an_unreadable_folder_is_listed_as_staying() {
    let pc = Pc::new();
    pc.file(&format!(r"{TEMP}\part\a.bin"), 10);
    pc.file(&format!(r"{TEMP}\part\locked\b.bin"), 10);
    age_tree(&pc.env.temp);
    let locked = pc.env.temp.join(r"part\locked");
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
    // Changing permissions makes it look new; put that back so age is not the reason.
    set_age(&locked, 72);
    let preview = spacewise::clean::temp_preview(&pc.env.temp, &Ok(vec![]));
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    icacls(&["/remove:d", &user]);
    assert!(
        preview[0]
            .keep
            .is_some_and(|k| k.contains("read completely")),
        "{preview:?}"
    );
    assert!(pc.env.temp.join(r"part\a.bin").exists(), "{out:?}");
    assert!(fs::metadata(locked.join("b.bin")).is_ok());
}

#[test]
fn m1_the_list_matches_what_happens_and_puts_deletions_first() {
    let pc = Pc::new();
    for rel in USER_WORK.iter().chain(JUNK) {
        pc.file(&format!(r"{TEMP}\{rel}"), 10);
    }
    age_tree(&pc.env.temp);
    let list = temp_preview(&pc.env.temp, &Ok(vec![]));
    let first_kept = list.iter().position(|e| e.keep.is_some()).unwrap();
    assert!(list[first_kept..].iter().all(|e| e.keep.is_some()));
    pc.clean(&pc.env.temp, Method::EmptyCache);
    for e in &list {
        assert_eq!(
            pc.env.temp.join(&e.name).exists(),
            e.keep.is_some(),
            "{e:?}"
        );
    }
}

#[test]
fn nothing_outside_the_shown_list_is_deleted() {
    let pc = Pc::new();
    let shown_file = pc.file(&format!(r"{TEMP}\shown.tmp"), 10);
    let other = pc.file(&format!(r"{TEMP}\was-shown-as-staying.tmp"), 10);
    age_tree(&pc.env.temp);
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let shown: HashSet<String> = ["shown.tmp".to_string()].into();
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.shown = Some(&shown);
    let out = cleaner.one(&request(&pc.env.temp, Method::EmptyCache));
    assert!(!shown_file.exists() && other.exists(), "{out:?}");
    assert_eq!((out.not_shown, out.status), (1, Status::Partly), "{out:?}");
}

fn clean_with_clock(pc: &Pc, path: &Path, method: Method, step_back: i64) -> Outcome {
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let reads = Cell::new(0);
    // Right the first time, then as if someone had set the clock back.
    let clock = move || {
        reads.set(reads.get() + 1);
        spacewise::winfs::now() - if reads.get() > 1 { step_back } else { 0 }
    };
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.clock = &clock;
    cleaner.one(&request(path, method))
}

#[test]
fn a_clock_set_back_during_the_check_keeps_the_folder() {
    let pc = Pc::new();
    pc.file(r"proj\target\.rustc_info.json", 10);
    let a = pc.file(r"proj\target\a.bin", 10);
    let target = pc.root.join(r"proj\target");
    let hour = 3600 * 10_000_000;
    for jump in [hour, -hour] {
        let out = clean_with_clock(&pc, &target, Method::DeleteFolder, jump);
        assert!(a.exists(), "{out:?}");
        assert!(out.note.contains("clock"), "{out:?}");
    }
    let out = clean_with_clock(&pc, &target, Method::DeleteFolder, 0);
    assert_eq!(out.status, Status::Cleaned, "{out:?}");
}

fn read_only(path: &Path) {
    let mut p = fs::metadata(path).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(path, p).unwrap();
}

fn target_with_read_only(pc: &Pc, count: usize, extension: &str) -> std::path::PathBuf {
    pc.file(r"proj\target\.rustc_info.json", 10);
    for i in 0..count {
        read_only(&pc.file(&format!(r"proj\target\obj\{i}.{extension}"), 10));
    }
    pc.root.join(r"proj\target")
}

#[test]
fn s1_read_only_data_files_cost_almost_nothing_but_still_count_as_in_use() {
    let pc = Pc::new();
    let target = target_with_read_only(&pc, 600, "bin");
    let held = target.join(r"obj\7.bin");
    let lock = hold(&held, 7);
    let out = pc.clean(&target, Method::DeleteFolder);
    assert_eq!(
        (out.status, out.removed_files),
        (Status::Skipped, 0),
        "{out:?}"
    );
    assert!(out.in_use_files == 1 && held.exists(), "{out:?}");
    drop(lock);
    let start = Instant::now();
    let out = pc.clean(&target, Method::DeleteFolder);
    assert_eq!(out.status, Status::Cleaned, "{out:?}");
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn s1_a_running_program_with_an_unusual_name_is_still_noticed() {
    let pc = Pc::new();
    let target = target_with_read_only(&pc, 1, "bin");
    let exe = target.join("tool.bin");
    let windir = std::env::var("windir").unwrap();
    fs::copy(format!(r"{windir}\System32\PING.EXE"), &exe).unwrap();
    read_only(&exe);
    let mut child = std::process::Command::new(&exe)
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let out = pc.clean(&target, Method::DeleteFolder);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(out.removed_files, 0, "{out:?}");
    assert!(exe.exists());
}

#[test]
fn a_program_path_too_long_to_check_keeps_the_folder_and_says_why() {
    let pc = Pc::new();
    pc.file(r"proj\target\.rustc_info.json", 10);
    let long = format!(r"proj\target\{}\{}\a.dll", "x".repeat(120), "y".repeat(120));
    let file = pc.file(&long, 10);
    read_only(&file);
    let out = pc.clean(&pc.root.join(r"proj\target"), Method::DeleteFolder);
    assert!(file.exists(), "{out:?}");
    assert!(out.note.contains("too long"), "{out:?}");
}
