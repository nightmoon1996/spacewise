mod common;

use std::fs;
use std::path::PathBuf;

use common::*;
use spacewise::clean::{Cleaner, Status};
use spacewise::programs::Program;
use spacewise::rules::{INSTALLED_APPS, Method, STORAGE_SETTINGS};

const CHROME: &str = r"Users\me\AppData\Local\Google\Chrome\User Data\Default\Cache";

#[test]
fn a_cache_is_emptied_but_its_folder_stays() {
    let pc = Pc::new();
    pc.file(r"Users\me\AppData\Local\Temp\a.tmp", MB);
    pc.file(r"Users\me\AppData\Local\Temp\_MEI1\base_library.zip", 10);
    pc.file(r"Users\me\AppData\Local\Temp\_MEI1\er\b.tmp", MB);
    let ro = pc.file(r"Users\me\AppData\Local\Temp\readonly.tmp", 100);
    let mut p = fs::metadata(&ro).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(&ro, p).unwrap();
    age_tree(&pc.env.temp);

    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    assert_eq!(out.status, Status::Cleaned, "{out:?}");
    assert_eq!(out.removed_files, 4);
    assert!(out.freed >= 2 * MB as u64);
    assert!(pc.env.temp.is_dir());
    assert_eq!(fs::read_dir(&pc.env.temp).unwrap().count(), 0);
}

#[test]
fn files_in_use_are_skipped_and_the_rest_is_cleaned() {
    let pc = Pc::new();
    let exclusive = pc.file(r"Users\me\AppData\Local\pip\Cache\sub\exclusive.log", MB);
    let shared = pc.file(r"Users\me\AppData\Local\pip\Cache\shared.log", MB);
    let free = pc.file(r"Users\me\AppData\Local\pip\Cache\free.tmp", MB);
    let free2 = pc.file(r"Users\me\AppData\Local\pip\Cache\sub\free2.tmp", MB);
    // No sharing at all, and the permissive kind that would let Windows delete it.
    let _a = hold(&exclusive, 0);
    let _b = hold(&shared, 7);

    let out = pc.clean(&pc.env.local.join(r"pip\Cache"), Method::EmptyCache);
    assert_eq!(out.status, Status::Partly, "{out:?}");
    assert_eq!((out.in_use_files, out.removed_files), (2, 2));
    assert!(out.in_use_bytes >= 2 * MB as u64);
    assert!(exclusive.exists() && shared.exists());
    assert!(!free.exists() && !free2.exists());
    assert_eq!(fs::read(&shared).unwrap().len(), MB);
    let line = spacewise::app::summary_line(&[out]);
    assert!(
        line.contains("Skipped 2 files") && line.contains("in use"),
        "{line}"
    );
}

#[test]
fn a_running_program_survives() {
    let pc = Pc::new();
    let exe = pc.env.temp.join("still-running.tmp");
    fs::copy(
        PathBuf::from(std::env::var("windir").unwrap()).join(r"System32\PING.EXE"),
        &exe,
    )
    .unwrap();
    pc.file(r"Users\me\AppData\Local\Temp\free.tmp", MB);
    age_tree(&pc.env.temp);
    let mut child = std::process::Command::new(&exe)
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    let still_running = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(still_running);
    assert!(exe.exists(), "{out:?}");
    assert_eq!((out.in_use_files, out.removed_files), (1, 1), "{out:?}");
}

#[test]
fn an_interlinked_browser_cache_is_left_whole_while_in_use() {
    let pc = Pc::new();
    let set: Vec<PathBuf> = ["index", "data_0", "data_1", "f_000001"]
        .iter()
        .map(|n| pc.file(&format!(r"{CHROME}\Cache_Data\{n}"), 1000))
        .collect();
    let other = pc.file(&format!(r"{CHROME}\other\entry_0"), 1000);
    let lock = hold(&set[1], 7);
    let cache = pc.root.join(CHROME);
    let out = pc.clean(&cache, Method::EmptyCache);
    assert_eq!(out.status, Status::Partly, "{out:?}");
    assert!(set.iter().all(|p| p.exists()), "the set must stay together");
    assert!(!other.exists());
    assert!(out.note.contains("left whole"), "{}", out.note);

    drop(lock);
    let out = pc.clean(&cache, Method::EmptyCache);
    assert_eq!(out.status, Status::Cleaned, "{out:?}");
    assert!(set.iter().all(|p| !p.exists()));
}

#[test]
fn package_folders_are_removed_whole_or_not_at_all() {
    let pc = Pc::new();
    let base = r"Users\me\.nuget\packages";
    let used = pc.file(&format!(r"{base}\lib\1.0\lib.dll"), 1000);
    let sibling = pc.file(&format!(r"{base}\lib\1.0\lib.xml"), 1000);
    let unused = pc.file(&format!(r"{base}\lib\2.0\lib.dll"), 1000);
    let _h = hold(&used, 7);
    let out = pc.clean(&pc.root.join(base), Method::EmptyCache);
    assert_eq!(out.status, Status::Partly, "{out:?}");
    assert!(used.exists() && sibling.exists());
    assert!(!unused.exists());
}

#[test]
fn build_output_is_deleted_or_skipped_as_one() {
    let pc = Pc::new();
    pc.file(r"proj\Cargo.toml", 1);
    pc.file(r"proj\target\.rustc_info.json", 10);
    let a = pc.file(r"proj\target\debug\app.pdb", MB);
    let b = pc.file(r"proj\target\debug\other.bin", MB);
    let target = pc.root.join(r"proj\target");
    let lock = hold(&a, 7);
    let out = pc.clean(&target, Method::DeleteFolder);
    assert_eq!(out.status, Status::Skipped, "{out:?}");
    assert!(a.exists() && b.exists());
    drop(lock);
    let out = pc.clean(&target, Method::DeleteFolder);
    assert_eq!(out.status, Status::Cleaned, "{out:?}");
    assert!(!target.exists());
    assert!(pc.root.join(r"proj\Cargo.toml").exists());
}

#[test]
fn junctions_inside_a_cache_are_removed_without_following() {
    let pc = Pc::new();
    let precious = pc.file(r"precious\keep.txt", 10);
    pc.file(r"Users\me\AppData\Local\pip\Cache\x.tmp", 10);
    let cache = pc.env.local.join(r"pip\Cache");
    junction(&cache.join("link"), &pc.root.join("precious"));
    let out = pc.clean(&cache, Method::EmptyCache);
    assert_eq!(out.status, Status::Cleaned, "{out:?}");
    assert!(!cache.join("link").exists());
    assert!(precious.exists());
}

#[test]
fn deleting_one_of_two_hard_links_frees_nothing() {
    let pc = Pc::new();
    let kept = pc.file(r"keep\data.bin", MB);
    fs::hard_link(&kept, pc.env.temp.join("link.tmp")).unwrap();
    age_tree(&pc.env.temp);
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    assert_eq!((out.removed_files, out.freed), (1, 0), "{out:?}");
    assert!(kept.exists());
}

/// Puts one tiny throwaway file and folder, made by this test, into the real Recycle Bin.
#[test]
fn your_call_items_go_to_the_recycle_bin() {
    let pc = Pc::new();
    let f = pc.file(r"Users\me\Downloads\spacewise-test-throwaway.txt", 32);
    let out = pc.clean(&f, Method::Recycle);
    assert_eq!(out.status, Status::Recycled, "{out:?}");
    assert_eq!(out.freed, 0);
    assert!(!f.exists());

    let inside = pc.file(r"spacewise-test-folder\a.txt", 32);
    let folder = pc.root.join("spacewise-test-folder");
    let lock = hold(&inside, 7);
    let out = pc.clean(&folder, Method::Recycle);
    assert_eq!(out.status, Status::Skipped, "{out:?}");
    assert!(inside.exists());
    drop(lock);
    let out = pc.clean(&folder, Method::Recycle);
    assert_eq!(out.status, Status::Recycled, "{out:?}");
    assert!(!folder.exists());
}

#[test]
fn system_items_and_programs_are_only_opened() {
    let pc = Pc::new();
    let program = Program {
        name: "Thing".into(),
        publisher: "Acme".into(),
        location: pc.root.join("Thing"),
        uninstall: r#""C:\x\uninst.exe" /ask"#.into(),
    };
    let file = pc.file(r"Thing\app.bin", 10);
    let (classifier, guard) = pc.parts_with(vec![program.clone()]);
    let launcher = FakeLauncher::default();
    let cleaner = Cleaner::new(&guard, &classifier, &launcher);

    let out = cleaner.one(&request(&program.location, Method::Open(STORAGE_SETTINGS)));
    assert_eq!(out.status, Status::Opened);

    let mut r = request(&program.location, Method::Uninstall);
    r.program = Some(program.clone());
    assert_eq!(cleaner.one(&r).status, Status::Opened);
    r.program = Some(Program {
        uninstall: "evil.exe".into(),
        ..program.clone()
    });
    assert_eq!(cleaner.one(&r).status, Status::Failed);
    assert_eq!(
        cleaner
            .one(&request(&file, Method::Open("calc.exe")))
            .status,
        Status::Failed
    );
    for method in [Method::Recycle, Method::DeleteFolder, Method::Nothing] {
        assert_eq!(
            cleaner.one(&request(&program.location, method)).status,
            Status::Failed
        );
    }
    assert!(file.exists());
    let calls = launcher.0.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, STORAGE_SETTINGS);
    assert_eq!(calls[1], (r"C:\x\uninst.exe".into(), "/ask".into()));
    assert_ne!(calls[1].0, INSTALLED_APPS);
}
