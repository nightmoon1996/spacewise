//! One test per finding of the fourth review.
mod common;

use std::fs;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use common::*;
use spacewise::clean::{CleanProgress, Cleaner, Outcome, Status, temp_preview};
use spacewise::rules::Method;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Memory::*;

/// Map a file and close both handles, leaving only the view. Returns the view address.
fn map(path: &Path, writable: bool) -> MEMORY_MAPPED_VIEW_ADDRESS {
    // The attribute does not stop a mapping being made while the file is writable.
    let file = fs::OpenOptions::new()
        .read(true)
        .write(writable)
        .open(path)
        .unwrap();
    let (protect, access) = if writable {
        (PAGE_READWRITE, FILE_MAP_WRITE)
    } else {
        (PAGE_READONLY, FILE_MAP_READ)
    };
    unsafe {
        let mapping = CreateFileMappingW(
            HANDLE(file.as_raw_handle()),
            None,
            protect,
            0,
            0,
            windows::core::PCWSTR::null(),
        )
        .unwrap();
        let view = MapViewOfFile(mapping, access, 0, 0, 0);
        assert!(!view.Value.is_null());
        CloseHandle(mapping).unwrap();
        view
    }
}

fn unmap(view: MEMORY_MAPPED_VIEW_ADDRESS) {
    unsafe { UnmapViewOfFile(view).unwrap() };
}

fn read_only(path: &Path) {
    let mut p = fs::metadata(path).unwrap().permissions();
    p.set_readonly(true);
    fs::set_permissions(path, p).unwrap();
}

/// A Rust target folder with siblings either side of the file under test.
fn target(pc: &Pc) -> (PathBuf, Vec<PathBuf>, PathBuf) {
    pc.file(r"proj\target\.rustc_info.json", 10);
    let siblings = vec![
        pc.file(r"proj\target\a\first.bin", 10),
        pc.file(r"proj\target\z\last.bin", 10),
    ];
    let used = pc.file(r"proj\target\m\used.bin", 4096);
    (pc.root.join(r"proj\target"), siblings, used)
}

#[test]
fn a_mapped_file_with_no_handle_keeps_the_whole_folder() {
    for (writable, ro) in [(false, false), (true, false), (false, true), (true, true)] {
        let pc = Pc::new();
        let (dir, siblings, used) = target(&pc);
        let view = map(&used, writable);
        if ro {
            read_only(&used);
        }
        let out = pc.clean(&dir, Method::DeleteFolder);
        let case = format!("writable={writable} read_only={ro} {out:?}");
        assert!(
            siblings.iter().all(|s| s.exists()) && used.exists(),
            "{case}"
        );
        assert_eq!(
            (out.removed_files, out.status),
            (0, Status::Skipped),
            "{case}"
        );
        assert!(out.in_use_files == 1 && dir.is_dir(), "{case}");
        // Nothing was left marked: the files still open, and go once the view is gone.
        unmap(view);
        assert!(fs::File::open(&siblings[0]).is_ok(), "{case}");
        let out = pc.clean(&dir, Method::DeleteFolder);
        assert_eq!(out.status, Status::Cleaned, "{case} {out:?}");
    }
}

type Unmark<'a> = &'a dyn Fn(&spacewise::winfs::Handle) -> Result<(), u32>;

#[derive(Default)]
struct Hooks<'a> {
    after_survey: Option<&'a dyn Fn(&Path)>,
    unmark: Option<Unmark<'a>>,
    before_mark: Option<&'a dyn Fn(&Path)>,
    progress: Option<&'a CleanProgress>,
}

fn clean_with(pc: &Pc, path: &Path, method: Method, hooks: Hooks) -> Outcome {
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.after_survey = hooks.after_survey;
    cleaner.before_mark = hooks.before_mark;
    if let Some(unmark) = hooks.unmark {
        cleaner.unmark = unmark;
    }
    cleaner.progress = hooks.progress;
    cleaner.one(&request(path, method))
}

#[test]
fn a_library_loaded_after_the_check_keeps_the_whole_folder() {
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{DONT_RESOLVE_DLL_REFERENCES, LoadLibraryExW};
    let pc = Pc::new();
    let (dir, siblings, _) = target(&pc);
    let dll = dir.join(r"m\copy.dll");
    let windir = std::env::var("windir").unwrap();
    fs::copy(format!(r"{windir}\System32\version.dll"), &dll).unwrap();
    let module = std::cell::Cell::new(None);
    let load = |_: &Path| {
        let name = spacewise::winfs::wide(&dll);
        let m = unsafe {
            LoadLibraryExW(
                windows::core::PCWSTR(name.as_ptr()),
                None,
                DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        module.set(Some(m.unwrap()));
    };
    let hooks = Hooks {
        after_survey: Some(&load),
        ..Default::default()
    };
    let out = clean_with(&pc, &dir, Method::DeleteFolder, hooks);
    assert!(
        siblings.iter().all(|s| s.exists()) && dll.exists(),
        "{out:?}"
    );
    assert_eq!((out.removed_files, out.in_use_files), (0, 1), "{out:?}");
    unsafe { FreeLibrary(module.get().unwrap()).unwrap() };
}

#[test]
fn cancel_during_the_last_check_leaves_the_folder_as_it_was() {
    let pc = Pc::new();
    let (dir, siblings, used) = target(&pc);
    let progress = CleanProgress::default();
    let stop = |_: &Path| {
        progress
            .cancel
            .store(true, std::sync::atomic::Ordering::Relaxed)
    };
    let hooks = Hooks {
        before_mark: Some(&stop),
        progress: Some(&progress),
        ..Default::default()
    };
    let out = clean_with(&pc, &dir, Method::DeleteFolder, hooks);
    assert!(
        siblings.iter().all(|s| s.exists()) && used.exists(),
        "{out:?}"
    );
    assert!(out.cancelled && out.removed_files == 0, "{out:?}");
}

#[test]
fn a_mark_that_cannot_be_taken_back_is_reported_and_nothing_else_goes() {
    let pc = Pc::new();
    let (dir, siblings, used) = target(&pc);
    let refuse = |_: &spacewise::winfs::Handle| Err(5);
    let hooks = Hooks {
        unmark: Some(&refuse),
        ..Default::default()
    };
    let out = clean_with(&pc, &dir, Method::DeleteFolder, hooks);
    // The handle is kept open, so even the marked file is still there for now, and the
    // folder cannot be renamed back while it is.
    assert_eq!(out.removed_files, 0, "{out:?}");
    assert!(out.note.contains("when Spacewise closes"), "{out:?}");
    assert!(out.stopped_part_way == 1, "{out:?}");
    let aside = dir.with_file_name(format!("target.spacewise-removing-{}", std::process::id()));
    assert!(aside.exists() && !dir.exists(), "{out:?}");
    let left = |p: &Path| aside.join(p.strip_prefix(&dir).unwrap()).exists();
    let still = siblings.iter().chain([&used]).filter(|p| left(p)).count();
    assert!(still >= 2, "{out:?}");
}

#[test]
fn recycling_a_folder_with_a_mapped_file_says_it_is_in_use() {
    let pc = Pc::new();
    pc.file(r"folder\a.bin", 10);
    let used = pc.file(r"folder\used.bin", 4096);
    let view = map(&used, false);
    let out = pc.clean(&pc.root.join("folder"), Method::Recycle);
    unmap(view);
    // Windows may move it anyway; if it does not, the reason must be that it is in use.
    if out.status != Status::Recycled {
        assert!(out.note.contains("in use"), "{out:?}");
        assert_eq!(out.in_use_files, 1, "{out:?}");
    }
}

// ---- Temp: folders are kept unless proven disposable ----

fn put(pc: &Pc, rel: &str, content: &str) {
    let p = pc.env.temp.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

/// What a browser driven by a script leaves behind.
fn profile(pc: &Pc, name: &str) {
    put(
        pc,
        &format!(r"{name}\Local State"),
        r#"{"profile":{"info_cache":{"Default":{"user_name":""}}}}"#,
    );
    put(
        pc,
        &format!(r"{name}\Default\Preferences"),
        r#"{"account_info":[],"extensions":{"settings":{"a":{"location":6},"b":{"location":1,"was_installed_by_default":true}}}}"#,
    );
    put(
        pc,
        &format!(r"{name}\Default\Login Data"),
        "SQLite format 3 CREATE TABLE logins",
    );
    put(pc, &format!(r"{name}\Default\Cache\f_000001"), "x");
    put(pc, &format!(r"{name}\ShaderCache\data_1"), "x");
}

fn installer(pc: &Pc, name: &str) {
    put(
        pc,
        &format!(r"{name}\pkg.a\payload.vsix"),
        &"v".repeat(4000),
    );
    put(pc, &format!(r"{name}\pkg.b\setup.msi"), &"m".repeat(4000));
    put(pc, &format!(r"{name}\c.cab"), &"c".repeat(4000));
    put(
        pc,
        &format!(r"{name}\Microsoft.Net.Runtime.57194430E6E8C308557A\runtime.zip"),
        "zz",
    );
}

fn disposable(pc: &Pc) -> Vec<&'static str> {
    put(pc, r"_MEI77\base_library.zip", "x");
    put(pc, r"_MEI77\lib\a.py", "x");
    profile(pc, "profile");
    installer(pc, "download");
    fs::create_dir_all(pc.env.temp.join(r"empty\inside")).unwrap();
    vec!["_MEI77", "profile", "download", "empty"]
}

fn not_disposable(pc: &Pc) -> Vec<String> {
    // What the reviewer lost, each several levels down in an ordinary folder.
    let mut names = Vec::new();
    for (i, file) in [
        "a.png",
        "a.zip",
        "a.db",
        "a.wav",
        "a.sav",
        "a.txt",
        "id_rsa",
        ".env",
        "a.unheardof",
        "noext",
        "a.blend1",
        "a.tmp",
        "a.bin",
    ]
    .iter()
    .enumerate()
    {
        put(pc, &format!(r"plain{i}\Assets\art\{file}"), "x");
        names.push(format!("plain{i}"));
    }
    let mut spoiled = |name: &str, build: &dyn Fn(&Pc, &str)| {
        build(pc, name);
        names.push(name.to_string());
    };
    let p = |rel: &'static str, text: &'static str| {
        move |pc: &Pc, name: &str| {
            profile(pc, name);
            put(pc, &format!(r"{name}\{rel}"), text);
        }
    };
    spoiled(
        "signed-in",
        &p(
            r"Default\Preferences",
            r#"{"account_info":[{"email":"a"}]}"#,
        ),
    );
    spoiled(
        "named",
        &p(
            "Local State",
            r#"{"profile":{"info_cache":{"Default":{"user_name":"a"}}}}"#,
        ),
    );
    spoiled("bookmarked", &p(r"Default\Bookmarks", "{}"));
    spoiled(
        "own-extension",
        &p(
            r"Default\Secure Preferences",
            r#"{"extensions":{"settings":{"x":{"location":1}}}}"#,
        ),
    );
    spoiled(
        "passwords",
        &p(r"Default\Login Data", "SQLite https://example.test/login"),
    );
    spoiled("second-person", &p(r"Profile 1\Preferences", "{}"));
    spoiled("stray-file", &p(r"my notes\todo.txt", "x"));
    spoiled("saved-document", &p(r"Default\Cache\report.docx", "x"));
    spoiled("broken-prefs", &p(r"Default\Preferences", "{"));
    spoiled("half-profile", &|pc, n| {
        put(pc, &format!(r"{n}\Local State"), "{}")
    });
    spoiled("installer-and-note", &|pc, n| {
        installer(pc, n);
        put(pc, &format!(r"{n}\notes.txt"), "x");
    });
    spoiled("installer-and-backup", &|pc, n| {
        installer(pc, n);
        put(pc, &format!(r"{n}\backup\backup.zip"), "x");
    });
    spoiled("mostly-other", &|pc, n| {
        installer(pc, n);
        put(
            pc,
            &format!(r"{n}\Some.Package.57194430E6E8C308557A\big.zip"),
            &"z".repeat(60_000),
        );
    });
    spoiled("installer-and-repo", &|pc, n| {
        installer(pc, n);
        put(pc, &format!(r"{n}\.git\HEAD"), "x");
    });
    names
}

#[test]
fn only_proven_folders_in_temp_are_deleted() {
    let pc = Pc::new();
    let gone = disposable(&pc);
    let stay = not_disposable(&pc);
    let real = pc.root.join(r"Users\me\Documents\real");
    fs::create_dir_all(&real).unwrap();
    junction(&pc.env.temp.join("link-to-folder"), &real);
    age_tree(&pc.env.temp);

    let list = temp_preview(&pc.env.temp, &Ok(vec![]));
    for e in &list {
        assert_eq!(e.keep.is_none(), gone.contains(&e.name.as_str()), "{e:?}");
    }
    let out = pc.clean(&pc.env.temp, Method::EmptyCache);
    for name in &stay {
        assert!(pc.env.temp.join(name).exists(), "lost {name} {out:?}");
    }
    assert!(pc.env.temp.join("link-to-folder").exists(), "{out:?}");
    for name in gone {
        assert!(!pc.env.temp.join(name).exists(), "kept {name} {out:?}");
    }
}

#[test]
fn a_profile_used_over_several_days_is_kept() {
    let pc = Pc::new();
    profile(&pc, "profile");
    age_tree(&pc.env.temp);
    // Made a week ago, last used three days ago.
    set_times(&pc.env.temp.join("profile"), 24 * 7, 72, 72);
    let list = temp_preview(&pc.env.temp, &Ok(vec![]));
    assert!(
        list[0].keep.is_some_and(|k| k.contains("more than a day")),
        "{list:?}"
    );
}

#[test]
#[ignore = "measurement, run by hand"]
fn cost_of_the_last_check() {
    let pc = Pc::new();
    pc.file(r"proj\target\.rustc_info.json", 10);
    for i in 0..20_000 {
        pc.file(&format!(r"proj\target\d{}\f{i}", i / 500), 10);
    }
    let dir = pc.root.join(r"proj\target");
    let start = std::cell::Cell::new(None);
    let mark = |_: &Path| start.set(Some(std::time::Instant::now()));
    let taken = std::cell::Cell::new(None);
    let after = |_: &Path| taken.set(start.get().map(|s: std::time::Instant| s.elapsed()));
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let mut cleaner = Cleaner::new(&guard, &classifier, &launcher);
    cleaner.before_mark = Some(&mark);
    cleaner.after_set_aside = Some(&after);
    let all = std::time::Instant::now();
    let out = cleaner.one(&request(&dir, Method::DeleteFolder));
    println!(
        "last check {:?} of {:?} total, {} files removed",
        taken.get().unwrap(),
        all.elapsed(),
        out.removed_files
    );
}
