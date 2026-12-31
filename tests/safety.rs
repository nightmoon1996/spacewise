mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::*;
use spacewise::clean::{Cleaner, Status};
use spacewise::env::{Env, key};
use spacewise::rules::Method;
use spacewise::safety::{Guard, normalize, verify};

fn real_shape() -> Guard {
    let home = PathBuf::from(r"C:\Users\me");
    let env = Env {
        local: home.join(r"AppData\Local"),
        windir: r"C:\Windows".into(),
        program_files: r"C:\Program Files".into(),
        program_files_x86: r"C:\Program Files (x86)".into(),
        program_data: r"C:\ProgramData".into(),
        downloads: r"D:\MyDownloads".into(),
        known_folders: vec![r"D:\Data\Documents".into()],
        home,
        ..Default::default()
    };
    Guard::new(&env, &[r"d:\apps\paint".into()], false)
}

#[test]
fn protected_places_are_refused() {
    let g = real_shape();
    for p in [
        r"C:\",
        r"D:\",
        r"C:\Windows",
        r"C:\Windows\System32\drivers",
        r"C:\Program Files",
        r"C:\Program Files\Vendor\app",
        r"C:\Program Files (x86)",
        r"C:\ProgramData",
        r"C:\Users",
        r"C:\Users\me",
        r"C:\Users\someoneelse",
        r"C:\Users\me\Desktop",
        r"C:\Users\me\Documents",
        r"C:\Users\me\Downloads",
        r"C:\Users\me\Pictures",
        r"C:\Users\me\OneDrive",
        r"C:\Users\me\OneDrive\Documents",
        r"C:\Users\me\AppData",
        r"C:\Users\me\AppData\Local",
        r"C:\Users\me\AppData\Roaming",
        r"C:\Users\me\AppData\Roaming\Microsoft\Protect\key",
        r"C:\Users\me\.ssh",
        r"E:\Windows",
        r"E:\Program Files\x",
        r"C:\Windows.old",
        r"D:\MyDownloads",
        r"D:\Data",
        r"D:\Data\Documents",
        r"D:\Apps",
        r"D:\Apps\Paint",
        r"D:\Apps\Paint\bin",
    ] {
        assert!(
            g.check(&key(p.as_ref()), false).is_err(),
            "{p} should be refused"
        );
    }
    for p in [
        r"C:\Users\me\Downloads\old.iso",
        r"C:\Users\me\AppData\Local\Temp",
        r"D:\code\app\target",
        r"D:\Data\Documents\video.mp4",
        r"C:\ProgramData\SomeCache",
    ] {
        assert!(
            g.check(&key(p.as_ref()), false).is_ok(),
            "{p} should be allowed"
        );
    }
}

#[test]
fn path_spellings_are_normalised() {
    let n = |p: &str| normalize(p.as_ref()).map(|p| p.display().to_string());
    assert_eq!(n(r"\\?\C:\a\b").unwrap(), r"C:\a\b");
    assert_eq!(n(r"C:\a\.\b\..\c\").unwrap(), r"C:\a\c");
    assert_eq!(n("C:/a/b").unwrap(), r"C:\a\b");
    for bad in [
        r"C:\..",
        r"a\b",
        r"\\server\share\x",
        r"C:",
        r"C:\a.\b",
        r"C:\a \b",
        r"C:\a:stream",
    ] {
        assert!(n(bad).is_err(), "{bad}");
    }
    let g = real_shape();
    for p in [
        r"C:\Users\me\Downloads\x\..\..\Documents",
        r"\\?\c:\WINDOWS\temp\..\system32",
    ] {
        let normal = normalize(p.as_ref()).unwrap();
        assert!(g.check(&key(&normal), false).is_err(), "{p}");
    }
}

#[test]
fn dot_dot_and_case_cannot_reach_a_profile_folder() {
    let pc = Pc::new();
    let keep = pc.file(r"Users\me\Documents\thesis.docx", 10);
    pc.file(r"Users\me\AppData\Local\Temp\x.tmp", 10);
    let sneaky = pc.env.temp.join(r"..\..\..\DOCUMENTS");
    let out = pc.clean(&sneaky, Method::Recycle);
    assert_eq!(out.status, Status::Failed, "{}", out.note);
    let out = pc.clean(
        Path::new(&format!(r"\\?\{}", pc.env.home.display())),
        Method::Recycle,
    );
    assert_eq!(out.status, Status::Failed);
    assert!(keep.exists());
}

fn short_name(path: &Path) -> Option<PathBuf> {
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new("cmd")
        .raw_arg(format!(
            "/c for %I in (\"{}\") do @echo %~sI",
            path.display()
        ))
        .output()
        .ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    s.contains('~').then(|| PathBuf::from(s))
}

#[test]
fn short_8dot3_names_are_expanded_before_checking() {
    let pc = Pc::new();
    let folder = pc.env.program_data.clone();
    fs::create_dir_all(&folder).unwrap();
    pc.file(r"ProgramData\keep.txt", 5);
    let Some(short) = short_name(&folder) else {
        eprintln!("8.3 names are off on this volume; nothing to test");
        return;
    };
    assert_ne!(key(&short), key(&folder));
    assert_eq!(key(&verify(&short).unwrap().path), key(&folder));
    assert_eq!(pc.clean(&short, Method::Recycle).status, Status::Failed);
    assert!(folder.join("keep.txt").exists());
}

#[test]
fn a_folder_swapped_for_a_junction_after_the_scan_is_refused() {
    let pc = Pc::new();
    let precious = pc.file(r"precious\photo.jpg", 100);
    pc.file(r"proj\Cargo.toml", 1);
    pc.file(r"proj\target\a.bin", 100);
    pc.file(r"proj\target\.rustc_info.json", 10);
    let target = pc.root.join(r"proj\target");
    fs::remove_dir_all(&target).unwrap();
    junction(&target, &pc.root.join("precious"));
    for method in [Method::DeleteFolder, Method::Recycle] {
        let out = pc.clean(&target, method);
        assert_eq!(out.status, Status::Failed, "{}", out.note);
    }
    assert!(precious.exists());
}

#[test]
fn a_path_reached_through_a_junction_is_refused() {
    let pc = Pc::new();
    pc.file(r"real\proj\Cargo.toml", 1);
    let inner = pc.file(r"real\proj\target\a.bin", 100);
    junction(&pc.root.join("alias"), &pc.root.join("real"));
    let out = pc.clean(&pc.root.join(r"alias\proj\target"), Method::DeleteFolder);
    assert_eq!(out.status, Status::Failed, "{}", out.note);
    assert!(inner.exists());
}

#[test]
fn a_different_folder_at_the_same_path_is_refused() {
    let pc = Pc::new();
    pc.file(r"proj\Cargo.toml", 1);
    pc.file(r"proj\target\a.bin", 10);
    let target = pc.root.join(r"proj\target");
    let (classifier, guard) = pc.parts();
    let launcher = FakeLauncher::default();
    let mut r = request(&target, Method::DeleteFolder);
    r.id = spacewise::winfs::stat(&target).unwrap().id.wrapping_add(1);
    let out = Cleaner::new(&guard, &classifier, &launcher).one(&r);
    assert_eq!(out.status, Status::Failed);
    assert!(target.join("a.bin").exists());
}

#[test]
fn permanent_deletion_needs_the_evidence_again() {
    let pc = Pc::new();
    // Looks like Rust output by name only.
    let keep = pc.file(r"proj\target\important.dat", 10);
    let out = pc.clean(&pc.root.join(r"proj\target"), Method::DeleteFolder);
    assert_eq!(out.status, Status::Failed, "{}", out.note);
    let out = pc.clean(&pc.root.join("proj"), Method::EmptyCache);
    assert_eq!(out.status, Status::Failed);
    assert!(keep.exists());
}

#[test]
fn elevated_runs_delete_nothing() {
    let pc = Pc::new();
    let f = pc.file(r"Users\me\AppData\Local\Temp\a.tmp", 10);
    let (classifier, _) = pc.parts();
    let guard = Guard::new(&pc.env, &[], true);
    let launcher = FakeLauncher::default();
    let out = Cleaner::new(&guard, &classifier, &launcher)
        .one(&request(&pc.env.temp, Method::EmptyCache));
    assert_eq!(out.status, Status::Failed);
    assert!(f.exists());
}
