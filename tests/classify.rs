use std::path::PathBuf;

use spacewise::env::{Env, key};
use spacewise::programs::{Program, split_command};
use spacewise::rules::{BIG_MEDIA, Classifier, Group, Method, RULES, Subject};
use spacewise::scan::{
    HAS_CACHEDIR_TAG, HAS_CARGO_TOML, HAS_LOCKFILE, HAS_PACKAGE_JSON, HAS_RUSTC_INFO,
};

fn env() -> Env {
    let home = PathBuf::from(r"C:\Users\me");
    Env {
        local: home.join(r"AppData\Local"),
        roaming: home.join(r"AppData\Roaming"),
        temp: home.join(r"AppData\Local\Temp"),
        windir: r"C:\Windows".into(),
        program_files: r"C:\Program Files".into(),
        program_files_x86: r"C:\Program Files (x86)".into(),
        program_data: r"C:\ProgramData".into(),
        system_drive: r"C:\".into(),
        downloads: home.join("Downloads"),
        home,
        ..Default::default()
    }
}

fn classifier() -> Classifier {
    Classifier::new(
        &env(),
        vec![
            Program {
                name: "Paint Thing".into(),
                publisher: "Acme".into(),
                location: r"D:\Apps\PaintThing".into(),
                uninstall: "x.exe".into(),
            },
            Program {
                name: "Sloppy installer".into(),
                publisher: String::new(),
                location: r"C:\Users\me".into(),
                uninstall: "x.exe".into(),
            },
        ],
    )
}

#[allow(clippy::too_many_arguments)]
fn id(path: &str, is_dir: bool, size: u64, markers: u8, parent_markers: u8) -> &'static str {
    classifier()
        .classify(&Subject {
            path: &key(path.as_ref()),
            is_dir,
            size,
            markers,
            parent_markers,
        })
        .map_or("unknown", |h| h.info.id)
}

fn dir(path: &str) -> &'static str {
    id(path, true, 1, 0, 0)
}
fn file(path: &str) -> &'static str {
    id(path, false, 1, 0, 0)
}

#[test]
fn caches_and_system_items_are_recognised() {
    for (path, want) in [
        (r"C:\Users\me\AppData\Local\Temp", "usertemp"),
        (r"C:\Windows\Temp", "wintemp"),
        (
            r"C:\Users\me\AppData\Local\Google\Chrome\User Data\Default\Cache",
            "chromecache",
        ),
        (
            r"C:\Users\me\AppData\Local\Microsoft\Edge\User Data\Profile 1\Code Cache",
            "edgecache",
        ),
        (
            r"C:\Users\me\AppData\Local\Mozilla\Firefox\Profiles\ab.default\cache2",
            "firefoxcache",
        ),
        (r"C:\Users\me\AppData\Local\npm-cache\_cacache", "npmcache"),
        (r"C:\Users\me\AppData\Local\pnpm\store", "pnpmstore"),
        (r"D:\.pnpm-store", "pnpmstore"),
        (r"C:\Users\me\AppData\Local\Yarn\Cache", "yarncache"),
        (r"C:\Users\me\AppData\Local\pip\Cache", "pipcache"),
        (r"C:\Users\me\.cargo\registry\cache", "cargocache"),
        (r"C:\Users\me\.gradle\caches", "gradlecache"),
        (r"C:\Users\me\.nuget\packages", "nugetpackages"),
        (r"C:\Users\me\AppData\Local\NVIDIA\DXCache", "shadercache"),
        (r"C:\Users\me\AppData\Local\CrashDumps", "crashdumps"),
        (r"C:\Windows\SoftwareDistribution\Download", "wudownload"),
        (r"C:\Windows.old", "windowsold"),
        (r"C:\Windows\WinSxS", "winsxs"),
        (r"C:\Windows\Installer", "wininstaller"),
        (r"C:\$Recycle.Bin", "recyclebin"),
        (r"C:\Windows\System32", "insidewindows"),
        (r"E:\SteamLibrary\steamapps\common\Some Game", "steamgame"),
        (r"D:\Apps\PaintThing", "program"),
        (r"D:\Apps\PaintThing\data", "insideprogram"),
        (r"C:\Program Files\Vendor", "programfiles"),
    ] {
        assert_eq!(dir(path), want, "{path}");
    }
    for (path, want) in [
        (r"C:\pagefile.sys", "pagefile"),
        (r"C:\hiberfil.sys", "hiberfil"),
        (
            r"C:\Users\me\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
            "vdisk",
        ),
        (
            r"C:\Users\me\AppData\Local\Packages\Distro\LocalState\ext4.vhdx",
            "vdisk",
        ),
        (r"C:\Users\me\Downloads\setup.exe", "download"),
    ] {
        assert_eq!(file(path), want, "{path}");
    }
    assert_eq!(
        id(r"D:\films\holiday.mkv", false, BIG_MEDIA, 0, 0),
        "bigmedia"
    );
    assert_eq!(
        id(r"D:\films\clip.mkv", false, BIG_MEDIA - 1, 0, 0),
        "unknown"
    );
}

#[test]
fn a_match_needs_evidence() {
    let target = r"D:\code\app\target";
    assert_eq!(dir(target), "unknown");
    assert_eq!(
        id(target, true, 1, 0, HAS_CARGO_TOML),
        "rusttarget-unproven"
    );
    assert_eq!(id(target, true, 1, HAS_RUSTC_INFO, 0), "rusttarget");
    assert_eq!(id(target, true, 1, HAS_CACHEDIR_TAG, 0), "rusttarget");

    let nm = r"D:\code\web\node_modules";
    assert_eq!(dir(nm), "unknown");
    assert_eq!(id(nm, true, 1, 0, HAS_PACKAGE_JSON), "nodemodules-nolock");
    assert_eq!(
        id(nm, true, 1, 0, HAS_PACKAGE_JSON | HAS_LOCKFILE),
        "nodemodules"
    );
    // Installed tools are not your projects.
    let tool = r"C:\Users\me\AppData\Roaming\npm\node_modules";
    assert_eq!(
        id(tool, true, 1, 0, HAS_PACKAGE_JSON | HAS_LOCKFILE),
        "unknown"
    );

    // A look-alike elsewhere is not the real thing.
    assert_eq!(dir(r"D:\stuff\Temp"), "unknown");
    assert_eq!(dir(r"D:\stuff\Cache"), "unknown");
    assert_eq!(file(r"D:\backup\notes.vhdx"), "unknown");
    // An install location as broad as your profile is ignored.
    assert_eq!(dir(r"C:\Users\me\stuff"), "unknown");
}

#[test]
fn rules_are_consistent() {
    let mut ids = std::collections::HashSet::new();
    for r in RULES {
        let i = &r.info;
        assert!(ids.insert(i.id), "duplicate {}", i.id);
        assert!(!i.what.is_empty() && !i.removal.is_empty(), "{}", i.id);
        if i.group == Group::DontTouch {
            assert!(
                matches!(i.method, Method::Nothing | Method::Open(_)),
                "{}",
                i.id
            );
        }
        // Permanent deletion is only ever offered for things marked safe (or rebuildable).
        if matches!(i.method, Method::EmptyCache | Method::DeleteFolder) {
            assert!(i.group == Group::Safe || i.id == "pnpmstore", "{}", i.id);
        }
    }
}

#[test]
fn uninstall_commands_are_split() {
    let s = |c: &str| split_command(c).unwrap();
    assert_eq!(
        s(r#""C:\Program Files\A B\un.exe" /x"#),
        (r"C:\Program Files\A B\un.exe".into(), "/x".into())
    );
    assert_eq!(
        s(r"C:\Apps\A B\Uninstall.exe /S").0,
        r"C:\Apps\A B\Uninstall.exe"
    );
    assert_eq!(
        s("MsiExec.exe /I{123}"),
        ("MsiExec.exe".into(), "/X{123}".into())
    );
    assert!(split_command("").is_none());
}
