mod common;

use std::fs;
use std::sync::atomic::Ordering;

use common::*;
use spacewise::analyze::{Limits, biggest};
use spacewise::scan::{Progress, scan};
use spacewise::snapshot::{self, Snapshot, diff};

#[test]
fn totals_hardlinks_and_junctions() {
    let pc = Pc::new();
    let one = pc.file(r"data\a\one.bin", 3 * MB);
    pc.file(r"data\a\b\two.bin", 2 * MB);
    pc.file(r"data\small.txt", 8192);
    fs::hard_link(&one, pc.root.join(r"data\a\b\one-again.bin")).unwrap();
    pc.file(r"outside\huge.bin", 9 * MB);
    junction(&pc.root.join(r"data\link"), &pc.root.join("outside"));
    junction(&pc.root.join(r"data\a\loop"), &pc.root.join("data"));

    let result = scan(&pc.root.join("data"), &Progress::default()).unwrap();
    let total = result.root.size;
    let expected = (5 * MB + 8192) as u64;
    assert!(total >= expected && total < expected + 64 * 1024, "{total}");
    assert_eq!(result.root.files, 4);
    assert_eq!(result.root.links_total, 2);
    assert_eq!(result.root.unreadable_total, 0);
}

#[test]
fn unreadable_folders_are_counted() {
    let pc = Pc::new();
    pc.file(r"data\locked\x.bin", MB);
    let locked = pc.root.join(r"data\locked");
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
    let result = scan(&pc.root.join("data"), &Progress::default());
    icacls(&["/remove:d", &user]);
    let result = result.unwrap();
    assert_eq!(result.root.unreadable_total, 1);
    assert!(result.root.dirs[0].unreadable);
}

#[test]
fn cancel_stops_the_scan() {
    let pc = Pc::new();
    pc.file(r"data\a\x.bin", MB);
    let progress = Progress::default();
    progress.cancel.store(true, Ordering::Relaxed);
    assert!(scan(&pc.root.join("data"), &progress).unwrap().cancelled);
}

#[test]
fn biggest_items_group_whole_things() {
    let pc = Pc::new();
    pc.file(r"work\app\Cargo.toml", 1);
    pc.file(r"work\app\target\.rustc_info.json", 10);
    pc.file(r"work\app\target\debug\a.bin", 8 * MB);
    pc.file(r"work\app\target\debug\b.bin", 8 * MB);
    pc.file(r"work\web\package.json", 1);
    pc.file(r"work\web\package-lock.json", 1);
    pc.file(r"work\web\node_modules\x\lib.js", 12 * MB);
    pc.file(r"work\mystery\blob.dat", 20 * MB);
    let (classifier, guard) = pc.parts();
    let result = scan(&pc.root.join("work"), &Progress::default()).unwrap();
    let items = biggest(
        &result,
        &classifier,
        &guard,
        Limits {
            unknown: 10 * MB as u64,
            known: 10 * MB as u64,
        },
    );
    let got: Vec<(&str, String)> = items
        .iter()
        .map(|i| {
            (
                i.info.id,
                i.path.strip_prefix(&pc.root).unwrap().display().to_string(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("unknown", r"work\mystery\blob.dat".to_string()),
            ("rusttarget", r"work\app\target".to_string()),
            ("nodemodules", r"work\web\node_modules".to_string()),
        ]
    );
}

#[test]
fn growth_between_snapshots() {
    let pc = Pc::new();
    pc.file(r"data\games\a.bin", 25 * MB);
    let data = pc.env.data_dir();
    let root = pc.root.join("data");
    let first = snapshot::take(&scan(&root, &Progress::default()).unwrap());
    assert!(snapshot::load(&data, &root).is_none());
    snapshot::save(&data, &first).unwrap();

    pc.file(r"data\games\b.bin", 30 * MB);
    let second = snapshot::take(&scan(&root, &Progress::default()).unwrap());
    let old = snapshot::load(&data, &root).unwrap();
    let growth = diff(&old, &second, MB as u64);
    assert_eq!(growth[0].path, "games");
    assert!(growth[0].delta() >= 30 * MB as u64);
    assert!(diff(&second, &second, 1).is_empty());
}

#[test]
fn growth_shows_the_deepest_explanation() {
    let snap = |e: &[(&str, u64)]| Snapshot {
        entries: e.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
        ..Default::default()
    };
    let old = snap(&[("a", 100), (r"a\b", 100)]);
    let new = snap(&[("a", 1100), (r"a\b", 1050), ("c", 500), ("shrunk", 0)]);
    let got: Vec<_> = diff(&old, &new, 10)
        .into_iter()
        .map(|g| (g.path, g.before))
        .collect();
    assert_eq!(
        got,
        [(r"a\b".to_string(), Some(100)), ("c".to_string(), None)]
    );
}
