//! Read-only: time a scan and print totals. `cargo run --release --example scanbench -- C:\`
//! `--temp [prefix]` reports instead what emptying Temp would delete and keep, and how the
//! entries whose names start with the prefix came out.
//! Add `--programs` to list the folders treated as installed programs.

use std::collections::BTreeMap;
use std::path::Path;

use spacewise::clean::temp_preview;
use spacewise::{analyze, env::Env, programs, rules::Classifier, safety::Guard, scan};
use spacewise::{userwork, winfs};

/// Files by extension. Rare or odd extensions are lumped together, so no names come out.
fn tally(path: &Path, out: &mut BTreeMap<String, (u64, u64)>) {
    for e in winfs::list(path).unwrap_or_default() {
        if e.is_dir() {
            if !e.is_reparse() {
                tally(&path.join(&e.name), out);
            }
        } else {
            add_file(&e.name.to_string_lossy(), e.allocated, out);
        }
    }
}

fn add_file(name: &str, size: u64, out: &mut BTreeMap<String, (u64, u64)>) {
    let ext = match name.rsplit_once('.') {
        Some((_, e)) if e.len() <= 8 && e.bytes().all(|b| b.is_ascii_alphanumeric()) => {
            format!(".{}", e.to_lowercase())
        }
        _ => "(none or other)".into(),
    };
    let entry = out.entry(ext).or_default();
    entry.0 += 1;
    entry.1 += size;
}

/// Which proof let an entry go, going by its structure.
fn rule(path: &Path, name: &str, folder: bool) -> &'static str {
    let inside = winfs::list(path).unwrap_or_default();
    if !folder {
        "loose temporary, log or dump file"
    } else if userwork::is_unpack_folder(name, &inside) {
        "unpacked PyInstaller program"
    } else if path.join("Local State").is_file() {
        "browser profile left by a script"
    } else {
        let mut types = BTreeMap::new();
        tally(path, &mut types);
        if types.is_empty() {
            "nothing but empty folders"
        } else {
            "installer download"
        }
    }
}

/// What emptying the real Temp folder would do. Reads only, prints totals only.
fn temp_report(env: &Env) {
    const GIB: f64 = (1u64 << 30) as f64;
    let start = std::time::Instant::now();
    let list = temp_preview(&env.temp, &programs::pending_restart_paths());
    println!(
        "Temp listed in {:.1}s, {} entries",
        start.elapsed().as_secs_f64(),
        list.len()
    );
    let mut reasons = BTreeMap::<&str, (u64, u64, u64)>::new();
    let mut types = [BTreeMap::new(), BTreeMap::new()];
    let mut rules = BTreeMap::<&str, (u64, u64)>::new();
    let prefix = std::env::args().skip_while(|a| a != "--temp").nth(1);
    let mut matching = BTreeMap::<&str, u64>::new();
    for e in &list {
        let path = env.temp.join(&e.name);
        let folder = winfs::stat(&path).is_ok_and(|i| i.attributes & winfs::ATTR_DIRECTORY != 0);
        let r = reasons
            .entry(e.keep.unwrap_or("WILL BE DELETED"))
            .or_default();
        r.0 += u64::from(folder);
        r.1 += u64::from(!folder);
        r.2 += e.size;
        if e.keep.is_none() {
            let r = rules.entry(rule(&path, &e.name, folder)).or_default();
            r.0 += 1;
            r.1 += e.size;
        }
        if prefix.as_ref().is_some_and(|p| e.name.starts_with(p)) {
            *matching
                .entry(e.keep.unwrap_or("WILL BE DELETED"))
                .or_default() += 1;
        }
        let t = &mut types[usize::from(e.keep.is_some())];
        if folder {
            tally(&path, t);
        } else {
            add_file(&e.name, e.size, t);
        }
    }
    println!(
        "{:>8} {:>8} {:>10}  verdict or reason for staying",
        "folders", "files", "GiB"
    );
    for (reason, (folders, files, size)) in reasons {
        println!(
            "{folders:>8} {files:>8} {:>10.2}  {reason}",
            size as f64 / GIB
        );
    }
    println!("\ndeleted, by rule:");
    for (rule, (n, size)) in rules {
        println!("{n:>8} entries {:>8.2} GiB  {rule}", size as f64 / GIB);
    }
    if let Some(prefix) = prefix {
        println!("\nentries starting with {prefix}: {matching:?}");
    }
    for (label, t) in ["deleted", "kept"].iter().zip(types) {
        let total: (u64, u64) = t.values().fold((0, 0), |a, v| (a.0 + v.0, a.1 + v.1));
        println!(
            "\nfile types {label}: {} files, {:.2} GiB; largest:",
            total.0,
            total.1 as f64 / GIB
        );
        let mut rows: Vec<_> = t.into_iter().filter(|(_, v)| v.0 >= 3).collect();
        rows.sort_by_key(|(_, v)| std::cmp::Reverse(v.1));
        for (ext, (n, size)) in rows.into_iter().take(15) {
            println!("  {ext:<18} {n:>7} files {:>8.2} GiB", size as f64 / GIB);
        }
    }
}

fn main() {
    let _ = rayon::ThreadPoolBuilder::new()
        .stack_size(32 * 1024 * 1024)
        .build_global();
    if std::env::args().any(|a| a == "--temp") {
        return temp_report(&Env::detect());
    }
    let root = std::env::args().nth(1).unwrap_or_else(|| r"C:\".into());
    let start = std::time::Instant::now();
    let result = scan::scan(root.as_ref(), &scan::Progress::default()).expect("scan failed");
    let scanned = start.elapsed();
    let env = Env::detect();
    let classifier = Classifier::new(&env, programs::installed());
    let guard = Guard::new(&env, classifier.program_locations(), winfs::is_elevated());
    if std::env::args().any(|a| a == "--programs") {
        // Folders treated as installed programs, to spot any that are too broad.
        let mut folders: Vec<_> = classifier.program_locations().to_vec();
        folders.sort();
        folders.dedup();
        println!("{} program folders", folders.len());
        for f in folders {
            println!("  {f}");
        }
    }
    let limits = analyze::Limits::for_total(result.root.size);
    let items = analyze::biggest(&result, &classifier, &guard, limits);
    const GIB: f64 = (1u64 << 30) as f64;
    println!(
        "scan {:.1}s, analyse {:.1}s, {:.1} GiB on disk, {} files, {} unreadable folders, {} links skipped, {} items",
        scanned.as_secs_f64(),
        (start.elapsed() - scanned).as_secs_f64(),
        result.root.size as f64 / GIB,
        result.root.files,
        result.root.unreadable_total,
        result.root.links_total,
        items.len()
    );
    if let Some((free, total)) = winfs::free_and_total(&result.root_path) {
        println!("drive used: {:.1} GiB", (total - free) as f64 / GIB);
    }
    let mut by_rule = std::collections::BTreeMap::<&str, (usize, u64)>::new();
    for i in &items {
        let e = by_rule.entry(i.info.id).or_default();
        e.0 += 1;
        e.1 += i.size;
    }
    // Totals per rule only, so no personal file names are printed.
    for (id, (n, size)) in by_rule {
        println!("{id:<20} {n:>4} items {:>8.1} GiB", size as f64 / GIB);
    }
}
