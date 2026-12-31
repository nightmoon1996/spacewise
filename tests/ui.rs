//! Drives the real window logic against a fake PC.
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use spacewise::app::App;

fn wait_for(h: &mut Harness<'_, App>, text: &str) {
    let start = Instant::now();
    loop {
        h.step();
        if h.query_by_label_contains(text).is_some() {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "never saw {text:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn scan_tick_review_confirm() {
    let pc = Pc::new();
    pc.file(r"work\app\Cargo.toml", 1);
    pc.file(r"work\app\target\.rustc_info.json", 10);
    pc.file(r"work\app\target\debug\a.bin", 12 * MB);
    let target = pc.root.join(r"work\app\target");
    let env = pc.env.clone();
    let root = pc.root.join("work");
    let mut h = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_eframe(move |cc| {
            let mut app = App::with(
                &cc.egui_ctx,
                env,
                vec![],
                false,
                Arc::new(FakeLauncher::default()),
            );
            app.start_scan(root);
            app
        });
    wait_for(&mut h, "Biggest items");
    // Nothing is preselected.
    assert!(h.query_by_label_contains("Nothing ticked").is_some());
    wait_for(&mut h, "Select target of app");
    h.get_by_label("Select target of app").click();
    h.run_steps(2);
    h.get_by_label_contains("Review and clean").click();
    h.run_steps(2);
    assert!(h.query_by_label_contains("deleted permanently").is_some());
    assert!(
        h.query_by_label_contains(&target.display().to_string())
            .is_some()
    );
    assert!(target.exists(), "nothing happens before confirming");
    h.get_by_label_contains("Yes, clean 1 item").click();
    wait_for(&mut h, "Done");
    assert!(!target.exists());
}

#[test]
fn a_crashed_cleanup_does_not_leave_the_screen_stuck() {
    let pc = Pc::new();
    let program = spacewise::programs::Program {
        name: "Boom".into(),
        publisher: String::new(),
        location: pc.root.join(r"work\Boom"),
        uninstall: r"C:\x\boom.exe".into(),
    };
    pc.file(r"work\Boom\app.bin", 60 * MB);
    let (env, root) = (pc.env.clone(), pc.root.join("work"));
    let mut h = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_eframe(move |cc| {
            let mut app = App::with(&cc.egui_ctx, env, vec![program], false, Arc::new(Panics));
            app.start_scan(root);
            app
        });
    wait_for(&mut h, "Biggest items");
    h.get_by_label("Boom").click();
    h.run_steps(2);
    h.get_by_label("Uninstall…").click();
    h.run_steps(2);
    // The confirmation names the program and the exact command.
    assert!(h.query_by_label_contains("Program: Boom").is_some());
    assert!(h.query_by_label_contains(r"C:\x\boom.exe").is_some());
    h.get_by_label("Start the uninstaller").click();
    wait_for(&mut h, "stopped unexpectedly");
}

#[test]
fn protected_content_cannot_be_ticked() {
    let pc = Pc::new();
    pc.file(r"work\vm\docker\disk.vhdx", 60 * MB);
    pc.file(r"work\vm\docker\notes.bin", 60 * MB);
    let (env, root) = (pc.env.clone(), pc.root.join("work"));
    let mut h = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_eframe(move |cc| {
            let mut app = App::with(
                &cc.egui_ctx,
                env,
                vec![],
                false,
                Arc::new(FakeLauncher::default()),
            );
            app.start_scan(root);
            app
        });
    wait_for(&mut h, "Biggest items");
    h.get_by_label("Folders").click();
    h.run_steps(2);
    h.get_by_label("vm").click();
    h.run_steps(2);
    wait_for(&mut h, "contains something protected");
    assert!(h.query_by_label("Tick for cleanup").is_none());
}

struct Panics;
impl spacewise::clean::Launcher for Panics {
    fn open(&self, _: &str, _: &str) -> Result<(), String> {
        panic!("deliberate test panic")
    }
}

#[test]
fn the_temp_confirmation_lists_entries_and_warns() {
    let pc = Pc::new();
    pc.file(r"Users\me\AppData\Local\Temp\old-junk\a.msi", 20 * MB);
    pc.file(r"Users\me\AppData\Local\Temp\report.docx", 10);
    age_tree(&pc.env.temp);
    let (env, root) = (pc.env.clone(), pc.root.join("Users"));
    let mut h = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_eframe(move |cc| {
            let mut app = App::with(
                &cc.egui_ctx,
                env,
                vec![],
                false,
                Arc::new(FakeLauncher::default()),
            );
            app.start_scan(root);
            app
        });
    wait_for(&mut h, "Select Your temporary files");
    h.get_by_label("Select Your temporary files").click();
    h.run_steps(2);
    h.get_by_label_contains("Review and clean").click();
    wait_for(&mut h, "report.docx");
    for text in [
        "will be permanently lost",
        "old-junk   (will be deleted)",
        "stays: a file of yours",
    ] {
        assert!(h.query_by_label_contains(text).is_some(), "{text}");
    }
    assert!(pc.env.temp.join("old-junk").exists());
}

fn temp_app(pc: &Pc, max_age: Option<Duration>) -> Harness<'static, App> {
    let (env, root) = (pc.env.clone(), pc.root.join("Users"));
    let mut h = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_eframe(move |cc| {
            let mut app = App::with(
                &cc.egui_ctx,
                env,
                vec![],
                false,
                Arc::new(FakeLauncher::default()),
            );
            if let Some(age) = max_age {
                app.list_max_age = age;
            }
            app.start_scan(root);
            app
        });
    wait_for(&mut h, "Select Your temporary files");
    h.get_by_label("Select Your temporary files").click();
    h.run_steps(2);
    h.get_by_label_contains("Review and clean").click();
    wait_for(&mut h, "will be deleted)");
    h
}

#[test]
fn an_old_temp_list_is_made_again() {
    let pc = Pc::new();
    pc.file(r"Users\me\AppData\Local\Temp\junk\a.msi", 20 * MB);
    age_tree(&pc.env.temp);
    let mut h = temp_app(&pc, Some(Duration::from_millis(1500)));
    assert!(h.query_by_label_contains("made again").is_none());
    std::thread::sleep(Duration::from_millis(1600));
    wait_for(&mut h, "made again");
    wait_for(&mut h, "junk   (will be deleted)");
    assert!(pc.env.temp.join("junk").exists());
}

#[test]
fn closing_during_a_cleanup_cancels_and_waits() {
    use eframe::egui::{ViewportCommand, ViewportEvent, ViewportId};
    let pc = Pc::new();
    pc.file(r"Users\me\AppData\Local\Temp\junk\a.msi", 20 * MB);
    for i in 0..3000 {
        pc.file(
            &format!(r"Users\me\AppData\Local\Temp\junk\d{}\f{i}.msi", i / 300),
            1,
        );
    }
    age_tree(&pc.env.temp);
    let mut h = temp_app(&pc, None);
    h.get_by_label_contains("Yes, clean").click();
    h.step();
    h.input_mut()
        .viewports
        .entry(ViewportId::ROOT)
        .or_default()
        .events
        .push(ViewportEvent::Close);
    h.step();
    let commands = |h: &Harness<'_, App>| {
        h.output()
            .viewport_output
            .get(&ViewportId::ROOT)
            .map(|v| v.commands.clone())
            .unwrap_or_default()
    };
    assert!(commands(&h).contains(&ViewportCommand::CancelClose));
    assert!(
        h.query_by_label_contains("finishing the current folder")
            .is_some()
    );
    h.input_mut()
        .viewports
        .entry(ViewportId::ROOT)
        .or_default()
        .events
        .clear();
    let start = Instant::now();
    loop {
        h.step();
        if commands(&h).contains(&ViewportCommand::Close) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(60), "never closed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn the_temp_confirmation_counts_only_what_will_go() {
    let pc = Pc::new();
    pc.file(r"Users\me\AppData\Local\Temp\junk\a.msi", 20 * MB);
    pc.file(r"Users\me\AppData\Local\Temp\mine\report.docx", 40 * MB);
    age_tree(&pc.env.temp);
    let mut h = temp_app(&pc, None);
    h.run_steps(2);
    assert!(
        h.query_by_label_contains("Up to 20.0 MB will be deleted permanently")
            .is_some()
    );
    // The whole folder's size must not be presented as what gets deleted.
    assert!(h.query_by_label_contains("60.0 MB").is_none());
}

#[test]
fn the_age_of_a_list_counts_from_when_it_is_ready() {
    let pc = Pc::new();
    for i in 0..4000 {
        pc.file(
            &format!(r"Users\me\AppData\Local\Temp\junk{}\f{i}.tmp", i / 4),
            1,
        );
    }
    pc.file(r"Users\me\AppData\Local\Temp\big.tmp", 20 * MB);
    age_tree(&pc.env.temp);
    let started = Instant::now();
    spacewise::clean::temp_preview(&pc.env.temp, &Ok(vec![]));
    // Shorter than the listing takes, so a timer started with the listing never settles.
    let limit = started.elapsed() / 2;
    let mut h = temp_app(&pc, Some(limit.max(Duration::from_millis(100))));
    h.step();
    assert!(h.query_by_label_contains("made again").is_none());
}

/// Fails slowly the first time, then works.
struct CrashesOnce(Arc<std::sync::atomic::AtomicBool>);
impl spacewise::clean::Launcher for CrashesOnce {
    fn open(&self, _: &str, _: &str) -> Result<(), String> {
        if !self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(500));
            panic!("deliberate test panic");
        }
        Ok(())
    }
}

#[test]
fn a_crash_forgets_that_closing_was_asked_for() {
    use eframe::egui::{ViewportCommand, ViewportEvent, ViewportId};
    let pc = Pc::new();
    let program = spacewise::programs::Program {
        name: "Boom".into(),
        publisher: String::new(),
        location: pc.root.join(r"work\Boom"),
        uninstall: r"C:\x\boom.exe".into(),
    };
    pc.file(r"work\Boom\app.bin", 60 * MB);
    let (env, root) = (pc.env.clone(), pc.root.join("work"));
    let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let inside = entered.clone();
    let mut h = Harness::builder()
        .with_size(eframe::egui::vec2(1180.0, 760.0))
        .build_eframe(move |cc| {
            let launcher = Arc::new(CrashesOnce(inside));
            let mut app = App::with(&cc.egui_ctx, env, vec![program], false, launcher);
            app.start_scan(root);
            app
        });
    let start_uninstall = |h: &mut Harness<'_, App>| {
        wait_for(h, "Biggest items");
        h.get_by_label("Boom").click();
        h.run_steps(2);
        h.get_by_label("Uninstall…").click();
        h.run_steps(2);
        h.get_by_label("Start the uninstaller").click();
        h.step();
    };
    start_uninstall(&mut h);
    // Ask to close only once the cleanup is really under way.
    while !entered.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let events = |h: &mut Harness<'_, App>, list: Vec<ViewportEvent>| {
        h.input_mut()
            .viewports
            .entry(ViewportId::ROOT)
            .or_default()
            .events = list;
    };
    events(&mut h, vec![ViewportEvent::Close]);
    h.step();
    events(&mut h, vec![]);
    wait_for(&mut h, "stopped unexpectedly");
    h.get_by_label("Scan again").click();
    h.run_steps(2);
    start_uninstall(&mut h);
    wait_for(&mut h, "Done");
    for _ in 0..3 {
        h.step();
        let closing = h
            .output()
            .viewport_output
            .get(&ViewportId::ROOT)
            .is_some_and(|v| v.commands.contains(&ViewportCommand::Close));
        assert!(!closing, "the window closed on its own");
    }
}
