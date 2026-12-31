#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use spacewise::app::{App, StartOptions};

fn main() -> eframe::Result {
    // Deep folder trees need more than the default worker stack.
    let _ = rayon::ThreadPoolBuilder::new()
        .stack_size(32 * 1024 * 1024)
        .build_global();
    let start = StartOptions::from_args(std::env::args().skip(1));
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Spacewise")
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([820.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Spacewise",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(&cc.egui_ctx, start)))),
    )
}
