//! Look: calm ink-and-paper surfaces, one accent, and a shape plus a word for each group.

use eframe::egui::{self, Color32, FontFamily, FontId, Stroke, TextStyle, Theme};

use crate::rules::Group;

pub fn group_colour(group: Group, dark: bool) -> Color32 {
    match (group, dark) {
        (Group::Safe, true) => Color32::from_rgb(92, 196, 170),
        (Group::Safe, false) => Color32::from_rgb(20, 122, 104),
        (Group::YourCall, true) => Color32::from_rgb(232, 180, 90),
        (Group::YourCall, false) => Color32::from_rgb(158, 100, 12),
        (Group::DontTouch, true) => Color32::from_rgb(216, 128, 150),
        (Group::DontTouch, false) => Color32::from_rgb(150, 58, 82),
    }
}

/// Circle = safe, triangle = your call, square = don't touch.
pub fn group_mark(ui: &mut egui::Ui, group: Group) {
    let colour = group_colour(group, ui.visuals().dark_mode);
    let (rect, response) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    let c = rect.center();
    let p = ui.painter();
    match group {
        Group::Safe => {
            p.circle_filled(c, 5.5, colour);
        }
        Group::YourCall => {
            p.add(egui::Shape::convex_polygon(
                vec![
                    c + egui::vec2(0.0, -6.0),
                    c + egui::vec2(6.0, 5.0),
                    c + egui::vec2(-6.0, 5.0),
                ],
                colour,
                Stroke::NONE,
            ));
        }
        Group::DontTouch => {
            p.rect_filled(rect.shrink(1.0), 1.0, colour);
        }
    }
    response.on_hover_text(group.label());
}

pub fn bar(ui: &mut egui::Ui, width: f32, fraction: f32, colour: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 8.0), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
    if fraction > 0.0 {
        let mut fill = rect;
        fill.set_width((rect.width() * fraction.min(1.0)).max(3.0));
        p.rect_filled(fill, 4.0, colour);
    }
}

pub fn accent(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(130, 170, 232)
    } else {
        Color32::from_rgb(40, 82, 150)
    }
}

fn fonts(ctx: &egui::Context) {
    // Segoe UI ships with Windows; egui's built-in font is the fallback.
    let windir = std::env::var("windir").unwrap_or_else(|_| r"C:\Windows".into());
    let mut fonts = egui::FontDefinitions::default();
    for (name, file, family) in [
        ("segoe", "segoeui.ttf", FontFamily::Proportional),
        (
            "segoe-semi",
            "seguisb.ttf",
            FontFamily::Name("strong".into()),
        ),
    ] {
        let mut chain = fonts.families[&FontFamily::Proportional].clone();
        if let Ok(data) = std::fs::read(format!(r"{windir}\Fonts\{file}")) {
            fonts
                .font_data
                .insert(name.into(), egui::FontData::from_owned(data).into());
            chain.insert(0, name.into());
        }
        fonts.families.insert(family, chain);
    }
    ctx.set_fonts(fonts);
}

pub fn strong(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("strong".into()))
}

pub fn apply(ctx: &egui::Context) {
    fonts(ctx);
    for theme in [Theme::Dark, Theme::Light] {
        let dark = theme == Theme::Dark;
        let mut v = if dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        let rgb = Color32::from_rgb;
        (
            v.panel_fill,
            v.extreme_bg_color,
            v.faint_bg_color,
            v.window_fill,
        ) = if dark {
            (
                rgb(22, 27, 34),
                rgb(12, 15, 20),
                rgb(30, 37, 47),
                rgb(28, 34, 43),
            )
        } else {
            (
                rgb(246, 244, 239),
                rgb(226, 222, 212),
                rgb(236, 233, 225),
                rgb(253, 252, 249),
            )
        };
        v.override_text_color = Some(if dark {
            rgb(222, 227, 234)
        } else {
            rgb(32, 38, 48)
        });
        v.weak_text_color = Some(if dark {
            rgb(148, 158, 172)
        } else {
            rgb(92, 98, 108)
        });
        v.selection.bg_fill = accent(dark).gamma_multiply(0.35);
        v.selection.stroke = Stroke::new(1.0, accent(dark));
        v.hyperlink_color = accent(dark);
        // Outlines, so an empty tick box is easy to see in both looks.
        let outline = if dark {
            rgb(128, 140, 156)
        } else {
            rgb(112, 112, 108)
        };
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, outline);
        ctx.set_visuals_of(theme, v);
    }
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(10.0, 8.0);
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 28.0;
        s.text_styles = [
            (TextStyle::Small, FontId::proportional(12.5)),
            (TextStyle::Body, FontId::proportional(14.5)),
            (TextStyle::Button, FontId::proportional(14.5)),
            (TextStyle::Heading, strong(21.0)),
            (TextStyle::Monospace, FontId::monospace(13.0)),
        ]
        .into();
    });
}
