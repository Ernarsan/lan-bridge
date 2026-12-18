use std::sync::Arc;

use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke};

// Warm-charcoal + desert-gold palette matching the Sirocco reference mockup.
pub const BG_WINDOW: Color32 = Color32::from_rgb(31, 28, 27);
pub const BG_RAIL: Color32 = Color32::from_rgb(26, 23, 22);
pub const BG_CARD: Color32 = Color32::from_rgb(23, 20, 19);
pub const BG_INPUT: Color32 = Color32::from_rgb(38, 34, 32);
pub const BG_INPUT_HOVER: Color32 = Color32::from_rgb(48, 43, 40);
pub const BG_PILL: Color32 = Color32::from_rgb(46, 41, 39);

pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(46, 41, 39);
pub const BORDER_INPUT: Color32 = Color32::from_rgb(60, 54, 51);

pub const ACCENT_GOLD: Color32 = Color32::from_rgb(242, 192, 99);
pub const ACCENT_GOLD_HOVER: Color32 = Color32::from_rgb(250, 206, 120);
pub const ACCENT_CREAM: Color32 = Color32::from_rgb(237, 224, 200);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(236, 231, 225);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(138, 130, 124);
pub const TEXT_VALUE: Color32 = Color32::from_rgb(206, 200, 194);
pub const TEXT_ON_GOLD: Color32 = Color32::from_rgb(26, 23, 22);

pub const TRACK_OFF: Color32 = Color32::from_rgb(54, 48, 46);
pub const CHECK_BG_ON: Color32 = Color32::from_rgb(240, 236, 230);

pub const SUCCESS: Color32 = Color32::from_rgb(122, 199, 138);
pub const DANGER: Color32 = Color32::from_rgb(224, 102, 102);

pub fn semibold_family() -> FontFamily {
    FontFamily::Name("semibold".into())
}

/// Loads crisp Windows Segoe UI fonts (supporting Cyrillic + Latin) into `ctx`.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    if let Ok(regular_bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts.font_data.insert(
            "segoe_regular".to_owned(),
            Arc::new(FontData::from_owned(regular_bytes)),
        );
        if let Some(list) = fonts.families.get_mut(&FontFamily::Proportional) {
            list.insert(0, "segoe_regular".to_owned());
        }
    }

    let semibold_bytes = std::fs::read(r"C:\Windows\Fonts\seguisb.ttf")
        .or_else(|_| std::fs::read(r"C:\Windows\Fonts\segoeuib.ttf"));
    if let Ok(sb_bytes) = semibold_bytes {
        fonts.font_data.insert(
            "segoe_semibold".to_owned(),
            Arc::new(FontData::from_owned(sb_bytes)),
        );
        fonts
            .families
            .insert(semibold_family(), vec!["segoe_semibold".to_owned()]);
    } else {
        let fallback = fonts
            .families
            .get(&FontFamily::Proportional)
            .cloned()
            .unwrap_or_default();
        fonts.families.insert(semibold_family(), fallback);
    }

    ctx.set_fonts(fonts);
}

/// Configures global `egui::Style` and `Visuals` to match the warm-dark Sirocco theme.
pub fn apply_theme(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.text_edit_width = 240.0;
    style.spacing.interact_size = egui::vec2(36.0, 26.0);
    style.spacing.scroll = egui::style::ScrollStyle {
        bar_width: 6.0,
        handle_min_length: 24.0,
        ..Default::default()
    };

    let mut v = egui::Visuals::dark();
    v.dark_mode = true;
    v.window_fill = BG_WINDOW;
    v.panel_fill = BG_WINDOW;
    v.faint_bg_color = BG_CARD;
    v.extreme_bg_color = BG_INPUT;
    v.code_bg_color = BG_INPUT;
    v.override_text_color = Some(TEXT_PRIMARY);
    v.window_corner_radius = CornerRadius::same(12);
    v.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    v.menu_corner_radius = CornerRadius::same(8);
    v.popup_shadow = egui::epaint::Shadow::NONE;
    v.window_shadow = egui::epaint::Shadow::NONE;

    v.selection.bg_fill = ACCENT_GOLD.linear_multiply(0.32);
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT_GOLD);

    v.widgets.noninteractive.bg_fill = BG_CARD;
    v.widgets.noninteractive.weak_bg_fill = BG_CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_SECONDARY);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    v.widgets.inactive.bg_fill = BG_INPUT;
    v.widgets.inactive.weak_bg_fill = BG_INPUT;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_INPUT);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_VALUE);
    v.widgets.inactive.corner_radius = CornerRadius::same(7);

    v.widgets.hovered.bg_fill = BG_INPUT_HOVER;
    v.widgets.hovered.weak_bg_fill = BG_INPUT_HOVER;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_GOLD);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    v.widgets.hovered.corner_radius = CornerRadius::same(7);

    v.widgets.active.bg_fill = BG_PILL;
    v.widgets.active.weak_bg_fill = BG_PILL;
    v.widgets.active.bg_stroke = Stroke::new(1.2_f32, ACCENT_GOLD);
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    v.widgets.active.corner_radius = CornerRadius::same(7);

    style.visuals = v;
    ctx.set_style(style);
}
