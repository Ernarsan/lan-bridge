use std::ops::RangeInclusive;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, FontId, Id, Painter, Pos2, Rect, Response, Sense, Shape,
    Stroke, StrokeKind, Ui, Vec2,
};

use super::theme::{
    semibold_family, ACCENT_CREAM, ACCENT_GOLD, ACCENT_GOLD_HOVER, BG_CARD, BG_INPUT,
    BG_INPUT_HOVER, BG_PILL, BORDER_INPUT, BORDER_SUBTLE, CHECK_BG_ON, TEXT_ON_GOLD, TEXT_PRIMARY,
    TEXT_SECONDARY, TEXT_VALUE, TRACK_OFF,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavIcon {
    Transfer,
    Listener,
    Devices,
    Security,
    Logs,
    Folder,
}

/// Paints the circular Sirocco-inspired emblem with a curved bridge ribbon cutout.
pub fn paint_brand_logo(painter: &Painter, center: Pos2, radius: f32, bg_color: Color32) {
    painter.circle_filled(center, radius, ACCENT_GOLD);
    // Upper highlight crescent for subtle warm depth.
    let highlight_rect = Rect::from_center_size(
        Pos2::new(center.x, center.y - radius * 0.25),
        Vec2::new(radius * 1.5, radius * 0.8),
    );
    painter.rect_filled(
        highlight_rect,
        CornerRadius::same((radius * 0.4) as u8),
        ACCENT_CREAM.linear_multiply(0.35),
    );
    // Re-clip to circle edge by stroking outside with bg_color, then paint wave ribbon cutout.
    painter.circle_stroke(center, radius + 1.0, Stroke::new(2.2_f32, bg_color));

    let wave: Vec<Pos2> = (-8..=8)
        .map(|i| {
            let t = i as f32 / 8.0;
            let x = center.x + t * (radius * 1.05);
            let y = center.y + (t * 2.2).sin() * (radius * 0.20) + radius * 0.06;
            Pos2::new(x, y)
        })
        .collect();
    painter.add(Shape::line(
        wave,
        Stroke::new((radius * 0.30).max(2.5), bg_color),
    ));
}

/// Paints crisp geometric vector icons for the left navigation rail.
pub fn paint_nav_icon(painter: &Painter, center: Pos2, size: f32, icon: NavIcon, color: Color32) {
    let r = size * 0.42;
    let stroke = Stroke::new(1.75_f32, color);
    match icon {
        NavIcon::Transfer => {
            // Upward & downward transfer arrows
            let x_l = center.x - r * 0.40;
            let x_r = center.x + r * 0.40;
            let y_t = center.y - r * 0.72;
            let y_b = center.y + r * 0.72;
            painter.line_segment([Pos2::new(x_l, y_b), Pos2::new(x_l, y_t)], stroke);
            painter.line_segment(
                [
                    Pos2::new(x_l - r * 0.32, y_t + r * 0.34),
                    Pos2::new(x_l, y_t),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(x_l + r * 0.32, y_t + r * 0.34),
                    Pos2::new(x_l, y_t),
                ],
                stroke,
            );

            painter.line_segment([Pos2::new(x_r, y_t), Pos2::new(x_r, y_b)], stroke);
            painter.line_segment(
                [
                    Pos2::new(x_r - r * 0.32, y_b - r * 0.34),
                    Pos2::new(x_r, y_b),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(x_r + r * 0.32, y_b - r * 0.34),
                    Pos2::new(x_r, y_b),
                ],
                stroke,
            );
        }
        NavIcon::Listener => {
            // Signal / broadcast arcs around center dot
            painter.circle_filled(Pos2::new(center.x, center.y + r * 0.45), 2.1, color);
            for scale in [0.55_f32, 0.95_f32] {
                let rad = r * scale;
                let pts: Vec<Pos2> = (-6..=6)
                    .map(|i| {
                        let a = -std::f32::consts::FRAC_PI_2 + (i as f32 / 6.0) * 0.95;
                        Pos2::new(
                            center.x + a.cos() * rad,
                            center.y + r * 0.45 + a.sin() * rad,
                        )
                    })
                    .collect();
                painter.add(Shape::line(pts, stroke));
            }
        }
        NavIcon::Devices => {
            // Desktop + smartphone outline
            let pc = Rect::from_min_max(
                Pos2::new(center.x - r * 0.92, center.y - r * 0.62),
                Pos2::new(center.x + r * 0.25, center.y + r * 0.35),
            );
            painter.rect_stroke(pc, CornerRadius::same(2), stroke, StrokeKind::Middle);
            painter.line_segment(
                [
                    Pos2::new(center.x - r * 0.55, center.y + r * 0.62),
                    Pos2::new(center.x - r * 0.10, center.y + r * 0.62),
                ],
                stroke,
            );
            let phone = Rect::from_min_max(
                Pos2::new(center.x + r * 0.40, center.y - r * 0.35),
                Pos2::new(center.x + r * 0.95, center.y + r * 0.72),
            );
            painter.rect_stroke(phone, CornerRadius::same(2), stroke, StrokeKind::Middle);
        }
        NavIcon::Security => {
            // Shield outline + keyhole dot
            let pts = vec![
                Pos2::new(center.x, center.y - r * 0.88),
                Pos2::new(center.x + r * 0.75, center.y - r * 0.52),
                Pos2::new(center.x + r * 0.65, center.y + r * 0.25),
                Pos2::new(center.x, center.y + r * 0.88),
                Pos2::new(center.x - r * 0.65, center.y + r * 0.25),
                Pos2::new(center.x - r * 0.75, center.y - r * 0.52),
                Pos2::new(center.x, center.y - r * 0.88),
            ];
            painter.add(Shape::line(pts, stroke));
            painter.circle_filled(center, 2.0, color);
        }
        NavIcon::Logs => {
            // Three horizontal log lines
            for (idx, w) in [0.85_f32, 0.65, 0.78].iter().enumerate() {
                let y = center.y + (idx as f32 - 1.0) * (r * 0.55);
                painter.line_segment(
                    [
                        Pos2::new(center.x - r * 0.75, y),
                        Pos2::new(center.x - r * 0.75 + r * 1.5 * *w, y),
                    ],
                    stroke,
                );
            }
        }
        NavIcon::Folder => {
            let body = Rect::from_min_max(
                Pos2::new(center.x - r * 0.85, center.y - r * 0.38),
                Pos2::new(center.x + r * 0.85, center.y + r * 0.68),
            );
            painter.rect_stroke(body, CornerRadius::same(2), stroke, StrokeKind::Middle);
            let tab = vec![
                Pos2::new(center.x - r * 0.85, center.y - r * 0.38),
                Pos2::new(center.x - r * 0.65, center.y - r * 0.68),
                Pos2::new(center.x - r * 0.05, center.y - r * 0.68),
                Pos2::new(center.x + r * 0.15, center.y - r * 0.38),
            ];
            painter.add(Shape::line(tab, stroke));
        }
    }
}

/// Renders a 40x40 rounded icon button in the left navigation rail.
pub fn rail_button(ui: &mut Ui, icon: NavIcon, active: bool, tooltip: &str) -> Response {
    let size = Vec2::splat(40.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if active {
            ACCENT_GOLD
        } else if response.hovered() {
            BG_INPUT_HOVER
        } else {
            Color32::TRANSPARENT
        };
        let fg = if active {
            TEXT_ON_GOLD
        } else if response.hovered() {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        };
        ui.painter().rect_filled(rect, CornerRadius::same(9), bg);
        paint_nav_icon(ui.painter(), rect.center(), 20.0, icon, fg);
    }
    response.on_hover_text(tooltip)
}

/// Renders a dark inset Bento section card with title, subtitle, optional header toggle, and body.
pub fn section_card<F>(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    mut toggle: Option<&mut bool>,
    add_body: F,
) where
    F: FnOnce(&mut Ui),
{
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(
                        egui::RichText::new(title)
                            .family(semibold_family())
                            .size(14.5)
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        egui::RichText::new(subtitle)
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                });

                if let Some(ref mut on) = toggle {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        gold_toggle(ui, on);
                    });
                }
            });

            ui.add_space(8.0);
            let sep_rect = ui.allocate_space(Vec2::new(ui.available_width(), 1.0)).1;
            ui.painter().rect_filled(sep_rect, 0, BORDER_SUBTLE);
            ui.add_space(10.0);

            add_body(ui);
        });
}

/// Smooth animated warm-gold pill toggle switch (`38x20`).
pub fn gold_toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let desired_size = Vec2::new(38.0, 20.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool(response.id, *on);
        let radius = rect.height() * 0.5;
        let track_color = Color32::from_rgb(
            egui::lerp(TRACK_OFF.r() as f32..=ACCENT_GOLD.r() as f32, how_on) as u8,
            egui::lerp(TRACK_OFF.g() as f32..=ACCENT_GOLD.g() as f32, how_on) as u8,
            egui::lerp(TRACK_OFF.b() as f32..=ACCENT_GOLD.b() as f32, how_on) as u8,
        );
        ui.painter().rect_filled(rect, radius, track_color);

        let knob_r = radius - 3.0;
        let knob_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let knob_color = if *on {
            Color32::from_rgb(252, 250, 246)
        } else {
            TEXT_SECONDARY
        };
        ui.painter()
            .circle_filled(Pos2::new(knob_x, rect.center().y), knob_r, knob_color);
    }
    response
}

/// Sirocco-style thin horizontal slider with label left, value readout right, gold left track,
/// and circular white-ringed handle.
pub fn gold_slider(
    ui: &mut Ui,
    id_salt: &str,
    label: &str,
    value_text: &str,
    val: &mut f32,
    range: RangeInclusive<f32>,
) -> Response {
    let min = *range.start();
    let max = *range.end();
    *val = val.clamp(min, max);

    let mut changed = false;
    let resp = ui
        .vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(label).size(12.5).color(TEXT_PRIMARY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(value_text).size(12.0).color(TEXT_VALUE));
                });
            });

            let width = ui.available_width().max(60.0);
            let (rect, mut slider_resp) =
                ui.allocate_exact_size(Vec2::new(width, 18.0), Sense::click_and_drag());
            slider_resp = slider_resp.on_hover_cursor(egui::CursorIcon::PointingHand);

            let pad = 6.0;
            let track_left = rect.left() + pad;
            let track_right = rect.right() - pad;
            let track_w = (track_right - track_left).max(1.0);

            if slider_resp.dragged() || slider_resp.clicked() {
                if let Some(pos) = slider_resp.interact_pointer_pos() {
                    let t = ((pos.x - track_left) / track_w).clamp(0.0, 1.0);
                    let next = min + t * (max - min);
                    if (next - *val).abs() > f32::EPSILON {
                        *val = next;
                        changed = true;
                        slider_resp.mark_changed();
                    }
                }
            }

            if ui.is_rect_visible(rect) {
                let t = if (max - min).abs() < f32::EPSILON {
                    0.0
                } else {
                    ((*val - min) / (max - min)).clamp(0.0, 1.0)
                };
                let handle_x = track_left + t * track_w;
                let cy = rect.center().y;

                let full_track = Rect::from_min_max(
                    Pos2::new(track_left, cy - 1.5),
                    Pos2::new(track_right, cy + 1.5),
                );
                ui.painter().rect_filled(full_track, 1.5, TRACK_OFF);

                let active_track = Rect::from_min_max(
                    Pos2::new(track_left, cy - 1.5),
                    Pos2::new(handle_x, cy + 1.5),
                );
                ui.painter().rect_filled(active_track, 1.5, ACCENT_GOLD);

                let center = Pos2::new(handle_x, cy);
                let ring_color = if slider_resp.hovered() || slider_resp.dragged() {
                    Color32::WHITE
                } else {
                    CHECK_BG_ON
                };
                ui.painter().circle_filled(center, 5.5, ring_color);
                ui.painter().circle_filled(center, 2.5, BG_CARD);
            }

            let _ = Id::new(id_salt);
            slider_resp
        })
        .inner;

    let mut out = resp;
    if changed {
        out.mark_changed();
    }
    out
}

/// Sirocco-style `17x17` rounded checkbox with bright cream fill + dark checkmark when active.
pub fn sirocco_checkbox(ui: &mut Ui, label: &str, checked: &mut bool) -> Response {
    let row_h = 22.0;
    let width = ui.available_width().max(80.0);
    let (rect, mut response) =
        ui.allocate_exact_size(Vec2::new(width, row_h), Sense::click());
    if response.clicked() {
        *checked = !*checked;
        response.mark_changed();
    }

    if ui.is_rect_visible(rect) {
        let box_rect = Rect::from_center_size(
            Pos2::new(rect.left() + 9.0, rect.center().y),
            Vec2::splat(17.0),
        );
        if *checked {
            ui.painter()
                .rect_filled(box_rect, CornerRadius::same(4), CHECK_BG_ON);
            let p1 = Pos2::new(box_rect.left() + 4.2, box_rect.center().y + 0.5);
            let p2 = Pos2::new(box_rect.left() + 7.4, box_rect.bottom() - 4.5);
            let p3 = Pos2::new(box_rect.right() - 4.0, box_rect.top() + 4.5);
            let check_stroke = Stroke::new(1.9_f32, TEXT_ON_GOLD);
            ui.painter().line_segment([p1, p2], check_stroke);
            ui.painter().line_segment([p2, p3], check_stroke);
        } else {
            let stroke_col = if response.hovered() {
                ACCENT_GOLD
            } else {
                BORDER_INPUT
            };
            ui.painter()
                .rect_filled(box_rect, CornerRadius::same(4), BG_INPUT);
            ui.painter().rect_stroke(
                box_rect,
                CornerRadius::same(4),
                Stroke::new(1.0_f32, stroke_col),
                StrokeKind::Inside,
            );
        }

        let text_color = if *checked || response.hovered() {
            TEXT_PRIMARY
        } else {
            TEXT_SECONDARY
        };
        ui.painter().text(
            Pos2::new(box_rect.right() + 10.0, rect.center().y),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(12.5),
            text_color,
        );
    }
    response
}

/// Primary gold or secondary charcoal pill button matching Sirocco controls.
pub fn sirocco_button(ui: &mut Ui, label: &str, primary: bool) -> Response {
    let btn = if primary {
        egui::Button::new(
            egui::RichText::new(label)
                .family(semibold_family())
                .size(12.5)
                .color(TEXT_ON_GOLD),
        )
        .fill(ACCENT_GOLD)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(7))
        .min_size(Vec2::new(0.0, 28.0))
    } else {
        egui::Button::new(
            egui::RichText::new(label)
                .size(12.0)
                .color(TEXT_VALUE),
        )
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
        .corner_radius(CornerRadius::same(7))
        .min_size(Vec2::new(0.0, 28.0))
    };

    let resp = ui.add(btn);
    if primary && resp.hovered() {
        ui.painter()
            .rect_filled(resp.rect, CornerRadius::same(7), ACCENT_GOLD_HOVER.linear_multiply(0.18));
    }
    resp
}

/// Compact rounded badge pill for status, RTT, or key fingerprint.
pub fn badge_pill(ui: &mut Ui, text: &str, accent: bool) {
    let (fill, stroke, txt_color) = if accent {
        (
            ACCENT_GOLD.linear_multiply(0.18),
            Stroke::new(1.0_f32, ACCENT_GOLD.linear_multiply(0.55)),
            ACCENT_GOLD,
        )
    } else {
        (BG_PILL, Stroke::new(1.0_f32, BORDER_INPUT), TEXT_VALUE)
    };
    egui::Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).size(11.5).color(txt_color));
        });
}

/// Top-right Sirocco search box with magnifying glass icon and `[Ctrl F]` keycap badge.
pub fn search_box(ui: &mut Ui, query: &mut String, focus_requested: bool) {
    egui::Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                // Painted magnifying glass icon
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                let c = Pos2::new(icon_rect.left() + 6.0, icon_rect.top() + 6.0);
                let s = Stroke::new(1.4_f32, TEXT_SECONDARY);
                ui.painter().circle_stroke(c, 4.2, s);
                ui.painter().line_segment(
                    [
                        Pos2::new(c.x + 3.0, c.y + 3.0),
                        Pos2::new(icon_rect.right() - 1.5, icon_rect.bottom() - 1.5),
                    ],
                    s,
                );

                let edit = egui::TextEdit::singleline(query)
                    .hint_text(
                        egui::RichText::new("Поиск функций...")
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    )
                    .frame(false)
                    .desired_width(145.0)
                    .font(FontId::proportional(12.0));
                let edit_resp = ui.add(edit);
                if focus_requested {
                    edit_resp.request_focus();
                }

                egui::Frame::new()
                    .fill(BG_PILL)
                    .stroke(Stroke::new(1.0_f32, BORDER_INPUT))
                    .corner_radius(CornerRadius::same(4))
                    .inner_margin(egui::Margin::symmetric(5, 1))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new("Ctrl F")
                                .size(10.0)
                                .color(TEXT_SECONDARY),
                        );
                    });
            });
        });
}

/// Renders a scannable QR code directly inside the UI using `qrcode`.
pub fn paint_qr_code(ui: &mut Ui, data: &str, max_size: f32) {
    let Ok(code) = qrcode::QrCode::new(data.as_bytes()) else {
        ui.label("Ошибка генерации QR");
        return;
    };
    let width = code.width();
    let quiet = 2usize;
    let total_modules = width + quiet * 2;
    let side = (max_size / total_modules as f32).floor().max(2.0) * total_modules as f32;
    let cell = side / total_modules as f32;

    let (rect, _) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }

    ui.painter()
        .rect_filled(rect, CornerRadius::same(10), ACCENT_CREAM);

    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == qrcode::Color::Dark {
                let min = Pos2::new(
                    rect.left() + (x + quiet) as f32 * cell,
                    rect.top() + (y + quiet) as f32 * cell,
                );
                let mod_rect = Rect::from_min_size(min, Vec2::splat(cell + 0.25));
                ui.painter().rect_filled(mod_rect, 0.0, BG_CARD);
            }
        }
    }
}
