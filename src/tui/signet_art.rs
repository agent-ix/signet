// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Fixed source-image geometry; presentation only, without terminal ownership.
use super::signet_asset::{Crop, Point, MAX_POINTS, PALETTE, SOURCE_HEIGHT, SOURCE_WIDTH};
use ix_trace_rs::implements;
use ratatui::{layout::Rect, style::Color, Frame};

mod data {
    use super::{Crop, Point};
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/assets/signet/points.rs"
    ));
}
const MAX_COLUMNS: u16 = 56;
const MAX_ROWS: u16 = 28;
const DOTS: [[u8; 4]; 2] = [[1, 2, 4, 64], [8, 16, 32, 128]];

#[derive(Clone, Copy, Default)]
struct Cell {
    mask: u8,
    count: u8,
    red: u16,
    green: u16,
    blue: u16,
}
impl Cell {
    #[implements("FR-007-AC-8")]
    fn color(self, tick: usize) -> Color {
        let lift = match tick % 12 {
            3..=5 | 9..=11 => 2,
            6..=8 => 4,
            _ => 0,
        };
        let channel = |sum: u16| {
            u8::try_from(sum.checked_div(u16::from(self.count)).unwrap_or(0))
                .unwrap_or(u8::MAX)
                .saturating_add(lift)
        };
        Color::Rgb(channel(self.red), channel(self.green), channel(self.blue))
    }
}

/// Draw the unchanged face, opening and band with integer aspect-preserving fit.
#[implements("FR-007-AC-8")]
pub(super) fn draw(frame: &mut Frame<'_>, available: Rect, tick: usize, color: bool) {
    let width = available.width.min(MAX_COLUMNS);
    let height = available.height.min(MAX_ROWS);
    if width < 38 || height < 20 {
        return;
    }
    let area = Rect::new(
        available.x + (available.width - width) / 2,
        available.y + (available.height - height) / 2,
        width,
        height,
    );
    let crop = data::CROP;
    if crop.width < 2 || crop.height < 2 {
        return;
    }
    let (max_w, max_h) = (u32::from(width) * 2, u32::from(height) * 4);
    let (dot_w, dot_h) = if max_w * u32::from(crop.height) <= max_h * u32::from(crop.width) {
        (
            max_w,
            max_w * u32::from(crop.height) / u32::from(crop.width),
        )
    } else {
        (
            max_h * u32::from(crop.width) / u32::from(crop.height),
            max_h,
        )
    };
    let mut cells = vec![Cell::default(); usize::from(width) * usize::from(height)];
    for point in data::POINTS.iter().take(MAX_POINTS) {
        if point.x >= SOURCE_WIDTH || point.y >= SOURCE_HEIGHT {
            continue;
        }
        let (Some(x), Some(y)) = (
            point.x.checked_sub(crop.left),
            point.y.checked_sub(crop.top),
        ) else {
            continue;
        };
        if x >= crop.width || y >= crop.height {
            continue;
        }
        let px = u32::from(x) * dot_w.saturating_sub(1) / u32::from(crop.width - 1)
            + (max_w - dot_w) / 2;
        let py = u32::from(y) * dot_h.saturating_sub(1) / u32::from(crop.height - 1)
            + (max_h - dot_h) / 2;
        let (Ok(px), Ok(py)) = (u16::try_from(px), u16::try_from(py)) else {
            continue;
        };
        let Some(rgb) = PALETTE.get(usize::from(point.palette)) else {
            continue;
        };
        let index = usize::from(py / 4) * usize::from(width) + usize::from(px / 2);
        if let Some(cell) = cells.get_mut(index) {
            let bit = DOTS[usize::from(px % 2)][usize::from(py % 4)];
            if cell.mask & bit == 0 {
                cell.mask |= bit;
                cell.count += 1;
                cell.red += u16::from(rgb[0]);
                cell.green += u16::from(rgb[1]);
                cell.blue += u16::from(rgb[2]);
            }
        }
    }
    for y in 0..height {
        for x in 0..width {
            let index = usize::from(y) * usize::from(width) + usize::from(x);
            if let Some(dot) = cells.get(index).filter(|dot| dot.mask != 0) {
                if let Some(cell) = frame.buffer_mut().cell_mut((area.x + x, area.y + y)) {
                    cell.set_char(char::from_u32(0x2800 + u32::from(dot.mask)).unwrap_or('·'));
                    if color {
                        cell.set_fg(dot.color(tick));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;
    use ratatui::{backend::TestBackend, Terminal};
    use sha2::{Digest, Sha256};

    #[test]
    #[trace("FR-007-AC-8")]
    fn supplied_image_hash_and_hand_identified_face_band_opening_are_preserved() {
        assert_eq!(
            format!(
                "{:x}",
                Sha256::digest(include_bytes!("../../assets/signet/reference.png"))
            ),
            "7372621acfd0e6f978ea5863074bd4f3cf9e296e4708e89de1e9f0bb6768da4f"
        );
        assert!(data::POINTS.len() <= MAX_POINTS);
        assert!(data::POINTS.iter().all(|p| p.x >= data::CROP.left
            && p.x < data::CROP.left + data::CROP.width
            && p.y >= data::CROP.top
            && p.y < data::CROP.top + data::CROP.height
            && usize::from(p.palette) < PALETTE.len()));
        // Regions selected from the supplied reference, not from renderer output:
        // blue central engraving; bright lower band; empty band opening.
        let in_region = |p: &&Point, left, top, right, bottom| {
            p.x >= left && p.x < right && p.y >= top && p.y < bottom
        };
        let blue_center = data::POINTS
            .iter()
            .filter(|p| in_region(p, 230, 125, 300, 190) && p.palette >= 9)
            .count();
        let lower_band = data::POINTS
            .iter()
            .filter(|p| in_region(p, 300, 400, 490, 530) && p.palette < 9)
            .count();
        let opening = data::POINTS
            .iter()
            .filter(|p| in_region(p, 230, 320, 335, 370))
            .count();
        assert!(
            blue_center >= 15,
            "central engraved dot cluster missing: {blue_center}"
        );
        assert!(
            lower_band >= 30,
            "metal band below the face missing: {lower_band}"
        );
        // The supplied opening contains a few faint gray dots; it is sparse,
        // not an invented solid-black cutout or a filled spherical surface.
        assert!(opening <= 10, "dark ring opening filled: {opening}");
        assert!(!data::POINTS.iter().any(|p| p.x >= 230
            && p.x < 335
            && p.y >= 320
            && p.y < 370
            && p.palette >= 9));
        let mut terminal = Terminal::new(TestBackend::new(56, 28)).unwrap();
        terminal
            .draw(|frame| draw(frame, frame.area(), 0, true))
            .unwrap();
        let buffer = terminal.backend().buffer();
        let mask = buffer
            .content()
            .chunks(56)
            .map(|row| {
                row.iter()
                    .map(|c| c.symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_owned()
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        assert_eq!(
            mask,
            include_str!("../../assets/signet/mask-56x28.txt"),
            "visually reviewed face/band mask changed"
        );
        let blue_face = (0..16)
            .flat_map(|y| (3..42).map(move |x| (x, y)))
            .filter(|pos| matches!(buffer[*pos].fg,Color::Rgb(r,_,b) if b.saturating_sub(r)>30))
            .count();
        let gray_band = (18..28)
            .flat_map(|y| (15..50).map(move |x| (x, y)))
            .filter(|pos| matches!(buffer[*pos].fg,Color::Rgb(r,g,b) if r==g && g==b && r>=96))
            .count();
        assert!(
            blue_face >= 40,
            "blue engraved face lost its source color: {blue_face}"
        );
        assert!(
            gray_band >= 30,
            "lower metal band lost its gray/white source tones: {gray_band}"
        );
        if let Some(directory) = std::env::var_os("SIGNET_TUI_PREVIEW_DIR") {
            std::fs::create_dir_all(&directory).unwrap();
            std::fs::write(
                std::path::Path::new(&directory).join("signet-mask-56x28.txt"),
                mask,
            )
            .unwrap();
        }
    }

    #[test]
    #[trace("FR-007-AC-8")]
    fn shimmer_never_moves_the_mask_and_small_areas_hide_instead_of_distorting() {
        assert_eq!(std::mem::size_of::<Cell>(), 8);
        for (w, h) in [(0, 0), (1, 1), (37, 19), (38, 20), (56, 28), (180, 60)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            terminal
                .draw(|frame| draw(frame, frame.area(), 0, true))
                .unwrap();
            let first = terminal.backend().buffer().clone();
            terminal
                .draw(|frame| draw(frame, frame.area(), 6, true))
                .unwrap();
            let later = terminal.backend().buffer();
            assert_eq!(
                first
                    .content()
                    .iter()
                    .map(|c| c.symbol())
                    .collect::<String>(),
                later
                    .content()
                    .iter()
                    .map(|c| c.symbol())
                    .collect::<String>()
            );
            let dots = first.content().iter().filter(|c| c.symbol() != " ").count();
            assert!(dots <= 1568);
            if w >= 38 && h >= 20 {
                assert!(dots > 150);
                assert_ne!(&first, later);
            } else {
                assert_eq!(dots, 0);
            }
            terminal
                .draw(|frame| draw(frame, frame.area(), usize::MAX, false))
                .unwrap();
            assert!(terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .all(|c| c.fg == Color::Reset && c.bg == Color::Reset));
        }
    }
}
