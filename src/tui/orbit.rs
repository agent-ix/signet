// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Bounded presentation only; no terminal ownership, events, I/O or threads.
use ix_trace_rs::implements;
use ratatui::{layout::Rect, style::Color, Frame};

const MAX_COLUMNS: u16 = 40;
const MAX_ROWS: u16 = 24;
const DOTS: [[u8; 4]; 2] = [[1, 2, 4, 64], [8, 16, 32, 128]];

#[derive(Clone, Copy, Default)]
struct Cell {
    mask: u8,
    blue: u8,
    bright: u16,
    count: u8,
}
impl Cell {
    #[implements("FR-007-AC-8")]
    fn color(self) -> Color {
        let average = self.bright.checked_div(u16::from(self.count)).unwrap_or(0);
        if self.blue > self.count / 2 {
            Color::Indexed(match average {
                0..=95 => 60,
                96..=143 => 67,
                144..=199 => 75,
                _ => 117,
            })
        } else {
            let gray = u8::try_from(average).unwrap_or(u8::MAX);
            Color::Rgb(gray, gray, gray)
        }
    }
}
#[implements("FR-007-AC-8")]
fn brightness(light: f64, terrain: f64) -> u8 {
    match light + terrain.max(0.0) * 0.25 {
        x if x > 0.9 => 232,
        x if x > 0.7 => 192,
        x if x > 0.45 => 152,
        x if x > 0.25 => 112,
        _ => 80,
    }
}
/// Fixed integer raster bounds avoid float-to-index conversions. Subdots are
/// inverse-projected onto a unit sphere, then colored by the approved spiral.
#[implements("FR-007-AC-8")]
pub(super) fn draw(frame: &mut Frame<'_>, available: Rect, tick: usize, color: bool) {
    let width = available.width.min(MAX_COLUMNS);
    let height = available.height.min(MAX_ROWS);
    if width < 16 || height < 8 {
        return;
    }
    let area = Rect::new(
        available.x + (available.width - width) / 2,
        available.y + (available.height - height) / 2,
        width,
        height,
    );
    let mut cells = vec![Cell::default(); usize::from(width) * usize::from(height)];
    let Ok(phase) = u16::try_from(tick % 1200) else {
        return;
    };
    let time = f64::from(phase) / 10.0;
    let radius = (f64::from(width) * 0.78).min(f64::from(height) * 1.75);
    let yaw = (time * 0.12).sin() * 0.16;
    for py in 0..height * 4 {
        for px in 0..width * 2 {
            if (px + 2 * py) % 3 != 0 {
                continue;
            }
            let x = (f64::from(px) + 0.5 - f64::from(width)) / radius;
            let y = (f64::from(py) + 0.5 - f64::from(height) * 2.0) / radius;
            let squared = x * x + y * y;
            if squared >= 1.0 {
                continue;
            }
            let z = (1.0 - squared).sqrt();
            let point = [
                x * yaw.cos() + z * yaw.sin(),
                y,
                z * yaw.cos() - x * yaw.sin(),
            ];
            let dot = |axis: [f64; 3]| point[0] * axis[0] + point[1] * axis[1] + point[2] * axis[2];
            let theta = dot([-0.44, -0.53, 0.7256]).clamp(-1.0, 1.0).acos();
            let phi = dot([-0.2749, 0.8492, 0.4532]).atan2(dot([0.855, 0.0, 0.5186]));
            let spiral = (theta * 15.0 - phi * 0.9 - time * 0.32).sin();
            let light = (-point[0] * 0.4 - point[1] * 0.4 + point[2] * 0.82).clamp(0.0, 1.0);
            let blue = theta < 1.43;
            let intensity = if blue {
                if spiral < 0.36 && theta > 0.12 {
                    continue;
                }
                brightness(light, 0.8)
            } else if theta < 1.57 || (z < 0.26 && x < 0.15) {
                232
            } else {
                brightness(
                    light,
                    (phi * 5.0 + theta * 9.0).sin() + (phi * 9.0 - theta * 4.0).cos() * 0.55,
                )
            };
            let index = usize::from(py / 4) * usize::from(width) + usize::from(px / 2);
            if let Some(cell) = cells.get_mut(index) {
                cell.mask |= DOTS[usize::from(px % 2)][usize::from(py % 4)];
                cell.blue += u8::from(blue);
                cell.bright += u16::from(intensity);
                cell.count += 1;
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
                        cell.set_fg(dot.color());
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
    #[test]
    #[trace("FR-007-AC-8")]
    fn widget_bounds_huge_tiny_and_wrapping_ticks_without_color_effects() {
        assert!(std::mem::size_of::<Cell>() * 960 <= 7680);
        for size in [(0, 0), (1, 1), (15, 7), (40, 24), (180, 60)] {
            let mut terminal = Terminal::new(TestBackend::new(size.0, size.1)).unwrap();
            terminal
                .draw(|frame| draw(frame, frame.area(), usize::MAX, false))
                .unwrap();
            let buffer = terminal.backend().buffer();
            assert!(buffer
                .content()
                .iter()
                .all(|cell| cell.fg == Color::Reset && cell.bg == Color::Reset));
            let dots = buffer
                .content()
                .iter()
                .filter(|cell| {
                    cell.symbol()
                        .chars()
                        .any(|c| ('\u{2801}'..='\u{28ff}').contains(&c))
                })
                .count();
            assert!(dots <= 960);
            if size.0 >= 40 {
                assert!(dots > 50);
            }
        }
    }
}
