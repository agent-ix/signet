// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Orthographic projection of the bezel, dial and hollow band in ring-local units.
use ix_trace_rs::implements;
use ratatui::{layout::Rect, style::Color, Frame};
use std::f32::consts::TAU;

type Light = [f32; 3];

#[implements("FR-007-AC-8")]
fn glow(distance: f32, width: f32) -> f32 {
    1.0 / (1.0 + (distance / width).powi(2))
}

#[implements("FR-007-AC-8")]
fn metal(light: f32, specular: f32) -> Light {
    [
        12. + light * 104. + specular * 74.,
        15. + light * 110. + specular * 76.,
        20. + light * 117. + specular * 79.,
    ]
}

struct Pose {
    tilt: f32,
    turn: f32,
    lift: f32,
    satellites: [(f32, f32); 2],
}

impl Pose {
    #[implements("FR-007-AC-8")]
    fn new(tick: usize) -> Self {
        let phase = TAU * (tick % 240) as f32 / 240.;
        let satellite = |radius: f32, angle: f32| (radius * angle.cos(), radius * angle.sin());
        Self {
            tilt: 0.62 + 0.045 * (phase * 3.).sin(),
            turn: 0.62 + 0.055 * (phase * 2.).sin(),
            lift: 0.042 * (phase * 3.).cos(),
            satellites: [
                satellite(0.47, phase * 3. + 2.4),
                satellite(0.75, phase * 2. + 1.25),
            ],
        }
    }

    #[implements("FR-007-AC-8")]
    fn dial(&self, x: f32, y: f32, r: f32) -> Light {
        let highlight = glow(x + 0.35 - self.lift * 6., 0.13);
        if r > 0.86 {
            let bevel = glow(r - 0.968, 0.021);
            return metal(
                (0.17 + highlight + y.abs() * 0.38 + 0.12) * bevel * 1.6,
                glow(r - 0.89, 0.016) * (0.44 + highlight + 0.28) + bevel * (x - y).max(0.) * 0.48,
            );
        }
        let mut blue = 0.03 + 0.12 * (1. - y) + 0.09 * highlight;
        let mut moonlight = 0.;
        for ((sx, sy), radius) in self.satellites.iter().zip([0.47, 0.75]) {
            let d = (x - sx).hypot(y - sy);
            let track = glow(r - radius, 0.019);
            blue += track * (0.68 + (x * sy - y * sx) * 0.85);
            moonlight += 2.8 * glow(d, 0.057) + 0.2 * glow(d, 0.15);
        }
        let planet = x.hypot(y * self.tilt) / 0.19;
        if planet < 1. {
            let sun = (0.72 * (1. - planet * planet).sqrt() - 1.4 * x - 2.1 * y).max(0.);
            let rim = glow(planet - 0.97, 0.08);
            return [
                12. + 184. * sun * sun,
                57. + 195. * sun + 72. * rim,
                131. + 141. * sun + 104. * rim,
            ];
        }
        blue += 0.31 * glow(planet - 1., 0.28);
        [
            6. + 28. * blue + 144. * moonlight,
            10. + 134. * blue + 158. * moonlight,
            24. + 226. * blue + 172. * moonlight,
        ]
    }

    #[implements("FR-007-AC-8")]
    fn sample(&self, px: f32, py: f32) -> Light {
        let (s, c) = self.turn.sin_cos();
        // Rotate the viewing ray into the ring's coordinates. Z points out of
        // the dial and Y runs through the finger opening.
        let px = px - 0.15;
        let down = py - self.lift - 0.24;
        let across = px * c - down * s;
        let along = px * s + down * c;
        let depth = (1. - self.tilt * self.tilt).sqrt();
        let point = |t: f32| {
            let v = along * self.tilt + t * depth;
            (
                0.8 * across + 0.6 * v,
                -0.6 * across + 0.8 * v,
                t * self.tilt - along * depth,
            )
        };
        let cap = (1.12 + along * depth) / self.tilt;
        let (x, y, _) = point(cap);
        let r = x.hypot(y);
        if r <= 1. {
            return self.dial(across, 0.6 * x + 0.8 * y, r);
        }
        if px * px + down * down > 2.36 {
            return [0.; 3];
        }
        let mut t = cap.min(1.55);
        for _ in 0..42 {
            if t < -1.55 {
                break;
            }
            let (x, y, z) = point(t);
            let d = surface(x, y, z);
            if d < 0.002 {
                let e = 0.004;
                let nx = surface(x + e, y, z) - surface(x - e, y, z);
                let ny = surface(x, y + e, z) - surface(x, y - e, z);
                let nz = surface(x, y, z + e) - surface(x, y, z - e);
                let len = (nx * nx + ny * ny + nz * nz).sqrt().max(0.00001);
                let side = (0.8 * nx - 0.6 * ny) / len;
                let up = (0.6 * nx + 0.8 * ny) / len;
                let facing = (up * depth + nz / len * self.tilt).clamp(0., 1.);
                let vertical = up * self.tilt - nz / len * depth;
                let highlight = glow(vertical + 0.27 * side + 0.24, 0.14);
                let edge = (1. - facing).powi(3);
                let inside = x * x + z * z < 0.82 * 0.82;
                let light = if inside {
                    0.03 + 0.23 * highlight
                } else {
                    0.13 + 0.24 * side.abs()
                        + 0.86 * highlight
                        + 0.58 * glow(vertical - 0.14, 0.095)
                        + 0.24 * glow(vertical - 0.67, 0.12)
                };
                return metal(light, edge * 0.88 + 0.24 * glow(side + 0.65, 0.09));
            }
            t -= 0.74 * d;
        }
        [0.; 3]
    }
}

// Rounded cross sections flare from the shank into a circular face. A single
// cylindrical cut keeps the opening round through the full width of the metal.
#[implements("FR-007-AC-8")]
fn surface(x: f32, y: f32, z: f32) -> f32 {
    let taper = ((z + 0.72) / 1.84).clamp(0., 1.);
    let underside = ((0.5 - z) / 1.22).clamp(0., 1.);
    let width = 0.36 + 0.64 * taper * taper - 0.06 * underside * underside * (3. - 2. * underside);
    let fillet = 0.07 + 0.93 * taper.powi(3);
    let a = (x * x + z.min(0.).powi(2)).sqrt() - 1. + fillet;
    let b = y.abs() - width + fillet;
    let shell = (a.max(0.).powi(2) + b.max(0.).powi(2)).sqrt() + a.max(b).min(0.) - fillet;
    shell.max(0.79 - (x * x + z * z).sqrt())
}

// Partition four samples by brightness. Keep transparent
// space at the terminal default, including the hole through the band.
#[implements("FR-007-AC-8")]
fn tile(samples: [Light; 4]) -> (char, Color, Color) {
    let levels = samples.map(|[r, g, b]| r + 2. * g + b);
    let mean = if levels.contains(&0.) {
        0.
    } else {
        levels.iter().sum::<f32>() * 0.25
    };
    let mut mask = 0;
    let mut sums = [[0.; 3]; 2];
    let mut counts = [0u8; 2];
    for (i, sample) in samples.iter().enumerate() {
        let group = usize::from(levels[i] >= mean && levels[i] > 0.);
        mask |= group << i;
        counts[group] += 1;
        for (sum, v) in sums[group].iter_mut().zip(sample) {
            *sum += v;
        }
    }
    let color = |i: usize| {
        if sums[i] == [0.; 3] {
            return Color::Reset;
        }
        let [r, g, b] = sums[i].map(|v| (v / f32::from(counts[i])) as u8);
        Color::Rgb(r, g, b)
    };
    let glyph = [
        ' ', '▘', '▝', '▀', '▖', '▌', '▞', '▛', '▗', '▚', '▐', '▜', '▄', '▙', '▟', '█',
    ][mask];
    (glyph, color(1), color(0))
}

#[implements("FR-007-AC-8")]
pub(super) fn draw(frame: &mut Frame<'_>, area: Rect, tick: usize) {
    let pose = Pose::new(tick);
    let scale = 3.32 / f32::from(area.width.min(area.height * 2));
    for y in 0..area.height {
        for x in 0..area.width {
            let samples = std::array::from_fn(|i| {
                let px = f32::from(x) + (i % 2) as f32 * 0.5 + 0.25 - f32::from(area.width) * 0.5;
                let py = f32::from(y) * 2. + (i / 2) as f32 + 0.5 - f32::from(area.height);
                let mut light = [0.; 3];
                for (dx, dy) in [(-0.125, -0.25), (0.125, 0.25)] {
                    let sample = pose.sample((px + dx) * scale, (py + dy) * scale);
                    for (v, channel) in light.iter_mut().zip(sample) {
                        *v += channel * 0.5;
                    }
                }
                light
            });
            let (glyph, fg, bg) = tile(samples);
            if glyph != ' ' {
                frame.buffer_mut()[(area.x + x, area.y + y)]
                    .set_char(glyph)
                    .set_fg(fg)
                    .set_bg(bg);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ix_trace_rs::trace;
    #[test]
    #[trace("FR-007-AC-8")]
    fn orbital_landmarks() {
        for degree in 0..360 {
            let (s, c) = (degree as f32).to_radians().sin_cos();
            for y in [-0.25, 0., 0.25] {
                assert!(surface(0.78 * c, y, 0.78 * s) > 0.);
                assert!(surface(0.80 * c, y, 0.80 * s) < 0.);
            }
        }
        for tick in 0..240 {
            let pose = Pose::new(tick);
            let [red, _, blue] = pose.sample(-0.36, -0.46);
            assert!(blue > red);
            let [red, _, _] = pose.sample(0.0, 0.77);
            assert!(red < 56.0, "opening at {tick}");
            assert_ne!(pose.sample(0.91, 0.04), [0.; 3], "band at {tick}");
            for ((x, y), radius) in pose.satellites.iter().zip([0.47, 0.75]) {
                assert!((x.hypot(*y) - radius).abs() < 0.001);
                let [red, _, blue] = pose.dial(*x, *y, radius);
                assert!(red > 255. && blue >= red);
            }
        }
    }
    #[test]
    #[trace("FR-007-AC-8")]
    fn export_preview() {
        use ratatui::{backend::TestBackend, Terminal};
        use std::io::Write;
        let Some(dir) = std::env::var_os("SIGNET_TUI_PREVIEW_DIR") else {
            return;
        };
        for (w, h) in [(96, 48), (42, 21)] {
            let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
            let mut file =
                std::fs::File::create(std::path::Path::new(&dir).join(format!("ring-{w}.rgb")))
                    .unwrap();
            for tick in 0..240 {
                terminal.draw(|f| draw(f, f.area(), tick)).unwrap();
                let mut rgb = Vec::new();
                for row in terminal.backend().buffer().content().chunks(w as usize) {
                    for offset in [0, 2] {
                        for cell in row {
                            let mask = " ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█"
                                .chars()
                                .position(|c| cell.symbol().starts_with(c))
                                .unwrap();
                            for i in offset..offset + 2 {
                                let color = if mask & (1 << i) != 0 {
                                    cell.fg
                                } else {
                                    cell.bg
                                };
                                rgb.extend(match color {
                                    Color::Rgb(r, g, b) => [r, g, b],
                                    _ => [6, 11, 19],
                                });
                            }
                        }
                    }
                }
                file.write_all(&rgb).unwrap();
            }
        }
    }
}
