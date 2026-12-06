// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Offline compiler for the supplied signet image; FFmpeg owns PNG decoding.
#![forbid(unsafe_code)]
#[path = "../src/tui/signet_asset.rs"]
mod signet_asset;
use signet_asset::{Crop, Point, MAX_POINTS, PALETTE, SOURCE_HEIGHT, SOURCE_WIDTH};
use std::{
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::Path,
};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Implements: FR-007-AC-8
fn encode(rgb: &[u8], width: u16, height: u16) -> io::Result<(Crop, Vec<Point>)> {
    let width = usize::from(width);
    let height = usize::from(height);
    if width == 0
        || height == 0
        || width > usize::from(SOURCE_WIDTH)
        || height > usize::from(SOURCE_HEIGHT)
        || rgb.len() != width * height * 3
    {
        return Err(invalid("RGB dimensions or byte count invalid"));
    }
    let background = rgb.get(..3).ok_or_else(|| invalid("missing background"))?;
    let mask: Vec<bool> = rgb
        .as_chunks::<3>()
        .0
        .iter()
        .map(|pixel| {
            pixel
                .iter()
                .zip(background)
                .any(|(channel, base)| *channel > base.saturating_add(16))
        })
        .collect();
    // Adjacent antialiased dots can touch. Identify their original local peak
    // plateaus instead of merging a connected row into one invented large dot.
    let intensity = |index: usize| {
        rgb[index * 3..index * 3 + 3]
            .iter()
            .copied()
            .max()
            .unwrap_or(0)
    };
    let foreground: Vec<bool> = mask
        .iter()
        .enumerate()
        .map(|(index, present)| {
            if !present {
                return false;
            }
            let (x, y) = (index % width, index / width);
            let peak = intensity(index);
            (y.saturating_sub(3)..=(y + 3).min(height - 1)).all(|ny| {
                (x.saturating_sub(3)..=(x + 3).min(width - 1))
                    .all(|nx| intensity(ny * width + nx) <= peak)
            })
        })
        .collect();
    let mut visited = vec![false; foreground.len()];
    let (mut left, mut top, mut right, mut bottom) = (width, height, 0usize, 0usize);
    for (index, present) in mask.iter().enumerate() {
        if *present {
            let (x, y) = (index % width, index / width);
            left = left.min(x);
            right = right.max(x);
            top = top.min(y);
            bottom = bottom.max(y);
        }
    }
    let mut points = Vec::new();
    for start in 0..foreground.len() {
        if visited[start] || !foreground[start] {
            continue;
        }
        let mut pending = vec![start];
        visited[start] = true;
        let (mut count, mut sum_x, mut sum_y) = (0usize, 0usize, 0usize);
        let mut brightest = [0u8; 3];
        while let Some(index) = pending.pop() {
            let (x, y) = (index % width, index / width);
            count += 1;
            sum_x += x;
            sum_y += y;
            if count > 256 {
                return Err(invalid(
                    "foreground component is larger than an individual source dot",
                ));
            }
            let pixel = &rgb[index * 3..index * 3 + 3];
            if pixel.iter().copied().max() > brightest.iter().copied().max() {
                brightest.copy_from_slice(pixel);
            }
            let neighbors = [
                x.checked_sub(1).map(|v| y * width + v),
                (x + 1 < width).then_some(index + 1),
                y.checked_sub(1).map(|v| v * width + x),
                (y + 1 < height).then_some(index + width),
            ];
            for next in neighbors.into_iter().flatten() {
                if foreground[next] && !visited[next] {
                    visited[next] = true;
                    pending.push(next);
                }
            }
        }
        // Retain source peak color instead of an antialias/background mean.
        let palette = PALETTE
            .iter()
            .enumerate()
            .min_by_key(|(_, tone)| {
                tone.iter()
                    .zip(brightest)
                    .map(|(a, b)| u32::from(a.abs_diff(b)).pow(2))
                    .sum::<u32>()
            })
            .map(|(index, _)| index)
            .ok_or_else(|| invalid("palette missing"))?;
        points.push(Point {
            x: u16::try_from((sum_x + count / 2) / count).map_err(|_| invalid("dot x overflow"))?,
            y: u16::try_from((sum_y + count / 2) / count).map_err(|_| invalid("dot y overflow"))?,
            palette: u8::try_from(palette).map_err(|_| invalid("palette overflow"))?,
        });
        if points.len() > MAX_POINTS {
            return Err(invalid("too many foreground dots"));
        }
    }
    if points.is_empty() {
        return Err(invalid("no source dots detected"));
    }
    points.sort_by_key(|p| (p.y, p.x));
    let crop = Crop {
        left: u16::try_from(left).map_err(|_| invalid("crop overflow"))?,
        top: u16::try_from(top).map_err(|_| invalid("crop overflow"))?,
        width: u16::try_from(right - left + 1).map_err(|_| invalid("crop overflow"))?,
        height: u16::try_from(bottom - top + 1).map_err(|_| invalid("crop overflow"))?,
    };
    Ok((crop, points))
}

fn generated(crop: Crop, points: &[Point]) -> String {
    let mut output = format!("// SPDX-License-Identifier: AGPL-3.0-or-later\n// Copyright (C) 2026 Agent-IX\n// Generated by tools/encode_signet.rs from the approved source image.\n// One source dot per line; regenerate instead of editing.\n#[rustfmt::skip]\npub const CROP: Crop = {crop};\n#[rustfmt::skip]\npub const POINTS: &[Point] = &[\n");
    for point in points {
        writeln!(output, "    {point},").expect("String formatting is infallible");
    }
    output.push_str("];\n");
    output
}

fn main() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let input = args
        .next()
        .ok_or_else(|| invalid("usage: encode-signet RGB24 OUTPUT [--check]"))?;
    let output = args.next().ok_or_else(|| invalid("missing output path"))?;
    let check = match args.next() {
        None => false,
        Some(value) if value == "--check" => true,
        _ => return Err(invalid("unexpected option")),
    };
    if args.next().is_some() {
        return Err(invalid("unexpected argument"));
    }
    let expected = usize::from(SOURCE_WIDTH) * usize::from(SOURCE_HEIGHT) * 3;
    let mut rgb = Vec::with_capacity(expected);
    fs::File::open(input)?
        .take(u64::try_from(expected).map_err(|_| invalid("input limit overflow"))? + 1)
        .read_to_end(&mut rgb)?;
    let (crop, points) = encode(&rgb, SOURCE_WIDTH, SOURCE_HEIGHT)?;
    let source = generated(crop, &points);
    if check {
        let mut existing = Vec::with_capacity(source.len());
        fs::File::open(Path::new(&output))?
            .take(u64::try_from(source.len()).map_err(|_| invalid("output limit overflow"))? + 1)
            .read_to_end(&mut existing)?;
        if existing != source.as_bytes() {
            return Err(invalid("compiled point asset differs from source RGB"));
        }
    } else {
        fs::write(output, &source)?;
    }
    println!(
        "{} dots; crop {crop}; {} generated bytes; checked={check}",
        points.len(),
        source.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Trace: FR-007-AC-8
    #[test]
    fn retains_two_dot_positions_and_brightest_palette_without_background_mean() {
        let mut rgb = vec![16; 12 * 12 * 3];
        for (x, y, tone) in [(3, 3, [96, 143, 207]), (8, 8, [216, 216, 216])] {
            for (dx, dy) in [(0, 0), (1, 0), (0, 1)] {
                let i = ((y + dy) * 12 + x + dx) * 3;
                rgb[i..i + 3].copy_from_slice(&tone);
            }
        }
        for (x, y) in [(2, 3), (2, 4), (3, 2)] {
            let i = (y * 12 + x) * 3;
            rgb[i..i + 3].copy_from_slice(&[40, 40, 40]);
        }
        let (crop, points) = encode(&rgb, 12, 12).unwrap();
        assert_eq!(
            crop,
            Crop {
                left: 2,
                top: 2,
                width: 8,
                height: 8
            }
        );
        assert_eq!(
            points,
            vec![
                Point {
                    x: 3,
                    y: 3,
                    palette: 10
                },
                Point {
                    x: 8,
                    y: 8,
                    palette: 7
                }
            ]
        );
        assert!(generated(crop, &points).contains("Point { x: 3, y: 3, palette: 10 }"));
    }
    /// Trace: FR-007-AC-8
    #[test]
    fn refuses_invalid_dimensions_blank_and_non_dot_input() {
        assert!(encode(&[0; 3], 0, 1).is_err());
        assert!(encode(&[0; 3], 2, 2).is_err());
        assert!(encode(&[16; 300], 10, 10).is_err());
        let mut solid = vec![255; 20 * 20 * 3];
        solid[..3].fill(16);
        assert!(encode(&solid, 20, 20).is_err());
    }
}
