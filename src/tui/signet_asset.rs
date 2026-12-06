// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! Shared, standard-library-only declarations for the offline asset writer and UI.
use std::fmt;

/// Supplied image dimensions; the encoder accepts one exact RGB24 frame.
pub const SOURCE_WIDTH: u16 = 640;
/// Supplied image height.
pub const SOURCE_HEIGHT: u16 = 680;
/// Maximum retained foreground dots.
pub const MAX_POINTS: usize = 4096;
/// Source-derived gray and blue tones, without background pixels.
pub const PALETTE: [[u8; 3]; 12] = [
    [48, 48, 48],
    [72, 72, 72],
    [96, 96, 96],
    [120, 120, 120],
    [144, 144, 144],
    [168, 168, 168],
    [192, 192, 192],
    [216, 216, 216],
    [240, 240, 240],
    [73, 111, 166],
    [96, 143, 207],
    [124, 171, 225],
];

/// A foreground dot at its original image coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Point {
    /// Horizontal source pixel coordinate.
    pub x: u16,
    /// Vertical source pixel coordinate.
    pub y: u16,
    /// Index into the shared source palette.
    pub palette: u8,
}
impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Point {{ x: {}, y: {}, palette: {} }}",
            self.x, self.y, self.palette
        )
    }
}
/// Foreground bounds in source pixels, including complete antialiased dots.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Crop {
    /// Left foreground pixel.
    pub left: u16,
    /// Top foreground pixel.
    pub top: u16,
    /// Foreground width.
    pub width: u16,
    /// Foreground height.
    pub height: u16,
}
impl fmt::Display for Crop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Crop {{ left: {}, top: {}, width: {}, height: {} }}",
            self.left, self.top, self.width, self.height
        )
    }
}
