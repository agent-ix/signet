// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! Narrow safe interfaces to Windows console, credential and private storage APIs.
#![cfg(windows)]
#![deny(unsafe_op_in_unsafe_fn)]

pub mod console;
mod hello;
pub mod storage;
pub use hello::{assertion, available, create};

use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt};

fn wide(value: impl AsRef<OsStr>) -> io::Result<Vec<u16>> {
    let mut text: Vec<_> = value.as_ref().encode_wide().collect();
    if text.contains(&0) || text.is_empty() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    text.push(0);
    Ok(text)
}
