// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../tests/registration/campaign.rs"]
mod campaign;
#[path = "../../tests/registration/model.rs"]
mod model;

fuzz_target!(|bytes: &[u8]| {
    campaign::run(bytes);
});
