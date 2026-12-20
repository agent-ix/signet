// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use serde::{Deserialize, Serialize};

pub const REPLIES: &str = "askpass-replies.json";
pub const PROMPTS: &str = "askpass-prompts.json";
pub const PASSPHRASE: &str = "synthetic key-file passphrase";
pub const OTHER_PASSPHRASE: &str = "synthetic mismatched response";
pub const PIN: &str = "synthetic-fido-pin";

#[derive(Clone, Copy, Deserialize, Serialize)]
pub enum Reply {
    Passphrase,
    Mismatch,
    Pin,
    Cancel,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Prompt {
    pub text: String,
    pub hint: Option<String>,
}
