//! Human-presence signing crate, CLI and platform helpers.

#![warn(missing_docs)]

/// Placeholder entry point.
pub fn hello() -> &'static str {
    "hello from ix_signet"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_returns_greeting() {
        assert!(hello().contains("ix_signet"));
    }
}
