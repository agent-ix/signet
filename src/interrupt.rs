// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

//! What an interrupt does to this process. While a [`SurviveInterrupt`] is
//! held, an interrupt reaches the child and this process lives to record the
//! outcome; at every other time an interrupt ends the process as usual.
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use ix_trace_rs::implements;
use signal_hook::consts::SIGINT;

use crate::{Error, ErrorCode, ErrorLayer, Result};

/// True while nothing holds the guard: the handler then takes the default action.
static IDLE: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static INTERRUPTED: OnceLock<Arc<AtomicBool>> = OnceLock::new();

/// A guarded native prompt has no OpenSSH child to receive Ctrl-C.
#[implements("FR-018-AC-5", "FR-018-AC-8", "FR-018-AC-11")]
pub(crate) fn interrupted() -> bool {
    INTERRUPTED
        .get()
        .is_some_and(|flag| flag.load(Ordering::SeqCst))
}
static HOLDERS: AtomicUsize = AtomicUsize::new(0);
static INSTALL: Mutex<()> = Mutex::new(());

#[implements("FR-018-AC-11")]
fn idle() -> Result<Arc<AtomicBool>> {
    let refused = || {
        Error::new(
            ErrorCode::Terminal,
            ErrorLayer::Terminal,
            "cannot install the interrupt guard",
        )
    };
    let _installing = INSTALL.lock().map_err(|_| refused())?;
    if let Some(flag) = IDLE.get() {
        return Ok(flag.clone());
    }
    let interrupted = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(SIGINT, interrupted.clone()).map_err(|_| refused())?;
    let _ = INTERRUPTED.set(interrupted);
    let flag = Arc::new(AtomicBool::new(true));
    signal_hook::flag::register_conditional_default(SIGINT, flag.clone()).map_err(|_| refused())?;
    Ok(IDLE.get_or_init(|| flag).clone())
}

/// Holds this process through an interrupt until dropped.
#[must_use]
pub struct SurviveInterrupt(Arc<AtomicBool>);
impl SurviveInterrupt {
    /// Take the guard.
    #[implements("FR-006-AC-7", "FR-007-AC-8")]
    pub fn hold() -> Result<Self> {
        let flag = idle()?;
        if HOLDERS.fetch_add(1, Ordering::SeqCst) == 0 {
            if let Some(interrupted) = INTERRUPTED.get() {
                interrupted.store(false, Ordering::SeqCst);
            }
        }
        flag.store(false, Ordering::SeqCst);
        Ok(Self(flag))
    }
    /// Whether an interrupt arrived since the first guard was taken.
    #[implements("FR-028-AC-8")]
    pub fn interrupted(&self) -> bool {
        interrupted()
    }
}
impl Drop for SurviveInterrupt {
    fn drop(&mut self) {
        if HOLDERS.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::process::ExitStatusExt;

    use ix_trace_rs::trace;

    use super::*;

    const CHILD: &str = "SIGNET_INTERRUPT_CHILD";

    /// An interrupt is survived while the guard is held and ends the process
    /// once it is dropped. The test runs itself to be interrupted.
    #[test]
    #[trace("FR-006-AC-7")]
    fn an_interrupt_ends_the_process_only_when_no_guard_is_held() {
        if std::env::var_os(CHILD).is_some() {
            let outer = SurviveInterrupt::hold().unwrap();
            drop(SurviveInterrupt::hold().unwrap());
            signal_hook::low_level::raise(SIGINT).unwrap();
            assert!(interrupted());
            println!("survived");
            drop(outer);
            signal_hook::low_level::raise(SIGINT).unwrap();
            println!("outlived the guard");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "interrupt::tests::an_interrupt_ends_the_process_only_when_no_guard_is_held",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let printed = String::from_utf8_lossy(&output.stdout);
        assert!(printed.contains("survived"), "{printed}");
        assert!(!printed.contains("outlived"), "{printed}");
        assert_eq!(output.status.signal(), Some(SIGINT), "{printed}");
    }
}
