// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

#![cfg(test)]

#[path = "../../../tests/common/view.rs"]
mod driver;

use std::time::Instant;

use ix_trace_rs::trace;
use ratatui::{
    backend::TestBackend,
    style::{Color, Modifier},
    Terminal,
};

use super::*;
use crate::enrollment::EnrollmentRoute;
use crate::keys::{KeyRole, SignerMode};
use crate::tui::host::{Usb, UsbMonitor};

fn fixture() -> RegistrationSummary {
    let plan = EnrollmentRoute {
        companion: true,
        ..EnrollmentRoute::new(SignerMode::YubikeyUv)
    }
    .plan("attest")
    .unwrap();
    RegistrationSummary {
        id: Uuid::nil(),
        plan,
        destination: "/example/signet/policy".into(),
        recorded: Vec::new(),
        phase: Phase::Unstarted,
        publication: None,
    }
}

#[test]
#[trace("FR-007-AC-26", "FR-007-AC-27", "FR-007-AC-28", "FR-007-AC-29")]
fn renders_fixed_rows_and_padded_help_with_or_without_a_mask() {
    let summary = fixture();
    let companion = *summary.plan.keys().companion().unwrap();
    let recorded = [PublicKey {
        role: companion.role(),
        mode: companion.mode(),
        key_type: companion.key_type(),
        declared_class: companion.declared_class(),
        fingerprint: "SHA256:companion-fixture".into(),
        allowed_signers_line: String::new(),
    }];
    for (width, height, color) in [(100, 32, true), (48, 12, false)] {
        let mut term = Terminal::new(TestBackend::new(width, height)).unwrap();
        let snapshot = |term: &Terminal<TestBackend>| {
            term.backend()
                .buffer()
                .content()
                .chunks(usize::from(width))
                .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
                .collect::<Vec<_>>()
        };
        let render = |term: &mut Terminal<TestBackend>, action, mask, status| {
            term.draw(|frame| {
                render::draw(
                    frame,
                    &Page {
                        plan: &summary.plan,
                        recorded: &recorded,
                        destination: "/example/signet/policy",
                        observation: None,
                        usb: Some(status),
                        action,
                        warning: None,
                        mask,
                        details: false,
                        scroll: 0,
                        color,
                    },
                );
            })
            .unwrap();
        };

        let connected = UsbStatus::Observed(Usb::YubiKeyFido);
        render(&mut term, Action::FilePassphrase, Some(6), connected);
        let masked = snapshot(&term);
        assert!(masked[0].contains("Register signer  attest"));
        assert!(masked[2].contains("Companion"));
        assert!(masked[2].contains("mldsa44-ed25519"));
        assert!(
            masked[2].contains("✓")
                && masked[2].contains(if color {
                    "Post-quantum hybrid"
                } else {
                    "Hybrid"
                })
        );
        assert!(masked[3].contains("Primary"));
        assert!(masked[3].contains("YubiKey"));
        let editor = masked
            .iter()
            .position(|row| row.contains("••••••"))
            .unwrap();
        let buffer = term.backend().buffer();
        let cell = buffer.cell((3, u16::try_from(editor).unwrap())).unwrap();
        if !color {
            assert!(cell.modifier.contains(Modifier::REVERSED));
        }
        render(&mut term, Action::Device, None, connected);
        let device = snapshot(&term);
        assert_eq!(&masked[..4], &device[..4]);
        assert!(device
            .iter()
            .any(|row| row.starts_with("   Touch your YubiKey if it flashes.")));
        assert!(device[usize::from(height - 1)].contains("Esc  Cancel"));
        assert!(!device.iter().any(|row| row.contains(['┌', '└', '│'])));
        let help = device
            .iter()
            .position(|line| line.contains("Touch your"))
            .unwrap() as u16;
        let buffer = term.backend().buffer();
        if color {
            assert_eq!(buffer[(1, help)].bg, Color::Rgb(10, 16, 23));
            assert_eq!(buffer[(4, height - 1)].bg, Color::Rgb(16, 22, 29));
            assert_eq!(buffer[(4, height - 1)].fg, Color::Rgb(140, 201, 211));
        }
        if !color {
            assert!(buffer
                .content()
                .iter()
                .all(|cell| cell.fg == Color::Reset && cell.bg == Color::Reset));
        }
        assert!(!device.iter().any(|row| row.contains('•')));
        assert!(device[2].contains("✓"));
        assert!(device[3].contains("›") && !device[3].contains("✓"));
        println!(
            "Mask {width}×{height}\n{}\nDevice {width}×{height}\n{}",
            masked.join("\n"),
            device.join("\n")
        );

        let now = Instant::now();
        let mut monitor = UsbMonitor::default();
        let (mut tx, rx) = mpsc::channel();
        let checking = monitor.sample(now, || rx);
        render(&mut term, Action::Review, None, checking);
        assert!(snapshot(&term)[1].contains("Checking for YubiKey"));
        assert!(!snapshot(&term).join("\n").contains("Touch your"));
        for (offset, observation, badge) in [
            (1, Usb::YubiKeyFido, "YubiKey connected"),
            (2, Usb::Absent, "YubiKey disconnected"),
            (3, Usb::Yubico, "YubiKey status unclear"),
            (4, Usb::Unknown, "YubiKey status unavailable"),
        ] {
            let (next_tx, next_rx) = mpsc::channel();
            let at = now + Duration::from_secs(offset);
            tx.send((at, observation)).unwrap();
            let status = monitor.sample(at, || next_rx);
            render(&mut term, Action::Review, None, status);
            let review = snapshot(&term);
            assert!(review[1].contains(badge));
            assert_eq!(
                review.join("\n").contains("Connect your YubiKey"),
                observation == Usb::Absent
            );
            render(&mut term, Action::Device, None, status);
            let wait = snapshot(&term);
            assert!(wait[1].contains(badge));
            assert!(wait
                .join("\n")
                .contains("Touch your YubiKey if it flashes."));
            assert_eq!(
                wait.join("\n").contains("Reconnect your YubiKey."),
                observation == Usb::Absent
            );
            assert!(wait.iter().any(|line| line.contains("Esc  Cancel")));
            render(&mut term, Action::Registered, None, status);
            assert!(snapshot(&term)[1].trim().is_empty());
            tx = next_tx;
            // Keep the next request pending while each near-term frame renders.
            assert_eq!(monitor.sample(at, || panic!("duplicate inventory")), status);
        }
    }
}

#[test]
#[ignore = "run in the registration PTY"]
fn registration_hotplug_pty_child() {
    use std::path::Path;
    use std::sync::atomic::AtomicUsize;

    fn inventory(_: &OpenSsh) -> Usb {
        static NEXT_SCAN: AtomicUsize = AtomicUsize::new(0);
        let scan = NEXT_SCAN.fetch_add(1, Ordering::Relaxed);
        std::fs::write(format!("scan-{scan}-started"), []).unwrap();
        let result = format!("scan-{scan}-result");
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            match std::fs::read_to_string(&result).as_deref() {
                Ok("disconnected") => return Usb::Absent,
                Ok("connected") => return Usb::YubiKeyFido,
                _ => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        Usb::Unknown
    }

    let tool = OpenSsh::new(&std::env::current_exe().unwrap()).unwrap();
    let mut owner = TerminalOwner::enter().unwrap();
    owner.set_usb_inventory(inventory);
    let mut display = Display::new(&mut owner, false, Some(&tool)).unwrap();
    let result = attempt(&mut display, &fixture(), |interact, cancelled| {
        let deadline = Instant::now() + Duration::from_secs(10);
        assert!(matches!(
            interact(Event::ProviderCallStarted, deadline),
            Reply::Continue
        ));
        while !cancelled.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "the UI did not cancel the provider wait"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(Path::new("scan-3-started").exists());
        assert!(!Path::new("scan-3-result").exists());
        Err(Error::new(
            ErrorCode::Cancelled,
            ErrorLayer::Device,
            "cancelled",
        ))
    });
    assert_eq!(result.unwrap().unwrap_err().code, ErrorCode::Cancelled);
}

#[test]
#[trace("FR-007-AC-27", "FR-007-AC-28", "FR-007-AC-29")]
fn registration_repaints_on_idle_hotplug_and_cancels_with_inventory_pending() {
    let temp = tempfile::tempdir().unwrap();
    let binary = std::env::current_exe().unwrap();
    let mut view = driver::ViewDriver::launch_fixture(
        &binary,
        temp.path(),
        &[
            "--ignored",
            "--exact",
            "tui::registration::tests::registration_hotplug_pty_child",
        ],
    );
    let seeing_badge = |screen: &str, badge: &str| {
        screen.contains("Waiting for your security key") && screen.contains(badge)
    };
    view.see_when("idle provider wait with inventory pending", |screen| {
        seeing_badge(screen, "Checking for YubiKey")
    });
    for (scan, observation, badge) in [
        (0, "disconnected", "YubiKey disconnected"),
        (1, "connected", "YubiKey connected"),
        (2, "disconnected", "YubiKey disconnected"),
    ] {
        std::fs::write(temp.path().join(format!("scan-{scan}-result")), observation).unwrap();
        view.see_when(badge, |screen| seeing_badge(screen, badge));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !temp.path().join("scan-3-started").exists() {
        assert!(
            Instant::now() < deadline,
            "the next inventory scan did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    view.send(driver::ESCAPE);
    assert!(
        view.ended(),
        "Esc must cancel before the USB inventory returns"
    );
}

#[test]
#[ignore = "run in the registration PTY"]
fn registration_pty_child() {
    let directory = std::env::current_dir().unwrap();
    let mut owner = TerminalOwner::enter().unwrap();
    let mut display = Display::new(&mut owner, false, None).unwrap();
    let summary = fixture();
    let result = attempt(&mut display, &summary, |interact, cancel| {
        let deadline = Instant::now() + Duration::from_secs(10);
        match interact(Event::RequestPassphrase, deadline) {
            Reply::Secret(value) if !value.is_empty() => {}
            _ => {
                return Err(terminal_refusal(
                    "fixture did not receive a file passphrase",
                ))
            }
        }
        assert!(matches!(
            interact(Event::ConfirmPassphrase, deadline),
            Reply::Secret(_)
        ));
        for marker in ["first", "second"] {
            assert!(matches!(
                interact(Event::ProviderCallStarted, deadline),
                Reply::Continue
            ));
            while !directory.join(marker).exists() && !cancel.load(Ordering::Acquire) {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            if marker == "first" {
                assert!(
                    matches!(interact(Event::RequestPin, deadline), Reply::Secret(value) if value.len() == 3)
                );
            }
        }
        assert!(cancel.load(Ordering::Acquire));
        Err(Error::new(
            ErrorCode::Cancelled,
            ErrorLayer::Device,
            "cancelled",
        ))
    });
    assert!(matches!(result, Err(FlowError::Quit)));
    assert_eq!(summary.plan.keys().primary().role(), KeyRole::Primary);
}

#[test]
#[trace("FR-007-AC-27", "FR-007-AC-28")]
fn registration_discards_paste_and_pretyped_input_before_pin_activation() {
    let temp = tempfile::tempdir().unwrap();
    let binary = std::env::current_exe().unwrap();
    let mut view = driver::ViewDriver::launch_fixture(
        &binary,
        temp.path(),
        &[
            "--ignored",
            "--exact",
            "tui::registration::tests::registration_pty_child",
        ],
    );
    view.step("File passphrase", "file-test-phrase\r");
    view.step("Confirm file passphrase", "wrong\r");
    view.step("Passphrases differ.", "file-test-phrase\r");
    view.step("Confirm file passphrase", "file-test-phrase\r");
    view.step(
        "Waiting for your security key",
        "queued-input\r\x1b[200~pasted-at-touch\x1b[201~",
    );
    std::fs::write(temp.path().join("first"), []).unwrap();
    view.step("Enter PIN", "\r\x1b[200~pasted-before-activation\x1b[201~");
    view.send("\x1bOQactivation-batch\r");
    view.step(
        "Enter the PIN for this key.",
        "\x1b[200~pasted-in-field\x1b[201~321\r",
    );
    view.see("Waiting for your security key");
    assert!(!view.emitted("file-test-phrase"));
    assert!(!view.emitted("queued-input"));
    assert!(!view.emitted("pasted-"));
    view.send("\x1b[200~unfinished-paste\x03");
    assert!(view.ended());
}

#[test]
#[ignore = "run in the registration PTY"]
fn registration_deadline_pty_child() {
    let mut owner = TerminalOwner::enter().unwrap();
    let mut display = Display::new(&mut owner, false, None).unwrap();
    let summary = fixture();
    let result = attempt(&mut display, &summary, |interact, cancel| {
        let deadline = Instant::now() + Duration::from_millis(300);
        assert!(matches!(
            interact(Event::RequestPassphrase, deadline),
            Reply::Cancel
        ));
        assert!(Instant::now() >= deadline);
        assert!(!cancel.load(Ordering::Acquire));
        Err(Error::new(
            ErrorCode::Timeout,
            ErrorLayer::Tool,
            "fixture deadline elapsed",
        ))
    })
    .unwrap();
    assert_eq!(result.unwrap_err().code, ErrorCode::Timeout);
}

#[test]
#[trace("FR-007-AC-27", "FR-007-AC-28")]
fn an_unanswered_credential_prompt_releases_its_worker_at_the_deadline() {
    let temp = tempfile::tempdir().unwrap();
    let binary = std::env::current_exe().unwrap();
    let mut view = driver::ViewDriver::launch_fixture(
        &binary,
        temp.path(),
        &[
            "--ignored",
            "--exact",
            "tui::registration::tests::registration_deadline_pty_child",
        ],
    );
    view.see("File passphrase");
    assert!(
        view.ended(),
        "the broker must finish without operator input"
    );
}

#[test]
#[ignore = "run in the registration PTY"]
fn registration_boundary_pty_child() {
    let _owner = TerminalOwner::enter().unwrap();
    let mut input = Input::enter().unwrap();
    let wait_for_file = |name: &str| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !std::path::Path::new(name).exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    input
        .present(|| {
            println!("FIXTURE_PAINTING");
            wait_for_file("painted");
            Ok(())
        })
        .unwrap();
    println!("FIXTURE_FOCUSED");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline);
        if let Some(key) = input.next().unwrap() {
            assert!(
                matches!(key, Key::Character('f')),
                "input queued during rendering reached the field"
            );
            break;
        }
    }
    println!("FIXTURE_INCOMPLETE_PASTE");
    wait_for_file("pasted");
    assert!(!input.pending_interrupt().unwrap());
    assert_eq!(
        input.present(|| Ok(())).unwrap_err().code,
        ErrorCode::Terminal,
        "an unfinished paste must block entry into the new epoch"
    );
    println!("FIXTURE_QUARANTINED");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline);
        if let Some(key) = input.next().unwrap() {
            assert!(matches!(key, Key::Interrupt));
            break;
        }
    }
    input.boundary().unwrap();
    let interrupted = input.present(|| {
        println!("FIXTURE_PAINTING_INTERRUPT");
        wait_for_file("interrupt-queued");
        Ok(())
    });
    assert!(
        interrupted.is_err(),
        "Ctrl-C must interrupt the newly painted field"
    );
    assert!(input.interrupted_boundary);
}

#[test]
#[trace("FR-007-AC-13", "FR-007-AC-27")]
fn repaint_discards_queued_typeahead_and_preserves_ctrl_c() {
    let temp = tempfile::tempdir().unwrap();
    let binary = std::env::current_exe().unwrap();
    let mut view = driver::ViewDriver::launch_fixture(
        &binary,
        temp.path(),
        &[
            "--ignored",
            "--exact",
            "tui::registration::tests::registration_boundary_pty_child",
            "--nocapture",
        ],
    );
    view.see_prompt("FIXTURE_PAINTING");
    view.send("queued-input\r");
    std::fs::write(temp.path().join("painted"), []).unwrap();
    view.see_prompt("FIXTURE_FOCUSED");
    view.send("f");
    view.see_prompt("FIXTURE_INCOMPLETE_PASTE");
    view.send("\x1b[200~unfinished-paste");
    std::fs::write(temp.path().join("pasted"), []).unwrap();
    view.see_prompt("FIXTURE_QUARANTINED");
    view.send("\x03\x1b[201~");
    view.see_prompt("FIXTURE_PAINTING_INTERRUPT");
    view.send("queued-input\x03");
    std::fs::write(temp.path().join("interrupt-queued"), []).unwrap();
    assert!(view.ended());
}
