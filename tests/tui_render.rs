// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX
//! Backend-independent visual and navigation contracts, using the production renderer.
use std::{collections::BTreeSet, fmt::Write, path::Path};

use crossterm::event::KeyCode;
use ix_signet::tui::{self, Controls, Dashboard, Interaction, Screen, ScreenKind, Section, Tone};
use ix_trace_rs::trace;
use ratatui::{
    backend::TestBackend,
    buffer::Buffer,
    style::{Color, Modifier},
    Terminal,
};

fn screens() -> Vec<(&'static str, Screen)> {
    vec![
        ("overview", Screen::new(ScreenKind::Overview, "", vec![
            Section::Field { label: "Configured as".into(), value: "preview-operator".into() },
            Section::Text("Create a request for this configured signer.".into())])),
        ("overview-unconfigured", Screen::new(ScreenKind::Overview, "", vec![
            Section::Field { label: "Configured as".into(), value: "Not configured".into() },
            Section::Text("Enroll a signer to create your first request.".into())])),
        ("setup", Screen::new(ScreenKind::Setup, "Signing setup", vec![
            Section::Field { label: "Local signer".into(), value: "Not set up".into() },
            Section::Text("Choose Set up signing or Trust a signer.".into()),
            Section::Heading("THIS MAC".into()),
            Section::Status { label: "YubiKey".into(), value: "USB connected · FIDO advertised".into(), tone: Tone::Positive },
            Section::Status { label: "OpenSSH".into(), value: "10.2p1".into(), tone: Tone::Positive },
            Section::Status { label: "FIDO provider".into(), value: "Not built into this OpenSSH".into(), tone: Tone::Negative },
            Section::Field { label: "Using".into(), value: "/usr/bin/ssh-keygen".into() },
            Section::Heading("\nSIGNING OPTIONS".into()),
            Section::Status { label: "Software key".into(), value: "Supported".into(), tone: Tone::Positive },
            Section::Status { label: "YubiKey signing".into(), value: "Needs a FIDO provider".into(), tone: Tone::Negative },
            Section::Status { label: "Post-quantum".into(), value: "Not supported".into(), tone: Tone::Negative },
            Section::Status { label: "macOS identity".into(), value: "Needs post-quantum support".into(), tone: Tone::Negative },
            ])),
        ("form", Screen::form("Expected verifier audience", "preview-audience")),
        ("choice", Screen::choice(ScreenKind::Choice, "Choose your signer", vec![],
            &["Software key", "YubiKey · touch", "YubiKey · user verification", "YubiKey · no required touch", "macOS native · existing identity"])),
        ("progress", Screen { kind: ScreenKind::Progress, title: "Working".into(),
            sections: vec![Section::Text("Checking exact public identity and publishing local trust…".into())], controls: Controls::Wait }),
        ("confirm", Screen::choice(ScreenKind::Confirm, "Review the exact request", vec![
            Section::Heading("EXACT REQUEST".into()), Section::ExactText("Signet statement v1\nPurpose: CLI approval\nCommand: echo public-preview\nWorking directory: /preview\nAudience: local\nPrincipal: preview-operator\nSubject: sha256:PUBLIC_PREVIEW\nRequest: public-fixture\nNonce: public-fixture\nExpires: public-fixture".into()),
            Section::Note("OpenSSH will mask file passphrase/PIN; touch is separate.".into())], &["Sign this exact request", "Back"])),
        ("result", Screen::new(ScreenKind::Result, "Signer enrolled", vec![
            Section::Field { label: "Principal".into(), value: "preview-operator".into() },
            Section::Field { label: "Fingerprint".into(), value: "SHA256:PUBLIC_PREVIEW_ONLY".into() },
            Section::Heading("NEXT ACTION".into()), Section::Text("Create a request.".into())])),
        ("error", Screen::new(ScreenKind::Error, "Operation needs attention", vec![
            Section::Status { label: "Operation error".into(), value: "artifact: public fixture differs from its saved digest".into(), tone: Tone::Negative },
            Section::Heading("NEXT ACTION".into()), Section::Text("Choose Status & resume to inspect the retained operation.".into())])),
        ("session", Screen::new(ScreenKind::Session, "Saved operation", vec![
            Section::Field { label: "Session".into(), value: "public-preview-session".into() },
            Section::Status { label: "Stage".into(), value: "UnknownInteraction".into(), tone: Tone::Caution },
            Section::Field { label: "Human report".into(), value: "Unknown".into() },
            Section::Heading("NEXT ACTION".into()), Section::Text("Inspect exact artifacts; resume never repeats signing.".into())])),
        ("evidence", Screen::new(ScreenKind::Evidence, "Response verification", vec![
            Section::Heading("INDEPENDENT CHECKS".into()),
            Section::Status { label: "Accepted".into(), value: "yes".into(), tone: Tone::Positive },
            Section::Status { label: "Signature valid".into(), value: "yes".into(), tone: Tone::Positive },
            Section::Status { label: "Principal trusted".into(), value: "yes".into(), tone: Tone::Positive },
            Section::Status { label: "User presence (UP)".into(), value: "not observed".into(), tone: Tone::Neutral },
            Section::Status { label: "User verification (UV)".into(), value: "not observed".into(), tone: Tone::Neutral },
            Section::Status { label: "Display digest bound".into(), value: "yes".into(), tone: Tone::Positive },
            Section::Status { label: "Trusted display".into(), value: "unavailable".into(), tone: Tone::Caution }])),
    ]
}
fn render(app: &Dashboard, width: u16, height: u16) -> Buffer {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal.draw(|frame| tui::draw(frame, app)).unwrap();
    terminal.backend().buffer().clone()
}
#[test]
#[trace("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-17")]
fn key_picker_has_one_heading_and_keeps_actions_near_it() {
    for (width, height) in [(48, 12), (100, 32), (144, 48)] {
        let mut app = Dashboard {
            screen: Screen::choice(
                ScreenKind::Choice,
                "Manage keys",
                vec![],
                &["Active · Default · alice", "Register a new key set"],
            ),
            color: true,
            ..Default::default()
        };
        let initial = render(&app, width, height);
        app.tick = 2;
        assert_eq!(initial, render(&app, width, height));
        let first = text(&initial);
        assert_eq!(first.matches("Manage keys").count(), 1);
        assert!(!first.contains("SELECT") && !first.contains("PgUp/Dn") && !first.contains('┌'));
        assert!(first.contains("› Active · Default · alice"));
        assert!(first
            .chars()
            .take(usize::from(width) * 6)
            .collect::<String>()
            .contains("Register a new key set"));
        app.interact(KeyCode::Down);
        assert!(text(&render(&app, width, height)).contains("› Register a new key set"));
    }
}

fn text(buffer: &Buffer) -> String {
    buffer.content().iter().map(|cell| cell.symbol()).collect()
}

#[test]
#[trace(
    "FR-007-AC-1",
    "FR-007-AC-2",
    "FR-007-AC-5",
    "FR-007-AC-6",
    "FR-007-AC-7",
    "FR-007-AC-16"
)]
fn every_screen_uses_the_same_palette_and_accessible_monochrome() {
    let directory = std::env::var_os("SIGNET_TUI_PREVIEW_DIR");
    let mut gallery = String::from("<!doctype html><meta charset=utf-8><title>Signet renderer previews</title><style>body{background:#0a101c;color:#dde7f6;font:14px monospace}section{display:inline-block;margin:16px;vertical-align:top}svg{max-width:100%;height:auto}h2{color:#87d7ff}</style><h1>Signet production renderer · public fixtures</h1><h2>Supplied signet-ring reference</h2><img src=reference.png style=width:440px;height:auto>");
    for (name, screen) in screens() {
        for (width, height) in [(100, 32), (120, 40), (73, 12), (72, 12), (48, 12)] {
            for color in [true, false] {
                let app = Dashboard {
                    selected: match screen.kind {
                        ScreenKind::Choice | ScreenKind::Result => 1,
                        ScreenKind::Form => 2,
                        ScreenKind::Confirm | ScreenKind::Error => 3,
                        ScreenKind::Session => 5,
                        ScreenKind::Evidence => 4,
                        ScreenKind::Overview => {
                            if name == "overview-unconfigured" {
                                1
                            } else {
                                2
                            }
                        }
                        ScreenKind::Setup => 1,
                        ScreenKind::Progress => 0,
                    },
                    evidence: (screen.kind == ScreenKind::Setup).then(Screen::default),
                    screen: screen.clone(),
                    color,
                    ..Dashboard::default()
                };
                let buffer = render(&app, width, height);
                let visible = text(&buffer);
                assert_eq!(
                    visible
                        .chars()
                        .take(usize::from(width))
                        .collect::<String>()
                        .trim(),
                    "⊖ S I G N E T",
                    "{name}/{width}: unexpected header"
                );
                if screen.kind == ScreenKind::Setup {
                    assert!(visible.contains("Toggle details"));
                    if width >= 100 {
                        assert!(visible.contains("/usr/bin/ssh-keygen"));
                        for (symbol, index) in [("✓", 78), ("×", 167)] {
                            let mark = buffer
                                .content()
                                .iter()
                                .find(|c| c.symbol() == symbol)
                                .unwrap();
                            assert_eq!(
                                mark.fg,
                                if color {
                                    Color::Indexed(index)
                                } else {
                                    Color::Reset
                                }
                            );
                        }
                        assert!(!visible.contains("PgUp/Dn"));
                    }
                }
                assert!(!visible.contains("WORKFLOW"));
                assert!(!visible.contains("Start a workflow"));
                assert!(!visible.contains("Secrets stay in OpenSSH"));
                assert!(!visible.contains("A valid signature does not prove trusted display"));
                let expected = match app.screen.controls {
                    Controls::Menu => "Exit",
                    Controls::Input { .. } => "Continue",
                    Controls::Choices { .. } => "Choose",
                    Controls::Wait => "Working",
                };
                assert!(
                    visible.contains(expected),
                    "{name}/{width}: contextual {expected} missing"
                );
                assert!(!buffer.content().iter().any(|c| c.fg == Color::Cyan));
                if color {
                    assert!(
                        buffer.content().iter().any(|c| c.fg == Color::Indexed(117)),
                        "{name}: IX heading missing"
                    );
                } else {
                    assert!(
                        buffer
                            .content()
                            .iter()
                            .all(|c| c.fg == Color::Reset && c.bg == Color::Reset),
                        "{name}: NO_COLOR set a color"
                    );
                    assert!(
                        buffer
                            .content()
                            .iter()
                            .any(|c| c.modifier.contains(Modifier::REVERSED)),
                        "{name}: monochrome focus lost"
                    );
                }
                if let Some(directory) = &directory {
                    let mode = if color { "color" } else { "mono" };
                    let file = format!("{name}-{width}x{height}-{mode}.svg");
                    let svg = svg(&buffer);
                    std::fs::create_dir_all(directory).unwrap();
                    std::fs::write(
                        Path::new(directory).join("reference.png"),
                        include_bytes!("../assets/signet/reference.png"),
                    )
                    .unwrap();
                    std::fs::write(Path::new(directory).join(&file), &svg).unwrap();
                    write!(
                        gallery,
                        "<section><h2>{name} · {width}×{height} · {mode}</h2>{svg}</section>"
                    )
                    .unwrap();
                }
            }
        }
    }
    if let Some(directory) = directory {
        std::fs::write(Path::new(&directory).join("gallery.html"), gallery).unwrap();
    }
}

#[test]
#[trace("FR-007-AC-1", "FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-7")]
fn public_input_and_choice_reducer_keeps_focus_visible_and_supports_back() {
    let mut app = Dashboard {
        screen: Screen::form("Principal", "operator"),
        color: true,
        ..Dashboard::default()
    };
    assert_eq!(app.interact(KeyCode::Backspace), Interaction::Pending);
    assert_eq!(app.interact(KeyCode::Char('X')), Interaction::Pending);
    assert_eq!(app.interact(KeyCode::Enter), Interaction::Submit);
    assert_eq!(
        app.screen.controls,
        Controls::Input {
            value: "operatoX".into()
        }
    );
    assert!(text(&render(&app, 48, 12)).contains("operatoX"));
    let wide = render(&app, 100, 32);
    let input_row = (0..32)
        .find(|y| (0..100).any(|x| wide[(x, *y)].symbol() == "▏"))
        .unwrap();
    assert!(
        input_row < 12,
        "form input is separated from its prompt by blank space"
    );
    assert_eq!(app.interact(KeyCode::Esc), Interaction::Back);
    app.screen = Screen::form("Long public path", &"directory/".repeat(80));
    app.interact(KeyCode::Char('Z'));
    assert!(
        text(&render(&app, 48, 12)).contains("Z▏"),
        "insertion end must be visible"
    );
    for title in [
        "Choose your signer",
        "Choose a session",
        "Review the exact request",
    ] {
        app.screen = Screen::choice(
            ScreenKind::Choice,
            title,
            vec![],
            &["one", "two", "three", "four", "final-option"],
        );
        for _ in 0..4 {
            app.interact(KeyCode::Down);
        }
        let buffer = render(&app, 48, 12);
        assert!(text(&buffer).contains("› final-option"));
        assert!(buffer
            .content()
            .iter()
            .any(|c| c.symbol() == "f" && c.bg == Color::Rgb(25, 51, 47)));
        assert_eq!(app.interact(KeyCode::Enter), Interaction::Submit);
        assert_eq!(app.interact(KeyCode::Esc), Interaction::Back);
    }
    app.screen = Screen::choice(
        ScreenKind::Choice,
        "Long choice",
        vec![],
        &[
            "Short",
            "A long option that wraps onto another line with END",
        ],
    );
    app.interact(KeyCode::Down);
    let visible = text(&render(&app, 48, 12));
    assert!(visible.contains("A long option"));
    assert!(visible.contains("END"), "selected option was clipped");
    app.screen = Screen::new(ScreenKind::Overview, "Start", vec![]);
    app.selected = 8;
    assert_eq!(app.key(KeyCode::Down), None);
    assert_eq!(app.selected, 1);
    assert!(text(&render(&app, 48, 12)).contains("Set up signing"));
    app.key(KeyCode::Char('k'));
    assert_eq!(app.selected, 8);
    assert_eq!(app.key(KeyCode::Enter), Some(8));
    assert_eq!(app.key(KeyCode::Esc), Some(8));
}

#[test]
#[trace("FR-007-AC-2", "FR-007-AC-5", "FR-007-AC-6")]
fn exact_details_scroll_without_mutation_and_tiny_rectangles_are_safe() {
    let exact = (0..40)
        .map(|n| format!("line {n:02}:  unchanged  spacing\n"))
        .collect::<String>();
    for kind in [
        ScreenKind::Overview,
        ScreenKind::Form,
        ScreenKind::Choice,
        ScreenKind::Confirm,
    ] {
        let mut screen = match kind {
            ScreenKind::Form => Screen::form("Public field", "active-value"),
            ScreenKind::Choice | ScreenKind::Confirm => {
                Screen::choice(kind, "Exact details", vec![], &["Continue", "Back"])
            }
            ScreenKind::Overview => Screen::new(kind, "Exact details", vec![]),
            _ => unreachable!("only interactive screen kinds above"),
        };
        screen.sections = vec![Section::ExactText(exact.clone())];
        let mut app = Dashboard {
            screen,
            color: true,
            ..Dashboard::default()
        };
        let first = render(&app, 48, 12);
        assert!(text(&first).contains("line 00:  unchanged  spacing"));
        assert!(text(&first).contains("PgUp/Dn"));
        app.interact(KeyCode::PageDown);
        assert!(!text(&render(&app, 48, 12)).contains("line 00:"));
        app.interact(KeyCode::PageUp);
        assert_eq!(render(&app, 48, 12), first);
        assert_eq!(app.screen.sections, vec![Section::ExactText(exact.clone())]);
        for (w, h) in [(0, 0), (1, 1), (12, 4), (20, 7)] {
            render(&app, w, h);
        }
    }
    let mut app = Dashboard {
        screen: screens()
            .into_iter()
            .find(|(_, screen)| screen.kind == ScreenKind::Progress)
            .unwrap()
            .1,
        color: true,
        ..Dashboard::default()
    };
    for (width, height) in [(20, 7), (25, 12), (100, 32)] {
        for (tick, suffix) in [(0, "WORKING."), (4, "WORKING.."), (8, "WORKING...")] {
            app.tick = tick;
            let header = text(&render(&app, width, height))
                .chars()
                .skip(usize::from(width))
                .take(usize::from(width))
                .collect::<String>();
            assert_eq!(header.split_whitespace().next(), Some(suffix), "{header}");
        }
    }
    assert_eq!(
        tui::safe_text("untrusted\x1b[31m\rforged"),
        "untrusted\\u{1b}[31m\\rforged"
    );
}

#[test]
#[trace("FR-007-AC-6")]
fn narrow_confirmation_reaches_every_exact_and_wrapped_row_in_both_directions() {
    let exact = [
        "Signet statement v1",
        "Purpose: CLI approval",
        "Command: echo approved",
        "Audience: local",
        "Principal: preview-operator",
        "Long field: alpha-00 alpha-01 alpha-02 alpha-03 alpha-04 alpha-05 alpha-06 alpha-07",
        "Arguments: beta-00 beta-01 beta-02 beta-03 beta-04 beta-05 beta-06 beta-07",
        "Spacing:  keep  these  spaces",
        "Nonce: public-fixture",
        "Expires: public-fixture",
    ]
    .join("\n");
    // Hand-derived rows at the 46-column interior width, including both wrapped
    // fields. Comparing full visible rows catches skipped and clipped fragments.
    let expected = [
        "Signet statement v1",
        "Purpose: CLI approval",
        "Command: echo approved",
        "Audience: local",
        "Principal: preview-operator",
        "Long field: alpha-00 alpha-01 alpha-02",
        "alpha-03 alpha-04 alpha-05 alpha-06 alpha-07",
        "Arguments: beta-00 beta-01 beta-02 beta-03",
        "beta-04 beta-05 beta-06 beta-07",
        "Spacing:  keep  these  spaces",
        "Nonce: public-fixture",
        "Expires: public-fixture",
    ];
    let mut app = Dashboard {
        screen: Screen::choice(
            ScreenKind::Confirm,
            "Review the exact request",
            vec![
                Section::Heading("EXACT REQUEST".into()),
                Section::ExactText(exact.clone()),
            ],
            &["Sign this exact request", "Back"],
        ),
        color: true,
        ..Dashboard::default()
    };
    let visible_rows = |buffer: &Buffer| -> BTreeSet<String> {
        buffer
            .content()
            .chunks(48)
            .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
            .map(|row| row.trim_matches(['│', ' ']).to_owned())
            .collect()
    };
    let first = render(&app, 48, 12);
    let mut down = visible_rows(&first);
    let mut previous = first.clone();
    let mut steps = 0;
    let mut reached_bottom = false;
    for _ in 0..128 {
        assert_eq!(app.interact(KeyCode::PageDown), Interaction::Pending);
        steps += 1;
        let buffer = render(&app, 48, 12);
        assert!(
            text(&buffer).contains("Sign this exact request"),
            "confirmation action scrolled away"
        );
        down.extend(visible_rows(&buffer));
        if steps == 2 {
            let visible = visible_rows(&buffer);
            assert!(visible.contains("Purpose: CLI approval"));
            assert!(visible.contains("Command: echo approved"));
            if let Some(directory) = std::env::var_os("SIGNET_TUI_PREVIEW_DIR") {
                std::fs::create_dir_all(&directory).unwrap();
                std::fs::write(
                    Path::new(&directory).join("confirm-48x12-scrolled-color.svg"),
                    svg(&buffer),
                )
                .unwrap();
            }
        }
        if buffer == previous {
            reached_bottom = true;
            break;
        }
        previous = buffer;
    }
    assert!(
        reached_bottom,
        "narrow confirmation never reached its final detail row"
    );
    for row in expected {
        assert!(down.contains(row), "PageDown skipped exact row: {row}");
    }
    let mut up = visible_rows(&previous);
    for _ in 0..steps {
        assert_eq!(app.interact(KeyCode::PageUp), Interaction::Pending);
        up.extend(visible_rows(&render(&app, 48, 12)));
    }
    for row in expected {
        assert!(up.contains(row), "PageUp skipped exact row: {row}");
    }
    assert_eq!(
        render(&app, 48, 12),
        first,
        "PageUp did not restore the initial confirmation"
    );
    assert!(
        app.screen.sections.contains(&Section::ExactText(exact)),
        "scrolling changed the exact signing text"
    );
}

#[test]
#[trace("FR-007-AC-5")]
fn keycaps_and_selection_have_contrast_and_text_does_not_choose_status() {
    let mut screen = Screen::form("accepted trusted ERROR", "accepted error unavailable");
    screen
        .sections
        .push(Section::Text("FAILED: trusted ACCEPTED".into()));
    let app = Dashboard {
        screen,
        color: true,
        ..Dashboard::default()
    };
    let buffer = render(&app, 100, 32);
    assert!(
        !buffer.content().iter().any(|c| c.fg == Color::Indexed(167)),
        "free text selected an error tone"
    );
    for background in [Color::Rgb(25, 51, 47), Color::Rgb(121, 229, 192)] {
        let cells: Vec<_> = buffer
            .content()
            .iter()
            .filter(|c| c.bg == background)
            .collect();
        assert!(
            !cells.is_empty(),
            "missing selected/keycap background {background:?}"
        );
        for cell in cells {
            assert!(
                contrast(cell.fg, cell.bg) >= 4.5,
                "unreadable control: {:?}/{:?}",
                cell.fg,
                cell.bg
            );
        }
    }
}

#[test]
#[trace("FR-007-AC-5", "FR-007-AC-8", "FR-007-AC-9")]
fn signet_animates_and_hides_undersized_art_without_covering_controls() {
    fn art(c: char) -> bool {
        "▘▝▀▖▌▞▛▗▚▐▜▄▙▟█".contains(c) || ('\u{2801}'..='\u{28ff}').contains(&c)
    }
    fn dots(buffer: &Buffer) -> usize {
        buffer
            .content()
            .iter()
            .filter(|cell| cell.symbol().chars().any(art))
            .count()
    }
    for (name, screen) in screens() {
        let mut app = Dashboard {
            selected: 1,
            screen,
            color: true,
            ..Dashboard::default()
        };
        let first = render(&app, 100, 32);
        let hero = matches!(app.screen.kind, ScreenKind::Overview | ScreenKind::Progress);
        if hero {
            assert!(dots(&first) > 150, "{name}: signet face and band missing");
        } else {
            assert_eq!(
                dots(&first),
                0,
                "{name}: undersized sidebar art should be hidden"
            );
        }
        for y in 0..32 {
            for x in 0..100 {
                if first[(x, y)].symbol().chars().any(art) {
                    assert_eq!(x >= 28, hero, "{name}: duplicate or misplaced orbital art");
                }
            }
        }
        app.tick = 6;
        let later = render(&app, 100, 32);
        if hero {
            assert_ne!(first, later, "{name}: art did not animate");
        }
        for y in 2..32 {
            for x in 0..100 {
                let a = &first[(x, y)];
                let b = &later[(x, y)];
                if a != b {
                    let is_dot = |s: &str| s == " " || s.chars().all(art);
                    assert!(
                        is_dot(a.symbol()) && is_dot(b.symbol()),
                        "{name}: art changed UI text at {x}/{y}"
                    );
                }
            }
        }
        let narrow = render(&app, 48, 12);
        assert_eq!(dots(&narrow), 0, "{name}: narrow details were used for art");
        assert!(!text(&narrow).contains("WORKFLOW"));
        app.color = false;
        let mono = render(&app, 100, 32);
        if hero {
            assert!(dots(&mono) > 150);
        } else {
            assert_eq!(dots(&mono), 0);
        }
        assert!(mono
            .content()
            .iter()
            .all(|c| c.fg == Color::Reset && c.bg == Color::Reset));
    }
    for (principal, selected, keycap) in [
        ("Not configured", 1, "Set up signing"),
        ("preview-operator", 2, "Create request"),
    ] {
        let app = Dashboard {
            selected,
            screen: Screen::new(
                ScreenKind::Overview,
                "",
                vec![Section::Field {
                    label: "Configured as".into(),
                    value: principal.into(),
                }],
            ),
            ..Dashboard::default()
        };
        let buffer = render(&app, 100, 32);
        for x in [0, 28] {
            assert_eq!(buffer[(x, 1)].symbol(), "┌");
        }
        let narrow = render(&app, 48, 12);
        assert!((0..48)
            .map(|x| narrow[(x, 1)].symbol())
            .collect::<String>()
            .contains(keycap));
        let footer: String = (0..100).map(|x| buffer[(x, 31)].symbol()).collect();
        assert!(footer.contains("Enter"));
        assert!(
            footer.contains(keycap),
            "Enter did not name selected action"
        );
    }
}

fn contrast(a: Color, b: Color) -> f64 {
    fn luminance(color: Color) -> f64 {
        let (r, g, b) = rgb(color, (0, 0, 0));
        let linear = |c: u8| {
            let x = f64::from(c) / 255.0;
            if x <= 0.04045 {
                x / 12.92
            } else {
                ((x + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    }
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}
fn rgb(color: Color, fallback: (u8, u8, u8)) -> (u8, u8, u8) {
    match color {
        Color::Rgb(r, g, b) => (r, g, b),
        Color::Indexed(n @ 16..=231) => {
            let n = n - 16;
            let channel = |v| if v == 0 { 0 } else { 55 + 40 * v };
            (channel(n / 36), channel(n / 6 % 6), channel(n % 6))
        }
        Color::Indexed(n @ 232..=255) => {
            let n = 8 + 10 * (n - 232);
            (n, n, n)
        }
        _ => fallback,
    }
}
fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
fn svg(buffer: &Buffer) -> String {
    let area = buffer.area();
    let mut output = format!("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{}\" height=\"{}\" viewBox=\"0 0 {} {}\"><rect width=\"100%\" height=\"100%\" fill=\"#0a101c\"/><g font-family=\"JetBrains Mono,DejaVu Sans Mono,monospace\" font-size=\"14\" xml:space=\"preserve\">", u32::from(area.width)*9, u32::from(area.height)*18, u32::from(area.width)*9, u32::from(area.height)*18);
    for y in 0..area.height {
        for x in 0..area.width {
            let cell = &buffer[(x, y)];
            let mut fg = rgb(cell.fg, (221, 231, 246));
            let mut bg = rgb(cell.bg, (10, 16, 28));
            if cell.modifier.contains(Modifier::REVERSED) {
                std::mem::swap(&mut fg, &mut bg);
            }
            let (r, g, b) = bg;
            write!(
                output,
                "<rect x=\"{}\" y=\"{}\" width=\"9\" height=\"18\" fill=\"rgb({r},{g},{b})\"/>",
                u32::from(x) * 9,
                u32::from(y) * 18
            )
            .unwrap();
            let (r, g, b) = fg;
            let weight = if cell.modifier.contains(Modifier::BOLD) {
                "bold"
            } else {
                "normal"
            };
            write!(output, "<text x=\"{}\" y=\"{}\" fill=\"rgb({r},{g},{b})\" font-weight=\"{weight}\">{}</text>", u32::from(x)*9, u32::from(y)*18+14, xml(cell.symbol())).unwrap();
        }
    }
    output.push_str("</g></svg>");
    output
}

#[test]
#[trace("FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-18")]
fn signing_progress_and_help_are_distinct_from_the_exact_request() {
    let app = Dashboard {
        color: true,
        screen: Screen::choice(
            ScreenKind::Confirm,
            "Review the exact request",
            vec![
                Section::SigningStep {
                    current: 2,
                    total: 2,
                },
                Section::ExactText("Action: approve EA-244".into()),
                Section::Note("Touch your key".into()),
                Section::Status {
                    label: "Device".into(),
                    value: "Check connection".into(),
                    tone: Tone::Caution,
                },
            ],
            &["Sign this exact request", "Back"],
        ),
        ..Dashboard::default()
    };
    let wide = render(&app, 110, 30);
    let visible = text(&wide);
    for value in [
        "✓ Companion key",
        "◆ Primary key",
        "Action: approve EA-244",
        "Touch your key",
        "Check connection",
    ] {
        assert!(visible.contains(value), "{value} missing in {visible}");
    }
    for background in [Color::Rgb(24, 37, 51), Color::Rgb(50, 41, 30)] {
        assert!(wide.content().iter().any(|cell| cell.bg == background));
    }
    let narrow = text(&render(&app, 48, 12));
    assert!(
        narrow.contains("Action: approve EA-244") && narrow.contains("Sign this exact request")
    );
    assert!(!narrow.contains("◆ Primary key"));
}
