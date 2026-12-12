// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Agent-IX

use super::*;
use ix_trace_rs::trace;
use KeyCode::*;

#[derive(Default)]
struct DraftModel {
    mode: usize,
    name: String,
    extra: String,
    blocked: bool,
    help: Screen,
}
impl Draft for DraftModel {
    fn title(&self) -> &'static str {
        "Test"
    }
    fn submit(&self) -> &'static str {
        "Review"
    }
    fn fields(&mut self) -> Vec<Field<'_>> {
        let extra = self.mode == 1;
        let mut fields = vec![
            choice("Mode", &mut self.mode, ["Single", "Dual"], "Type"),
            text("Name", &mut self.name, "Public").atom(),
        ];
        if extra {
            fields.push(text("Other", &mut self.extra, "Required"));
        }
        fields
    }
    fn blocked(&self) -> Option<String> {
        self.blocked.then(|| "Unavailable".into())
    }
    fn details(&self) -> Option<&Screen> {
        Some(&self.help)
    }
}

#[test]
#[trace("FR-007-AC-5", "FR-007-AC-7", "FR-007-AC-10")]
fn every_submit_path_checks_exactly_the_visible_fields_and_route() {
    for mode in 0..2 {
        for name in ["", "not an atom", "alice"] {
            for extra in ["", "key"] {
                for blocked in [false, true] {
                    let mut draft = DraftModel {
                        mode,
                        name: name.into(),
                        extra: extra.into(),
                        blocked,
                        ..Default::default()
                    };
                    let mut app = Dashboard::default();
                    let mut editor = Editor::default();
                    // Jump directly to review, skipping per-field validation.
                    editor.key(&mut draft, &mut app, BackTab);
                    let submit = editor.focus;
                    let result = editor.key(&mut draft, &mut app, Enter);
                    let invalid = if name != "alice" {
                        Some(1)
                    } else if mode == 1 && extra.is_empty() {
                        Some(2)
                    } else {
                        None
                    };
                    let accepted = invalid.is_none() && !blocked;
                    assert_eq!(
                        result,
                        if accepted {
                            Interaction::Submit
                        } else {
                            Interaction::Pending
                        }
                    );
                    assert_eq!(editor.focus, invalid.unwrap_or(submit));
                    assert_eq!(editor.error.is_some(), !accepted);
                    assert_eq!(draft.name, name);
                    assert_eq!(draft.extra, extra);
                }
            }
        }
    }
}

#[test]
#[trace("FR-007-AC-1", "FR-007-AC-5", "FR-007-AC-6", "FR-007-AC-7")]
fn all_focus_positions_handle_navigation_and_details_without_draft_changes() {
    for mode in 0..2 {
        let mut draft = DraftModel {
            mode,
            name: "alice".into(),
            extra: "key".into(),
            ..Default::default()
        };
        let len = draft.fields().len() + 1;
        for focus in 0..len {
            let mut app = Dashboard::default();
            let mut editor = Editor {
                focus,
                ..Default::default()
            };
            for (down, up) in [(Down, Up), (Tab, BackTab)] {
                editor.key(&mut draft, &mut app, down);
                assert_eq!(editor.focus, (focus + 1) % len);
                editor.key(&mut draft, &mut app, up);
                assert_eq!(editor.focus, focus);
            }
            for close in [Esc, Enter, F(2)] {
                for key in [F(2), Right, Down, Char('q'), Backspace, PageDown, close] {
                    assert_eq!(editor.key(&mut draft, &mut app, key), Interaction::Pending);
                }
                assert!(!editor.detail);
                assert_eq!(app.scroll, 0);
                assert_eq!(editor.focus, focus);
                assert_eq!(
                    (draft.mode, draft.name.as_str(), draft.extra.as_str()),
                    (mode, "alice", "key")
                );
            }
            assert_eq!(editor.key(&mut draft, &mut app, Esc), Interaction::Back);
        }
    }
}

#[test]
#[trace("FR-007-AC-5", "FR-007-AC-6")]
fn public_text_is_bounded_and_never_interprets_navigation_letters_as_commands() {
    let mut draft = DraftModel::default();
    let mut app = Dashboard::default();
    let mut editor = Editor {
        focus: 1,
        ..Default::default()
    };
    for c in (0..=255)
        .filter_map(char::from_u32)
        .chain(['🗝', '\u{202e}'])
    {
        assert_eq!(
            editor.key(&mut draft, &mut app, Char(c)),
            Interaction::Pending
        );
    }
    assert_eq!(draft.name, (' '..='~').collect::<String>());
    draft.name = "x".repeat(4095);
    for key in [Char('q'), Char('j'), Char('k')] {
        editor.key(&mut draft, &mut app, key);
    }
    assert_eq!(draft.name.len(), 4096);
    assert!(draft.name.ends_with('q'));
    editor.key(&mut draft, &mut app, Backspace);
    assert_eq!(draft.name.len(), 4095);
}

#[test]
#[trace("FR-007-AC-5", "FR-014-AC-2")]
fn atom_and_fingerprint_validation_agree_with_the_public_contract_at_boundaries() {
    for (mut value, valid) in [
        ("a".repeat(256), true),
        ("a".repeat(257), false),
        ("a b".into(), false),
        ("@._:/+-".into(), true),
        ("*".into(), false),
    ] {
        assert_eq!(text("Name", &mut value, "").atom().issue().is_none(), valid);
    }
    for (count, end, valid) in [
        (42, 'A', true),
        (41, 'A', false),
        (43, 'A', false),
        (42, 'B', false),
        (42, '=', false),
    ] {
        let mut value = format!("SHA256:{}{}", "A".repeat(count), end);
        assert_eq!(
            text("Key", &mut value, "").fingerprint().issue().is_none(),
            valid
        );
    }
}
