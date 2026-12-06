---
id: FR-007
title: Guided terminal experience
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
---
# FR-007: Guided terminal experience

## Description

While an interactive terminal is available, Signet SHALL guide the operator with keyboard navigation and clear next actions.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-007-AC-1 | Default terminal launch renders stage, details, next action and a contextual keyboard footer; arrow/jk/Enter/Esc/q navigate. NO_COLOR leaves every foreground and background unset while retaining text, status glyphs and bold/inverse focus. | Test |
| FR-007-AC-2 | Noninteractive work renders a ticking progress indicator; JSON/non-TTY/plain mode never starts a TUI. | Test |
| FR-007-AC-3 | Before interactive OpenSSH, raw mode and alternate screen are suspended, child exclusively inherits local terminal, and the UI restores on success, failure and cancellation. | Test |
| FR-007-AC-4 | PIN and file passphrase entry use OpenSSH non-echo prompts; UI explains file passphrase, FIDO PIN/biometric and touch separately; no secret collection/caching is implemented. | Test |
| FR-007-AC-5 | Welcome, setup, public-field form, choice, progress, confirmation, result, error, session and evidence views share one IX palette: orbital blues 60/67/75/117, deep blue-gray layered surfaces and muted red 167 for typed errors. Sections distinguish headings, labels, values, notes and explicit status evidence; arbitrary text never selects a status or trust tone. Selected controls and help keycaps have explicit foreground/background pairs with at least 4.5:1 contrast in color mode. | Test |
| FR-007-AC-6 | At 100x32 and 48x12, the active form input or selected choice and contextual controls remain visible; the narrow layout prioritizes the active panel. PageUp/PageDown scroll details one rendered row at a time in dashboard, forms, choices and confirmations so every wrapped row is reachable, with a visible position indicator when content overflows. Smaller rectangles render without panic. Exact signing text remains an opaque unchanged value, scrollable in confirmation and passed unchanged to the OpenSSH handoff; terminal control characters in externally supplied text cannot inject styling. | Test |
| FR-007-AC-7 | Esc in a public-field form, choice, session picker or pre-operation confirmation returns to the dashboard as neutral Back navigation without a failure banner. Dashboard Esc may exit. Device failures and interrupted or ambiguous signing remain typed failures with retained recovery state. No persistent secret/trusted-display disclaimer is rendered; secret-entry instructions appear locally at the OpenSSH handoff. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
