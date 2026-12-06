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
| FR-007-AC-1 | Default terminal launch renders stage, details, next action and keyboard footer with restrained semantic colors; arrow/jk/Enter/Esc/q navigate and NO_COLOR removes semantic color. | Test |
| FR-007-AC-2 | Noninteractive work renders a ticking progress indicator; JSON/non-TTY/plain mode never starts a TUI. | Test |
| FR-007-AC-3 | Before interactive OpenSSH, raw mode and alternate screen are suspended, child exclusively inherits local terminal, and the UI restores on success, failure and cancellation. | Test |
| FR-007-AC-4 | PIN and file passphrase entry use OpenSSH non-echo prompts; UI explains file passphrase, FIDO PIN/biometric and touch separately; no secret collection/caching is implemented. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
