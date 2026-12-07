---
id: US-002
title: Set up Signet
type: US
relationships:
  - {target: 'ix://agent-ix/signet/FR-005', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-006', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/FR-007', type: satisfied_by}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: exercises}
  - {target: 'ix://agent-ix/signet/signet_operator_process', type: exercises}
---
# US-002: Set up Signet

## Story

**As an** approval operator
**I want** to install Signet, choose where it keeps state and which OpenSSH it uses, and see what that choice can do
**So that** I know which signing routes will work before I start one.

## Context

Actions: install; `--help` and `--version`; no command (terminal view or help); `--home`, `--keygen`, `--config`, `--json`, `--plain`; `setup`; terminal launch, overview, menu keys, scrolling and quit.

## Acceptance Examples (Illustrative)

- US-002-EX-1: The capability report states each key type and route with its reason, writes nothing and prompts for nothing (FR-005-AC-6, FR-005-AC-10).
- US-002-EX-2: A tool without a FIDO provider shows security-key routes as unavailable and says to select another build (FR-005-AC-10).
- US-002-EX-3: A missing or malformed named config refuses (FR-006-AC-3).
- US-002-EX-4: `--json` without a command refuses; plain or non-terminal use never starts the terminal view (FR-006-AC-2, FR-007-AC-2).
- US-002-EX-5: A damaged policy is shown as needing attention, never as not configured (FR-007-AC-9).
- US-002-EX-6: Quit from the dashboard, or Ctrl-C from any reading state, restores the terminal and changes nothing (FR-007-AC-1, FR-007-AC-13).

## Traceability (Informative)

Transitions: capability `observe_key_type`, `observe_provider`, `observe_native_library`; terminal `select_action`, `finish`, `quit`. No criterion covers installation itself.
