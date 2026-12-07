---
id: FR-006
title: CLI contract
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_request', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_verifierpolicy', type: references}
---
# FR-006: CLI contract

## Description

When a command runs, Signet SHALL use ix-cli-kit exits, streams, config precedence and build provenance.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-006-AC-1 | Setup, enroll, request, sign, response, retry, archive, verify, reevaluate, status, resume, trust export, trust import and evidence export have typed machine-readable results on stdout and diagnostics on stderr. | Test |
| FR-006-AC-2 | Exits are kit 0 success, 1 complete qualified payload, 2 refusal, 3 invalid input and 4 internal failure; JSON/piped/plain output contains no ANSI or spinner bytes. | Test |
| FR-006-AC-3 | Explicit flag overrides SIGNET_HOME/SIGNET_KEYGEN/SIGNET_VERIFIER_POLICY, then named JSON config file, then defaults; malformed named config or verifier policy refuses. `SIGNET_VERIFIER_POLICY` holds the path of a policy file, never policy text. | Test |
| FR-006-AC-4 | Version and help agree and identify source revision/state using kit provenance. | Test |
| FR-006-AC-5 | File requests/responses share strict library types and cannot select verifier trust, verifier policy, tool paths or audience. | Test |
| FR-006-AC-6 | Status lists every session directory; a locked, unreadable or inconsistent one appears as its own typed entry and the others are still listed. | Test |
| FR-006-AC-7 | While an interactive child owns the terminal, an interrupt reaches the child and the parent survives to reap it and record the outcome, in the command line as in the terminal view. | Test |
| FR-006-AC-8 | `response --session --output` writes the Response of a verified session again to a fresh file without signing. | Test |
| FR-006-AC-9 | An output path that cannot be created fresh refuses before any session, claim, signature or other effect. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
