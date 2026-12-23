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
| FR-006-AC-1 | Setup, enroll, request, sign, response, retry, archive, verify, reevaluate, status, resume, trust export, trust import, evidence export, approval request, approval wait, approval exchange and the inbox commands have typed machine-readable results on stdout and diagnostics on stderr. | Test |
| FR-006-AC-2 | Exits are kit 0 success, 1 complete qualified payload, 2 refusal, 3 invalid input and 4 internal failure; `approval request` and `approval wait` add 10 denied and 11 no answer (FR-028); JSON/piped/plain output contains no ANSI or spinner bytes. | Test |
| FR-006-AC-3 | The CLI and guided hosts share one public home and ssh-keygen resolver. It selects no verifier enrollment. Explicit flag overrides SIGNET_HOME/SIGNET_KEYGEN/SIGNET_VERIFIER_POLICY, then JSON config file, then defaults. An explicit `--config` replaces the optional `~/.ix/signet/config.json`. Automatically discovered settings require absolute paths. Missing explicit config, malformed config or malformed verifier policy refuses. `SIGNET_VERIFIER_POLICY` holds the path of a policy file, never policy text. | Test |
| FR-006-AC-4 | Version and help agree and identify source revision/state using kit provenance. | Test |
| FR-006-AC-5 | File requests/responses share strict library types and cannot select verifier trust, verifier policy, tool paths or audience. | Test |
| FR-006-AC-6 | Status lists every session directory; a locked, unreadable or inconsistent one appears as its own typed entry and the others are still listed. | Test |
| FR-006-AC-7 | While an interactive child owns the terminal, an interrupt reaches the child and the parent survives to reap it and record the outcome, in the command line as in the terminal view. | Test |
| FR-006-AC-8 | `response --session --output` writes the Response of a verified session again to a fresh file without signing. | Test |
| FR-006-AC-9 | An output path that cannot be created fresh refuses `invalid/output` before any session, claim, signature or other effect. The check requires the target to be absent, symbolic links not followed, and a temporary file to be creatable in its parent, and leaves nothing at the target. An output appears whole or not at all and never replaces a file; a target that appears after the check is `storage/output`, and nothing already saved is lost. | Test |
| FR-006-AC-10 | A refusal is reported on stderr with its code and failing layer: in JSON as the kit diagnostic with `code` and `layer` fields, a failed attempt adding the session id, stage, child outcome and failure class; for people as `code/layer: message`. An argument error is `invalid/request`. A command that exits 1 writes its payload on stdout and its refusal on stderr. `reevaluate` exits 0 when the grade is approved and 1 otherwise. | Test |
| FR-006-AC-11 | `--policy` selects the policy directory of every command that uses one, else `<home>/policy`; no environment variable or config key selects it. `enroll --key-type` names the primary key type among those FR-015 admits for the mode. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
