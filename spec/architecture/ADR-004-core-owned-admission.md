---
id: ADR-004
title: Core owned admission, evidence and recovery
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-004', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-012', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-013', type: realizes_requirement}
---
# ADR-004: Core owned admission, evidence and recovery

## Status

Proposed with EA-219; accepted when the pull request that carries it is accepted.

## Context

The command line and the terminal view each decided parts of admission. Refusals arrived after durable effects, some crash points had no way out, recorded claims could come from the operator's chosen mode, and a valid signature was accepted without the human presence the enrolled mode promises.

## Decision

The core owns admission. Each operation kind has its own state type, and one function applies an event and commits it. A prepared child or a fresh-policy answer is a snapshot that proves a check ran; the commit that uses a fact reads it again and is the authority. Persisted state is the one authority value that is deserialized: its tagged decoder is the validator of stored records. Forbidden combinations are covered by a test over every enumerated kind, state and event.

Signing capability is a layered, observed value. Device facts are advisory and outside it.

Acceptance requires the presence flags of the receiver's enrolled mode.

A signing attempt that produced no signature may be retried by an explicit human action while the request is unexpired. A verified session is terminal and reads change nothing. A session with no onward operation is archived, keeping its request claim.

A signing child's stderr is passed through to the terminal and matched against fixed whole lines so a failure can name its layer; nothing but the class is kept.

## Consequences

Saved-session and policy formats may change; before release the operator resets local state by hand. Receivers refuse signatures that earlier builds accepted without the required flags. Signing sessions have a retry and an archive operation; enrollment has archive only. A host whose OpenSSH has no loadable FIDO provider is refused before any PIN prompt, and can still verify.

## Alternatives Considered

- Treating flags as evidence only leaves a silent signature accepted as a human approval.
- Making every failed attempt final forces a new request from the requester for a mistyped PIN.
- Gating on device queries would refuse hardware signing wherever the query tool is absent and would depend on state that changes between the query and the attempt.
- Matching nothing on stderr leaves every signing failure indistinguishable, since each exits 255.
