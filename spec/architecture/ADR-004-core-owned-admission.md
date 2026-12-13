---
id: ADR-004
title: Core owned admission, evidence and recovery
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-004', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-012', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-013', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/NFR-002', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-014', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/ADR-001', type: relates_to}
  - {target: 'ix://agent-ix/signet/ADR-003', type: relates_to}
---
# ADR-004: Core owned admission, evidence and recovery

## Status

Accepted.

## Context

The isolated harness exercises admission and recovery through the same public
interfaces as an operator. Its separate Cargo workspace owns the stand-in tool
and fake provider. The image selects the five integration targets with
`image-tests`. They run as ordinary tests after the runtime containment check.
Docker supplies no network, host device or capability. Host checks compile those
targets without executing them and run only device-free tests. No product
feature selects a fake authenticator. The release check excludes harness
dependencies and test binaries. Automated results and operator attestations
remain separate in the [path matrix](../assurance/path-matrix.md).

Two drivers, the command line and the terminal view, share one set of saved operations. Admission decided in each driver lets them disagree, lets a refusal arrive after a durable effect and leaves crash points with no way out. A claim taken from the operator's chosen mode is not evidence, and a signature that verifies cryptographically does not by itself show the human presence the enrolled mode promises.

## Decision

The core owns admission. Each operation kind has its own state type, and one function applies an event and commits it. A prepared child or a fresh-policy answer is a snapshot that proves a check ran; the commit that uses a fact reads it again and is the authority. Persisted state is the one authority value that is deserialized: its tagged decoder is the validator of stored records. Forbidden combinations are covered by a test over every enumerated kind, state and event.

Signing capability is a layered, observed value. Device facts are advisory and outside it.

Acceptance requires the presence flags of the receiver's enrolled mode.

Creating a request is separate from creating a signing session: a requester needs no local identity, capability or session. A signer imports the request file. A receiver or requester obtains the signer's public enrollment and confirms it into its own verifier policy.

A signing attempt that produced no signature may be retried by an explicit human action while the request is unexpired. Each attempt has its own request and signature files, so a child left by an earlier attempt cannot touch a later one. Every generation and signing wait is bounded. A verified session is terminal and reads change nothing. A session with no onward operation is archived, keeping its request claim.

A signing child's stderr is passed through to the terminal and matched against fixed whole lines so a failure can name its layer; nothing but the class is kept.

A security-key child runs the provider helper Signet checked. Generation and signing run only at a local terminal; the product has no batch signing mode.

## Consequences

There is one saved-session and policy format; local state in any other form is reset by hand. Receivers refuse a signature without the required flags. Signing sessions have a retry and an archive operation; enrollment has archive only. A host whose OpenSSH has no loadable FIDO provider is refused before any PIN prompt, and can still verify.

## Alternatives Considered

- Treating flags as evidence only leaves a silent signature accepted as a human approval.
- A batch signing mode for tests would be a product path that exists for tests; a pseudo-terminal drives the real route instead.
- Making every failed attempt final forces a new request from the requester for a mistyped PIN.
- Gating on device queries would refuse hardware signing wherever the query tool is absent and would depend on state that changes between the query and the attempt.
- Matching nothing on stderr leaves every signing failure indistinguishable, since each exits 255.
