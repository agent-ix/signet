---
id: AD-001
title: Signet product process and protected boundaries
type: ArchitectureDescription
status: accepted
owner: Signet code lead
system: ix-signet library and signet CLI
relationships:
  - {target: 'ix://agent-ix/signet/FR-001', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-012', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-013', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-014', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-015', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-016', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-017', type: realizes}
  - {target: 'ix://agent-ix/signet/signet_golden_vectors', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/FR-002', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-003', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-004', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-005', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-006', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-007', type: realizes}
  - {target: 'ix://agent-ix/signet/FR-008', type: realizes}
  - {target: 'ix://agent-ix/signet/NFR-001', type: realizes}
  - {target: 'ix://agent-ix/signet/ADR-008', type: references}
  - {target: 'ix://agent-ix/signet/signet_attempt_process', type: references}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_operator_process', type: references}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
---
# Signet product process and protected boundaries

## System Boundary

The Rust library owns statements, rendering, exact identity references, guarded durable operations, OpenSSH observations and public evidence. CLI and TUI use those definitions. OpenSSH performs SSH key and signature operations. Version 2 signing and enrollment hand off secret entry to the local terminal or platform provider. In qualified integrated TUI generation, the TUI owns masked entry and sends bounded credentials over private inherited endpoints to isolated OpenSSH workers under [ADR-008](../architecture/ADR-008-integrated-registration.md) and NFR-001-AC-4 through NFR-001-AC-6. Receiver-owned local policy, clock, audience and replay store provide acceptance authority independently of the request. Trusted display is outside this boundary.

The hardware claim of an enrolled key stays declared. Proving it is out of scope: it would require a basic attestation with a certificate chain (self-attestation proves nothing) validated to a vendor root the receiver pins, with the intermediates supplied by the receiver; an allow-list of authenticator model identifiers; a fresh challenge chosen by the receiver and checked by it, since the stored attestation does not carry it; a match between the attested credential key and the enrolled public key; and a verifier for all of that. It would establish an authenticator model or batch at enrollment, not a person, one particular device or any later signature.

## Views

```mermaid
flowchart LR
  UI[CLI and TUI] --> Workflow
  Workflow --> Statement[Statement and renderer]
  Workflow --> Session[Locked version 2 session and transition table]
  Workflow --> Registration[Version 3 registration and role seals]
  Workflow --> Identity[Local identity policy]
  Workflow --> SSH[OpenSSH boundary]
  SSH --> Terminal[Exclusive local terminal and device]
  UI --> Input[Qualified masked terminal entry]
  Input --> Workers[Isolated generation and verification workers]
  Registration --> Workers
  Receiver[File response receiver] --> Verify[Independent trust, audience and time]
  Verify --> Replay[Atomic nonce consumption]
```

The process, two operation-kind state-machine views and internal contract are discrete catalog artifacts under `spec/objects`. The [golden vectors](golden-vectors.md) fix the exact version 2 statement, Request and signature-set bytes; session records store the same declared `Request`, `Enrollment` and `Provenance` types used by their readers. A fixed `ArtifactManifest` captures expected artifact identities and monotonic observed digests. The session record is publicly read-only; guarded event methods own stage mutation. Workflow validates event evidence before invoking a table row. The table's retry transitions are taken only on an explicit human request for the current step of a signing session whose attempt produced no signature; it has no cross-kind terminal transition. Admission, claims, flag requirements and read operations are owned by the core as recorded in ADR-004.

## Decisions

Separate `ready_to_publish`/`published` enrollment states from signature `verified`, since a public key is not possession evidence. Preserve observed child exit independently when artifacts later reconcile successfully. Keep operator action as a bounded report with no inferred updates. Use one typed transition table rather than repeated stage assignments; exhaustive negative tests cover every kind/state/event combination against hand-derived allowed rows.

Keep selected request, identity and tool/provider references immutable. Native import binds exact canonical references before begin. Resumption checks tool path/version/provider and observed public/signature digests. Generation and signing waits are bounded, with kill and reap at expiry. File transport has no request-controlled trust or tool paths. Local exact-request claims prevent duplicate signing operations under one home; replay acceptance remains receiver-owned and atomic.

Integrated registration keeps version 3 records outside version 2 discovery.
Before process release it saves the attempt and checked scope. A stopped scope
and an exact role seal authorize recovery, independently of process output.
Publication uses the same public policy format and binds both intended files
to the recorded identities and original destination.

## Risks

The reusable EA seam owns raw SSH observations and the declared-enrollment wire types. `observe_raw` has no expected-fingerprint input; the existing product `verify_raw` adds an exact comparison. Successful trust-verifier stdout lookup and trust-verifier gesture extraction are independent. EA's compatibility observer preserves first-valid diagnostic behavior while the strict product observer rejects ambiguity; failed auxiliary trust verification yields no gesture/fingerprint. Raw principal arguments preserve EA grammar, while signed statements retain their stricter printable-ASCII policy. EA keeps Git bytes/namespace, snapshots, trailers, wire verdicts, trusted-time policy and signing lifecycle. Shared metadata is engineering-assurance.authenticator-enrollment/v2 with role and key type per entry, allowed_signers_sha256 and omission of absent enrollment_commit; no private handle fields cross this boundary. Windows class is declaration only, not qualified support. `biometric_lockout` and `OutcomeUnknown` extend the shared typed lifecycle/error seam without introducing a helper implementation or automatic retry.

The code lead owns EA-201 consumer migration and platform qualification after this delivery. Mac helper owner owns future trusted-display measurement under EA-199; it remains unavailable. The session home protects against accidents/concurrent cooperative processes, not an attacker who can rewrite all private session files and execute arbitrary code as the same account. Existing imported native handle mutation is detected by public identity and actual signature verification, without reading private handle bytes. Review these limits before enabling a new platform/helper/transport, not on an invented calendar deadline.
