---
id: ADR-001
title: Shared semantic and operation boundaries
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-001', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-002', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-003', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-004', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-005', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-006', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-007', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-008', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/NFR-001', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-010', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/ADR-004', type: relates_to}
---
# ADR-001: Shared semantic and operation boundaries

## Status

Accepted. EA-175 independent design dispositions accepted the product design and the confined process amendment at 921da3c. The library owns these boundaries; platform qualification remains explicit.

ADR-004 governs retry: a signing attempt that produced no signature may be retried on an explicit human request, as a new attempt with a new operation id. No resume or completion route signs again, and every attempt follows the ticket rules.

## Context

EA, future relay/CLI consumers, the terminal product and later native helpers must agree on signed meaning, observation provenance and interrupted-operation behavior. Caller text, request-controlled trust and mutable stage assignments would permit those routes to disagree.

## Decision

`statement` owns the strict statement/request/response and RFC8785 rendering binding (FR-001). `session` owns fixed artifact identities, exclusive locking, one operation-kind transition definition and independent operator reports (FR-004). `identity` binds exact local enrollment to policy bytes and durable publication intent (FR-005). `ReplayStore` persists nonce consumption and receiver-clock high-water before acceptance (FR-002).

`openssh` owns bounded process execution and independent check/trust observations while delegating SSH formats and cryptography to OpenSSH (FR-003). Public EA declared metadata has one shared owner in `authenticator`; private handles remain separate. The CLI uses ix-cli-kit streams, exits, configuration and provenance (FR-006). The TUI uses the same workflow and yields exclusive local terminal ownership for masked OpenSSH prompts (FR-007, NFR-001). `EvidenceExport` is a named public allowlist and rechecks without replay consumption (FR-008).

The discrete process, state machines and session contract under `spec/objects` define guards and crash boundaries. AD-001 records their runtime/data views. Protocol bytes are fixed by the golden vectors under `spec/assurance`, which tests read in place; reader guides and diagrams live in filament-docs.

## Consequences

The observation/enrollment model is the always-available library baseline. Optional `policy` adds the verifier-policy byte decoder and digest with their JSON, canonicalization and hash libraries. Optional `runtime` implies policy and enables statement/process/storage/workflow APIs; optional `cli` implies runtime and adds the CLI/TUI, argument parsing and shared CLI kit. Defaults select cli. Build provenance uses the kit only with cli; runtime-only provenance is explicitly unknown. This allows EA's own process host to consume shared pure observations without changing its Clap feature graph (FR-010).

No resume route generates/signs again. Publication interruption retains one exact target and reconciles without writes; an explicit continuation creates only absent matching files. A lost native result remains OutcomeUnknown. Diagnostic gesture, declared class, bound renderer and trusted display remain independent; unqualified helper/display capabilities refuse.

## Alternatives Considered

- Separate CLI/TUI payloads or state assignments would duplicate decisions and leave the sibling route unprotected.
- Collecting secrets inside the parent would add a second credential-handling boundary and transcript risk; inherited OpenSSH terminal prompts keep masking and device waits local.
- Treating any successful signature or declared enrollment as trusted-display evidence would make a claim unsupported by the measured hardware.
