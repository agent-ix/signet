---
id: FR-011
title: Guarded one-request agent qualification
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - target: ix://agent-ix/signet/FR-004
    type: references
  - target: ix://agent-ix/signet/FR-009
    type: references
  - target: ix://agent-ix/signet/signet_key_capability_machine
    type: references
  - {target: 'ix://agent-ix/signet/signet_agent_qualification_machine', type: references}
---
# FR-011: Guarded one-request agent qualification

## Description

When the software qualification route receives an exact agent signing request, Signet SHALL persist the common session's attempted-work checkpoint before granting its sole signing operation.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-011-AC-1 | The existing OpenSSH route and the qualification route use one common preflight for request claim, selected tool, immutable artifacts, enrollment, fresh policy and signer capability. A one-shot, nonserializable work ticket is returned only after Begin and its durable save succeed; save failure grants no signing callback. No external session mutation or second journal is exposed. | Test |
| FR-011-AC-2 | A ticket is bound to the owning session/operation, exact canonical Request, enrolled public key and expected fingerprint. Preparation drift, stale/duplicate completion and cross-session completion cannot authorize work. Consuming completion retains an observed child exit independently in command_exit and projects certainty through the common AttemptOutcome into the signing transition table. Unknown completion persists UnknownInteraction and returns its failure without automatic reconciliation or response; a known exit 0 remains 0 even when cancellation makes the outcome unknown. Only later explicit reconciliation may verify a late signature. Crash, abandonment or cancellation after ticket issuance cannot permit a second Begin with that ticket or a signing replay on resume; only the explicit retry of FR-004-AC-21 admits another attempt, under a new operation id that stale tickets do not match. | Test |
| FR-011-AC-3 | Before ticket issuance, the agent route accepts only the enrolled plain P256 public key, zero flags and bytes equal to ssh-key's SSHSIG signing input for the exact common canonical Request, common namespace, SHA512 and empty reserved field. Wrong key, data, namespace/hash/reserved binding, flags, certificates, extensions and a second sign request produce no additional ticket or signing callback. | Test |
| FR-011-AC-4 | Transport uses maintained typed SSH message decoding/encoding with complete frame consumption, a 16 KiB outer frame cap checked before body accumulation, at most four connections and eight received frames per operation, and one live connection. Before typed decoding, a frame must equal a library-encoded approved identity query or the exact approved SignRequest. Oversized, truncated, trailing and malicious inner-length frames refuse without ticket issuance or speculative inner-length allocation. | Test |
| FR-011-AC-5 | One operation owns at most one agent signing child and one signing callback; common tool/policy inspection retains its existing bounded commands. Monotonic overall and phase deadlines bound accept/read/reply/child waits; stdout and stderr each retain at most 64 KiB. Cancellation closes the endpoint and stops and joins child/tasks before return. The admission check occurs after repeated preflight, immediately before Begin; cancellation winning that check leaves NotStarted and grants no work. After Begin, cancellation winning the pre-grant or post-verification completion check records OutcomeUnknown without discarding an independently observed child exit or operator report. No transparent retry, automatic reconciliation or same-invocation late success follows. Teardown captures one absolute deadline at entry, clamped to overall remaining time; bounded output cleanup cannot start a fresh timeout afterward. | Test |
| FR-011-AC-6 | Stock ssh-keygen obtains a valid SSHSIG through the real transport and the common verifier accepts it against the unchanged Request. The software fixture secret is unavailable as a sibling private key or file supplied to ssh-keygen, and the test observes exactly one validated ticket and signing callback. Evidence declares Software, unknown UP/UV and false helper enrollment/trusted-display claims. | Test |
| FR-011-AC-7 | The production biometric ABI sign route continues to return Unqualified before native key access, authentication, ticket issuance or journal start. Neither software qualification nor an injection hook enables a native backend, trusted display, measured prompt capacity, OS isolation or executing-build attestation. | Test |

## Dependencies

[Durable sessions](FR-004-sessions.md) own persistence and replay prevention; [OpenSSH evidence](FR-003-openssh.md) owns signature verification. [The preparation boundary](FR-009-macos-qualification.md) retains its refusing native route and shared renderer. [The transport decision](../architecture/ADR-003-guarded-agent-qualification.md) defines the proposed APIs and admission/decoder bounds. Request/Response v2 with a one-key set, the 1 MiB document limits and 64 KiB signature limit apply. Software evidence does not discharge hardware qualification.
