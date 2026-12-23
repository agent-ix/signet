---
id: FR-010
title: Independent observation and runtime feature boundaries
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_authenticatorclass', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_flags', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_tier', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_verifierpolicy', type: references}
---
# FR-010: Independent observation and runtime feature boundaries

## Description

When a consumer disables default features, Signet SHALL expose shared pure observation and declared-enrollment APIs independently of its process, storage and CLI runtime dependencies.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-010-AC-1 | A separate library consumer with default-features=false can use the existing openssh observation/gesture/fingerprint paths and authenticator metadata paths. Its host normal/build dependency closure excludes clap, tempfile, ratatui, crossterm, ix-cli-kit, signal-hook, uuid, serde_json, serde_jcs, sha2 and thiserror; provider dev-dependencies do not participate in this assertion. | Test |
| FR-010-AC-2 | The runtime feature supplies statements, process execution, errors, identity, sessions and workflows with their runtime dependencies, while its host normal/build closure excludes CLI dependencies clap, ratatui, crossterm, ix-cli-kit and signal-hook. | Test |
| FR-010-AC-3 | Default features enable cli and runtime, preserving the product APIs, binary, terminal workflow and provenance. The signet binary requires cli; ix-cli-kit build-time provenance is absent without cli. | Test |
| FR-010-AC-4 | Feature separation preserves the shared observer's independent fingerprint/gesture and auxiliary-failure behavior, first-valid legacy flags policy, canonical fingerprint predicate, all four declared classes, strict authenticator-enrollment v2 fields, rules and bounds and absent enrollment_commit omission. Existing public import paths keep one type/function definition. | Test |
| FR-010-AC-5 | With default-features=false a consumer can use KeyType, Tier, the tier function, the AlgorithmRule type with every rule check of FR-016-AC-2, the deferral of a rule's post-quantum requirement before a cut-over, the strength judgment, the VerifierPolicy type with its checks, 64 KiB length bound and rule in force, the grading function over signature observations and the authenticator-enrollment v2 types, with the dependency closure of FR-010-AC-1. For each enrolled role the grading function takes the enrolled key type, fingerprint and required presence flags. | Test |
| FR-010-AC-6 | A consumer with default-features=false and features = ["policy"] gets the VerifierPolicy byte decoder, which applies the length bound before reading, the policy digest and the PolicySource and AppliedPolicy types. Its host normal/build dependency closure adds only serde_json, serde_jcs, sha2 and their dependencies to that of FR-010-AC-1. The runtime feature enables policy, so Signet and another verifier use one decoder and one digest. | Test |
| FR-010-AC-7 | `identity` adds token checks, key enrollment and push evidence to `runtime`; `identity-http` adds the provider transport and login; `ca` adds the `signet-ca` binary. None is a default feature. The closures of the default, `policy`, `runtime` and `identity` selections hold no HTTP client or TLS library. The scripted provider needs `test-support`, and the release check fails for a release that enables it. | Test |

## Dependencies

FR-003 owns observation semantics. FR-006 owns CLI behavior. The EA consumer retains its process host and trust snapshots; this feature boundary does not adopt Signet process bounds in EA or change Request/Response v2, native helper ABI, hardware qualification or declared trust claims. Dependency revisions remain unchanged.
