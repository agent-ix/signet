---
id: FR-005
title: Setup and enrollment
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
---
# FR-005: Setup and enrollment

## Description

When an operator configures a signer, Signet SHALL detect prerequisites and bind local trust to its exact public identity.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-005-AC-1 | Setup reports resolved OpenSSH/provider and explicit software, YubiKey and native capabilities without system installation; unavailable helpers stay unavailable. | Test |
| FR-005-AC-2 | Software fixture generation and YubiKey touch/UV/no-touch generation use OpenSSH; native imports require exact identity reference, handle and public fingerprint without inventory or creation retries. | Test |
| FR-005-AC-3 | Enrollment allowed-signers bytes and fingerprint/class metadata are digest-bound; absent or malformed trust refuses, and no label is treated as unique identity. | Test |
| FR-005-AC-4 | No destructive hardware cleanup is exposed; only session-owned local artifacts may be replaced atomically. | Test |
| FR-005-AC-5 | Enrollment has separate ready_to_publish and published states. Publishing requires the exact reconciled public identity into an explicitly selected fresh local policy; published identity and policy digest remain immutable on resume, and signing states cannot publish. | Test |
| FR-005-AC-6 | The prerequisite report, in setup output and the terminal capability view, states supported, unsupported or undetermined for ed25519-sk, ecdsa384-sk, mldsa44-ed25519 and mldsa87-p384, determined by the selected ssh-keygen's observed response to each explicit type, never from a version string. Detection writes no key, loads no FIDO provider, contacts no device and prompts for nothing. Supported means the tool recognizes the type, not that a provider or device works. | Test |
| FR-005-AC-7 | Generation and enrollment refuse as unavailable, naming the key type and selected tool path, unless the tool is observed to support the signer mode's key type; a refused enrollment creates no session. | Test |
| FR-005-AC-8 | Every generation command names its key type explicitly with -t, so the tool's default type never selects an enrolled key. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
