---
id: FR-005
title: Setup and enrollment
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keycapability', type: references}
  - {target: 'ix://agent-ix/signet/signet_key_capability_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: references}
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
| FR-005-AC-6 | The prerequisite report, in setup output and the terminal capability view, states one KeyCapability value for ed25519-sk, ecdsa384-sk, mldsa44-ed25519 and mldsa87-p384, determined by the key capability machine from the selected tool's observed responses, never from a version string or the tool's path. Detection writes no key, reads no ssh configuration file, loads no FIDO provider, contacts no device and prompts for nothing. | Test |
| FR-005-AC-7 | Generation and enrollment refuse as unavailable unless the signer mode's capability is available; a refused enrollment creates no session and starts no generation or import. | Test |
| FR-005-AC-8 | Every generation command names its key type explicitly with -t, so the tool's default type never selects an enrolled key. | Test |
| FR-005-AC-9 | A recognized security-key type is available only when the ssh beside the resolved ssh-keygen, run with -G -F none, exits zero and prints exactly one securitykeyprovider line with the value internal, and a provider helper found beside that installation answers an unknown option with its usage and exit 1. The value $SSH_SK_PROVIDER, or a found helper that answers otherwise, yields no_fido_provider. A missing sibling ssh, a nonzero exit, an absent or repeated line and any other value yield undetermined; no other ssh, version string or path substitutes. An unfound helper is reported as unchecked. A type that is not a security-key type needs no provider answer. | Test |
| FR-005-AC-10 | A capability refusal has code unavailable. Its message names the missing capability, being the key type or the FIDO security key provider, and the selected tool path, and its context carries capability and keygen. A provider refusal also tells the operator to select an OpenSSH build with a built-in FIDO provider, naming no path of another build. The setup report and terminal capability view state the same reason for each refused route. | Test |
| FR-005-AC-11 | The only external FIDO provider Signet passes to OpenSSH is /usr/lib/ssh-keychain.dylib, only for macos_native, which is available only on macOS with that file present; it never makes another mode available. An ambient SSH_SK_PROVIDER, SSH_SK_HELPER or SSH_AUTH_SOCK value selects no provider, helper or agent for a Signet child. | Test |
| FR-005-AC-12 | Key generation, signing and the session begin transition each require a signer capability value that only the capability guard constructs and that names its ssh-keygen path and signer mode. A capability for another tool or mode refuses before any child process starts, and begin has no route that omits the capability. | Test |
| FR-005-AC-13 | An enrollment session is created only after principal, route fields, capability, prompt route and a fresh policy directory have been checked; declining or leaving before creation leaves no session. | Test |
| FR-005-AC-14 | Native import records the identity, public digest and ready_to_publish in one save with no intermediate checkpoint. | Test |
| FR-005-AC-15 | Native import records an identity only when the public key type is exactly sk-ecdsa-sha2-nistp256@openssh.com and the selected tool reads the file; any other type refuses. The authenticator class stays declared, since the type does not distinguish a Secure Enclave key from another P-256 security key. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
