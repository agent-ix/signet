---
id: FR-014
title: Public enrollment hand-over
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-010', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publickey', type: references}
  - {target: 'ix://agent-ix/signet/signet_local_policy_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_certifiedkeys', type: references}
---
# FR-014: Public enrollment hand-over

## Description

When an approver's identity is to be trusted by a receiver, Signet SHALL carry it as a public enrollment the receiver confirms into its own policy.

A receiver that trusts a certificate authority imports
[CertifiedKeys](../objects/type-certifiedkeys.md) instead. The command line
offers this; the terminal view shows such a policy and does not create one.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-014-AC-1 | `trust export` writes, from a configured signer policy to a fresh file, the PublicEnrollment version 2: the principal and, for each key in key order, role, mode, key type, declared class, fingerprint and the exact allowed-signers line. It holds no handle, key file path, native identity reference or other local path, and two exports of one policy are byte-identical. | Test |
| FR-014-AC-2 | `trust import` creates a verifier policy in a fresh directory only when the receiver supplies an expected fingerprint for every key of the file and no other, and the expected mode and declared class of the primary, a companion's mode and class being software, each equal to the file's key of that role, each allowed-signers line is the canonical line of FR-015-AC-6 for the principal, the selected tool reports that fingerprint and that key type for its key, and the key list obeys the role and never-sole rules of FR-015. A missing or extra expectation, or a differing fingerprint, mode, class or key, is `identity/identity`; an unknown field, a line that is not canonical or names another principal, or a never-sole primary without a companion is `invalid/request`; oversize input is `oversized/request`. Each of these writes nothing. A directory is fresh when it does not exist, or is a private directory holding nothing but the policy lock file `lock`. Import takes a fresh directory, or one holding only what an import leaves: its two files, the lock and the staged file of a stopped write. Any other entry refuses `artifact/policy` and nothing is written. | Test |
| FR-014-AC-3 | A verifier policy authorizes verification and acceptance, with the required flags of its mode, and never signing, enrollment or publication. | Test |
| FR-014-AC-4 | An interrupted import, a killed process included, leaves a state from which repeating it with the same file creates only the missing exact file; different content in an existing file refuses `artifact/policy` without overwriting. Repeating a finished import of identical content succeeds and writes nothing. | Test |
| FR-014-AC-5 | Before confirming an import, either interface shows the principal and, for each key, its role, fingerprint, mode, key type, declared class, Tier and what that mode promises and does not promise. `trust import` without `--confirm` runs every check, shows this with the SHA-256 digest of the file's bytes and writes nothing; `--confirm <digest>` writes; it never prompts. Either interface writes only the bytes it previewed: a file whose digest differs from the confirmed one refuses `identity/identity` and writes nothing. The file carries no authority of its own: the receiver obtains every expected fingerprint separately from the file. | Test |
| FR-014-AC-6 | `trust import-certificates` stores a CertifiedKeys file and the path of the receiver's authority directory as one record, only when the certificates resolve now for at least one purpose the policy gives the subject and the claimed enrollment equals the certified keys. It previews and confirms as AC-5 states, and also shows the authority, the subject, the device, the purposes and the end. The policy authorizes verification and acceptance only, and each use resolves the certificates again. A failure to resolve refuses at layer policy or tool, never with code signature or replay. | Test |
| FR-014-AC-7 | An installed record is replaced only by certificates of the same authority, issuer, subject, principal, device and key set with a later end, resolved in full first. The replacement is one atomic write. Any other difference refuses `artifact/policy` and changes nothing. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); [local policy](../objects/signet-local-policy-machine.md).
