---
id: FR-021
title: Signet purpose proof for a native Git tag
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/FR-001', type: references}
  - {target: 'ix://agent-ix/signet/FR-003', type: references}
  - {target: 'ix://agent-ix/signet/FR-007', type: references}
  - {target: 'ix://agent-ix/signet/FR-014', type: references}
  - {target: 'ix://agent-ix/signet/FR-015', type: references}
  - {target: 'ix://agent-ix/signet/FR-017', type: references}
---

# FR-021: Signet purpose proof for a native Git tag

## Description

When a caller supplies an annotated commit tag proposal and an expected
approval or release purpose, Signet SHALL bind a complete Signet Response v2
to the exact proposal and SHALL preserve native Git SSH signature verification.

## Behavior

The carrier-free payload is UTF-8, LF-terminated and at most 8,192 bytes.
The payload contains the annotated commit tag headers, a nonempty message,
and the final line `Signet-Tag-Mode: purpose-v1`. The Request uses Full v2,
the SHA-256 of these exact bytes, and the caller-selected audience and
purpose. Approval uses the existing repository and record fields. Release
uses the existing full tag ref and manifest digest with two to four exact
ordered subjects. The tag ref agrees with the proposal header.

The signer selects exactly one local registration matching the independent
public enrollment. It requires a YubiKey touch or touch-and-PIN primary and
a software `mldsa44_ed25519` companion. It checks the authoring window and
registration before invoking each signing operation. The terminal displays
the full canonical Request rendering for each purpose signature and displays
the exact carrier-free tag, proof digest and signer role for each native
signature. It does not return a tag on cancellation or signing refusal.

Signet signs each layer companion first and primary last. The purpose layer
uses the existing purpose namespace. It appends the canonical Response in
the closed `signet.git-tag-purpose-proof/v1` object on a
`Signet-Purpose-Proof: <base64>` line. The receiver checks canonical padded
standard base64 and RFC 8785 JSON. The companion signs the tag including
that line under `engineering-assurance-second-signature`. Git SSH signs
the result including the final `Second-Signature: <base64>` line under
`git`. The full tag is at most 2 MiB, the proof JSON at most 1 MiB and the
second signature carrier at most 16,384 characters.

Verification rejects duplicate and malformed carrier keys, version
mismatches, incorrect order, and mismatches in exact bytes, expected purpose
or audience. The caller verifies the original native transport separately.
The purpose verifier re-evaluates the Response with independently selected
enrollment, verifier policy and clock, preserving presence, verification and
grade observations. It does not refresh the authoring window or consume a
nonce when verifying a historical tag. The caller owns the overall native
and purpose acceptance decision, publication and repository policy.

## Acceptance criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-021-AC-1 | Decode a canonical proof with exactly two ordered signatures and recover the exact proposal bytes from an ordered native payload; malformed, duplicate, out-of-order, oversized or noncanonical carriers refuse. | Test |
| FR-021-AC-2 | A bridge purpose binds the exact payload and independently expected audience and purpose fields; approval cannot satisfy release or vice versa, and payload changes refuse. | Test |
| FR-021-AC-3 | Each signing layer uses exactly the independently enrolled companion and hardware primary, with purpose and native namespaces and byte coverage as specified; cancellation returns no native tag. | Test |
| FR-021-AC-4 | The purpose verifier preserves independently observed flags and grade for the dual enrollment, reports a closed historical request window, and neither accepts nor mutates replay state. | Test |
| FR-021-AC-5 | The locked TypeSpec build regenerates the closed private carrier schema, with no dependency on schema downloads at validation time. | Inspection |
| FR-021-AC-6 | Ordinary Git accepts the complete emitted tag with a valid native OpenSSH signature, and refuses a change to the signed purpose carrier. | Test |
| FR-021-AC-7 | The generated schema and Rust decoder agree offline on both purpose variants and on shared structural defects in the Response, roles, or purpose fields. | Test |

## Dependencies

FR-001 defines the typed purposes, canonical Request and display binding.
FR-003 defines the OpenSSH check and the observed gesture flags. FR-007 owns
the terminal. FR-014 and FR-015 define the public enrollment and ordered
signature set. FR-017 defines read-only re-evaluation.
