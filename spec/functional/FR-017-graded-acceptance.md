---
id: FR-017
title: Graded acceptance and re-evaluation
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-001', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-007', type: satisfies}
  - {target: 'ix://agent-ix/signet/signet_type_grade', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_acceptanceverdict', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signatureobservation', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# FR-017: Graded acceptance and re-evaluation

## Description

When a receiver verifies a Response, Signet SHALL return a graded verdict with one observation per enrolled signature and consume a nonce only for an approved set.

When the receiver supplies `--timestamp-response` and `--timestamp-trusted-root`
together to `verify` or `reevaluate`, Signet SHALL check detached RFC 3161
evidence for an approved Response. Both inputs name local files. The receiver
selects the Sigstore trusted-root JSON independently of the received evidence.
Signet captures one regular trust file of at most 1 MiB with one to 32 TSA
authority chains. An invalid trust file refuses with `invalid` at the `policy`
layer before nonce consumption.

The regular DER RFC 3161 TimeStampResp file is bounded to 64 KiB. Its imprint covers
the exact Response file bytes used to decode the signature set, including every
signature and the original JSON formatting. Signet delegates imprint, CMS,
certificate chain and time-window verification to `sigstore_tsa::verify_timestamp_for_authority`
using only the configured authorities. Signet performs this verification
offline and requires a complete DER `TimeStampResp` with a status and token.
The verifier supports ECDSA P-256 and P-384 CMS signer keys for the TSA leaf.
A proof using an unsupported TSA signer key, such as RSA, yields
`rfc3161_unverified` under a structurally valid trust configuration.
The TSA certificate and authority validity are checked at the signed `genTime`
regardless of the current clock or later certificate expiration. This instant
attests that the exact set existed by then. The receiver may
archive the Response, proof, trust file and verdict. Before replay, the
receiver compares the retained proof and trust file bytes against the digests
in the independently retained original verdict.

On an approved grade with timestamp inputs, the CLI reports
`timestamp_trusted_root_sha256` for the captured root and either `trusted_at`
(UTC at whole-second precision) with `trusted_at_source` `rfc3161` and
`timestamp_response_sha256` identifying the exact verified DER bytes, or
`trusted_at_missing` `rfc3161_missing` or `rfc3161_unverified`. No timestamp
fields appear on a lower grade or with neither flag. The evidence does not
affect signature grading, the receiver clock, the approval window or replay
decisions. The Request, Response and signed bytes retain their existing form.

A receiver may also state the purpose kind and subject digest it expects. Without
an expected purpose, acceptance and re-evaluation refuse a CLI denial
([FR-029](FR-029-signed-denial.md)), because its approved grade would read as
an approval.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-017-AC-1 | Verification observes every role of the receiver's enrollment, in signing order, and continues after a failing signature, so the verdict holds one SignatureObservation per enrolled role; a role with no signature in the set is observed as absent. | Test |
| FR-017-AC-2 | A Response holding a role the receiver's enrollment does not hold, one role twice, or its entries out of signing order (the primary before the companion) refuses at admission with code invalid and layer request and runs no verification command. A Response missing an enrolled role decodes and is admitted; that role is observed as absent and the set grades incomplete. | Test |
| FR-017-AC-3 | The observed key type of a signature is the key type name of its successful `-Y check-novalidate` record (FR-003-AC-11). A valid signature whose observed key type is absent or differs from the key type the receiver enrolled for its role grades key_type_mismatch, and strength is judged from the observed key type only. | Test |
| FR-017-AC-4 | The grade is the first Grade value, in the order the Grade type lists them, whose condition holds; exactly one grade is returned for every combination of observations and rule. | Test |
| FR-017-AC-5 | Acceptance consumes the single-use nonce only when the grade is approved and the consume guard holds. Any other grade returns accepted false with the ErrorCode the Grade type names and layer request for invalid_signature and incomplete, identity for key_type_mismatch, policy for untrusted and the algorithm grades, device for presence_missing, and changes no durable byte. | Test |
| FR-017-AC-6 | Re-evaluation grades a Response against the receiver's current enrollment, the rule in force and the receiver clock. It requires no open window and reports window_open, never reads or writes the replay store, takes no session lock and changes no durable byte; its verdict has accepted false. | Test |
| FR-017-AC-7 | A Response approved and accepted earlier, re-evaluated after the receiver adopts a stricter rule, grades under that rule: an ed25519_sk set accepted under the default rule grades below_policy under minimum tier classical_384, and post_quantum_missing under a rule requiring post-quantum. | Test |
| FR-017-AC-8 | Before any verification command, each enrolled role's key type is checked against the selected tool as FR-003-AC-12 states; a role whose key type the tool does not recognize refuses the whole verification with code unavailable and layer tool. | Test |
| FR-017-AC-9 | A dual set with both signatures valid, trusted, type-matching and the primary's flags present grades approved under the default rule with tier post_quantum_dual; the same set with the companion missing grades incomplete, with the companion corrupted grades invalid_signature, and with the primary missing its required flag grades presence_missing. None of these is approved or consumes a nonce. | Test |
| FR-017-AC-10 | `verify` and `reevaluate` with an approved Response and a genuine RFC 3161 proof report the UTC second of the signed `genTime`, the `rfc3161` source and the SHA-256 digests of the proof and configured root. A proof remains valid after its configured authority window ends if that window includes `genTime`. Re-serializing the equivalent Response, substituting a proof for a different artifact, supplying a bare CMS token or using a root that does not authorize the authority produces `rfc3161_unverified` without changing the grade. An absent proof yields `rfc3161_missing`. A refused signature set has no timestamp fields. | Test |
| FR-017-AC-11 | Each timestamp flag requires the other. An invalid trust file is refused before `verify` consumes the nonce. A valid proof with `genTime` inside the Response's approval window can still be reported by `reevaluate` after that window closes on the receiver clock. `verify` refuses with `policy` at `request` and consumes no nonce. A replay is still refused with timestamp evidence enabled. | Test |
| FR-017-AC-12 | A regular trust file of exactly 1 MiB with 32 valid authority chains and a valid regular response of exactly 64 KiB both verify. A trust file one byte over 1 MiB, with 33 authority chains or with a non-regular file input refuses as `invalid` at `policy`. A response one byte over 64 KiB or with a non-regular file input gives `rfc3161_unverified` and preserves the approved grade. | Test |

## Dependencies

[Audience, time and replay](FR-002-policy.md) own the window and nonce. [OpenSSH evidence](FR-003-openssh.md) owns each signature observation. [Verifier policy](FR-016-verifier-policy.md) owns the rule. The [golden vectors](../assurance/golden-vectors.md) list grading cases.
