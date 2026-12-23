---
id: signet_golden_vectors
type: index
title: Signet version 2 golden vectors
relationships:
  - {target: 'ix://agent-ix/signet/FR-001', type: references}
  - {target: 'ix://agent-ix/signet/FR-016', type: references}
  - {target: 'ix://agent-ix/signet/FR-017', type: references}
  - {target: 'ix://agent-ix/signet/signet_acceptance_machine', type: references}
---
# Signet version 2 golden vectors

## Contents

Byte vectors and grading vectors for the version 2 protocol. Tests read the byte vectors from [golden-vectors-v2.json](golden-vectors-v2.json) in place and carry the trace tag of the criterion each row names. Nothing here restates a requirement: FR-001 owns the bytes, FR-016 the policy and FR-017 the grade.

### Byte rules

- Canonical bytes are RFC8785 of the Statement or Request: object keys in UTF-16 code unit order, no whitespace, integers as exact JSON integers, `null` for an absent nonce or expiry.
- Signed bytes are RFC8785 of the whole Request. Every signature of a set signs the same bytes in the purpose namespace `signet.<purpose with hyphens>.v2`; a CLI denial uses `signet.cli-approval.v2`.
- `full_v2` is `SIGNET / v2`, then `Purpose`, `Action`, the two purpose field lines, one `Artifact: J(name) digest` line per release or package subject in statement order, `Audience`, `Principal`, one `Signer: <role> <key_type> <fingerprint>` line per signer in signer order, `Subject`, `Request`, `Nonce`, `Issued`, `Expires`, each line ending in LF. An absent nonce or expiry renders `none`.
- `summary64_v2` is `Approve J(repository) record J(record_id)`, `Attest J(criterion) record J(record_id)`, `Run J(instruction) on J(destination)`, `Run J(command) in J(working_directory)`, `Deny J(command) in J(working_directory)`, `Release J(tag)`, or `Package J(bundle)`, where J is JSON string quoting. It ends with ` [` + the first eight lowercase hex digits of SHA-256 of the canonical Statement + `]`, at most 64 characters, no newline.
- Text digests are `sha256:` + lowercase hex of SHA-256 of the exact UTF-8 rendering; the Request's binding carries renderer_version 2, the profile and that digest.

### Byte vectors

The file holds, per statement: the Statement, its canonical bytes, both renderings and their digests, and the exact `full_v2` and `summary64_v2` Request bytes with their SHA-256. Keys are throwaway software keys whose private halves were destroyed; the `ed25519_sk` fingerprint of sv2-003 is synthetic.

| ID | Purpose | Signers | full_v2 text digest | summary64_v2 text digest | full_v2 Request SHA-256 |
|---|---|---|---|---|---|
| sv2-001 | ea_approval | primary ed25519 | `sha256:d6605f8b89233e4dd106ff4d73273d376f1a4fe929d29c6e8cc387bcbb5c44e2` | `sha256:0b563b0fb712b3cb4c579686c364e04a56034fd07c94804dc2a46e11e6c2ac9d` | `sha256:0fd41f6ee500d2a3d3129639fe1261a9fc2a691131198e13334815f7a3e8deb7` |
| sv2-002 | cli_approval | primary mldsa44_ed25519 | `sha256:561ae08118dd1f35ae9ce24349dd93199c5f3706de4cf8abb3a1e775fabf745a` | `sha256:0572d824a5a4c977609fba5b6c1314f7b6519d97ff0b239acc2a5d97a878a3e8` | `sha256:9c84b06013d37cf873f3ac3396f57ef5c82226742069f612895e70c129eb9f30` |
| sv2-003 | relay_instruction | companion mldsa44_ed25519, primary ed25519_sk | `sha256:d377bd58674f4b3310dacb6aae8da0da453c3eeeae31fcd2b7646a054b36e626` | `sha256:014e7c35271ed97c45f3e71071adac9ca7da8edb243cef4bd8491efc26a6348b` | `sha256:d5dfe4eeb3e4c146f7935097c55b54121b49564d600e888b7c420b0efa41d85a` |
| sv2-004 | manual_attestation | primary ed25519 | `sha256:e8e0bc841c6755c652c7662dc447e45f264d4a0e28e5ab552b034f6879d09c0c` | `sha256:67f6bb4cc61e8e44957c5cf51df97ab9170eb8f3ab605f9414d2f7b8cea9946b` | `sha256:bcb7d53d96c93f71a3a383db56a5411cc939c590bcf7958d7a8ae0b3aea8dce0` |
| sv2-005 | release | primary ed25519 | `sha256:c9fcc394fe3cb1e5af8ef36916275ef176c1e3820e4111ddbe8231eb8819ee5b` | `sha256:2c7c529771b5be137b57b237e9518e6d684136ade4f3e9d060b43939dbd63ae4` | `sha256:46ea5d785cbb06c765b2b154fa06f1717727d49133b82069061aa1983c6e2a61` |
| sv2-006 | package | primary ed25519 | `sha256:d5b47c262f153224c71e588214baf5d16a58117e808c5e07588fde57c415bceb` | `sha256:fac892033c5f7aceb368d25c8191416b3ac80391eb3f89bfadb12c63d821695b` | `sha256:5ca3f10c267bc4d07431d02e580373dd2e85ed6d22c5d47551a6d07013398ec3` |
| sv2-007 | cli_denial of the full_v2 Request of sv2-002 | primary mldsa44_ed25519 | `sha256:dd03984d16eb6f26c42e9181174f95300875112f2d5a5470d1ad8236738bf03a` | `sha256:49fa32196e4ca92bf3ccde3c16475c63432e35f2ab745c38c6e74cb66a860d3d` | `sha256:39fe44ff8ecfb13507ae6a299996bb00e84a07fdbb80e48d2ec1e634a0b84bbc` |

The OpenSSH integration test makes release and package signatures with a
fresh fixture key and verifies both namespace directions.

Response vectors hold real OpenSSH 10.6p2 signatures over the listed Request bytes. Each verifies with the allowed-signers line of its key, principal `operator`, and yields the listed observed key type.

| ID | Statement | Profile | Namespace | Signatures | Observed key type | Criterion |
|---|---|---|---|---|---|---|
| rv2-001 | sv2-001 | full_v2 | signet.ea-approval.v2 | primary | ED25519 | FR-001-AC-7 |
| rv2-002 | sv2-002 | summary64_v2 | signet.cli-approval.v2 | primary | MLDSA44-ED25519 | FR-001-AC-7, FR-003-AC-11 |
| rv2-003 | sv2-003 | full_v2 | signet.relay-instruction.v2 | companion only | MLDSA44-ED25519 | FR-001-AC-7, FR-017-AC-9 |

rv2-002 and rv2-003 hold ML-DSA signatures, which OpenSSH before 10.4 cannot verify, so their verification through OpenSSH runs in the container harness (Env D of the [path matrix](path-matrix.md)). Their bytes, and every grading vector at the grading function, need no such build.

rv2-003 alone is a partial dual set: graded against an enrollment of sv2-003's two keys it is `incomplete`. A Response missing an enrolled role decodes and is admitted; only an unenrolled or repeated role, or entries out of signing order, refuse at admission. A complete dual set needs an `ed25519_sk` signature, made in the container harness by the fake FIDO provider.

`built_in_policy` in the vectors file holds the RFC8785 bytes of the built-in default policy and its digest, the `policy_digest` of every verdict graded with no policy selected. `policy_digest_vectors` PD-01 is a policy file omitting `cut_over` and `purpose_rules`; written with `null` and `[]` it gives the same bytes and digest.

### Grading vectors

Inputs to the grading function: the receiver's enrollment, one observation per enrolled role, the verifier policy and the evaluation instant, which Signet's acceptance and re-evaluation take from the receiver clock. `P` is the primary and `C` the companion; `ok` means present, valid, trusted, observed type equal to the enrolled type and, for P, required flags present. Rules: `D` the built-in default; `R384` minimum classical_384; `RPQ` require_post_quantum; `RX` accepted list without ecdsa_sk. Accept mode consumes only on approved; reevaluate never consumes.

| ID | Enrollment | Set observed | Rule and instant | Grade | Tier | Accept result | Criterion |
|---|---|---|---|---|---|---|---|
| GV-01 | P ed25519_sk yubikey_touch | P ok, UP | D | approved | classical_256 | accepted, nonce consumed | FR-017-AC-5 |
| GV-02 | P ed25519_sk yubikey_touch | P ok, UP | R384 | below_policy | classical_256 | false, algorithm/policy | FR-016-AC-6 |
| GV-03 | P ed25519_sk yubikey_touch | P ok, UP | RPQ | post_quantum_missing | classical_256 | false, algorithm/policy | FR-016-AC-6 |
| GV-04 | P ecdsa384_sk yubikey_uv; grading-function input only, not producible by the harness: no released OpenSSH makes an ecdsa384_sk key | P ok, UP UV | R384 | approved | classical_384 | accepted | FR-016-AC-6 |
| GV-05 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C ok, P ok UP | D | approved | post_quantum_dual | accepted | FR-017-AC-9 |
| GV-06 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C ok, P ok UP | R384 with RPQ | approved | post_quantum_dual | accepted | FR-016-AC-6 |
| GV-07 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C absent, P ok UP (partial dual) | D | incomplete | classical_256 | false, signature/request | FR-017-AC-9 |
| GV-08 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C invalid, P ok UP (one bad signature) | D | invalid_signature | classical_256 | false, signature/request | FR-017-AC-9 |
| GV-09 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C ok, P invalid | D | invalid_signature | post_quantum_dual | false, signature/request | FR-017-AC-4 |
| GV-10 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C ok, P valid without UP | D | presence_missing | post_quantum_dual | false, presence/device | FR-017-AC-9 |
| GV-11 | P ed25519_sk yubikey_touch | P valid, observed ED25519 | D | key_type_mismatch | classical_256 | false, identity/identity | FR-017-AC-3 |
| GV-12 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C ok, P entry signed by the companion key (observed MLDSA44-ED25519) | D | key_type_mismatch | post_quantum_dual | false, identity/identity | FR-015-AC-9 |
| GV-13 | P ed25519_sk yubikey_touch | P valid, fingerprint not enrolled | D | untrusted | classical_256 | false, identity/policy | FR-017-AC-4 |
| GV-14 | C mldsa44_ed25519, P ecdsa_sk macos_native | C ok, P ok UP | RX | weak_algorithm | post_quantum_dual | false, algorithm/policy | FR-016-AC-6 |
| GV-15 | C mldsa44_ed25519, P ecdsa_sk macos_native | C ok, P ok UP | R384 | approved | post_quantum_dual | accepted | FR-016-AC-6 |
| GV-16 | P ecdsa_sk macos_native, as a grading-function input only (never enrollable) | P ok, UP | R384 | below_policy | classical_256 | false, algorithm/policy | FR-016-AC-6 |
| GV-17 | P ed25519_sk yubikey_touch | P ok, UP | default rule RPQ, cut_over 1000, instant 500 | approved; policy.post_quantum_deferred true, grade_after_cut_over post_quantum_missing | classical_256 | accepted | FR-016-AC-7 |
| GV-18 | P ed25519_sk yubikey_touch | P ok, UP (the Response of GV-17) | default rule RPQ, cut_over 1000, instant 1000 | post_quantum_missing; post_quantum_deferred false | classical_256 | false, algorithm/policy | FR-016-AC-8 |
| GV-19 | P ed25519_sk yubikey_touch | GV-01 after acceptance, window closed | D, reevaluate | approved, window_open false | classical_256 | reevaluate: accepted false, replay store unchanged | FR-017-AC-6 |
| GV-20 | P ed25519_sk yubikey_touch | GV-01 after acceptance | R384 and then RPQ, reevaluate | below_policy, then post_quantum_missing | classical_256 | reevaluate: nothing consumed | FR-017-AC-7 |
| GV-21 | P ed25519_sk yubikey_touch, purpose relay_instruction | P ok, UP | default D, purpose rule cli_approval RPQ | approved | classical_256 | accepted | FR-016-AC-5 |
| GV-22 | P ed25519_sk yubikey_touch, purpose cli_approval | P ok, UP | default D, purpose rule cli_approval RPQ | post_quantum_missing | classical_256 | false, algorithm/policy | FR-016-AC-5 |
| GV-23 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | C absent, P invalid | D | invalid_signature | none | false, signature/request | FR-017-AC-4 |
| GV-24 | P ed25519_sk yubikey_touch | Response holds C and P entries | D | refused at admission, no grade | - | invalid/request, no verification command | FR-017-AC-2 |
| GV-25 | C mldsa44_ed25519, P ed25519_sk yubikey_touch | Response holds the P entry before the C entry | D | refused at admission, no grade | - | invalid/request, no verification command | FR-017-AC-2 |
| GV-26 | P ed25519_sk yubikey_touch | P ok, UP | default rule R384 with RPQ, cut_over 1000, instant 500 | below_policy; policy.post_quantum_deferred true, grade_after_cut_over below_policy | classical_256 | false, algorithm/policy, nonce not consumed | FR-016-AC-7 |

### Policy vectors

Each policy below refuses with code invalid and layer policy before any verification command (FR-016-AC-2).

| ID | Policy defect |
|---|---|
| PV-01 | empty accepted_key_types |
| PV-02 | accepted_key_types holds rsa |
| PV-03 | accepted_key_types repeats ed25519_sk |
| PV-04 | minimum_tier post_quantum_dual |
| PV-05 | minimum_tier classical_384 with accepted_key_types [ed25519_sk] |
| PV-06 | require_post_quantum with accepted_key_types [ed25519_sk, ecdsa384_sk] |
| PV-07 | two purpose rules for cli_approval |
| PV-08 | version 2, an unknown field, or more than 64 KiB |
| PV-09 | cut_over set while no rule sets require_post_quantum |
