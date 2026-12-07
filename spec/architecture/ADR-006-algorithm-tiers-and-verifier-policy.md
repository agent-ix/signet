---
id: ADR-006
title: Algorithm tiers, verifier policy and 256-bit routes
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-016', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-017', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-015', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-005', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/ADR-005', type: relates_to}
---
# ADR-006: Algorithm tiers, verifier policy and 256-bit routes

## Status

Accepted.

## Context

Approvals are long-lived evidence. The default routes sign with 256-bit curves: `ed25519-sk` on YubiKeys and P-256 in the Secure Enclave, which only supports P-256. A practical break of a 256-bit curve would allow forged and back-dated approvals. Signatures carry no trusted time, and a log timestamp signed with a 256-bit key falls with the same break. Receivers need to say which key types they accept and how strong an approval must be, and to grade old approvals again when that changes.

## Decision

Each key type has one fixed tier: post_quantum_dual for the composite ML-DSA types, classical_384 for `ecdsa384_sk`, classical_256 for every 256-bit curve, rejected for RSA and DSA. Plain `ecdsa` is classical_256 whatever its curve, because the verification output names no curve. A certificate form has the tier of its signing key, never of its certificate authority. A declared class never raises a tier.

The verifier judges strength from the key type observed in each signature. A signature whose observed type differs from the type the receiver enrolled for its role is refused as `key_type_mismatch`, before any strength rule is applied.

A VerifierPolicy belongs to the receiver: a default rule, optional rules per purpose kind and an optional cut-over. A rule names accepted key types, a minimum tier and whether post-quantum is required. The tier of a set is the highest tier among its valid signatures, so a minimum tier asks for at least one signature that strong. The minimum tier is classical_256 or classical_384; post-quantum is required only through `require_post_quantum`, so each demand has exactly one spelling and one named grade: `weak_algorithm`, `below_policy`, `post_quantum_missing`.

The built-in default accepts every non-rejected type, has minimum tier classical_256, does not require post-quantum and has no cut-over. Post-quantum is required only by explicit policy.

Grading has no grandfathering. A set is graded by the key types observed whenever it is verified, under the policy in force at an evaluation instant that the grading function takes as an explicit input and never reads from a clock of its own. Signet's acceptance and re-evaluation of SSH sets always pass the receiver's clock. Another verifier sharing the function passes the instant its own specification allows for its evidence; Signet's types hold no log, timestamp authority or other time evidence, so that choice changes no Signet type. EA grades its gitsign approvals itself, as classical_256, since their per-signature key is P-256; under a policy requiring post-quantum they need the ML-DSA second signature like any SSH approval.

A cut-over delays only `require_post_quantum`. The configured accepted lists, minimum tiers and purpose rules apply at once; before the cut-over the post-quantum requirement is deferred, and the verdict reports it as deferred with the grade it would give. Setting a cut-over therefore never makes a policy weaker than the same policy without the post-quantum requirement. A cut-over in a policy that requires post-quantum nowhere refuses as meaningless.

Every verdict records the applied policy: its source (library, flag, environment, config file or built-in), the digest of the decoded policy, the rule that applied, the evaluation instant and whether post-quantum was deferred. The evidence export carries that record. `SIGNET_VERIFIER_POLICY` names a policy file; it cannot carry policy text, and a selected file that is missing or invalid refuses instead of falling back.

The Secure Enclave route is classical_256, is never selected by default and is never the sole key; the same holds for a key declared `windows_hello_tpm`, which is normally P-256 or RSA-2048 and is graded by its observed type. Setup and the enrollment flows state each key's tier when such a route is chosen. Without the companion's signature such a set grades `incomplete`. A receiver that requires a stronger tier for a purpose grades a set whose valid signatures are all `classical_256` as `below_policy`.

The tier function, the rule and policy types with their checks, the cut-over deferral on a rule, the strength judgment and the grading function live in the pure observation baseline, and the policy byte decoder and digest live in the opt-in `policy` feature, so EA judges its own sets with the same definitions without Signet's process or storage runtime. The baseline keeps its dependency closure free of a JSON, canonicalization or hash library.

## Consequences

Raising a receiver's rule immediately downgrades its old approvals on re-evaluation; nothing it accepted earlier keeps its grade. Receivers that want post-quantum approvals must enroll a companion for each signer. No released OpenSSH makes an `ecdsa384_sk` key, so a minimum tier of classical_384 is met today only through a post-quantum companion. A Secure Enclave signer cannot enroll without a companion, so its approvals always carry a post_quantum_dual signature.

## Alternatives Considered

- Grandfathering by signing time: SSH signatures carry no trusted time, and log time signed by a 256-bit key falls with the same break.
- A cut-over before which the built-in default grades: a receiver could not enforce a stricter tier now and post-quantum later, since adding the date would lower today's bar.
- A time-evidence input or log type in the shared policy: would put one verifier's evidence rules into every verifier's types; an explicit evaluation instant lets each verifier decide which time it trusts.
- Tier from the enrolled type alone: an enrollment cannot speak for a key that actually signed with another algorithm.
- Minimum tier applied to every signature: would reject a Secure Enclave primary even with a post-quantum companion, which is the configuration that makes the route acceptable.
- A minimum tier of post_quantum_dual beside `require_post_quantum`: two spellings of one demand with two different grades.
- Policy inside the Request or the public enrollment: the signer would choose the bar it is measured against.
