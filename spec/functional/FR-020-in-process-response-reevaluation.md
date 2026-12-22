---
id: FR-020
title: In-process response re-evaluation through a receiver-selected signature provider
type: FR
status: proposed
relationships:
  - {target: 'ix://agent-ix/signet/FR-003', type: references}
  - {target: 'ix://agent-ix/signet/FR-015', type: references}
  - {target: 'ix://agent-ix/signet/FR-016', type: references}
  - {target: 'ix://agent-ix/signet/FR-017', type: references}
---

# FR-020: In-process response re-evaluation through a receiver-selected signature provider

## Description

A library consumer SHALL re-evaluate a Signet Response v2 in-process using its
own receiver enrollment, selected verifier policy, audience, clock, and
signature-verification provider. This operation SHALL reuse Signet's
canonical Request/Response decoding, signature-set admission, role observations,
graded acceptance rules, and refusal behavior. It SHALL require no process
launcher, session, open acceptance window, or replay store. It SHALL report a
read-only grade with `accepted` false and SHALL NOT claim that a nonce was
accepted, consumed, fresh, or replay-protected.

The provider is a receiver-controlled code boundary. It accepts the exact
signing payload, SSHSIG, namespace, principal, enrolled role/key/fingerprint,
and the receiver's snapshotted allowed-signers bytes. It reports structured
cryptographic and trust observations; it does not choose enrollment, policy,
audience, purpose, subject, or the grading instant. The response cannot supply
or replace any receiver input. Signet refuses a request whose principal claim
differs from the receiver-enrolled principal before provider callbacks, and
passes the receiver-enrolled principal to the provider. The provider owns the
selected SSHSIG parsing, cryptographic check, allowed-signers trust evaluation,
and extraction of key type, fingerprint and successful trust-run flags. Signet
owns binding those observations to the enrolled identity, required flags and
grade. The OpenSSH adapter remains responsible for the OpenSSH-specific
evidence rules in FR-003.

## Inputs

- A decoded Response v2.
- A `ReceiverEnrollment` created from receiver-selected local trust state.
- A `SelectedPolicy` created from receiver-selected policy state or the built-in
  default.
- The receiver's expected purpose kind, audience and exact subject digest, and
  receiver clock.
- A signature provider implementing the public in-process verifier interface.

## Outputs

- The same `AcceptanceVerdict` and typed refusals as `reevaluate`, including one
  observation per enrolled role, the current grade and policy, and the
  `window_open` observation.
- `accepted` is always false. No replay store is an input and no nonce or other
  durable byte is read or written.
- Provider observations preserve `signature_valid`, `principal_trusted`,
  observed key type, fingerprint, and flags as separate facts. The evaluator
  compares them with receiver-enrolled key type, fingerprint, mode and required
  flags; it never trusts a key type, principal or grade claimed by the Response.

## Behavior

- Before calling the provider, the evaluator checks audience, response signature
  set shape and role ordering, expected purpose kind, audience and exact subject
  digest, and that the provider supports every enrolled key type. A context
  mismatch refuses before provider calls. A missing role produces the existing
  absent observation and does not call the provider for that role.
- For every present role, the provider receives the exact Request signing bytes,
  exact signature bytes, purpose namespace, receiver principal, role, enrolled
  key type and fingerprint, and snapshotted allowed-signers bytes. Provider
  failure is a typed refusal; it does not select another provider.
- The evaluator grades only provider observations and receiver inputs under the
  FR-016 rule for the one explicit receiver clock sample. An invalid signature,
  untrusted or mismatched signer, missing required flag, unsupported type, or
  incomplete dual set cannot yield an approved grade.
- Re-evaluating the same response with identical receiver inputs, provider
  observations and clock produces the same verdict. The operation does not
  mutate provider state through any Signet API and does not imply replay
  protection.
- The existing OpenSSH-backed `accept` and `reevaluate` APIs retain their
  behavior and use the same set evaluator and grading rules.

## Constraints

- The provider is selected by the receiver and is never named in a Response or
  Request.
- This interface does not add a signature format, key type, Signet purpose,
  enrollment source, policy source or verifier grade.
- The interface does not consume a nonce and does not report acceptance.

## Acceptance criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-020-AC-1 | A valid one-signature Response re-evaluated with a deterministic in-process provider returns the same graded verdict as the OpenSSH path for identical observations, with `accepted` false and no process launch. | Test |
| FR-020-AC-2 | A valid dual-signature Response is observed in enrolled role order and grades approved; a missing companion, bad signature, changed fingerprint, key-type mismatch or missing required primary flag yields the corresponding existing non-approved grade. | Test |
| FR-020-AC-3 | An unenrolled/repeated/out-of-order role is refused before any provider call; an unsupported enrolled key type refuses before any present-role verification call; a missing enrolled role yields one absent observation without a provider call for it. | Test |
| FR-020-AC-4 | The provider receives exact canonical Request signing bytes, signature bytes, purpose namespace, receiver principal, role, enrolled key type/fingerprint, and receiver allowed-signers snapshot; values from Response metadata cannot replace those inputs. | Test |
| FR-020-AC-7 | A response with a purpose kind, audience or subject digest different from the receiver's explicit expectation is refused before provider calls; matching fields proceed and the exact request signing bytes are verified. | Test |
| FR-020-AC-5 | Re-evaluation can run with a closed request window, reads no replay store, writes no durable byte, never sets `accepted`, and repeated calls with identical inputs return identical verdicts. | Test |
| FR-020-AC-6 | The existing OpenSSH-backed evaluator and in-process evaluator share the same set evaluator and return identical verdicts for a real valid single-signature fixture. | Test |

## Dependencies

Use FR-003 for SSH observation and required flag semantics, FR-015 for
receiver-enrolled signature sets, FR-016 for policy and grading, and FR-017 for
the existing read-only re-evaluation contract. The provider receives receiver
trust inputs only after the caller selects and snapshots them.
