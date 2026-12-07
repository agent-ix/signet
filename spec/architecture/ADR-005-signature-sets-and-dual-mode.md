---
id: ADR-005
title: Signature sets, key type as data and dual mode
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-015', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-017', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-001', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-004', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-005', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-014', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/ADR-004', type: relates_to}
  - {target: 'ix://agent-ix/signet/ADR-006', type: relates_to}
---
# ADR-005: Signature sets, key type as data and dual mode

## Status

Accepted.

## Context

The first model had one key, one signature and a key type implied by the signer mode. No hardware key makes a post-quantum SSH signature, and OpenSSH's composite `mldsa44-ed25519` is a software key. An approval that must survive a broken 256-bit curve and also show human presence needs two signatures from two keys: the hardware key for presence and a software composite key for post-quantum strength. A forger then needs a classical break or the hardware key, and also the passphrase-protected software key file.

## Decision

Key type is data. Every key records role, mode, key type and declared class as four fields. The mode decides prompt route, provider and required flags; the key type decides tier. The only link between them is a fixed table of the key types each mode admits and a default key type per mode.

An enrollment has one primary key and at most one companion. The companion is a software `mldsa44_ed25519` key, generated with a passphrase, and exists only beside a hardware primary. This is dual mode. The Secure Enclave route and a primary declared `windows_hello_tpm` are never the sole key: they need a companion.

Keys are ordered by signing step: the companion first, the primary last. The same order is used by the enrollment, the allowed-signers lines, the public enrollment, the statement's `signers`, the session's steps and the Response's `signatures`. Placing the presence signature last makes the human's touch the final act of an approval, and matches the second-signature carrier EA uses for Git tags, where the hardware signature covers a tag message that already holds the post-quantum signature.

Every signature of a set signs the same RFC8785 bytes of the whole Request in the purpose namespace. The Response is `{version: 2, request, signatures: [{role, signature}]}`: one ordered list of SSHSIG texts in one file, not a second Response. An entry carries no key type; the verifier observes the type.

The statement names every key the signer must use, with role, key type and fingerprint, so the person signing sees the whole set and the signer's import refuses a request for any other set. Statement, Request, Response, renderer, profiles, namespaces, session record, Enrollment and PublicEnrollment all move to version 2 together, and the shared EA metadata moves to `engineering-assurance.authenticator-enrollment/v2` with role and key type per entry. Only version 2 is read.

Signing and enrollment run one step per key. Between steps the session rests in `partially_signed` or `partially_enrolled`, from which the next step, reconcile or archive is offered. A partial signing session writes no Response and no output holding fewer signatures than the statement names. A retry repeats only the current step; earlier verified steps keep their signatures. Enrollment still has no retry: any failed key generation ends in reconcile or archive and a new enrollment generates every key again.

A companion is recorded only after `ssh-keygen -y -P ""` fails to open its private key with OpenSSH's incorrect-passphrase line. This observes that the file is encrypted without reading or parsing the key and without placing a secret in argv.

Acceptance observes every enrolled role, keeps going after a failure, and returns a graded verdict: one observation per role and one Grade chosen by a fixed order. Only `approved` consumes a nonce. Re-evaluation runs the same grading without the window, the replay store or a lock.

## Consequences

`mldsa87_p384` stays a KeyType value with its tier so the shared types need no change when OpenSSH releases it, but no mode admits it and it is no valid companion; adopting it is separate work. `ecdsa384_sk` is admitted for YubiKeys and refused as unsupported by every released OpenSSH. There is one format per artifact, version 2; local state, files and records in any other form refuse and are reset by hand. A dual approval costs a second terminal interaction, a passphrase, and about 5.4 KB of signature. An interruption between the two signatures leaves a resumable partial session, never a single signature that looks complete. A receiver detects a missing or bad companion as a named grade, never as approval. The agent qualification route of ADR-003 is a one-key set.

## Alternatives Considered

- A second Response file for the companion: two files can be separated, delivered alone and replayed independently; one file keeps the set atomic.
- Hardware signature over the companion signature in the Response: adds an ordering dependency to verification and no security for a Response, since each signature already binds the exact Request bytes; EA's Git tag carrier keeps that form for tags only.
- Key type derived from the mode: cannot express a P-384 FIDO key, a post-quantum software key or a mismatch between the enrolled and the signing key.
- Stopping at the first failing signature: hides which part failed and the grade of the rest; receivers need every observation to tell an incomplete set from a forged one.
- Companion without a passphrase: a stolen file alone would then defeat the post-quantum half.
