---
id: signet_session_contract
title: SignetSessionContract
type: interface
object: interface
relationships:
  - {target: 'ix://agent-ix/signet/ADR-008', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_request', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_publicenrollment', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_errorcode', type: references}
---
# SignetSessionContract

The library owns the shared session/statement/enrollment types. CLI and TUI read immutable session views; only the library workflow can mutate observations and call guarded transitions. External files are strict shared types with unknown-field/version refusal. Local trusted configuration supplies policy, audience, clock and executable; request files cannot select them.

## Contract

```yaml
name: SignetSessionContract
operations:
  - name: open
    inputs: [session_id]
    output: Session
    semantics: exclusive lock plus strict version, manifest and identity validation
  - name: reconcile
    inputs: [session]
    output: Session
    semantics: inspect fixed artifacts only; no child generation or signing; no replay consumption
  - name: accept
    inputs: [response, audience, now, verifier_policy]
    output: AcceptanceVerdict
    semantics: independently selected local trust, verifier policy and replay store; grade every enrolled role; consume only for an approved grade
  - name: reevaluate
    inputs: [response, audience, now, verifier_policy]
    output: AcceptanceVerdict
    semantics: grade the signature set under the current enrollment, rule and clock; no window requirement, no replay store, no lock, no write
  - name: handoff
    inputs: [session]
    output: Session
    semantics: checkpoint, release terminal, exactly one inherited-stream child, restore terminal
  - name: retry
    inputs: [session]
    output: Session
    semantics: explicit human request; return a failed attempt without a signature to not_started, or for a later step to partially_signed, with a new operation_id
  - name: archive
    inputs: [session_id]
    output: ArchivedSession
    semantics: move the session out of the listing; keep its request claim; remove nothing
  - name: offered
    inputs: [session_id]
    output: OfferedOperations
    semantics: the operations the saved kind and stage offer, each admitted or with its typed refusal
  - name: offered_home
    inputs: [policy_directory]
    output: OfferedOperations
    semantics: the operations that need no session, keyed by the policy state, each admitted or with its typed refusal
  - name: list
    inputs: []
    output: SessionEntry[]
    semantics: one entry per session directory without exclusive locking; an unreadable or busy entry is reported and never hides the others
  - name: create_request
    inputs: [statement, profile, output_path]
    output: Request
    semantics: build and write a Request; no policy, capability, claim or session
  - name: import_request
    inputs: [request, policy_directory]
    output: Session
    semantics: claim the exact request and create its signing session for the enrolled signer
  - name: export_trust
    inputs: [policy_directory, output_path]
    output: PublicEnrollment
    semantics: write the public form of a signer policy
  - name: preview_trust
    inputs: [public_enrollment, expected_keys, policy_directory]
    output: TrustPreview
    semantics: run every check of an import and report what would be trusted, with the digest of the file's bytes; write nothing
  - name: import_trust
    inputs: [public_enrollment, expected_keys, policy_directory, previewed_digest]
    output: PolicyState
    semantics: create a verifier policy from the previewed bytes, in a fresh or partly imported directory, after the receiver's own expected fingerprint for every key and expected mode and declared class of the primary match
invariants:
  - session_id never changes; operation_id changes only when a step ends without or after its attempt, by child_not_spawned, retry or a verified or observed step
  - selected request, identity and tool/provider references never change
  - observed public-key and signature digests never change
  - operator_action is never inferred from command exit, signature or flags
  - begin, key generation and signing require a signer capability constructed only by the capability guard
  - drivers hold no guard; every admission and refusal is decided by the core
  - a refusal that needs no child process leaves durable state unchanged
  - every guard fact is read again in the commit that uses it
  - read operations change no durable byte
  - no secret material enters a serializable type, argv, environment or parent-owned pipe
  - no output carries a signature set before every step of its session verified
```

## Associated Types

| Type | Multiplicity |
|---|---|
| Session | 1..1 |
| Response | 1..1 |
| AcceptanceVerdict | 1..1 |

## Operations

### open

| Param | Type | Multiplicity | Constraints |
|---|---|---|---|
| session_id | UUID | 1..1 | |

Returns: Session[1..1]

An `OfferedOperations` answer lists each operation of the tables below with either admission or the typed refusal. A `SessionEntry` is a session id with either its summary (kind, stage, next action) or the typed refusal that made it unreadable or busy. `archive` returns an `ArchivedSession`: the archived session id and location. `PolicyState` is the state of the local policy machine.

`SessionRecord` version 2 persists operation kind, stage, exact UUIDs, tool/provider provenance, the ordered step list and `ArtifactManifest`; no other version is read. Enrollment manifests declare `keys/<role>/key` and `keys/<role>/key.pub` for each generated key of the plan. Signing manifests declare, for each attempt, `attempts/<operation_id>/request.json` and `attempts/<operation_id>/request.json.sig`, and the step list records which attempt's signature verified each step. The attempt's request file is written from the recorded Request before `begin` when absent; different content refuses. Only the current operation id's paths and the recorded verified attempts of earlier steps are ever read. Manifest entries are fixed relative names, never caller-selected paths. Native imports persist canonical external handle/public paths plus an exact native reference when the session is created, after observing them, and observe them again at the import step; Signet never reads the handle's bytes. Enrollment observation adds an identity once; publication persists immutable canonical policy directory, identity and expected allowed-signers digest before writing bytes. A partial policy remains publishing; resume only inspects. An explicit publish continuation creates only missing exact files in that same destination. Publishing adds the bound policy digest once. Signing starts with identity, request and the step list already selected; a Request whose signers differ from the enrollment creates no session. Later changes to any selected reference refuse. An observed public-key digest prevents replacement even by another key with misleading metadata. Unsupported versions, unknown fields, impossible kind/state/shape combinations and changed observed artifact bytes refuse.

The separate [registration reader for version 3](../architecture/ADR-008-integrated-registration.md) accepts only the
`integrated_registration` profile under
`<home>/integrated-registration/integrated-<session UUID>`. It validates
the immutable plan, worker qualification provenance, policy destination,
reap evidence, and role seals. Each attempt has a separate UUID and scope
UUID. A role seal binds those identifiers to both file digests and public
identity in a no-replace directory commit. The record stores publication
intent and archive state without moving role directories. This profile
cannot be read or archived through the version 2 API.

### reconcile

| Param | Type | Multiplicity | Constraints |
|---|---|---|---|
| session | Session | 1..1 | |

Returns: Session[1..1]

Reconciliation uses only fixed owned artifacts or explicitly enrolled exact external identity references. It never uses labels as identity, downloads key inventories, cleans hardware, retries, overwrites a key or signs. Invalid/missing local trust is an identity-policy refusal. A previously observed artifact becoming absent refuses. Enrollment public identity readiness does not establish key possession; signature verification requires independent OpenSSH cryptography and successful exact principal/fingerprint trust. Signed display digest, UP/UV, declared class and helper trust remain distinct.

### accept

| Param | Type | Multiplicity | Constraints |
|---|---|---|---|
| response | Response | 1..1 | |
| audience | String | 1..1 | nonEmpty |
| now | Integer | 1..1 | min: 0 |
| verifier_policy | VerifierPolicy | 1..1 | |

Returns: AcceptanceVerdict[1..1]

File routing is `Request` in, `Response` out. Response cannot choose policy, verifier policy, executable, verifier clock or audience. Every role of the receiver's enrollment is observed and the set is graded as FR-017 states; only an approved grade is consumed. `reevaluate` runs the same grading in the mode that stops at `graded`. Strict purpose namespace, canonical statement/render binding, expiry and audience precede acceptance. Relay/CLI requests require a nonce and expiry. Replay entries are independently receiver-owned, locked, bounded and keyed by namespace/audience/principal/nonce; no signature counter is a replay policy. The receiver-clock high-water and consumed nonce persist together before returning accepted; any later supplied time below high-water refuses, including after pruning expired entries. Resume/export inspect without consuming, through `reevaluate`. Public export is a named allowlist, never a directory archive.

### reevaluate

| Param | Type | Multiplicity | Constraints |
|---|---|---|---|
| response | Response | 1..1 | |
| audience | String | 1..1 | nonEmpty |
| now | Integer | 1..1 | min: 0 |
| verifier_policy | VerifierPolicy | 1..1 | |

Returns: AcceptanceVerdict[1..1]

Grades a Response as `accept` does, under the receiver's current enrollment, the rule in force at `now`, the evaluation instant passed to grading, and the selected tool, and stops at `graded`. It needs no open window and reports whether the window is open, never reads or writes the replay store, takes no session lock and writes no byte. Its verdict has accepted false. Reconciliation and export inspect through it.

### handoff

| Param | Type | Multiplicity | Constraints |
|---|---|---|---|
| session | Session | 1..1 | |

Returns: Session[1..1]

For generation and signing all three streams must be local terminals. Parent stops input reads and restores normal terminal mode before child spawn; OpenSSH owns masked passphrase/PIN and touch waits. The controlling terminal `/dev/tty` must open. For a generation or signing child the parent passes the child's stderr through to the terminal unchanged as it arrives and matches whole lines against the failure classes of the signing machine; only the class is kept. No transcripts, secret pipes, credential environment or caches exist. The wait has the monotonic limit of NFR-001-AC-3. Parent always regains/restores terminal ownership after success, failure, spawn error, Ctrl-C and expiry; child is reaped before return. Native mode is unavailable outside measured macOS; trusted display is unavailable everywhere until qualified.

## Features

| Feature | Kind |
|---|---|
| open | operation |
| reconcile | operation |
| accept | operation |
| reevaluate | operation |
| handoff | operation |

## Offered Operations

Two core tables answer this for every driver: one for saved sessions and one, below it, for operations that need no session. Capability, window, policy, tool and flag guards of the lifecycle machines then decide admission. A dash means the operation is not offered. `status` and listing are offered for every session, including one that cannot be read.

| Kind and stage | sign | generate or import | reconcile | publish | report | response | evidence | retry | archive |
|---|---|---|---|---|---|---|---|---|---|
| sign, not_started | offered | - | offered | - | - | - | - | - | offered |
| sign, partially_signed | offered | - | offered | - | offered | - | - | - | offered |
| sign, awaiting_human | - | - | offered | - | offered | - | - | - | - |
| sign, observed_success | - | - | offered | - | offered | - | - | - | offered |
| sign, observed_failure or unknown_interaction | - | - | offered | - | offered | - | - | offered | offered |
| sign, verified | - | - | offered | - | offered | offered | offered | - | offered |
| enroll, not_started | - | offered | - | - | - | - | - | - | offered |
| enroll, partially_enrolled | - | offered | offered | - | offered | - | - | - | offered |
| enroll, awaiting_human | - | - | offered | - | offered | - | - | - | - |
| enroll, observed or unknown | - | - | offered | - | offered | - | - | - | offered |
| enroll, ready_to_publish | - | - | offered | offered | - | - | - | - | offered |
| enroll, publishing | - | - | offered | offered | - | - | - | - | offered |
| enroll, published | - | - | offered | - | - | - | - | - | offered |
| unreadable or inconsistent session | - | - | - | - | - | - | - | - | offered |

`status`, `list`, `response`, `evidence`, `reevaluate` and acceptance inspection are reads: they take no write lock on the session and change no byte. `reconcile` writes only when it applies a transition; on `verified` and `published` it reverifies and returns the observation without writing. `archive` moves the whole session directory under the home's archive directory, changes nothing inside it, keeps the request claim, and touches no key or policy. It is refused policy/policy for an enrollment whose configured signer policy signs with keys held inside the session. It is the way out of a session with no onward operation, and an explicit way to give up on one. A damaged policy directory is not a session and still needs the manual reset.

Operations that need no session are keyed by the state of the selected policy directory:

| Policy state | setup | enroll | create request | import request | verify | reevaluate | trust export | trust import |
|---|---|---|---|---|---|---|---|---|
| absent | offered | offered | offered | - | - | - | - | offered |
| incomplete | offered | - | offered | - | - | - | - | offered |
| configured | offered | - | offered | offered | offered | offered | offered | - |
| verifier | offered | - | offered | - | offered | offered | - | offered |
| certified | offered | - | offered | - | offered | offered | - | offered |
| damaged | offered | - | offered | - | - | - | - | - |

`trust import` is offered on a verifier policy only to repeat the import that made it: identical content succeeds and writes nothing, and different content is `artifact/policy`. On a certified policy it repeats the import of the same certificates or replaces them as FR-014-AC-7 states. A directory that offers `trust import` and holds an entry an import does not leave refuses it `artifact/policy` (FR-014-AC-2). `create request` writes a file and uses no state of the policy directory.
