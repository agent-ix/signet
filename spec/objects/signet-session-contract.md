---
id: signet_session_contract
title: SignetSessionContract
type: interface
object: interface
relationships:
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
    inputs: [response, audience, now]
    output: PublicVerification
    semantics: independently selected local trust and replay store; consume only after verification
  - name: handoff
    inputs: [session]
    output: Session
    semantics: checkpoint, release terminal, exactly one inherited-stream child, restore terminal
  - name: retry
    inputs: [session]
    output: Session
    semantics: explicit human request; return a failed attempt without a signature to not_started with a new operation_id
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
  - name: import_trust
    inputs: [public_enrollment, expected_fingerprint, expected_mode, policy_directory]
    output: PolicyState
    semantics: create a verifier policy after the receiver's own expectations match
invariants:
  - session_id never changes; operation_id changes only with a return to not_started
  - selected request, identity and tool/provider references never change
  - observed public-key and signature digests never change
  - operator_action is never inferred from command exit, signature or flags
  - begin, key generation and signing require a signer capability constructed only by the capability guard
  - drivers hold no guard; every admission and refusal is decided by the core
  - a refusal that needs no child process leaves durable state unchanged
  - every guard fact is read again in the commit that uses it
  - read operations change no durable byte
  - no secret material enters a serializable type, argv, environment or parent-owned pipe
```

## Associated Types

| Type | Multiplicity |
|---|---|
| Session | 1..1 |
| Response | 1..1 |
| PublicVerification | 1..1 |

## Operations

### open

| Param | Type | Multiplicity | Constraints |
|---|---|---|---|
| session_id | UUID | 1..1 | |

Returns: Session[1..1]

An `OfferedOperations` answer lists each operation of the tables below with either admission or the typed refusal. A `SessionEntry` is a session id with either its summary (kind, stage, next action) or the typed refusal that made it unreadable or busy. `archive` returns an `ArchivedSession`: the archived session id and location. `PolicyState` is the state of the local policy machine.

`SessionRecord` version 1 persists operation kind, stage, exact UUIDs, tool/provider provenance and `ArtifactManifest`. Enrollment manifests declare `key` and `key.pub`; signing manifests declare the request and signature of one attempt, `attempts/<operation_id>/request.json` and `attempts/<operation_id>/request.json.sig`. The attempt's request file is written from the recorded Request before `begin` when absent; different content refuses. Only the current operation id's paths are ever read. Manifest entries are fixed relative names, never caller-selected paths. Native imports persist canonical external handle/public paths plus an exact native reference before begin; Signet never reads the handle's bytes. Enrollment observation adds an identity once; publication persists immutable canonical policy directory, identity and expected allowed-signers digest before writing bytes. A partial policy remains publishing; resume only inspects. An explicit publish continuation creates only missing exact files in that same destination. Publishing adds the bound policy digest once. Signing starts with identity and request already selected. Later changes to any selected reference refuse. An observed public-key digest prevents replacement even by another key with misleading metadata. Unsupported versions, unknown fields, impossible kind/state/shape combinations and changed observed artifact bytes refuse.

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

Returns: PublicVerification[1..1]

File routing is `Request` in, `Response` out. Response cannot choose policy, executable, verifier clock or audience. Strict purpose namespace, canonical statement/render binding, expiry and audience precede acceptance. Relay/CLI requests require a nonce and expiry. Replay entries are independently receiver-owned, locked, bounded and keyed by namespace/audience/principal/nonce; no signature counter is a replay policy. The receiver-clock high-water and consumed nonce persist together before returning accepted; any later supplied time below high-water refuses, including after pruning expired entries. Resume/export inspect without consuming. Public export is a named allowlist, never a directory archive.

### handoff

| Param | Type | Multiplicity | Constraints |
|---|---|---|---|
| session | Session | 1..1 | |

Returns: Session[1..1]

For generation and signing all three streams must be local terminals. Parent stops input reads and restores normal terminal mode before child spawn; OpenSSH owns masked passphrase/PIN and touch waits. For a signing child the parent passes the child's stderr through to the terminal unchanged as it arrives and matches whole lines against the failure classes of the signing machine; only the class is kept. No transcripts, secret pipes, credential environment or caches exist. The wait has the monotonic limit of NFR-001-AC-3. Parent always regains/restores terminal ownership after success, failure, spawn error, Ctrl-C and expiry; child is reaped before return. Native mode is unavailable outside measured macOS; trusted display is unavailable everywhere until qualified.

## Features

| Feature | Kind |
|---|---|
| open | operation |
| reconcile | operation |
| accept | operation |
| handoff | operation |

## Offered Operations

Two core tables answer this for every driver: one for saved sessions and one, below it, for operations that need no session. Capability, window, policy, tool and flag guards of the lifecycle machines then decide admission. A dash means the operation is not offered. `status` and listing are offered for every session, including one that cannot be read.

| Kind and stage | sign | generate or import | reconcile | publish | report | response | evidence | retry | archive |
|---|---|---|---|---|---|---|---|---|---|
| sign, not_started | offered | - | offered | - | - | - | - | - | offered |
| sign, awaiting_human | - | - | offered | - | offered | - | - | - | - |
| sign, observed_success | - | - | offered | - | offered | - | - | - | offered |
| sign, observed_failure or unknown_interaction | - | - | offered | - | offered | - | - | offered | offered |
| sign, verified | - | - | offered | - | offered | offered | offered | - | offered |
| enroll, not_started | - | offered | - | - | - | - | - | - | offered |
| enroll, awaiting_human | - | - | offered | - | offered | - | - | - | - |
| enroll, observed or unknown | - | - | offered | - | offered | - | - | - | offered |
| enroll, ready_to_publish | - | - | offered | offered | - | - | - | - | offered |
| enroll, publishing | - | - | offered | offered | - | - | - | - | offered |
| enroll, published | - | - | offered | - | - | - | - | - | offered |
| unreadable or inconsistent session | - | - | - | - | - | - | - | - | offered |

`status`, `list`, `response`, `evidence` and acceptance inspection are reads: they take no write lock on the session and change no byte. `reconcile` writes only when it applies a transition; on `verified` and `published` it reverifies and returns the observation without writing. `archive` moves the whole session directory under the home's archive directory, changes nothing inside it, keeps the request claim, and touches no key or policy. It is the way out of a session with no onward operation, and an explicit way to give up on one. A damaged policy directory is not a session and still needs the manual reset.

Operations that need no session are keyed by the state of the selected policy directory:

| Policy state | setup | enroll | create request | import request | verify | trust export | trust import |
|---|---|---|---|---|---|---|---|
| absent | offered | offered | offered | - | - | - | offered |
| incomplete | offered | - | offered | - | - | - | offered |
| configured | offered | - | offered | offered | offered | offered | - |
| verifier | offered | - | offered | - | offered | - | - |
| damaged | offered | - | offered | - | - | - | - |
