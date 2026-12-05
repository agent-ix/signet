---
id: signet_session_contract
title: SignetSessionContract
type: interface
object: interface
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
invariants:
  - session_id and operation_id never change
  - selected request, identity and tool/provider references never change
  - observed public-key and signature digests never change
  - operator_action is never inferred from command exit, signature or flags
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

`SessionRecord` version 1 persists operation kind, stage, exact UUIDs, tool/provider provenance and `ArtifactManifest`. Enrollment manifests declare `key` and `key.pub`; signing manifests declare `request.json` and `request.json.sig`. Manifest entries are fixed relative names, never caller-selected paths. Native imports persist canonical external handle/public paths plus an exact native reference before begin; Signet never reads the handle's bytes. Enrollment observation adds an identity once; publication persists immutable canonical policy directory, identity and expected allowed-signers digest before writing bytes. A partial policy remains publishing; resume only inspects. An explicit publish continuation creates only missing exact files in that same destination. Publishing adds the bound policy digest once. Signing starts with identity and request already selected. Later changes to any selected reference refuse. An observed public-key digest prevents replacement even by another key with misleading metadata. Unsupported versions, unknown fields, impossible kind/state/shape combinations and changed observed artifact bytes refuse.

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

For interactive mode all three streams must be local terminals. Parent stops input reads and restores normal terminal mode before child spawn; OpenSSH owns masked passphrase/PIN and touch waits. No transcripts, secret pipes, credential environment or caches exist. Parent always regains/restores terminal ownership after success, failure, spawn error and Ctrl-C; child is reaped before return. Explicit batch software mode has null streams, empty fixture passphrase and a monotonic deadline. It cannot invoke devices or retry encrypted fixture prompts. Native mode is unavailable outside measured macOS; trusted display is unavailable everywhere until qualified.

## Features

| Feature | Kind |
|---|---|
| open | operation |
| reconcile | operation |
| accept | operation |
| handoff | operation |
