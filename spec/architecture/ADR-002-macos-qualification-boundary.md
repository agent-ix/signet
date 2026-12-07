---
id: ADR-002
title: Shared preparation through the macOS qualification boundary
type: ADR
relationships:
  - target: ix://agent-ix/signet/FR-009
    type: realizes_requirement
---
# ADR-002: Shared preparation through the macOS qualification boundary

## Status

Accepted for the implemented non-signing qualification boundary. This records the helper design delivered by the preparation and runtime-feature changes. Native signing and trusted-display qualification remain outside this decision.

## Context

The [macOS qualification requirement](../functional/FR-009-macos-qualification.md) needs a native-language entry point without a second definition of signed meaning. A Swift mirror of Request, a second renderer or caller-provided display text could disagree with the common binding while appearing to prepare the same statement.

The C boundary also introduces memory and lifecycle obligations absent from the file protocol. Bounded JSON does not establish the validity of a raw pointer, and returning a Rust allocation would leave ownership ambiguous. Cancellation or reuse of an operation identifier must not expose a different operation's bytes.

The delivered qualification client has no qualified native signing backend. It can establish exact byte parity and refusal behavior; it cannot establish key isolation, biometric action, prompt capacity or the identity of an executing build.

## Decision

### Shared semantic and artifact owner

The [separate bridge manifest](../../helpers/macos/bridge/Cargo.toml) imports the root library with default features disabled and only runtime enabled. Its dev and release static artifacts use panic-abort without changing the portable library or CLI profiles.

[build.rs](../../helpers/macos/bridge/build.rs) generates the C header and Swift module map from the Rust ABI declarations. The [Swift client](../../helpers/macos/swift/Qualification.swift) imports that generated module; it owns an opaque operation identifier and caller buffers, not a Swift Statement/Request schema. The existing [helper figure](../../helpers/macos/README.md) depicts this preparation boundary.

[Registry::prepare](../../helpers/macos/bridge/src/registry.rs) calls the common strict decoder, Request validation, renderer, canonicalizer and signing-bytes method. It compares the primary signer fingerprint of the Request with the separately supplied expected fingerprint before admitting an operation. Equality establishes that preparation selected the expected public identity; neither that argument nor a successful comparison asserts enrollment trust or native key possession. The file protocol is Request and Response version 2.

### Memory and operation ownership

The [ABI functions](../../helpers/macos/bridge/src/abi.rs) borrow immutable readable input ranges only for a synchronous call. Rust owns the prepared copies. ABI version is checked before preparation reads; each input range's length and null/nonzero combination are checked before that range is read. Raw-pointer callers still must supply live initialized readable input ranges, writable output ranges of the declared capacity and no concurrent mutation or aliasing. The boundary does not claim to validate arbitrary nonnull addresses.

Views are copied into caller-owned buffers. A zero-capacity size query reports the exact required length; insufficient capacity produces no partial output. Unknown selectors refuse. No Rust allocation pointer is returned, no input/output pointer is retained, and no foreign free operation exists. The registry mutex keeps a view alive throughout its synchronous copy.

The registry admits one operation. A nonzero monotonically increasing generation identifies its current owned bytes; checked generation exhaustion refuses admission. Its implemented state transitions are:

```text
Prepared --cancel--> Cancelled --release--> Released
Prepared --release-----------------------> Released
Cancelled --cancel--> Cancelled
```

Prepared and Cancelled are the registry's closed state variants. Released means the active slot is absent, not another persisted or serialized state. A prepared sign request refuses as unqualified and leaves preparation unchanged. Cancel discards the prepared views; canceled view/sign requests refuse as cancelled. Normal release from Prepared is valid because there is no work to join. Repeated release, stale identifiers and a previous generation acting on a later admission refuse.

### Refusal and future native boundary

The generated result carries existing common ErrorCode spellings, including its typed Storage fallback. Native-error classification in Registry uses exact domain/code pairs. The Swift adapter forwards those pairs and excludes descriptions and user-info dictionaries from classification. A native failure reason does not establish that a prompt or signing attempt occurred.

The current sign function always refuses before native key access, authentication, signature output or any durable attempt transition. There is no worker, key reference, transport endpoint, native callback or runtime enable switch in this slice. The ABI owns only volatile preparation state; it creates no competing operation journal.

Any later qualified signer must use the common session guarded lifecycle and AttemptOutcome vocabulary at the native-start boundary. In particular, interrupted work after possible key use must retain OutcomeUnknown instead of being replayed or labeled as a proven denial. This decision records that future counterpart; it does not claim that the preparation client implements or qualifies native signing.

### Criterion mechanisms and existing verification seams

| Criterion | Implemented mechanism and counterpart | Existing verification seam |
|---|---|---|
| FR-009-AC-1 | Common Rust preparation and generated-header Swift calls expose five byte views; literal shared vectors remain the expected values. | [swift_vectors.rs](../../helpers/macos/bridge/tests/swift_vectors.rs) compiles and links the real Swift executable, then compares all four vectors in both supported profiles. |
| FR-009-AC-2 | ABI version/range checks and common strict Request validation precede operation allocation; fingerprint mismatch refuses. | The same Swift target checks binding, unknown/duplicate fields, oversized input, OS profile and identity refusals; [abi_contract.rs](../../helpers/macos/bridge/tests/abi_contract.rs) checks unsupported ABI and invalid ranges. |
| FR-009-AC-3 | Synchronous borrowed inputs and checked complete copies into caller-owned buffers preserve the generated C layout. | abi_contract checks null inputs, size queries, unchanged short-buffer sentinels, successful exact copies and unknown selectors. Swift linkage exercises the generated layout across languages. |
| FR-009-AC-4 | The mutex-protected single slot, unique generations, closed state and release guards keep operation ownership exclusive. | [Registry unit tests](../../helpers/macos/bridge/src/registry.rs) exercise Busy/Locked admission, repeated cancel, terminal canceled reads/signs, release, stale identifiers and generation exhaustion; ABI/Swift tests exercise the public calls. |
| FR-009-AC-5 | Prepared sign refuses Unqualified; canceled sign refuses Cancelled; neither path has a native backend or journal start. | Registry and ABI tests check refusal and unchanged prepared views; Swift sign/cancel cases check the refusing executable exit and absent signature output. Source inspection establishes the absence of a native-start path. |
| FR-009-AC-6 | One Rust domain/code mapping returns common lockout/cancel/interrupted/unavailable codes; descriptions are not inputs to that function. | Registry tests cover known and unknown domain/code pairs; ABI and Swift tests exercise translation, including an NSError containing deceptive description text. |

These seams verify the implemented boundary rather than a mocked renderer or native signer. They do not substitute for unperformed hardware or interoperability measurements.

## Consequences

The native-language qualification route shares the portable semantic owner and its byte bounds. One generated C declaration source avoids a hand-maintained Swift wire mirror. The separate static artifact contains the unsafe pointer boundary while the portable crate retains its own safety and feature policies.

Cancellation and release are auditable without claiming a durable native operation. The client can be used to qualify common rendering and binding behavior while signing remains explicitly unavailable. The additional artifact and generated header require their own focused compile, ABI and Swift integration checks when code changes.

Native key access-group isolation, actual sheet text/capacity, fresh prompts, cancellation/fallback behavior and real helper signatures verified on Linux remain separate qualification obligations. Enrollment can declare trust in group-authorized code only; an unchanged signature does not attest the executing build or selectively enforce refusal of one authorized build. No OS-enforced isolation or trusted-display capability is inferred from this preparation design.

## Alternatives Considered

- A separately maintained Swift decoder or renderer would create a second semantic owner and an unchecked producer/checker disagreement path.
- Exposing Rust-owned buffers would add foreign allocation lifetime and freeing obligations. Caller-owned synchronous copies keep that lifetime local.
- Reusing generation identifiers or combining cancellation with implicit release would let a stale caller address another operation or make release ownership ambiguous.
- Adding a provisional native backend or journal now would require unmeasured prompt/key claims or a second durable lifecycle. The explicit unqualified refusal preserves the delivered slice's boundary.
- Attaching the Mac criteria to the provider's feature-boundary decision would assert design coverage for unrelated mechanisms. This decision realizes only the Mac qualification requirement.
