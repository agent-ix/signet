---
id: ADR-003
title: Common durable work tickets and a bounded qualification agent
type: ADR
relationships:
  - target: ix://agent-ix/signet/FR-011
    type: realizes_requirement
  - target: ix://agent-ix/signet/ADR-002
    type: relates_to
  - target: ix://agent-ix/signet/ADR-004
    type: relates_to
---
# ADR-003: Common durable work tickets and a bounded qualification agent

## Status

Accepted for the software-only qualification transport and common lifecycle extension. Native signing remains unqualified.

ADR-004 governs retry: a signing attempt that produced no signature may be retried on an explicit human request, as a new attempt with a new operation id. No resume or completion route signs again, and every attempt follows the ticket rules.

## Context

The common [workflow](../../src/workflow.rs) already checks the exact claimed Request, tool provenance, immutable artifacts and enrollment policy before persisting Begin and invoking OpenSSH. Its private session mutation and [transition table](../../src/session.rs) prevent resume from signing again. An agent callback must use that same checkpoint rather than introducing a helper journal or a second transition table.

The [preparation adapter](ADR-002-macos-qualification-boundary.md) has no native backend. A real stock OpenSSH transport exercised with a software key can qualify framing, exact request selection, cleanup and durable attempt ownership while leaving biometric signing unavailable. Valid SSHSIG alone is insufficient evidence: ssh-keygen can use a sibling private key and bypass an agent.

## Decision

### Core-owned API and persistence

Factor the existing `workflow::sign` checks into one private common preflight. Add these public runtime APIs, with private fields and immutable accessors rather than session mutation:

```rust
prepare_sign(&Session, &OpenSsh, &dyn IdentityPolicy) -> Result<SignSelection>
begin_sign_work<'s>(
    &'s mut Session, &OpenSsh, &dyn IdentityPolicy,
    &SignSelection, OperatorAction,
) -> Result<WorkTicket<'s>>
begin_sign_work_guarded<'s>(
    &'s mut Session, &OpenSsh, &dyn IdentityPolicy,
    &SignSelection, OperatorAction, &dyn Fn() -> Result<()>,
) -> Result<WorkTicket<'s>>
CompletionEvidence::observed(command_exit: Option<i32>) -> CompletionEvidence
CompletionEvidence::unknown(command_exit: Option<i32>, failure: Error) -> CompletionEvidence
CompletionEvidence::with_operator_action(self, OperatorAction) -> CompletionEvidence
WorkTicket::complete(self, &OpenSsh, &dyn IdentityPolicy, CompletionEvidence) -> Result<()>
WorkTicket::complete_guarded(
    self, &OpenSsh, &dyn IdentityPolicy,
    CompletionEvidence, &dyn Fn() -> Result<()>,
) -> Result<()>
```

`SignSelection` contains a validated immutable snapshot: session and operation UUIDs, Request digest and canonical bytes, namespace, selected public identity bytes checked against the durable digest, fingerprint, mode and tool provenance. It is preparation, not permission to sign. Its construction uses the strict common Request and canonicalization/rendering owner; there is no SSH parser or renderer in core. The public identity read uses the existing file bounds and nonsymlink checks.

`begin_sign_work` repeats the same preflight and requires equality with the earlier selection before changing state. It checks the claim, NotStarted Sign session, tool, artifacts, enrollment and current policy, applies the existing Begin transition and operator/pending action, and saves durably before returning a ticket. An error, including save/fsync failure, returns no ticket. There is no generic public save, transition or record mutation method.

The guarded variant checks the embedding consumer's nonblocking cancellation/deadline function after all repeated preflight, immediately before Begin. That check is the admission linearization point. Cancellation during synchronous preflight therefore leaves both the in-memory and durable session NotStarted. Begin/save is nonpreemptible; cancellation ordered afterward is an attempted operation even if the ticket has not reached its caller yet. The coordinator rechecks before sending the signing grant, retains the ticket on refusal, joins the child, then completes unknown with its actual observed exit. This preserves child evidence without permitting work or rolling an attempted session back to NotStarted.

`WorkTicket` exclusively borrows its owning Session, has no public constructor, Clone or serialization, and retains the private selection witness. Completion accepts no caller-selected Session. The exclusive borrow and consuming completion prevent cross-session, duplicate and simultaneous completion; current stage and witness checks remain defense in depth. No generation token from the preparation C ABI can construct this ticket.

`CompletionEvidence` is a core-owned transient evidence value with private fields. It stores the observed child exit once as `Option<i32>` and separately records either an observed completion or an unknown outcome carrying the original common Error. It contains no durable stage and does not duplicate an exit inside AttemptOutcome. The two constructors cannot represent NotStarted after ticket issuance. The optional with_operator_action builder carries an actual new operator report for persistence in the existing operator_action field, including CancelAttempted; omission preserves the existing report. An operator report is neither inferred from nor replaced by an exit code or native failure classification. This permits reporting cancellation while the ticket exclusively borrows Session without exposing record mutation.

Consuming completion writes the evidence's exit into existing SessionRecord.command_exit and projects its certainty to the existing AttemptOutcome: observed completion becomes Completed(command_exit), while unknown becomes OutcomeUnknown regardless of exit. The existing transition/save machinery owns the resulting stage. For an observed completion, normal common `resume` may check artifacts/policy and cryptographically reconcile the signature. An exit is an observation, not acceptance; artifact/policy drift cannot yield Verified.

For cancellation, interruption or another error after ticket issuance, completion saves UnknownInteraction together with any independently known exit and returns the original failure. It MUST NOT automatically invoke `resume`, return a response, publish success or accept a late artifact. In particular, an observed child exit 0 followed by cancellation before completion remains command_exit = 0 and stage = UnknownInteraction; exit 0 cannot override uncertainty. Only a later explicit reconciliation action may verify a signature left by that attempted operation, without signing again. The coordinator collects the reaped child's observed exit before constructing this evidence, including cancellation races, and does not invent an exit when none is known.

Guarded observed completion separates the existing common artifact/policy/cryptographic inspection from applying its observation. Inspection returns owned transient data while the session stays AwaitingHuman; it does not publish a verification checkpoint. A second guard check after all blocking inspection is the completion linearization point. Cancellation or deadline expiry during verification discards that observation, saves UnknownInteraction with the known exit and operator report, and returns failure. A winning completion check permits the existing outcome and verification transitions/save; cancellation arriving afterward is ordered after committed completion and does not retroactively change its result. The default CLI route retains its existing observed-outcome-before-resume ordering. Both routes use the same inspection/application functions and existing transition table, with no second durable state machine.

If saving the unknown checkpoint itself fails, return the storage failure rather than claiming the outcome was durably recorded; preserve the original operation failure's stable code in safe error context. The prior durable AwaitingHuman checkpoint still forbids another Begin. Existing OpenSSH error semantics remain: save OutcomeUnknown and return the original tool error when saving succeeds, without automatically reconciling; a storage error takes precedence when saving fails. The success path retains its existing reconciliation. No completion path resets an attempted session to NotStarted.

The current `workflow::sign` delegates to these primitives while retaining its current command/prompt behavior. SessionRecord v1, request claims, fixed artifact names, AttemptOutcome and next_stage remain the only durable lifecycle. The ticket has no Drop implementation that performs I/O; abandonment leaves the durable attempted checkpoint. Resume may verify an existing signature or classify the missing result as unknown, but never invokes a signer.

```text
NotStarted -- exact match + common preflight + durable Begin --> AwaitingHuman
     |                                                           |
     +-- cancellation: no ticket                                 +-- completion --> existing observed stages
                                                                 +-- uncertainty --> UnknownInteraction + failure, no auto-resume
                                                                 +-- process death: resume only, never Begin again
```

### Typed agent boundary

Implement a separate Rust helper module under `helpers/macos`, retaining the root dependency with `default-features = false, features = ["runtime"]`. Use ssh-agent-lib 0.6.0 protocol types with its default agent/codec features disabled; do not use its Codec or server. Use tokio-util's standard big-endian four-byte LengthDelimitedCodec configured with a 16 KiB maximum before reading any frame body. Decode typed messages from a completed immutable frame and require the typed reader to finish with no trailing bytes; encode responses through the same maintained types.

Offer only the selected plain P256 public identity. Identity enumeration does not issue a ticket. A SignRequest must contain that exact public credential, zero flags and bytes exactly equal to `ssh_key::SshSig::signed_data(namespace, HashAlg::Sha512, canonical_request)`, using ssh-key 0.6.7. That library constructs the empty reserved field and SSHSIG hash input. No handwritten SSH, SSHSIG, DER or ECDSA encoding is introduced. Reject all other request types, including extensions and certificates. One validated sign request consumes the operation's only grant; a second request cannot issue another ticket even if the child retries.

The endpoint resides in a fresh private operation directory with restricted directory/socket permissions. Same-user access can still consume connection/frame budgets or cancel progress; it cannot change the immutable identity or bytes admitted to work. Socket permissions do not authenticate the caller or establish enrolled helper trust.

#### Admission before typed decoding

Published ssh-agent-lib 0.6.0 SignRequest decoding delegates its data field to ssh-encoding 0.2.0 `Vec<u8>::decode`. In that release, `Reader::read_prefixed` constructs a NestedReader with the declared length without checking the parent remaining length; Vec allocates that declared length before reading. `usize::decode` caps it at 0xFFFFF, but that still permits nearly 1 MiB allocation from a short 16 KiB frame. Full Request decoding also admits unwanted key-addition message decoders before application rejection.

Avoid those speculative allocations by admitting exact encoded frames before decoding. Construct only two approved bodies using the library's typed Encode implementation: RequestIdentities and the exact SignRequest containing the selected P256 credential, expected signing bytes and zero flags. Check encoded_len against 16 KiB before allocation. A received body must equal one of these immutable complete encodings before passing to full Request::decode and reader.finish. This is byte equality with the authorized request, not an independent protocol parser. After decode, still match the typed variant and its credential/data/flags as defense in depth. No dispatch based on manually parsed fields is needed.

Only those two known encodings can reach Request::decode. RequestIdentities allocates nothing. The admitted SignRequest's credential is the library's P256 encoding (at most 104 bytes), so PublicCredential's algorithm, reconstructed buffer and temporary tail have known small sizes; its decoded signing-data Vec cannot exceed the admitted 16 KiB frame. Private-key addition, certificate, RSA/DSA, extension, arbitrary-string and constrained-key decoders are unreachable. No attacker-chosen length can reach their allocation or cryptographic paths. The P256 point decoder processes the already selected fixed point; decoding performs no attacker-selected signature verification or private-key arithmetic.

Budget 128 KiB for the retained approved bodies, current frame and typed decoder's temporary/owned byte buffers, checked when constructing the approved bodies and by source inspection of the pinned decoder. This is a conservative byte-buffer bound for admission/typed decoding, not a whole-process heap ceiling: Tokio codec/runtime allocations, allocator metadata, the separately bounded common Request and child output have their own ownership. The wire cap remains 16 KiB; it is not described as a total memory limit. Process one frame at a time without a queue of decoded requests, and release each typed value before reading the next frame. Test malicious nested lengths in credential, sign-data and unsupported-message bodies on the real admission path, asserting refusal before decode/ticket/port counters advance. A dependency move must reassess this reachable-path argument.

This source argument uses the published [ssh-agent-lib 0.6.0 source archive](https://static.crates.io/crates/ssh-agent-lib/ssh-agent-lib-0.6.0.crate), [ssh-encoding 0.2.0 source archive](https://static.crates.io/crates/ssh-encoding/ssh-encoding-0.2.0.crate) and [ssh-key 0.6.7 source archive](https://static.crates.io/crates/ssh-key/ssh-key-0.6.7.crate). Its inspected paths are `proto/message/{request,sign,credential}.rs`, `src/{reader,decode}.rs` and `src/public/{key_data,ecdsa}.rs`, respectively. The maintained [SshSig API](https://docs.rs/ssh-key/0.6.7/ssh_key/struct.SshSig.html) owns signed_data; [LengthDelimitedCodec configuration](https://docs.rs/tokio-util/latest/tokio_util/codec/length_delimited/struct.Builder.html) owns the outer framing limit.

### Execution ownership, deadlines and cancellation

A synchronous qualification coordinator owns the Session and its ticket on the calling thread. A scoped dedicated thread runs a single-thread Tokio runtime for sockets, the stock child and bounded I/O. Bounded channels carry one validated request/grant and one completion; no Session, durable state or mutable journal crosses to the runtime. Synchronous filesystem/policy/OpenSSH core work stays off the async executor. A grant is sent only after the coordinator receives a validated exact request and successfully obtains the durable ticket. There is no callable signing work item before that acknowledgement.

The software signing port is confined to the qualification/test target. It owns a library-generated P256 key and implements a single cancelable reply, not a general external callback that can block forever. Native signing has no port implementation. The C ABI keeps its existing Unqualified refusal and does not expose ticket polling in this slice. The transport does not become an advertised production biometric signing endpoint.

One operation permits one agent signing child, one live connection, four total accepted connections and eight total received frames. Existing common tool/policy inspection still invokes its bounded fingerprint/version/verification commands; those do not issue signing grants. Count frames before typed dispatch, including invalid messages. Exhaustion terminates the operation. One validated request permits one port invocation. An outstanding reply races cancellation and a deadline; late replies are discarded and cannot transition the ticket to success.

Use a shared monotonic overall deadline of 180 seconds, with phase deadlines clamped to remaining overall time: preparation 15 seconds, waiting for the matching sign request 15 seconds, signing reply 120 seconds, final verification 15 seconds, and teardown 5 seconds. Endpoint bind/spawn failure, accept, each frame read/write, reply and child exit all observe cancellation/deadline. Phase budgets are maxima, not independent extensions. Tests inject shorter limits and synchronization barriers/paused clock rather than sleeping and guessing that a stage occurred.

Extend OpenSsh with an optional absolute deadline, used to clamp its existing per-command timeout for the qualification operation; default callers retain current behavior. Check the deadline between synchronous preflight operations as well. These are userspace wait budgets: kernel filesystem stalls cannot be preempted, and this design does not promise to cancel an in-progress fsync. After ticket issuance, any such error still forbids replay.

Drain stdout/stderr concurrently, retaining at most 64 KiB each and terminating on excess. Capture one absolute teardown deadline before stopping the endpoint or joining anything: the earlier of overall expiry and teardown entry plus five seconds. Output cleanup uses that same deadline, including time already spent joining; an already-expired deadline refuses immediately instead of restarting a relative timeout. Mandatory process kill/reap, task/thread joins and kernel filesystem operations still finish even if nonpreemptible OS or CPU cleanup crosses the deadline. This exception does not extend bounded userspace I/O waits or permit a successful operation after its completion guard expires.

Maintain one owned child guard. Every exit path closes the listener and connection, cancels port work, kills/reaps an unfinished child, and joins all tasks and the scoped runtime thread before removing the private endpoint. No detached tasks, orphan child or automatic signing retry remains. Cancellation winning the admission check leaves NotStarted; after Begin it completes OutcomeUnknown even if a callback may not have reached key use. Completion retains any observed child exit and existing operator report, and returns cancellation without automatic reconciliation. This deliberately avoids treating uncertain cancellation as proven denial or promoting a late signature to success during cancellation.

### Software proof and claim boundaries

The test fixture generates a P256 secret in memory with the maintained key library. The selected public file has a basename/location with no sibling private key; no private key path or secret is supplied to the child. Start stock ssh-keygen with the private endpoint in SSH_AUTH_SOCK and the public file selected, common namespace and explicit SHA512. Clear inherited agent/provider/askpass configuration, set controlled locale, and supply null stdin so no passphrase or GUI fallback is possible. Its input is the common canonical Request file. A successful round trip must assert exactly one validated durable ticket and one signing-port invocation, unchanged canonical Request/artifacts, and a public SSHSIG accepted by the common verifier. A control with no port grant cannot succeed through a local secret fallback.

Keep Request/Response v2 with a one-key set whose primary is the enrolled plain P256 key (key type ecdsa, mode software), the 1 MiB decoder/response bound and 64 KiB signature bound. Reject a selection whose conservative response-size allowance cannot fit before issuing work, and enforce exact encoded response size at output. The produced evidence has declared class Software, unknown UP/UV, helper enrollment trust false and trusted display false. No test result claims Touch ID operation, prompt budget, isolation or actual helper enrollment. Group/access-group trust remains the only possible later enrollment claim; no exact executing-build attestation is inferred.

### Implementation and focused verification plan

| Criterion | Implementation boundary | Planned focused proof |
|---|---|---|
| FR-011-AC-1 | Factor workflow preflight and durable Begin into private-field selection/ticket APIs. | Existing sign tests plus save-before-grant failure, changed policy/tool/artifacts and claim mismatch cases. |
| FR-011-AC-2 | Exclusive Session borrow, consuming CompletionEvidence, command_exit and existing AttemptOutcome/next_stage; explicit later reconciliation for unknown outcomes. | Ticket abandonment/process recovery, duplicate/stale misuse refusal, cross-session identity checks and no replay; unknown completion with a valid late artifact returns the original failure and remains UnknownInteraction with no response; observed exit 0 plus cancellation preserves exit 0 and operator report while remaining unknown. A later explicit resume may verify that artifact. Storage failure is reported with the original failure code, and the old OpenSSH error path retains its refusal semantics. Compile-time ownership examples where appropriate. |
| FR-011-AC-3 | Typed credential/data/flag equality before the grant channel. | Real typed adverse requests for wrong key/data/flags/extensions/certificates and a second sign; zero ticket/callback count on pre-work refusals. |
| FR-011-AC-4 | Maintained bounded framing, library-encoded exact admission and full typed Decode/finish. | Outer oversize, truncation, trailing bytes, nested malicious lengths and connection/frame budgets; malformed input never reaches speculative typed allocation. |
| FR-011-AC-5 | Coordinator ownership, guarded common commit points, bounded output and one absolute teardown deadline. | Policy barriers cancel inside repeated preflight and common verification: no Begin/grant before admission, and known exit 0 remains unknown without verification after completion refusal. Paused-clock teardown includes earlier join time and expired overall budget. Existing accept/read/reply/output/child cleanup tests remain focused counterparts. |
| FR-011-AC-6 | Isolated software port and stock ssh-keygen child; common final verifier. | End-to-end software P256 SSHSIG, one grant/one callback assertion, no-sibling-secret control, unchanged Request and honest evidence fields. |
| FR-011-AC-7 | Existing generated C ABI refusal remains separate from qualification target. | Focused existing sign-refusal regression and source inspection of the absent native backend. |

The core API is implemented in [sign_work.rs](../../src/workflow/sign_work.rs); the existing [sign wrapper](../../src/workflow.rs) delegates to it. [Transport](../../helpers/macos/qualification/src/transport.rs) is compiled only with the explicit software-fixture feature. [Common ticket tests](../../tests/sign_work.rs) and [real transport tests](../../helpers/macos/qualification/src/transport/tests.rs) exercise the mechanisms above. The native C ABI remains unchanged.

Run focused root workflow/session tests for touched behavior and the helper transport target through the shared build lease; no aggregate root gate or repeat of unrelated Swift preparation coverage. New exact dependency pins, nested lock changes and license policy receive focused inspection before code acceptance. Do not modify the shared trace modules to clear the installed matrix failure; report that limitation separately from focused artifact validation.

## Consequences

The common checkpoint becomes reusable without exposing session mutation or duplicating persistence. OpenSSH and a later qualified native backend share one attempt boundary, while software transport evidence can be collected now. The thread/channel boundary adds cleanup obligations but keeps synchronous durable state off the async executor.

The pinned decoder permits speculative inner-length allocation in general. Exact encoded admission confines its reachable paths to already authorized bytes without replacing its parser or claiming the wire cap bounds the whole heap. Native signing and its physical qualification remain separate and unavailable.

## Alternatives Considered

- A helper-owned durable journal would compete with the existing request claims and transition table and admit inconsistent replay decisions.
- Returning a serializable bearer token, exposing Session mutation or accepting a completion-selected Session would weaken ownership and permit forged or cross-session completion.
- Issuing a ticket at listener startup would record an attempt before any exact agent request and enlarge the work authority. Admission follows exact matching instead.
- Using ssh-agent-lib's default Codec/server would not enforce the accepted frame and lifetime bounds. Handwritten SSH/DER decoding would create another protocol owner.
- Treating a valid software SSHSIG as sufficient proof would miss local-key bypass and falsely suggest native hardware qualification.
- Wiring a provisional native callback through the C ABI would cross the unqualified hardware gate. The software target and refusing ABI stay separate.
