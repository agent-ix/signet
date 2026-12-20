---
id: ADR-008
title: Integrated terminal key registration
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-004', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-005', type: relates_to}
  - {target: 'ix://agent-ix/signet/FR-007', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-015', type: relates_to}
  - {target: 'ix://agent-ix/signet/NFR-001', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/NFR-002', type: relates_to}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: relates_to}
---
# ADR-008: Integrated terminal key registration

## Status

Approved for implementation in EA-273. EA-272 delivers a design, an executable
state model and supplier characterization. NFR-001-AC-4 and NFR-001-AC-5
authorize a scoped exception for **qualified integrated TUI generation only**.
FR-004-AC-27 allocates the incompatible private schema version and profile.
Host qualification remains a distinct deployment decision. CLI enrollment,
native identity import, signing, key formats, trust policy and signature
requirements keep their current contracts.

## Context

First-time setup, **Manage keys → Register signer** and enrollment resume
reach the same generation loop. It delegates each step to OpenSSH and releases
raw terminal mode. Placing decoration around a live prompt cannot keep its
position, represent its purpose, control input at a touch wait or provide
evidence that a key was created. A TUI can keep its screen stable if it owns
rendering and input throughout an attempt and consumes typed evidence.

Stock OpenSSH 10.6p2 can use forced askpass on a terminal-less child. In the
generation path, the two file-passphrase reads use flags without
`RP_ALLOW_EOF`. The reader converts a failed helper to empty input. Two
failures can consequently compare equal and allow an unencrypted private
file with a zero exit status. A child can write before Signet checks the
process status or learns that the helper failed. Refusing to publish that
file, deleting it later, hiding it under mode 0600 or killing on a timer
cannot restore the no-plaintext-write guarantee.
[OpenSSH 10.6p2 reader](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/readpass.c),
[OpenSSH 10.6p2 generation](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/ssh-keygen.c).

VS Code shows how a UI can own the prompt and reach a worker through local
IPC. Its compatibility wrapper and credential cache serve a different
purpose. GnuPG Pinentry demonstrates a dedicated secret-entry boundary with a
separate cancellation result. Yubico distinguishes a FIDO2 PIN or user
verification from physical touch and the local handle's file passphrase.
[VS Code askpass](https://github.com/microsoft/vscode/blob/main/extensions/git/src/askpass.ts),
[Pinentry and Assuan](https://www.gnupg.org/ftp/blurbs/an-advanced-introduction-to-gnupg.pdf#page=35),
[Yubico FIDO2 SSH examples](https://developers.yubico.com/SSH/Securing_SSH_with_FIDO2.html).

## Decision

Build a separately packaged Rust enrollment worker with a bounded, typed
broker protocol. Link the matching OpenSSH build's internal functions
through a narrow Rust FFI boundary. Build from a verified pinned upstream source release,
starting with the characterized 10.6p2 source as a baseline and reviewing
security updates before selecting the release pin. Treat its internal ABI as
part of the pin. The Signet repository does not vendor OpenSSH or reimplement
its cryptography. Implementation requires
an owner for source verification, package signing, security update triage,
rebuild and requalification on every worker/provider upgrade. Upstream
acceptance is optional for delivery. The initial qualification target is
macOS with the selected OpenSSH installation's FIDO-capable packaging and
a Linux Docker test build. No package or supported Mac configuration is
established by this ADR.

Invoke `sshkey_generate` for software. For FIDO, the scoped adapter links
the matching OpenSSH `ssh-sk` and internal `sk-usbhid` objects into the
isolated worker. Its Rust FFI boundary forwards the credential request
to libfido2 and preserves the typed result for that invocation.
Only `FIDO_ERR_PIN_REQUIRED` authorizes a new call with a PIN.
The integrated adapter executes inside the worker's scope.
Serialize through `sshkey_private_to_fileblob` into an in-memory buffer and verify
interoperability through `sshkey_parse_private_fileblob` in an isolated
verification path. These source-level seams are available for investigation.
The new Rust entry point omits stock prompt and file-write paths. The
worker receives a plan/step and inherited broker endpoint, with no final or
staging filesystem pathname. Remove all disk output paths from the dedicated
entry point, including resident-key and attestation-file options. Audit
provider configuration for file output as well. Before any candidate can
leave memory, require two matching nonempty file-passphrase responses and
successful encryption with the approved OpenSSH KDF/cipher. Reject every
non-success result before serialization, including missing or dead broker,
EOF, malformed frames, mismatched or empty confirmation, expired attempt
and provider failure. In this profile every generated private key or local
handle is passphrase protected. Existing import handles are validated under
their current rules.
[OpenSSH key API](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/sshkey.h),
[OpenSSH FIDO client](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/ssh-sk-client.c).

A FIDO route is eligible with a qualified typed `ProviderCallStarted`
event emitted immediately before the worker's bound hardware invocation,
and an attributed completion, PIN request or typed failure afterward.
The call-start event is sufficient for the hardware-only wait: show
“Touch your YubiKey if it flashes” and disable typing for the full call.
Reserve the precise status “Touch pending” for optional `TouchPending`
events whose provider contract proves that phase. The stock helper has
a blocking request/response interface, so the worker can report the call
boundary and cannot infer a precise touch phase from it. A typed PIN-required
result may lead to a new provider call with the PIN. A qualified adapter
must distinguish the needed PIN from an unclassified refusal. Unknown
PIN/touch failures remain generic device errors. A provider change, if
needed, requires qualification of a Rust FFI/libfido2 adapter that retains
OpenSSH handles, or separate approval of a narrowly maintained upstream
patch and its update ownership.
[OpenSSH FIDO client](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/ssh-sk-client.c#L296-L365),
[OpenSSH internal USB provider](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/sk-usbhid.c).

The UI admits a worker only when the selected installation, worker, provider,
helper, OS and protocol match a locally trusted qualification descriptor.
Bind identity checks to the executable images actually launched and loaded,
including dynamic dependencies. The descriptor and worker come from the
trusted, verified package, outside the session and ambient configuration.
A version string, successful probe, PATH entry or self-reported capabilities
cannot substitute. Establish race-safe artifact selection per host with
immutable installation ownership, kernel image identity/signature enforcement
or an equivalent reviewed mechanism. If the host or an installation layout
cannot guarantee that binding, refuse integration before starting a child.
Keep the exact per-route type and provider capability guard. Admit the
installation's internal FIDO provider only. Any route that uses a
separate helper must also qualify and bind that helper. Do not
inherit SSH_AUTH_SOCK, SSH_SK_PROVIDER, SSH_SK_HELPER, SSH_ASKPASS, loader
overrides, arbitrary config, or arbitrary worker options. Native identity
import continues through the existing exact-reference path. External FIDO
provider overrides and runtime fallback to stock generation are excluded from
this integration. Show a typed unavailable reason in the public plan review.

### Broker, worker and storage boundary

- The existing TUI owns the local alternate-screen terminal. It handles
  public controls and private masked entry. The worker has no controlling
  terminal. Its standard streams never touch the terminal. Discard worker
  diagnostics or map bounded, allowlisted codes from the typed channel.
  Do not render, log or persist raw child output or prompt text.
- The private, inherited, point-to-point endpoint is a proposed exception to
  the current no-pipe rule. Use only intended descriptor inheritance, no
  listener path, ambient discovery, external askpass or third-party helper
  for file prompts. Close unrelated descriptors and prevent inheritance by
  descendants. Allow a verified FIDO helper only its existing OpenSSH
  protocol for the provider operation. Qualify the complete PIN path,
  including helper memory and IPC. Qualify the peer and bind the protocol
  version, operation ID, key role and sequence to one admitted operation.
- Use bounded framed messages on a versioned schema. Separate
  `RequestPassphrase`, `ConfirmPassphrase`, `RequestPin`,
  `ProviderCallStarted`, optional `TouchPending`, `ProviderComplete` and
  `EncryptedCandidate`.
  A touch notification has no response. `Cancel` is a terminal control
  result. No secret reply represents cancel or EOF. Stale, malformed,
  duplicate, oversized or out-of-order active-attempt frames fail closed.
  Ignore late messages after closing the operation. No free text from the
  worker determines routing or enters UI. A rejected PIN ends the attempt.
  Allow a local correction of an empty/mismatched file entry before sending
  a matched pair or calling the device. The worker checks the pair again.
- Limit entry bytes and lifetime. Use no-history input and controlled, cleared
  buffers, including queued events and serialization. Do not retain values
  in widget state clones, traces, argv, environment, core dumps, swap,
  temporary files, durable session state or public output. Qualify process
  dump restrictions and memory handling on each target. NFR-001-AC-6 permits
  encrypted macOS paging solely for transient OpenSSH and linked FIDO provider
  allocations inside isolated workers. Signet-owned credential buffers stay
  locked in memory. Qualification requires positive kernel evidence of encrypted
  paging or its enforced absence and successful locking. Keep the PIN
  independent of the file passphrase. Discard it after the provider call.
  Require an explicit input event on the newly focused secret field, with
  paste and pretyped keys dropped across prompt boundaries.
- Clear software private material is confined to the generation worker
  and a separate, short-lived verification worker. For FIDO, the provider
  and verified OpenSSH helper also handle the clear local handle and its
  metadata while constructing and passing the OpenSSH response. The
  authenticator's private key remains on the device. Qualify the helper,
  provider and private response channel as part of handle custody. The
  generation and verification workers have no private-file writer, receive
  no filesystem output path and use separately bound private IPC endpoints.
  Once the generation worker and
  provider have completed and been reaped, the broker passes the encrypted
  candidate and transient confirmed file passphrase to the verifier.
  The verifier first checks approved nonempty encryption metadata and
  bounded format parameters, then opens the candidate in memory and derives
  the public identity. Its reply contains the original attempt and role,
  candidate digest, exact public key/type and typed verification outcome.
  The broker checks that binding, planned type, provider metadata and
  matching public bytes. Require the verifier to exit and be reaped before
  staging. An arbitrary empty-passphrase load error does not establish
  protection. Check dump, swap, abort and process-tree behavior for both
  workers. Clear the verifier's private material and every remaining
  passphrase buffer on completion or abort.
  [OpenSSH helper enrollment and response serialization](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/ssh-sk-helper.c#L187-L198).
- Stage only the validated encrypted candidate under the private session.
  Bind the private/public pair and operation/provenance in a durable sealed
  role record. Establish a single commit point for the pair, for example
  an atomic no-replace same-filesystem directory rename after syncing the
  private files and manifest, followed by directory sync. Open relative
  to checked directory handles, refuse links, and enforce mode 0700/0600
  from creation. Confirm storage support and failure semantics per host.
  Recovery may reread the sealed role and revalidate its digests and public
  evidence. Incomplete, altered or legacy unsealed artifacts do not satisfy
  the integrated recovery guard. There is no destructive hardware cleanup.

### Session profile and process ownership

Give integrated enrollment its own immutable profile discriminator and
incompatible private session record version. Use version 3 with an exact
`integrated_registration` profile only after allocating those values in
the normative schema. Keep version 2 for current sessions and do not
migrate an attempt between prompt routes. Store integrated sessions in a
separate private root alongside the legacy session root, with profile-prefixed
directory names that the legacy UUID resolver cannot address. Version checks
alone are insufficient: the legacy archive path can move an unreadable
record. Keep integrated staging and durable roles outside every legacy
session discovery, open and archive root, including per-managed-set roots.
Retain the UUID inside the versioned record. Keep published key paths stable
when recording an archive outcome. Archive metadata without moving or
deleting artifacts still referenced by a policy.
Every current entry point that opens this version must use the seal-aware
reader and legal transitions or explicitly refuse. CLI enrollment and
legacy library operation keep version 2 and explicitly refuse integrated
resume. This applies to listing-derived offers, recovery, publication and
archive, including after a downgrade or a failed decoder. The existing
native import step can be used for the primary of an integrated dual plan
only after its persisted companion seal has been validated. It retains
its exact-reference validation and atomic record. Existing v2 resume uses
the original prompt route. Published public formats remain version 2.
[Private session reader](../../src/session/store.rs).

Persist the attempt and unique supervisor scope identifier before
authorizing any process launch. The supervisor must own a stopped or
gate-blocked worker before it can run provider code, bind its checked
image and lifetime to that scope, and acknowledge that binding durably
before releasing the one-shot gate. Gate EOF aborts. Apply the same
discipline to the verifier and track the provider helper within the
generation scope. A crash before binding cannot release a worker. Recovery
still verifies that any gated stub is gone. A crash after binding is
recovered by the original scope identity, including a crash between
release and the next checkpoint. If the supervisor cannot give a positive
absence or stopped-and-reaped proof, hold the operation in a blocked
stopping state. Neither retry, reconcile, archive nor clean up its
artifacts while a process could still use them. PID alone cannot establish
liveness or ownership. EA-273 must demonstrate a real host mechanism for
this ordering, including loss of both the TUI and its supervisor. Hosts
without a qualified mechanism cannot enable the integrated route.

A monotonic deadline covers prompting, provider interaction, verification
and process teardown, bounded by the existing 120-second attempt limit
unless the existing library override applies. Cancel revokes input and
closes outstanding replies while the supervisor terminates the scope.
Only an observed reap or verified empty scope makes recovery actionable.
Qualification must show no orphan worker, verifier, helper or channel
writer on the real host. A checkpoint alone supplies no process proof.

The trust boundary includes the OS, local terminal and input path, Signet,
the admitted worker, loader and FIDO provider/helper, the private session
owner and the hardware. Malicious ambient settings, corrupt worker messages,
replacement files, stale events and interruptions are within scope. A
compromised kernel, debugger with access to the processes, hostile terminal
or hostile trusted worker can read sensitive memory or misrepresent input.
This profile supplies no trusted-display, attestation, secure-erasure or
same-user malware guarantee. A FIDO call that may already have reached the
device can leave device state even when local registration does not finish.

### Screen and operator flow

Use the admitted `EnrollmentPlan` order. Show a single Primary row for
single key or Companion then Primary for dual key. Place actual role, source,
key type and tier in stable columns at 100×32. In a 48×12 layout pin both
rows and compact the metadata within each row. Keep the focused action and
one padded help/warning panel above the existing contextual footer. Full
public details remain scrollable. Use the IX palette, at least 4.5:1 contrast
on focus/keycaps, and text/bold/inverse cues without colors. Draw clearance
inside the panel in both layouts. Avoid repeating the role or action in
other headers. Only the pending action, row state and help content change.

```text
Register signer  ada
✓ Companion   Software   mldsa44-ed25519   Post-quantum hybrid  Recorded
› Primary     YubiKey    ecdsa-sk          Classical 256         In progress

  Waiting for your security key

  ┌──────────────────────────────────────────────────────┐
  │ Touch your YubiKey if it flashes.                    │
  └──────────────────────────────────────────────────────┘
  Esc Cancel
```

For each generated role, use the same action region for **File passphrase**
and **Confirm file passphrase**, with a styled masked field and focused cursor.
An empty value or mismatch clears the confirmation flow and shows one short
warning, such as “Passphrases differ. Enter the file passphrase again.” For
a FIDO PIN request use the distinct **Security key PIN** action and help
“Enter the PIN for this key.” The PIN field follows a typed request and
operator activation. Show the hardware-only wait for each qualified
provider call, including if enrollment requires touch for a no-touch signing
configuration. Display a precise pending status only with the optional
typed phase event. Hardware guidance never attests presence. The current
native import uses verified public fields and defines no secret prompts.

The input guarantee applies at Signet's local terminal receive boundary.
During hardware wait disable the editable field and cursor, and continuously
drain everything except cancel controls. One input owner tags bytes on first
read with the current phase epoch. Tag any decoded key with its original input
epoch and discard fragments spanning an epoch change. At the boundary discard
queued application events, bracketed paste and decoder state, and flush unread
terminal input with `tcflush(TCIFLUSH)` or a qualified equivalent. Abort the
attempt if the input owner cannot establish this boundary. After a device
wait, a requested PIN first shows **F2 Enter PIN** with no editor. Only a
separate activation received in that phase enables an empty PIN field and
establishes another input epoch. Drop queued data again before enabling the
editor. Enter alone cannot open the field. Submit only a nonempty freshly
entered PIN with a separate in-field Enter. Discard any detectable repeat,
paste or split event from before activation. Apply the epoch and discard rules
at all secret prompt transitions.

An ordinary macOS PTY supplies untagged bytes and cannot prove when a physical
key was pressed before delivery. A key held across phases may generate new,
indistinguishable bytes after activation. Qualification tests Signet's
observable ingress, queue and decoder boundary plus deliberate activation
and submission on the supported local terminal. A guarantee about physical
keypress time or a terminal withholding input upstream is outside this
profile. [Apple terminal queue semantics](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/tcflush.3.html).

- **First time and Manage keys.** Confirm the public plan and fresh
  destination before allocating a session. Back here is neutral. Manage
  keys leaves the active selection intact during registration and after
  success until an explicit switch. Both routes use the same checklist,
  broker and core lifecycle. Keep the alternate screen through the next
  key and final result. Never drop to raw provider output.
- **Success.** Provisionally show “Checking key…” until the exact identity
  is durably recorded. Advance to the next planned role directly after that
  save. Never skip the second key or display a tick based on prompt
  disappearance, device interaction, worker exit or file existence.
  Once all rows are recorded, show exact public identities and the policy
  destination and request publication. The core binds the publication
  intent to the fresh checked destination and digest. Report “Registered”
  only after complete exact publication. Show the principal and fingerprints
  in plan order.
- **Resume.** Rebuild rows from the fixed stored plan and revalidated
  durable role evidence. Continue the first unstarted role after operator
  confirmation. An armed or started operation with uncertain completion
  resumes into read-only reconciliation or archive. Reconcile may observe
  a sealed exact role if its operation has ended, but makes no claim about
  actual prompt completion. A missing or invalid seal cannot advance that
  role and requires a fresh enrollment for further generation. Preserve
  prior recorded roles. Following a publication interruption, re-open the
  immutable intent and inspect the allowed-signers file and Enrollment
  separately as missing, exact, or conflicting. Read-only observation
  can record publication only if both are exact. Explicit continuation
  must revalidate the original destination and digest, then create only
  missing intended files without replacement. Refuse any conflicting file
  and leave its bytes intact. The policy lock entry is durable before the
  intent is committed. Publication and its continuation use the validated
  seals and selected tool independently of generation-worker admission.
- **Cancel, timeout and failure.** Before durable intent, leave the draft
  without a failed attempt. After intent, interrupt and wait for reaping.
  Keep the checklist with a short typed warning and offer reconcile or
  archive. For an ambiguous provider refusal use “The security key didn’t
  complete registration.” Show a PIN error only with a qualified typed
  PIN rejection. An uncertain operation is never redispatched. Following a crash,
  a sealed artifact is evidence only if revalidated and joined to the
  original intent. A worker exit or a successful device gesture cannot by
  itself advance the checklist or activate a signer. Cancellation after a
  durable publication cannot undo it.

```mermaid
stateDiagram-v2
    [*] --> Plan
    Plan --> Unstarted: confirm and save
    Unstarted --> Armed: durable attempt intent
    Armed --> Supervised: bind scope and gated child
    Supervised --> SecretEntry: release qualified worker
    SecretEntry --> DeviceWait: confirmed pair and FIDO step
    SecretEntry --> Checking: software candidate and worker reaped
    DeviceWait --> Checking: provider complete and worker reaped
    Unstarted --> Ready: record exact native import
    Checking --> Sealed: exact protected role durably staged
    Sealed --> Unstarted: record role, next planned step
    Sealed --> Ready: record final role
    Armed --> Stopping: interrupted before binding
    Supervised --> Stopping: interrupted before release
    SecretEntry --> Stopping: interrupted
    DeviceWait --> Stopping: interrupted
    Stopping --> Recovery: verified reap or empty scope
    Checking --> Recovery: interrupted or failed
    Sealed --> Recovery: crash before recording role
    Recovery --> Sealed: stopped and exact seal verified
    Recovery --> Archived: explicitly archive
    Ready --> Publishing: explicit publish, durable exact intent
    Publishing --> Published: verify exact complete policy
    Publishing --> PublicationPaused: interrupted
    PublicationPaused --> Publishing: explicit exact continuation
    PublicationPaused --> Published: observe both exact files read-only
```

## Proposed criteria and evidence

These proposal IDs trace design evidence. Adopt corresponding normative
criteria and update the source objects, path matrix and conflicting product
criteria only after the worker and exception are reviewed. In particular
reconcile FR-005-AC-2, FR-007-AC-3/4/18, NFR-001-AC-2, FR-004 and
FR-015 with the limited new profile. Keep NFR-001-AC-1/3 and FR-005
capability, storage, no-retry and publication constraints. The proposal
makes no automated release or security qualification claim.

| ID | Proposed observable criterion | Verification obligation |
|---|---|---|
| RQ-272-1 | On first registration, Manage keys or resume, one alternate-screen checklist shows the fixed plan order and only marks roles recorded or signer registered after corresponding durable evidence. Back before confirmation leaves no session. | State model of plan/order/projection and publication. Future PTY and render checks at 100×32, 48×12 and NO_COLOR for each entry and resume. |
| RQ-272-2 | A generation step has two distinct masked file entries, conditional masked PIN, and a hardware-only wait on a bound provider call. Input received during the wait, including partial decodes, is discarded and cannot cross into a new prompt. A requested PIN after the wait needs distinct activation and nonempty submission. Raw worker prompts never appear. Empty/mismatched secret entry produces no usable authorization. | State model of prompt gating, prior-epoch, split and repeated events. Future PTY with synthetic strings, paste, repeat, late and split input, delayed decoding, resize, Ctrl-C and capture inspection on the actual input owner. |
| RQ-272-3 | A qualified, operation-bound worker produces an encrypted-only candidate after passphrase and provider gates. Unknown worker/protocol, failure or stale intent cannot cause a persistent unprotected write or generate against an unapproved route. | Model guards candidate, write and transcript effects. Future package review and instrumentation of every create/write and descendant, including faults and disconnect while a reply is in flight. |
| RQ-272-4 | Cancel, timeout or worker/TUI death revokes input authority and ends the process tree. Recovery advances only after verified process stop and on an exact durable role seal. An integrated session cannot fall through to legacy recovery or generate a role twice. | Model fault/recovery sequences. Future SIGKILL/timeout tests around intent, scope binding, launch release and every write, including simultaneous supervisor death, identity reuse and helper cleanup. Exercise v2 and integrated resumes across new TUI, CLI, library and previous-release readers. |
| RQ-272-5 | A fresh policy is published only with exact durable identities for all required roles and an explicit durable publication intent. Partial publication recovers without changing existing mismatched bytes or activating a different set. | Model publication effects, conflict, resume and projection. Future real core crash-injection, publication races and driver parity with CLI/signing. |
| RQ-272-6 | Availability is limited to explicitly qualified installation/host/provider combinations. Evidence names the exercised binary, provider, OS, device or double, and distinguishes characterization, integration and physical hardware. | Stock process and fake FIDO contracts in Docker. Separate qualified-worker PTY/package tests and physical test record under NFR-002. |

### Qualification matrix

| Layer | Exercise | Independent oracle and limit |
|---|---|---|
| Reference design | Exhaustive reachable graph from single software/FIDO and dual plans, ordered prompt frames, progress, state faults, recovery and publication. Bounded mutation fuzzing of the same operations and malformed frames with saved regression inputs. | Assert reachable-state and per-event safety obligations plus witness paths to completion and recovery. The model abstracts trusted verification results, one serialized owner and filesystem commit points. It establishes no OS, parser, UI, encryption or worker property. |
| Stock OpenSSH Docker | Pinned native OpenSSH processes with synthetic entries and simulated FIDO. Record actual prompt/exit/artifact combinations on success and helper failure. | Stock upstream behavior for that build. Fake FIDO does not measure a YubiKey or prove supported timing or order on Mac. |
| Disposable Rust link spike | Rust 1.98.1, Debian Bookworm arm64, pinned 10.6p2 stage, OpenSSL 3.0.22. Link the software key/parse functions and the FIDO enrollment symbol. Generate the ephemeral composite in memory and reopen it under a synthetic passphrase. | Nonroot, read-only, network-disabled execution reopened an AES-256-CTR private blob with a matching public identity. Wrong and empty passphrases returned `SSH_ERR_KEY_WRONG_PASSPHRASE`. One-off Linux feasibility evidence on EA-272. The FIDO symbol linked without a device call. EA-273 needs a reproducible build, pairing and execution test. |
| EA-273 qualified worker in Docker | Synthetic passphrase/PIN only. Faults at framing, serialization, every durable write, deadline and child/parent termination. Observe actual writes and reaping. Test wrong images, env, missing helper, changed provider, malformed records, denied policy writes and valid signing interoperability through current CLI. | All staged bytes encrypted from first write and no secret traces. Verify approved key formats with the selected stock OpenSSH. No hardware or host-terminal claims. |
| EA-273 native macOS with dedicated test device | Record terminal app/size, OS, architecture, Signet build, package/provider/helper digests, dedicated YubiKey model/firmware and route. Run single software/FIDO and dual registration, prompt without PIN and with PIN, remove/reinsert device, touch timeout, cancel at each action, resume between keys and after process death, and publish then sign/verify. Run Manage keys and first setup with separate test homes. | Confirm physical touch timing, PIN separation, alternate-screen continuity, no queued input, worker tree cleanup, provisioning and public identity. Use non-production credentials and record redacted outcomes only. Pending; no hardware result in EA-272. |

### Stock process observations

`make test-ssh-keygen-askpass` exercises actual OpenSSH 10.6p2 in Docker
using synthetic entries and a fake FIDO provider. Forced askpass works
without a TTY or display. File-passphrase mismatch reissues both requests.
Two unsuccessful helper calls can leave an unencrypted composite private
key and public key with successful process exit. Successful fake FIDO
enrollment requests a PIN before the pair of file passphrases. The helper
gets no typed hint for any of these entries. Touch instructions appear on
stdout, and fake touch refusal can be reported on stderr as incorrect PIN.
These observations rule out using stock prompt order or diagnostic text as
an authority for any proposed stage. The qualified Rust flow collects the
file entries before the device call so correction cannot repeat device work.

### Alternatives considered

- **Stock forced askpass with helper and post-validation.** Demonstrated
  transport but no pre-write fail-closed guarantee. A race-free publisher
  protecting only the final policy still permits an unprotected transient.
- **Stock OpenSSH with isolated volatile staging.** Potentially useful on
  a Linux containment test host. Requires confinement of every file open,
  no swap/dumps, provider compatibility, no fallback access and portable
  crash cleanup. A stock unenforced output path can still produce plaintext.
  This route lacks a proven macOS containment profile and changes the
  guarantee to isolation of plaintext rather than avoiding its file creation.
- **Direct libfido2 with a Rust/OpenSSH-format backend.** libfido2 can
  supply credential creation and PIN/touch state, but does not produce
  OpenSSH artifacts or the software ML-DSA companion. A separately
  maintained serializer must preserve SSH key type, flags, formats and
  stock verification compatibility for both roles across upgrades.
- **Keep direct terminal prompts.** Preserves the current boundary but
  gives the child screen and input ownership, which cannot implement the
  requested integrated checklist or touch input isolation.

## Consequences

The worker bindings, private IPC and UI secret handling become part of the
trusted code base. Qualification must establish the reviewed changes on
the actual selected toolchain and platform. Before enabling the profile,
EA-273 needs a working worker build, a proven binding to its package and
provider, platform I/O and lifecycle tests, a synthetic test report and the
explicit scoped requirement change. Until then existing NFR-001 and current
drivers remain authoritative.
