---
id: ADR-008
title: Integrated terminal key registration
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-005', type: relates_to}
  - {target: 'ix://agent-ix/signet/FR-007', type: relates_to}
  - {target: 'ix://agent-ix/signet/FR-015', type: relates_to}
  - {target: 'ix://agent-ix/signet/NFR-001', type: relates_to}
  - {target: 'ix://agent-ix/signet/NFR-002', type: relates_to}
  - {target: 'ix://agent-ix/signet/signet_enrollment_machine', type: relates_to}
---
# ADR-008: Integrated terminal key registration

## Status

Proposed for EA-273. EA-272 delivers a design, an executable state model and
supplier characterization. The current terminal handoff remains in force.
In particular, NFR-001-AC-2 forbids application-owned secret entry and secret
pipes for OpenSSH generation and signing. This proposal requires an explicit,
reviewed exception for **qualified integrated TUI generation only** before any
product change. Existing CLI enrollment, native identity import, signing, key
formats, trust policy and signature requirements keep their current contracts.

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

Invoke `sshkey_generate` for software and `sshsk_enroll` through the
matching OpenSSH security-key client and verified helper for FIDO. Serialize
through `sshkey_private_to_fileblob` into an in-memory buffer and verify
interoperability through `sshkey_parse_private_fileblob` in an isolated
verification path. These source-level seams are available for investigation.
Their linked ABI, helper pairing and memory behavior still need a build
spike. The new Rust entry point omits stock prompt and file-write paths. The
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

The stock helper does not provide a typed touch callback. The Rust worker
can identify when it starts an approved FIDO call and offer conditional
guidance, “Touch your YubiKey if it flashes,” while treating all typing
as inactive. Reserve a precise “Touch pending” status for an actual
provider-phase event. If integration requires a provider behavior change
to establish the requested interaction, qualify a Rust FFI/libfido2 adapter
that retains OpenSSH handle compatibility, or obtain separate approval for
a narrowly maintained upstream patch and its update ownership. Unknown
PIN/touch failures remain device errors. An unqualified route stays
unavailable. [OpenSSH internal USB provider](https://github.com/openssh/openssh-portable/blob/V_10_6_P2/sk-usbhid.c).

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
installation's internal FIDO provider and verified helper only. Do not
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
  `TouchPending`, `ProviderComplete` and `EncryptedCandidate`.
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
  dump restrictions and memory handling on each target. Keep the PIN
  independent of the file passphrase. Discard it after the provider call.
  Require an explicit input event on the newly focused secret field, with
  paste and pretyped keys dropped across prompt boundaries.
- The core creates a durable attempt intent before launch. The worker alone
  handles clear generated key material and has no file-writer path. The
  broker accepts an encrypted candidate only on the authorized sequence,
  when the worker and provider have completed and been reaped successfully.
  Verify supported nonempty encryption metadata with a reviewed format reader
  or the qualified OpenSSH API. Independently open the in-memory candidate
  with the transient confirmed passphrase and derive its public identity.
  Require exact planned key type and provider metadata, matching public key
  bytes and role/attempt binding. Negative empty-passphrase testing is useful
  defense in depth but an arbitrary load error does not prove encryption.
  No command-line secret or on-disk candidate may be used for this check.
  Clear every remaining passphrase buffer after verification or abort.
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
- Distinguish stopping the worker from losing the TUI. A monotonic deadline
  covers all attempts, including secret entry and provider waits, bounded
  by the current 120-second limit unless the existing library override
  applies. Cancel closes input authority, invalidates outstanding replies,
  requests termination and kills/reaps the isolated process tree. Broker
  EOF and a verified supervisor lifetime handle cover uncatchable UI death.
  Qualification must show no orphan worker, helper or channel writer on the
  real host. On restart, a possibly live or unverified worker identity blocks
  continuation. PID numbers alone are inadequate. Checkpoint and container
  recovery do not substitute for that host test.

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

  Touch your YubiKey

  ┌──────────────────────────────────────────────────────┐
  │ Touch the sensor when it flashes.                    │
  └──────────────────────────────────────────────────────┘
  Esc Cancel
```

For each generated role, use the same action region for **File passphrase**
and **Confirm file passphrase**, with a styled masked field and focused cursor.
An empty value or mismatch clears the confirmation flow and shows one short
warning, such as “Passphrases differ. Enter the file passphrase again.” For
a FIDO PIN request use the distinct **Security key PIN** action and help
“Enter the PIN for this key.” Do not show a PIN field merely because the
plan names a YubiKey. Render a touch action only while the qualified provider
reports a pending touch for this operation, including if enrollment needs a
touch for a no-touch signing configuration. “Touch your YubiKey” is an
instruction, never evidence of touch. Do not show an editable field or cursor
while waiting. In that phase drain every non-control terminal input,
including bracketed paste and repeats. Flush again at the transition under
the sole input owner so queued Enter, characters and pastes cannot become a
PIN, a passphrase or an acknowledgement for the next action. A native system
identity import uses the verified public fields and does not invent secret
prompts or touch events.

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
  prior recorded roles. A durable publication intent supports read-only
  observation or explicit completion of only the missing exact policy
  files. Inconsistent destination bytes refuse.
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
    Armed --> SecretEntry: qualified worker starts
    SecretEntry --> DeviceWait: confirmed pair and FIDO step
    SecretEntry --> Checking: software candidate and worker reaped
    DeviceWait --> Checking: provider complete and worker reaped
    Unstarted --> Checking: exact native import
    Checking --> Sealed: exact protected role durably staged
    Sealed --> Unstarted: record role, next planned step
    Sealed --> Ready: record final role
    Armed --> Recovery: interrupted or failed
    SecretEntry --> Recovery: interrupted or failed
    DeviceWait --> Recovery: interrupted or failed
    Checking --> Recovery: interrupted or failed
    Sealed --> Recovery: crash before recording role
    Recovery --> Sealed: stopped and exact seal verified
    Recovery --> Archived: explicitly archive
    Ready --> Publishing: explicit publish, durable exact intent
    Publishing --> Published: verify exact complete policy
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
| RQ-272-2 | A generation step has two distinct masked file entries, conditional masked PIN, and hardware-only touch with no queued input. Raw worker prompts never appear. Empty/mismatched secret entry produces no usable authorization. | State model of prompt gating, invalid input and ordering. Future PTY with synthetic strings, paste, repeat, late Enter, resize, Ctrl-C, and capture inspection. |
| RQ-272-3 | A qualified, operation-bound worker produces an encrypted-only candidate after passphrase and provider gates. Unknown worker/protocol, failure or stale intent cannot cause a persistent unprotected write or generate against an unapproved route. | Model guards candidate, write and transcript effects. Future package review and instrumentation of every create/write and descendant, including faults and disconnect while a reply is in flight. |
| RQ-272-4 | Cancel, timeout or worker/TUI death revokes input authority and ends the process tree. Recovery advances only from a sealed exact durable role and never generates a role twice for the session. | Model fault/recovery sequences. Future SIGKILL/timeout tests at each handoff and write boundary, including process identity reuse and helper cleanup. |
| RQ-272-5 | A fresh policy is published only with exact durable identities for all required roles and an explicit durable publication intent. Partial publication recovers without changing existing mismatched bytes or activating a different set. | Model publication effects, conflict, resume and projection. Future real core crash-injection, publication races and driver parity with CLI/signing. |
| RQ-272-6 | Availability is limited to explicitly qualified installation/host/provider combinations. Evidence names the exercised binary, provider, OS, device or double, and distinguishes characterization, integration and physical hardware. | Stock process and fake FIDO contracts in Docker. Separate qualified-worker PTY/package tests and physical test record under NFR-002. |

### Qualification matrix

| Layer | Exercise | Independent oracle and limit |
|---|---|---|
| Reference design | Exhaustive reachable graph from single software/FIDO and dual plans, ordered prompt frames, progress, state faults, recovery and publication. Bounded mutation fuzzing of the same operations and malformed frames with saved regression inputs. | Assert reachable-state and per-event safety obligations plus witness paths to completion and recovery. The model abstracts trusted verification results, one serialized owner and filesystem commit points. It establishes no OS, parser, UI, encryption or worker property. |
| Stock OpenSSH Docker | Pinned native OpenSSH processes with synthetic entries and simulated FIDO. Record actual prompt/exit/artifact combinations on success and helper failure. | Stock upstream behavior for that build. Fake FIDO does not measure a YubiKey or prove supported timing or order on Mac. |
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

The packaging patch, private IPC and UI secret handling become part of the
trusted code base. Qualification must establish the reviewed changes on
the actual selected toolchain and platform. Before enabling the profile,
EA-273 needs a working worker build, a proven binding to its package and
provider, platform I/O and lifecycle tests, a synthetic test report and the
explicit scoped requirement change. Until then existing NFR-001 and current
drivers remain authoritative.
