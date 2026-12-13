---
id: ADR-007
title: Linux fingerprint and Windows Hello signing
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-018', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/ADR-003', type: relates_to}
  - {target: 'ix://agent-ix/signet/ADR-004', type: relates_to}
  - {target: 'ix://agent-ix/signet/ADR-005', type: relates_to}
  - {target: 'ix://agent-ix/signet/ADR-006', type: relates_to}
  - {target: 'ix://agent-ix/signet/signet_platform_attempt_machine', type: relates_to}
---
# ADR-007: Linux fingerprint and Windows Hello signing

## Status

The opt-in adapters implement the profile below. [FR-018](../functional/FR-018-platform-signing.md)
and the [attempt model](../objects/signet-platform-attempt-machine.md) define
the target. Hardware qualification and trusted OS displays remain outside
the automated evidence. The feasibility and delivery sections track the
broader qualification goals separately.

## Context

An operator wants to review a request in Signet, approve it with the local system
and send a response that a different OS can verify offline. A receiver may require
evidence of user verification. The choice of route determines what evidence exists.

The existing Windows OpenSSH declaration uses a security key with a declared
class. A separate OS credential needs a different signing adapter. The Windows
store enforces a private ACL and uses directory handles for locks. OpenSSH
children start suspended and run inside a kill-on-close job. The portable
agent API retains its existing single-key restriction.

## Decision

Implementation profile for opt-in operation. The Linux systemd service owns
TPM-wrapped private blobs in its private state directory. A socket activation
serves one peer, one canonical request and one verification. The service checks
the kernel peer UID and active local logind session, claims fprintd for that UID,
pins the unique service owner and reader, and signs with the OpenSSL TPM2
provider only after a fresh match. The service never returns an authorization
token. This profile relies on OS isolation of the wrapped blob and the broker.
It does not implement TPM PolicySigned or protect against privileged misuse.
The Windows route uses a separate platform credential with a pinned relying
party and exact client data. Both use a private local reference, a public
OpenSSH key and the ordinary durable primary ticket. No route changes old
declarations or upgrades a verifier's trust. Deployment qualification is separate.

Keep one portable core for request rendering, key selection, admission, durable
work, OpenSSH verification and grading. Keep hardware access in small OS adapters.
Use the selected OpenSSH installation for every OpenSSH operation, including the
companion and verification. Never substitute another installation to pass a probe.

| Proposed local method | Key and local authorization | What a remote verifier can establish |
|---|---|---|
| Linux fingerprint | Non-exportable TPM 2.0 P-256 key, one fresh fprintd match through an isolated broker | Plain ECDSA signature and enrolled identity. UP and UV remain unknown. Refuse policies requiring proof of either. |
| Windows Hello | Platform WebAuthn ES256 credential with user verification required, subject to interoperability tests | Accept only with verified security-key UP and UV. The gesture could be a PIN, face or finger. |
| External FIDO on either host | Existing OpenSSH security-key modes including UV | Existing per-mode flag checks. Keep this available independently of native services. |

Both new primary keys require the existing software `mldsa44_ed25519` companion.
The primary remains classical_256. A declaration, local match or USB device cannot
raise the tier, establish TPM provenance or make a display trusted. A receiver
must explicitly opt into the Linux route when importing trust. Show its evidence
limit in that preview. Keep helper trust and trusted display false. Never collect
fingerprint templates, biometric samples or Windows credentials.

### Linux feasibility

Use the Rust `dbus` system bus client for
[fprintd](https://fprint.freedesktop.org/), which uses libfprint for device support.
Probe the running service and current account without claiming a reader. Defer any
check requiring a prompt to explicit setup. Guide missing enrollment to OS settings.
Reader availability depends on the [installed drivers](https://fprint.freedesktop.org/supported-devices.html).

The [device API](https://fprint.freedesktop.org/fprintd-dev/Device.html) returns a
match status with no request digest. A same-user application that checks a Boolean
and then calls a generally usable key cannot enforce the desired restriction.
Prototype a separately protected local service, authenticated peer and active
local session checks, one outstanding challenge per reader, service-owner and
device pinning, and a fresh claim for the requesting OS user. Never accept a user
name supplied by the client or accidentally check the service account. Subscribe
before VerifyStart, bound scan retries, and stop verification and release on exit.
Reject stale events, daemon replacement and client loss. If fresh attribution
between attempts cannot be established, refuse the route.

Evaluate Rust TPM bindings (`tss-esapi`) and a broker-only authorization key.
Test [PolicySigned](https://tpm2-tools.readthedocs.io/en/stable/man/tpm2_policysigned.1/)
with fresh TPM nonce, bounded validity and command hash tied to the precise sign
operation, key and digest. Deny alternate authorization paths and reusable grants.
Require an independent test that the login user cannot invoke the key directly.
This trusts the broker, OS, daemon and reader. A compromised privileged host or
deceptive terminal can defeat those assumptions. The broker must independently
validate the canonical request and bind confirmation to it. Test concurrent prompt
substitution. Keep the route experimental if the threat model cannot be met.

### Windows feasibility

Use the Rust `windows` bindings for a bounded, prompt-free
[account availability check](https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.ui.userconsentverifier.checkavailabilityasync).
Support any configured OS gesture including PIN, fingerprint and face. Preserve
the distinction between an available account verifier and an enrolled signing
credential. For new terminal enrollments through the existing OpenSSH declaration,
use the verified mode with UP and UV. Trust import preserves older modes.
The native qualification experiment must separately establish
[platform availability](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnisuserverifyingplatformauthenticatoravailable)
and [WebAuthn assertion options](https://learn.microsoft.com/en-us/windows/win32/api/webauthn/ns-webauthn-webauthn_authenticator_get_assertion_options).
Require platform attachment and UV during creation and use. Pin the credential,
RP ID, origin, client data and exact SSHSIG signing input. Reject external,
redirected or synced credentials when local binding cannot be established.
Define the app identity, RP ownership and acceptable credential provenance before
enabling enrollment. Never assume [Hello](https://learn.microsoft.com/windows/apps/develop/security/windows-hello)
proves a TPM or any specific biometric. Keep the existing TPM declaration distinct.

EA-204 must produce a positive and mutated vector for
[OpenSSH's WebAuthn signature format](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.u2f).
Prove the selected stock ssh-keygen accepts the SSHSIG with the right key, namespace,
application and flags on each verifier OS. Establish how the receiver enforces
origin and RP binding. Test prompt ownership from a terminal, cancellation and
per-operation verification. If a check cannot be enforced, stop that route.
Evaluate a separate Hello key API under EA-203 only with an admitted key type and
an explicit evidence model. Keep RSA rejected. A standalone consent prompt
followed by software signing cannot qualify. EA-208's OS-rendered statement needs
separate truncation, spoofing and helper isolation evidence before enabling a
trusted profile. Continue to use existing qualified terminal renderers.

## Delivery order

| Stage | Work | Exit evidence |
|---|---|---|
| 1. Specify | Reconcile the master scope, FR-003–008, FR-010–017, NFR-001–002, operator stories, shared types, capability, enrollment, terminal, signing and acceptance models with FR-018. Specify trust boundaries, limits, host support and the path matrix before changing each behavior. | Review the guards, failure outcomes, version policy, examples and trace targets. Give each new path an automated oracle and identify hardware-only claims. |
| 2. Establish host parity | Qualify native Linux and Windows builds, installation and upgrades, config in `~/.ix/signet`, overrides, private storage, locks, terminal interaction and child cleanup. Exercise software, hybrid, existing FIDO and verifier-only flows. Correct the misleading Hello availability first. | A native Windows run through setup, restart, dual signing, cancellation and verification in ConPTY with doubles. Linux PTY parity. Record supported OpenSSH builds and blocked capabilities per OS. |
| 3. Test feasibility in parallel | Run the Linux broker and TPM experiments and Windows EA-204 and EA-203 experiments in isolated qualification packages. Keep EA-197 external keys independent. | Positive and negative vectors, explicit trusted components and a pass or refusal for each security claim. One platform can proceed independently. |
| 4. Extend the core | Add distinct local modes, declared classes and key references in the owning types. Model a platform primary after a verified companion. Extend private enrollment, public trust, verifier policy and EA readers together. | Old enrollments retain their meaning. Unknown versions and new unsupported modes refuse. Prove compatibility with golden vectors before shipping writers. |
| 5. Integrate each qualified adapter | Implement setup, publish, trust, request, review, sign, recovery, verification, re-evaluation, export and archive in the CLI and TUI. Document host prerequisites, removal and key replacement. | Every applicable story works through both drivers. No silent fallback, credential recreation, destructive cleanup or re-signing on recovery. |
| 6. Qualify and release | Publish the tested OS, architecture, OpenSSH, device and driver matrix. Keep WSL, remote sessions and unsupported hardware separately identified. | Report simulated coverage separately from opt-in hardware records per NFR-002. Enable only the routes whose claims are substantiated. Keep verification independent of local devices. |

For Windows, create private files with restrictive access from the first open,
validate owner and effective ACLs, refuse reparse escapes, test atomic writes,
durability and lock release on process death. Replace Unix terminal assumptions
with console checks, mode restoration and Ctrl-C handling. Evaluate
[job objects](https://learn.microsoft.com/en-US/windows/win32/procthread/job-objects)
for child-tree containment before any child can spawn descendants. Fail closed if
the required containment or private storage cannot be established.

## Rust and verification

The device-free qualification tests model an authenticated OS boundary inside
the harness. Each Linux scan owns an account, reader, unique service owner and
operation. Only a fresh matching callback in the scanning state can authorize
the enrolled key and exact input once. A simulated TPM issues a unique nonce,
checks the broker signature over the nonce, operation, key, digest and expiry,
and consumes the challenge. Cancellation, expiry or replacement invalidates
outstanding work. A caller outside the broker has no signing authority.

The Windows double uses a test P-256 key to sign the authenticator data and a
hash of the client data. The checker compares the platform source, credential,
RP hash, origin, operation challenge, signing input and both required flags.
The tests deliberately vary signed claims as well as tampering with finished
assertions. No test interprets a successful OS dialog as a signature.

These are executable contracts for the proposed routes. The fixtures supply
OS identity and platform provenance. No mock establishes actual ACL, console,
broker isolation, WebAuthn or hardware behavior. Passing a traced test does
not release a route. The real adapters still require the evidence above.

Reuse `SignSelection`, the core admission commit, `WorkTicket<'_>` and
`CompletionEvidence`. Preserve FR-011's one-key qualification API. Add a narrow
internal admission path for the selected platform primary. No second journal.
Use non-cloneable, non-serializable authority consumed by the single invocation,
typed IDs, exhaustive transitions and typed errors. Separate cancellable work
from commit. Own and drain every task, handle and callback under one deadline.
Keep FFI in audited safe wrappers. Keep the observation-only crate feature free
of native dependencies. Share strict wire types with consumers, reject unknown
fields and exclude handles from descriptions, logs and public records.

Before implementation, decide the version impact of every changed enum and
record with EA. Preserve v2 fixtures byte-for-byte. Use versioned contracts
where semantics change. Never reinterpret an old Hello declaration as a newly
qualified credential or issue Linux evidence as a FIDO key.

* Compare the Rust transition relation against the spec and an independent oracle.
  The proposed attempt model has four source states, six events and eight Boolean
  inputs. Check all 6,144 combinations for the exact destination or refusal and
  authorized effects. Include invalid combinations, every terminal event and
  generated event sequences across crashes, explicit retries and reconciliation.
  Use Kani to check at most one dispatch per attempt, durable admission before
  dispatch, preservation of the completed companion and absence of evidence
  promotion. Record assumptions and unwind bounds. Compilation tests check
  ownership and private constructors. These checks cannot prove OS behavior.
* Use Rust harnesses and isolated Docker PTYs with a private D-Bus, simulated
  fprintd, software TPM, mock WebAuthn and fake FIDO. Use native Windows CI with
  ConPTY, real ACLs and job control, and test-only adapter doubles. Never expose
  host authenticators to automated runs. Check that release artifacts exclude doubles.
* Inject failure at every durable write and cancellation boundary. Exercise
  changed policy, identity, tool, time window and claim, late and duplicate
  callbacks, concurrency, spoofed peers, daemon restart, reader removal,
  no enrollment, wrong finger, lockout, unsupported algorithms and TPM reset.
  Assert side-effect counts, saved state, next actions, screen restoration and
  absence of sensitive data. Cross-verify each route on Linux, Windows and macOS
  with positive and tampered fixtures, every flag byte, missing flags, replay,
  missing companion and stricter policy.
* Use bare `#[implements]` and `#[trace]` with the precise acceptance criterion.
  Inspect computed coverage and run focused tests. Record real hardware facts
  separately with the build, user, OS, device and observed outcome.

## Consequences

Linux native fingerprint support adds a protected service and packaging work.
Hosts unable to enforce its key policy retain software and external FIDO routes.
Windows platform verification may work even when no fingerprint reader exists.
Neither method promises that a person read the exact terminal text. A procedure
requiring cryptographic proof of a fingerprint or a trusted display remains
unavailable until separately specified and qualified.
