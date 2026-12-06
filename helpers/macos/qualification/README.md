---
type: reference
---
# Software agent qualification

Software agent qualification is a Rust target that exercises a private SSH-agent endpoint with stock OpenSSH and an in-memory P256 key.

Use the focused tests to check request binding, durable attempt admission, cancellation and cleanup. Enable the explicit software fixture feature to compile this route.

## Run the checks

Run from the repository root with its Rust toolchain, stock `/usr/bin/ssh-keygen` and ix-build installed:

```sh
ix-build run --owner peter@draco:signet-mac --ticket EA-207 --class block --memory 8GiB -- env CARGO_TARGET_DIR=target cargo test -j 4 --manifest-path helpers/macos/qualification/Cargo.toml --features software-fixture --lib -- --test-threads=4
```

The round trip selects a public file without a sibling private key. The test requires one durable grant, one software signing callback and common signature verification.

## Attempt ownership

The calling thread owns the common Session and its exclusively borrowed work ticket. A scoped Tokio thread owns the endpoint, child and I/O.

```text
exact approved frame -> common preflight -> durable Begin -> one grant
                                                             |
                                    observed completion -> common verification
                                    uncertain completion -> save unknown + failure
                                                             |
                                             explicit later reconciliation only
```

Unknown completion retains an observed child exit independently from uncertainty and operator report. It returns the failure without automatically accepting a late signature.

Common admission checks cancellation after repeated preflight, immediately before Begin. Common completion checks again after blocking verification, before saving success. A cancellation winning either check prevents that commit.

Cancellation after Begin records an uncertain attempt, including when it arrives during durable admission. Cancellation after the completion commit check is ordered after completion. Filesystem persistence cannot be preempted.

The coordinator closes the endpoint, cancels pending work and joins the child and tasks before return. Internal shutdown does not fabricate an operator cancellation report.

## Bounds

The standard length-delimited codec rejects bodies above 16 KiB before accumulation. One operation permits four total connections, eight frames, one live connection and one signing attempt.

Each complete body must equal one of two library-encoded approved messages before typed decoding. Hostile inner lengths, certificates, extensions and changed signing bytes never reach speculative decoder allocation.

The admission and decoder byte-buffer allowance is 128 KiB. This is separate from runtime allocations, common document storage and the serialized frame limit.

The overall deadline is 180 seconds. Phase limits are 15 seconds for preparation/admission, 120 seconds for signing reply, 15 seconds for verification and 5 seconds for teardown. Kernel filesystem stalls remain nonpreemptible.

Teardown captures its deadline before kill/reap/join and clamps it to overall expiry. Output cleanup uses the remaining budget. Mandatory OS reaping and task joins still finish if nonpreemptible cleanup crosses that deadline.

Stdout and stderr are drained concurrently and discarded; each stream has a 64 KiB limit. Common document and signature bounds remain unchanged.

## Evidence

The software key stays in memory and is never exported. Its public verification declares Software with unknown presence/verification and false helper-enrollment and trusted-display claims.

The [Swift preparation client](../README.md) retains its unqualified native-sign refusal. Software transport measurements do not qualify a biometric backend or OS display.

The [design decision](../../../spec/architecture/ADR-003-guarded-agent-qualification.md) records the core API, reachable decoder paths and future native boundary.

## Dependencies

The separate manifest imports only the common runtime feature. Its normal dependency graph excludes the command-line and terminal-interface libraries.

Protocol types come from ssh-agent-lib with its server and codec features disabled. Its transitive crypto feature includes other algorithms; exact frame admission keeps their decoders unreachable.

Direct protocol/runtime dependencies are pinned: ssh-agent-lib 0.6.0, ssh-encoding 0.2.0, ssh-key 0.6.7, Tokio 1.54.1 and tokio-util 0.7.20. The nested lockfile records the complete graph.

Published manifests declare MIT or Apache-2.0 for these protocol libraries and MIT for Tokio and tokio-util. The existing macOS dependency policy checks licenses and permitted sources without a new exception.
