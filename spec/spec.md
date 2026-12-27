---
type: master-requirements
name: signet
org: agent-ix
component_type: rust-lib
implementation_language: rust
standards_alignment: [iso-iec-ieee-29148]
---
# Master Requirements Specification

## Purpose

One shared definition of signing statements, verification evidence and resumable local operations for EA, Quoin, relay and CLI consumers.

## Scope

### 2.1 In Scope

Strict statements, full/64-character renderers, OpenSSH software/YubiKey/existing native Mac identities, key types recorded as data, signature sets of a primary key and an optional post-quantum companion, receiver verifier policy with graded verdicts and re-evaluation, local trust, durable sessions and CLI/TUI. A [macOS qualification boundary](functional/FR-009-macos-qualification.md) exposes common preparation through a generated C ABI and Swift client while refusing native signing.

[Platform signing](functional/FR-018-platform-signing.md) includes Windows Hello and Linux fingerprint adapters, OS diagnostics, legacy OpenSSH declarations and the [attempt model](objects/signet-platform-attempt-machine.md). See the [platform decision](architecture/ADR-007-linux-windows-signing.md) for the broker's trust boundary and remaining qualification work.

The proposed [identity adapter contract](functional/FR-019-identity-adapters.md) defines ownership and phone approval evidence for receiver policy.

### 2.2 Out of Scope

Grading by signing time, hardware attestation of a key's class, Unqualified OS prompt budgets and trusted-display helpers, automatic creation of an unrequested identity, destructive hardware cleanup, GitHub account changes, App Attest, network transports of its own, routing of purposes other than CLI approval and physical hardware qualification. EA migration and Windows verification qualification remain tracked in EA-201; helper prompt measurements remain EA-199 work.

[Approval routing](functional/FR-027-approval-link.md) carries CLI approval requests to a person's device through a command that person configures, with a [blocking command](functional/FR-028-blocking-approval.md) for the requester and a [signed denial](functional/FR-029-signed-denial.md). See the [routing decision](architecture/ADR-011-approval-routing.md).

Each release can also ship `signet` as the [`ix signet` module](functional/FR-030-ix-module.md), beside its own install.

## Requirements Architecture

[Operator need](usecase/US-001-signing.md) drives the functional requirements in functional/ and security policy in non-functional/.

## Verification

Focused targets statement_vectors, session_resume, cli_contract, openssh_contract and tui_flow bind tests to each criterion. OpenSSH owns SSH syntax and cryptographic validation. Captured diagnostics are historical evidence, never a new hardware result.

## System Overview

A shared Rust library owns statements, evidence and operations; a terminal CLI calls it with local trust policy.

## References

[RFC8785](https://www.rfc-editor.org/rfc/rfc8785.html), EA-175 design and measured public hardware evidence.
