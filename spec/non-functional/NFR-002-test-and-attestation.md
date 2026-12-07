---
id: NFR-002
title: Functional testing and attested qualification
type: NFR
quality_attribute: maintainability
relationships:
  - {target: 'ix://agent-ix/signet/FR-013', type: constrains}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# NFR-002: Functional testing and attested qualification

## Statement

The Signet test suite SHALL give functional coverage without a person or a real authenticator, leaving those to attested qualification alone.

## Measurement and Evaluation

| Metric | Target | Threshold | Method |
|--------|--------|-----------|--------|
| Automated tests needing a person, real key, PIN or touch | 0 | 0 | Inspection |
| Product switches or code paths that exist for tests | 0 | 0 | Inspection |

## Verification

Automated tests give functional coverage with software keys, stand-in tools, injected faults and, for authenticator paths, a fake FIDO provider in a container. Tests of generation and signing run the command line and the library in a pseudo-terminal: a software key without a passphrase needs no input, the test answers or interrupts a fixture prompt, and expiry is exercised through the child wait limit. Faults come from the test side, from unit tests compiled only in the test configuration or from the test image.

The container harness is a test crate of its own, not published, holding a fake FIDO provider that implements the OpenSSH provider interface with scriptable behaviour, a stand-in `ssh-keygen` that gives that provider to a real OpenSSH build, and the scenario tests. Each test lays out its own directory as an OpenSSH installation, with the stand-in as `bin/ssh-keygen`, the real `bin/ssh` and `libexec/ssh-sk-helper`, and a scenario file beside them, and selects it through Signet's ordinary `ssh-keygen` selection. The container uses no virtual USB or HID device, which the Docker Desktop kernel cannot provide, so it covers OpenSSH, its helper protocol and Signet, and not libfido2, HID or firmware behaviour.

Attested qualification is the checklist at the end of the [path matrix](../assurance/path-matrix.md), run by a person on real hardware.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| NFR-002-AC-1 | Every automated test runs to completion with no person present and no real key, PIN, biometric or touch. | Test |
| NFR-002-AC-2 | No automated test can reach a real device, even when one is plugged into the machine running it: authenticator tests run in a container given no host device, privilege or network, and tests outside it use only software keys and stand-in tools and name no provider able to open a device. | Test |
| NFR-002-AC-3 | The fake provider and the stand-in ssh-keygen exist only in the test crate and the test image. The Signet library and binary have no flag, compile feature, environment variable, configuration or code path that exists for tests, and no shipped binary contains test code or fault injection. The qualification package of ADR-003 is separate and no release includes it. | Inspection |
| NFR-002-AC-4 | A manual run on real hardware is recorded as an attested qualification, naming the person, date, build, tool and authenticator and each check's result. Development, review, merge and the automated tests never wait for or require one. | Inspection |
| NFR-002-AC-5 | An automated pass is never recorded or reported as attestation, and an attested row never counts as functional coverage: a path that only a manual run reaches is reported as having no functional coverage. | Inspection |
| NFR-002-AC-6 | A release check fails when the normal or build dependency tree of the Signet package holds a harness package, or a release binary holds a harness name or test-image path. | Test |
| NFR-002-AC-7 | Each test installation scripts the fake provider on its own, with no change to Signet: touch granted, declined or timed out; PIN accepted, wrong, blocked or not set; any reported signature flag byte, including every user-presence and user-verification combination; no authenticator, an authenticator other than the one that made the key, an authenticator that speaks only U2F, removal during an operation and an authenticator that never answers. Keys with every combination of the touch and user-verification options can be generated and signed with, and a scripted failure reaches OpenSSH as a provider error code. | Test |
| NFR-002-AC-8 | The harness image builds OpenSSH 10.6p2 with its built-in FIDO provider from the portable release tarball. | Test |
| NFR-002-AC-9 | The image build fails unless that tarball matches the SHA256 checksum published in the OpenSSH release notes. | Inspection |
