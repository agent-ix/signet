---
id: NFR-002
title: Functional testing and attested qualification
type: NFR
quality_attribute: maintainability
relationships:
  - {target: 'ix://agent-ix/signet/FR-013', type: constrains}
---
# NFR-002: Functional testing and attested qualification

## Statement

The Signet test suite SHALL give functional coverage without a person or a real authenticator, leaving those to attested qualification alone.

## Measurement and Evaluation

| Metric | Target | Threshold | Method |
|--------|--------|-----------|--------|
| Automated tests needing a person, real key, PIN or touch | 0 | 0 | Inspection |
| Product switches that select or accept a test authenticator | 0 | 0 | Inspection |

## Verification

Automated tests give functional coverage: software keys, fake tools, fault injection and, for authenticator paths, a fake driver inside a container image. The container harness is pending. Attested qualification is the manual checklist of the [path matrix](../assurance/path-matrix.md), run by a person on real hardware.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| NFR-002-AC-1 | Every automated test runs to completion with no person present and no real key, PIN, passphrase entry by a human, biometric or touch. | Test |
| NFR-002-AC-2 | No automated test can reach a real device, even when one is plugged into the machine running it: authenticator tests run in a container given no host USB or HID device, and tests run outside it use only software keys and fake tools and name no provider able to open a device. | Test |
| NFR-002-AC-3 | The fake driver exists only in the test image. Signet has no flag, compile feature, environment variable or configuration that selects, enables or accepts it, and no shipped binary contains test fault injection. | Inspection |
| NFR-002-AC-4 | A manual run on real hardware is recorded as an attested qualification, naming the person, date, build, tool and authenticator and each check's result. Development, review, merge and the automated tests never wait for or require one. | Inspection |
| NFR-002-AC-5 | An automated pass is never recorded or reported as attestation, and an attested row never counts as functional coverage: a path that only a manual run reaches is reported as having no functional coverage. | Inspection |
