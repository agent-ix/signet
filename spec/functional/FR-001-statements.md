---
id: FR-001
title: Canonical statements
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_type_statement', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_purpose', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_request', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_displaybinding', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signerkey', type: references}
  - {target: 'ix://agent-ix/signet/signet_golden_vectors', type: references}
---
# FR-001: Canonical statements

## Description

When a caller creates a request, Signet SHALL bind a strict purpose-specific statement and deterministic rendering using RFC8785 and SHA-256.

A release statement names one full Git tag ref. A package statement names one
bundle identifier. Each carries the SHA-256 digest of its manifest and the
ordered list of named SHA-256 subjects. The existing statement subject digest
identifies the exact signed-about object independently of the manifest and
individual subjects. The consumer supplies these values and checks them
against the artifacts it receives. Signet binds the values in the request.

For these two purposes, `full_v2` uses the action `Release` or `Package`,
then the `Tag` or `Bundle` line, then `Manifest digest`, then one
`Artifact: J(name) digest` line per subject in the supplied order. `J` is
JSON string quoting. `summary64_v2` renders the action followed by the
complete JSON-quoted tag or bundle identifier and the statement code. Both
purposes permit repeated verification.

A CLI denial is derived from the CLI approval request it refuses
([FR-029](FR-029-signed-denial.md)). It shares that purpose's namespace
([ADR-011](../architecture/ADR-011-approval-routing.md)) and uses the action
`Deny`.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-001-AC-1 | All seven purposes serialize through one strict version-2 shared type; any other version refuses; unknown fields, invalid digests, control/non-ASCII action text, invalid exact-integer time values and missing purpose details refuse. | Test |
| FR-001-AC-2 | RFC8785 UTF-16 property ordering and ECMAScript numeric vectors produce their published canonical bytes. The public canonical function takes only Signet's record types, none of which holds a floating-point number, and an already built JSON value. A floating-point argument does not compile. | Test |
| FR-001-AC-3 | Each purpose except cli_denial has a distinct standalone SSHSIG namespace, signet.ea-approval.v2, signet.manual-attestation.v2, signet.relay-instruction.v2, signet.cli-approval.v2, signet.release.v2 and signet.package.v2, used by every signature of a set. cli_denial uses signet.cli-approval.v2; its kind inside the signed bytes keeps it apart from cli_approval, so a signature over either Request refuses over the other. Release and package signatures refuse in each other's namespace even over the original Request bytes. Git tag verification retains git and original tag bytes. `engineering-assurance-second-signature`, which the signer line also permits (FR-015-AC-6), is no purpose's namespace: a signature of a Request made in it completes no signing step and no Response holding it is accepted. | Test |
| FR-001-AC-4 | full_v2 includes every statement field, with one `Signer: <role> <key_type> <fingerprint>` line per signer in signer order; summary64_v2 names complete action, target and 8-hex statement code within 64 characters, refusing over-budget meaning. | Test |
| FR-001-AC-5 | Renderer version 2, selected profile and SHA-256 of rendered UTF-8 text are signed; mutation of statement or binding refuses re-render verification. | Test |
| FR-001-AC-6 | OS prompt profiles refuse until qualified measurements exist; no current result claims trusted display. | Test |
| FR-001-AC-7 | The statements, canonical bytes, renderings, text digests, Request bytes and Request digests of the golden vectors file are reproduced exactly, and its signatures verify over those Request bytes with their listed keys and namespaces. | Test |
| FR-001-AC-8 | Release requires a literal full ref under `refs/tags/` with valid Git ref syntax. Package requires a bundle identifier of 1 to 256 printable ASCII bytes without outer whitespace. Both require an exact lowercase `sha256:` manifest digest and 1 to 1,024 subjects whose names are unique printable ASCII strings of 1 to 256 bytes without outer whitespace, each with an exact lowercase `sha256:` digest. Missing, extra, duplicated or invalid fields refuse. Changing the target, manifest, subject name, subject digest or list order invalidates the original Request binding. | Test |

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
