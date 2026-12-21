---
id: signet_type_packagepurpose
title: PackagePurpose
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_artifactsubject', type: references}
---
# PackagePurpose

One exported bundle and the manifest and subjects the signer approves.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| bundle | String | 1..1 | minLength: 1, maxLength: 256 |
| manifest_digest | String | 1..1 | minLength: 71, maxLength: 71 |
| subjects | ArtifactSubject | 1..1024 | |

## Field Rules

- `bundle` is printable ASCII without outer whitespace.
- `manifest_digest` is `sha256:` followed by 64 lowercase hexadecimal digits.
- `subjects` keeps the supplied order and has unique names.
