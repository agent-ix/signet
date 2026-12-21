---
id: signet_type_releasepurpose
title: ReleasePurpose
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_artifactsubject', type: references}
---
# ReleasePurpose

One Git release tag and the manifest and subjects the signer approves.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| tag | String | 1..1 | maxLength: 256 |
| manifest_digest | String | 1..1 | minLength: 71, maxLength: 71 |
| subjects | ArtifactSubject | 1..1024 | |

## Field Rules

- `tag` is a literal full Git tag ref under `refs/tags/`.
- `manifest_digest` is `sha256:` followed by 64 lowercase hexadecimal digits.
- `subjects` keeps the supplied order and has unique names.
