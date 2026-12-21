---
id: signet_type_artifactsubject
title: ArtifactSubject
type: value_object
object: value_object
---
# ArtifactSubject

The consumer's literal name and digest for one release artifact or one bundle
member. Signet uses the name as display text.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| name | String | 1..1 | minLength: 1, maxLength: 256 |
| digest | String | 1..1 | minLength: 71, maxLength: 71 |

## Field Rules

- `name` is printable ASCII without outer whitespace.
- `digest` is `sha256:` followed by 64 lowercase hexadecimal digits.
