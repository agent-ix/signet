---
id: signet_type_session
title: Session
type: entity
object: entity
---
# Session

Locked live handle; this public contract projection declares its identity and durable operation reference. It is not the serialized SessionRecord schema; private lock/file ownership remains in Rust Session.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| session_id | UUID | 1..1 | identity |
| operation_id | UUID | 1..1 |  |

