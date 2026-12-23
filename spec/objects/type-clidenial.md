---
id: signet_type_clidenial
title: CliDenial
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_cliapproval', type: references}
---
# CliDenial

The person's refusal of one CLI approval request. Signet derives it from that Request; the statement's subject digest names the Request's exact signing bytes.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| command | String | 1..1 | |
| working_directory | String | 1..1 | |

## Field Rules

- `command`: equal to the denied CliApproval
- `working_directory`: equal to the denied CliApproval
