---
id: signet_type_purposerule
title: PurposeRule
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_verifierpolicy', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_purpose', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_algorithmrule', type: references}
---
# PurposeRule

A rule that replaces the default rule, whole, for one purpose kind of the statement.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| purpose | String | 1..1 | |
| rule | AlgorithmRule | 1..1 | |

## Field Rules

- `purpose`: one of ea_approval, manual_attestation, relay_instruction, cli_approval, release, package; a CLI denial uses the cli_approval rule

