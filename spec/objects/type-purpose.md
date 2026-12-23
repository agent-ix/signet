---
id: signet_type_purpose
title: Purpose
type: variant_set
object: variant_set
---
# Purpose

The closed signed purpose discriminator. Payload fields appear directly beside the kind tag in the JSON form; these catalog payloads are the same Rust enum variants, not alternate wire schemas.

## Variants

| Name | Payload | Description |
|---|---|---|
| ea_approval | signet_type_eaapproval | Standalone EA approval |
| manual_attestation | signet_type_manualattestation | Human attestation |
| relay_instruction | signet_type_relayinstruction | Single-use relay instruction |
| cli_approval | signet_type_cliapproval | Single-use command approval |
| cli_denial | signet_type_clidenial | Signed refusal of one CLI approval request, in signet.cli-approval.v2 |
| release | signet_type_releasepurpose | Git release in signet.release.v2 |
| package | signet_type_packagepurpose | Exported bundle in signet.package.v2 |

