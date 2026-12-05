---
id: signet_type_publicverification
title: PublicVerification
type: value_object
object: value_object
---
# PublicVerification

Independent public observations. An accepted result additionally means receiver-owned policy/replay checks passed; resume inspection never sets accepted.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| signature_valid | Boolean | 1..1 |  |
| principal_trusted | Boolean | 1..1 |  |
| fingerprint | String | 0..1 |  |
| flags | Flags | 1..1 |  |
| user_present | Boolean | 0..1 |  |
| user_verified | Boolean | 0..1 |  |
| declared_class | AuthenticatorClass | 0..1 |  |
| display_digest_bound | Boolean | 1..1 |  |
| helper_enrollment_trusted | Boolean | 1..1 |  |
| trusted_display | Boolean | 1..1 |  |
| accepted | Boolean | 1..1 |  |

