---
id: signet_type_displaybinding
title: DisplayBinding
type: value_object
object: value_object
---
# DisplayBinding

Renderer identity and exact SHA-256 of UTF-8 text. Digest binding does not establish that a trusted display showed the text.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| renderer_version | Integer | 1..1 | min: 2, max: 2 |
| profile | Profile | 1..1 |  |
| text_digest | String | 1..1 |  |

