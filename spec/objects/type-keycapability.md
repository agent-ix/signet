---
id: signet_type_keycapability
title: KeyCapability
type: enumeration
object: enumeration
---
# KeyCapability

The answer of the key capability machine for one key type or signer route.

## Values

| Value | Description |
|---|---|
| available | Recognized, and a provider is named where one is needed; admits enrollment and signing |
| no_fido_provider | Recognized security-key route without a FIDO security key provider, or with one that does not load; admits verification only |
| unsupported | The tool refused the key type by name; admits nothing |
| undetermined | Not established; admits nothing |
