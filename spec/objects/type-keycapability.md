---
id: signet_type_keycapability
title: KeyCapability
type: enumeration
object: enumeration
---
# KeyCapability

The answer of the key capability machine for one key type or signer route, consumed by enrollment and signing. Verification consumes TypeRecognition instead.

## Values

| Value | Description |
|---|---|
| available | Recognized, and where one is needed a provider is named and its helper loads; admits enrollment and signing |
| no_fido_provider | Recognized security-key route whose build names no built-in provider or whose provider does not load or helper does not answer; admits no enrollment or signing |
| unsupported | The tool refused the key type by name; admits nothing |
| undetermined | Not established; admits no enrollment or signing |
