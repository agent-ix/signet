---
id: signet_type_signermode
title: SignerMode
type: enumeration
object: enumeration
relationships:
  - {target: 'ix://agent-ix/signet/FR-015', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
---
# SignerMode

The route one key signs through. The mode decides the prompt route, the provider and the required presence flags; it does not decide the key type, which is recorded separately as KeyType. The key types each mode admits, its default key type and its declared classes are listed in FR-015.

## Values

| Value | Description |
|---|---|
| software | A private key file; possession only, no presence flag |
| yubikey_touch | A FIDO security key with a user presence test; requires UP |
| yubikey_uv | A FIDO security key with user verification; requires UP and UV |
| yubikey_no_touch | A FIDO security key with no presence test; requires no flag and promises no human action |
| macos_native | An existing Secure Enclave identity through `/usr/lib/ssh-keychain.dylib`; requires UP; imported, never generated; never the sole key |
| linux_fingerprint | Broker-owned TPM P-256 key gated by fprintd. No remote UP or UV claim. Requires a companion. |
| windows_hello | Windows platform WebAuthn credential with ES256 and verified UP and UV. Requires a companion. |
