---
id: signet_type_authenticatorclass
title: AuthenticatorClass
type: enumeration
object: enumeration
---
# AuthenticatorClass

The approver's declaration about a key. A class is never observed, never raises a tier and is never chosen by a default. A primary key declared `macos_se_biometric` or `windows_hello_tpm` is never the sole key of an enrollment: it needs a companion.

## Values

| Value | Description |
|---|---|
| software | Operator-declared software |
| yubikey_fido2 | Operator-declared FIDO2 |
| macos_se_biometric | Operator-declared native Mac route; no attestation assertion; Secure Enclave keys are P-256, tier classical_256; never sole |
| windows_hello_tpm | Operator-declared Windows Hello TPM; platform support remains unqualified; declared only for an ecdsa_sk (P-256) security key under a yubikey mode, tier classical_256; never sole |
| linux_tpm | Declared Linux fingerprint broker key. Hardware provenance is not attested. |
| windows_platform | Declared Windows Hello platform credential. No specific gesture or TPM is attested. |
