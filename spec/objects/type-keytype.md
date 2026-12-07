---
id: signet_type_keytype
title: KeyType
type: enumeration
object: enumeration
---
# KeyType

OpenSSH key types Signet knows. Each value is the wire spelling; the `ssh-keygen -t` name uses hyphens in place of underscores. The accepted verification names are listed in the description; a value without any is reported as a capability but never accepted from verifier output.

## Values

| Value | Description |
|---|---|
| rsa | Accepted as RSA and RSA-CERT |
| dsa | Accepted as DSA and DSA-CERT |
| ecdsa | Accepted as ECDSA and ECDSA-CERT |
| ed25519 | Accepted as ED25519 and ED25519-CERT |
| ecdsa_sk | Accepted as ECDSA-SK and ECDSA-SK-CERT |
| ed25519_sk | Accepted as ED25519-SK and ED25519-SK-CERT |
| ecdsa384_sk | Accepted as ECDSA384-SK and ECDSA384-SK-CERT |
| mldsa44_ed25519 | Accepted as MLDSA44-ED25519 and MLDSA44-ED25519-CERT |
| mldsa87_p384 | No accepted verification name |
