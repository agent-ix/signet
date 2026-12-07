---
id: signet_type_keytype
title: KeyType
type: enumeration
object: enumeration
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_tier', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_signermode', type: references}
---
# KeyType

OpenSSH key types Signet knows. Key type is data recorded for every enrolled key and observed from every verified signature; it is separate from the signer mode. Each value is the wire spelling; the `ssh-keygen -t` name uses hyphens in place of underscores. The accepted verification names are listed in the description; a value without any is reported as a capability but never accepted from verifier output. A `-CERT` name is the same key type and has the same tier. The tier column is fixed data used by grading.

## Values

| Value | Description |
|---|---|
| rsa | Accepted as RSA and RSA-CERT; tier rejected |
| dsa | Accepted as DSA and DSA-CERT; tier rejected |
| ecdsa | Accepted as ECDSA and ECDSA-CERT; tier classical_256 |
| ed25519 | Accepted as ED25519 and ED25519-CERT; tier classical_256 |
| ecdsa_sk | Accepted as ECDSA-SK and ECDSA-SK-CERT; tier classical_256 |
| ed25519_sk | Accepted as ED25519-SK and ED25519-SK-CERT; tier classical_256 |
| ecdsa384_sk | Accepted as ECDSA384-SK and ECDSA384-SK-CERT; tier classical_384; recognized by no released OpenSSH, 10.6p2 included |
| mldsa44_ed25519 | Accepted as MLDSA44-ED25519 and MLDSA44-ED25519-CERT; tier post_quantum_dual |
| mldsa87_p384 | No accepted verification name; tier post_quantum_dual; admitted by no mode, so never generated, enrolled or verified, and kept so the type needs no change when OpenSSH releases it |
