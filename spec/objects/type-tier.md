---
id: signet_type_tier
title: Tier
type: enumeration
object: enumeration
relationships:
  - {target: 'ix://agent-ix/signet/FR-016', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_keytype', type: references}
---
# Tier

The strength class of one key type, and of a signature set as the highest tier among its valid signatures. Ordered from strongest to weakest as listed. The tier of a key type is fixed data of the KeyType table; a certificate form takes the tier of its signing key, never of its certificate authority, and no declared class, time claim or log entry raises a tier.

## Values

| Value | Description |
|---|---|
| post_quantum_dual | Composite ML-DSA plus classical key types: mldsa44_ed25519, mldsa87_p384; forging needs both algorithms broken |
| classical_384 | P-384 security keys: ecdsa384_sk. No released OpenSSH makes one, so no enrollable key has this tier today |
| classical_256 | 256-bit curves: ed25519, ed25519_sk, ecdsa, ecdsa_sk; plain ecdsa is graded here whatever its curve, since the observed name does not carry the curve |
| rejected | rsa, dsa; never enrolled, never in an accepted list, never approved |
