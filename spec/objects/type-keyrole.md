---
id: signet_type_keyrole
title: KeyRole
type: enumeration
object: enumeration
relationships:
  - {target: 'ix://agent-ix/signet/FR-015', type: references}
---
# KeyRole

The part one key plays in an enrollment and the matching signature plays in a signature set. An enrollment has exactly one `primary` key and at most one `companion` key. Keys, statement signers and response signatures are listed in signing order: the companion, when present, first and the primary last.

## Values

| Value | Description |
|---|---|
| primary | The key whose signer mode is the enrolled route; its mode decides the presence flags acceptance requires. Every enrollment has one |
| companion | The software mldsa44_ed25519 key of dual mode, generated with a passphrase; requires no presence flag; present only beside a hardware primary |
