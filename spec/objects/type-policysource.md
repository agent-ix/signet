---
id: signet_type_policysource
title: PolicySource
type: enumeration
object: enumeration
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_appliedpolicy', type: references}
  - {target: 'ix://agent-ix/signet/FR-016', type: references}
---
# PolicySource

Where the verifier policy that graded a set came from. The first source present, in the order listed, is used.

## Values

| Value | Description |
|---|---|
| library | Passed by a library caller |
| flag | The file named by `--verifier-policy` |
| environment | The file whose path `SIGNET_VERIFIER_POLICY` holds |
| config_file | The file named by the named JSON config |
| built_in | No policy selected; the built-in default of FR-016 |
