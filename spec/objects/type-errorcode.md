---
id: signet_type_errorcode
title: ErrorCode
type: enumeration
object: enumeration
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_errorlayer', type: references}
  - {target: 'ix://agent-ix/signet/ADR-002', type: references}
---
# ErrorCode

The one list of refusal codes, spelled as written here in the library, in CLI JSON and in the generated C result of ADR-002, which carries these spellings. A refusal is a code, one ErrorLayer and a message. CLI JSON writes `code` and `layer` as two string fields of the error object; the library exposes them as two typed fields. The C result carries the code alone.

## Values

| Value | Description |
|---|---|
| invalid | Input or record fails its strict form |
| unqualified | The route or profile is not qualified here |
| signature | A signature does not verify, or a signature set lacks a role the enrollment holds |
| algorithm | A signature set does not meet the receiver's algorithm policy: weak key type, below the minimum tier or missing post-quantum |
| identity | Key, principal, fingerprint or policy does not match |
| policy | A receiver's expectation refuses |
| replay | The nonce or request was already consumed or the clock moved back |
| locked | Another operation holds the lock |
| artifact | A durable file conflicts with the record |
| interrupted | The operation or its reservation was interrupted |
| unavailable | A needed tool, capability or operation is not available |
| timeout | A bounded wait expired |
| oversized | A size bound was exceeded |
| storage | Durable storage failed |
| terminal | A local terminal is required or could not be restored |
| cancelled | The person cancelled |
| biometric_lockout | A native biometric route is locked out |
| presence | A required user presence or verification flag was not observed |
| attempt_failed | A started child ended without producing an accepted result |
