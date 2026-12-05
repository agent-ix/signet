# Signet file protocol v1

## Shared wire types

All objects reject unknown/duplicate fields, all enums reject unknown variants, every version is integer 1. Input is at most 1 MiB, no floating-point time values. These types are declared once by ix_signet::statement and imported by every reader/writer.

- Statement: {version, purpose, audience, subject_digest, principal, signer_fingerprint, request_id, nonce, issued_at, expires_at}.
- Purpose is a tagged object: ea_approval {kind,repository,record_id}; manual_attestation {kind,criterion,record_id}; relay_instruction {kind,destination,instruction}; cli_approval {kind,command,working_directory}. No caller-supplied display/action/target text exists outside these semantic fields.
- Request: {version, statement, binding}. DisplayBinding: {renderer_version:1, profile, text_digest}. Profiles full_v1 and summary64_v1 are enabled; macos_prompt and windows_prompt refuse as unqualified.
- Response: {version:1, request, signature}. Signature is unchanged OpenSSH ASCII SSHSIG text, bounded 64 KiB; it is never decoded by Signet. The signed bytes are RFC8785(Request), not Response.
- Digests: lowercase sha256: followed by exactly 64 hex digits. Fingerprints: canonical OpenSSH SHA256: followed by 43 base64 characters with valid final padding bits.
- All string fields are nonempty printable ASCII U+0020–U+007E, at most 256 bytes, with no leading/trailing whitespace. Principal, audience, request_id and nonce use ASCII alphanumeric plus @._:/+- only; principal is a literal single name (no wildcard/allowed-signers syntax). These rules apply to all renderers, diagnostics and TUI. Non-ASCII/controls/bidi/newline inputs refuse before display.
- issued_at and expires_at are Unix seconds in 0..9007199254740991. Non-null expiry must exceed issued_at. Relay/CLI require non-null expiry and nonce. All verification checks independently supplied audience and now with issued_at <= now < expires_at when expiry exists. No trusted signing timestamp is inferred.

## Rendering

Action/target derive exhaustively from purpose: EA → Approve / repository + '/' + record_id; manual → Attest / criterion + '/' + record_id; relay → Run / instruction + ' on ' + destination; CLI → Run / command + ' in ' + working_directory. Full-v1 labels each purpose field separately in the golden order, with a final LF: Repository/Record, Criterion/Record, Destination/Instruction or Command/Directory. Delimiters inside fields cannot merge semantic boundaries. Null nonce/expiry render 'none'. Summary64-v1 quotes each field with JSON string escaping: Approve JSON(repository) record JSON(record_id); Attest JSON(criterion) record JSON(record_id); Run JSON(instruction) on JSON(destination); Run JSON(command) in JSON(working_directory). Append ' [' + first eight lowercase hex of SHA256(RFC8785(Statement)) + ']'. It has no trailing newline. More than 64 ASCII characters refuses; nothing is truncated. Both bindings contain sha256: digest of exact UTF-8 rendered bytes. Rerendering must match the selected profile/version/digest before accepting a response. OS profiles are disabled.

## Golden vectors

[tests/vectors/statements.json](../tests/vectors/statements.json) contains literal canonical bytes, full/summary text and digests for all four purposes. These are cross-language fixtures consumed by statement_vectors. JCS serialization is checked additionally against RFC8785 numeric and UTF-16 sorting vectors; the fixture generator's JSON sorting is not canonicalization evidence.

## Independent verification evidence

OpenSSH -Y check-novalidate establishes cryptographic validity in the expected namespace over the original payload. OpenSSH -Y verify -vv against a separately supplied policy establishes principal trust; its exact unique success stdout record supplies fingerprint. A trust rejection can coexist with cryptographic validity. Unavailable tool, timeout/output bound or ambiguous diagnostics is explicit unavailable/unknown. Fingerprint mismatch refuses acceptance. Only successful cryptographic verification supplies diagnostic flags; raw unknown flags remain None. Current helper_enrollment_trusted and trusted_display are always false. Replay consumption is separate from inspection and happens after all checks.
