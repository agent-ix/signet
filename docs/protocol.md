# Signet file protocol v1

## Shared wire types

All objects reject unknown/duplicate fields, all enums reject unknown variants, every version is integer 1. Input is at most 1 MiB, no floating-point time values. These types are declared once by ix_signet::statement and imported by every reader/writer.

- Statement: {version, purpose, audience, subject_digest, principal, signer_fingerprint, request_id, nonce, issued_at, expires_at}.
- Purpose is a tagged object: ea_approval {kind,repository,record_id}; manual_attestation {kind,criterion,record_id}; relay_instruction {kind,destination,instruction}; cli_approval {kind,command,working_directory}. No caller-supplied display/action/target text exists outside these semantic fields.
- Request: {version, statement, binding}. DisplayBinding: {renderer_version:1, profile, text_digest}. Profiles full_v1 and summary64_v1 are enabled; macos_prompt and windows_prompt refuse as unqualified.
- Response: {version:1, request, signature}. Signature is unchanged OpenSSH ASCII SSHSIG text, bounded 64 KiB; it is never decoded by Signet. The signed bytes are RFC8785(Request), not Response.
- Digests: lowercase sha256: followed by exactly 64 hex digits. Fingerprints: canonical OpenSSH SHA256: followed by 43 base64 characters with valid final padding bits.
- Statement string fields are nonempty printable ASCII U+0020–U+007E, at most 256 bytes, with no leading/trailing whitespace. Principal, audience, request_id and nonce use ASCII alphanumeric plus @._:/+- only; principal is a literal single name (no wildcard/allowed-signers syntax). Non-ASCII/controls/bidi/newline statement inputs refuse before display. The raw OpenSSH observation API below preserves the broader principal grammar of existing consumers.
- issued_at and expires_at are Unix seconds in 0..9007199254740991. Non-null expiry must exceed issued_at. Relay/CLI require non-null expiry and nonce. All verification checks independently supplied audience and now with issued_at <= now < expires_at when expiry exists. No trusted signing timestamp is inferred.

- PublicEnrollment: {version:1, principal, fingerprint, mode, declared_class, allowed_signers_line}. It holds no handle, file path or native identity reference.
- A refusal carries `code` and `layer`, from the ErrorCode and ErrorLayer types.

## Rendering

Action/target derive exhaustively from purpose: EA → Approve / repository + '/' + record_id; manual → Attest / criterion + '/' + record_id; relay → Run / instruction + ' on ' + destination; CLI → Run / command + ' in ' + working_directory. Full-v1 labels each purpose field separately in the golden order, with a final LF: Repository/Record, Criterion/Record, Destination/Instruction or Command/Directory. Delimiters inside fields cannot merge semantic boundaries. Null nonce/expiry render 'none'. Summary64-v1 quotes each field with JSON string escaping: Approve JSON(repository) record JSON(record_id); Attest JSON(criterion) record JSON(record_id); Run JSON(instruction) on JSON(destination); Run JSON(command) in JSON(working_directory). Append ' [' + first eight lowercase hex of SHA256(RFC8785(Statement)) + ']'. It has no trailing newline. More than 64 ASCII characters refuses; nothing is truncated. Both bindings contain sha256: digest of exact UTF-8 rendered bytes. Rerendering must match the selected profile/version/digest before accepting a response. OS profiles are disabled.

## Golden vectors

[tests/vectors/statements.json](../tests/vectors/statements.json) contains literal canonical bytes, full/summary text and digests for all four purposes. These are cross-language fixtures consumed by statement_vectors. JCS serialization is checked additionally against RFC8785 numeric and UTF-16 sorting vectors; the fixture generator's JSON sorting is not canonicalization evidence.

## Independent verification evidence

OpenSSH -Y check-novalidate establishes cryptographic validity in the expected namespace over the original payload. OpenSSH -Y verify -vv against a separately supplied policy establishes principal trust; its exact unique success stdout record supplies fingerprint. A trust rejection can coexist with cryptographic validity. Unavailable tool, timeout/output bound or ambiguous diagnostics is explicit unavailable/unknown. Fingerprint mismatch refuses acceptance. Only successful cryptographic verification supplies diagnostic flags; raw unknown flags remain None. Current helper_enrollment_trusted and trusted_display are always false. Replay consumption is separate from inspection and happens after all checks.

## Raw consumer and declared metadata contracts

With `default-features = false`, the library exposes pure `openssh` observations and `authenticator` declared metadata without process/storage/CLI dependencies. These existing import paths retain one shared definition. Optional `runtime` adds `OpenSsh`, statements, errors, identity, sessions and workflows; `cli` implies runtime and adds argument parsing, CLI/TUI and ix-cli-kit provenance. Defaults enable cli, and the signet binary requires cli. The CLI-only `ErrorCode::outcome` helper is unavailable with runtime alone; runtime session source revision is explicitly `unknown` when CLI provenance is absent. EA keeps its own process host, snapshots and limits when consuming the pure baseline.

`OpenSsh::observe_raw` accepts original payload/signature bytes, namespace, principal and independent allowed-signers bytes, with no expected-key argument. Principal and namespace are bounded, nonempty and NUL-free process arguments, allowing existing EA principals. `Verification` retains separate check/trust exits and output streams, check flags (`flags`) and successful trust-verifier flags (`trust_flags`). `verify_raw` adds exact expected-fingerprint matching for product statements. An absent/ambiguous stdout fingerprint does not erase raw trust-verifier success or independent gesture evidence.

`keys::KeyType` defines the key type names. A successful verifier record supplies a fingerprint only for `RSA`, `DSA`, `ECDSA`, `ED25519`, `ECDSA-SK`, `ED25519-SK`, `ECDSA384-SK`, `MLDSA44-ED25519` or the `-CERT` form of one of them.

`verify_raw` also takes an optional expected key type, which must come from trusted local configuration. If the selected `ssh-keygen` is not observed to support it, the call fails as `unavailable` before verifying. Otherwise every rejected signature is a verification result. `observe_raw` takes no expected type and makes no availability claim.

`signet setup` reports one `KeyCapability` value for `ed25519-sk`, `ecdsa384-sk`, `mldsa44-ed25519` and `mldsa87-p384`: `available`, `no_fido_provider`, `unsupported` or `undetermined`. `available` means the selected tool recognizes the type and, for a security-key type, names a built-in FIDO provider whose helper loads; it says nothing about a device. Generation, native import and signing fail as `unavailable` unless the signer mode's capability is `available`. Verification needs only that the tool recognizes the type.

`SshVerificationObservation` owns EA's successful auxiliary Git-verification behavior: gesture uses the first valid flags record, skipping malformed records; later duplicates do not replace it. A failed auxiliary trust run supplies none gesture/no fingerprint even if a separate cryptographic check succeeded. `Flags::from_verify_stderr` remains the strict product policy: multiple matching records are unknown. Both use one flags-record parser and one UP/UV mapping. EA retains Git object/trailer/snapshot/wire/policy ownership and namespace `git`.

`authenticator::{AuthenticatorEnrollment, AuthenticatorEnrollmentEntry, AuthenticatorDeclaration}` owns the EA declared-metadata wire format: protocol `engineering-assurance.authenticator-enrollment/v2`, `allowed_signers_sha256`, and one to 4096 entries with `principal`, `role`, `key_type`, a unique canonical `key_fingerprint` and `authenticator_class`. Each principal has one `primary` and at most one `companion` of type `mldsa44_ed25519`; a primary declared `macos_se_biometric` or `windows_hello_tpm` has a companion. Classes are `software`, `yubikey_fido2`, `macos_se_biometric`, `windows_hello_tpm`; none establishes hardware qualification. Declaration fields are `declared`, `role`, `key_type`, `key_fingerprint`, `enrollment_sha256`, `allowed_signers_sha256`, and optional `enrollment_commit` omitted when absent. This public type never contains private handles and does not replace the private `identity::Enrollment`.

The durable process is specified by [the session contract](../spec/objects/signet-session-contract.md) and its enrollment/signing state machines. `AttemptOutcome::OutcomeUnknown` maps a started native attempt without a confirmed result to `unknown_interaction`; it never causes an automatic retry. `biometric_lockout` is a stable typed refusal for later native adapters. No helper ABI, trusted-display or per-signature build-attestation capability is enabled by these seams.
