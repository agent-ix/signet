# Signet file protocol v2

## Shared wire types

All objects reject unknown and duplicate fields, all enums reject unknown variants, and the Statement, Request, Response, Enrollment and PublicEnrollment carry the integer version 2. Input is at most 1 MiB and times are integers. `ix_signet::statement` and `ix_signet::enrollment` declare these types once.

- Statement: `{version, purpose, audience, subject_digest, principal, signers, request_id, nonce, issued_at, expires_at}`.
- `signers` lists one or two `{role, key_type, fingerprint}` in signing order: an optional `companion`, then the `primary`.
- Purpose is a tagged object: `ea_approval {kind,repository,record_id}`, `manual_attestation {kind,criterion,record_id}`, `relay_instruction {kind,destination,instruction}` or `cli_approval {kind,command,working_directory}`. No display, action or target text comes from the caller.
- Request: `{version, statement, binding}`. DisplayBinding: `{renderer_version: 2, profile, text_digest}`. Profiles `full_v2` and `summary64_v2` are enabled; `macos_prompt` and `windows_prompt` refuse as unqualified.
- Response: `{version, request, signatures}`, with one or two `{role, signature}`. A signature is OpenSSH ASCII SSHSIG text of at most 64 KiB that Signet never decodes. Every key signs the same bytes: RFC8785(Request).
- The namespace of a purpose is `signet.<purpose>.v2`, with hyphens: `signet.cli-approval.v2`. An allowed-signers line permits `git`, the four purpose namespaces and `engineering-assurance-second-signature`, in that order. The last is for the Engineering Assurance second signature: Signet signs and accepts no Request in it.
- Digests are `sha256:` and 64 lowercase hex digits. Fingerprints are canonical OpenSSH `SHA256:` and 43 base64 characters.
- Statement text is nonempty printable ASCII of at most 256 bytes with no leading or trailing whitespace. Principal, audience, `request_id` and nonce use ASCII letters, digits and `@._:/+-` only.
- `issued_at` and `expires_at` are Unix seconds up to 9007199254740991. An expiry exceeds `issued_at`. `relay_instruction` and `cli_approval` are single-use and need a nonce and an expiry.
- PublicEnrollment: `{version, principal, keys}`, with `{role, mode, key_type, declared_class, fingerprint, allowed_signers_line}` per key. It holds no handle, file path or native identity reference.
- A refusal carries a `code` and a `layer`.

## Key types, modes and tiers

| Key type | Tier |
|---|---|
| `ed25519`, `ecdsa`, `ed25519_sk`, `ecdsa_sk` | `classical_256` |
| `ecdsa384_sk` | `classical_384` |
| `mldsa44_ed25519`, `mldsa87_p384` | `post_quantum_dual` |

RSA and DSA are `rejected`. A `macos_native` primary, and a key declared `macos_se_biometric` or `windows_hello_tpm`, needs a post-quantum companion.

## Rendering

Action and target derive from the purpose. `full_v2` writes a labelled line for each field, one `Signer:` line per key with its role, key type and fingerprint, and a final newline; a null nonce or expiry reads `none`. `summary64_v2` quotes each purpose field as a JSON string and appends the first eight hex digits of SHA-256(RFC8785(Statement)); text over 64 characters refuses and nothing is truncated. A binding is the digest of the exact rendered bytes, and decoding a Request renders it again and compares.

The vectors in [golden-vectors-v2.json](../spec/assurance/golden-vectors-v2.json) give canonical bytes, rendered text and digests for every purpose.

## Acceptance

The receiver supplies the audience, clock, enrollment, verifier policy, OpenSSH and replay store. Nothing in a Response chooses any of them.

1. The audience matches and the window `issued_at <= now < expires_at` is open.
2. The signature roles are enrolled, unrepeated and in signing order, and the selected `ssh-keygen` recognizes every enrolled key type.
3. Each signature gets two runs: `-Y check-novalidate` for cryptography over the payload and namespace, and `-Y verify` against the enrolled allowed signers for trust, fingerprint and flags.
4. The set gets one grade: the first of `invalid_signature`, `key_type_mismatch`, `untrusted`, `presence_missing`, `incomplete`, `weak_algorithm`, `below_policy`, `post_quantum_missing` that holds, else `approved`.
5. An approved set of a single-use purpose consumes its nonce. The window is checked again under the replay lock.

The verdict is `{grade, tier, policy, grade_after_cut_over, signatures, display_digest_bound, window_open, helper_enrollment_trusted, trusted_display, accepted}`. `policy` records the source, digest, rule, evaluation time and whether a post-quantum requirement is deferred. `helper_enrollment_trusted` and `trusted_display` are false. Re-evaluation grades a Response again under the current enrollment and rule without a window requirement and without the replay store; the evidence export carries that verdict.

## Sessions

`signet request --statement <file> --output <file>` writes a Request and saves nothing else. `signet sign --request <file>` imports it once and signs one step per enrolled key, companion first, each at the local terminal. A request whose window has closed is neither imported nor signed.

`signet sign` takes `--output <file>` for the Response, and `signet response --session <id> --output <file>` writes the Response of a verified session again without signing. An output path is checked before anything is claimed or signed, and no file is replaced. `signet evidence export --session <id>` writes the public evidence.

`signet enroll --principal <name>` takes `--mode`, `--class`, `--key-type` and `--companion`, and states each key's tier before any key exists. `signet enroll --session <id>` continues a saved enrollment without generating a recorded key again.

`signet status` lists every session with its state. `signet resume --session <id>` inspects what an interrupted operation left and never signs or generates. `signet retry --session <id>` admits one more attempt of a failed or unknown signing step that left no signature. `signet archive --session <id>` moves a session out of the listing and changes nothing inside it.

Saved session records and the evidence export carry version 2; no other version is read. The export lists one entry per signature with its role, digest and operator report.

## Verification and trust

`signet verify --response <file> --audience <name>` accepts a Response; `signet reevaluate` takes the same inputs and accepts and consumes nothing.

`signet trust export --output <file>` writes the public form of a signer policy, with no local path. `signet trust import --file <file> --fingerprint <sha256> --mode <mode> --class <class>`, with `--companion-fingerprint` for a companion, shows what the file would trust, with the file's digest, and writes nothing; `--confirm <digest>` writes the verifier policy from exactly those bytes, into a new or empty directory. Obtain the expected values apart from the file. A verifier policy verifies and never signs.

## Command line and terminal view

`--policy <directory>` selects the policy directory of every command and of the terminal view; without it, it is `<home>/policy`. No environment variable or config key selects it. `signet` with no command on a terminal opens the view, which does every step above. Ctrl-C exits the view after any active background operation returns. During a prompt it reaches OpenSSH directly.

Choose **Set up signing** to enroll. Use ↑/↓ to move between fields, ←/→ to change choices and Enter to advance. Post-quantum signing starts on when you start setup or change methods. Software signing uses one hybrid key. For YubiKey, choose a **Primary key** and keep the software companion or turn post-quantum signing off. Platform keys require the companion. **Secondary key** shows the only supported companion, `mldsa44-ed25519`. Turning off the companion dims that row and skips it during navigation. If support is unavailable, registration stays blocked until you explicitly choose a supported route. The signer name is the public principal in requests and trust records. Confirm the spelling with your verifier. F2 shows OpenSSH capabilities. Review the plan before creating keys. OpenSSH reads passphrases and PINs directly on the same terminal screen.

**Share signer** writes the public enrollment for a verifier. **Trust a signer** compares an enrollment with details obtained separately. **Verify response** starts in check-only mode. Choose **Accept if approved** to accept a response and consume a single-use request. F2 switches between the report and detailed evidence.

Every refusal names a code and the failing layer: `code/layer: message`, or with `--json` an object with `code`, `layer` and `message`, and for a failed attempt `session_id`, `stage`, `child_outcome`, `failure_class` and `next_action`. A verification or reconciliation that falls short writes its result on stdout, its refusal on stderr and exits 1.

## Verifier policy

`{version: 1, default_rule, purpose_rules, cut_over}`, where a rule is `{accepted_key_types, minimum_tier, require_post_quantum}`. The file is at most 64 KiB. The command line takes the file named by `--verifier-policy`, then `SIGNET_VERIFIER_POLICY`, then `verifier_policy` in the named config file, else a built-in rule that accepts every non-rejected type at `classical_256`. A named file that is missing or invalid refuses.

## Key capability

`signet setup` reports a `KeyCapability` and tier for the software route, `ed25519-sk`, `ecdsa-sk`, `ecdsa384-sk`, `mldsa44-ed25519`, `mldsa87-p384` and macOS native import: `available`, `no_fido_provider`, `unsupported` or `undetermined`, with the reason for a refused route. `available` means the selected tool recognizes the type and, for a security-key type, names a built-in FIDO provider whose helper loads; it says nothing about a device. Generation, import and signing refuse as `unavailable` before any key child unless the capability of the exact tool, mode and key type is `available`. Verification needs only that the tool recognizes the type.

### Local verification diagnostics

On Linux and Windows, `setup` includes `local_verification`. Windows reports
`hello` from the account availability query. Linux reports `fingerprint` from
the running fprintd manager and `tpm` from the resource manager device node.
The values are `available`, `absent`, `not_configured`, `disabled`, `busy` or
`unknown`. An absent busctl executable, a stopped service or an inconclusive
answer gives `unknown`. No scan or consent request occurs. On a host where
private storage is unqualified, `storage_refusal` explains the local limit.
OpenSSH capability remains a property of the selected installation.

The terminal's Windows OpenSSH declaration uses `yubikey_uv`, `ecdsa_sk` and
`windows_hello_tpm` with a required companion. A receiver checks UP and UV for
that mode. It never derives the gesture or hardware provenance from either
flag. Existing v2 touch declarations keep their previous requirements. The separate
`platform_signer` reports the local adapter and selected tool's type support.
Neither native mode requires OpenSSH's own FIDO provider. Each requires
a passphrase-protected `mldsa44_ed25519` companion that signs first.

- `linux_fingerprint` with `linux_tpm` signs using P-256 ECDSA. The receiver
  gets no UP, UV or biometric evidence.
- `windows_hello` with `windows_platform` uses the `ecdsa_sk` SSH key and
  `webauthn-sk-ecdsa-sha2-nistp256@openssh.com` signature. The relying party
  is `signet.localhost`. The verifier checks the exact WebAuthn client data,
  HTTPS origin, SSHSIG challenge, UP and UV. It accepts no extensions or
  backup flags in this profile.

Both sign the canonical v2 request under its purpose namespace using SSHSIG
and SHA-512. Public enrollment contains no OS credential identifier. A
declaration proves no hardware origin. Credential loss needs explicit new
enrollment and independent trust confirmation.

## Raw consumer and declared metadata contracts

With `default-features = false`, the library exposes pure `openssh` observations and `authenticator` declared metadata without process/storage/CLI dependencies. These existing import paths retain one shared definition. Optional `runtime` adds `OpenSsh`, statements, errors, identity, sessions and workflows; `cli` implies runtime and adds argument parsing, CLI/TUI and ix-cli-kit provenance. Defaults enable cli, and the signet binary requires cli. The CLI-only `ErrorCode::outcome` helper is unavailable with runtime alone; runtime session source revision is explicitly `unknown` when CLI provenance is absent. EA keeps its own process host, snapshots and limits when consuming the pure baseline.

`OpenSsh::observe_raw` accepts original payload/signature bytes, namespace, principal and independent allowed-signers bytes, with no expected-key argument. Principal and namespace are bounded, nonempty and NUL-free process arguments, allowing existing EA principals. `Verification` retains separate check/trust exits and output streams, check flags (`flags`) and successful trust-verifier flags (`trust_flags`). `verify_raw` adds exact expected-fingerprint matching for product statements. An absent/ambiguous stdout fingerprint does not erase raw trust-verifier success or independent gesture evidence.

`keys::KeyType` defines the key type names. A successful verifier record supplies a fingerprint only for `RSA`, `DSA`, `ECDSA`, `ED25519`, `ECDSA-SK`, `ED25519-SK`, `ECDSA384-SK`, `MLDSA44-ED25519` or the `-CERT` form of one of them.

`verify_raw` also takes a `Recognized` value for the expected key type, which must come from trusted local configuration; `OpenSsh::recognize` fails as `unavailable` when the tool is not observed to support the type, so no caller of `verify_raw` can read an incapable tool as a rejected signature. Every rejected signature is then a verification result. `observe_raw` takes no expected type and makes no availability claim.

`SshVerificationObservation` owns EA's successful auxiliary Git-verification behavior: gesture uses the first valid flags record, skipping malformed records; later duplicates do not replace it. A failed auxiliary trust run supplies none gesture/no fingerprint even if a separate cryptographic check succeeded. `Flags::from_verify_stderr` remains the strict product policy: multiple matching records are unknown. Both use one flags-record parser and one UP/UV mapping. EA retains Git object/trailer/snapshot/wire/policy ownership and namespace `git`.

`authenticator::{AuthenticatorEnrollment, AuthenticatorEnrollmentEntry, AuthenticatorDeclaration}` owns the EA declared-metadata wire format: protocol `engineering-assurance.authenticator-enrollment/v2`, `allowed_signers_sha256`, and one to 4096 entries with `principal`, `role`, `key_type`, a unique canonical `key_fingerprint` and `authenticator_class`. Each principal has one `primary` and at most one `companion` of type `mldsa44_ed25519`; a primary declared `macos_se_biometric` or `windows_hello_tpm` has a companion. Classes are `software`, `yubikey_fido2`, `macos_se_biometric`, `windows_hello_tpm`; none establishes hardware qualification. Declaration fields are `declared`, `role`, `key_type`, `key_fingerprint`, `enrollment_sha256`, `allowed_signers_sha256`, and optional `enrollment_commit` omitted when absent. This public type never contains private handles and does not replace the private `identity::Enrollment`.

The durable process is specified by [the session contract](../spec/objects/signet-session-contract.md) and its enrollment/signing state machines. `AttemptOutcome::OutcomeUnknown` maps a started native attempt without a confirmed result to `unknown_interaction`; it never causes an automatic retry. `biometric_lockout` is a stable typed refusal for later native adapters. No helper ABI, trusted-display or per-signature build-attestation capability is enabled by these seams.
