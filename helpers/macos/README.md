---
type: reference
---
# macOS qualification client

The macOS qualification client is a Swift entry point into Signet's shared request preparation code.

Use it to check native-process rendering against the common vectors. The signing operation returns `unqualified` before native key access or authentication.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/preparation-dark.svg">
  <img src="docs/images/preparation-light.svg" alt="The Swift client reads common prepared bytes while native signing refuses.">
</picture>

## Build and check

Run these commands from `helpers/macos` on a Mac with Command Line Tools, the repository Rust toolchain and ix-build.

```sh
make build
make test
```

The test command compiles a Swift executable against the generated C header and Rust static library. It compares exact rendering, digests, namespaces and canonical bytes for every shared vector.

The same executable refuses malformed requests, changed bindings, mismatched fingerprints and OS prompt profiles. A canceled operation returns `cancelled` when asked to sign.

## Preparation

The client sends bounded Request bytes and an independently selected expected fingerprint through the generated application binary interface (ABI). Rust uses the common strict types and recomputes the display binding.

Prepared operations expose five byte views: rendered text, canonical Request, canonical Statement, display digest and standalone namespace. The Request bytes are the future signing payload. The Statement bytes explain the renderer's short request code.

Output is copied into a caller-owned buffer. A size query returns `oversized` with the required capacity; a short buffer receives no partial output.

## Operation ownership

Only one operation is admitted at a time. Each admission receives a new generation identifier.

Cancellation discards the prepared bytes. Repeated cancellation succeeds until release. A canceled operation cannot expose a view or sign.

Release destroys the operation. A released identifier cannot cancel or read a later generation. The qualification boundary starts no background worker or durable signing attempt.

## Error boundary

The generated result carries the common error spelling. Swift receives these spellings from Rust and uses no parallel error catalog.

Native-error translation uses only the exact domain and numeric code. Lockout returns `biometric_lockout`; invalidated contexts return `interrupted`. Descriptions and native user-info dictionaries are excluded.

The translation classifies a failure reason. A future native signer must use the common guarded session lifecycle to decide whether an interrupted operation has an unknown outcome.

## Signing qualification

Signing remains unavailable until key isolation, prompt text, cancellation and fallback behavior have been measured. A successful rendering check establishes byte parity. Trusted-display capability requires platform qualification.

Enrollment declares trust in code authorized for the key's access group. An unchanged signature does not attest the executing build or enforce refusal of a particular authorized build.

## Generated artifact and dependencies

The separate bridge manifest builds a panic-abort static artifact. The portable library and CLI retain their own build semantics.

cbindgen generates the C declarations and Swift module map into the Cargo output directory. Its exact build-only version has optional CLI features disabled.

The helper-local policy permits the Mozilla Public License, version 2.0, only for that generator version. The generator's published source declares that license; its code is not linked into the helper static library. The portable dependency policy is unchanged.

```sh
make dependency-check
make figures-check
```

## License

GNU Affero General Public License, version 3 or later; see the repository license.
