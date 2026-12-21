---
type: guide
description: Coverage of terminal workflows, guard invariants and their environment limits.
---

# Testing the Signet terminal

Run `make tui-harness` to test the terminal in Docker. Run `make fido-harness` for the full Docker suite including these tests, the command line, the core, interrupted writes and the Linux bridge contract. The full run executes the four image-only workflow tests separately after the ordinary library tests.

Run `make tui-proof` and `make platform-proof` with Kani installed to check the Rust terminal and attempt state machines symbolically. The Docker tests do not require Kani.

Run `cargo test -j 4 --locked --manifest-path harness/Cargo.toml --test platform_contract -- --test-threads=4` for the device-free broker, TPM and Windows assertion models. These fixtures use deterministic software keys with public seeds. They exercise protocol checks only. Native signing stays disabled until the platform adapters meet ADR-007.

## What runs through the terminal

The test-only harness enables its five integration targets with `image-tests` in
Docker. The image runs these tests by default. Host linting compiles all five
targets, while ordinary host tests leave the image targets disabled. The
runtime isolation checks remain mandatory even if someone sets the feature
outside Docker. Use `make tui-harness` for terminal stories and `make fido-harness`
for all image scenarios.

[Workflow stories](../harness/tests/stories_tui.rs) and [edge cases](../harness/tests/stories_tui/edges.rs) launch the release binary under a pseudo-terminal. They send keys, read rendered frames, wait for prompts and check the saved state or provider calls. The simulated provider runs behind OpenSSH. Some stories use the library or command line to arrange a starting state or independently verify the result.

| Flow | Paths exercised | What to check on a regression |
|---|---|---|
| Home and capability check | Fresh, signer, verifier, damaged policy, missing tool, unsupported key, no sessions or exports | Local identity, initial selection, concise support summary, F2 diagnostics and return after scrolling, no new policy or device call |
| Register signer | First setup, Manage keys, saved registration, typed prompts and guarded publication | Ordered fixed rows, separate masked inputs, no typing at device wait, exact evidence before recorded and published states |
| Request | The four purposes offered by the terminal creation form, local policy and public enrollment, switching sources, digest, lifetime and path validation | Separate drafts, exact review, lifetime and single-use semantics |
| Sign | Import, duplicate claim, saved operation, decline, dual resume, malformed input, closed and future windows | Session identity, retained signatures, separate confirmations and no unexpected provider calls |
| OpenSSH handoff | PIN, passphrase, absent, foreign, removed, blocked and unresponsive devices, missing PIN, unsupported protocol, declined or timed-out touch, interrupt, corrupt signature | Child ownership, return to a usable view, typed failure, no false publication or response, optional note cannot override evidence |
| Verify | Check only, acceptance, replay, audience, wrong request, either dual signature absent, stricter receiver policies and regrading | All nine grades, independent trust, type and presence observations, failed checks leave acceptance available |
| Trust and sharing | Single and dual preview, independent fingerprint, mode and class mismatch, missing companion, edit, changed file, cancel and confirm | No verifier policy until the exact preview is confirmed, no overwrite |
| Saved sessions | Continue enrollment, publish a recovered key, sign, retry, archive, cancel, contention, damaged record, stale selection | Preserve healthy entries, avoid silent retries, keep existing key identity |
| Export | Save, defer, write again, existing file, symlink, missing parent, public evidence | Preserve existing bytes, reproducible responses, no additional signing or leaked private paths |
| Layout and navigation | Compact and wide screens, live resize during input, details and return, color and monochrome, Esc, Ctrl-C and quit | Focus, draft values, scroll position, readable highlights and terminal restoration |

## Simulated platform keys

The integrated registration tests use a separate read-only image built from the
`registration-package` target. Build the real package to exercise software setup,
saved publication, Manage keys and the no-device FIDO result. Build the fixture
variant to exercise the same release terminal entry point with delayed device
response, PIN activation, PIN rejection, refusal and dual-key publication.

```sh
docker build -f harness/Dockerfile --target registration-package \
  -t signet-registration:real .
docker build -f harness/Dockerfile --target registration-package \
  --build-arg SIGNET_REGISTRATION_PROVIDER=registration-provider-fixture \
  -t signet-registration:fixture .
```

Select `signet-registration:real` with `qualified_registration_package_tui` or
`signet-registration:fixture` with `simulated_registration_package_tui`.
Set `registration_image` and `registration_case` to those values and run:

```sh
registration_test="$(docker run --rm --entrypoint /usr/bin/find \
  "$registration_image" /registration-target/debug/deps -type f \
  -name 'pty_contract-*' -perm /111)"
docker run --rm --read-only --network=none --init \
  --memory=512m --memory-swap=512m --ulimit core=0 \
  --tmpfs /tmp:rw,nosuid,nodev,mode=1777 --entrypoint "$registration_test" \
  "$registration_image" --exact "$registration_case" --ignored --test-threads=4
```

The fixture's adapter is statically linked into the isolated test image.
Use the [manual procedure](registration-qualification.md) for qualification
on an installed package and a physical authenticator.

[Platform stories](../harness/tests/stories_tui/platform.rs) run the TUI in Linux unit-test children with simulated macOS and Windows host observations and USB presence. Only the macOS fixture reports the native library present. Each child checks the selected tool is the image's stand-in. The real helper check, OpenSSH commands, identity checks and session writes still run. The same identity must fail setup in the Linux release binary. The ignored children run inside the platform stories. The Linux release acts as the cross-platform verifier.

The stories cover importing an existing P-256 security key, rejecting wrong key types, symlinks, directories and mismatched fingerprints, and recovering after a public file changes during setup. Both platform routes require the post-quantum companion. A separate verifier imports the public enrollment and checks both signatures. For each route, refusal, timeout, removal, absence and a different authenticator require explicit retry and must preserve the completed companion signature.

All four combinations of user presence and user verification run through setup, signing and verification for touch, verified, no-touch, macOS import and the Windows OpenSSH declaration. For that declaration, the stand-in prompts for its own FIDO PIN. Only UP and UV together pass. When Signet refuses to export, the test constructs a response from the retained signatures and checks the verifier independently.

The Linux fingerprint and Windows Hello stories exercise setup, dual signing,
public export, trust and offline verification with software P-256 credentials.
Only a Docker unit-test child can substitute these credentials. The verifier
uses the release executable. The Linux image also builds the service and tests
its frame decoder and fprintd status handling. A network-isolated build step starts swtpm on loopback and runs the broker's actual TPM2 provider commands for generation, public-key extraction and signing. The test checks the result with an independent P-256 verifier and rejects changed bytes.

The manual Windows CI job compiles every target and runs selected portable contracts with simulated observations. It exercises owner-only storage, reader/writer exclusion and durable replacement. Tests that need the Unix terminal, OpenSSH fixtures or Docker image run separately on Unix.

## What the Rust checks establish

- [Mock signatures](../harness/src/authenticator.rs) cover every reported flag byte for both Ed25519 and P-256 under all four touch and verification settings. Each signature is verified against the enrolled public key. [Key requirements](../tests/keys_contract.rs) check all 256 diagnostic bytes and absent diagnostics for both roles and every mode.
- [Machine properties](../src/tui/machine/properties.rs) check 7 source states × 7 destinations × 256 guard inputs against a separate decision function. Every refused step must return a terminal error and preserve the prior state. The [table comparison](../src/tui/machine.rs) checks the declared events and guards against the [terminal contract](../spec/objects/signet-terminal-machine.md).
- The two Kani proofs check the step relation and exclusive ownership while a child is live. The unwind bound covers the transition table. The proofs skip destruction of diagnostics. They assume the facts passed into the machine and do not establish that the operating system delivered a signal or reaped a process.
- [OpenSSH summary tests](../src/tui/screens.rs) combine all four probe outcomes across six inputs (4,096 combinations per platform across macOS, Linux and Windows). Neither a working FIDO provider nor a positive OS account check enables native signing. [USB inventory tests](../src/tui/host.rs) use synthetic registry, sysfs and PnP data. The PnP cases cover disconnected, unavailable and ambiguous vendor-only results. The [registration PTY test](../src/tui/registration/tests.rs) drives connect and removal through the idle render loop, then cancels while an inventory request remains pending. The terminal tests vary the configured executable, override it with a flag and remove its helper between checks.
- The [platform attempt model](../src/workflow/platform/attempt.rs) compares 6,144 combinations with the transition table and guard expressions in the specification. Run `make platform-proof` to check the one-step invariants with Kani. The model has no authority to sign. It assumes the guard inputs and establishes no fact about OS callbacks or hardware.
- [Menu tests](../src/tui/view.rs) traverse every nonempty action mask in both directions. [Form tests](../src/tui/view/form/tests.rs) check navigation, conditional validation, direct submission, details, printable input, length and fingerprint boundaries.
- [Rendering](../tests/tui_render.rs), [terminal flows](../tests/tui_flow.rs), [PTY contracts](../tests/pty_contract.rs), [driver audit](../tests/driver_audit.rs) and [CLI parity](../tests/driver_parity.rs) cover layout, restoration, terminal requirements, deferred interrupts, policy ownership and refusal codes.

## Limits

The Linux container cannot exercise a physical authenticator, biometric reader, macOS CryptoTokenKit identity or Windows Hello TPM. A visible platform option or simulated device response does not qualify that hardware. Use the [macOS qualification procedure](../helpers/macos/qualification/README.md) for native checks. The pseudo-terminal reader checks text and selected control sequences. It does not emulate every terminal, font, input method or possible signal timing.
