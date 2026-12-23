---
type: readme
description: Sign exact approval statements with a resumable local terminal workflow.
---

# Signet

Signet is a Rust signing library and terminal application for exact approval statements.
It binds an action, its target, the signer and the rendered text into an OpenSSH signature.

Use the guided terminal workflow to enroll a local signer, review a request, sign it and export public evidence.
Interrupted operations retain their artifacts for inspection and recovery.

Read the [Signet documentation](https://docs.agent-ix.ai/tools/signet/),
[operator guide](https://docs.agent-ix.ai/tools/signet/usage/) and
[signing explanation](https://docs.agent-ix.ai/tools/signet/how-it-works/).

## Build

Install Rust through [rustup](https://rustup.rs/) and OpenSSH with `ssh-keygen -Y` support.
From this checkout:

```bash
cargo build --locked -j 4
./target/debug/signet --plain setup
./target/debug/signet
```

The last command opens the guided interface on a local terminal.

On Windows, the cryptography dependency assembles its code with
[NASM](https://www.nasm.us/). Install NASM, or use the objects shipped with the
dependency by setting `AWS_LC_SYS_PREBUILT_NASM=1` before the build.

Choose **Set up signing** on a fresh home or press **M** and choose **Register a new key set**. Review the ordered keys and policy destination before continuing. Integrated registration needs a qualified Signet package and matching OpenSSH installation. The review shows an availability reason when that combination is unavailable.

YubiKey setup refreshes USB status while you wait. On macOS and Linux the badge also appears during integrated registration and can show **YubiKey connected** when the OS identifies the product. During Windows setup, a Yubico vendor ID shows **YubiKey status unclear** because the inventory check can identify the vendor only. These observations are advisory.

Each generated key requires a nonempty file passphrase. During a security-key call, touch your YubiKey if it flashes. If Signet requests the device PIN, press **F2** to open the empty PIN field. A key is recorded after verification and a durable save. Review the exact identities again and choose **Publish signer** to finish. A new key set becomes active only after you select it in **Manage keys**. Switching sets applies to this window. Restarting returns to your original policy, including an explicit `--policy`. All sets in the same home share receiver replay checks.

Choose **Saved sessions** to resume a registration, inspect retained evidence or archive a stopped attempt. Signing and legacy enrollment sessions display their OpenSSH prompts in the terminal. Use **Ctrl+C** to interrupt those prompts.

Choose **Check OpenSSH** to refresh the selected tool's version, resolved path, FIDO helper and signing options. USB presence comes from the operating system. Signet checks the key itself during enrollment.
Press **F2** to see key types, provider diagnostics and unavailable actions. Press **F2** again to return.

The [source protocol contract](docs/protocol.md) and [golden vectors](spec/assurance/golden-vectors-v2.json)
define the request and response boundary.

Library consumers can disable default features for the pure shared observation/enrollment model.
Enable `runtime` for process, statement and session APIs; the default `cli` feature adds the terminal product.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution terms.

## Selecting OpenSSH

The CLI and TUI use the same settings. To choose an OpenSSH installation, put its absolute `ssh-keygen` path in `~/.ix/signet/config.json`. For example, on an Apple Silicon Mac with Homebrew OpenSSH installed, use

```json
{
  "keygen": "/opt/homebrew/opt/openssh/bin/ssh-keygen"
}
```

`--keygen` takes precedence over `SIGNET_KEYGEN`, then the config file, then the system default. `--config` selects a different file in place of the default. The optional `home` and `verifier_policy` fields also take absolute paths. The default state directory remains `~/.signet`.

Rust hosts with the `cli` feature can call `ix_signet::settings::resolve(Default::default())` to get the same `home` and `keygen` paths. Pass `settings::Overrides` for explicit choices. For `tui::sign_git_approval`, select an independently provisioned verifier directory separately. The `verifier_policy` file controls standalone algorithm policy and cannot supply this enrollment.

Choose post-quantum protection separately when setting up a signer. A verifier can trust a signer from another platform.

**Check OpenSSH** also reports local verification options. Linux checks a running fprintd service for readers and checks for the TPM resource manager separately. Windows checks account verification availability, which can include a PIN, fingerprint or face. Neither check prompts you or authorizes a signature.

**Windows Hello** and **Linux fingerprint** are opt-in signing methods. Both
require a selected OpenSSH build with `mldsa44-ed25519`. Protect that
companion with a passphrase, then approve the primary key on the same host.
The Windows OpenSSH declaration remains a separate security-key option.

See [platform setup](docs/platform-signing.md) for installation, evidence
limits and recovery. Physical devices and native Windows runtime behavior
still need qualification.

## Terminal tests

Run `make tui-harness` with Docker running to exercise Signet in a pseudo-terminal.
The tests drive the release binary with real OpenSSH and a simulated security key.
They cover setup, request review, signing, trust, verification, recovery and export,
plus compact layouts, color, keyboard navigation and terminal restoration.
The test containers run without network access or access to your authenticator.

Forced failure and recovery cases run alongside successful workflows.
`make fido-harness` includes the terminal tests in the full Docker suite.
Run `make tui-proof` separately with Kani installed to verify terminal transitions and child ownership.
See the [coverage guide](docs/terminal-tests.md) for the test matrix and hardware limits and the [integrated registration qualification procedure](docs/registration-qualification.md) for local hardware checks.

## License

<!-- vale AgentIX.RequirementIdInProse = NO -->
[AGPL-3.0-or-later](LICENSE).
<!-- vale AgentIX.RequirementIdInProse = YES -->
