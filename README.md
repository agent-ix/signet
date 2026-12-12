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
Choose **Check OpenSSH** to see your local setup and which signing options the selected tools support.
Press **F2** to see key types, provider diagnostics and why some actions are unavailable. Press **F2** again to return.
Signet checks devices during enrollment.
The [source protocol contract](docs/protocol.md) and [golden vectors](spec/assurance/golden-vectors-v2.json)
define the request and response boundary.

Library consumers can disable default features for the pure shared observation/enrollment model.
Enable `runtime` for process, statement and session APIs; the default `cli` feature adds the terminal product.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution terms.

## Terminal tests

Run `make tui-harness` with Docker running to exercise Signet in a pseudo-terminal.
The tests drive the release binary with real OpenSSH and a simulated security key.
They cover setup, request review, signing, trust, verification, recovery and export,
plus compact layouts, color, keyboard navigation and terminal restoration.
The test containers run without network access or access to your authenticator.

Forced failure and recovery cases run alongside successful workflows.
`make fido-harness` includes the terminal tests in the full Docker suite.
Run `make tui-proof` separately with Kani installed to verify terminal transitions and child ownership.
See the [coverage guide](docs/terminal-tests.md) for the test matrix and hardware limits.

## License

<!-- vale AgentIX.RequirementIdInProse = NO -->
[AGPL-3.0-or-later](LICENSE).
<!-- vale AgentIX.RequirementIdInProse = YES -->
