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
The [source protocol contract](docs/protocol.md) and [golden vectors](spec/assurance/golden-vectors-v2.json)
define the request and response boundary.

Library consumers can disable default features for the pure shared observation/enrollment model.
Enable `runtime` for process, statement and session APIs; the default `cli` feature adds the terminal product.

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution terms.

## License

<!-- vale AgentIX.RequirementIdInProse = NO -->
[AGPL-3.0-or-later](LICENSE).
<!-- vale AgentIX.RequirementIdInProse = YES -->
