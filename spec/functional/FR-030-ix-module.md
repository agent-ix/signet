---
id: FR-030
title: "Ship signet as the ix signet module"
type: FR
relationships:
  - target: "ix://agent-ix/quire-cli/FR-054"
    type: depends_on
  - target: "ix://agent-ix/ix-module/FR-001"
    type: depends_on
---
# FR-030: Ship signet as the ix signet module

## Description

The repository SHALL package the released `signet` as the `ix` module
`agent-ix/signet`, one package for each platform, so that `ix signet <arguments>` runs
that binary.

## Behavior

- `module/ix-module.toml` SHALL claim the `signet` root with one passthrough route,
  so that `ix` passes every argument, stream and the exit status through.
  `ix signet --help` shows the module's help, which is the rule of the host.
- `ix` is a process between the caller and `signet`. A caller that kills only the `ix`
  process with `SIGKILL` does not stop `signet`: no process can forward that signal.
- The platforms are `linux/x86_64`, `linux/aarch64`, `macos/x86_64`
  and `macos/aarch64`.
- `make module-package VERSION=<X.Y.Z>` SHALL write each package and
  `ix-index.json` with the `ix-module-release` tool of quire-cli at a full commit,
  so that one package format and one digest exist. It SHALL stop when no version is
  given.
- The module SHALL hold `signet` alone. The fingerprint broker and the platform
  helpers need an installation by an administrator or a platform signature, so they
  stay outside it.
- `signet` has no command that replaces its own program. `ix` updates the module
  copy, and the standalone copy is updated as before.
- The release workflow SHALL start by hand only. It builds each platform on a runner
  of that platform, packages the module from the archives that it ran, and writes one
  checksum file. It publishes only when `publish` is chosen and the ref is the
  `v<X.Y.Z>` tag of the version in `Cargo.toml`. It SHALL first check that
  nothing test-only is in the release.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-030-AC-1 | The checked-in manifest parses as a module manifest, claims `signet` with one passthrough route to `bin/signet` at the root, and names the four platforms. | Test |
| FR-030-AC-2 | `make module-package` installs `ix-module-release` at a full commit and runs `package` with one binary for each platform of the manifest, and no other. It stops when no version is given. | Test |
| FR-030-AC-3 | `ix signet <arguments>` and `signet <arguments>` give the same streams and exit status, except for a help flag before any subcommand and a `SIGKILL` sent only to `ix`. | Demonstration |
| FR-030-AC-4 | The release workflow has the manual trigger alone, with `publish` off by default. It builds the four platforms of the manifest, packages the module from their archives before the checksums, and only its `publish` job can write to the repository, on a version tag. | Test |

## Dependencies

- quire-cli FR-054 is the release tool, its package and its index.
- ix-module FR-001 is the manifest contract.
- [FR-018](./FR-018-platform-signing.md) defines the broker and the platform helpers.
