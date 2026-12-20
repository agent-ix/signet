---
id: NFR-001
title: Secret and private data isolation
type: NFR
quality_attribute: security
relationships:
  - target: ix://agent-ix/signet/FR-004
    type: constrains
---
# NFR-001: Secret and private data isolation

## Statement

Signet SHALL isolate private session data and terminal-owned secret entry from public output.

NFR-001-AC-2 applies to signing and legacy enrollment. NFR-001-AC-4 and
NFR-001-AC-5 govern the scoped exception for qualified integrated TUI generation.
NFR-001-AC-6 limits the macOS worker's encrypted-paging exception.

## Measurement and Evaluation

| Metric | Target | Threshold | Method |
|--------|--------|-----------|--------|
| Secrets in stored records and public output | 0 | 0 | Test |
| Unix private directory/file modes | 0700/0600 | No group/other permissions | Test |

## Verification

Focused filesystem, export and PTY tests inspect permissions, inherited prompt ownership and output. No test records real credentials.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| NFR-001-AC-1 | Private session directories and files are 0700 and 0600 on Unix; insecure existing storage refuses. | Test |
| NFR-001-AC-2 | Key generation and signing run only with a local terminal: the three standard streams are terminals and the controlling terminal /dev/tty opens, so OpenSSH reads secrets there with echo off; otherwise no child starts. Signet never captures their terminal input or output into a transcript, puts no secret in argv, environment or a pipe, and retains none of their output. The one thing it reads from them is a generation or signing child's stderr: passed to the terminal byte for byte as it arrives, partial lines included, matched line by line in a bounded buffer against the fixed failure classes and discarded; only the class is stored. OpenSSH reads secrets from the terminal device and writes none to stderr. Output of capability questions and verification commands, which involve no secret, is read as their own criteria state. | Test |
| NFR-001-AC-3 | Generation and signing use a monotonic attempt deadline of 120 seconds unless a library caller sets another limit. Signing also stops by the end of the request window. Integrated registration shares one deadline across input, generation, verification and process teardown. At expiry Signet revokes input, terminates the owned processes and reaps its children. Ctrl-C requests the same teardown before expiry. Version 2 restores the terminal and records expiry as unknown_interaction with code timeout, offering retry or archive for signing and reconcile or archive for enrollment. Integrated registration records timeout and follows the blocked stopping and verified cessation rules in FR-004-AC-28. | Test |
| NFR-001-AC-4 | Qualified integrated TUI generation owns masked local input and uses bounded operation-bound private inherited endpoints to hand file passphrases and PINs to isolated workers. Distinct nonempty matching file entries authorize generation. Signet clears secret buffers and keeps secrets out of argv, environment, transcript, dump and durable storage. Swap exclusion follows NFR-001-AC-6. Worker standard streams are discarded. The selected installation, worker, loader, provider, helper and host mechanisms must qualify before launch. | Test |
| NFR-001-AC-5 | Generation emits only encrypted candidates and public evidence. After generation and provider reaping, a separate worker checks approved encryption metadata, reopens the candidate in memory and verifies public identity, type and candidate digest against the original operation. Staging starts only after verifier reaping. Missing, invalid or stale evidence cannot authorize writes. | Test |
| NFR-001-AC-6 | Integrated registration excludes secrets from swap. On a qualified macOS host only, transient allocations owned by OpenSSH and the linked FIDO provider inside an isolated worker may use OS-managed swap after the kernel positively reports encrypted paging. Signet-owned credential buffers remain memory-locked through entry, transport and cleanup. Unknown or unencrypted paging and unavailable memory locking refuse the integrated route. Core dumps remain disabled. | Test |
