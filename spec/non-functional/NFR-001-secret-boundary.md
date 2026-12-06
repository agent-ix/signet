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
| NFR-001-AC-2 | Signing/enrollment never capture terminal output, put secrets in argv/env/stdin pipes, or retain transcripts; batch fixture mode cannot invoke an interactive secret prompt. | Test |
| NFR-001-AC-3 | Every batch software key-generation/signing child has the configured monotonic deadline, null input/output and explicit empty fixture passphrase. Timeout or polling failure kills and reaps the child. Encrypted fixtures fail without prompting; interactive human waits remain cancellable and do not impose the batch deadline. | Test |
