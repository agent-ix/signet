---
id: ADR-011
title: Approval routing over an untrusted pull link
type: ADR
relationships:
  - {target: 'ix://agent-ix/signet/FR-027', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-028', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-029', type: realizes_requirement}
  - {target: 'ix://agent-ix/signet/FR-001', type: relates_to}
  - {target: 'ix://agent-ix/signet/FR-002', type: relates_to}
  - {target: 'ix://agent-ix/signet/FR-017', type: relates_to}
---
# ADR-011: Approval routing over an untrusted pull link

## Status

Accepted.

## Context

An agent on one machine needs an approval from a person whose key is on another device. Files already carry a Request and a Response between machines, but the person has to move them by hand, and the agent's command line cannot wait for the answer.

The link between the machines cannot be trusted. Whoever controls it, or the agent's machine, can read, forge, alter, repeat or drop any message, and can send many requests to tire the person.

## Decision

**The person's device pulls.** It runs a configured command, normally `ssh`, that runs `signet approval exchange` on the agent's machine. One JSON document goes in and one comes out. Signet opens no port and has no network code. The command is an argument vector with an absolute program, and no shell reads it. Any program that carries the two documents can be the link.

**Security does not depend on the link.** The signature, the comparison with the exact request, the audience, the window and the nonce decide. The link can delay or lose an answer, never make one.

**The approver is an ordinary verifier policy** under `<home>/approvers/<name>`, written by `signet trust import`. It names one principal and one signer set, so a request goes to one device.

**A denial is a signed Response** to a Request of the separate kind `cli_denial`, derived byte for byte from the request it denies. It needs the same keys and gestures as an approval.

**A denial shares the namespace `signet.cli-approval.v2`.** A namespace of its own would change the allowed-signers line of every new enrollment. A consumer pinned to an earlier Signet accepts only the lines it knows, so it would refuse those enrollments for every purpose, release and package included. Everyone enrolled today would also need a new key before they could deny. The kind is inside the signed bytes, so the two stay separate without it:

- the signed bytes and the rendering differ;
- the requester classifies an answer by equality with bytes it derived itself;
- verification without an expected purpose refuses a denial;
- approval and denial of one request share one nonce entry, so only one can be accepted;
- a consumer that does not know the kind refuses it when it decodes.

**Timeout, withdrawal and dismissal are not signed.** Nobody acted, the requester holds no key of the person, or the person made no gesture. The requester reports its own unsigned `no_answer`. An unsigned denial is never reported as `denied`.

## Alternatives

- **ix-relay.** It delivers text into a live agent session, not to a person's device, and carries at most 4,096 bytes. One ML-DSA-44 companion signature is larger.
- **A shared spool directory.** Something else then has to move the files between machines.
- **Push from the agent's machine.** The person's device would listen and give the agent's machine a login.

## Consequences

- The agent's machine accepts a login from the person's device, or runs on the same host. `authorized_keys` can limit that login to the one command.
- A request waits up to one poll interval.
- The login needs its own key without a touch. The documented command names that key alone, reads no personal `ssh` configuration and uses no agent. Otherwise the server chooses which of the person's keys has to sign, and a hostile machine could ask for the security key on every poll.
- Signet cannot tell which user or agent on a machine asked. The person sees the source by the name they gave it, marked as not authenticated.
- An agent that runs as the same user as the requester can replace `signet` or skip the question. A consumer that has to exclude this verifies where the agent cannot write.
- **WSL on the person's own Windows machine is not a separate machine.** By default a WSL process can start Windows programs as the same person and write under `/mnt/c`. An agent there can change the inbox, its sources and limits, or `signet` itself. The key gesture still protects the signature; audience binding and flood limits do not hold. Turning off `interop` and `automount` in the WSL configuration closes that path.
