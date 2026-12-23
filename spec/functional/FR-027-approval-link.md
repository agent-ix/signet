---
id: FR-027
title: Approval link and the person's inbox
type: FR
relationships:
  - {target: 'ix://agent-ix/signet/US-005', type: satisfies}
  - {target: 'ix://agent-ix/signet/US-006', type: satisfies}
  - {target: 'ix://agent-ix/signet/FR-004', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_approvalexchange', type: references}
  - {target: 'ix://agent-ix/signet/signet_inbox_machine', type: references}
  - {target: 'ix://agent-ix/signet/signet_outbox_machine', type: references}
---
# FR-027: Approval link and the person's inbox

## Description

When a person has configured a source, Signet SHALL fetch its waiting CLI
approval requests over an untrusted command, admit only requests meant for this
person and source within fixed limits, show one at a time, and return the
signed answer.

A source is a name the person chose, the one audience it may ask for, and an
argument vector whose program is an absolute path. `signet inbox source` adds,
lists, removes and resets sources. Nothing else can submit a request.

Each exchange runs the source's command once. The command receives an Exchange
on stdin and writes an ExchangeReply on stdout. Each side reads at most 1 MiB,
and the command has 20 seconds.

**Admission.** A request is stored only when all of these hold: its purpose is
`cli_approval`; its audience is the source's; its principal and signers are the
local signer's; its window is open now and at most 3,600 seconds long; it is
not stored already; and the source is within its limits. Every refusal is
counted under its own reason, and the request stays at the source.

**Limits.** A source has at most 4 undecided entries. It gets at most 12
admissions in any 3,600 seconds, not counting entries the person approved. A
reset starts that count again for one source. An entry is kept until 3,600
seconds after it arrived or expired, whichever is later. The source with the
fewest counted admissions is shown first.

**Choice.** The person types `approve`, `deny` or `dismiss`. Approve and deny
create a signing session for the request or for its derived denial, under the
existing session rules. The session is the record of the choice. Dismiss needs
no gesture, signs nothing and sends nothing.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-027-AC-1 | Exchange and ExchangeReply are version 1 of one shared type each, used by both sides. Another version, an unknown or duplicated field, more than 16 requests, or more than 1 MiB refuses the whole document and changes nothing. | Test |
| FR-027-AC-2 | A request written in one home reaches a second home and its answer returns, with a local command and with real `ssh` to a forced command, using separate homes and no shared file. | Test |
| FR-027-AC-3 | A command that cannot start, exits nonzero, hangs, floods stdout or stderr, or writes an undecodable reply makes the source unreachable: the child and its descendants end, both homes are unchanged, and none of its bytes are printed. | Test |
| FR-027-AC-4 | Each admission rule refuses on its own, stores nothing and is reported as a count under its own reason for that source. | Test |
| FR-027-AC-5 | A fifth undecided entry and a thirteenth counted admission within 3,600 seconds stay at the source while another source is still served, the least-admitted first. Expiry, dismissal, and removing and adding the source again do not lift the limit. Approved entries do not count, and a reset lifts the count of its own source only. | Test |
| FR-027-AC-6 | Review shows exactly one entry. The source name appears outside the signed rendering and is stated to be the person's own configuration and not authenticated. Input typed before the question is discarded, any other word asks again, and nothing is chosen by default. | Test |
| FR-027-AC-7 | A process death at any durable write on either side leaves a state from which the same command continues: no request is asked twice after an answer was signed, no key signs again without the person, and a signed answer is sent until the source reports a final delivery or its window closes. | Test |
| FR-027-AC-8 | The source is asked again before the question and before signing. A request that a reachable source no longer lists is neither shown nor signed. | Test |
| FR-027-AC-9 | At most one of approval and denial of a request is ever signed, also with two reviews running. An entry with no session returns to the question; once a session exists the other choice refuses. | Test |
| FR-027-AC-10 | The documented `ssh` command asks for no touch when the person's default key path, `ssh` configuration and agent offer a security key and the server accepts it. | Test |

## Dependencies

[Request](../usecase/US-005-request.md) and [sign](../usecase/US-006-sign.md) use cases; FR-004 sessions; FR-028 and FR-029 for the requester and the denial; [ADR-011](../architecture/ADR-011-approval-routing.md).
