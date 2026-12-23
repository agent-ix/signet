---
id: signet_type_approvalexchange
title: ApprovalExchange
type: value_object
object: value_object
relationships:
  - {target: 'ix://agent-ix/signet/signet_type_request', type: references}
  - {target: 'ix://agent-ix/signet/signet_type_response', type: references}
---
# ApprovalExchange

The two documents of one run of a link command. The person's device writes the Exchange, `{version, answer}`; the requester's machine answers with the ExchangeReply, `{version, delivery, requests}`. The table lists the fields of both.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| version | Integer | 1..1 | |
| answer | Response | 0..1 | |
| delivery | String | 0..1 | |
| requests | Request | 0..* | |

## Field Rules

- `version`: 1 in both documents
- `answer`: Exchange only; one signed approval or denial
- `delivery`: ExchangeReply only, present exactly when an answer was sent; one of stored, busy, not_waiting, mismatched
- `requests`: ExchangeReply only; at most 16, every request that is open, inside its window and without a stored answer
