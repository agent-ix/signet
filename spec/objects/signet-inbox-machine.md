---
id: signet_inbox_machine
title: SignetInboxEntry
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
  - {target: 'ix://agent-ix/signet/signet_signing_machine', type: references}
---
# SignetInboxEntry

One admitted request on the person's device, in one private file under `<home>/inbox/entries`. The file holds the request, its source, when it arrived, whether the source still lists it, whether the person dismissed it and the final delivery. The other states are read, never stored: the choice and its progress from the signing session that claims the request or its denial, and expiry from the clock.

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| listed | Boolean | 1..1 | |
| session_exists | Boolean | 1..1 | |
| session_verified | Boolean | 1..1 | |
| delivery_final | Boolean | 1..1 | |
| window_open | Boolean | 1..1 | |

## Invariants

### OfferGuard

```quire
self.listed and self.window_open and not self.session_exists
```

### UnlistedGuard

```quire
not self.listed and not self.session_exists
```

### SignedGuard

```quire
self.session_verified
```

### DeliveredGuard

```quire
self.session_verified and self.delivery_final
```

### ExpiredGuard

```quire
not self.window_open
```

## Operations

### choose

Pre: OfferGuard

### unlist

Pre: UnlistedGuard

### list_again

Pre: OfferGuard

### sign

Pre: SignedGuard

### deliver

Pre: DeliveredGuard

### dismiss

### expire

Pre: ExpiredGuard

## States

| State | Description |
|---|---|
| undecided | Offered to the person |
| withdrawn | A reachable source no longer lists it; not offered |
| signing | A session holds the choice and is not verified; its own rules offer the next step |
| signed | The answer exists and is sent on each exchange |
| delivered | The source reported stored, not_waiting or mismatched |
| dismissed | The person hid it; nothing was signed or sent |
| expired | The window closed first |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| undecided | signing | choose | OfferGuard | |
| undecided | withdrawn | unlist | UnlistedGuard | |
| withdrawn | undecided | list_again | OfferGuard | |
| signing | signed | sign | SignedGuard | |
| signed | delivered | deliver | DeliveredGuard | |
| undecided | dismissed | dismiss | | |
| withdrawn | dismissed | dismiss | | |
| signing | dismissed | dismiss | | |
| undecided | expired | expire | ExpiredGuard | |
| withdrawn | expired | expire | ExpiredGuard | |
| signing | expired | expire | ExpiredGuard | |
| signed | expired | expire | ExpiredGuard | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> undecided
  undecided --> signing: choose
  undecided --> withdrawn: unlist
  withdrawn --> undecided: list_again
  signing --> signed: sign
  signed --> delivered: deliver
  undecided --> dismissed: dismiss
  withdrawn --> dismissed: dismiss
  signing --> dismissed: dismiss
  undecided --> expired: expire
  withdrawn --> expired: expire
  signing --> expired: expire
  signed --> expired: expire
```
