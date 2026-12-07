---
id: signet_terminal_machine
title: SignetTerminalView
type: state_machine
object: state_machine
relationships:
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_path_matrix', type: references}
---
# SignetTerminalView

The terminal view is a driver of the core. It collects public input, shows what the core reports and calls core operations. It holds no guard: which sessions and operations are offered, and why one is refused, come from the core's offered-operation answer in the [session contract](signet-session-contract.md). The dashboard shows an overview, capability, result, session, evidence or error view with the same menu controls. Leaving with Back creates no session and changes none. Ctrl-C leaves from every state in which the parent reads the terminal. While a core operation is `working` the interrupt is held until the operation returns, so no save is cut short, and the view then leaves. While OpenSSH owns the terminal the interrupt goes to the child, and the wait limit of NFR-001-AC-3 ends a child that does not return. The view takes the terminal back only after the child is reaped, or when none was spawned. Every path is listed in the [path matrix](../assurance/path-matrix.md).

## Properties

| Field | Type | Multiplicity | Constraints |
|---|---|---|---|
| operation_offered | Boolean | 1..1 | |
| input_present | Boolean | 1..1 | |
| operator_confirmed | Boolean | 1..1 | |
| child_requires_terminal | Boolean | 1..1 | |
| child_spawned | Boolean | 1..1 | |
| child_reaped | Boolean | 1..1 | |
| operation_returned | Boolean | 1..1 | |
| interrupt_pending | Boolean | 1..1 | |

## Invariants

### OfferGuard

```quire
self.operation_offered
```

### SubmitGuard

```quire
self.input_present
```

### ConfirmGuard

```quire
self.operator_confirmed and self.operation_offered
```

### HandOffGuard

```quire
self.operator_confirmed and self.child_requires_terminal
```

### RestoreGuard

```quire
self.child_reaped
```

### ChildGoneGuard

```quire
self.child_reaped or not self.child_spawned
```

### DeferredQuitGuard

```quire
self.operation_returned and self.interrupt_pending
```

## Operations

### select_action

Pre: OfferGuard

### need_input

### submit

Pre: SubmitGuard

### ask_confirmation

### confirm

Pre: ConfirmGuard

### hand_off

Pre: HandOffGuard

### restore

Pre: RestoreGuard

### finish

### fail

### back

### quit

### deferred_quit

Pre: DeferredQuitGuard

## States

| State | Description |
|---|---|
| dashboard | Menu of actions plus the last view |
| choosing | A list of signer routes, purposes, sessions or reports |
| entering | One public field |
| confirming | Exact text or consequence awaiting an explicit yes |
| working | Core operation without a terminal child; no input |
| handed_off | OpenSSH owns the terminal; the parent neither reads nor draws |
| exited | Terminal restored |

## Transitions

| From | To | Trigger | Guard | Emits |
|---|---|---|---|---|
| dashboard | choosing | select_action | OfferGuard | |
| dashboard | entering | need_input | | |
| dashboard | working | select_action | OfferGuard | |
| choosing | choosing | need_input | | |
| choosing | entering | need_input | | |
| choosing | confirming | ask_confirmation | | |
| choosing | working | submit | SubmitGuard | |
| entering | entering | need_input | | |
| entering | choosing | submit | SubmitGuard | |
| entering | confirming | ask_confirmation | | |
| entering | working | submit | SubmitGuard | |
| confirming | working | confirm | ConfirmGuard | |
| confirming | handed_off | hand_off | HandOffGuard | |
| working | confirming | ask_confirmation | | |
| working | choosing | need_input | | |
| working | entering | need_input | | |
| working | handed_off | hand_off | HandOffGuard | |
| working | dashboard | finish | | |
| working | dashboard | fail | | |
| handed_off | choosing | restore | RestoreGuard | |
| handed_off | working | restore | RestoreGuard | |
| handed_off | dashboard | fail | ChildGoneGuard | |
| choosing | dashboard | back | | |
| entering | dashboard | back | | |
| confirming | dashboard | back | | |
| dashboard | exited | quit | | |
| choosing | exited | quit | | |
| entering | exited | quit | | |
| confirming | exited | quit | | |
| working | exited | deferred_quit | DeferredQuitGuard | |

## Diagram

```mermaid
stateDiagram-v2
  [*] --> dashboard
  dashboard --> choosing: select_action [OfferGuard]
  dashboard --> entering: need_input
  dashboard --> working: select_action (setup)
  choosing --> choosing: need_input
  choosing --> entering: need_input
  entering --> confirming: ask_confirmation
  choosing --> confirming: ask_confirmation
  choosing --> working: submit
  entering --> entering: need_input
  entering --> choosing: submit
  entering --> working: submit
  working --> confirming: ask_confirmation
  working --> choosing: need_input
  working --> entering: need_input
  working --> handed_off: hand_off
  handed_off --> dashboard: fail [ChildGoneGuard]
  confirming --> working: confirm
  confirming --> handed_off: hand_off
  handed_off --> choosing: restore (report)
  handed_off --> working: restore (publish)
  working --> dashboard: finish / fail
  choosing --> dashboard: back
  entering --> dashboard: back
  confirming --> dashboard: back
  dashboard --> exited: quit
  choosing --> exited: quit
  entering --> exited: quit
  confirming --> exited: quit
  working --> exited: deferred_quit
```

## Flows

| Menu action | Steps | Core operation |
|---|---|---|
| Setup | working | capability report |
| Enroll | choose route, key type and whether to add a companion, with each key's Tier shown; enter principal and any import fields, confirm | enrollment preflight and create, then generate or import each key in order, then publish |
| Create request | choose purpose and where the signer comes from (selected policy or public enrollment file), enter fields, lifetime (300 seconds unless changed) and an output path | create a request file |
| Sign | choose an offered session or enter a request file path, confirm exact text, hand off once per step, report (Back records unknown and continues), then an optional output path for the Response | import the request if given, sign each step in order, report, then write the response if asked |
| Verify | enter response path and audience; choose accept or re-evaluate | verify and accept, or reevaluate; the grade and one row per enrolled role are shown |
| Status and resume | choose a listed session, working, optionally confirm publication, retry or archive | list, reconcile, publish, retry, archive |
| Export | choose an offered session, choose response or evidence, enter output path | response or evidence export |
| Trust | choose export or import; enter the output path, or the file, the expected fingerprint of each key and the primary's expected mode and declared class, then confirm on the preview | trust export, or trust preview then import |
