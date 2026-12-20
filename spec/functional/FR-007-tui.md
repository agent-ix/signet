---
id: FR-007
title: Guided terminal experience
type: FR
relationships:
  - target: ix://agent-ix/signet/US-001
    type: satisfies
  - {target: 'ix://agent-ix/signet/signet_session_contract', type: references}
  - {target: 'ix://agent-ix/signet/signet_terminal_machine', type: references}
---
# FR-007: Guided terminal experience

## Description

While an interactive terminal is available, Signet SHALL guide the operator with keyboard navigation and clear next actions.

## Acceptance Criteria

| ID | Criteria | Verification |
|----|----------|--------------|
| FR-007-AC-1 | Default terminal launch renders stage, details, next action and a contextual keyboard footer; arrow/jk/Enter/Esc/q navigate. NO_COLOR leaves every foreground and background unset while retaining text, status glyphs and bold/inverse focus. | Test |
| FR-007-AC-2 | Noninteractive work renders a ticking progress indicator; JSON/non-TTY/plain mode never starts a TUI. | Test |
| FR-007-AC-3 | Signet releases raw mode, keeps the alternate screen and shows the operation and any known key role before starting interactive OpenSSH. The child inherits the local terminal. Signet relays signing stderr as required by NFR-001-AC-2. On success, failure, cancellation or timeout, Signet restores the UI only after reaping the child or establishing that no child started. | Test |
| FR-007-AC-4 | PIN and file passphrase entry use OpenSSH non-echo prompts; UI explains file passphrase, FIDO PIN/biometric and touch separately; no secret collection/caching is implemented. | Test |
| FR-007-AC-5 | Overview, setup, public-field form, choice, progress, confirmation, result, error, session and evidence views share one IX palette: orbital blues 60/67/75/117, deep blue-gray layered surfaces and muted red 167 for typed errors. Public drafts keep related fields together with contextual guidance and inline input errors. Setup places post-quantum protection immediately after the signing method, states when a companion is required and asks for a public signer name without a prefilled identity. Review can return to edit the draft. Verification starts with check only selected and distinguishes the result from acceptance, with detailed evidence on F2. Compact aligned rows distinguish labels, values and explicit status evidence; arbitrary text never selects a status or trust tone. Setup shows short operator capability facts first and subdued OpenSSH details second; route availability does not assert device presence, enrollment or qualification. Selected controls and help keycaps have explicit foreground/background pairs with at least 4.5:1 contrast in color mode. | Test |
| FR-007-AC-6 | At 100x32 and 48x12, the active form input or selected choice and contextual controls remain visible; the narrow layout prioritizes the active panel. PageUp/PageDown scroll details one rendered row at a time in dashboard, forms, choices and confirmations so every wrapped row is reachable, with a visible position indicator when content overflows. Smaller rectangles render without panic. Exact signing text remains an opaque unchanged value, scrollable in confirmation and passed unchanged to the OpenSSH handoff; terminal control characters in externally supplied text cannot inject styling. | Test |
| FR-007-AC-7 | Esc in a public-field form, choice, session picker or pre-operation confirmation returns to the dashboard as neutral Back navigation without a failure banner. Dashboard Esc may exit. Device failures and interrupted or ambiguous signing remain typed failures with retained recovery state. No persistent secret/trusted-display disclaimer is rendered; secret-entry instructions appear locally at the OpenSSH handoff. | Test |
| FR-007-AC-8 | Wide/tall layouts render the supplied signet-ring asset with its engraved blue face upper-left, metal band extending down/right and dark opening preserved. Foreground-dot positions come from the unchanged approved PNG; cropping removes only empty margins, and aspect-preserving integer projection never deforms the face, engraving, opening or band. Only brightness may shimmer; glyph masks and positions remain fixed. Art occupies measured unused overview/progress space and is hidden elsewhere when the minimum legible 38x20-cell region is unavailable. It never covers facts, exact text, input, choices or help. Work is capped at 56x28 cells, 4,096 source points and 1,568 eight-byte cell accumulators per draw. A shared monotonic 100ms cadence updates idle main/form/choice/progress frames without catch-up, artificial startup delay, a widget thread or a second terminal owner. OpenSSH handoff performs no UI polling/rendering/ticks until terminal restoration; NO_COLOR leaves foreground/background unset. The source hash, offline asset recipe, deterministic point reproduction and independent landmark/render checks accompany the compiled-in asset; normal builds require no image tools. | Test |
| FR-007-AC-9 | Startup and Back show a read-only advisory overview for the selected home. Validated local metadata labels the principal as Configured as and selects Create request; genuine absence of both policy artifacts selects Set up signing with a neutral empty state. Partial, malformed, symlinked, inaccessible or digest-inconsistent policy is typed attention, never absence. Overview creates no directory/lock/artifact, reads no key/handle contents, and runs no external probe, recovery, enrollment, signing or prompt. It shares the normal policy metadata validator; later authorizing operations still obtain their normal locked snapshot. A validated verifier policy shows Trusts with its principal and selects Verify; it is not attention. Contextual Enter help matches the selected menu action. The left WORKFLOW and startup Start a workflow headings are absent. | Test |
| FR-007-AC-10 | The home menu groups available actions by task without numbered prefixes. Check OpenSSH includes the core refusals for unavailable home operations. Session lists show kind, stage and next action. | Test |
| FR-007-AC-11 | The terminal view can create a request file, import and sign one, and write the verified Response, so every request and signature step is possible without the command line. The signer of a created request comes from the selected policy or from a public enrollment file, and its lifetime field starts at 300 seconds. | Test |
| FR-007-AC-12 | The terminal view uses the same selected home, tool, policy directory and verifier policy sources as the command line, `--policy` included, and builds the tool when an operation needs it. | Test |
| FR-007-AC-13 | Ctrl-C leaves from dashboard, choice, field and confirmation states without typing a character or changing durable state. During a working state it is held until the core operation returns and then leaves; during a handoff it reaches the child. | Test |
| FR-007-AC-14 | The report after an attempt is optional: Back records unknown, and the view goes on to what the core offers next without losing the attempt's refusal. | Test |
| FR-007-AC-15 | The result of a terminal enrollment shows the principal and, for each published key in key order, its role and fingerprint. | Test |
| FR-007-AC-16 | Check OpenSSH refreshes the selected version, FIDO provider and helper, USB presence and signing options on demand. USB observations come from OS inventory only, never prove authenticity or readiness and do not affect admission. Missing support uses a red cross, confirmed support a green check, and inconclusive checks stay distinct. Local options show macOS import only on macOS and Windows Hello only on Windows. Trust import can describe any remote signer. Only the installation selected for this run is probed and its resolved ssh-keygen path is visible. F2 retains tool and policy diagnostics. | Test |
| FR-007-AC-17 | Manage keys lists local sets and their active selection, shows public fingerprints before an explicit switch and registers an additional signer in a fresh private directory. Each set has separate sessions. The receiver replay store remains shared. Back before registration leaves the selected set unchanged. Restart restores the policy selected by the CLI. | Test |
| FR-007-AC-18 | Signing review shows key progress and unchanged exact text. Enrollment and signing prompts show step, action and contextual help. Color separates focus, guidance and warnings. OpenSSH keeps direct terminal ownership under NFR-001-AC-2, with no simulated input or secret echo. | Test |

The platform-specific checks and the Windows declaration in the method picker follow
[FR-018](FR-018-platform-signing.md). The verification method belongs to the OS.

## Dependencies

[Operator need](../usecase/US-001-signing.md); OpenSSH and the shared Signet statement/session types.
