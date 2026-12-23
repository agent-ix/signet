---
id: signet_path_matrix
type: index
title: Signet path matrix
---
# Signet path matrix

## Contents

Every success and failure path of every operation and machine transition. It restates no requirement: the Criterion column names the normative text and the machines own the guards. Test coverage is read from the tests themselves: each carries the trace tag of the criterion it asserts, and `quire matrix` shows a criterion with no tagged test. This table holds no test names and no coverage status.

Columns: **Path** starts with `+` for success and `-` for a refusal or failure, and names the transition as `machine.trigger`. **After** is the saved state. **Error** is `code/layer`, from the ErrorCode and ErrorLayer types. **Disk** is what the path leaves. **Env** is `U` unit or integration test with the real software OpenSSH or a stand-in tool, `F` injected fault in the test configuration, `D` container with the fake FIDO provider, `A` attested qualification only: a person on real hardware.

`U`, `F` and `D` rows are functional coverage under NFR-002: automated, with no person and no way to reach a real device. `A` rows are attested qualification. They are not functional coverage, an automated pass never fills them, and no development or test step waits for them.

### Capability and setup

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-001 | + setup report; capability.observe_key_type software | available | - | nothing | - | SoftwareTypeRecognized | FR-005-AC-1, FR-005-AC-6 | U |
| PM-002 | + capability.observe_key_type security key | recognized | - | nothing | - | SecurityKeyTypeRecognized | FR-005-AC-6 | U |
| PM-003 | - tool refuses the type | unsupported | unavailable/tool | nothing | select another build | TypeRefused | FR-005-AC-6, FR-005-AC-10 | U |
| PM-004 | - tool answers neither way, hangs or floods | undetermined | unavailable/tool | nothing | select another build | TypeUnanswered | FR-005-AC-6, FR-003-AC-5 | U |
| PM-005 | + capability.observe_provider internal, helper loads | available | - | nothing | - | ProviderBuiltIn | FR-005-AC-9 | U |
| PM-006 | - provider is external only (Apple build) | no_fido_provider | unavailable/provider | nothing | select a build with a built-in provider | ProviderExternalOnly | FR-005-AC-9, FR-005-AC-10 | U |
| PM-007 | - helper found but fails to load | no_fido_provider | unavailable/provider | nothing | repair the installation | HelperBroken | FR-005-AC-9 | U |
| PM-008 | - no sibling ssh, or unexpected answer | undetermined | unavailable/provider | nothing | select a complete installation | ProviderUnanswered | FR-005-AC-9 | U |
| PM-014 | - built-in provider named, helper found nowhere under the installation | undetermined | unavailable/provider | nothing | select a complete installation | HelperNotFound, NativeHelperNotFound | FR-005-AC-9 | U |
| PM-009 | + capability.observe_native_library present, helper loads | available | - | nothing | - | NativeLibraryPresent | FR-005-AC-11 | U |
| PM-010 | - native library absent or not macOS | no_fido_provider | unavailable/provider | nothing | none on this host | NativeLibraryAbsent | FR-005-AC-11, FR-005-AC-10 | U |
| PM-015 | + security-key child runs the checked helper | unchanged answer | - | nothing | - | command builder | FR-005-AC-11 | D |
| PM-011 | - hostile ambient provider, helper or agent variables | unchanged answer | - | nothing | - | command builder | FR-005-AC-11 | U |
| PM-012 | + real Linux build with built-in provider and fake authenticator | available | - | nothing | - | ProviderBuiltIn | FR-005-AC-9 | D |
| PM-013 | - Apple ssh-keygen on macOS | no_fido_provider | unavailable/provider | nothing | select another build | ProviderExternalOnly | FR-005-AC-9 | A (MQ-1; functional counterpart PM-006) |

### Version 2 enrollment and publication

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-020 | + enrollment.begin software generation | awaiting_human | - | session | - | enrollment.BeginGuard | FR-005-AC-2, FR-005-AC-7 | U |
| PM-021 | - unsupported or unavailable capability | no session | unavailable/provider | nothing | fix tool | enrollment.BeginGuard | FR-005-AC-7 | U |
| PM-022 | - missing principal or route field, hostile text | no session | invalid/request | nothing | correct input | enrollment.BeginGuard | FR-005-AC-13 | U |
| PM-023 | - no local terminal | no session | terminal/terminal | nothing | use a terminal | enrollment.BeginGuard | FR-005-AC-13, NFR-001-AC-2 | U |
| PM-024 | - policy already configured or damaged | no session | policy/policy | nothing | fresh directory | enrollment.BeginGuard | FR-005-AC-13 | U |
| PM-025 | - tool replaced between preparation and commit | not_started | unavailable/tool | session | run again | enrollment.BeginGuard | FR-013-AC-2 | U |
| PM-026 | - spawn failure; enrollment.child_not_spawned | not_started, new operation id | unavailable/tool | session, no key | run again | NotSpawnedGuard | FR-004-AC-16 | U |
| PM-027 | + enrollment.child_success | observed_success | - | session, key | reconcile | - | FR-004-AC-1 | U |
| PM-028 | - enrollment.child_failure, OpenSSH exits unsuccessfully | observed_failure | attempt_failed/tool | session | reconcile or archive | - | FR-012-AC-6, FR-005-AC-16 | U |
| PM-046 | - enrollment.interrupted: wait limit expired | unknown_interaction | timeout/tool | session, child reaped | reconcile or archive | wait limit | NFR-001-AC-3, FR-005-AC-16 | U |
| PM-029 | - enrollment.interrupted by Ctrl-C at the prompt | unknown_interaction | cancelled/terminal | session | reconcile or archive | - | FR-006-AC-7 | U |
| PM-047 | - resume or restart after a failed generation | unchanged stage, no child | - | session | archive and enroll again | - | FR-005-AC-16, FR-004-AC-2 | U |
| PM-030 | - enroll with touch, refused user action (PIN prompts repeat, then give up) or touch timeout | observed_failure | attempt_failed/tool | session | reconcile or archive | - | FR-012-AC-6, FR-005-AC-16 | D |
| PM-031 | - enroll with no device | observed_failure | attempt_failed/device | session | plug in, enroll again | - | FR-012-AC-6, FR-005-AC-16 | D |
| PM-032 | + enroll touch, user verification, no-touch | ready_to_publish | - | session, handle | publish | enrollment.BeginGuard | FR-005-AC-2 | D |
| PM-033 | + enrollment.identity_observed after interruption | ready_to_publish | - | session, key | publish | IdentityGuard | FR-004-AC-2 | U |
| PM-034 | - key present but changed, unreadable or symlinked | unchanged | identity/identity | unchanged | archive | IdentityGuard | FR-004-AC-3, FR-004-AC-6 | U |
| PM-035 | - enrollment.identity_absent after an attempt | unknown_interaction; observed_failure stays | interrupted/session | session | archive | - | FR-004-AC-9 | U |
| PM-036 | + enrollment.identity_imported exact native key after the companion step; guard and save, the end-to-end success is MQ-9 | ready_to_publish | - | session | publish | ImportGuard | FR-005-AC-14 | D |
| PM-037 | - import of any other key type, symlink or fingerprint mismatch | no session | identity/identity | nothing | select the exact identity | ImportGuard | FR-005-AC-15, FR-005-AC-13 | U |
| PM-048 | - import while the native capability is unavailable | no session | unavailable/provider | nothing | none on this host | ImportGuard | FR-005-AC-7 | U |
| PM-038 | + enrollment.begin_publish and policy.write_first_file, write_second_file, enrollment.publish_complete | published, policy configured | - | policy pair | - | PublishGuard, WriteGuard, BindGuard, PublishedGuard | FR-004-AC-10, FR-005-AC-5 | U |
| PM-039 | - destination filled after generation, or by a concurrent enrollment | ready_to_publish | policy/policy | key kept | publish elsewhere | PublishGuard | FR-013-AC-2 | U |
| PM-040 | - tool drift at publication | unchanged | unavailable/tool | unchanged | select the original tool | PublishGuard | FR-004-AC-19 | U |
| PM-041 | - policy directory not private or a symlink | unchanged | artifact/policy | unchanged | fix permissions | WriteGuard | NFR-001-AC-1 | U |
| PM-042 | - crash or write failure between the two files; enrollment.publish_incomplete | publishing, policy incomplete | storage/policy | first file | publish continuation | BindGuard | FR-004-AC-10 | F |
| PM-043 | - second file differs from the intent | publishing, policy damaged | artifact/policy | both files | manual reset of the directory | BindGuard, PublishedGuard | FR-004-AC-10 | U |
| PM-044 | - policy.observe_damage: edited, truncated or missing file later; the observation. An operation refused for it reports policy/policy | policy damaged | artifact/policy | unchanged | manual reset | BindGuard | FR-005-AC-3 | U |
| PM-045 | - disk full while writing a policy file | publishing | storage/policy | no partial file | free space, continue | WriteGuard | FR-004-AC-17 | F |
| PM-190 | + dual enrollment: enrollment.begin and step_identity_observed for the companion, begin and identity_observed for the yubikey primary | partially_enrolled, then ready_to_publish | - | session, two keys | publish | BeginGuard, StepIdentityGuard, IdentityGuard | FR-015-AC-3, FR-004-AC-25 | D |
| PM-191 | - key type the mode does not admit, undeclared class, rejected type, second key of a role, companion beside a software primary or of a classical type | no session | invalid/request | nothing | correct the route | plan_admitted | FR-015-AC-1 | U |
| PM-192 | - macos_native primary, or a macos_se_biometric or windows_hello_tpm declaration, without a companion | no session | invalid/request | nothing | add a companion | plan_admitted | FR-015-AC-2 | U |
| PM-193 | - generated or imported public key of another type than the plan | unchanged stage | identity/identity | session | archive and enroll again | StepIdentityGuard, IdentityGuard, ImportGuard | FR-015-AC-4 | U |
| PM-194 | - companion key opens with an empty passphrase | unchanged stage | identity/identity | session, key | archive and enroll again | StepIdentityGuard | FR-015-AC-5 | D |
| PM-195 | - process dies after the companion identity is recorded | partially_enrolled | - | session, companion key | generate or import the primary, or archive | - | FR-004-AC-25 | D |
| PM-196 | - primary generation fails or times out after the companion is recorded | observed_failure or unknown_interaction, step 2 | attempt_failed/device or timeout/tool | session, companion key | reconcile or archive and enroll again | - | FR-005-AC-16, FR-004-AC-25 | D |
| PM-197 | + dual native enrollment: companion generated, then enrollment.identity_imported of the native primary; guard and save, the end-to-end success is MQ-9 | ready_to_publish | - | session | publish | ImportGuard | FR-015-AC-3, FR-005-AC-14 | D |
| PM-198 | + publication of a dual enrollment | published, policy configured | - | two allowed-signers lines, Enrollment v2 | trust export | PublishGuard, PublishedGuard | FR-015-AC-6 | D |
| PM-199 | - publish from partially_enrolled, or trust export before that enrollment is published | unchanged | interrupted/session for publish; policy/policy for trust export | unchanged | enroll the next key | offered, offered_home | FR-004-AC-25, FR-012-AC-1 | D |
| PM-238 | + setup and enrollment state each key's tier; the native route states classical_256 and its companion | no saved state | - | nothing | - | - | FR-005-AC-17 | U |

### Integrated registration and publication

The version 3 sequence and qualification boundaries are in
[ADR-008](../architecture/ADR-008-integrated-registration.md).

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-275 | + Confirm reviewed plan and destination from setup or Manage keys | unstarted | - | version 3 record | begin first role | qualified installation, plan and destination | FR-004-AC-27, FR-007-AC-26 | D |
| PM-276 | - Back, or unqualified image, host, route or memory policy | no session | unqualified/tool on refusal | unchanged | review another plan | qualification before allocation | FR-005-AC-13, FR-007-AC-26, NFR-001-AC-4, NFR-001-AC-6 | U |
| PM-277 | - Legacy listing, open, resume or archive targets integrated ID | unchanged | invalid/session for unsupported record | unchanged | integrated TUI | separate root and exact schema | FR-004-AC-27 | U |
| PM-278 | + Persist attempt and bind generation before release | armed | - | scope lease and generation binding | collect entries | durable gated binding | FR-004-AC-28 | F |
| PM-279 | - Cancel, process loss or failed save before release | stopping or recovery | cancelled/terminal or storage/session | attempt when saved, no candidate | verify cessation | closed gate and original scope proof | FR-004-AC-28, FR-007-AC-28 | F |
| PM-280 | - Empty or unequal file entries | first passphrase editor | - | unchanged | enter fresh pair | matching nonempty entry | FR-007-AC-27, NFR-001-AC-4 | D |
| PM-281 | + Provider call, scoped wait, typed PIN request and F2 activation | empty PIN editor | - | unchanged | submit fresh PIN | typed result and input epoch | FR-007-AC-27, FR-007-AC-28 | D |
| PM-282 | - Pretyped keys, paste, split input, or input boundary failure | active field or stopping | terminal/terminal on boundary failure | unchanged | edit or inspect | discard old input and revoke on failed boundary | FR-007-AC-27 | U |
| PM-283 | - Typed PIN rejection or device refusal | recovery after cessation | identity/device or attempt_failed/device | no seal for current role | inspect or archive | typed refusal and scope proof | FR-004-AC-28, FR-007-AC-28 | D |
| PM-284 | - Malformed, oversized, stale or unordered frame, or EOF | stopping or recovery | attempt_failed/tool | no seal for current role | verify cessation | version, binding, order and bounds | NFR-001-AC-4, FR-004-AC-28 | U |
| PM-285 | - Deadline, Esc or Ctrl-C during input, provider or verifier | stopping until cessation, then recovery | timeout/tool or cancelled/terminal | attempt outcome, earlier seals | inspect, reconcile or archive after cessation | common deadline and original scope proof | NFR-001-AC-3, FR-004-AC-28, FR-007-AC-13 | U |
| PM-286 | + Reap generator, bind and release verifier, verify and reap verifier | checking key | - | scope facts, no role files yet | seal role | independent candidate verification and reaping | FR-004-AC-28, NFR-001-AC-5 | U |
| PM-287 | - Unprotected candidate, wrong identity, failed verification or unresolved reap | stopping or recovery | attempt_failed/tool or interrupted/session | no role seal | inspect or archive after cessation | encryption, exact candidate and reap proof | FR-004-AC-28, NFR-001-AC-5 | U |
| PM-288 | + Commit sealed role, or recover it after interruption | next role unstarted or ready to publish | - | exact role seal and recorded identity | continue or publish | one commit and seal validation | FR-004-AC-29, FR-007-AC-26 | F |
| PM-289 | - Missing, incomplete, changed, linked or unsealed role after interruption | recovery | artifact/session | earlier seals retained | archive and start again | seal, operation and exact digests | FR-004-AC-29 | F |
| PM-290 | - Regenerate an attempted role, or archive without positive scope cessation | unchanged | interrupted/session | unchanged | inspect original scope | durable attempt and lease proof | FR-004-AC-28 | U |
| PM-291 | + Import exact native primary after validating companion seal | ready to publish | - | atomic reference save, companion seal | publish | exact native identity and companion evidence | FR-004-AC-29, FR-005-AC-14, FR-005-AC-15 | A (MQ-9) |
| PM-292 | + Save policy intent with every role sealed even when worker admission is unavailable | publishing | - | destination lock and intent | publish exact pair | identities, original tool and destination | FR-004-AC-14, FR-004-AC-19, FR-004-AC-30 | U |
| PM-293 | - Interrupt during lock creation, after intent, or between policy writes | ready to publish or publishing | storage/policy or storage/session | exact completed files only | observe or explicitly continue | durable lock before intent and no replacement | FR-004-AC-30 | F |
| PM-294 | + Observe both exact files or authorize completing missing files | published | - | version 2 policy pair | show Registered | exact identity, destination and policy pair | FR-004-AC-30, FR-007-AC-26 | D |
| PM-295 | - Changed destination, identity, digest or policy file | publishing or recovery | artifact/session | existing files intact | inspect or archive | immutable intent and independent file observations | FR-004-AC-30 | U |
| PM-296 | + Archive after verified cessation or durable publication | archived | - | metadata saved in place, referenced keys accessible | new registration | cessation and stable key paths | FR-004-AC-27, FR-004-AC-28 | U |
| PM-297 | - Cancel after plan confirmation but before arming a role | unstarted | cancelled/session | plan and earlier seals, no attempt for the role | resume after confirmation | durable attempt boundary | FR-004-AC-28, FR-007-AC-28 | U |
| PM-298 | - Inspect a policy with only missing or exact artifacts after an interruption | publishing | - | unchanged | explicitly continue original intent | separate file observations | FR-004-AC-30 | F |

### Request creation

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-050 | + create a request file | no saved state | - | Request file only | send it to the signer | strict statement, window | FR-004-AC-23 | U |
| PM-051 | - unknown or duplicate fields, control text, oversize, changed binding | no session | invalid/request | nothing | new request | strict decoder | FR-001-AC-1, FR-001-AC-5 | U |
| PM-052 | - window closed at creation or import | no session | policy/request | nothing | new request | window | FR-004-AC-23, FR-004-AC-15 | U |
| PM-058 | - output path exists or cannot be created | no saved state | invalid/output | nothing | another path | output check | FR-006-AC-9 | U |
| PM-049 | - crash or disk full while writing the request file | no saved state | storage/output | whole file or none | create again | atomic write | FR-004-AC-17, FR-013-AC-5 | F |

### Request import

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-059 | + import a request | not_started | - | claim, session | sign | claim | FR-004-AC-12 | U |
| PM-053 | - signer capability unavailable | no session | unavailable/provider | nothing | fix tool | capability | FR-004-AC-13 | U |
| PM-140 | - request names another principal or fingerprint | no session | identity/identity | nothing | correct request or policy | enrolled signer | FR-004-AC-13 | U |
| PM-141 | - policy absent, incomplete, damaged or verifier only | no session | policy/policy | nothing | select a signer policy | offered_home | FR-012-AC-1, FR-014-AC-3 | U |
| PM-054 | - same request already claimed, including by a concurrent process | no new session | interrupted/session | unchanged | use or retry that session | claim | FR-004-AC-12 | U |
| PM-055 | - crash after the claim, before the session | claim naming no session | - | claim | import again; claim replaced | claim reclaim | FR-004-AC-17, FR-004-AC-12 | F |
| PM-056 | - claim names an archived session | no new session | interrupted/session | unchanged | new request | claim reclaim | FR-004-AC-12, FR-004-AC-22 | U |
| PM-057 | - crash or disk full at each session write | no session or complete session | storage/session | whole or nothing | import again | atomic creation | FR-004-AC-17 | F |

### Signing

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-060 | + signing.begin, signing.child_success, signing.signature_verified, software | verified | - | signature, record | write response | signing.BeginGuard, VerificationGuard | FR-004-AC-3, FR-003-AC-1 | U |
| PM-061 | - window closed at begin, including closing after preparation | not_started | policy/request | unchanged | new request | signing.BeginGuard | FR-004-AC-15 | U |
| PM-062 | - claim absent, malformed or another session's | not_started | interrupted/session | unchanged | archive | signing.BeginGuard | FR-004-AC-12 | U |
| PM-063 | - identity, request, tool or policy changed | not_started | identity/identity | unchanged | restore or archive | signing.BeginGuard | FR-004-AC-3, FR-004-AC-8 | U |
| PM-064 | - capability lost between preparation and commit | not_started | unavailable/provider | unchanged | fix tool | signing.BeginGuard | FR-004-AC-13, FR-013-AC-2, FR-005-AC-12 | U |
| PM-065 | - no local terminal, or a zero wait limit from a library caller | not_started | terminal/terminal | unchanged | use a terminal | signing.BeginGuard | FR-004-AC-16 | U |
| PM-244 | - standard streams are terminals but there is no controlling terminal | not_started, or no session | terminal/terminal | unchanged | use a terminal | prompt_route_admissible | NFR-001-AC-2 | U |
| PM-066 | - signature present at the attempt's path before begin | not_started | artifact/session | unchanged | archive | signing.BeginGuard | FR-004-AC-18 | U |
| PM-067 | - second process holds the session | unchanged | locked/session | unchanged | wait | session lock | FR-004-AC-4 | U |
| PM-068 | - begin cannot be saved | not_started | storage/session | unchanged | free space | durable begin | FR-011-AC-1 | F |
| PM-069 | - signing.child_not_spawned | not_started, new operation id | unavailable/tool | unchanged | sign again | NotSpawnedGuard | FR-004-AC-16 | U |
| PM-070 | - signing.child_failure, provider_missing or provider_unsupported | observed_failure | attempt_failed/provider | record | retry or archive | failure classes | FR-012-AC-6 | U |
| PM-071 | - device_not_found | observed_failure | attempt_failed/device | record | plug in, retry | failure classes | FR-012-AC-6 | D |
| PM-072 | - wrong PIN or refused user action, pin_or_action_refused; a wrong PIN spends a device retry | observed_failure | attempt_failed/device | record | retry by hand | failure classes | FR-012-AC-6, FR-004-AC-21 | D |
| PM-073 | - blocked PIN, touch timeout on the device or device removed while signing, unknown_failure | observed_failure | attempt_failed/tool | record | retry or archive | failure classes | FR-012-AC-6 | D |
| PM-092 | - another authenticator for a touch-only key, device_not_found | observed_failure | attempt_failed/device | record | plug in the right one, retry | failure classes | FR-012-AC-6 | D |
| PM-093 | - verification required but no PIN set, the PIN entered is refused as invalid format, unknown_failure | observed_failure | attempt_failed/tool | record | set a PIN, retry | failure classes | FR-012-AC-6 | D |
| PM-239 | - verification-required key signed with its PIN on a U2F-only authenticator, unsupported_feature | observed_failure | attempt_failed/device | record | plug in a FIDO2 authenticator, retry | failure classes | FR-012-AC-6 | D |
| PM-074 | - a class line inside other text, or two different class lines, unknown_failure | observed_failure | attempt_failed/tool | record | retry or archive | failure classes | FR-012-AC-6 | U |
| PM-094 | + one class line among other lines, with carriage returns, selects its class | observed_failure | attempt_failed/provider | record | retry or archive | failure classes | FR-012-AC-6 | U |
| PM-075 | + stderr passes through unchanged and prompts stay usable | unchanged | - | class only | - | relay bound | NFR-001-AC-2 | U |
| PM-076 | - signing.interrupted: Ctrl-C at the prompt | unknown_interaction | cancelled/terminal | record | retry or archive | - | FR-006-AC-7, FR-007-AC-3 | U |
| PM-077 | - signing.interrupted: wait limit expired with the child still running | unknown_interaction | timeout/tool | record, child reaped | retry or archive | wait limit | NFR-001-AC-3 | U |
| PM-095 | - authenticator that never answers | unknown_interaction | timeout/tool | record, child and helper reaped | retry or archive | wait limit | NFR-001-AC-3 | D |
| PM-078 | - parent dies during the child | awaiting_human | - | record, maybe signature | reconcile | - | FR-004-AC-2 | F |
| PM-079 | - completion cannot be saved | awaiting_human | storage/session | prior record | reconcile | atomic save | FR-011-AC-2 | F |
| PM-080 | - signing.signature_absent on reconcile | unknown_interaction; observed_failure keeps its class | interrupted/session | record | retry or archive | - | FR-004-AC-9 | U |
| PM-081 | - signing.signature_rejected: bad, truncated or foreign-key signature | observed_failure | signature/identity | signature kept | archive; new request | VerificationGuard | FR-003-AC-1, FR-003-AC-2 | U |
| PM-082 | - required flag missing or unknown | observed_failure | presence/device | signature kept | archive; new request | VerificationGuard | FR-003-AC-14, FR-013-AC-7 | U |
| PM-083 | + touch and user-verification signing | verified, UP or UP and UV | - | signature | write response | VerificationGuard | FR-003-AC-14 | D |
| PM-084 | + no-touch signing | verified, no flags required | - | signature | write response | VerificationGuard | FR-003-AC-14 | D |
| PM-085 | + macos_native signing with Touch ID | verified, UP | - | signature | write response | VerificationGuard | FR-003-AC-14 | A (MQ-6; functional counterpart PM-082, PM-120) |
| PM-086 | + signing.retry after a failed or unknown attempt | not_started, new operation id | - | record | sign | RetryGuard | FR-004-AC-21 | U |
| PM-087 | - retry when expired, signed, unclaimed or from another stage | unchanged | policy/request, artifact/session or interrupted/session | unchanged | archive | RetryGuard | FR-004-AC-21 | U |
| PM-088 | - resume, reconcile or restart after failure | unchanged stage, no child | - | record | explicit retry | RetryGuard | FR-004-AC-2, FR-004-AC-21 | U |
| PM-089 | - orphaned child of an earlier attempt writes after a retry | current attempt unaffected | - | file under the earlier operation id | - | per-attempt paths | FR-004-AC-21, FR-004-AC-8 | U |
| PM-090 | - stale ticket completes after a retry | unchanged | interrupted/session | unchanged | - | operation id | FR-011-AC-2 | U |
| PM-091 | - reconcile of an attempt whose child did start never returns it to not_started | unchanged | - | record | reconcile, retry | NotSpawnedGuard | FR-004-AC-16 | U |
| PM-200 | + dual signing: signing.begin and step_verified for the companion, begin and signature_verified for the primary | partially_signed, then verified | - | two signatures, record | write response | BeginGuard, StepVerifiedGuard, VerificationGuard | FR-015-AC-8, FR-015-AC-10 | D |
| PM-201 | - request whose signers differ from the enrollment: missing companion, other order, type or fingerprint | no session | identity/identity | nothing | new request | request_signers_match_enrollment | FR-015-AC-7, FR-004-AC-13 | U |
| PM-202 | - partial dual signing: process dies after the companion signature verified | partially_signed | - | companion signature, record | sign the primary step, or archive | - | FR-004-AC-24 | D |
| PM-203 | - partial dual signing: response or evidence asked for in partially_signed | unchanged | interrupted/session | no output | sign the next step | verified | FR-015-AC-10, FR-008-AC-2 | D |
| PM-204 | - window closes while partially_signed, then begin of the primary step | partially_signed | policy/request | unchanged | archive; new request | signing.BeginGuard | FR-004-AC-15 | D |
| PM-205 | - primary step fails without a signature; signing.retry | partially_signed, new operation id, companion kept | - | record | sign | LaterRetryGuard | FR-004-AC-21 | D |
| PM-206 | - companion step: wrong file passphrase | observed_failure, step 1 | attempt_failed/identity | record | retry | failure classes | FR-012-AC-6 | D |
| PM-207 | - a step's signature made by the other enrolled key, or with another observed key type | observed_failure | identity/identity | signature kept | archive; new request | StepVerifiedGuard, VerificationGuard | FR-015-AC-9 | D |
| PM-208 | - earlier step's signature changed or removed before the next step | unchanged | artifact/session | unchanged | archive | signing.BeginGuard | FR-004-AC-8 | D |
| PM-209 | - signing.child_not_spawned at the primary step | partially_signed, new operation id | unavailable/tool | unchanged | sign again | LaterNotSpawnedGuard | FR-004-AC-16 | D |

### Reconcile, report, response, evidence, archive, status

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-100 | + reconcile finds a late signature | verified | - | record | write response | VerificationGuard | FR-004-AC-3 | U |
| PM-245 | - reconcile or a work-ticket completion finds the last signature after the window closed | observed_success, unknown_interaction or unchanged | policy/request | signature kept | archive; new request | VerificationGuard | FR-004-AC-26 | U |
| PM-101 | + reconcile of verified or published | unchanged, observation returned | - | no change | - | read view | FR-004-AC-9, FR-013-AC-6 | U |
| PM-102 | - reconcile after a tool or policy change | verified stays verified | identity/policy in the observation | no change | restore policy | read view | FR-004-AC-19, FR-004-AC-9 | U |
| PM-103 | + report after an attempt | unchanged stage | - | record | - | begun attempt | FR-004-AC-5, FR-004-AC-20 | U |
| PM-104 | - report before any attempt, or an unknown word | unchanged | invalid/request | unchanged | - | begun attempt | FR-004-AC-20 | U |
| PM-105 | + response written again | unchanged | - | new output file | - | verified | FR-006-AC-8 | U |
| PM-106 | - response or evidence for an unverified or enrollment session | unchanged | interrupted/session | no output | reconcile | verified | FR-008-AC-2 | U |
| PM-107 | + evidence export | unchanged | - | new output file | - | allowlist | FR-008-AC-1 | U |
| PM-108 | - disk full, unwritable output or a target that appeared after the check, during response or export | unchanged | storage/output | no partial output | another path | output check | FR-006-AC-9 | F |
| PM-248 | - sign with an output path that cannot be created fresh | no session, no signature | invalid/output | nothing | another path | output check | FR-006-AC-9 | U |
| PM-109 | + archive a finished or stuck session | archived | - | moved intact, claim kept | - | offered | FR-004-AC-22 | U |
| PM-116 | + archive an enrollment stuck in publishing | archived; policy incomplete | - | moved intact, policy untouched | manual reset of the directory | offered | FR-004-AC-22 | U |
| PM-247 | - archive of a published enrollment whose policy signs with keys inside the session | published | policy/policy | unchanged | reset the policy directory first | offered | FR-004-AC-22 | U |
| PM-110 | - archive during an attempt or while locked | unchanged | locked/session or interrupted/session | unchanged | reconcile first | offered | FR-004-AC-22 | U |
| PM-111 | - crash during archive | live or archived, never both | storage/session | whole | repeat | atomic move | FR-004-AC-17, FR-004-AC-22 | F |
| PM-246 | - a process that opened the session before its archive locks it afterwards | archived, unchanged | interrupted/session | unchanged | list again | session lock | FR-004-AC-22 | F |
| PM-112 | + status and list | unchanged | - | no change | - | read view | FR-006-AC-6 | U |
| PM-113 | - corrupt, missing, oversized or symlinked record | listed as its own entry | artifact/session | unchanged | archive | strict open | FR-004-AC-6, FR-006-AC-6 | U |
| PM-114 | - observed artifact removed or changed | unchanged | artifact/session | unchanged | archive | artifact digests | FR-004-AC-8, FR-004-AC-11 | U |
| PM-115 | - undeclared kind, stage and event combination | unchanged | interrupted/session | unchanged | offered operation | transition table | FR-004-AC-7 | U |
| PM-117 | + offered operations and next action for each saved session | unchanged | - | no change | - | offered | FR-012-AC-1, FR-012-AC-3 | U |

### Verification, acceptance and replay

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-120 | + acceptance.admit, open_set, observe_signature, grade, accept; nonce.consume | accepted, consumed | - | nonce, high-water | - | AdmitGuard, SetShapeGuard, NextRoleGuard, GradeGuard, acceptance.ConsumeGuard | FR-002-AC-2, FR-017-AC-1 | U |
| PM-121 | - acceptance.refuse: wrong audience, not yet valid, expired, missing nonce | refused | policy/request | no change | new request | AdmitGuard | FR-002-AC-1 | U |
| PM-122 | - hostile response: oversize, unknown field, non-ASCII signature | refused | invalid/request | no change | resend | AdmitGuard | FR-006-AC-5 | U |
| PM-123 | - key type the tool cannot handle | refused | unavailable/tool | no change | capable tool | SetShapeGuard | FR-003-AC-12 | U |
| PM-124 | - bad signature, wrong namespace, tool-imitating signature text | accepted false | signature/request | no change | resend | grade invalid_signature | FR-003-AC-1, FR-003-AC-12 | U |
| PM-125 | - tool missing, hangs or floods during verification | refused | timeout/tool or unavailable/tool | no change | verify again | NextRoleGuard | FR-003-AC-5 | U |
| PM-126 | - signer not enrolled, wrong fingerprint or principal | accepted false | identity/policy | no change | correct policy | grade untrusted | FR-003-AC-2 | U |
| PM-127 | - receiver policy absent, damaged or not private | refused | policy/policy | no change | repair | SetShapeGuard | FR-005-AC-3 | U |
| PM-128 | - missing or unknown UP or UV for the enrolled mode, whatever the request claims | refused | presence/device | no change | new signature | grade presence_missing | FR-003-AC-14 | U |
| PM-129 | - silent signature from an emulated authenticator under a touch enrollment | refused | presence/device | no change | - | grade presence_missing | FR-003-AC-14 | D |
| PM-130 | - window closes between admission and consume | refused | policy/request | no change | new request | acceptance.ConsumeGuard | FR-002-AC-5 | U |
| PM-131 | - replay, or a concurrent second acceptance | refused | replay/replay | unchanged | new request | nonce.ConsumeGuard | FR-002-AC-2 | U |
| PM-132 | - receiver clock behind high-water, or store full | refused | policy/replay or oversized/replay | unchanged | correct clock; wait | nonce.ConsumeGuard | FR-002-AC-4 | U |
| PM-133 | + nonce.prune after expiry | pruned | - | store | - | PruneGuard | FR-002-AC-4 | U |
| PM-134 | - prune of a live entry or with a clock behind | unchanged | policy/replay | unchanged | - | PruneGuard | FR-002-AC-4 | U |
| PM-135 | - replay store corrupt, unknown version or unwritable | refused, not accepted | storage/replay | unchanged | manual repair | strict store | FR-002-AC-4 | F |
| PM-136 | - crash before and after the nonce commit | unseen or consumed | - | whole store | verify again; replay refused | atomic commit | FR-002-AC-4 | F |
| PM-137 | + verification with a build that has no FIDO provider or an undetermined capability | accepted | - | nonce | - | TypeRecognition | FR-003-AC-13 | U |

### Signature sets, verifier policy and grading

Grading vectors GV and policy vectors PV are listed in the [golden vectors](golden-vectors.md).

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-210 | + dual set with both signatures valid and UP (GV-05) | accepted | - | nonce, high-water | - | GradeGuard, acceptance.ConsumeGuard | FR-017-AC-9 | D |
| PM-211 | - partial dual set: companion signature only, or primary only (GV-07) | accepted false, incomplete | signature/request | no change | complete signing; new request | grade incomplete | FR-017-AC-9 | U (grading function); D (ML-DSA signatures through OpenSSH) |
| PM-212 | - one bad signature in a dual set, companion or primary (GV-08, GV-09, GV-23) | accepted false, invalid_signature | signature/request | no change | new request | grade invalid_signature | FR-017-AC-9, FR-017-AC-4 | D |
| PM-213 | - below-policy keys: below the minimum tier, outside the accepted list or missing post-quantum (GV-02, GV-03, GV-14, GV-16) | accepted false, below_policy, weak_algorithm or post_quantum_missing | algorithm/policy | no change | enroll a stronger key or a companion | grade | FR-016-AC-6 | U; D (GV-14 ML-DSA companion through OpenSSH) |
| PM-214 | - observed key type differs from the enrolled type (GV-11, GV-12) | accepted false, key_type_mismatch | identity/identity | no change | correct enrollment | grade key_type_mismatch | FR-017-AC-3, FR-015-AC-9 | U; D (GV-12 ML-DSA signature through OpenSSH) |
| PM-215 | + re-evaluation of an accepted Response, including after the window closed and under a stricter rule (GV-19, GV-20) | graded, accepted false | - | no change, replay store untouched | - | reevaluate path | FR-017-AC-6, FR-017-AC-7 | U |
| PM-216 | + grading before and at a cut-over: before it only require_post_quantum is deferred and every other configured rule applies (GV-17, GV-18, GV-26) | graded; policy.post_quantum_deferred and grade_after_cut_over before it | - | no change | - | rule in force | FR-016-AC-7, FR-016-AC-8 | U |
| PM-217 | - Response with an unenrolled or repeated role (GV-24) | refused | invalid/request | no change | resend | SetShapeGuard | FR-017-AC-2 | U |
| PM-218 | - invalid verifier policy (PV-01 to PV-09) | refused before verification | invalid/policy | no change | correct the policy | AdmitGuard | FR-016-AC-2 | U |
| PM-219 | + verifier policy from flag, environment, config or built-in default; a Request, Response or enrollment cannot select it | graded under the selected rule | - | no change | - | policy selection | FR-016-AC-3, FR-016-AC-4 | U |
| PM-220 | - an enrolled role's key type the tool does not recognize | refused | unavailable/tool | no change | capable tool | SetShapeGuard | FR-017-AC-8 | U |
| PM-221 | + purpose rule replaces the default rule (GV-21, GV-22) | graded | - | no change | - | rule in force | FR-016-AC-5 | U |
| PM-222 | + tier of each key type and certificate form; pure grading with default features off | - | - | nothing | - | tier function | FR-016-AC-1, FR-016-AC-9, FR-010-AC-5 | U |
| PM-224 | - Response with both roles in the wrong order, the primary entry first (GV-25) | refused | invalid/request | no change | resend | SetShapeGuard | FR-017-AC-2 | U |
| PM-225 | + verdict and evidence export record the applied policy source, digest, rule and evaluation instant; `SIGNET_VERIFIER_POLICY` names a file, and a missing or invalid selected file refuses without falling back | graded | invalid/policy for a bad file | no change | correct the policy file | policy selection | FR-016-AC-3, FR-016-AC-10, FR-008-AC-1 | U |
| PM-226 | - enrollment of mldsa87_p384 for any role, or of ecdsa384_sk with a released OpenSSH | refused | invalid/request; unavailable/tool | no change | another key type | admission table; capability | FR-015-AC-1, FR-015-AC-4 | U |

### Trust hand-over

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-180 | + trust export from a signer policy | unchanged | - | public file | send it | strict export | FR-014-AC-1 | U |
| PM-181 | - export from an absent, incomplete, damaged or verifier policy, or to an unusable path | unchanged | policy/policy or invalid/output | no output | select a signer policy or path | offered_home | FR-014-AC-1, FR-006-AC-9 | U |
| PM-182 | + trust preview, then import with confirmation; policy.write_first_file, write_trust_record | verifier; preview alone leaves absent | - | verifier pair; preview writes nothing | verify responses | WriteGuard, TrustGuard | FR-014-AC-2, FR-014-AC-5 | U |
| PM-183 | - expected fingerprint, mode or declared class, or the tool's reading of a key, differs | absent | identity/identity | nothing | obtain the right file or fingerprint | TrustGuard | FR-014-AC-2 | U |
| PM-184 | - unknown field, a line that is not canonical or names another principal, or an oversize file | absent | invalid/request; oversized/request | nothing | obtain a valid file | strict decoder | FR-014-AC-2, FR-015-AC-6 | U |
| PM-185 | - crash or disk full between the two files | incomplete | storage/policy | first file | repeat the import | TrustGuard | FR-014-AC-4 | F |
| PM-186 | - existing content differs | damaged or unchanged | artifact/policy | unchanged | fresh directory | TrustGuard | FR-014-AC-4 | U |
| PM-187 | - signing, enrollment or publication with a verifier policy | unchanged | policy/policy | unchanged | select a signer policy | offered_home | FR-014-AC-3 | U |
| PM-188 | + trust import of a dual public enrollment with an expectation for each key | verifier | - | verifier pair | verify responses | TrustGuard | FR-014-AC-2, FR-015-AC-6 | D |
| PM-249 | - the file changed between the preview and the confirmation | unchanged | identity/identity | nothing | preview it again | previewed digest | FR-014-AC-5 | U |
| PM-250 | - the directory holds an entry an import does not leave | unchanged | artifact/policy | unchanged | new or empty directory | TrustGuard | FR-014-AC-2 | U |
| PM-189 | - expectation missing for a key, an extra expectation, or a never-sole primary without a companion | absent | identity/identity or invalid/request | nothing | obtain the right file or fingerprints | TrustGuard | FR-014-AC-2, FR-015-AC-2 | U |
| PM-223 | - Request or Response of a version other than 2 | refused | invalid/request | unchanged | new request | strict decoder | FR-003-AC-9, FR-015-AC-1 | U |
| PM-240 | - enrollment, public enrollment or shared metadata in a policy directory of a version other than 2 | refused | policy/policy | unchanged | reset by hand | strict decoder | FR-003-AC-9, FR-005-AC-3 | U |
| PM-241 | - legacy session reader receives a record of a version other than 2 | refused | invalid/session | unchanged | inspect the saved profile | strict legacy decoder | FR-003-AC-9, FR-004-AC-27 | U |

### Terminal view and command line

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-150 | + terminal.select_action, need_input, submit, ask_confirmation, finish | dashboard | - | per operation | - | OfferGuard, SubmitGuard | FR-007-AC-1 | U |
| PM-151 | - action not offered by the core; empty field | unchanged view | core code | unchanged | choose another | OfferGuard, SubmitGuard | FR-007-AC-10 | U |
| PM-162 | + home-level actions offered for each policy state | dashboard | - | unchanged | - | offered_home | FR-012-AC-1 | U |
| PM-152 | + terminal.confirm, hand_off, restore | choosing or working | - | per operation | - | ConfirmGuard, HandOffGuard, RestoreGuard | FR-007-AC-3 | U |
| PM-153 | - declined confirmation; session changed since it was listed | dashboard | interrupted/session | unchanged | list again | ConfirmGuard | FR-012-AC-2 | U |
| PM-154 | - handoff without confirmation, without a terminal, or failing before spawn | dashboard; terminal.fail | terminal/terminal | unchanged | - | HandOffGuard, ChildGoneGuard | FR-007-AC-3 | U |
| PM-155 | - failure or restore while the child is not yet reaped | handed_off until reaped | - | record | - | RestoreGuard, ChildGoneGuard | FR-007-AC-3 | U |
| PM-156 | + terminal.back and quit from each reading state | dashboard or exited | - | unchanged | - | - | FR-007-AC-7, FR-007-AC-13 | U |
| PM-157 | - Ctrl-C while working; terminal.deferred_quit | exits after the operation | - | completed save | relaunch | DeferredQuitGuard | FR-007-AC-13 | U |
| PM-158 | - operation not yet returned or no interrupt held | working | - | unchanged | - | DeferredQuitGuard | FR-007-AC-13 | U |
| PM-159 | + every goal from the view: create and import request, sign, write response, retry, archive, trust export and import | per operation | - | per operation | - | - | FR-007-AC-11, FR-013-AC-4 | U |
| PM-160 | - same bad input in view and command line | unchanged | identical codes | unchanged | - | core admission | FR-012-AC-2 | U |
| PM-161 | - malformed flags, config or environment | no effect | invalid/request | nothing | correct | strict config | FR-006-AC-3 | U |

### macOS helper and software agent route

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-170 | + helper.prepare, cancel, release | prepared, cancelled, vacant | - | nothing | - | PrepareGuard, GenerationGuard | FR-009-AC-1, FR-009-AC-4 | U |
| PM-171 | - bad request, null buffer, or input above the bound | vacant | invalid/request or oversized/request | nothing | prepare again | PrepareGuard | FR-009-AC-2, FR-009-AC-3 | U |
| PM-242 | - expected fingerprint is not that of the Request's primary signer | vacant | identity/identity | nothing | prepare again | PrepareGuard | FR-009-AC-2 | U |
| PM-243 | - second preparation while one operation is admitted | unchanged | locked/request | nothing | cancel or release | PrepareGuard | FR-009-AC-4 | U |
| PM-172 | - stale generation; sign refused | unchanged | unqualified/provider or cancelled/request | nothing | - | GenerationGuard | FR-009-AC-4, FR-009-AC-5 | U |
| PM-173 | + agent.listen, request_signature, grant, reply, teardown | closed, verified | - | signature | - | ListenGuard, RequestGuard, GrantGuard | FR-011-AC-6 | U |
| PM-174 | - preflight fails or cancelled before listening | closed, not_started | cancelled/request | unchanged | run again | ListenGuard | FR-011-AC-1, FR-011-AC-5 | U |
| PM-175 | - hostile, oversized, truncated or second request | closed, no grant | invalid/request | unchanged | run again | RequestGuard | FR-011-AC-3, FR-011-AC-4 | U |
| PM-176 | - cancel or deadline after begin | unknown_interaction | cancelled/request or timeout/tool | record | reconcile, retry | GrantGuard | FR-011-AC-5 | U |

### Approval routing

`inbox` and `outbox` name the machines of the [inbox entry](../objects/signet-inbox-machine.md) and the [outbox request](../objects/signet-outbox-machine.md).

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-320 | + approval request creates one request | waiting | - | outbox record | wait | - | FR-028-AC-1 | U |
| PM-321 | - no usable approver, long lifetime or 4 waiting | none | invalid/request, policy/policy or oversized/request | nothing | name an approver, or wait | - | FR-028-AC-5, FR-028-AC-7 | U |
| PM-322 | + outbox.store | answered | - | outbox record | wait verifies | StoreGuard | FR-027-AC-2 | U |
| PM-323 | - answer for another, closed or altered request | unchanged | - | nothing | none | StoreGuard | FR-028-AC-3 | U |
| PM-324 | - outbox.refuse | waiting | - | outbox record names the refusal | wait for another answer | RefuseGuard | FR-028-AC-3 | U |
| PM-325 | + outbox.accept of an approval | approved | - | nonce, then outbox record | none | AcceptGuard | FR-028-AC-1, FR-028-AC-4 | U |
| PM-326 | + outbox.accept of a denial | denied | - | nonce, then outbox record | none | AcceptGuard | FR-028-AC-1, FR-029-AC-3 | U |
| PM-327 | - death between the nonce and the record; outbox.find_consumed | consumed | replay/replay | outbox record | ask again | ConsumedGuard | FR-028-AC-4 | F |
| PM-328 | - tool, policy, storage, lock or clock failure while verifying | answered | the failure's own | unchanged | approval wait | - | FR-028-AC-6 | F |
| PM-329 | - outbox.expire | expired | - | outbox record | ask again | ExpireGuard | FR-029-AC-5 | U |
| PM-330 | - outbox.withdraw on an interrupt | withdrawn | - | outbox record | ask again | - | FR-028-AC-8 | U |
| PM-331 | - link command absent, failing, hanging, flooding or undecodable | unchanged | unavailable, timeout or oversized/tool; invalid/request | nothing | next poll | - | FR-027-AC-3 | U |
| PM-332 | - request refused at admission | none | - | nothing | the requester corrects it, or the limit passes | - | FR-027-AC-4, FR-027-AC-5 | U |
| PM-333 | + inbox.choose | signing | - | session and claim | sign | OfferGuard | FR-027-AC-9 | U |
| PM-334 | - inbox.unlist | withdrawn | - | entry | the source lists it again | UnlistedGuard | FR-027-AC-8 | U |
| PM-335 | + inbox.list_again | undecided | - | entry | choose | OfferGuard | FR-027-AC-8 | U |
| PM-336 | + inbox.sign | signed | - | verified session | deliver | SignedGuard | FR-027-AC-2 | U |
| PM-337 | + inbox.deliver | delivered | - | entry | none | DeliveredGuard | FR-027-AC-7 | U |
| PM-338 | - inbox.dismiss | dismissed | - | entry | none | - | FR-029-AC-5 | U |
| PM-339 | - inbox.expire | expired | - | nothing | none | ExpiredGuard | FR-029-AC-5 | U |
| PM-340 | - second choice after a session exists | unchanged | interrupted/session | nothing | finish or dismiss | OfferGuard | FR-027-AC-9 | U |
| PM-341 | + approve and deny with a security key over real ssh | delivered | - | both homes | none | - | FR-027-AC-2, FR-027-AC-10 | D |

### Platform diagnostics, signing and qualification model

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Env |
|---|---|---|---|---|---|---|---|---|
| PM-251 | + setup with account verifier or fingerprint reader | OS observation only | - | nothing | inspect tool support | - | FR-018-AC-1, FR-018-AC-16 | U |
| PM-252 | - missing service, malformed reply or unknown OS result | inconclusive | - | nothing | refresh | - | FR-018-AC-16 | U |
| PM-253 | + OpenSSH declaration with companion and verified UP and UV | verified | - | both signatures | export | VerificationGuard | FR-018-AC-15 | D |
| PM-254 | - OpenSSH declaration missing UP or UV | observed_failure | presence/device | retain signatures | inspect | VerificationGuard | FR-018-AC-15 | D |
| PM-255 | - private host storage unavailable | no session | unqualified/session | nothing | use a supported host | - | FR-018-AC-19 | U |
| PM-256 | + helper beside selected Windows tool | inspected | - | nothing | check usage | - | FR-018-AC-18 | U |
| PM-257 | - unrelated helper outside the selected flat installation | undetermined | - | nothing | select complete build | - | FR-018-AC-18 | U |
| PM-258 | + platform.dispatch | pending | - | model only | await reply | DispatchGuard | FR-018-AC-17 | U |
| PM-259 | + platform.receive | checking | - | model only | verify | ReplyGuard | FR-018-AC-17 | U |
| PM-260 | + platform.complete | closed | - | model only | none | CompleteGuard | FR-018-AC-17 | U |
| PM-261 | - platform.refuse | closed | - | model only | none | RefusalGuard | FR-018-AC-17 | U |
| PM-262 | - platform.reject | closed | - | model only | none | RejectionGuard | FR-018-AC-17 | U |
| PM-263 | - platform.abandon from preparing, pending or checking | closed | - | model only | none | - | FR-018-AC-17 | U |
| PM-264 | - forbidden event, stale reply or failed guard | unchanged | - | model only | no effect | all | FR-018-AC-17 | U |
| PM-265 | + fresh local match on the claimed reader | released | - | model only | one broker grant | authenticated active account | FR-018-AC-8 | U |
| PM-266 | - foreign, stale or cancelled scan | released | - | model only | no grant | scan binding | FR-018-AC-8 | U |
| PM-267 | + valid signed single-use command | consumed | - | model only | one signature | exact key, operation, nonce, digest and deadline | FR-018-AC-9 | U |
| PM-268 | - expired, replayed, substituted or absent grant | refused | - | model only | no signature | broker signature | FR-018-AC-9 | U |
| PM-269 | + verified platform assertion | checked | - | model only | candidate for common checks | credential and request binding | FR-018-AC-10 | U |
| PM-270 | - wrong assertion context, bad signature or missing flags | refused | - | model only | no candidate | assertion checks | FR-018-AC-10 | U |
| PM-271 | + Linux platform enrollment and dual signing with simulated P-256 credential | verified | - | companion and plain ECDSA | export, trust and verify offline | VerificationGuard | FR-018-AC-7, FR-018-AC-12, FR-018-AC-13 | D |
| PM-272 | + Windows platform enrollment and dual signing with simulated WebAuthn credential | verified | - | companion and assertion | export, trust and verify offline | VerificationGuard | FR-018-AC-7, FR-018-AC-10, FR-018-AC-13 | D |
| PM-273 | - invalid Linux broker frame or mismatched request | refused | no credential use | unchanged | submit a valid request | exact request, principal, key and window | FR-018-AC-8, FR-018-AC-9 | D |
| PM-274 | - malformed or substituted Windows assertion | refused | signature/provider | no verified response | inspect evidence | exact challenge, origin, flags and signature | FR-018-AC-10 | U |

## Attested qualification

Run by a person on real hardware only to attest a qualification, and recorded as NFR-002-AC-4 states. It covers what a container cannot: Apple's OpenSSH and `ssh-keychain.dylib`, a macOS terminal and its permission prompts, the Secure Enclave and Touch ID, and real authenticator firmware and HID behaviour. Nothing here gates development, tests or merge.

| ID | Check | Expected |
|---|---|---|
| MQ-1 | `setup` and `sign` with Apple's `/usr/bin/ssh-keygen` and a security-key identity | security-key routes show no FIDO provider; signing refuses before any PIN or touch prompt |
| MQ-2 | Touch signing on macOS with a build that has a built-in provider and a real authenticator | prompts appear in order through the stderr relay; verification accepts with UP |
| MQ-3 | User-verification signing on the same host | PIN then touch; accepted with UP and UV |
| MQ-4 | Ctrl-C at a real PIN prompt, then retry | terminal restored; the same request signs after an explicit retry |
| MQ-5 | Import a Secure Enclave identity | accepted only for `sk-ecdsa-sha2-nistp256@openssh.com` |
| MQ-6 | Sign with it using Touch ID, then decline once | UP observed and accepted; the declined attempt is reported with its failure class and can be retried |
| MQ-7 | Let a touch go unanswered, then remove the authenticator during another attempt | each attempt ends, is reported with its failure class and can be retried |
| MQ-8 | Dual signing on macOS with a build that has a built-in provider: companion passphrase, then YubiKey touch | two prompts in order; the receiver grades approved with tier post_quantum_dual |
| MQ-9 | Dual Secure Enclave enrollment and signing: companion generated, native identity imported, then Touch ID | the native route is shown as classical_256 with a companion; approved with tier post_quantum_dual |
| MQ-10 | Integrated registration with the qualified signed macOS package and a dedicated security key, including PIN, touch, cancellation, process loss and resume | typed prompts stay in place, only verified sealed roles advance, process cessation precedes recovery and exact publication precedes signing |
