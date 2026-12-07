---
type: index
title: Signet path matrix
---
# Signet path matrix

## Contents

Every success and failure path of every operation and machine transition. It restates no requirement: the Criterion column names the normative text and the machines own the guards. FR-013-AC-8 checks it: an operation with no success row, a transition with no row, a guard that can refuse with no refusal row, or a named test that does not exist is a gap.

Columns: **Path** starts with `+` for success and `-` for a refusal or failure, and names the transition as `machine.trigger`. **After** is the saved state. **Error** is `code/layer`. **Disk** is what the path leaves. **Test** is marked `E` existing and sufficient, `X` existing and to be extended, `N` to be written. **Env** is `U` unit or integration test with the real software OpenSSH or a fake tool, `F` fault injection in a test build, `D` container with the fake authenticator driver, `A` attested qualification only: a person on real hardware.

`U`, `F` and `D` rows are functional coverage under NFR-002: automated, with no person and no way to reach a real device. `A` rows are attested qualification. They are not functional coverage, an automated pass never fills them, and no development or test step waits for them.

The `D` harness is pending: it is being prototyped separately and is not designed here. Until it exists, every `D` row is untested.

### Capability and setup

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-001 | + setup report; capability.observe_key_type software | available | - | nothing | - | SoftwareTypeRecognized | FR-005-AC-1, AC-6 | key_type_support_agrees_with_each_local_tool E | U |
| PM-002 | + capability.observe_key_type security key | recognized | - | nothing | - | SecurityKeyTypeRecognized | FR-005-AC-6 | capability_layers_compose_from_fake_tool_answers N | U |
| PM-003 | - tool refuses the type | unsupported | unavailable/tool | nothing | select another build | TypeRefused | FR-005-AC-6, AC-10 | probe_support_needs_positive_evidence_from_the_tool E | U |
| PM-004 | - tool answers neither way, hangs or floods | undetermined | unavailable/tool | nothing | select another build | TypeUnanswered | FR-005-AC-6, FR-003-AC-5 | capability_layers_compose_from_fake_tool_answers N | U |
| PM-005 | + capability.observe_provider internal, helper loads | available | - | nothing | - | ProviderBuiltIn | FR-005-AC-9 | capability_layers_compose_from_fake_tool_answers N | U |
| PM-006 | - provider is external only (Apple build) | no_fido_provider | unavailable/provider | nothing | select a build with a built-in provider | ProviderExternalOnly | FR-005-AC-9, AC-10 | capability_layers_compose_from_fake_tool_answers N | U |
| PM-007 | - helper found but fails to load | no_fido_provider | unavailable/provider | nothing | repair the installation | HelperBroken | FR-005-AC-9 | a_helper_that_cannot_load_is_not_available N | U |
| PM-008 | - no sibling ssh, or unexpected answer | undetermined | unavailable/tool | nothing | select a complete installation | ProviderUnanswered | FR-005-AC-9 | no_sibling_ssh_is_undetermined_without_a_substitute N | U |
| PM-009 | + capability.observe_native_library present | available | - | nothing | - | NativeLibraryPresent | FR-005-AC-11 | the_native_library_serves_only_the_native_mode N | U |
| PM-010 | - native library absent or not macOS | no_fido_provider | unqualified/provider | nothing | none on this host | NativeLibraryAbsent | FR-005-AC-11 | the_native_library_serves_only_the_native_mode N | U |
| PM-011 | - hostile ambient provider, helper or agent variables | unchanged answer | - | nothing | - | command builder | FR-005-AC-11 | ambient_provider_helper_and_agent_are_never_inherited N | U |
| PM-012 | + real Linux build with built-in provider and emulated device | available | - | nothing | - | ProviderBuiltIn | FR-005-AC-9 | docker_setup_reports_security_key_routes N | D |
| PM-013 | - Apple ssh-keygen on macOS | no_fido_provider | unavailable/provider | nothing | select another build | ProviderExternalOnly | FR-005-AC-9 | attestation MQ-1; functional counterpart PM-006 | A |

### Enrollment and publication

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-020 | + enrollment.begin software generation | awaiting_human | - | session | - | enrollment.BeginGuard | FR-005-AC-2, AC-7 | file_routed_software_workflow_accepts_once_and_refuses_replay X | U |
| PM-021 | - unsupported or unavailable capability | no session | unavailable/provider | nothing | fix tool | enrollment.BeginGuard | FR-005-AC-7 | generation_and_enrollment_refuse_an_unsupported_type_before_creating_anything X | U |
| PM-022 | - missing principal or route field, hostile text | no session | invalid/request | nothing | correct input | enrollment.BeginGuard | FR-005-AC-13 | enrollment_preflight_refuses_without_a_session N | U |
| PM-023 | - no terminal, or batch with a hardware mode | no session | terminal/terminal | nothing | use a terminal | enrollment.BeginGuard | FR-005-AC-13, NFR-001-AC-2 | enrollment_preflight_refuses_without_a_session N | U |
| PM-024 | - policy already configured or damaged | no session | policy/policy | nothing | fresh directory | enrollment.BeginGuard | FR-005-AC-13 | enrollment_preflight_refuses_without_a_session N | U |
| PM-025 | - tool replaced between preparation and commit | not_started | unavailable/tool | session | run again | enrollment.BeginGuard | FR-013-AC-2 | a_fact_changed_after_preparation_refuses_at_commit N | U |
| PM-026 | - spawn failure; enrollment.child_not_spawned | not_started, new operation id | unavailable/tool | session, no key | run again | NotSpawnedGuard | FR-004-AC-16 | a_spawn_failure_returns_to_not_started_with_a_new_operation_id N | U |
| PM-027 | + enrollment.child_success | observed_success | - | session, key | reconcile | - | FR-004-AC-1 | transition_table_refuses_every_undeclared_kind_state_event_combination X | U |
| PM-028 | - enrollment.child_failure, passphrase refused | observed_failure | attempt_failed/tool | session | reconcile or archive | - | FR-012-AC-6 | a_failed_generation_is_reconciled_or_archived_never_retried N | U |
| PM-029 | - enrollment.interrupted by Ctrl-C at the prompt | unknown_interaction | cancelled/terminal | session | reconcile or archive | - | FR-006-AC-7 | interrupt_reaches_the_child_and_the_parent_records_it N | U |
| PM-030 | - enroll with touch, user declines or times out | observed_failure | attempt_failed/tool | session | reconcile or archive | - | FR-012-AC-6 | docker_enrollment_declined_touch N | D |
| PM-031 | - enroll with no device | observed_failure | attempt_failed/device | session | plug in, enroll again | - | FR-012-AC-6 | docker_enrollment_without_a_device N | D |
| PM-032 | + enroll touch, user verification, no-touch | ready_to_publish | - | session, handle | publish | enrollment.BeginGuard | FR-005-AC-2 | docker_enrollment_each_hardware_mode N | D |
| PM-033 | + enrollment.identity_observed after interruption | ready_to_publish | - | session, key | publish | IdentityGuard | FR-004-AC-2 | interrupted_create_never_retries_with_or_without_artifacts E | U |
| PM-034 | - key present but changed, unreadable or symlinked | unchanged | identity/identity | unchanged | archive | IdentityGuard | FR-004-AC-3, AC-6 | artifact_identity_and_version_mismatches_refuse E | U |
| PM-035 | - enrollment.identity_absent after an attempt | unknown_interaction | interrupted/session | session | archive | - | FR-004-AC-9 | interrupted_create_never_retries_with_or_without_artifacts E | U |
| PM-036 | + enrollment.identity_imported exact native key | ready_to_publish | - | session | publish | ImportGuard | FR-005-AC-14 | native_import_records_one_save N | U |
| PM-037 | - import of any other key type, symlink or fingerprint mismatch | no session | identity/identity | nothing | select the exact identity | ImportGuard | FR-005-AC-15 | native_import_refuses_every_other_key_type N | U |
| PM-038 | + enrollment.begin_publish and policy.write_first_file, write_second_file, enrollment.publish_complete | published, policy configured | - | policy pair | - | PublishGuard, WriteGuard, BindGuard, PublishedGuard | FR-004-AC-10, FR-005-AC-5 | file_routed_software_workflow_accepts_once_and_refuses_replay X | U |
| PM-039 | - destination filled after generation, or by a concurrent enrollment | ready_to_publish | policy/policy | key kept | publish elsewhere | PublishGuard | FR-013-AC-2 | a_fact_changed_after_preparation_refuses_at_commit N | U |
| PM-040 | - tool drift at publication | unchanged | unavailable/tool | unchanged | select the original tool | PublishGuard | FR-004-AC-19 | direct_publication_refuses_tool_path_or_version_drift_before_mutation E | U |
| PM-041 | - policy directory not private or a symlink | unchanged | artifact/policy | unchanged | fix permissions | WriteGuard | NFR-001-AC-1 | publication_refuses_a_non_private_destination N | U |
| PM-042 | - crash or write failure between the two files; enrollment.publish_incomplete | publishing, policy incomplete | storage/policy | first file | publish continuation | BindGuard | FR-004-AC-10 | interrupted_publication_reconciles_exact_intent_without_implicit_writes E | F |
| PM-043 | - second file differs from the intent | publishing, policy damaged | artifact/policy | both files | manual reset of the directory | BindGuard, PublishedGuard | FR-004-AC-10 | interrupted_publication_reconciles_exact_intent_without_implicit_writes X | U |
| PM-044 | - policy.observe_damage: edited, truncated or missing file later | policy damaged | artifact/policy | unchanged | manual reset | BindGuard | FR-005-AC-3 | advisory_policy_refuses_partial_malformed_and_mixed_publication_pairs_without_writes E | U |
| PM-045 | - disk full while writing a policy file | publishing | storage/policy | no partial file | free space, continue | WriteGuard | FR-004-AC-17 | every_injected_io_failure_names_its_layer N | F |

### Request creation

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-050 | + create or import a request | not_started | - | claim, session | sign | claim | FR-004-AC-12 | file_routed_software_workflow_accepts_once_and_refuses_replay X | U |
| PM-051 | - unknown or duplicate fields, control text, oversize, changed binding | no session | invalid/request | nothing | new request | strict decoder | FR-001-AC-1, AC-5 | mutation_duplicate_unknown_fields_and_unsafe_display_data_refuse E | U |
| PM-052 | - window closed at creation | no session | policy/request | nothing | new request | window | FR-004-AC-15 | a_closed_window_refuses_create_begin_and_retry N | U |
| PM-053 | - capability unavailable | no session | unavailable/provider | nothing | fix tool | capability | FR-004-AC-13 | an_unavailable_signer_creates_no_claim N | U |
| PM-054 | - same request already claimed, including by a concurrent process | no new session | interrupted/session | unchanged | use or retry that session | claim | FR-004-AC-2, AC-12 | duplicate_file_requests_cannot_create_a_second_signing_operation E | U |
| PM-055 | - crash after the claim, before the session | claim naming no session | - | claim | repeat; claim replaced | claim reclaim | FR-004-AC-17 | a_claim_naming_no_session_is_replaced N | F |
| PM-056 | - claim names an archived session | no new session | interrupted/session | unchanged | new request | claim reclaim | FR-004-AC-12, AC-22 | an_archived_session_keeps_its_claim N | U |
| PM-057 | - crash or disk full at each session write | no session or complete session | storage/session | whole or nothing | repeat | atomic creation | FR-004-AC-17 | every_crash_point_leaves_an_offered_way_out N | F |
| PM-058 | - output path exists or cannot be created | no session | invalid/output | nothing | another path | output check | FR-006-AC-9 | an_unusable_output_path_refuses_before_any_effect N | U |

### Signing

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-060 | + signing.begin, signing.child_success, signing.signature_verified, software | verified | - | signature, record | write response | signing.BeginGuard, VerificationGuard | FR-004-AC-3, FR-003-AC-1 | interrupted_sign_reconciles_success_without_replay_or_ui_inference X | U |
| PM-061 | - window closed at begin, including closing after preparation | not_started | policy/request | unchanged | new request | signing.BeginGuard | FR-004-AC-15 | a_closed_window_refuses_create_begin_and_retry N | U |
| PM-062 | - claim absent, malformed or another session's | not_started | interrupted/session | unchanged | archive | signing.BeginGuard | FR-004-AC-12 | a_preclaim_orphan_cannot_sign_after_another_session_claims_the_request E | U |
| PM-063 | - identity, request, tool or policy changed | not_started | identity/identity | unchanged | restore or archive | signing.BeginGuard | FR-004-AC-3, AC-8 | common_admission_refuses_existing_signature_drift_and_other_session_selection X | U |
| PM-064 | - capability lost between preparation and commit | not_started | unavailable/provider | unchanged | fix tool | signing.BeginGuard | FR-004-AC-13, FR-013-AC-2 | a_fact_changed_after_preparation_refuses_at_commit N | U |
| PM-065 | - no terminal, batch hardware, zero deadline | not_started | terminal/terminal | unchanged | use a terminal | signing.BeginGuard | FR-004-AC-16 | signing_refusals_needing_no_child_leave_not_started N | U |
| PM-066 | - signature file already present | not_started | artifact/session | unchanged | archive | signing.BeginGuard | FR-004-AC-18 | a_foreign_signature_refuses_and_only_archives N | U |
| PM-067 | - second process holds the session | unchanged | locked/session | unchanged | wait | session lock | FR-004-AC-4 | locks_exclude_parallel_resume_and_nonce_acceptance E | U |
| PM-068 | - begin cannot be saved | not_started | storage/session | unchanged | free space | durable begin | FR-011-AC-1 | failed_save_grants_no_ticket_and_abandoned_ticket_never_replays E | F |
| PM-069 | - signing.child_not_spawned | not_started, new operation id | unavailable/tool | unchanged | sign again | NotSpawnedGuard | FR-004-AC-16 | a_spawn_failure_returns_to_not_started_with_a_new_operation_id N | U |
| PM-070 | - signing.child_failure, provider_missing or provider_unsupported | observed_failure | attempt_failed/provider | record | retry or archive | failure classes | FR-012-AC-6 | each_failure_class_is_read_from_whole_lines_only N | U |
| PM-071 | - device_not_found | observed_failure | attempt_failed/device | record | plug in, retry | failure classes | FR-012-AC-6 | docker_sign_without_a_device N | D |
| PM-072 | - wrong PIN, secret_refused; one device retry spent | observed_failure | attempt_failed/device | record | retry by hand | failure classes | FR-012-AC-6, FR-004-AC-21 | docker_sign_with_wrong_pin N | D |
| PM-073 | - PIN blocked, declined touch, touch timeout, wrong device | observed_failure | attempt_failed/tool | record | retry or archive | failure classes | FR-012-AC-6 | docker_sign_declined_timed_out_and_blocked N | D |
| PM-074 | - hostile stderr imitating a class inside other text | observed_failure | attempt_failed/tool | record | retry or archive | failure classes | FR-012-AC-6 | each_failure_class_is_read_from_whole_lines_only N | U |
| PM-075 | + stderr passes through unchanged and prompts stay usable | unchanged | - | class only | - | relay bound | NFR-001-AC-2 | the_stderr_relay_keeps_bytes_and_retains_only_a_class N | U |
| PM-076 | - signing.interrupted: Ctrl-C at the prompt | unknown_interaction | cancelled/terminal | record | retry or archive | - | FR-006-AC-7, FR-007-AC-3 | terminal_owner_restores_after_real_masked_prompt_success_failure_and_cancel X | U |
| PM-077 | - batch deadline expires | unknown_interaction | timeout/tool | record | retry or archive | deadline | NFR-001-AC-3 | batch_fixture_children_have_deadlines_and_encrypted_keys_never_prompt X | U |
| PM-078 | - parent dies during the child | awaiting_human | - | record, maybe signature | reconcile | - | FR-004-AC-2 | every_crash_point_leaves_an_offered_way_out N | F |
| PM-079 | - completion cannot be saved | awaiting_human | storage/session | prior record | reconcile | atomic save | FR-011-AC-2 | completion_save_failure_reports_storage_and_preserves_original_failure_code E | F |
| PM-080 | - signing.signature_absent on reconcile | unknown_interaction; observed_failure keeps its class | interrupted/session | record | retry or archive | - | FR-004-AC-9 | durable_ticket_unknown_keeps_exit_and_late_artifact_until_explicit_resume X | U |
| PM-081 | - signing.signature_rejected: bad, truncated or foreign-key signature | observed_failure | signature/identity | signature kept | archive; new request | VerificationGuard | FR-003-AC-1, AC-2 | a_rejected_signature_cannot_be_retried N | U |
| PM-082 | - required flag missing or unknown | observed_failure | presence/device | signature kept | archive; new request | VerificationGuard | FR-003-AC-14, FR-013-AC-7 | a_signature_without_the_enrolled_flags_is_neither_verified_nor_accepted N | U |
| PM-083 | + touch and user-verification signing | verified, UP or UP and UV | - | signature | write response | VerificationGuard | FR-003-AC-14 | docker_sign_touch_and_user_verification N | D |
| PM-084 | + no-touch signing | verified, no flags required | - | signature | write response | VerificationGuard | FR-003-AC-14 | docker_sign_no_touch N | D |
| PM-085 | + macos_native signing with Touch ID | verified, UP | - | signature | write response | VerificationGuard | FR-003-AC-14 | attestation MQ-6; functional counterpart PM-082, PM-120 | A |
| PM-086 | + signing.retry after a failed or unknown attempt | not_started, new operation id | - | record | sign | RetryGuard | FR-004-AC-21 | retry_returns_a_failed_unsigned_attempt_once_asked N | U |
| PM-087 | - retry when expired, signed, unclaimed or from another stage | unchanged | policy/request, artifact/session or interrupted/session | unchanged | archive | RetryGuard | FR-004-AC-21 | retry_refuses_each_failed_guard_fact N | U |
| PM-088 | - resume, reconcile or restart after failure | unchanged stage, no child | - | record | explicit retry | RetryGuard | FR-004-AC-2, AC-21 | no_path_but_the_retry_command_starts_a_second_child N | U |
| PM-089 | - orphaned child writes its signature after a retry | verified or refused by the same guard | - | signature | - | VerificationGuard | FR-004-AC-21 | a_late_signature_after_retry_is_verified_by_the_same_guard N | U |
| PM-090 | - stale ticket completes after a retry | unchanged | interrupted/session | unchanged | - | operation id | FR-011-AC-2 | a_stale_ticket_is_refused_after_retry N | U |
| PM-091 | - reconcile of an attempt whose child did start never returns it to not_started | unchanged | - | record | reconcile, retry | NotSpawnedGuard | FR-004-AC-16 | a_started_child_is_never_treated_as_not_spawned N | U |

### Reconcile, report, response, evidence, archive, status

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-100 | + reconcile finds a late signature | verified | - | record | write response | VerificationGuard | FR-004-AC-3 | interrupted_sign_reconciles_success_without_replay_or_ui_inference E | U |
| PM-101 | + reconcile of verified or published | unchanged, observation returned | - | no change | - | read view | FR-004-AC-9, FR-013-AC-6 | read_operations_leave_every_byte_unchanged N | U |
| PM-102 | - reconcile after a tool or policy change | verified stays verified | identity/policy in the observation | no change | restore policy | read view | FR-004-AC-19 | a_failed_reverification_never_demotes_verified N | U |
| PM-103 | + report after an attempt | unchanged stage | - | record | - | begun attempt | FR-004-AC-5, AC-20 | durable_ticket_unknown_keeps_exit_and_late_artifact_until_explicit_resume X | U |
| PM-104 | - report before any attempt, or an unknown word | unchanged | invalid/request | unchanged | - | begun attempt | FR-004-AC-20 | a_report_before_begin_is_refused N | U |
| PM-105 | + response written again | unchanged | - | new output file | - | verified | FR-006-AC-8 | every_emitted_artifact_is_accepted_by_the_next_step N | U |
| PM-106 | - response or evidence for an unverified or enrollment session | unchanged | interrupted/session | no output | reconcile | verified | FR-008-AC-2 | response_and_evidence_refuse_unverified_sessions N | U |
| PM-107 | + evidence export | unchanged | - | new output file | - | allowlist | FR-008-AC-1 | export_is_allowlisted_and_private_storage_has_restrictive_permissions E | U |
| PM-108 | - disk full or unwritable output during response or export | unchanged | storage/output | no partial output | another path | output check | FR-006-AC-9 | every_injected_io_failure_names_its_layer N | F |
| PM-109 | + archive a finished or stuck session | archived | - | moved intact, claim kept | - | offered | FR-004-AC-22 | archive_moves_a_session_intact_and_keeps_its_claim N | U |
| PM-110 | - archive during an attempt, publication or lock | unchanged | locked/session or interrupted/session | unchanged | reconcile first | offered | FR-004-AC-22 | archive_refuses_a_live_attempt_or_publication N | U |
| PM-111 | - crash during archive | live or archived, never both | storage/session | whole | repeat | atomic move | FR-004-AC-17, AC-22 | every_crash_point_leaves_an_offered_way_out N | F |
| PM-112 | + status and list | unchanged | - | no change | - | read view | FR-006-AC-6 | read_operations_leave_every_byte_unchanged N | U |
| PM-113 | - corrupt, missing, oversized, symlinked or unknown-version record | listed as its own entry | artifact/session | unchanged | archive | strict open | FR-004-AC-6, FR-006-AC-6 | one_bad_session_never_hides_the_others N | U |
| PM-114 | - observed artifact removed or changed | unchanged | artifact/session | unchanged | archive | artifact digests | FR-004-AC-8, AC-11 | manifest_kind_identity_tool_and_observed_artifacts_are_protected E | U |
| PM-115 | - undeclared kind, stage and event combination | unchanged | interrupted/session | unchanged | offered operation | transition table | FR-004-AC-7 | transition_table_refuses_every_undeclared_kind_state_event_combination X | U |

### Verification, acceptance and replay

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-120 | + acceptance.admit, check_signature, check_principal, check_presence, accept; nonce.consume | accepted, consumed | - | nonce, high-water | - | AdmitGuard, CryptographyGuard, TrustGuard, PresenceGuard, acceptance.ConsumeGuard | FR-002-AC-2 | file_routed_software_workflow_accepts_once_and_refuses_replay E | U |
| PM-121 | - acceptance.refuse: wrong audience, not yet valid, expired, missing nonce, changed binding | refused | policy/request | no change | new request | AdmitGuard | FR-002-AC-1 | summary_never_truncates_and_unmeasured_profiles_refuse X | U |
| PM-122 | - hostile response: oversize, unknown field, non-ASCII signature | refused | invalid/request | no change | resend | AdmitGuard | FR-006-AC-5 | mutation_duplicate_unknown_fields_and_unsafe_display_data_refuse E | U |
| PM-123 | - key type the tool cannot handle | refused | unavailable/tool | no change | capable tool | CryptographyGuard | FR-003-AC-12 | an_unsupported_expected_type_is_unavailable_before_verification E | U |
| PM-124 | - bad signature, wrong namespace, tool-imitating signature text | accepted false | signature/request | no change | resend | CryptographyGuard | FR-003-AC-1, AC-12 | signature_text_never_turns_a_rejection_into_unavailable E | U |
| PM-125 | - tool missing, hangs or floods during verification | refused | timeout/tool or unavailable/tool | no change | verify again | CryptographyGuard | FR-003-AC-5 | exact_success_stdout_and_process_bounds_fail_closed E | U |
| PM-126 | - signer not enrolled, wrong fingerprint or principal | accepted false | identity/policy | no change | correct policy | TrustGuard | FR-003-AC-2 | real_software_roundtrip_separates_validity_from_local_trust X | U |
| PM-127 | - receiver policy absent, damaged or not private | refused | policy/policy | no change | repair | TrustGuard | FR-005-AC-3 | malformed_policy_and_changed_tool_version_refuse_before_an_attempt X | U |
| PM-128 | - missing or unknown UP or UV for the enrolled mode, whatever the request claims | refused | presence/device | no change | new signature | PresenceGuard | FR-003-AC-14 | a_signature_without_the_enrolled_flags_is_neither_verified_nor_accepted N | U |
| PM-129 | - silent signature from an emulated authenticator under a touch enrollment | refused | presence/device | no change | - | PresenceGuard | FR-003-AC-14 | docker_a_silent_assertion_is_not_accepted N | D |
| PM-130 | - window closes between admission and consume | refused | policy/request | no change | new request | acceptance.ConsumeGuard | FR-002-AC-5 | a_window_closing_during_verification_consumes_nothing N | U |
| PM-131 | - replay, or a concurrent second acceptance | refused | replay/replay | unchanged | new request | nonce.ConsumeGuard | FR-002-AC-2 | locks_exclude_parallel_resume_and_nonce_acceptance E | U |
| PM-132 | - receiver clock behind high-water, or store full | refused | policy/replay or oversized/replay | unchanged | correct clock; wait | nonce.ConsumeGuard | FR-002-AC-4 | replay_pruning_never_allows_clock_rollback_or_live_nonce_eviction E | U |
| PM-133 | + nonce.prune after expiry | pruned | - | store | - | PruneGuard | FR-002-AC-4 | replay_pruning_never_allows_clock_rollback_or_live_nonce_eviction E | U |
| PM-134 | - prune of a live entry or with a clock behind | unchanged | policy/replay | unchanged | - | PruneGuard | FR-002-AC-4 | replay_pruning_never_allows_clock_rollback_or_live_nonce_eviction E | U |
| PM-135 | - replay store corrupt, unknown version or unwritable | refused, not accepted | storage/replay | unchanged | manual repair | strict store | FR-002-AC-4 | every_injected_io_failure_names_its_layer N | F |
| PM-136 | - crash before and after the nonce commit | unseen or consumed | - | whole store | verify again; replay refused | atomic commit | FR-002-AC-4 | every_crash_point_leaves_an_offered_way_out N | F |
| PM-137 | + verification with a build that has no FIDO provider | accepted | - | nonce | - | CryptographyGuard | FR-003-AC-13 | verification_needs_no_provider N | U |

### Terminal view and command line

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-150 | + terminal.select_action, need_input, submit, ask_confirmation, finish | dashboard | - | per operation | - | OfferGuard, SubmitGuard | FR-007-AC-1 | public_input_and_choice_reducer_keeps_focus_visible_and_supports_back X | U |
| PM-151 | - action not offered by the core; empty field | unchanged view | core code | unchanged | choose another | OfferGuard, SubmitGuard | FR-007-AC-10 | the_view_offers_only_what_the_core_offers N | U |
| PM-152 | + terminal.confirm, hand_off, restore | choosing or working | - | per operation | - | ConfirmGuard, HandOffGuard, RestoreGuard | FR-007-AC-3 | terminal_owner_restores_after_real_masked_prompt_success_failure_and_cancel E | U |
| PM-153 | - declined confirmation; session changed since it was listed | dashboard | interrupted/session | unchanged | list again | ConfirmGuard | FR-012-AC-2 | the_view_offers_only_what_the_core_offers N | U |
| PM-154 | - handoff without confirmation or without a terminal | dashboard; terminal.fail | terminal/terminal | unchanged | - | HandOffGuard | FR-007-AC-3 | the_view_offers_only_what_the_core_offers N | U |
| PM-155 | - child not reaped before restore | handed_off until reaped | - | record | - | RestoreGuard | FR-007-AC-3 | terminal_owner_restores_after_real_masked_prompt_success_failure_and_cancel X | U |
| PM-156 | + terminal.back and quit from each reading state | dashboard or exited | - | unchanged | - | - | FR-007-AC-7, AC-13 | escape_in_real_forms_choices_confirmation_and_session_picker_is_neutral_back X | U |
| PM-157 | - Ctrl-C while working; terminal.deferred_quit | exits after the operation | - | completed save | relaunch | DeferredQuitGuard | FR-007-AC-13 | interrupt_while_working_waits_for_the_save N | U |
| PM-158 | - operation not yet returned or no interrupt held | working | - | unchanged | - | DeferredQuitGuard | FR-007-AC-13 | interrupt_while_working_waits_for_the_save N | U |
| PM-159 | + every goal from the view: import request, sign, write response, retry, archive | per operation | - | per operation | - | - | FR-007-AC-11, FR-013-AC-4 | every_emitted_artifact_is_accepted_by_the_next_step N | U |
| PM-160 | - same bad input in view and command line | unchanged | identical codes | unchanged | - | core admission | FR-012-AC-2 | both_drivers_refuse_alike N | U |
| PM-161 | - malformed flags, config or environment | no effect | invalid/request | nothing | correct | strict config | FR-006-AC-3 | flags_environment_file_defaults_and_version_agree E | U |

### macOS helper and software agent route

| ID | Path | After | Error | Disk | Way out | Guard | Criterion | Test | Env |
|---|---|---|---|---|---|---|---|---|---|
| PM-170 | + helper.prepare, cancel, release | prepared, cancelled, vacant | - | nothing | - | PrepareGuard, GenerationGuard | FR-009-AC-1, AC-4 | swift_static_client_matches_vectors_and_refuses_adverse_requests_without_a_prompt E | U |
| PM-171 | - bad request, fingerprint, buffer or second preparation | vacant | invalid/request | nothing | prepare again | PrepareGuard | FR-009-AC-2, AC-3 | generated_abi_refuses_bad_ranges_and_stale_operations_without_partial_output E | U |
| PM-172 | - stale generation; sign refused | unchanged | unqualified/provider or cancelled/request | nothing | - | GenerationGuard | FR-009-AC-4, AC-5 | one_generation_survives_refused_sign_then_cancel_is_terminal E | U |
| PM-173 | + agent.listen, request_signature, grant, reply, teardown | closed, verified | - | signature | - | ListenGuard, RequestGuard, GrantGuard | FR-011-AC-6 | stock_openssh_uses_one_agent_grant_and_software_callback E | U |
| PM-174 | - preflight fails or cancelled before listening | closed, not_started | cancelled/request | unchanged | run again | ListenGuard | FR-011-AC-1, AC-5 | cancellation_inside_repeated_preflight_never_begins_or_grants_work E | U |
| PM-175 | - hostile, oversized, truncated or second request | closed, no grant | invalid/request | unchanged | run again | RequestGuard | FR-011-AC-3, AC-4 | real_socket_refuses_outer_inner_truncated_and_trailing_frames_before_grant E | U |
| PM-176 | - cancel or deadline after begin | unknown_interaction | cancelled/request or timeout/tool | record | reconcile, retry | GrantGuard | FR-011-AC-5 | cancellation_at_port_barrier_observes_durable_begin_and_reaps_child E | U |

## Attested qualification

Run by a person on real hardware only to attest a qualification, and recorded as NFR-002-AC-4 states. It covers what a container cannot: Apple's OpenSSH, a macOS terminal and the Secure Enclave. Nothing here gates development, tests or merge.

| ID | Check | Expected |
|---|---|---|
| MQ-1 | `setup` and `sign` with Apple's `/usr/bin/ssh-keygen` and a security-key identity | security-key routes show no FIDO provider; signing refuses before any PIN or touch prompt |
| MQ-2 | Touch signing on macOS with a build that has a built-in provider and a real authenticator | prompts appear in order through the stderr relay; verification accepts with UP |
| MQ-3 | User-verification signing on the same host | PIN then touch; accepted with UP and UV |
| MQ-4 | Ctrl-C at a real PIN prompt, then retry | terminal restored; the same request signs after an explicit retry |
| MQ-5 | Import a Secure Enclave identity | accepted only for `sk-ecdsa-sha2-nistp256@openssh.com` |
| MQ-6 | Sign with it using Touch ID, then decline once | UP observed and accepted; the decline is `unknown_failure` and can be retried |
