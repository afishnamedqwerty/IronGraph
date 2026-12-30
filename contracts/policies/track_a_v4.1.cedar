// Cedar Bundle v4.1: complete 11-action Track A + Hybrid lineage containment,
// agent kill switch, exposure lockdown, benign auto-closure, and separate quorum break-glass.
// All context comes from the TCB context builder; validate strictly against irongraph.v4.1.cedarschema.

// 0a. Independent ceiling for every autonomous ReasoningEngine permit.
forbid (principal == SOAR::ReasoningEngine::"ProductionTriageFleet", action, resource)
when {
  !context.action_target_verified || !context.effect_scope_verified ||
  !context.autonomy_evidence_passed || !context.coverage_complete ||
  !context.all_relevant_sources_fresh || context.open_d4_in_region ||
  context.min_evidence_collector_age_days < 30 ||
  context.partition_actions_5m >= context.partition_action_budget_5m ||
  context.global_actions_5m >= context.global_action_ceiling_5m ||
  (context.trigger_d6a && !context.negative_evidence_valid)
};

// 0b. Independent ceiling for every human-approved QuorumExecutor permit.
forbid (principal == SOAR::QuorumExecutor::"Tier0BreakGlassQuorum", action, resource)
when {
  !context.action_target_verified || !context.effect_scope_verified ||
  !context.quorum_service_verified || context.quorum_distinct_signers < 2 ||
  !context.quorum_all_signers_tier0_ic ||
  context.global_actions_5m >= context.global_action_ceiling_5m
};

// 1. D6a step 1 (reversible): block the unauthorized consumer. Requires valid negative evidence.
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"BlockUnregisteredSecretConsumer",
  resource
)
when {
  context.trigger_d6a && context.consumer_isolatable &&
  context.negative_evidence_valid &&
  context.all_relevant_sources_fresh && !context.open_d4_in_region &&
  (context.credential_axis == "C0" || context.credential_axis == "C0b") &&
  context.model_triage_class_tp &&
  context.calibrator_score_bp >= 9400 && context.calibrator_ci_width_bp <= 800 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 2. D6a step 2: quarantine the secret only after the consumer block, or when no authorized consumer is active.
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"QuarantineSecretArtifact",
  resource
)
when {
  context.trigger_d6a && context.negative_evidence_valid &&
  context.model_triage_class_tp && context.dependency_safety_verified &&
  (context.credential_axis == "C0" || context.credential_axis == "C0b") &&
  ((context.prior_consumer_block_applied && context.sustained_misuse_verified) ||
   context.active_authorized_consumers_7d == 0) &&
  context.calibrator_score_bp >= 9600 && context.calibrator_ci_width_bp <= 600 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 3. Public exposure lockdown (non-Tier-0-effective).
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"RevokePubliclyExposedCredential",
  resource
)
when {
  context.trigger_d6d_public && context.public_exposure_verified &&
  context.dependency_safety_verified &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 4. Kill switch: instance and non-Tier-0 class are autonomous within budgets.
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action in [SOAR::Action::"InvokeKillSwitchInstance", SOAR::Action::"InvokeKillSwitchClass"],
  resource
)
when {
  ((action == SOAR::Action::"InvokeKillSwitchInstance" && context.kill_scope == "INSTANCE") ||
   (action == SOAR::Action::"InvokeKillSwitchClass" && context.kill_scope == "CLASS")) &&
  context.dependency_safety_verified && context.calibrator_ci_width_bp <= 600 &&
  context.model_triage_class_tp && context.calibrator_score_bp >= 9500 &&
  (context.trigger_d7 || context.trigger_d6b) &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 5. Track A reversible-first containment: ThrottleIntegrationEgress & EmitCaepSessionRevoked (non-Tier-0).
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action in [SOAR::Action::"ThrottleIntegrationEgress", SOAR::Action::"EmitCaepSessionRevoked"],
  resource
)
when {
  (context.trigger_d1 || context.trigger_d6a || context.trigger_d7) &&
  context.model_triage_class_tp &&
  context.calibrator_score_bp >= 9400 && context.calibrator_ci_width_bp <= 1000 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 5b. Active traversal + hard behavioral/posture anomaly (D2 + D8) reversible CAEP session revocation:
// forces immediate FIDO2 + MDM re-auth on a standard employee session traversing toward Tier-0 or
// HighValueAsset(_). Uses dedicated reversible step-up floor (>=8500 bp, CI <=1800 bp) OR deterministic
// cryptographic bypass (device_attested==false && corporate_asn==false), bounded by 15m per-principal cooldown.
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"EmitCaepSessionRevoked",
  resource
)
when {
  context.trigger_d2 && context.trigger_d8 &&
  context.hard_behavioral_posture_anomaly &&
  context.target_standard_employee_session &&
  !context.caep_cooldown_active_15m &&
  context.reach_status == "REACHABLE_WITHIN_HORIZON" &&
  context.model_triage_class_tp &&
  ((context.calibrator_score_bp >= 8500 && context.calibrator_ci_width_bp <= 1800) ||
   context.cryptographic_unattested_external_posture) &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 6. Track A OAuth client revocation (non-Tier-0, requires dependency safety).
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"RevokeOAuthClient",
  resource
)
when {
  (context.trigger_d1 || context.trigger_d6a || context.trigger_d7) &&
  context.model_triage_class_tp && context.dependency_safety_verified &&
  context.calibrator_score_bp >= 9400 && context.calibrator_ci_width_bp <= 1000 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 7. Fail-closed benign auto-closure permit (strictly bounded by rule 8 forbid).
permit (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"AutoCloseSituation",
  resource
)
when {
  context.model_triage_class_benign && !context.model_triage_class_tp &&
  context.reach_status == "UNREACHABLE" &&
  context.all_relevant_sources_fresh && !context.open_d4_in_region &&
  context.trust_edge_age_hours >= 72 &&
  !context.actor_probationary && !context.canary_touched &&
  context.calibrator_score_bp >= 9500 && context.calibrator_ci_width_bp <= 800 &&
  !(resource in SOAR::AssetGroup::"Tier0_Effective")
};

// 8. Auto-closure prohibition (non-vacuous fail-closed guard over permit #7).
forbid (
  principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"AutoCloseSituation",
  resource
)
when {
  context.trigger_d2 || context.trigger_d8 || context.hard_behavioral_posture_anomaly ||
  context.trigger_d6a || context.trigger_d7 || context.trigger_d6d_public ||
  (context.trigger_d6b && context.reach_status != "UNREACHABLE") ||
  context.open_d4_in_region || !context.all_relevant_sources_fresh ||
  context.reach_status != "UNREACHABLE" ||
  context.actor_probationary || context.canary_touched ||
  context.trust_edge_age_hours < 72
};

// 9. The autonomous principal is NEVER the quorum executor and NEVER mutates Tier0_Effective.
forbid (principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
        action, resource in SOAR::AssetGroup::"Tier0_Effective");
forbid (principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
        action in [SOAR::Action::"InvokeKillSwitchFleet", SOAR::Action::"ExecuteTier0Playbook"],
        resource);

// 10. Separate verified 2-of-N Tier-0 IC quorum executor: pre-signed reversible Tier-0 playbook.
permit (
  principal == SOAR::QuorumExecutor::"Tier0BreakGlassQuorum",
  action == SOAR::Action::"ExecuteTier0Playbook",
  resource
)
when {
  context.playbook_presigned_by_quorum &&
  context.playbook_trigger_conditions_met &&
  context.playbook_action_reversible &&
  context.quorum_service_verified &&
  context.quorum_distinct_signers >= 2 &&
  context.quorum_all_signers_tier0_ic &&
  context.global_actions_5m < context.global_action_ceiling_5m
};

// 11. Separate verified 2-of-N Tier-0 IC quorum executor: fleet-wide agent kill switch.
permit (
  principal == SOAR::QuorumExecutor::"Tier0BreakGlassQuorum",
  action == SOAR::Action::"InvokeKillSwitchFleet",
  resource
)
when {
  context.kill_scope == "FLEET" &&
  context.dependency_safety_verified &&
  context.quorum_service_verified &&
  context.quorum_distinct_signers >= 2 &&
  context.quorum_all_signers_tier0_ic &&
  context.global_actions_5m < context.global_action_ceiling_5m
};
