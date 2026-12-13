// Track A Production Cedar Policy Bundle (v2.1) — SMT-Verified in CI
// All scores in integer basis points (0..10000). Context populated strictly by TCB Context Builder.

// 1. Strict Fail-Closed Auto-Closure Guardrail
forbid (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"AutoCloseSituation",
  resource
)
unless {
  context.reach_status == "UNREACHABLE" &&
  context.all_relevant_sources_fresh == true &&
  context.open_d4_in_region == false &&
  context.trust_edge_age_hours >= 72 &&
  context.actor_probationary == false &&
  context.canary_touched == false &&
  context.model_triage_class_benign == true &&
  context.calibrator_score_bp >= 9500 &&
  context.calibrator_ci_width_bp <= 800
};

permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"AutoCloseSituation",
  resource
)
when { context.model_triage_class_benign == true };

// 2. Autonomous Reversible-First Containment (Non-Tier-0, Partition + Global Velocity Bounded)
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action in [
    SOAR::Action::"ThrottleIntegrationEgress",
    SOAR::Action::"EmitCaepSessionRevoked",
    SOAR::Action::"RevokeOAuthClient",
    SOAR::Action::"FreezeOidcTrustMutations"
  ],
  resource
)
when {
  context.model_triage_class_tp == true &&
  context.calibrator_score_bp >= 9400 &&
  context.calibrator_ci_width_bp <= 1000 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in AssetGroup::"Tier0_ControlPlane")
};

// 3. Autonomous Unauthorized Path Reversion (D1 ClickOps Non-Tier-0 Only)
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"RevertEdgeCreation",
  resource
)
when {
  context.trigger_d1 == true &&
  context.tcb_change_authorized == false &&
  context.revert_is_reversible == true &&
  context.calibrator_score_bp >= 9400 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in AssetGroup::"Tier0_ControlPlane")
};

// 4. Advisory Path Remediation PR & Human Escalation (Always Allowed; Human Merge + Speculative Graph Gate Enforced)
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action in [
    SOAR::Action::"OpenPathRemediationPR",
    SOAR::Action::"EscalateHumanTier0Ic",
    SOAR::Action::"EscalateIngestionOncall"
  ],
  resource
);

// 5. Tier-0 Pre-Signed Reversible Break-Glass Playbooks
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"ExecuteTier0Playbook",
  resource in AssetGroup::"Tier0_ControlPlane"
)
when {
  context.playbook_presigned_by_quorum == true &&
  context.playbook_trigger_conditions_met == true &&
  context.playbook_action_reversible == true &&
  context.global_actions_5m < context.global_action_ceiling_5m
};

// 6. Hard Tier-0 Control-Plane Immunity Lock (IdP-Independent 2-of-N FIDO2 Quorum Required)
forbid (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action in [
    SOAR::Action::"IsolateComputeHost",
    SOAR::Action::"RevokeIdentityGlobal",
    SOAR::Action::"EmitCaepSessionRevoked"
  ],
  resource in AssetGroup::"Tier0_ControlPlane"
)
unless {
  context.quorum_service_verified == true &&
  context.quorum_distinct_signers >= 2 &&
  context.quorum_all_signers_tier0_ic == true
};
