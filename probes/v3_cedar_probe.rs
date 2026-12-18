//! Probe (analysis only): load the v3 Cedar v4.0 auto-close forbid into the v2.1 PDP
//! before the TCB context has the new D6 fields.
use irongraph_cedar::*;
use std::path::PathBuf;

fn benign_ctx() -> CedarTcbContext {
    CedarTcbContext {
        reach_status: "UNREACHABLE".into(),
        hops: None,
        on_min_cut: false,
        all_relevant_sources_fresh: true,
        open_d4_in_region: false,
        trust_edge_age_hours: 500,
        actor_probationary: false,
        canary_touched: false,
        model_triage_class_benign: true,
        model_triage_class_tp: false,
        calibrator_score_bp: 9900,
        calibrator_ci_width_bp: 200,
        partition_actions_5m: 0,
        partition_action_budget_5m: 10,
        global_actions_5m: 0,
        global_action_ceiling_5m: 50,
        trigger_d1: false,
        tcb_change_authorized: false,
        revert_is_reversible: true,
        playbook_presigned_by_quorum: false,
        playbook_trigger_conditions_met: false,
        playbook_action_reversible: false,
        quorum_service_verified: false,
        quorum_distinct_signers: 0,
        quorum_all_signers_tier0_ic: false,
        resource_is_tier0_control_plane: false,
    }
}

const V3_POLICY_4: &str = r#"
forbid (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"AutoCloseSituation",
  resource
)
when {
  context.trigger_d6a == true ||
  (context.trigger_d6b == true && context.reach_status != "UNREACHABLE") ||
  context.open_d4_in_region == true
};
"#;

#[test]
fn probe_v3_forbid_on_v21_pdp() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/policies/track_a_v2.1.cedar");
    let base = std::fs::read_to_string(path).unwrap();

    let v21 = CedarPolicyEngine::from_policy_source("2.1", base.clone()).unwrap();
    let d21 = v21.evaluate("ProductionTriageFleet", SoarAction::AutoCloseSituation, "sit:1", &benign_ctx(), AutonomyRolloutMode::Phase3CSteadyState);
    println!("v2.1 bundle, benign situation: {:?}", d21.effect);

    let v3 = CedarPolicyEngine::from_policy_source("4.0", format!("{base}\n{V3_POLICY_4}")).unwrap();
    let d3 = v3.evaluate("ProductionTriageFleet", SoarAction::AutoCloseSituation, "sit:1", &benign_ctx(), AutonomyRolloutMode::Phase3CSteadyState);
    println!("v2.1 bundle + v3 policy 4, same benign situation: {:?} via {:?}", d3.effect, d3.matched_policy_ids);

    assert_eq!(d21.effect, CedarEffect::Permit);
    assert_eq!(d3.effect, CedarEffect::Deny);
}
