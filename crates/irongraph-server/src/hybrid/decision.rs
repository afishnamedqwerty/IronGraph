//! Conservative projection of a detector signal into the actual Cedar evaluator.
//! Missing external evidence is explicitly unavailable, never taken from a caller.
use super::*;
use std::sync::OnceLock;

pub(super) fn review(
    trust: &Trust,
    view: &View,
    graph: &Assessment,
    signal: &Signal,
    related: &[&Fact],
) -> Result<Value> {
    static POLICY: OnceLock<Result<HybridPdp, String>> = OnceLock::new();
    let code = signal.code.as_str();
    let (action, target) = match code {
        "D6A" => {
            let consumers: BTreeSet<_> = related
                .iter()
                .filter(|f| {
                    f.change.kind == "CONSUMED_BY"
                        && f.change.from == signal.subject
                        && f.change.decision == Decision::Verified
                })
                .map(|f| &f.change.to)
                .collect();
            if consumers.len() != 1 {
                return Ok(json!({"blocked":"AMBIGUOUS_CONSUMER","dispatched":false}));
            }
            (
                "BlockUnregisteredSecretConsumer",
                *consumers.first().unwrap(),
            )
        }
        "D6D_PUBLIC" => ("RevokePubliclyExposedCredential", &signal.subject),
        "D6B" | "D7A" | "D7B" | "D7C" if signal.incident => {
            ("InvokeKillSwitchInstance", &signal.subject)
        }
        _ => return Ok(Value::Null),
    };
    let pdp = POLICY
        .get_or_init(|| HybridPdp::load().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|_| anyhow::anyhow!("invalid shadow policy"))?;
    let current = graph.faults.is_empty() && graph.covered_through == Some(view.at);
    // Tier0_Effective reflects strictly `Tier0ControlPlane` operational dependency — NEVER
    // `HighValueAsset(_)` so Cedar Rule 5b can unconditionally issue reversible CAEP revocations.
    let protected = !current
        || [target, &signal.subject].iter().any(|id| {
            trust
                .nodes
                .get(*id)
                .is_some_and(irongraph_lineage::Node::is_tier0_control_plane)
                || graph.standing.protected_dependencies.contains(*id)
        });
    let reach_status = if !current {
        "UNKNOWN_STALE"
    } else if graph.witnesses.contains_key(target)
        || graph.witnesses.contains_key(&signal.subject)
        || graph.hva_witnesses.contains_key(target)
        || graph.hva_witnesses.contains_key(&signal.subject)
    {
        "REACHABLE_WITHIN_HORIZON"
    } else if graph.possible.contains(target) || graph.possible.contains(&signal.subject) {
        "UNKNOWN_STALE"
    } else {
        "UNREACHABLE"
    };
    let axis = view
        .node_for(trust, &signal.subject)
        .and_then(|n| n.credential)
        .as_ref()
        .map(|x| format!("{x:?}"))
        .unwrap_or_else(|| "UNKNOWN".into());
    let age = trust
        .expected
        .values()
        .map(|e| view.at.saturating_sub(e.verified_since).max(0) / 86400)
        .min()
        .unwrap_or(0);
    let mut data = json!({
        "reach_status":reach_status,
        "all_relevant_sources_fresh":current,"open_d4_in_region":!graph.faults.is_empty(),"trust_edge_age_hours":0,
        "actor_probationary":true,"canary_touched":false,
        "model_triage_class_benign":false,"model_triage_class_tp":false,
        "calibrator_score_bp":0,"calibrator_ci_width_bp":10000,
        "partition_actions_5m":0,"partition_action_budget_5m":0,"global_actions_5m":0,"global_action_ceiling_5m":0,
        "trigger_d1":false,"trigger_d6a":code=="D6A","trigger_d6b":code=="D6B",
        "trigger_d6d_public":code=="D6D_PUBLIC","trigger_d7":code.starts_with("D7"),
        "negative_evidence_valid":current && code=="D6A","min_evidence_collector_age_days":age,
        "credential_axis":axis,"prior_consumer_block_applied":false,"active_authorized_consumers_7d":0,
        "kill_scope":if action=="InvokeKillSwitchInstance"{"INSTANCE"}else{"UNKNOWN"},
        "action_target_verified":trust.nodes.contains_key(target),"effect_scope_verified":false,
        "autonomy_evidence_passed":false,"coverage_complete":current,"consumer_isolatable":false,
        "dependency_safety_verified":false,"sustained_misuse_verified":false,
        "public_exposure_verified":current && code=="D6D_PUBLIC",
        "playbook_presigned_by_quorum":false,"playbook_trigger_conditions_met":false,
        "playbook_action_reversible":false,"quorum_service_verified":false,"quorum_distinct_signers":0,
        "quorum_all_signers_tier0_ic":false
    });
    if let Some(obj) = data.as_object_mut() {
        obj.insert("trigger_d2".into(), json!(code.starts_with("D2")));
        obj.insert("trigger_d8".into(), json!(code.starts_with("D8")));
        obj.insert("hard_behavioral_posture_anomaly".into(), json!(false));
        obj.insert(
            "cryptographic_unattested_external_posture".into(),
            json!(false),
        );
        obj.insert("caep_cooldown_active_15m".into(), json!(false));
        obj.insert(
            "target_standard_employee_session".into(),
            json!(
                !protected
                    && trust
                        .nodes
                        .get(target)
                        .is_some_and(|n| n.role == irongraph_esr::Role::Human)
            ),
        );
    }
    let allowed = pdp.shadow(action, target, Some(protected), data.clone())?;
    Ok(
        json!({"action":action,"target":target,"protected":protected,"context":data,
        "would_allow":allowed,"dispatched":false}),
    )
}
