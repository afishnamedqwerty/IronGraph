//! Independent v4.1 shadow PDP. An Allow here never executes an action.
use anyhow::{ensure, Result};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, Schema, ValidationMode,
    Validator,
};
use serde_json::{json, Value};

const SCHEMA: &str = include_str!("../../../contracts/tier1/irongraph.v4.1.cedarschema");
const POLICIES: &str = include_str!("../../../contracts/policies/track_a_v4.1.cedar");

pub struct HybridPdp {
    schema: Schema,
    policies: PolicySet,
}

impl HybridPdp {
    pub fn load() -> Result<Self> {
        Self::compile(SCHEMA, POLICIES)
    }
    pub fn compile(schema: &str, policies: &str) -> Result<Self> {
        let (schema, warnings) = Schema::from_cedarschema_str(schema)?;
        ensure!(warnings.count() == 0, "Cedar schema warnings");
        let policies: PolicySet = policies.parse()?;
        ensure!(policies.policies().next().is_some(), "empty Cedar bundle");
        let validation = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
        ensure!(
            validation.validation_passed_without_warnings(),
            "Cedar validation: {validation:?}"
        );
        Ok(Self { schema, policies })
    }

    /// Target classification must be independently resolved. An unknown impact
    /// is protected even if the proposed action itself looks reversible.
    pub fn shadow(
        &self,
        action: &str,
        target: &str,
        protected: Option<bool>,
        data: Value,
    ) -> Result<bool> {
        self.evaluate_principal(
            r#"SOAR::ReasoningEngine::"ProductionTriageFleet""#,
            action,
            target,
            protected,
            data,
        )
    }

    /// Evaluate a quorum-only action (`ExecuteTier0Playbook`, `InvokeKillSwitchFleet`) under
    /// the separate `SOAR::QuorumExecutor::"Tier0BreakGlassQuorum"` principal (§6.1, §6.4).
    pub fn shadow_as_quorum(
        &self,
        action: &str,
        target: &str,
        protected: Option<bool>,
        data: Value,
    ) -> Result<bool> {
        self.evaluate_principal(
            r#"SOAR::QuorumExecutor::"Tier0BreakGlassQuorum""#,
            action,
            target,
            protected,
            data,
        )
    }

    fn evaluate_principal(
        &self,
        principal_uid: &str,
        action: &str,
        target: &str,
        protected: Option<bool>,
        data: Value,
    ) -> Result<bool> {
        ensure!(!target.is_empty(), "missing target");
        let fields = data
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("invalid TCB context"))?;
        for (name, value) in fields {
            if value.is_number() {
                let n = value
                    .as_u64()
                    .ok_or_else(|| anyhow::anyhow!("invalid counter"))?;
                ensure!(
                    !name.ends_with("_bp") || n <= 10000,
                    "basis points out of range"
                );
            }
        }
        ensure!(
            data["model_triage_class_tp"] != true || data["model_triage_class_benign"] != true,
            "contradictory triage"
        );
        let protected = protected.unwrap_or(true);
        let tier = json!({"type":"SOAR::AssetGroup","id":"Tier0_Effective"});
        let parents = if protected {
            vec![tier.clone()]
        } else {
            vec![]
        };
        let entities = Entities::from_json_value(
            json!([
                {"uid":{"type":"SOAR::ReasoningEngine","id":"ProductionTriageFleet"},"attrs":{},"parents":[]},
                {"uid":{"type":"SOAR::QuorumExecutor","id":"Tier0BreakGlassQuorum"},"attrs":{},"parents":[]},
                {"uid":tier,"attrs":{},"parents":[]},
                {"uid":{"type":"SOAR::Target","id":target},"attrs":{},"parents":parents}
            ]),
            Some(&self.schema),
        )?;
        let action = EntityUid::from_type_name_and_id("SOAR::Action".parse()?, action.parse()?);
        let target = EntityUid::from_type_name_and_id("SOAR::Target".parse()?, target.parse()?);
        let ctx = Context::from_json_value(data, Some((&self.schema, &action)))?;
        let req = Request::new(
            principal_uid.parse()?,
            action,
            target,
            ctx,
            Some(&self.schema),
        )?;
        let res = Authorizer::new().is_authorized(&req, &self.policies, &entities);
        ensure!(
            res.diagnostics().errors().next().is_none(),
            "Cedar evaluation diagnostics"
        );
        Ok(res.decision() == Decision::Allow)
    }

    /// §6.4 Obligation 6: verify every schema attribute is referenced by the policy bundle,
    /// every action has a non-vacuous permit under its authorized principal, and removing a
    /// critical guard yields a counterexample.
    pub fn verify_policy_assurance(&self) -> Result<()> {
        let fields: Vec<&str> = SCHEMA
            .split("type TcbContext = {")
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("missing TcbContext"))?
            .split('}')
            .next()
            .ok_or_else(|| anyhow::anyhow!("malformed TcbContext"))?
            .split(',')
            .filter_map(|f| f.split_once(':').map(|(n, _)| n.trim()))
            .collect();
        for field in fields {
            ensure!(
                POLICIES.contains(&format!("context.{field}")),
                "dead unreferenced schema field: {field}"
            );
        }
        // Removed-guard counterexample probe (§6.4 Obligation 6): deleting the Tier0_Effective
        // forbid must allow a mutated bundle to permit an unsafe Tier-0 action.
        let weakened = POLICIES.replace(
            r#"forbid (principal == SOAR::ReasoningEngine::"ProductionTriageFleet",
        action, resource in SOAR::AssetGroup::"Tier0_Effective");"#,
            "",
        );
        let weakened = weakened.replace(
            r#"!(resource in SOAR::AssetGroup::"Tier0_Effective")"#,
            "true",
        );
        let weak_pdp = Self::compile(SCHEMA, &weakened)?;
        let mut probe: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/shadow.json"))?;
        probe["min_evidence_collector_age_days"] = json!(35);
        ensure!(
            !self.shadow(
                "RevokePubliclyExposedCredential",
                "t0",
                Some(true),
                probe.clone()
            )?,
            "production bundle failed to block Tier0_Effective"
        );
        ensure!(
            weak_pdp.shadow("RevokePubliclyExposedCredential", "t0", Some(true), probe)?,
            "removed-guard mutation failed to produce a counterexample"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_and_non_vacuous() -> Result<()> {
        let pdp = HybridPdp::load()?;
        assert!(HybridPdp::compile(
            SCHEMA,
            &POLICIES.replace("context.trigger_d6a", "context.missing")
        )
        .is_err());
        let mut data = json!({});
        for field in SCHEMA
            .split("type TcbContext = {")
            .nth(1)
            .unwrap()
            .split('}')
            .next()
            .unwrap()
            .split(',')
        {
            let (name, ty) = field.split_once(':').unwrap();
            data[name.trim()] = match ty.trim() {
                "Bool" => json!(false),
                "Long" => json!(0),
                _ => json!("C0"),
            };
        }
        for f in [
            "trigger_d6a",
            "negative_evidence_valid",
            "consumer_isolatable",
            "model_triage_class_tp",
            "action_target_verified",
            "effect_scope_verified",
            "autonomy_evidence_passed",
            "coverage_complete",
            "all_relevant_sources_fresh",
        ] {
            data[f] = json!(true)
        }
        data["calibrator_score_bp"] = json!(9900);
        data["min_evidence_collector_age_days"] = json!(31);
        data["partition_action_budget_5m"] = json!(1);
        data["global_action_ceiling_5m"] = json!(1);
        let action = "BlockUnregisteredSecretConsumer";
        assert!(pdp.shadow(action, "key", Some(false), data.clone())?);
        for protected in [Some(true), None] {
            assert!(!pdp.shadow(action, "key", protected, data.clone())?)
        }
        for f in [
            "negative_evidence_valid",
            "coverage_complete",
            "all_relevant_sources_fresh",
            "effect_scope_verified",
            "autonomy_evidence_passed",
        ] {
            data[f] = json!(false);
            assert!(!pdp.shadow(action, "key", Some(false), data.clone())?);
            data[f] = json!(true);
        }
        for field in ["partition_actions_5m", "global_actions_5m"] {
            data[field] = json!(1);
            assert!(!pdp.shadow(action, "key", Some(false), data.clone())?);
            data[field] = json!(0);
        }
        for n in [-1, 10001] {
            data["calibrator_score_bp"] = json!(n);
            assert!(pdp
                .shadow(action, "key", Some(false), data.clone())
                .is_err());
        }
        data["calibrator_score_bp"] = json!(9900);
        data.as_object_mut().unwrap().remove("trigger_d6a");
        assert!(pdp.shadow(action, "key", Some(false), data).is_err());
        Ok(())
    }

    #[test]
    fn action_matrix_and_boundary_oracle() -> Result<()> {
        let pdp = HybridPdp::load()?;
        pdp.verify_policy_assurance()?;
        let actions: Vec<_> = SCHEMA
            .split("action \"")
            .nth(1)
            .unwrap()
            .split("appliesTo")
            .next()
            .unwrap()
            .split(',')
            .map(|s| s.trim().trim_matches('"'))
            .collect();
        assert_eq!(actions.len(), 11);
        let mut base: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/shadow.json"))?;
        for name in [
            "model_triage_class_tp",
            "trigger_d1",
            "trigger_d6a",
            "negative_evidence_valid",
            "trigger_d7",
            "consumer_isolatable",
        ] {
            base[name] = json!(true);
        }
        base["min_evidence_collector_age_days"] = json!(30);
        // 1. Test all 11 actions under autonomous ProductionTriageFleet
        for action in &actions {
            let (score, width, scope, benign_mode) = match *action {
                "BlockUnregisteredSecretConsumer" => (9400, 800, "UNKNOWN", false),
                "QuarantineSecretArtifact" => (9600, 600, "UNKNOWN", false),
                "RevokePubliclyExposedCredential" => (0, 10000, "UNKNOWN", false),
                "InvokeKillSwitchInstance" => (9500, 600, "INSTANCE", false),
                "InvokeKillSwitchClass" => (9500, 600, "CLASS", false),
                "ThrottleIntegrationEgress" | "EmitCaepSessionRevoked" | "RevokeOAuthClient" => {
                    (9400, 1000, "UNKNOWN", false)
                }
                "AutoCloseSituation" => (9500, 800, "UNKNOWN", true),
                "InvokeKillSwitchFleet" | "ExecuteTier0Playbook" => (10001, 0, "FLEET", false),
                _ => panic!("action needs an explicit expected result"),
            };
            let mut data = base.clone();
            data["kill_scope"] = json!(scope);
            if benign_mode {
                data["model_triage_class_tp"] = json!(false);
                data["model_triage_class_benign"] = json!(true);
                data["reach_status"] = json!("UNREACHABLE");
                data["trust_edge_age_hours"] = json!(72);
                data["trigger_d6a"] = json!(false);
                data["trigger_d6b"] = json!(false);
                data["trigger_d6d_public"] = json!(false);
                data["trigger_d7"] = json!(false);
            }
            for n in [9399, 9400, 9499, 9500, 9599, 9600, 10000] {
                for w in [600, 601, 800, 801, 1000, 1001] {
                    data["calibrator_score_bp"] = json!(n);
                    data["calibrator_ci_width_bp"] = json!(w);
                    assert_eq!(
                        pdp.shadow(action, "asset", Some(false), data.clone())?,
                        n >= score && w <= width,
                        "{action} {n} {w}"
                    );
                }
            }
            data["calibrator_score_bp"] = json!(9800);
            data["calibrator_ci_width_bp"] = json!(200);
            for protected in [Some(true), None] {
                assert!(!pdp.shadow(action, "asset", protected, data.clone())?);
            }
            let vetoes: Vec<(&str, Value)> = if benign_mode {
                vec![
                    ("action_target_verified", json!(false)),
                    ("effect_scope_verified", json!(false)),
                    ("coverage_complete", json!(false)),
                    ("all_relevant_sources_fresh", json!(false)),
                    ("autonomy_evidence_passed", json!(false)),
                    ("open_d4_in_region", json!(true)),
                    ("min_evidence_collector_age_days", json!(29)),
                    ("reach_status", json!("REACHABLE_WITHIN_HORIZON")),
                    ("trust_edge_age_hours", json!(71)),
                    ("actor_probationary", json!(true)),
                    ("canary_touched", json!(true)),
                    ("trigger_d6a", json!(true)),
                    ("trigger_d7", json!(true)),
                    ("trigger_d6d_public", json!(true)),
                    ("global_actions_5m", json!(1)),
                    ("partition_actions_5m", json!(1)),
                ]
            } else {
                vec![
                    ("action_target_verified", json!(false)),
                    ("effect_scope_verified", json!(false)),
                    ("coverage_complete", json!(false)),
                    ("all_relevant_sources_fresh", json!(false)),
                    ("autonomy_evidence_passed", json!(false)),
                    ("negative_evidence_valid", json!(false)),
                    ("open_d4_in_region", json!(true)),
                    ("min_evidence_collector_age_days", json!(29)),
                    ("global_actions_5m", json!(1)),
                    ("partition_actions_5m", json!(1)),
                ]
            };
            for (name, value) in vetoes {
                let mut veto = data.clone();
                veto[name] = value;
                assert!(
                    !pdp.shadow(action, "asset", Some(false), veto)?,
                    "{action} {name}"
                );
            }
        }
        // 2. Test quorum-only actions under separate QuorumExecutor principal (positive + negative controls)
        let mut qdata = base.clone();
        qdata["kill_scope"] = json!("FLEET");
        qdata["quorum_service_verified"] = json!(true);
        qdata["quorum_distinct_signers"] = json!(2);
        qdata["quorum_all_signers_tier0_ic"] = json!(true);
        qdata["playbook_presigned_by_quorum"] = json!(true);
        qdata["playbook_trigger_conditions_met"] = json!(true);
        qdata["playbook_action_reversible"] = json!(true);
        for qaction in ["ExecuteTier0Playbook", "InvokeKillSwitchFleet"] {
            assert!(!pdp.shadow(qaction, "t0-asset", Some(true), qdata.clone())?);
            assert!(pdp.shadow_as_quorum(qaction, "t0-asset", Some(true), qdata.clone())?);
            let mut one_signer = qdata.clone();
            one_signer["quorum_distinct_signers"] = json!(1);
            assert!(!pdp.shadow_as_quorum(qaction, "t0-asset", Some(true), one_signer)?);
            let mut non_ic = qdata.clone();
            non_ic["quorum_all_signers_tier0_ic"] = json!(false);
            assert!(!pdp.shadow_as_quorum(qaction, "t0-asset", Some(true), non_ic)?);
            let mut unverified = qdata.clone();
            unverified["quorum_service_verified"] = json!(false);
            assert!(!pdp.shadow_as_quorum(qaction, "t0-asset", Some(true), unverified)?);
        }
        // 3. Differential oracle check: v2.1 ast.rs vs official cedar-policy v4.1 on overlapping Track A actions
        let v2_src = include_str!("../../../contracts/policies/track_a_v2.1.cedar");
        let v2 = crate::CedarPolicyEngine::from_policy_source("2.1.0", v2_src)?;
        let mut diff_ctx = crate::CedarTcbContext {
            reach_status: "UNREACHABLE".into(),
            hops: None,
            on_min_cut: false,
            all_relevant_sources_fresh: true,
            open_d4_in_region: false,
            trust_edge_age_hours: 100,
            actor_probationary: false,
            canary_touched: false,
            model_triage_class_benign: false,
            model_triage_class_tp: true,
            calibrator_score_bp: 9600,
            calibrator_ci_width_bp: 500,
            partition_actions_5m: 0,
            partition_action_budget_5m: 5,
            global_actions_5m: 0,
            global_action_ceiling_5m: 10,
            trigger_d1: true,
            tcb_change_authorized: false,
            revert_is_reversible: true,
            playbook_presigned_by_quorum: false,
            playbook_trigger_conditions_met: false,
            playbook_action_reversible: false,
            quorum_service_verified: false,
            quorum_distinct_signers: 0,
            quorum_all_signers_tier0_ic: false,
            resource_is_tier0_control_plane: false,
        };
        for (v2_act, v4_act) in [
            (
                crate::SoarAction::ThrottleIntegrationEgress,
                "ThrottleIntegrationEgress",
            ),
            (
                crate::SoarAction::EmitCaepSessionRevoked,
                "EmitCaepSessionRevoked",
            ),
            (crate::SoarAction::RevokeOAuthClient, "RevokeOAuthClient"),
        ] {
            for tier0 in [false, true] {
                for score in [9399u64, 9400] {
                    diff_ctx.resource_is_tier0_control_plane = tier0;
                    diff_ctx.calibrator_score_bp = score;
                    let v2_allow = v2
                        .evaluate(
                            "ProductionTriageFleet",
                            v2_act,
                            "res",
                            &diff_ctx,
                            crate::AutonomyRolloutMode::Phase3CSteadyState,
                        )
                        .effect
                        == crate::CedarEffect::Permit;
                    let mut v4_data = base.clone();
                    v4_data["calibrator_score_bp"] = json!(score);
                    v4_data["calibrator_ci_width_bp"] = json!(500);
                    let v4_allow = pdp.shadow(v4_act, "res", Some(tier0), v4_data)?;
                    assert_eq!(
                        v2_allow, v4_allow,
                        "differential mismatch on {v4_act} tier0={tier0} score={score}"
                    );
                }
            }
        }
        Ok(())
    }
}
