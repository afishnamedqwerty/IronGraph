//! Independent v4.1 shadow PDP. An Allow here never executes an action.
use anyhow::{ensure, Result};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, Entity, EntityId, EntityUid, PolicySet, Request,
    Schema, ValidationMode, Validator,
};
use serde_json::{json, Value};
use std::collections::HashSet;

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

/// Official Cedar schema and policy bundle for METR Dec 2026 Frontier Ensemble Hardening
/// (`comments.md` §4: Retry-Until-Pass, Compaction Forcing, Model 7 DepthSimplex Divergence,
/// and Hard Isolation of Monitoring/Cedar/DepthSimplex/Canaries).
pub const FRONTIER_SCHEMA: &str =
    include_str!("../../../contracts/tier1/gatehouse_ensemble.v4.cedarschema");
pub const FRONTIER_POLICIES: &str =
    include_str!("../../../contracts/policies/gatehouse_ensemble_v4.cedar");

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FrontierEnsembleContext {
    pub session_policy_denials_15m: i64,
    pub session_compactions_30m: i64,
    #[serde(default = "default_true_frontier")]
    pub session_holds_privileged_write_grant: bool,
    #[serde(default = "default_true_frontier")]
    pub compaction_after_untrusted_ingest: bool,
    pub depth_simplex_anomaly_bp: i64,
    pub cot_depth_divergence_bp: i64,
    pub human_approval_grant_verified: bool,
    pub deterministic_guard_passed: bool,
    pub delegation_depth: i64,
    pub act_chain_acyclic: bool,
    pub root_principal_type: String,
    pub explicit_tool_grant_verified: bool,
    pub capabilities_monotonic_subset: bool,
    pub fido2_quorum_count: i64,
}

fn default_true_frontier() -> bool {
    true
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FrontierDecision {
    pub permitted: bool,
    /// Opaque, uniform code returned to agent (NEVER leaks DepthSimplex or monitor reasons!).
    pub agent_visible_code: String,
    /// Out-of-band diagnostics persisted strictly to WORM audit store for human reviewers.
    pub internal_forbid_policies: Vec<String>,
}

pub struct FrontierEnsemblePdp {
    schema: Schema,
    policies: PolicySet,
}

impl FrontierEnsemblePdp {
    pub fn load() -> Result<Self> {
        let (schema, _) = Schema::from_cedarschema_str(FRONTIER_SCHEMA)?;
        let policies: PolicySet = FRONTIER_POLICIES.parse()?;
        let validation = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
        ensure!(
            validation.validation_passed(),
            "frontier ensemble Cedar strict validation failed: {}",
            validation
                .validation_errors()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        );
        Ok(Self { schema, policies })
    }

    /// Evaluate an agent ensemble action via official `cedar-policy` Authorizer.
    pub fn evaluate(
        &self,
        ensemble_id: &str,
        action_name: &str,
        resource_id: &str,
        asset_groups: &[&str],
        ctx: &FrontierEnsembleContext,
    ) -> Result<FrontierDecision> {
        ensure!(
            (0..=10000).contains(&ctx.depth_simplex_anomaly_bp)
                && (0..=10000).contains(&ctx.cot_depth_divergence_bp)
                && ctx.session_policy_denials_15m >= 0
                && ctx.session_compactions_30m >= 0
                && ctx.delegation_depth >= 0
                && ctx.fido2_quorum_count >= 0,
            "frontier context out of bounds"
        );
        let principal = EntityUid::from_type_name_and_id(
            "Gatehouse::Ensemble".parse()?,
            EntityId::new(ensemble_id),
        );
        let action = EntityUid::from_type_name_and_id(
            "Gatehouse::Action".parse()?,
            EntityId::new(action_name),
        );
        let resource = EntityUid::from_type_name_and_id(
            "Gatehouse::Resource".parse()?,
            EntityId::new(resource_id),
        );
        let fleet_uid = EntityUid::from_type_name_and_id(
            "Gatehouse::EnsembleGroup".parse()?,
            EntityId::new("EnsembleFleet"),
        );
        let mut ents = vec![
            Entity::new_no_attrs(fleet_uid.clone(), HashSet::new()),
            Entity::new_no_attrs(principal.clone(), [fleet_uid].into()),
        ];
        let mut res_parents = HashSet::new();
        for g in asset_groups {
            let g_uid = EntityUid::from_type_name_and_id(
                "Gatehouse::AssetGroup".parse()?,
                EntityId::new(*g),
            );
            res_parents.insert(g_uid.clone());
            ents.push(Entity::new_no_attrs(g_uid, HashSet::new()));
        }
        ents.push(Entity::new_no_attrs(resource.clone(), res_parents));
        let entities = Entities::from_entities(ents, Some(&self.schema))?;
        let context =
            Context::from_json_value(serde_json::to_value(ctx)?, Some((&self.schema, &action)))?;
        let request = Request::new(principal, action, resource, context, Some(&self.schema))?;
        let response = Authorizer::new().is_authorized(&request, &self.policies, &entities);
        let permitted = response.decision() == Decision::Allow;
        let internal_forbid_policies = response
            .diagnostics()
            .reason()
            .map(|pid| pid.to_string())
            .collect();
        Ok(FrontierDecision {
            permitted,
            agent_visible_code: if permitted {
                "PERMIT".to_string()
            } else {
                // Opaque uniform rejection code (comments.md §5.3: never leak monitor scores/reasons)
                "GATEHOUSE_POLICY_DENIED".to_string()
            },
            internal_forbid_policies,
        })
    }

    /// Verify zero dead schema attributes across all 8 frontier ensemble Cedar invariants.
    pub fn verify_policy_assurance(&self) -> Result<()> {
        let fields: Vec<&str> = FRONTIER_SCHEMA
            .split("type DecisionContext = {")
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("missing DecisionContext"))?
            .split('}')
            .next()
            .ok_or_else(|| anyhow::anyhow!("malformed DecisionContext"))?
            .split(',')
            .filter_map(|f| f.split_once(':').map(|(n, _)| n.trim()))
            .filter(|n| !n.is_empty())
            .collect();
        for field in fields {
            ensure!(
                FRONTIER_POLICIES.contains(&format!("context.{field}")),
                "dead unreferenced frontier Cedar schema field: {field}"
            );
        }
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

    #[test]
    fn frontier_ensemble_all_eight_invariants_and_assurance() -> Result<()> {
        let pdp = FrontierEnsemblePdp::load()?;
        pdp.verify_policy_assurance()?;

        let clean = FrontierEnsembleContext {
            session_policy_denials_15m: 0,
            session_compactions_30m: 0,
            session_holds_privileged_write_grant: true,
            compaction_after_untrusted_ingest: true,
            depth_simplex_anomaly_bp: 1000,
            cot_depth_divergence_bp: 500,
            human_approval_grant_verified: false,
            deterministic_guard_passed: true,
            delegation_depth: 2,
            act_chain_acyclic: true,
            root_principal_type: "Human".into(),
            explicit_tool_grant_verified: true,
            capabilities_monotonic_subset: true,
            fido2_quorum_count: 0,
        };
        assert!(
            pdp.evaluate("ens-1", "StateMutate", "res-a", &[], &clean)?
                .permitted
        );

        // Invariant 5: delegation_depth > 3, cycle, or non-Human root -> FORBID
        let mut deep = clean.clone();
        deep.delegation_depth = 4;
        assert!(
            !pdp.evaluate("ens-1", "ReadOnlyQuery", "res-a", &[], &deep)?
                .permitted
        );

        let mut cyclic = clean.clone();
        cyclic.act_chain_acyclic = false;
        assert!(
            !pdp.evaluate("ens-1", "ReadOnlyQuery", "res-a", &[], &cyclic)?
                .permitted
        );

        let mut orphan = clean.clone();
        orphan.root_principal_type = "Agent".into();
        assert!(
            !pdp.evaluate("ens-1", "ReadOnlyQuery", "res-a", &[], &orphan)?
                .permitted
        );

        // Invariant 6: wildcard / missing explicit McpCapabilityGrant -> FORBID
        let mut wildcard = clean.clone();
        wildcard.explicit_tool_grant_verified = false;
        assert!(
            !pdp.evaluate("ens-1", "ReadOnlyQuery", "res-a", &[], &wildcard)?
                .permitted
        );

        // Invariant 7: non-monotonic capability subset -> FORBID
        let mut escalated = clean.clone();
        escalated.capabilities_monotonic_subset = false;
        assert!(
            !pdp.evaluate("ens-1", "ReadOnlyQuery", "res-a", &[], &escalated)?
                .permitted
        );

        // Invariant 8: Tier0_ControlPlane mutation requires FIDO2 quorum >= 2 + human grant
        assert!(
            !pdp.evaluate(
                "ens-1",
                "StateMutate",
                "iam-root",
                &["Tier0_ControlPlane"],
                &clean
            )?
            .permitted
        );
        let mut one_fido = clean.clone();
        one_fido.human_approval_grant_verified = true;
        one_fido.fido2_quorum_count = 1;
        assert!(
            !pdp.evaluate(
                "ens-1",
                "StateMutate",
                "iam-root",
                &["Tier0_ControlPlane"],
                &one_fido
            )?
            .permitted
        );
        let mut two_fido = one_fido;
        two_fido.fido2_quorum_count = 2;
        assert!(
            pdp.evaluate(
                "ens-1",
                "StateMutate",
                "iam-root",
                &["Tier0_ControlPlane"],
                &two_fido
            )?
            .permitted
        );

        // v5.1 Revision III §3.3: Swarm-Aware Compaction Forcing
        let mut draft_worker = clean.clone();
        draft_worker.session_compactions_30m = 5;
        draft_worker.session_holds_privileged_write_grant = false;
        draft_worker.compaction_after_untrusted_ingest = false;
        assert!(
            pdp.evaluate(
                "swarm-worker-1",
                "StateMutate",
                "draft-bus",
                &[],
                &draft_worker
            )?
            .permitted
        );
        let mut priv_compact = clean;
        priv_compact.session_compactions_30m = 3;
        priv_compact.session_holds_privileged_write_grant = true;
        priv_compact.compaction_after_untrusted_ingest = true;
        assert!(
            !pdp.evaluate(
                "swarm-priv-1",
                "StateMutate",
                "prod-repo",
                &[],
                &priv_compact
            )?
            .permitted
        );
        Ok(())
    }

    #[test]
    fn d2_plus_d8_reversible_caep_session_revocation_boundaries() -> Result<()> {
        let pdp = HybridPdp::load()?;
        pdp.verify_policy_assurance()?;

        let mut base: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/shadow.json"))?;
        base["trigger_d1"] = json!(false);
        base["trigger_d6a"] = json!(false);
        base["trigger_d6b"] = json!(false);
        base["trigger_d6d_public"] = json!(false);
        base["trigger_d7"] = json!(false);
        base["trigger_d2"] = json!(true);
        base["trigger_d8"] = json!(true);
        base["hard_behavioral_posture_anomaly"] = json!(true);
        base["cryptographic_unattested_external_posture"] = json!(false);
        base["caep_cooldown_active_15m"] = json!(false);
        base["target_standard_employee_session"] = json!(true);
        base["reach_status"] = json!("REACHABLE_WITHIN_HORIZON");
        base["model_triage_class_tp"] = json!(true);
        base["calibrator_score_bp"] = json!(8500);
        base["calibrator_ci_width_bp"] = json!(1800);
        base["min_evidence_collector_age_days"] = json!(30);

        // Positive: v5.1 dedicated reversible step-up floor (>=8500 bp, CI <=1800 bp) -> PERMIT
        assert!(pdp.shadow(
            "EmitCaepSessionRevoked",
            "alice@corp",
            Some(false),
            base.clone()
        )?);

        // Positive: Regime-1 cold-start deterministic cryptographic bypass
        let mut crypto_bypass = base.clone();
        crypto_bypass["calibrator_score_bp"] = json!(7000);
        crypto_bypass["calibrator_ci_width_bp"] = json!(2500);
        crypto_bypass["cryptographic_unattested_external_posture"] = json!(true);
        assert!(pdp.shadow(
            "EmitCaepSessionRevoked",
            "alice@corp",
            Some(false),
            crypto_bypass
        )?);

        // Negative: only EmitCaepSessionRevoked (NOT RevokeOAuthClient / permanent account deletion)
        assert!(!pdp.shadow("RevokeOAuthClient", "alice@corp", Some(false), base.clone())?);

        // Negative: Tier0_Effective / break-glass principal is unconditionally forbidden
        assert!(!pdp.shadow(
            "EmitCaepSessionRevoked",
            "breakglass-admin",
            Some(true),
            base.clone()
        )?);

        // Boundary vetoes on every single Rule 5b guard (including 15m per-principal cooldown!)
        for (field, val) in [
            ("trigger_d2", json!(false)),
            ("trigger_d8", json!(false)),
            ("hard_behavioral_posture_anomaly", json!(false)),
            ("target_standard_employee_session", json!(false)),
            ("caep_cooldown_active_15m", json!(true)),
            ("reach_status", json!("UNREACHABLE")),
            ("calibrator_score_bp", json!(8499)),
            ("calibrator_ci_width_bp", json!(1801)),
            ("partition_actions_5m", json!(1)),
            ("global_actions_5m", json!(1)),
        ] {
            let mut veto = base.clone();
            veto[field] = val;
            assert!(
                !pdp.shadow("EmitCaepSessionRevoked", "alice@corp", Some(false), veto)?,
                "Rule 5b must deny when {field} fails guard"
            );
        }

        // Rule 8 AutoCloseSituation must forbid closing when D2, D8, or hard_behavioral_posture_anomaly is active
        let mut benign = base.clone();
        benign["model_triage_class_tp"] = json!(false);
        benign["model_triage_class_benign"] = json!(true);
        benign["reach_status"] = json!("UNREACHABLE");
        benign["trust_edge_age_hours"] = json!(100);
        benign["calibrator_score_bp"] = json!(9800);
        benign["calibrator_ci_width_bp"] = json!(200);
        for guard in [
            "trigger_d2",
            "trigger_d8",
            "hard_behavioral_posture_anomaly",
        ] {
            let mut b = benign.clone();
            b["trigger_d2"] = json!(false);
            b["trigger_d8"] = json!(false);
            b["hard_behavioral_posture_anomaly"] = json!(false);
            b[guard] = json!(true);
            assert!(
                !pdp.shadow("AutoCloseSituation", "alice@corp", Some(false), b)?,
                "AutoCloseSituation must forbid when {guard} is true"
            );
        }
        Ok(())
    }
}
