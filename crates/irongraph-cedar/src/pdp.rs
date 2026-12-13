use crate::ast::{
    eval_expr, parse_cedar_bundle, AstEffect, ConditionKind, EntityMatch, EvalVal, PolicyStmt,
};
use crate::CedarTcbContext;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum SoarAction {
    AutoCloseSituation,
    ThrottleIntegrationEgress,
    EmitCaepSessionRevoked,
    RevokeOAuthClient,
    FreezeOidcTrustMutations,
    RevertEdgeCreation,
    OpenPathRemediationPR,
    ExecuteTier0Playbook,
    IsolateComputeHost,
    RevokeIdentityGlobal,
    EscalateHumanTier0Ic,
    EscalateIngestionOncall,
}

impl SoarAction {
    pub fn as_cedar_name(self) -> &'static str {
        match self {
            Self::AutoCloseSituation => "AutoCloseSituation",
            Self::ThrottleIntegrationEgress => "ThrottleIntegrationEgress",
            Self::EmitCaepSessionRevoked => "EmitCaepSessionRevoked",
            Self::RevokeOAuthClient => "RevokeOAuthClient",
            Self::FreezeOidcTrustMutations => "FreezeOidcTrustMutations",
            Self::RevertEdgeCreation => "RevertEdgeCreation",
            Self::OpenPathRemediationPR => "OpenPathRemediationPR",
            Self::ExecuteTier0Playbook => "ExecuteTier0Playbook",
            Self::IsolateComputeHost => "IsolateComputeHost",
            Self::RevokeIdentityGlobal => "RevokeIdentityGlobal",
            Self::EscalateHumanTier0Ic => "EscalateHumanTier0Ic",
            Self::EscalateIngestionOncall => "EscalateIngestionOncall",
        }
    }

    pub fn from_ladder_proposal(code: &str) -> Option<Self> {
        match code {
            "NO_ACTION_AUTO_CLOSE" => Some(Self::AutoCloseSituation),
            "THROTTLE_INTEGRATION_EGRESS" => Some(Self::ThrottleIntegrationEgress),
            "EMIT_CAEP_SESSION_REVOKED" => Some(Self::EmitCaepSessionRevoked),
            "REVOKE_OAUTH_CLIENT" => Some(Self::RevokeOAuthClient),
            "FREEZE_GITHUB_OIDC_TRUST_MUTATIONS" => Some(Self::FreezeOidcTrustMutations),
            "REVERT_EDGE_CREATION" => Some(Self::RevertEdgeCreation),
            "OPEN_PATH_REMEDIATION_PR" => Some(Self::OpenPathRemediationPR),
            "EXECUTE_TIER0_PLAYBOOK" => Some(Self::ExecuteTier0Playbook),
            "ESCALATE_HUMAN_TIER0_IC" => Some(Self::EscalateHumanTier0Ic),
            "ESCALATE_INGESTION_ONCALL" => Some(Self::EscalateIngestionOncall),
            _ => None,
        }
    }
}

/// Gate 2 & Gate 3 Rollout Autonomy Scope (§3.6).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AutonomyRolloutMode {
    ObserveOnlyShadow,
    Phase3AStabilization,
    Phase3BConvergence,
    Phase3CSteadyState,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CedarEffect {
    Permit,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CedarDecision {
    pub principal: String,
    pub action: SoarAction,
    pub resource: String,
    pub effect: CedarEffect,
    pub matched_policy_ids: Vec<String>,
    pub shadow_mode_simulated: bool,
    pub rollout_mode: AutonomyRolloutMode,
    pub policy_bundle_sha256: String,
    pub evaluated_at: DateTime<Utc>,
    pub rationale: String,
    /// Exact evaluated TCB context recorded per decision for immutable WORM audit parity.
    pub evaluated_context: CedarTcbContext,
}

/// Authoritative Cedar Policy Decision Point (§3.5).
/// Parses `track_a_v2.1.cedar` into an AST and executes the parsed policy statements directly
/// (zero hand-coded policy thresholds: editing the `.cedar` file directly changes evaluation!).
#[derive(Debug, Clone)]
pub struct CedarPolicyEngine {
    pub bundle_version: String,
    pub policy_source: String,
    pub policy_sha256: String,
    policies: Vec<PolicyStmt>,
}

impl CedarPolicyEngine {
    pub fn from_policy_source(
        bundle_version: impl Into<String>,
        policy_source: impl Into<String>,
    ) -> anyhow::Result<Self> {
        let src = policy_source.into();
        let policies = parse_cedar_bundle(&src)?;
        if policies.is_empty() {
            anyhow::bail!("Cedar policy bundle parsed zero policies");
        }
        let mut hasher = Sha256::new();
        hasher.update(src.as_bytes());
        let sha = hex::encode(hasher.finalize());
        Ok(Self {
            bundle_version: bundle_version.into(),
            policy_source: src,
            policy_sha256: sha,
            policies,
        })
    }

    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }

    fn context_to_map(ctx: &CedarTcbContext) -> HashMap<String, EvalVal> {
        let mut m = HashMap::new();
        m.insert(
            "reach_status".to_string(),
            EvalVal::Str(ctx.reach_status.clone()),
        );
        m.insert(
            "all_relevant_sources_fresh".to_string(),
            EvalVal::Bool(ctx.all_relevant_sources_fresh),
        );
        m.insert(
            "open_d4_in_region".to_string(),
            EvalVal::Bool(ctx.open_d4_in_region),
        );
        m.insert(
            "trust_edge_age_hours".to_string(),
            EvalVal::Int(ctx.trust_edge_age_hours as i64),
        );
        m.insert(
            "actor_probationary".to_string(),
            EvalVal::Bool(ctx.actor_probationary),
        );
        m.insert(
            "canary_touched".to_string(),
            EvalVal::Bool(ctx.canary_touched),
        );
        m.insert(
            "model_triage_class_benign".to_string(),
            EvalVal::Bool(ctx.model_triage_class_benign),
        );
        m.insert(
            "model_triage_class_tp".to_string(),
            EvalVal::Bool(ctx.model_triage_class_tp),
        );
        m.insert(
            "calibrator_score_bp".to_string(),
            EvalVal::Int(ctx.calibrator_score_bp as i64),
        );
        m.insert(
            "calibrator_ci_width_bp".to_string(),
            EvalVal::Int(ctx.calibrator_ci_width_bp as i64),
        );
        m.insert(
            "partition_actions_5m".to_string(),
            EvalVal::Int(ctx.partition_actions_5m as i64),
        );
        m.insert(
            "partition_action_budget_5m".to_string(),
            EvalVal::Int(ctx.partition_action_budget_5m as i64),
        );
        m.insert(
            "global_actions_5m".to_string(),
            EvalVal::Int(ctx.global_actions_5m as i64),
        );
        m.insert(
            "global_action_ceiling_5m".to_string(),
            EvalVal::Int(ctx.global_action_ceiling_5m as i64),
        );
        m.insert("trigger_d1".to_string(), EvalVal::Bool(ctx.trigger_d1));
        m.insert(
            "tcb_change_authorized".to_string(),
            EvalVal::Bool(ctx.tcb_change_authorized),
        );
        m.insert(
            "revert_is_reversible".to_string(),
            EvalVal::Bool(ctx.revert_is_reversible),
        );
        m.insert(
            "playbook_presigned_by_quorum".to_string(),
            EvalVal::Bool(ctx.playbook_presigned_by_quorum),
        );
        m.insert(
            "playbook_trigger_conditions_met".to_string(),
            EvalVal::Bool(ctx.playbook_trigger_conditions_met),
        );
        m.insert(
            "playbook_action_reversible".to_string(),
            EvalVal::Bool(ctx.playbook_action_reversible),
        );
        m.insert(
            "quorum_service_verified".to_string(),
            EvalVal::Bool(ctx.quorum_service_verified),
        );
        m.insert(
            "quorum_distinct_signers".to_string(),
            EvalVal::Int(ctx.quorum_distinct_signers as i64),
        );
        m.insert(
            "quorum_all_signers_tier0_ic".to_string(),
            EvalVal::Bool(ctx.quorum_all_signers_tier0_ic),
        );
        m
    }

    fn match_principal(constraint: &EntityMatch, principal: &str) -> bool {
        match constraint {
            EntityMatch::Any => true,
            EntityMatch::Eq { id, .. } | EntityMatch::In { id, .. } => {
                principal == id
                    || principal == format!("SOAR::ReasoningEngine::\"{id}\"")
                    || principal.starts_with(id)
            }
            EntityMatch::InSet(set) => set
                .iter()
                .any(|(_, id)| principal == id || principal.starts_with(id)),
        }
    }

    fn match_action(constraint: &EntityMatch, action: SoarAction) -> bool {
        let name = action.as_cedar_name();
        match constraint {
            EntityMatch::Any => true,
            EntityMatch::Eq { id, .. } | EntityMatch::In { id, .. } => id == name,
            EntityMatch::InSet(set) => set.iter().any(|(_, id)| id == name),
        }
    }

    fn match_resource(constraint: &EntityMatch, resource_is_tier0: bool) -> bool {
        match constraint {
            EntityMatch::Any => true,
            EntityMatch::In { entity_type, id } | EntityMatch::Eq { entity_type, id } => {
                entity_type == "AssetGroup" && id == "Tier0_ControlPlane" && resource_is_tier0
            }
            EntityMatch::InSet(set) => set.iter().any(|(et, id)| {
                et == "AssetGroup" && id == "Tier0_ControlPlane" && resource_is_tier0
            }),
        }
    }

    /// Evaluates `(principal, action, resource, TCB context)` strictly by interpreting the parsed
    /// Cedar AST statements with forbid-overrides-permit default-deny semantics.
    pub fn evaluate(
        &self,
        principal: &str,
        action: SoarAction,
        resource: &str,
        ctx: &CedarTcbContext,
        rollout_mode: AutonomyRolloutMode,
    ) -> CedarDecision {
        let ctx_map = Self::context_to_map(ctx);
        let mut matched_forbids = Vec::new();
        let mut matched_permits = Vec::new();

        for stmt in &self.policies {
            if !Self::match_principal(&stmt.principal, principal)
                || !Self::match_action(&stmt.action, action)
                || !Self::match_resource(&stmt.resource, ctx.resource_is_tier0_control_plane)
            {
                continue;
            }

            let cond_satisfied = match &stmt.condition {
                None => true,
                Some((kind, expr)) => {
                    match eval_expr(expr, &ctx_map, ctx.resource_is_tier0_control_plane) {
                        Ok(EvalVal::Bool(b)) => match kind {
                            ConditionKind::When => b,
                            ConditionKind::Unless => !b,
                        },
                        // Fail closed on any evaluation error!
                        _ => stmt.effect == AstEffect::Forbid,
                    }
                }
            };

            if cond_satisfied {
                match stmt.effect {
                    AstEffect::Forbid => matched_forbids.push(stmt.id.clone()),
                    AstEffect::Permit => matched_permits.push(stmt.id.clone()),
                }
            }
        }

        // Gate 3 TRE-Gated Autonomy Rollout Envelope check (§3.6 Gate 3)
        let rollout_allows = match rollout_mode {
            AutonomyRolloutMode::ObserveOnlyShadow => true,
            AutonomyRolloutMode::Phase3AStabilization => matches!(
                action,
                SoarAction::OpenPathRemediationPR
                    | SoarAction::AutoCloseSituation
                    | SoarAction::EscalateHumanTier0Ic
                    | SoarAction::EscalateIngestionOncall
            ),
            AutonomyRolloutMode::Phase3BConvergence => matches!(
                action,
                SoarAction::OpenPathRemediationPR
                    | SoarAction::AutoCloseSituation
                    | SoarAction::ThrottleIntegrationEgress
                    | SoarAction::EmitCaepSessionRevoked
                    | SoarAction::RevokeOAuthClient
                    | SoarAction::FreezeOidcTrustMutations
                    | SoarAction::RevertEdgeCreation
                    | SoarAction::EscalateHumanTier0Ic
                    | SoarAction::EscalateIngestionOncall
            ),
            AutonomyRolloutMode::Phase3CSteadyState => true,
        };

        if !rollout_allows {
            matched_forbids.push(format!("gate3_rollout_envelope_{rollout_mode:?}"));
        }

        let (effect, matched_policy_ids, rationale) = if !matched_forbids.is_empty() {
            (
                CedarEffect::Deny,
                matched_forbids.clone(),
                format!(
                    "Denied by parsed Cedar forbid policy: {:?}",
                    matched_forbids
                ),
            )
        } else if !matched_permits.is_empty() {
            (
                CedarEffect::Permit,
                matched_permits.clone(),
                format!("Permitted by parsed Cedar policy: {:?}", matched_permits),
            )
        } else {
            (
                CedarEffect::Deny,
                vec![],
                "Default deny: no parsed Cedar permit policy satisfied".to_string(),
            )
        };

        CedarDecision {
            principal: principal.to_string(),
            action,
            resource: resource.to_string(),
            effect,
            matched_policy_ids,
            shadow_mode_simulated: rollout_mode == AutonomyRolloutMode::ObserveOnlyShadow,
            rollout_mode,
            policy_bundle_sha256: self.policy_sha256.clone(),
            evaluated_at: Utc::now(),
            rationale,
            evaluated_context: ctx.clone(),
        }
    }
}
