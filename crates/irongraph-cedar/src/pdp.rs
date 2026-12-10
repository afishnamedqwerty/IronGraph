use crate::CedarTcbContext;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
}

impl SoarAction {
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
            _ => None,
        }
    }
}

/// Gate 2 & Gate 3 Rollout Autonomy Scope (§3.6).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AutonomyRolloutMode {
    /// Gate 2: 30-day Shadow Mode — simulate PDP, execute ZERO live actions.
    ObserveOnlyShadow,
    /// Gate 3A (TRE > 15%): OpenPathRemediationPR + AutoCloseSituation for verified UNREACHABLE leaves only.
    Phase3AStabilization,
    /// Gate 3B (5% <= TRE <= 15%): Add autonomous reversible containment & non-Tier-0 ClickOps revert.
    Phase3BConvergence,
    /// Gate 3C (TRE < 5%): Full Track A v2.1 policy bundle including pre-signed Tier-0 break-glass.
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
}

/// Deterministic Amazon Cedar Track A v2.1 Policy Decision Point (§3.5).
/// Loads & verifies `track_a_v2.1.cedar` and enforces exact Cedar forbid-overrides-permit default-deny semantics.
#[derive(Debug, Clone)]
pub struct CedarPolicyEngine {
    pub bundle_version: String,
    pub policy_source: String,
    pub policy_sha256: String,
}

impl CedarPolicyEngine {
    pub fn from_policy_source(
        bundle_version: impl Into<String>,
        policy_source: impl Into<String>,
    ) -> anyhow::Result<Self> {
        let src = policy_source.into();
        // Verify all 6 Track A v2.1 policy blocks are present in the loaded Cedar policy bundle
        for required_token in [
            "AutoCloseSituation",
            "ThrottleIntegrationEgress",
            "RevertEdgeCreation",
            "OpenPathRemediationPR",
            "ExecuteTier0Playbook",
            "Tier0_ControlPlane",
        ] {
            if !src.contains(required_token) {
                anyhow::bail!(
                    "Cedar policy bundle missing mandatory Track A v2.1 clause '{required_token}'"
                );
            }
        }
        let mut hasher = Sha256::new();
        hasher.update(src.as_bytes());
        let sha = hex::encode(hasher.finalize());
        Ok(Self {
            bundle_version: bundle_version.into(),
            policy_source: src,
            policy_sha256: sha,
        })
    }

    /// Evaluates a `(principal, action, resource, TCB context)` tuple under Cedar Track A v2.1 semantics.
    pub fn evaluate(
        &self,
        principal: &str,
        action: SoarAction,
        resource: &str,
        ctx: &CedarTcbContext,
        rollout_mode: AutonomyRolloutMode,
    ) -> CedarDecision {
        let mut matched_forbids = Vec::new();
        let mut matched_permits = Vec::new();

        // Only principals in SOAR::ReasoningEngine::"ProductionTriageFleet" are matched by Track A policies
        let in_fleet = principal == "SOAR::ReasoningEngine::\"ProductionTriageFleet\""
            || principal.starts_with("ProductionTriageFleet");

        if in_fleet {
            // Policy 1 (FORBID): Strict Fail-Closed Auto-Closure Guardrail
            if action == SoarAction::AutoCloseSituation {
                let unless_ok = ctx.reach_status == "UNREACHABLE"
                    && ctx.all_relevant_sources_fresh
                    && !ctx.open_d4_in_region
                    && ctx.trust_edge_age_hours >= 72
                    && !ctx.actor_probationary
                    && !ctx.canary_touched
                    && ctx.model_triage_class_benign
                    && ctx.calibrator_score_bp >= 9500
                    && ctx.calibrator_ci_width_bp <= 800;
                if !unless_ok {
                    matched_forbids.push("policy1_forbid_auto_close_guardrail".to_string());
                }
                if ctx.model_triage_class_benign {
                    matched_permits.push("policy1_permit_auto_close".to_string());
                }
            }

            // Policy 2 (PERMIT): Autonomous Reversible-First Containment (Non-Tier-0, Velocity Bounded)
            if matches!(
                action,
                SoarAction::ThrottleIntegrationEgress
                    | SoarAction::EmitCaepSessionRevoked
                    | SoarAction::RevokeOAuthClient
                    | SoarAction::FreezeOidcTrustMutations
            ) {
                let when_ok = ctx.model_triage_class_tp
                    && ctx.calibrator_score_bp >= 9400
                    && ctx.calibrator_ci_width_bp <= 1000
                    && ctx.partition_actions_5m < ctx.partition_action_budget_5m
                    && ctx.global_actions_5m < ctx.global_action_ceiling_5m
                    && !ctx.resource_is_tier0_control_plane;
                if when_ok {
                    matched_permits.push("policy2_permit_reversible_containment".to_string());
                }
            }

            // Policy 3 (PERMIT): Autonomous Unauthorized Path Reversion (D1 ClickOps Non-Tier-0 Only)
            if action == SoarAction::RevertEdgeCreation {
                let when_ok = ctx.trigger_d1
                    && !ctx.tcb_change_authorized
                    && ctx.revert_is_reversible
                    && ctx.calibrator_score_bp >= 9400
                    && ctx.partition_actions_5m < ctx.partition_action_budget_5m
                    && ctx.global_actions_5m < ctx.global_action_ceiling_5m
                    && !ctx.resource_is_tier0_control_plane;
                if when_ok {
                    matched_permits.push("policy3_permit_revert_clickops".to_string());
                }
            }

            // Policy 4 (PERMIT): Advisory Path Remediation PR (Always Allowed)
            if action == SoarAction::OpenPathRemediationPR {
                matched_permits.push("policy4_permit_open_remediation_pr".to_string());
            }

            // Policy 5 (PERMIT): Tier-0 Pre-Signed Reversible Break-Glass Playbooks
            if action == SoarAction::ExecuteTier0Playbook && ctx.resource_is_tier0_control_plane {
                let when_ok = ctx.playbook_presigned_by_quorum
                    && ctx.playbook_trigger_conditions_met
                    && ctx.playbook_action_reversible
                    && ctx.global_actions_5m < ctx.global_action_ceiling_5m;
                if when_ok {
                    matched_permits.push("policy5_permit_tier0_presigned_playbook".to_string());
                }
            }

            // Policy 6 (FORBID): Hard Tier-0 Control-Plane Immunity Lock (2-of-N FIDO2 Quorum Required)
            if ctx.resource_is_tier0_control_plane
                && matches!(
                    action,
                    SoarAction::IsolateComputeHost
                        | SoarAction::RevokeIdentityGlobal
                        | SoarAction::EmitCaepSessionRevoked
                )
            {
                let unless_quorum = ctx.quorum_service_verified
                    && ctx.quorum_distinct_signers >= 2
                    && ctx.quorum_all_signers_tier0_ic;
                if !unless_quorum {
                    matched_forbids.push("policy6_forbid_tier0_immunity_lock".to_string());
                }
            }
        }

        // Gate 3 TRE-Gated Autonomy Rollout Envelope check (§3.6 Gate 3)
        let rollout_allows = match rollout_mode {
            AutonomyRolloutMode::ObserveOnlyShadow => true, // Simulated only
            AutonomyRolloutMode::Phase3AStabilization => matches!(
                action,
                SoarAction::OpenPathRemediationPR | SoarAction::AutoCloseSituation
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
            ),
            AutonomyRolloutMode::Phase3CSteadyState => true,
        };

        if !rollout_allows {
            matched_forbids.push(format!("gate3_rollout_envelope_{rollout_mode:?}"));
        }

        // Cedar Core Semantics: Forbid ALWAYS overrides Permit; default is Deny.
        let (effect, matched_policy_ids, rationale) = if !matched_forbids.is_empty() {
            (
                CedarEffect::Deny,
                matched_forbids.clone(),
                format!("Denied by explicit forbid policy: {:?}", matched_forbids),
            )
        } else if !matched_permits.is_empty() {
            (
                CedarEffect::Permit,
                matched_permits.clone(),
                format!("Permitted by policy: {:?}", matched_permits),
            )
        } else {
            (
                CedarEffect::Deny,
                vec![],
                "Default deny: no Cedar permit policy satisfied".to_string(),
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
        }
    }
}
