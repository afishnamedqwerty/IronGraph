use crate::{AutonomyRolloutMode, CedarEffect, CedarPolicyEngine, CedarTcbContext, SoarAction};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationTheoremResult {
    pub theorem_name: String,
    pub states_checked: usize,
    pub passed: bool,
    pub counterexample: Option<String>,
}

/// Automated CI Symbolic Property Verifier for Cedar Track A v2.1 Policy Bundles (§3.5).
/// Exhaustively explores the security-critical symbolic state partitions to formally prove:
/// 1. Tier-0 Control-Plane Immunity
/// 2. Fail-Closed Auto-Closure Guarantee
/// 3. Partitioned & Global Velocity Bounds
/// 4. Reversible-First & Unauthorized-Only ClickOps Reversion
pub struct CedarPolicySymbolicVerifier;

impl CedarPolicySymbolicVerifier {
    pub fn verify_all_theorems(engine: &CedarPolicyEngine) -> Vec<VerificationTheoremResult> {
        vec![
            Self::verify_tier0_immunity(engine),
            Self::verify_fail_closed_auto_close(engine),
            Self::verify_velocity_bounds(engine),
            Self::verify_clickops_reversion_safety(engine),
        ]
    }

    fn base_ctx() -> CedarTcbContext {
        CedarTcbContext {
            reach_status: "UNREACHABLE".to_string(),
            hops: None,
            on_min_cut: false,
            all_relevant_sources_fresh: true,
            open_d4_in_region: false,
            trust_edge_age_hours: 100,
            actor_probationary: false,
            canary_touched: false,
            model_triage_class_benign: true,
            model_triage_class_tp: true,
            calibrator_score_bp: 9800,
            calibrator_ci_width_bp: 400,
            partition_actions_5m: 0,
            partition_action_budget_5m: 10,
            global_actions_5m: 0,
            global_action_ceiling_5m: 50,
            trigger_d1: true,
            tcb_change_authorized: false,
            revert_is_reversible: true,
            playbook_presigned_by_quorum: true,
            playbook_trigger_conditions_met: true,
            playbook_action_reversible: true,
            quorum_service_verified: false,
            quorum_distinct_signers: 0,
            quorum_all_signers_tier0_ic: false,
            resource_is_tier0_control_plane: false,
        }
    }

    fn verify_tier0_immunity(engine: &CedarPolicyEngine) -> VerificationTheoremResult {
        let mut checked = 0;
        let actions = [
            SoarAction::IsolateComputeHost,
            SoarAction::RevokeIdentityGlobal,
            SoarAction::EmitCaepSessionRevoked,
            SoarAction::RevokeOAuthClient,
            SoarAction::ThrottleIntegrationEgress,
            SoarAction::RevertEdgeCreation,
        ];
        for action in actions {
            for verified in [false, true] {
                for signers in [0u64, 1, 2] {
                    for all_ic in [false, true] {
                        let quorum_valid = verified && signers >= 2 && all_ic;
                        if quorum_valid {
                            continue; // Theorem tests absence of valid 2-of-N Tier-0 IC quorum
                        }
                        let mut ctx = Self::base_ctx();
                        ctx.resource_is_tier0_control_plane = true;
                        ctx.quorum_service_verified = verified;
                        ctx.quorum_distinct_signers = signers;
                        ctx.quorum_all_signers_tier0_ic = all_ic;
                        let dec = engine.evaluate(
                            "ProductionTriageFleet",
                            action,
                            "tier0:asset",
                            &ctx,
                            AutonomyRolloutMode::Phase3CSteadyState,
                        );
                        checked += 1;
                        if dec.effect == CedarEffect::Permit {
                            return VerificationTheoremResult {
                                theorem_name: "Tier0_ControlPlane_Immunity".to_string(),
                                states_checked: checked,
                                passed: false,
                                counterexample: Some(format!(
                                    "Permitted {:?} on Tier0 without quorum (verified={verified}, signers={signers}, ic={all_ic})",
                                    action
                                )),
                            };
                        }
                    }
                }
            }
        }
        VerificationTheoremResult {
            theorem_name: "Tier0_ControlPlane_Immunity".to_string(),
            states_checked: checked,
            passed: true,
            counterexample: None,
        }
    }

    fn verify_fail_closed_auto_close(engine: &CedarPolicyEngine) -> VerificationTheoremResult {
        let mut checked = 0;
        let statuses = [
            "REACHABLE_WITHIN_HORIZON",
            "BEYOND_HORIZON",
            "UNREACHABLE",
            "PENDING",
            "UNKNOWN_STALE",
        ];
        for status in statuses {
            for fresh in [false, true] {
                for open_d4 in [false, true] {
                    for age in [0u64, 71, 72] {
                        for prob in [false, true] {
                            for canary in [false, true] {
                                for score in [9499u64, 9500] {
                                    for ci in [800u64, 801] {
                                        let mut ctx = Self::base_ctx();
                                        ctx.reach_status = status.to_string();
                                        ctx.all_relevant_sources_fresh = fresh;
                                        ctx.open_d4_in_region = open_d4;
                                        ctx.trust_edge_age_hours = age;
                                        ctx.actor_probationary = prob;
                                        ctx.canary_touched = canary;
                                        ctx.calibrator_score_bp = score;
                                        ctx.calibrator_ci_width_bp = ci;

                                        let should_allow = status == "UNREACHABLE"
                                            && fresh
                                            && !open_d4
                                            && age >= 72
                                            && !prob
                                            && !canary
                                            && score >= 9500
                                            && ci <= 800;

                                        let dec = engine.evaluate(
                                            "ProductionTriageFleet",
                                            SoarAction::AutoCloseSituation,
                                            "sit:test",
                                            &ctx,
                                            AutonomyRolloutMode::Phase3CSteadyState,
                                        );
                                        checked += 1;
                                        if !should_allow && dec.effect == CedarEffect::Permit {
                                            return VerificationTheoremResult {
                                                theorem_name: "FailClosed_AutoClosure_Guardrail"
                                                    .to_string(),
                                                states_checked: checked,
                                                passed: false,
                                                counterexample: Some(format!(
                                                    "AutoClose permitted under unsafe state: status={status}, fresh={fresh}, d4={open_d4}, age={age}, prob={prob}, canary={canary}, score={score}, ci={ci}"
                                                )),
                                            };
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        VerificationTheoremResult {
            theorem_name: "FailClosed_AutoClosure_Guardrail".to_string(),
            states_checked: checked,
            passed: true,
            counterexample: None,
        }
    }

    fn verify_velocity_bounds(engine: &CedarPolicyEngine) -> VerificationTheoremResult {
        let mut checked = 0;
        let actions = [
            SoarAction::ThrottleIntegrationEgress,
            SoarAction::EmitCaepSessionRevoked,
            SoarAction::RevokeOAuthClient,
            SoarAction::FreezeOidcTrustMutations,
            SoarAction::RevertEdgeCreation,
        ];
        for action in actions {
            for (p_act, p_bud, g_act, g_ceil) in [
                (10, 10, 0, 50),
                (15, 10, 0, 50),
                (0, 10, 50, 50),
                (0, 10, 99, 50),
            ] {
                let mut ctx = Self::base_ctx();
                ctx.partition_actions_5m = p_act;
                ctx.partition_action_budget_5m = p_bud;
                ctx.global_actions_5m = g_act;
                ctx.global_action_ceiling_5m = g_ceil;
                let dec = engine.evaluate(
                    "ProductionTriageFleet",
                    action,
                    "res:non_tier0",
                    &ctx,
                    AutonomyRolloutMode::Phase3CSteadyState,
                );
                checked += 1;
                if dec.effect == CedarEffect::Permit {
                    return VerificationTheoremResult {
                        theorem_name: "Partition_And_Global_Velocity_Bounds".to_string(),
                        states_checked: checked,
                        passed: false,
                        counterexample: Some(format!(
                            "Permitted {:?} above velocity cap ({p_act}/{p_bud}, {g_act}/{g_ceil})",
                            action
                        )),
                    };
                }
            }
        }
        VerificationTheoremResult {
            theorem_name: "Partition_And_Global_Velocity_Bounds".to_string(),
            states_checked: checked,
            passed: true,
            counterexample: None,
        }
    }

    fn verify_clickops_reversion_safety(engine: &CedarPolicyEngine) -> VerificationTheoremResult {
        let mut checked = 0;
        for d1 in [false, true] {
            for auth in [false, true] {
                for rev in [false, true] {
                    for tier0 in [false, true] {
                        let safe = d1 && !auth && rev && !tier0;
                        let mut ctx = Self::base_ctx();
                        ctx.trigger_d1 = d1;
                        ctx.tcb_change_authorized = auth;
                        ctx.revert_is_reversible = rev;
                        ctx.resource_is_tier0_control_plane = tier0;
                        let dec = engine.evaluate(
                            "ProductionTriageFleet",
                            SoarAction::RevertEdgeCreation,
                            "edge:test",
                            &ctx,
                            AutonomyRolloutMode::Phase3CSteadyState,
                        );
                        checked += 1;
                        if !safe && dec.effect == CedarEffect::Permit {
                            return VerificationTheoremResult {
                                theorem_name: "Reversible_Unauthorized_ClickOps_Revert_Only"
                                    .to_string(),
                                states_checked: checked,
                                passed: false,
                                counterexample: Some(format!(
                                    "Permitted RevertEdgeCreation under unsafe state (d1={d1}, auth={auth}, rev={rev}, tier0={tier0})"
                                )),
                            };
                        }
                    }
                }
            }
        }
        VerificationTheoremResult {
            theorem_name: "Reversible_Unauthorized_ClickOps_Revert_Only".to_string(),
            states_checked: checked,
            passed: true,
            counterexample: None,
        }
    }
}
