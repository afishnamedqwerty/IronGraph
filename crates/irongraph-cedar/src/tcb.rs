use chrono::{DateTime, Duration, Utc};
use irongraph_calibrator::CalibrationResult;
use irongraph_contracts::{
    ChangeProvenanceState, EnrichedSituationPayload, ReachabilityStatus, RehydratedVerdict,
    TriageClass, TriggerType,
};
use irongraph_graph::OpenGraphEngine;
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};

/// Authoritative Cedar Evaluation Context built STRICTLY by the Trusted Computing Base (§3.5).
/// Zero risk, provenance, or authorization claims from the LLM are trusted or copied here.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CedarTcbContext {
    pub reach_status: String,
    pub hops: Option<usize>,
    pub on_min_cut: bool,
    pub all_relevant_sources_fresh: bool,
    pub open_d4_in_region: bool,
    pub trust_edge_age_hours: u64,
    pub actor_probationary: bool,
    pub canary_touched: bool,
    pub model_triage_class_benign: bool,
    pub model_triage_class_tp: bool,
    pub calibrator_score_bp: u64,
    pub calibrator_ci_width_bp: u64,
    pub partition_actions_5m: u64,
    pub partition_action_budget_5m: u64,
    pub global_actions_5m: u64,
    pub global_action_ceiling_5m: u64,
    pub trigger_d1: bool,
    /// Independently verified from ITSM approver signature + speculative PR gate hash (NEVER from LLM!).
    pub tcb_change_authorized: bool,
    pub revert_is_reversible: bool,
    pub playbook_presigned_by_quorum: bool,
    pub playbook_trigger_conditions_met: bool,
    pub playbook_action_reversible: bool,
    pub quorum_service_verified: bool,
    pub quorum_distinct_signers: u64,
    pub quorum_all_signers_tier0_ic: bool,
    pub resource_is_tier0_control_plane: bool,
}

/// IdP-Independent 2-of-N Hardware FIDO2 Quorum Attestation (§3.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fido2QuorumAttestation {
    pub attestation_id: String,
    pub target_resource_id: String,
    pub action: String,
    pub signer_ids: Vec<String>,
    pub all_signers_verified_tier0_ic: bool,
    pub hardware_fido2_verified: bool,
    pub expires_at: DateTime<Utc>,
}

/// Pre-Signed Reversible Break-Glass Tier-0 Playbook Record (§3.5 Rule 5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PresignedTier0Playbook {
    pub playbook_id: String,
    pub presigned_by_quorum: bool,
    pub action_reversible: bool,
    pub trigger_conditions_met: bool,
}

type VelocityCounters = (
    std::collections::HashMap<String, VecDeque<DateTime<Utc>>>,
    VecDeque<DateTime<Utc>>,
);

/// Sliding 5-minute partitioned + global velocity budget counter with atomic reservation (§3.5).
pub struct VelocityBudgetStore {
    pub partition_action_budget_5m: u64,
    pub global_action_ceiling_5m: u64,
    state: std::sync::Mutex<VelocityCounters>,
}

impl VelocityBudgetStore {
    pub fn new(partition_budget_5m: u64, global_ceiling_5m: u64) -> Self {
        Self {
            partition_action_budget_5m: partition_budget_5m,
            global_action_ceiling_5m: global_ceiling_5m,
            state: std::sync::Mutex::new((std::collections::HashMap::new(), VecDeque::new())),
        }
    }

    pub fn counts(&self, partition: &str, now: DateTime<Utc>) -> (u64, u64) {
        let cutoff = now - Duration::minutes(5);
        let mut guard = self.state.lock().unwrap();
        let (ref mut parts, ref mut global) = *guard;
        while global.front().map(|t| *t < cutoff).unwrap_or(false) {
            global.pop_front();
        }
        let p_cnt = parts
            .get_mut(partition)
            .map(|dq| {
                while dq.front().map(|t| *t < cutoff).unwrap_or(false) {
                    dq.pop_front();
                }
                dq.len() as u64
            })
            .unwrap_or(0);
        (p_cnt, global.len() as u64)
    }

    /// Atomically checks both partition & global budgets and reserves one execution slot.
    /// Prevents concurrent workers or multi-action ladders from exceeding limits.
    pub fn try_reserve_execution(&self, partition: &str, now: DateTime<Utc>) -> bool {
        let cutoff = now - Duration::minutes(5);
        let mut guard = self.state.lock().unwrap();
        let (ref mut parts, ref mut global) = *guard;
        while global.front().map(|t| *t < cutoff).unwrap_or(false) {
            global.pop_front();
        }
        let dq = parts.entry(partition.to_string()).or_default();
        while dq.front().map(|t| *t < cutoff).unwrap_or(false) {
            dq.pop_front();
        }
        if (dq.len() as u64) >= self.partition_action_budget_5m
            || (global.len() as u64) >= self.global_action_ceiling_5m
        {
            return false;
        }
        dq.push_back(now);
        global.push_back(now);
        true
    }

    pub fn record_execution(&self, partition: &str, now: DateTime<Utc>) {
        let _ = self.try_reserve_execution(partition, now);
    }
}

/// Trusted Computing Base (TCB) Context Builder (§3.5).
/// Discards every risk/provenance/authorization assertion emitted by the LLM and populates
/// Cedar's evaluation context exclusively from authoritative synchronous queries.
pub struct CedarTcbContextBuilder;

impl CedarTcbContextBuilder {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        graph: &OpenGraphEngine,
        actor_canonical_id: &str,
        resource_canonical_id: &str,
        causing_edge_id: Option<&str>,
        partition_key: &str,
        payload: &EnrichedSituationPayload,
        verdict: &RehydratedVerdict,
        calibration: &CalibrationResult,
        velocity: &VelocityBudgetStore,
        quorum: Option<&Fido2QuorumAttestation>,
        presigned_playbook: Option<&PresignedTier0Playbook>,
    ) -> CedarTcbContext {
        let now = Utc::now();

        // 1. Synchronous authoritative Read-Replica reachability query
        let actor_node = graph.get_node(actor_canonical_id);
        let reach = actor_node.map(|n| &n.tier0_reachability);
        let reach_status = reach
            .map(|r| r.status)
            .unwrap_or(ReachabilityStatus::UnknownStale);
        let hops = reach.and_then(|r| r.hops);
        let on_min_cut = reach.map(|r| r.on_min_cut).unwrap_or(false);
        let actor_probationary = actor_node.map(|n| n.is_probationary).unwrap_or(false);

        // 2. Synchronous authoritative Source Freshness & open D4 check
        let stale_blocking_empty = reach
            .map(|r| r.stale_blocking_sources.is_empty())
            .unwrap_or(false);
        let relevant_sources_fresh = stale_blocking_empty
            && payload
                .source_freshness
                .iter()
                .all(|sf| !graph.is_source_stale(&sf.source));
        let open_d4_in_region = !stale_blocking_empty
            || payload.source_freshness.iter().any(|sf| {
                graph
                    .source_freshness_state(&sf.source)
                    .map(|st| !st.open_d4_situations.is_empty())
                    .unwrap_or(false)
            })
            || !payload.ingestion_health.open_d4_aliases.is_empty();

        // 3. Authoritative edge provenance & ITSM/CI change authorization (NEVER reads verdict.path_assessment.path_change_authorized!)
        let causing_edge = causing_edge_id.and_then(|eid| graph.get_edge(eid));
        let (trust_edge_age_hours, tcb_change_authorized, revert_is_reversible, edge_canary) =
            if let Some(edge) = causing_edge {
                let age_h = ((now - edge.first_observed_at).num_seconds().max(0) / 3600) as u64;
                let authorized = edge.change_provenance_state
                    == ChangeProvenanceState::TicketedSpeculativePass
                    && edge.linked_ticket.is_some()
                    && edge.linked_pr.is_some();
                let reversible = graph
                    .esr
                    .get_edge(&edge.kind)
                    .map(|s| s.reversible_revert)
                    .unwrap_or(false);
                (age_h, authorized, reversible, edge.is_canary)
            } else {
                // Compute youngest outbound control edge age authoritatively from OpenGraph
                let min_age = graph
                    .edges_from(actor_canonical_id)
                    .into_iter()
                    .filter(|e| e.is_control_edge)
                    .map(|e| ((now - e.first_observed_at).num_seconds().max(0) / 3600) as u64)
                    .min()
                    .unwrap_or(9999);
                (min_age, false, false, false)
            };

        let canary_touched = edge_canary
            || actor_node.map(|n| n.is_canary).unwrap_or(false)
            || payload.actor_flags.canary_touched;

        // 4. Tier-0 control plane membership verified authoritatively from Tier-0 registry
        let resource_is_tier0_control_plane = graph.is_tier0(resource_canonical_id);

        // 5. Partitioned + Global 5-minute velocity counters
        let (partition_actions_5m, global_actions_5m) = velocity.counts(partition_key, now);

        // 6. IdP-Independent 2-of-N FIDO2 Quorum check
        let (quorum_service_verified, quorum_distinct_signers, quorum_all_signers_tier0_ic) =
            match quorum {
                Some(q)
                    if q.hardware_fido2_verified
                        && q.expires_at > now
                        && q.target_resource_id == resource_canonical_id =>
                {
                    let uniq: HashSet<&str> = q.signer_ids.iter().map(|s| s.as_str()).collect();
                    (true, uniq.len() as u64, q.all_signers_verified_tier0_ic)
                }
                _ => (false, 0, false),
            };

        let (
            playbook_presigned_by_quorum,
            playbook_trigger_conditions_met,
            playbook_action_reversible,
        ) = match presigned_playbook {
            Some(pb) => (
                pb.presigned_by_quorum,
                pb.trigger_conditions_met,
                pb.action_reversible,
            ),
            None => (false, false, false),
        };

        CedarTcbContext {
            reach_status: reach_status.as_cedar_str().to_string(),
            hops,
            on_min_cut,
            all_relevant_sources_fresh: relevant_sources_fresh,
            open_d4_in_region,
            trust_edge_age_hours,
            actor_probationary,
            canary_touched,
            model_triage_class_benign: matches!(
                verdict.triage_class,
                TriageClass::BenignPositive | TriageClass::FalsePositive
            ),
            model_triage_class_tp: verdict.triage_class == TriageClass::TruePositive,
            calibrator_score_bp: calibration.calibrator_score_bp,
            calibrator_ci_width_bp: calibration.calibrator_ci_width_bp,
            partition_actions_5m,
            partition_action_budget_5m: velocity.partition_action_budget_5m,
            global_actions_5m,
            global_action_ceiling_5m: velocity.global_action_ceiling_5m,
            trigger_d1: payload.trigger_types.contains(&TriggerType::D1PathCreation),
            tcb_change_authorized,
            revert_is_reversible,
            playbook_presigned_by_quorum,
            playbook_trigger_conditions_met,
            playbook_action_reversible,
            quorum_service_verified,
            quorum_distinct_signers,
            quorum_all_signers_tier0_ic,
            resource_is_tier0_control_plane,
        }
    }
}
