use chrono::{DateTime, Utc};
use dashmap::DashMap;
use irongraph_contracts::ReachabilityStatus;
use irongraph_graph::{
    OpenGraphEngine, ReachabilityDeltaEvent, SpeculativeGateResult, SpeculativeGateVerdict,
    SpeculativeGraphGatekeeper, SpeculativePlanDiff,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PathRemediationState {
    Open,
    PrOpenedSpeculativeVerified,
    TicketMarkedDoneAwaitingCdc,
    ClosedVerified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathRemediationRecord {
    pub remediation_id: String,
    pub situation_uid: String,
    pub target_principal_id: String,
    pub cut_edge_ids: Vec<String>,
    pub pr_url: String,
    pub speculative_gate_result: SpeculativeGateResult,
    pub state: PathRemediationState,
    pub opened_at: DateTime<Utc>,
    pub closed_verified_at: Option<DateTime<Utc>>,
}

/// §1.7 Closed-Loop Path Management Engine (Permanently Severing Attack Paths).
/// Enforces Speculative Graph Gate verification on every remediation PR and guarantees that a
/// D1/D5 finding transitions to `CLOSED_VERIFIED` STRICTLY when CDC observes the edge deletion
/// and `graph.reachability.delta.v1` publishes the principal's transition to `UNREACHABLE`.
pub struct PathManagementLoop {
    records: DashMap<String, PathRemediationRecord>,
}

impl Default for PathManagementLoop {
    fn default() -> Self {
        Self::new()
    }
}

impl PathManagementLoop {
    pub fn new() -> Self {
        Self {
            records: DashMap::new(),
        }
    }

    /// Opens a speculatively gated IaC/IAM remediation PR proposing removal of `cut_edge_ids`.
    pub fn open_remediation_pr(
        &self,
        graph: &OpenGraphEngine,
        situation_uid: &str,
        target_principal_id: &str,
        cut_edge_ids: Vec<String>,
    ) -> PathRemediationRecord {
        let rem_id = format!("rem_{}", &Uuid::new_v4().simple().to_string()[..8]);
        let pr_id = format!("pr-irongraph-{rem_id}");
        let diff = SpeculativePlanDiff {
            pr_id: pr_id.clone(),
            added_nodes: vec![],
            added_edges: vec![],
            removed_edge_ids: cut_edge_ids.clone(),
            risk_acceptance: None,
        };
        let gate_res = SpeculativeGraphGatekeeper::evaluate(graph, &diff);
        let state = if gate_res.verdict == SpeculativeGateVerdict::Passed {
            PathRemediationState::PrOpenedSpeculativeVerified
        } else {
            PathRemediationState::Open
        };

        let rec = PathRemediationRecord {
            remediation_id: rem_id.clone(),
            situation_uid: situation_uid.to_string(),
            target_principal_id: target_principal_id.to_string(),
            cut_edge_ids,
            pr_url: format!("https://github.internal/sec-iac/pull/{pr_id}"),
            speculative_gate_result: gate_res,
            state,
            opened_at: Utc::now(),
            closed_verified_at: None,
        };
        self.records.insert(rem_id, rec.clone());
        rec
    }

    /// Marking a Jira/ITSM ticket "Done" NEVER closes the finding (§1.7 rule 5).
    /// Transitions only to `TicketMarkedDoneAwaitingCdc`.
    pub fn mark_ticket_done(&self, remediation_id: &str) -> Option<PathRemediationRecord> {
        let mut entry = self.records.get_mut(remediation_id)?;
        if entry.state != PathRemediationState::ClosedVerified {
            entry.state = PathRemediationState::TicketMarkedDoneAwaitingCdc;
        }
        Some(entry.clone())
    }

    /// Consumes `graph.reachability.delta.v1` events; transitions matching findings to `CLOSED_VERIFIED`
    /// strictly upon observing `new_status == UNREACHABLE`.
    pub fn process_reachability_deltas(
        &self,
        deltas: &[ReachabilityDeltaEvent],
    ) -> Vec<PathRemediationRecord> {
        let mut newly_closed = Vec::new();
        for d in deltas {
            if d.new_status != ReachabilityStatus::Unreachable {
                continue;
            }
            for mut entry in self.records.iter_mut() {
                if entry.target_principal_id == d.node_id
                    && entry.state != PathRemediationState::ClosedVerified
                {
                    entry.state = PathRemediationState::ClosedVerified;
                    entry.closed_verified_at = Some(Utc::now());
                    newly_closed.push(entry.clone());
                }
            }
        }
        newly_closed
    }

    pub fn list_all(&self) -> Vec<PathRemediationRecord> {
        self.records.iter().map(|r| r.value().clone()).collect()
    }

    pub fn get(&self, id: &str) -> Option<PathRemediationRecord> {
        self.records.get(id).map(|r| r.value().clone())
    }
}
