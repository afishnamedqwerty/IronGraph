use chrono::{DateTime, Utc};
use dashmap::DashMap;
use irongraph_contracts::ReachabilityStatus;
use irongraph_graph::{
    OpenGraphEngine, ReachabilityDeltaEvent, SpeculativeGateResult, SpeculativeGateVerdict,
    SpeculativeGraphGatekeeper,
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
    pub opened_graph_revision: u64,
    /// Populated strictly from a verified real SCM API response (never synthesized locally).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_url: Option<String>,
    pub speculative_gate_result: SpeculativeGateResult,
    pub state: PathRemediationState,
    pub opened_at: DateTime<Utc>,
    pub closed_verified_at: Option<DateTime<Utc>>,
}

/// Validates that a pull/merge request URL came from a real HTTPS SCM response rather than a
/// synthetic placeholder (IronGraph v4 Defect 12 hygiene).
pub fn validate_scm_pr_url(url: &str) -> anyhow::Result<()> {
    let trimmed = url.trim();
    anyhow::ensure!(
        trimmed.starts_with("https://"),
        "SCM PR URL must use https://"
    );
    let rest = &trimmed["https://".len()..];
    let (host, path) = rest
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("SCM PR URL missing path"))?;
    let host_lc = host.to_ascii_lowercase();
    anyhow::ensure!(
        !host_lc.is_empty()
            && !host_lc.ends_with(".internal")
            && !host_lc.ends_with(".local")
            && !host_lc.ends_with(".invalid")
            && host_lc != "localhost"
            && host_lc != "example.com"
            && !host_lc.ends_with(".example.com"),
        "synthetic or non-routable SCM host '{host}' rejected"
    );
    anyhow::ensure!(
        path.contains("/pull/") || path.contains("/merge_requests/"),
        "SCM PR URL must reference a pull or merge request path"
    );
    Ok(())
}

/// §1.7 Closed-Loop Path Management Engine (Permanently Severing Attack Paths).
/// Enforces corrective Speculative Remediation Cut verification on every PR (proving all proposed
/// cut edges exist AND disconnect `target_principal_id` to `UNREACHABLE`) and transitions a finding
/// to `CLOSED_VERIFIED` strictly upon observing CDC removal of a proposed cut edge transitioning
/// `target_principal_id` to `UNREACHABLE`.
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

    pub fn restore_record(&self, rec: PathRemediationRecord) {
        self.records.insert(rec.remediation_id.clone(), rec);
    }

    /// Opens a speculatively gated IaC/IAM remediation PR proposing removal of `cut_edge_ids`.
    pub fn open_remediation_pr(
        &self,
        graph: &OpenGraphEngine,
        situation_uid: &str,
        target_principal_id: &str,
        cut_edge_ids: Vec<String>,
    ) -> PathRemediationRecord {
        let rem_id = format!("rem_{}", Uuid::new_v4().simple());
        let pr_id = format!("pr-irongraph-{}", &rem_id[4..12]);
        let gate_res = SpeculativeGraphGatekeeper::evaluate_remediation(
            graph,
            &pr_id,
            target_principal_id,
            &cut_edge_ids,
        );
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
            opened_graph_revision: graph.graph_revision(),
            // Never fabricate a synthetic PR URL; attached strictly from a verified SCM API response.
            pr_url: None,
            speculative_gate_result: gate_res,
            state,
            opened_at: Utc::now(),
            closed_verified_at: None,
        };
        self.records.insert(rem_id, rec.clone());
        rec
    }

    /// Attaches a pull/merge request URL returned by a real SCM provider response (v4 Defect 12).
    pub fn attach_scm_pr_url(
        &self,
        remediation_id: &str,
        scm_pr_url: &str,
    ) -> anyhow::Result<PathRemediationRecord> {
        validate_scm_pr_url(scm_pr_url)?;
        let mut entry = self
            .records
            .get_mut(remediation_id)
            .ok_or_else(|| anyhow::anyhow!("remediation '{remediation_id}' not found"))?;
        entry.pr_url = Some(scm_pr_url.trim().to_string());
        Ok(entry.clone())
    }

    /// Marking a Jira/ITSM ticket "Done" NEVER closes the finding (§1.7 rule 5).
    /// Transitions only to `TicketMarkedDoneAwaitingCdc`.
    pub fn mark_ticket_done(&self, remediation_id: &str) -> Option<PathRemediationRecord> {
        let mut entry = self.records.get_mut(remediation_id)?;
        if entry.state == PathRemediationState::PrOpenedSpeculativeVerified {
            entry.state = PathRemediationState::TicketMarkedDoneAwaitingCdc;
        }
        Some(entry.clone())
    }

    /// Consumes `graph.reachability.delta.v1` events; transitions matching verified remediation records
    /// to `CLOSED_VERIFIED` strictly upon observing a transition from reachable -> `UNREACHABLE`
    /// caused by one of the record's proposed `cut_edge_ids`.
    pub fn process_reachability_deltas(
        &self,
        deltas: &[ReachabilityDeltaEvent],
    ) -> Vec<PathRemediationRecord> {
        let mut newly_closed = Vec::new();
        for d in deltas {
            if d.new_status != ReachabilityStatus::Unreachable
                || d.old_status == ReachabilityStatus::Unreachable
            {
                continue;
            }
            for mut entry in self.records.iter_mut() {
                let is_verified_pr = matches!(
                    entry.state,
                    PathRemediationState::PrOpenedSpeculativeVerified
                        | PathRemediationState::TicketMarkedDoneAwaitingCdc
                );
                let edge_matches = d
                    .causing_edge_id
                    .as_ref()
                    .map(|eid| entry.cut_edge_ids.iter().any(|c| c == eid))
                    .unwrap_or(false);

                if entry.target_principal_id == d.node_id
                    && is_verified_pr
                    && edge_matches
                    && entry.speculative_gate_result.verdict == SpeculativeGateVerdict::Passed
                    && matches!(
                        d.old_status,
                        ReachabilityStatus::ReachableWithinHorizon
                            | ReachabilityStatus::BeyondHorizon
                    )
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
