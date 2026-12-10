use crate::{ExplainedPath, OpenGraphEdge, OpenGraphEngine, OpenGraphNode};
use chrono::{DateTime, Duration, Utc};
use irongraph_contracts::ReachabilityStatus;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRiskAcceptance {
    pub signers: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub ticket_id: String,
    pub justification: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeculativePlanDiff {
    pub pr_id: String,
    pub added_nodes: Vec<OpenGraphNode>,
    pub added_edges: Vec<OpenGraphEdge>,
    pub removed_edge_ids: Vec<String>,
    pub risk_acceptance: Option<SignedRiskAcceptance>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SpeculativeGateVerdict {
    Passed,
    HardBlocked,
    ExceptionSigned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeculativeGateResult {
    pub pr_id: String,
    pub verdict: SpeculativeGateVerdict,
    pub newly_reachable_principals: Vec<String>,
    pub old_min_cut_cardinality: usize,
    pub new_min_cut_cardinality: usize,
    pub cross_trust_nhi_escalations: Vec<String>,
    pub rendered_control_chains: Vec<ExplainedPath>,
    pub block_reasons: Vec<String>,
}

const NHI_AND_MCP_KINDS: &[&str] = &[
    "OAuthApp",
    "AWSRole",
    "GCPServiceAccount",
    "AzureServicePrincipal",
    "LLMAgent",
    "MCPServer",
    "VendorIntegration",
    "BuildRunner",
];

/// Pre-Merge CI/CD Speculative Graph Gatekeeper (§1.3.6).
/// Clones a copy-on-write snapshot of the Read Replica, applies proposed IaC/IAM diffs,
/// runs unbounded reachability + Tier-0 min-cut, and hard-blocks on (a) reachability creation,
/// (b) min-cut erosion, or (c) cross-trust-boundary NHI/MCP escalation. Never gates on path counts.
pub struct SpeculativeGraphGatekeeper;

impl SpeculativeGraphGatekeeper {
    pub fn evaluate(
        replica: &OpenGraphEngine,
        diff: &SpeculativePlanDiff,
    ) -> SpeculativeGateResult {
        let mut baseline = replica.clone();
        baseline.run_unbounded_sweep();
        let (old_cut_card, _) = baseline.global_min_cut();

        let mut speculative = baseline.clone();
        for node in &diff.added_nodes {
            speculative.upsert_node(node.clone());
        }
        for edge in &diff.added_edges {
            speculative.upsert_edge(edge.clone());
        }
        for eid in &diff.removed_edge_ids {
            speculative.delete_edge(eid);
        }
        speculative.run_unbounded_sweep();
        let (new_cut_card, _) = speculative.global_min_cut();

        let mut newly_reachable = Vec::new();
        let mut rendered_chains = Vec::new();
        let mut block_reasons = Vec::new();

        // Criterion (a): Any non-Tier-0 principal transitions from UNREACHABLE (or newly introduced) to reachable.
        for node in speculative.all_nodes() {
            if speculative.is_tier0(&node.id) {
                continue;
            }
            let now_reachable = matches!(
                node.tier0_reachability.status,
                ReachabilityStatus::ReachableWithinHorizon | ReachabilityStatus::BeyondHorizon
            );
            let was_reachable = baseline
                .get_node(&node.id)
                .map(|n| {
                    matches!(
                        n.tier0_reachability.status,
                        ReachabilityStatus::ReachableWithinHorizon
                            | ReachabilityStatus::BeyondHorizon
                    )
                })
                .unwrap_or(false);

            if now_reachable && !was_reachable {
                newly_reachable.push(node.id.clone());
                let paths = speculative.explain_shortest_paths(&node.id, 1);
                rendered_chains.extend(paths);
            }
        }
        newly_reachable.sort();

        if !newly_reachable.is_empty() {
            block_reasons.push(format!(
                "Reachability Creation: {} non-Tier-0 principal(s) became reachable to Tier-0",
                newly_reachable.len()
            ));
        }

        // Criterion (b): Tier-0 minimum edge-cut cardinality decreases (when a cut existed).
        if old_cut_card > 0 && new_cut_card < old_cut_card && !newly_reachable.is_empty()
            || (old_cut_card > 0 && new_cut_card > 0 && new_cut_card < old_cut_card)
        {
            block_reasons.push(format!(
                "Min-Cut Erosion: Tier-0 min-cut cardinality shrank from {old_cut_card} to {new_cut_card}"
            ));
        }

        // Criterion (c): Cross-trust-boundary NHI or MCP agent escalation edge.
        let mut cross_trust_nhi = Vec::new();
        for edge in &diff.added_edges {
            if !edge.is_control_edge {
                continue;
            }
            let from_node = speculative.get_node(&edge.start);
            let to_node = speculative.get_node(&edge.end);
            if let (Some(f), Some(t)) = (from_node, to_node) {
                let is_nhi = f
                    .kinds
                    .iter()
                    .any(|k| NHI_AND_MCP_KINDS.contains(&k.as_str()));
                let crosses_boundary = match (&f.trust_boundary, &t.trust_boundary) {
                    (Some(a), Some(b)) => a != b,
                    _ => false,
                };
                if is_nhi && crosses_boundary {
                    cross_trust_nhi.push(edge.edge_id.clone());
                }
            }
        }
        if !cross_trust_nhi.is_empty() {
            block_reasons.push(format!(
                "Cross-Trust NHI Escalation: {} new cross-boundary control edge(s)",
                cross_trust_nhi.len()
            ));
        }

        let verdict = if block_reasons.is_empty() {
            SpeculativeGateVerdict::Passed
        } else if let Some(ra) = &diff.risk_acceptance {
            // Dual-signed, time-boxed <= 30 days risk acceptance override (§1.3.6)
            let distinct: HashSet<&str> = ra.signers.iter().map(|s| s.as_str()).collect();
            let now = Utc::now();
            if distinct.len() >= 2
                && ra.expires_at > now
                && ra.expires_at <= now + Duration::days(30)
            {
                SpeculativeGateVerdict::ExceptionSigned
            } else {
                block_reasons.push(
                    "Invalid Risk Acceptance: requires >=2 distinct signers and expiry <= 30 days"
                        .to_string(),
                );
                SpeculativeGateVerdict::HardBlocked
            }
        } else {
            SpeculativeGateVerdict::HardBlocked
        };

        SpeculativeGateResult {
            pr_id: diff.pr_id.clone(),
            verdict,
            newly_reachable_principals: newly_reachable,
            old_min_cut_cardinality: old_cut_card,
            new_min_cut_cardinality: new_cut_card,
            cross_trust_nhi_escalations: cross_trust_nhi,
            rendered_control_chains: rendered_chains,
            block_reasons,
        }
    }
}
