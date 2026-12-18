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
    "AgentClass",
    "EndpointAgentRuntime",
    "Workload",
    "MCPServer",
    "VendorIntegration",
    "BuildRunner",
];

/// Pre-Merge CI/CD Speculative Graph Gatekeeper (§1.3.6) & Remediation Cut Verifier (§1.7).
/// Cleanly separates:
/// 1. Preventive CI/CD PR Gating (`evaluate`): blocks reachability creation, additive min-cut erosion,
///    and cross-trust-boundary NHI escalations.
/// 2. Corrective Remediation Verification (`evaluate_remediation`): verifies that a non-empty set of
///    *existing* edges cleanly disconnects the intended `target_principal_id` to `UNREACHABLE` on fresh
///    state without exposing any new principals!
pub struct SpeculativeGraphGatekeeper;

impl SpeculativeGraphGatekeeper {
    /// Corrective remediation verification for §1.7 `OpenPathRemediationPR`:
    /// Proves that deleting `removed_edge_ids` (all of which MUST exist) disconnects `target_principal_id`
    /// to `UNREACHABLE` against fresh graph state without introducing any new Tier-0 paths.
    pub fn evaluate_remediation(
        replica: &OpenGraphEngine,
        pr_id: &str,
        target_principal_id: &str,
        removed_edge_ids: &[String],
    ) -> SpeculativeGateResult {
        let mut baseline = replica.clone();
        baseline.run_unbounded_sweep();
        let (old_cut_card, _) = baseline.global_min_cut();

        let mut block_reasons = Vec::new();
        if removed_edge_ids.is_empty() {
            block_reasons
                .push("Empty remediation cut: at least one existing edge is required".to_string());
        }
        let missing: Vec<&String> = removed_edge_ids
            .iter()
            .filter(|eid| baseline.get_edge(eid).is_none())
            .collect();
        if !missing.is_empty() {
            block_reasons.push(format!(
                "Invalid remediation cut: edge(s) {:?} do not exist in current graph revision {}",
                missing,
                baseline.graph_revision()
            ));
        }

        match baseline.get_node(target_principal_id) {
            None => block_reasons.push(format!(
                "Target principal '{target_principal_id}' not found in graph"
            )),
            Some(node)
                if !matches!(
                    node.tier0_reachability.status,
                    ReachabilityStatus::ReachableWithinHorizon | ReachabilityStatus::BeyondHorizon
                ) =>
            {
                block_reasons.push(format!(
                    "Cannot verify remediation without fresh baseline exposure for '{target_principal_id}'"
                ));
            }
            _ => {}
        }

        if !block_reasons.is_empty() {
            return SpeculativeGateResult {
                pr_id: pr_id.to_string(),
                verdict: SpeculativeGateVerdict::HardBlocked,
                newly_reachable_principals: Vec::new(),
                old_min_cut_cardinality: old_cut_card,
                new_min_cut_cardinality: old_cut_card,
                cross_trust_nhi_escalations: Vec::new(),
                rendered_control_chains: Vec::new(),
                block_reasons,
            };
        }

        let mut speculative = baseline.clone();
        for eid in removed_edge_ids {
            speculative.delete_edge(eid);
        }
        speculative.run_unbounded_sweep();
        let (new_cut_card, _) = speculative.global_min_cut();

        // Explicit remediation postcondition: intended target principal MUST now be UNREACHABLE!
        let target_after = speculative
            .get_node(target_principal_id)
            .map(|n| n.tier0_reachability.status)
            .unwrap_or(ReachabilityStatus::UnknownStale);
        let mut rendered_chains = Vec::new();
        if target_after != ReachabilityStatus::Unreachable {
            block_reasons.push(format!(
                "Incomplete remediation cut: target principal '{target_principal_id}' remains {:?} after removing {:?}",
                target_after, removed_edge_ids
            ));
            rendered_chains.extend(speculative.explain_shortest_paths(target_principal_id, 2));
        }

        // Also ensure zero new principals became reachable
        let mut newly_reachable = Vec::new();
        for node in speculative.all_nodes() {
            if speculative.is_tier0(&node.id) {
                continue;
            }
            let now_reach = matches!(
                node.tier0_reachability.status,
                ReachabilityStatus::ReachableWithinHorizon | ReachabilityStatus::BeyondHorizon
            );
            let was_reach = baseline
                .get_node(&node.id)
                .map(|n| {
                    matches!(
                        n.tier0_reachability.status,
                        ReachabilityStatus::ReachableWithinHorizon
                            | ReachabilityStatus::BeyondHorizon
                    )
                })
                .unwrap_or(false);
            if now_reach && !was_reach {
                newly_reachable.push(node.id.clone());
            }
        }
        if !newly_reachable.is_empty() {
            block_reasons.push(format!(
                "Remediation regression: {} principal(s) became newly reachable",
                newly_reachable.len()
            ));
        }

        let verdict = if block_reasons.is_empty() {
            SpeculativeGateVerdict::Passed
        } else {
            SpeculativeGateVerdict::HardBlocked
        };

        SpeculativeGateResult {
            pr_id: pr_id.to_string(),
            verdict,
            newly_reachable_principals: newly_reachable,
            old_min_cut_cardinality: old_cut_card,
            new_min_cut_cardinality: new_cut_card,
            cross_trust_nhi_escalations: Vec::new(),
            rendered_control_chains: rendered_chains,
            block_reasons,
        }
    }

    /// Preventive Pre-Merge CI/CD Graph Gating (§1.3.6).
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

        let invalid_admission = !speculative.admission_faults.is_empty()
            || diff
                .added_edges
                .iter()
                .any(|e| speculative.admission_fault(e).is_some());
        if invalid_admission {
            block_reasons.push("Unresolved graph admission fault".into());
        }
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

        // Criterion (b): Min-cut erosion when adding/mutating paths (pure removals that disconnect principals are valid remediation).
        let is_pure_removal = diff.added_edges.is_empty() && !diff.removed_edge_ids.is_empty();
        if !is_pure_removal && old_cut_card > 0 && new_cut_card < old_cut_card {
            block_reasons.push(format!(
                "Min-Cut Erosion: Tier-0 min-cut cardinality shrank from {old_cut_card} to {new_cut_card}"
            ));
        }

        // Criterion (c): Cross-trust-boundary NHI or MCP agent escalation edge.
        let mut cross_trust_nhi = Vec::new();
        for edge in &diff.added_edges {
            if !speculative.esr.is_control_edge(&edge.kind) {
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
        } else if invalid_admission {
            SpeculativeGateVerdict::HardBlocked
        } else if let Some(ra) = &diff.risk_acceptance {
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
