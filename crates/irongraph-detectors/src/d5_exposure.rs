use crate::PostureFinding;
use chrono::Utc;
use irongraph_contracts::{ReachabilityStatus, TreGatePhase};
use irongraph_graph::OpenGraphEngine;
use std::collections::HashMap;
use uuid::Uuid;

/// D5 — Exposure Drift Posture Detector (§1.4 D5).
/// Computes estate-wide TRE, Tier-0 minimum edge-cut cardinality, reachable principals stratified by kind,
/// overdue risk acceptances, and the authoritative D3 TRE Gate Phase.
pub struct D5ExposureDriftDetector;

impl D5ExposureDriftDetector {
    pub fn compute_posture_snapshot(graph: &mut OpenGraphEngine) -> PostureFinding {
        graph.run_unbounded_sweep();
        let now = Utc::now();
        let (tre_ratio, reachable_non_t0, total_non_t0) = graph.compute_tre();
        let (unknown_stale_count, pending_count) = graph.compute_unknown_counts();
        let (min_cut_card, cut_edges) = graph.global_min_cut();
        let mut min_cut_edge_ids: Vec<String> = cut_edges.iter().cloned().collect();
        min_cut_edge_ids.sort();

        // Freeze TRE phase promotion whenever estate is empty or visibility is degraded (stale/pending)
        let tre_gate_phase = if total_non_t0 == 0
            || unknown_stale_count > 0
            || pending_count > 0
            || !graph.admission_faults.is_empty()
        {
            TreGatePhase::Phase1Tight
        } else {
            TreGatePhase::from_tre_ratio(tre_ratio)
        };

        let mut reachable_by_kind: HashMap<String, usize> = HashMap::new();
        for node in graph.all_nodes() {
            if !graph.tre_eligible(node) {
                continue;
            }
            if matches!(
                node.tier0_reachability.status,
                ReachabilityStatus::ReachableWithinHorizon | ReachabilityStatus::BeyondHorizon
            ) {
                let primary_kind = node
                    .kinds
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "Unknown".to_string());
                *reachable_by_kind.entry(primary_kind).or_insert(0) += 1;
            }
        }

        let mut overdue_risk_acceptance_edge_ids: Vec<String> = graph
            .all_edges()
            .filter(|e| {
                e.risk_acceptance_expires_at
                    .map(|exp| exp < now)
                    .unwrap_or(false)
            })
            .map(|e| e.edge_id.clone())
            .collect();
        overdue_risk_acceptance_edge_ids.sort();

        PostureFinding {
            finding_id: format!("d5_{}", Uuid::new_v4().simple()),
            snapshot_at: now,
            tre_ratio,
            reachable_non_tier0_count: reachable_non_t0,
            total_non_tier0_count: total_non_t0,
            unknown_stale_count,
            pending_count,
            tre_gate_phase,
            min_cut_cardinality: min_cut_card,
            min_cut_edge_ids,
            reachable_by_kind,
            overdue_risk_acceptance_edge_ids,
        }
    }
}
