use crate::DetectorFinding;
use chrono::Utc;
use irongraph_contracts::{OcsfEvent, ReachabilityStatus, TreGatePhase, TriggerType};
use irongraph_graph::{OpenGraphEngine, ReachabilityDeltaEvent};
use uuid::Uuid;

/// D1 — Path Creation Detector (§1.4).
/// Fires when a CDC commit makes a non-Tier-0 principal newly reachable to Tier-0,
/// reduces its shortest hop distance, or places it on the Tier-0 minimum edge cut.
pub struct D1PathCreationDetector;

impl D1PathCreationDetector {
    pub fn evaluate_deltas(
        graph: &OpenGraphEngine,
        deltas: &[ReachabilityDeltaEvent],
        creating_event: Option<&OcsfEvent>,
        tre_phase: TreGatePhase,
    ) -> Vec<DetectorFinding> {
        let mut findings = Vec::new();
        for d in deltas {
            if graph.is_tier0(&d.node_id) {
                continue;
            }
            let newly_reachable = matches!(
                d.old_status,
                ReachabilityStatus::Unreachable | ReachabilityStatus::Pending
            ) && matches!(
                d.new_status,
                ReachabilityStatus::ReachableWithinHorizon | ReachabilityStatus::BeyondHorizon
            );

            let hop_decreased = match (d.old_hops, d.new_hops) {
                (Some(old_h), Some(new_h)) => new_h < old_h,
                _ => false,
            };

            let entered_min_cut = !d.old_on_min_cut && d.new_on_min_cut;

            if !(newly_reachable || hop_decreased || entered_min_cut) {
                continue;
            }

            // Gate 3 TRE-gated rollout scope for Phase 1 stabilization: focus on hops <= 2 or min-cut
            if tre_phase == TreGatePhase::Phase1Tight {
                let close_enough = d.new_hops.map(|h| h <= 2).unwrap_or(false) || d.new_on_min_cut;
                if !close_enough {
                    continue;
                }
            }

            let causing_edges = d.causing_edge_id.clone().into_iter().collect::<Vec<_>>();
            let canary_touched = d
                .causing_edge_id
                .as_ref()
                .and_then(|eid| graph.get_edge(eid))
                .map(|e| e.is_canary)
                .unwrap_or(false)
                || graph
                    .get_node(&d.node_id)
                    .map(|n| n.is_canary)
                    .unwrap_or(false);

            findings.push(DetectorFinding {
                finding_id: format!("d1_{}", Uuid::new_v4().simple()),
                trigger_type: TriggerType::D1PathCreation,
                canonical_actor_id: d.node_id.clone(),
                shared_resource_id: d
                    .nearest_tier0_id
                    .clone()
                    .unwrap_or_else(|| d.node_id.clone()),
                primary_event: creating_event.cloned(),
                correlated_events: Vec::new(),
                causing_edge_ids: causing_edges,
                traversal_chain: Vec::new(),
                affected_source: creating_event.map(|e| e.metadata.source.clone()),
                fault_code: None,
                canary_touched,
                emitted_at: Utc::now(),
            });
        }
        findings
    }
}
