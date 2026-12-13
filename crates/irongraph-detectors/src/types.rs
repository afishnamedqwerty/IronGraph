use chrono::{DateTime, Utc};
use irongraph_contracts::{OcsfEvent, TreGatePhase, TriggerType};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraversalStepRecord {
    pub step: usize,
    pub edge_id: String,
    pub from_node: String,
    pub to_node: String,
    pub usage_event_uid: String,
    pub lineage_proof: String,
    pub timestamp: DateTime<Utc>,
    pub hops_to_tier0: Option<usize>,
}

/// Raw detector firing emitted by D1-D4 before CEP Situation Aggregation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectorFinding {
    pub finding_id: String,
    pub trigger_type: TriggerType,
    pub canonical_actor_id: String,
    pub shared_resource_id: String,
    pub primary_event: Option<OcsfEvent>,
    pub correlated_events: Vec<OcsfEvent>,
    pub causing_edge_ids: Vec<String>,
    pub traversal_chain: Vec<TraversalStepRecord>,
    pub affected_source: Option<String>,
    pub fault_code: Option<String>,
    pub canary_touched: bool,
    pub emitted_at: DateTime<Utc>,
}

/// Deduplicated Situation emitted by Stage A Flink CEP Aggregator prior to Stage B/C Enrichment & Aliasing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawSituation {
    pub situation_uid: String,
    pub trigger_types: Vec<TriggerType>,
    pub tre_gate_phase: TreGatePhase,
    pub window_start_utc: DateTime<Utc>,
    pub window_end_utc: DateTime<Utc>,
    pub canonical_actor_id: String,
    pub shared_resource_id: String,
    pub primary_event: OcsfEvent,
    pub correlated_events: Vec<OcsfEvent>,
    pub causing_edge_ids: Vec<String>,
    pub traversal_chain: Vec<TraversalStepRecord>,
    pub open_d4_uids: Vec<String>,
    pub canary_touched: bool,
}

/// D5 Exposure Drift Posture Finding published to `posture.findings.v1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostureFinding {
    pub finding_id: String,
    pub snapshot_at: DateTime<Utc>,
    pub tre_ratio: f64,
    pub reachable_non_tier0_count: usize,
    pub total_non_tier0_count: usize,
    #[serde(default)]
    pub unknown_stale_count: usize,
    #[serde(default)]
    pub pending_count: usize,
    pub tre_gate_phase: TreGatePhase,
    pub min_cut_cardinality: usize,
    pub min_cut_edge_ids: Vec<String>,
    pub reachable_by_kind: HashMap<String, usize>,
    pub overdue_risk_acceptance_edge_ids: Vec<String>,
}
