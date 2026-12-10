use chrono::{DateTime, Utc};
use irongraph_contracts::{
    ChangeProvenanceState, LineageClass, ReachabilityStatus, Tier0Reachability,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Flat primitive property value enforcing BloodHound OpenGraph's "no nested maps" invariant (§1.3.1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum PrimitiveValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
}

/// BloodHound OpenGraph Node (§1.3.1): unique `id`, 1–3 semantic `kinds`, flat primitive `properties`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenGraphNode {
    pub id: String,
    pub kinds: Vec<String>,
    #[serde(default)]
    pub properties: BTreeMap<String, PrimitiveValue>,
    pub tier0_reachability: Tier0Reachability,
    /// Brandes shortest-path betweenness centrality across Tier-0 attack paths (choke-point score in [0, 1]).
    #[serde(default)]
    pub choke_point_centrality: f64,
    #[serde(default)]
    pub is_probationary: bool,
    #[serde(default)]
    pub is_canary: bool,
    #[serde(default)]
    pub trust_boundary: Option<String>,
}

/// BloodHound OpenGraph Directed Edge with all 9 mandatory provenance & lineage fields (§1.3.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenGraphEdge {
    pub edge_id: String,
    pub start: String,
    pub end: String,
    pub kind: String,
    // 9 mandatory metadata properties:
    pub producing_collector: String,
    pub created_event_uid: String,
    pub first_observed_at: DateTime<Utc>,
    pub last_confirmed_at: DateTime<Utc>,
    pub source_lag_at_commit_s: u64,
    pub is_control_edge: bool,
    pub lineage_class: LineageClass,
    pub change_provenance_state: ChangeProvenanceState,
    pub registry_version: String,

    // Operational metadata for D1/D5/Path Management:
    #[serde(default)]
    pub owner_team: String,
    #[serde(default)]
    pub usage_30d: u64,
    #[serde(default)]
    pub linked_ticket: Option<String>,
    #[serde(default)]
    pub linked_pr: Option<String>,
    #[serde(default)]
    pub speculative_gate_result: Option<String>,
    #[serde(default)]
    pub risk_acceptance_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub risk_acceptance_signers: Vec<String>,
    #[serde(default)]
    pub is_canary: bool,
    #[serde(default)]
    pub vendor_held_grant: bool,
    #[serde(default)]
    pub properties: BTreeMap<String, PrimitiveValue>,
    /// Event version for idempotent CDC upserts.
    #[serde(default)]
    pub event_version: u64,
}

/// Immutable transition emitted to `graph.reachability.delta.v1`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachabilityDeltaEvent {
    pub delta_id: String,
    pub node_id: String,
    pub old_status: ReachabilityStatus,
    pub new_status: ReachabilityStatus,
    pub old_hops: Option<usize>,
    pub new_hops: Option<usize>,
    pub old_on_min_cut: bool,
    pub new_on_min_cut: bool,
    pub nearest_tier0_id: Option<String>,
    pub causing_edge_id: Option<String>,
    pub emitted_at: DateTime<Utc>,
}

/// Recorded graph mutation for `graph.diff_since` MCP tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphMutationRecord {
    pub mutation_id: String,
    pub operation: String, // NODE_UPSERT | EDGE_UPSERT | EDGE_DELETE
    pub timestamp: DateTime<Utc>,
    pub node_id: Option<String>,
    pub edge_id: Option<String>,
    pub from_node: Option<String>,
    pub to_node: Option<String>,
    pub edge_kind: Option<String>,
    pub producing_collector: Option<String>,
}

/// Read-Replica Path Explanation Result (§1.3.5).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainedPath {
    pub tier0_target: String,
    pub tier0_target_kind: String,
    pub hops: usize,
    pub node_chain: Vec<String>,
    pub edge_chain: Vec<OpenGraphEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationCandidate {
    pub edge_id: String,
    pub from_node: String,
    pub to_node: String,
    pub edge_kind: String,
    pub min_cut_member: bool,
    pub usage_30d: u64,
    pub owner_team: String,
    pub linked_ticket: Option<String>,
    pub is_reversible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFreshnessState {
    pub source: String,
    pub current_lag_s: u64,
    pub last_poll_at: DateTime<Utc>,
    pub open_d4_situations: Vec<String>,
    pub canary_missed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyntheticCanaryRecord {
    pub canary_id: String,
    pub source: String,
    pub edge_id: String,
    pub created_at: DateTime<Utc>,
    pub observed_in_graph_at: Option<DateTime<Utc>>,
    pub stdl_seconds: Option<i64>,
    pub sla_seconds: u64,
}
