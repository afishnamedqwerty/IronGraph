use crate::{AliasBounds, ChangeProvenanceState, LineageClass};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// 5-State Authoritative Reachability Enum (§1.1, §1.3.4).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReachabilityStatus {
    ReachableWithinHorizon,
    BeyondHorizon,
    Unreachable,
    Pending,
    UnknownStale,
}

impl ReachabilityStatus {
    pub fn as_cedar_str(self) -> &'static str {
        match self {
            Self::ReachableWithinHorizon => "REACHABLE_WITHIN_HORIZON",
            Self::BeyondHorizon => "BEYOND_HORIZON",
            Self::Unreachable => "UNREACHABLE",
            Self::Pending => "PENDING",
            Self::UnknownStale => "UNKNOWN_STALE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0Reachability {
    pub status: ReachabilityStatus,
    pub hops: Option<usize>,
    pub horizon: usize,
    pub nearest_tier0_id: Option<String>,
    pub on_min_cut: bool,
    pub computed_at: DateTime<Utc>,
    pub inputs_max_source_lag_s: u64,
    #[serde(default)]
    pub stale_blocking_sources: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriggerType {
    D1PathCreation,
    D2PathTraversal,
    D3PathPrecondition,
    D4IngestionIntegrity,
    D5ExposureDrift,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum TreGatePhase {
    #[serde(rename = "PHASE_1_TIGHT", alias = "PHASE1_TIGHT")]
    Phase1Tight,
    #[serde(rename = "PHASE_2_EXPANDED", alias = "PHASE2_EXPANDED")]
    Phase2Expanded,
    #[serde(rename = "PHASE_3_FULL_HORIZON", alias = "PHASE3_FULL_HORIZON")]
    Phase3FullHorizon,
}

impl TreGatePhase {
    pub fn from_tre_ratio(tre: f64) -> Self {
        if tre >= 0.15 {
            Self::Phase1Tight
        } else if tre >= 0.05 {
            Self::Phase2Expanded
        } else {
            Self::Phase3FullHorizon
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RoutingTier {
    #[serde(rename = "T3_ROUTINE_LEAF")]
    T3RoutineLeaf,
    #[serde(rename = "T2_ELEVATED")]
    T2Elevated,
    #[serde(rename = "T1_TIER0_ADJACENT")]
    T1Tier0Adjacent,
    #[serde(rename = "TA_GRAPH_AUDIT")]
    TaGraphAudit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreTriagePolicy {
    pub auto_close_permitted: bool,
    pub routing_tier: RoutingTier,
    pub reasoning_effort: f64,
    pub max_reasoning_tokens: u32,
    pub max_tool_calls: usize,
    /// Prompt-injection anti-DoS flag: elevated by instruction_likeness but does not autonomously page human queues.
    pub anti_dos_suppressed_page: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedPrimaryEvent {
    pub alias: String,
    pub ocsf_class_uid: u32,
    pub actor_alias: String,
    pub actor_kind: String,
    pub observed_action: String,
    /// Distinct affected principal alias when an operator/admin initiates a change for another identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affected_principal_alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedCorrelatedEvent {
    pub alias: String,
    pub class_uid: u32,
    pub source: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedReachability {
    pub status: ReachabilityStatus,
    pub hops: Option<usize>,
    pub horizon: usize,
    pub nearest_tier0_alias: Option<String>,
    pub nearest_tier0_kind: Option<String>,
    pub on_min_cut: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedPathEdge {
    pub alias: String,
    pub edge_kind: String,
    pub from_alias: String,
    pub to_alias: String,
    pub lineage_class: LineageClass,
    pub producing_collector: String,
    pub first_observed_at: DateTime<Utc>,
    pub created_event_alias: Option<String>,
    pub source_lag_at_commit_s: u64,
    pub change_provenance_state: ChangeProvenanceState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedTraversalStep {
    pub step: usize,
    pub edge_alias: String,
    pub usage_event_alias: String,
    pub lineage_proof: String,
    pub t: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeProvenance {
    pub linked_ticket: Option<String>,
    pub linked_pr: Option<String>,
    pub speculative_gate_result: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedPathContext {
    pub tier0_reachability: AliasedReachability,
    pub best_path: Vec<AliasedPathEdge>,
    pub traversal_chain: Vec<AliasedTraversalStep>,
    pub trust_edge_age_hours: f64,
    pub clean_source_violation: bool,
    pub change_provenance: ChangeProvenance,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedRemediationCandidate {
    pub alias: String,
    pub edge_alias: String,
    pub min_cut_member: bool,
    pub usage_30d: u64,
    pub owner_team: String,
    pub linked_ticket: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFreshnessEntry {
    pub source: String,
    pub lag_seconds: u64,
    pub freshness_bound_seconds: u64,
    pub status: String, // FRESH | STALE
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestionHealthSummary {
    pub open_d4_aliases: Vec<String>,
    pub canary_status: String, // OK | MISSED | DEGRADED
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApmContext {
    pub api_bandwidth_z: f64,
    pub unique_object_read_z: f64,
    pub geo_velocity_anomaly: bool,
}

impl ApmContext {
    pub fn max_z(&self) -> f64 {
        self.api_bandwidth_z.max(self.unique_object_read_z)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UntrustedFeatureVector {
    pub length: usize,
    pub shannon_entropy: f64,
    pub script_mix: String,
    pub encoded_payload_flags: Vec<String>,
    pub ioc_match_ids: Vec<String>,
    pub lookalike_of: Option<String>,
    pub lookalike_edit_distance: Option<usize>,
    pub instruction_likeness: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedSummary {
    pub tainted: bool,
    pub semantic_summary: String,
    pub risk_signals: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UntrustedContentFeatureEntry {
    pub alias: String,
    pub field: String,
    pub source_event_alias: String,
    pub features: UntrustedFeatureVector,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quarantined_summary: Option<QuarantinedSummary>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ActorFlags {
    pub probationary: bool,
    pub canary_touched: bool,
    pub vendor_held_grant: bool,
}

/// Enriched Situation Payload v2.1.0 (§1.5 Stage D) — Zero Raw Attacker-Writable Strings!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichedSituationPayload {
    pub payload_schema_version: String,
    pub situation_uid: String,
    pub trigger_types: Vec<TriggerType>,
    pub tre_gate_phase: TreGatePhase,
    pub window_start_utc: DateTime<Utc>,
    pub window_end_utc: DateTime<Utc>,
    pub alias_bounds: AliasBounds,
    pub primary_event: AliasedPrimaryEvent,
    pub correlated_ocsf_events: Vec<AliasedCorrelatedEvent>,
    pub path_context: AliasedPathContext,
    pub remediation_candidates: Vec<AliasedRemediationCandidate>,
    pub source_freshness: Vec<SourceFreshnessEntry>,
    pub ingestion_health: IngestionHealthSummary,
    pub apm_context: ApmContext,
    pub untrusted_content_features: Vec<UntrustedContentFeatureEntry>,
    pub actor_flags: ActorFlags,
    pub pre_triage_policy: PreTriagePolicy,
}
