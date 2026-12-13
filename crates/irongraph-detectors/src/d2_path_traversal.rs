use crate::{DetectorFinding, TraversalStepRecord};
use chrono::{DateTime, Duration, Utc};
use irongraph_contracts::{
    CryptographicLineage, LineageClass, OcsfEvent, ReachabilityStatus, TriggerType,
};
use irongraph_graph::OpenGraphEngine;
use std::collections::{HashMap, VecDeque};
use uuid::Uuid;

const LINEAGE_SPECIFIC_TTL_DAYS: i64 = 7;
const SHARED_HUB_UNLINKED_TTL_MINUTES: i64 = 15;
const SHARED_HUB_CRYPTO_LINKED_TTL_HOURS: i64 = 24;
const SHARED_HUB_RESOURCE_CAUSALITY_MINUTES: i64 = 10;
const MAX_ACTIVE_CHAINS_PER_HUB: usize = 10_000;

#[derive(Debug, Clone)]
struct ActiveChain {
    origin_actor: String,
    current_node: String,
    current_hops_to_tier0: Option<usize>,
    last_timestamp: DateTime<Utc>,
    last_lineage: CryptographicLineage,
    last_lineage_class: LineageClass,
    steps: Vec<TraversalStepRecord>,
    events: Vec<OcsfEvent>,
    touched_young_edge: bool,
    touched_canary: bool,
}

/// D2 — Path Traversal Detector with v2.1 Hub-Node Fanout Protection (§1.4 D2).
/// - `LINEAGE_SPECIFIC` edges: 7-day stateful TTL with direct principal identity match.
/// - `SHARED_HUB` edges (or nodes auto-promoted by exceeding ESR `hub_fanout_threshold`):
///   ZERO blind fanout joins; requires cryptographic token/session/act/SourceIdentity continuity
///   or verified ITSM ticket / 10-minute exact resource-SHA causality proof.
/// - Hard per-hub active-chain cap (10,000 keys with LRU eviction).
pub struct D2PathTraversalDetector {
    /// Keyed by `current_node_id` -> active chains currently sitting at that node.
    chains_by_node: HashMap<String, VecDeque<ActiveChain>>,
    /// Nodes auto-promoted to SHARED_HUB protection due to runtime fanout exceeding ESR threshold.
    auto_promoted_hubs: HashMap<String, usize>,
}

impl Default for D2PathTraversalDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl D2PathTraversalDetector {
    pub fn new() -> Self {
        Self {
            chains_by_node: HashMap::new(),
            auto_promoted_hubs: HashMap::new(),
        }
    }

    pub fn auto_promoted_hubs(&self) -> &HashMap<String, usize> {
        &self.auto_promoted_hubs
    }

    pub fn has_active_chain(&self, node_id: &str) -> bool {
        self.chains_by_node
            .get(node_id)
            .map(|dq| !dq.is_empty())
            .unwrap_or(false)
            || self.chains_by_node.values().any(|dq| {
                dq.iter()
                    .any(|c| c.origin_actor == node_id || c.current_node == node_id)
            })
    }

    /// Processes a normalized OCSF event projected onto ESR `usage_events`.
    /// Returns `(Vec<DetectorFinding>, Option<String> /* D4 fanout auto-promotion warning */)`.
    pub fn process_event(
        &mut self,
        graph: &OpenGraphEngine,
        event: &OcsfEvent,
    ) -> (Vec<DetectorFinding>, Option<String>) {
        let mut findings = Vec::new();
        let mut d4_hub_warning = None;

        let actor_id = graph
            .resolve_existing_node_id(
                event.canonical_actor_uuid.as_deref(),
                &event.metadata.source,
                &event.actor_native_id,
            )
            .unwrap_or_else(|| {
                event
                    .canonical_actor_uuid
                    .clone()
                    .unwrap_or_else(|| event.actor_native_id.clone())
            });

        let resolved_target = event.target_native_id.as_deref().map(|tn| {
            graph
                .resolve_existing_node_id(
                    event.target_canonical_id.as_deref(),
                    &event.metadata.source,
                    tn,
                )
                .unwrap_or_else(|| {
                    event
                        .target_canonical_id
                        .clone()
                        .unwrap_or_else(|| tn.to_string())
                })
        });

        // Match this event's activity_name against outgoing control edges from actor_id via ESR usage_events
        let matching_specs = graph.esr.edge_kinds_for_usage_action(&event.activity_name);
        if matching_specs.is_empty() {
            return (findings, None);
        }

        let candidate_edges: Vec<_> = graph
            .edges_from(&actor_id)
            .into_iter()
            .filter(|edge| {
                edge.is_control_edge
                    && matching_specs.iter().any(|s| {
                        let base = edge.kind.split(':').next().unwrap_or(&edge.kind);
                        base == s.kind
                    })
                    && resolved_target
                        .as_deref()
                        .map(|t| t == edge.end)
                        .unwrap_or(true)
            })
            .cloned()
            .collect();

        let now = event.time;
        for edge in candidate_edges {
            let esr_spec = graph.esr.get_edge(&edge.kind);
            let fanout_threshold = esr_spec
                .map(|s| s.hub_fanout_threshold)
                .unwrap_or(graph.esr.default_hub_fanout_threshold);

            let from_fanout = graph.node_fanout(&edge.start);
            let mut effective_class = edge.lineage_class;
            if effective_class == LineageClass::LineageSpecific && from_fanout > fanout_threshold {
                effective_class = LineageClass::SharedHub;
                self.auto_promoted_hubs
                    .insert(edge.start.clone(), from_fanout);
                d4_hub_warning = Some(format!(
                    "Node '{}' runtime fanout ({}) exceeded ESR threshold ({}); auto-promoted to SHARED_HUB protection",
                    edge.start, from_fanout, fanout_threshold
                ));
            }

            let from_hops = graph
                .get_node(&edge.start)
                .and_then(|n| n.tier0_reachability.hops);
            let to_node = graph.get_node(&edge.end);
            let to_hops = to_node.and_then(|n| n.tier0_reachability.hops);
            let to_status = to_node
                .map(|n| n.tier0_reachability.status)
                .unwrap_or(ReachabilityStatus::Unreachable);
            let edge_age_hours = (now - edge.first_observed_at).num_seconds() as f64 / 3600.0;
            let is_young_edge = edge_age_hours < 72.0;

            // Prune expired chains at `edge.start`
            if let Some(chains) = self.chains_by_node.get_mut(&edge.start) {
                chains.retain(|c| Self::chain_not_expired(c, now));
            }

            // Attempt to extend existing chains sitting at `edge.start`
            let existing_at_start: Vec<ActiveChain> = self
                .chains_by_node
                .get(&edge.start)
                .map(|dq| dq.iter().cloned().collect())
                .unwrap_or_default();

            let mut extended_any = false;
            let mut newly_advanced: Vec<ActiveChain> = Vec::new();

            for prev in existing_at_start {
                if now < prev.last_timestamp {
                    continue;
                }
                let requires_hub_continuity = effective_class == LineageClass::SharedHub
                    || prev.last_lineage_class == LineageClass::SharedHub;
                let proof = if !requires_hub_continuity {
                    if (now - prev.last_timestamp) <= Duration::days(LINEAGE_SPECIFIC_TTL_DAYS) {
                        Some("DIRECT_IDENTITY_MATCH".to_string())
                    } else {
                        None
                    }
                } else {
                    Self::verify_shared_hub_continuity(
                        &prev.origin_actor,
                        &prev.last_lineage,
                        &event.lineage,
                        prev.last_timestamp,
                        now,
                    )
                };

                if let Some(lineage_proof) = proof {
                    extended_any = true;
                    let mut next_chain = prev.clone();
                    next_chain.current_node = edge.end.clone();
                    next_chain.current_hops_to_tier0 = to_hops;
                    next_chain.last_timestamp = now;
                    next_chain.last_lineage = event.lineage.clone();
                    next_chain.last_lineage_class = effective_class;
                    next_chain.touched_young_edge |= is_young_edge;
                    next_chain.touched_canary |= edge.is_canary;
                    next_chain.events.push(event.clone());
                    next_chain.steps.push(TraversalStepRecord {
                        step: next_chain.steps.len() + 1,
                        edge_id: edge.edge_id.clone(),
                        from_node: edge.start.clone(),
                        to_node: edge.end.clone(),
                        usage_event_uid: event.metadata.uid.clone(),
                        lineage_proof,
                        timestamp: now,
                        hops_to_tier0: to_hops,
                    });
                    newly_advanced.push(next_chain);
                }
            }

            // Seed a fresh 1-step chain if none extended (or always seed origin traversal)
            if !extended_any {
                let seed = ActiveChain {
                    origin_actor: edge.start.clone(),
                    current_node: edge.end.clone(),
                    current_hops_to_tier0: to_hops,
                    last_timestamp: now,
                    last_lineage: event.lineage.clone(),
                    last_lineage_class: effective_class,
                    steps: vec![TraversalStepRecord {
                        step: 1,
                        edge_id: edge.edge_id.clone(),
                        from_node: edge.start.clone(),
                        to_node: edge.end.clone(),
                        usage_event_uid: event.metadata.uid.clone(),
                        lineage_proof: if effective_class == LineageClass::LineageSpecific {
                            "DIRECT_OAUTH_OR_IDENTITY_SUBJECT".to_string()
                        } else {
                            "INITIAL_HUB_STEP".to_string()
                        },
                        timestamp: now,
                        hops_to_tier0: to_hops,
                    }],
                    events: vec![event.clone()],
                    touched_young_edge: is_young_edge,
                    touched_canary: edge.is_canary,
                };
                newly_advanced.push(seed);
            }

            // Store advanced chains with LRU per-hub guardrail & evaluate D2 trigger conditions
            let bucket = self.chains_by_node.entry(edge.end.clone()).or_default();
            for chain in newly_advanced {
                // Advances closer to Tier-0: either to_hops < from_hops, or reaches Tier-0 (hops == 0),
                // or moves along a path whose target is within horizon.
                let advanced_closer = match (from_hops, to_hops) {
                    (Some(fh), Some(th)) => th < fh,
                    (None, Some(_)) => true,
                    _ => false,
                };
                let close_to_tier0 = to_hops.map(|h| h <= 2).unwrap_or(false)
                    && matches!(
                        to_status,
                        ReachabilityStatus::ReachableWithinHorizon
                            | ReachabilityStatus::UnknownStale
                    );
                let clean_source_violation =
                    !graph.is_tier0(&chain.origin_actor) && to_hops.is_some();

                let should_fire = advanced_closer
                    && (chain.touched_young_edge
                        || close_to_tier0
                        || chain.touched_canary
                        || (chain.steps.len() >= 2 && clean_source_violation));

                if should_fire {
                    let primary = chain.events[0].clone();
                    let correlated = chain.events[1..].to_vec();
                    let causing_edges = chain.steps.iter().map(|s| s.edge_id.clone()).collect();
                    let nearest_t0 = to_node
                        .and_then(|n| n.tier0_reachability.nearest_tier0_id.clone())
                        .unwrap_or_else(|| edge.end.clone());

                    findings.push(DetectorFinding {
                        finding_id: format!("d2_{}", Uuid::new_v4().simple()),
                        trigger_type: TriggerType::D2PathTraversal,
                        canonical_actor_id: chain.origin_actor.clone(),
                        shared_resource_id: nearest_t0,
                        primary_event: Some(primary),
                        correlated_events: correlated,
                        causing_edge_ids: causing_edges,
                        traversal_chain: chain.steps.clone(),
                        affected_source: Some(event.metadata.source.clone()),
                        fault_code: None,
                        canary_touched: chain.touched_canary,
                        emitted_at: now,
                    });
                }

                if bucket.len() >= MAX_ACTIVE_CHAINS_PER_HUB {
                    bucket.pop_front(); // LRU eviction guardrail
                }
                bucket.push_back(chain);
            }
        }

        (findings, d4_hub_warning)
    }

    fn chain_not_expired(chain: &ActiveChain, now: DateTime<Utc>) -> bool {
        let elapsed = now - chain.last_timestamp;
        match chain.last_lineage_class {
            LineageClass::LineageSpecific => elapsed <= Duration::days(LINEAGE_SPECIFIC_TTL_DAYS),
            LineageClass::SharedHub => {
                elapsed <= Duration::hours(SHARED_HUB_CRYPTO_LINKED_TTL_HOURS)
            }
        }
    }

    /// Strict deterministic lineage continuity proof across `SHARED_HUB` nodes (§1.4 D2).
    fn verify_shared_hub_continuity(
        origin_actor: &str,
        prev: &CryptographicLineage,
        curr: &CryptographicLineage,
        t_prev: DateTime<Utc>,
        t_curr: DateTime<Utc>,
    ) -> Option<String> {
        let elapsed = t_curr - t_prev;
        if elapsed > Duration::hours(SHARED_HUB_CRYPTO_LINKED_TTL_HOURS) {
            return None;
        }

        // 1. Shared session_uid or parent_token_jti chain or identical device_tpm_id
        if let (Some(a), Some(b)) = (&prev.session_uid, &curr.session_uid) {
            if a == b {
                return Some("CRYPTO_SHARED_SESSION_UID".to_string());
            }
        }
        if let (Some(tok), Some(parent)) = (&prev.token_jti, &curr.parent_token_jti) {
            if tok == parent {
                return Some("CRYPTO_OIDC_PARENT_JTI_CHAIN".to_string());
            }
        }
        if let (Some(a), Some(b)) = (&prev.device_tpm_id, &curr.device_tpm_id) {
            if a == b {
                return Some("CRYPTO_DEVICE_TPM_CONTINUITY".to_string());
            }
        }

        // 2. RFC 8693 `act` delegation claim containing origin actor
        if curr.rfc8693_act_chain.iter().any(|a| a == origin_actor) {
            return Some("CRYPTO_RFC8693_ACT_DELEGATION".to_string());
        }

        // 3. AWS sts:SourceIdentity propagation
        if let (Some(a), Some(b)) = (&prev.aws_source_identity, &curr.aws_source_identity) {
            if a == b {
                return Some("CRYPTO_AWS_SOURCE_IDENTITY".to_string());
            }
        }

        // 4. Verified ITSM ticket linkage (within 15 min) or 10-min exact resource-object SHA causality
        if elapsed <= Duration::minutes(SHARED_HUB_UNLINKED_TTL_MINUTES) {
            if let (Some(a), Some(b)) = (&prev.verified_itsm_ticket, &curr.verified_itsm_ticket) {
                if a == b {
                    return Some("VERIFIED_ITSM_TICKET_LINKAGE".to_string());
                }
            }
        }
        if elapsed <= Duration::minutes(SHARED_HUB_RESOURCE_CAUSALITY_MINUTES) {
            if let (Some(a), Some(b)) = (&prev.resource_object_sha, &curr.resource_object_sha) {
                if a == b {
                    return Some("EXACT_RESOURCE_OBJECT_10M_CAUSALITY".to_string());
                }
            }
        }

        None
    }
}
