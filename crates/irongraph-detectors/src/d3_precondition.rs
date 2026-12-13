use crate::DetectorFinding;
use chrono::Utc;
use irongraph_contracts::{OcsfEvent, ReachabilityStatus, TreGatePhase, TriggerType};
use irongraph_graph::OpenGraphEngine;
use uuid::Uuid;

const HIGH_SIGNAL_PRECONDITIONS: &[&str] = &[
    "mfa.factor.reset",
    "mfa.factor.enroll",
    "recovery_channel.modify",
    "helpdesk.password.reset",
    "device.register.new",
    "oauth.consent.third_party",
];

const ROUTINE_NOISE_GATED_PRECONDITIONS: &[&str] = &[
    "auth.login.new_asn",
    "pim.elevation.activate",
    "jit.privilege.activate",
];

const PRIVILEGED_NHI_KINDS: &[&str] = &[
    "OAuthApp",
    "AWSRole",
    "GCPServiceAccount",
    "AzureServicePrincipal",
    "LLMAgent",
    "MCPServer",
];

const DELEGATED_TARGET_PRECONDITIONS: &[&str] = &[
    "mfa.factor.reset",
    "mfa.factor.enroll",
    "recovery_channel.modify",
    "helpdesk.password.reset",
    "oauth.consent.third_party",
];

/// D3 — Path Precondition Change Detector with v2.1 TRE-Gated Phased Activation (§1.4 D3).
/// Dynamically scales active principal scope based on D5 estate TRE to eliminate Day-1 alert storms.
/// Evaluates the *affected target principal* for delegated operator/admin identity changes!
pub struct D3PreconditionDetector;

impl D3PreconditionDetector {
    pub fn evaluate_event(
        graph: &OpenGraphEngine,
        event: &OcsfEvent,
        tre_phase: TreGatePhase,
        has_active_d1_or_d2: bool,
        geo_velocity_anomaly: bool,
    ) -> Option<DetectorFinding> {
        let is_high_signal = HIGH_SIGNAL_PRECONDITIONS.contains(&event.activity_name.as_str());
        let is_routine = ROUTINE_NOISE_GATED_PRECONDITIONS.contains(&event.activity_name.as_str());
        if !is_high_signal && !is_routine {
            return None;
        }

        let is_delegated = DELEGATED_TARGET_PRECONDITIONS.contains(&event.activity_name.as_str());
        let affected_id = if is_delegated {
            if let Some(target_native) = event.target_native_id.as_deref() {
                graph
                    .resolve_existing_node_id(
                        event.target_canonical_id.as_deref(),
                        &event.metadata.source,
                        target_native,
                    )
                    .or_else(|| event.target_canonical_id.clone())
                    .unwrap_or_else(|| target_native.to_string())
            } else {
                graph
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
                    })
            }
        } else {
            graph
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
                })
        };

        let actor_id = affected_id.as_str();
        let node = graph.get_node(actor_id)?;
        if graph.is_tier0(actor_id) {
            return None;
        }

        let reach = &node.tier0_reachability;
        if !matches!(
            reach.status,
            ReachabilityStatus::ReachableWithinHorizon | ReachabilityStatus::UnknownStale
        ) {
            return None;
        }

        let hops = reach.hops.unwrap_or(99);
        let is_priv_nhi = node
            .kinds
            .iter()
            .any(|k| PRIVILEGED_NHI_KINDS.contains(&k.as_str()));

        // Compute youngest outbound control edge age for co-indicator gating
        let min_edge_age_hours = graph
            .edges_from(actor_id)
            .into_iter()
            .filter(|e| e.is_control_edge)
            .map(|e| (event.time - e.first_observed_at).num_seconds() as f64 / 3600.0)
            .fold(f64::INFINITY, f64::min);

        let scope_ok = match tre_phase {
            TreGatePhase::Phase1Tight => {
                let in_scope = hops <= 2 || reach.on_min_cut;
                if !in_scope {
                    false
                } else if is_routine {
                    // Co-indicator suppression gate in Phase 1 (TRE >= 15%)
                    event.unmanaged_device || min_edge_age_hours < 72.0 || has_active_d1_or_d2
                } else {
                    true
                }
            }
            TreGatePhase::Phase2Expanded => {
                let in_scope = hops <= 3 || reach.on_min_cut || is_priv_nhi;
                if !in_scope {
                    false
                } else if event.activity_name == "auth.login.new_asn" {
                    geo_velocity_anomaly || event.unmanaged_device
                } else {
                    true
                }
            }
            TreGatePhase::Phase3FullHorizon => hops <= reach.horizon,
        };

        if !scope_ok {
            return None;
        }

        Some(DetectorFinding {
            finding_id: format!("d3_{}", Uuid::new_v4().simple()),
            trigger_type: TriggerType::D3PathPrecondition,
            canonical_actor_id: actor_id.to_string(),
            shared_resource_id: reach
                .nearest_tier0_id
                .clone()
                .unwrap_or_else(|| actor_id.to_string()),
            primary_event: Some(event.clone()),
            correlated_events: Vec::new(),
            causing_edge_ids: Vec::new(),
            traversal_chain: Vec::new(),
            affected_source: Some(event.metadata.source.clone()),
            fault_code: None,
            canary_touched: node.is_canary,
            emitted_at: Utc::now(),
        })
    }
}
