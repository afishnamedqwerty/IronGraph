use crate::{DetectorFinding, RawSituation};
use chrono::{Duration, Utc};
use irongraph_contracts::{
    OcsfEvent, OcsfMetadata, OcsfMetadataExtensions, TreGatePhase, TriggerType,
};
use std::collections::HashMap;
use uuid::Uuid;

const CEP_BURST_WINDOW_MINUTES: i64 = 15;

/// Stage A — Stateful Situation Aggregator (Flink CEP model, §1.5 Stage A).
/// Correlates burst D1-D4 detector outputs within a 15-minute sliding window keyed by
/// `(canonical_actor_id, shared_resource_id)` into a single deduplicated Situation
/// carrying an array of `trigger_types` while preserving multi-day D2 lineage chains intact.
pub struct SituationCepAggregator {
    active_windows: HashMap<(String, String), RawSituation>,
    open_d4_by_source: HashMap<String, Vec<String>>,
}

impl Default for SituationCepAggregator {
    fn default() -> Self {
        Self::new()
    }
}

impl SituationCepAggregator {
    pub fn new() -> Self {
        Self {
            active_windows: HashMap::new(),
            open_d4_by_source: HashMap::new(),
        }
    }

    pub fn open_d4_for_source(&self, source: &str) -> Vec<String> {
        self.open_d4_by_source
            .get(source)
            .cloned()
            .unwrap_or_default()
    }

    pub fn ingest_finding(
        &mut self,
        finding: DetectorFinding,
        tre_gate_phase: TreGatePhase,
    ) -> RawSituation {
        let now = finding.emitted_at;
        let date_str = now.format("%Y%m%d");

        if finding.trigger_type == TriggerType::D4IngestionIntegrity {
            if let Some(src) = &finding.affected_source {
                self.open_d4_by_source
                    .entry(src.clone())
                    .or_default()
                    .push(finding.finding_id.clone());
            }
        }

        let key = (
            finding.canonical_actor_id.clone(),
            finding.shared_resource_id.clone(),
        );

        // Prune expired burst windows (> 15 min old) to bound active memory
        self.active_windows
            .retain(|_, s| (now - s.window_end_utc) <= Duration::minutes(CEP_BURST_WINDOW_MINUTES));

        // Check if an active 15-minute sliding window exists (rejecting negative time gaps!)
        let merge_existing = self
            .active_windows
            .get(&key)
            .map(|s| {
                let delta = now - s.window_end_utc;
                delta >= Duration::zero() && delta <= Duration::minutes(CEP_BURST_WINDOW_MINUTES)
            })
            .unwrap_or(false);

        let open_d4_for_this = finding
            .affected_source
            .as_deref()
            .map(|s| self.open_d4_for_source(s))
            .unwrap_or_default();

        if merge_existing {
            let sit = self.active_windows.get_mut(&key).unwrap();
            if !sit.trigger_types.contains(&finding.trigger_type) {
                sit.trigger_types.push(finding.trigger_type);
            }
            if now > sit.window_end_utc {
                sit.window_end_utc = now;
            }
            if let Some(ev) = finding.primary_event {
                if ev.metadata.uid != sit.primary_event.metadata.uid
                    && !sit
                        .correlated_events
                        .iter()
                        .any(|e| e.metadata.uid == ev.metadata.uid)
                {
                    sit.correlated_events.push(ev);
                }
            }
            for ev in finding.correlated_events {
                if ev.metadata.uid != sit.primary_event.metadata.uid
                    && !sit
                        .correlated_events
                        .iter()
                        .any(|e| e.metadata.uid == ev.metadata.uid)
                {
                    sit.correlated_events.push(ev);
                }
            }
            for eid in finding.causing_edge_ids {
                if !sit.causing_edge_ids.contains(&eid) {
                    sit.causing_edge_ids.push(eid);
                }
            }
            // Preserve the longest multi-day D2 traversal chain
            if finding.traversal_chain.len() > sit.traversal_chain.len() {
                sit.traversal_chain = finding.traversal_chain;
            }
            for d4 in open_d4_for_this {
                if !sit.open_d4_uids.contains(&d4) {
                    sit.open_d4_uids.push(d4);
                }
            }
            sit.canary_touched |= finding.canary_touched;
            sit.clone()
        } else {
            let full_hex = Uuid::new_v4().simple().to_string();
            let uid = format!("sit_{date_str}_{full_hex}");
            let primary_event = finding.primary_event.unwrap_or_else(|| {
                let ts = Utc::now();
                OcsfEvent {
                    class_uid: 6003,
                    activity_name: "graph.reachability.mutation".to_string(),
                    time: ts,
                    metadata: OcsfMetadata {
                        version: irongraph_contracts::PINNED_OCSF_VERSION.to_string(),
                        uid: format!("evt_{full_hex}"),
                        source: finding
                            .affected_source
                            .clone()
                            .unwrap_or_else(|| "opengraph_cdc".to_string()),
                        source_account_id: None,
                        profiles: Vec::new(),
                        extensions: OcsfMetadataExtensions {
                            raw_sha256: "cdc_derived".to_string(),
                            source_event_time: ts,
                            source_received_at: ts,
                        },
                    },
                    actor_native_id: finding.canonical_actor_id.clone(),
                    actor_kind: "Principal".to_string(),
                    canonical_actor_uuid: Some(finding.canonical_actor_id.clone()),
                    target_native_id: Some(finding.shared_resource_id.clone()),
                    target_canonical_id: Some(finding.shared_resource_id.clone()),
                    target_kind: None,
                    crypto_join_keys: HashMap::new(),
                    untrusted_fields: HashMap::new(),
                    lineage: Default::default(),
                    ai_operation: None,
                    unmapped: HashMap::new(),
                    is_mutating: true,
                    unmanaged_device: false,
                    is_new_asn: false,
                }
            });

            let sit = RawSituation {
                situation_uid: uid,
                trigger_types: vec![finding.trigger_type],
                tre_gate_phase,
                window_start_utc: finding
                    .traversal_chain
                    .first()
                    .map(|s| s.timestamp)
                    .unwrap_or(now),
                window_end_utc: now,
                canonical_actor_id: finding.canonical_actor_id,
                shared_resource_id: finding.shared_resource_id,
                primary_event,
                correlated_events: finding.correlated_events,
                causing_edge_ids: finding.causing_edge_ids,
                traversal_chain: finding.traversal_chain,
                open_d4_uids: open_d4_for_this,
                canary_touched: finding.canary_touched,
            };
            self.active_windows.insert(key, sit.clone());
            sit
        }
    }
}
