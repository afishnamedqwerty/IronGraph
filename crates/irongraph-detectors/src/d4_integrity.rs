use crate::DetectorFinding;
use chrono::Utc;
use irongraph_contracts::{
    OcsfEvent, OcsfMetadata, OcsfMetadataExtensions, ReachabilityStatus, TriggerType,
};
use irongraph_graph::OpenGraphEngine;
use irongraph_telemetry::{EntityRepairEvent, SourcePipelineStats};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ReconciliationReport {
    pub source: String,
    pub collector_id: String,
    pub added_by_reconciliation: usize,
    pub removed_by_reconciliation: usize,
    pub edge_counts_by_kind: HashMap<String, usize>,
}

/// D4 — Ingestion Integrity Detector (§1.4 D4).
/// Self-audits freshness bounds, synthetic canaries, reconciliation diffs, collector permission drift,
/// Tier-0-reachable entity-resolution repairs, and DLQ/parser null-rate spikes.
/// Automatically propagates `UNKNOWN_STALE` onto `OpenGraphEngine`!
pub struct D4IntegrityDetector;

impl D4IntegrityDetector {
    pub fn audit_pipeline_health(
        graph: &mut OpenGraphEngine,
        pipeline_stats: &[SourcePipelineStats],
        reconciliations: &[ReconciliationReport],
        entity_repairs: &[EntityRepairEvent],
    ) -> Vec<DetectorFinding> {
        let mut findings = Vec::new();
        let now = Utc::now();

        // 1. Freshness bound violations across ALL configured sources (including silent ones) & DLQ/null spikes
        let stats_by_source: HashMap<&str, &SourcePipelineStats> = pipeline_stats
            .iter()
            .map(|s| (s.source.as_str(), s))
            .collect();
        let mut all_sources: Vec<String> = graph.freshness.sources.keys().cloned().collect();
        for s in stats_by_source.keys() {
            if !all_sources.iter().any(|x| x == s) {
                all_sources.push((*s).to_string());
            }
        }
        all_sources.sort();

        for source in all_sources {
            let bound = graph.freshness.bound_for(&source);
            let spec = graph.freshness.sources.get(&source);
            let dlq_thresh = spec.map(|s| s.dlq_rate_threshold).unwrap_or(0.01);
            let null_thresh = spec.map(|s| s.null_rate_threshold).unwrap_or(0.05);

            let live_state = graph.source_freshness_state(&source);
            let live_lag = live_state.map(|s| s.current_lag_s).unwrap_or(0);
            let poll_age_s = live_state
                .map(|s| (now - s.last_poll_at).num_seconds().max(0) as u64)
                .unwrap_or(0);
            let observed_stat_lag = stats_by_source
                .get(source.as_str())
                .map(|s| s.max_observed_lag_s)
                .unwrap_or(0);
            let effective_lag = live_lag.max(observed_stat_lag).max(poll_age_s);

            if effective_lag > bound {
                let f = Self::make_d4_finding(
                    &source,
                    "FRESHNESS_BREACH",
                    format!(
                        "Source '{}' effective lag {}s exceeded bound {}s",
                        source, effective_lag, bound
                    ),
                );
                graph.update_source_freshness(
                    &source,
                    effective_lag,
                    vec![f.finding_id.clone()],
                    false,
                );
                findings.push(f);
            }

            if let Some(stat) = stats_by_source.get(source.as_str()) {
                if stat.total_events >= 10 && stat.dlq_rate() > dlq_thresh {
                    let f = Self::make_d4_finding(
                        &source,
                        "DLQ_SPIKE",
                        format!(
                            "Source '{}' DLQ rate {:.3} exceeded threshold {:.3}",
                            source,
                            stat.dlq_rate(),
                            dlq_thresh
                        ),
                    );
                    graph.update_source_freshness(
                        &source,
                        effective_lag,
                        vec![f.finding_id.clone()],
                        false,
                    );
                    findings.push(f);
                }

                if stat.total_events >= 10 && stat.null_rate() > null_thresh {
                    let f = Self::make_d4_finding(
                        &source,
                        "DLQ_SPIKE",
                        format!(
                            "Source '{}' parser null rate {:.3} exceeded threshold {:.3}",
                            source,
                            stat.null_rate(),
                            null_thresh
                        ),
                    );
                    graph.update_source_freshness(
                        &source,
                        effective_lag,
                        vec![f.finding_id.clone()],
                        false,
                    );
                    findings.push(f);
                }
            }
        }

        // 2. Missed synthetic canary edges
        for canary in graph.missed_canaries(now) {
            let f = Self::make_d4_finding(
                &canary.source,
                "CANARY_MISS",
                format!(
                    "Synthetic canary '{}' missed SLA ({}s)",
                    canary.edge_id, canary.sla_seconds
                ),
            );
            let lag = graph
                .source_freshness_state(&canary.source)
                .map(|s| s.current_lag_s)
                .unwrap_or(canary.sla_seconds + 1);
            graph.update_source_freshness(&canary.source, lag, vec![f.finding_id.clone()], true);
            findings.push(f);
        }

        // 3. Reconciliation diff tolerance & collector permission drift (edge kind dropped to zero)
        for rec in reconciliations {
            if let Some(model) = graph.collectors.by_collector_id(&rec.collector_id).cloned() {
                let diff_total = rec.added_by_reconciliation + rec.removed_by_reconciliation;
                if diff_total > model.reconciliation_diff_tolerance {
                    let f = Self::make_d4_finding(
                        &rec.source,
                        "RECONCILIATION_DRIFT",
                        format!(
                            "Collector '{}' reconciliation diff {} exceeded tolerance {}",
                            rec.collector_id, diff_total, model.reconciliation_diff_tolerance
                        ),
                    );
                    let lag = graph
                        .source_freshness_state(&rec.source)
                        .map(|s| s.current_lag_s)
                        .unwrap_or(0);
                    graph.update_source_freshness(
                        &rec.source,
                        lag,
                        vec![f.finding_id.clone()],
                        false,
                    );
                    findings.push(f);
                }

                for expected_kind in &model.emitted_edge_kinds {
                    if rec
                        .edge_counts_by_kind
                        .get(expected_kind)
                        .copied()
                        .unwrap_or(1)
                        == 0
                    {
                        let f = Self::make_d4_finding(
                            &rec.source,
                            "PERMISSION_DRIFT",
                            format!(
                                "Collector '{}' edge kind '{}' dropped to 0 domain-wide",
                                rec.collector_id, expected_kind
                            ),
                        );
                        let lag = graph
                            .source_freshness_state(&rec.source)
                            .map(|s| s.current_lag_s)
                            .unwrap_or(0);
                        graph.update_source_freshness(
                            &rec.source,
                            lag,
                            vec![f.finding_id.clone()],
                            false,
                        );
                        findings.push(f);
                    }
                }
            }
        }

        // 4. Entity resolution merge/split touching any non-UNREACHABLE node (§1.2.4, §1.4 D4)
        for rep in entity_repairs {
            let touches_reachable = rep.affected_canonical_ids.iter().any(|id| {
                graph
                    .get_node(id)
                    .map(|n| n.tier0_reachability.status != ReachabilityStatus::Unreachable)
                    .unwrap_or(false)
            });
            if touches_reachable {
                findings.push(Self::make_d4_finding(
                    "entity_resolution",
                    "ENTITY_RESOLUTION_REPAIR",
                    format!(
                        "Entity repair '{}' ({}) touched non-UNREACHABLE principals: {:?}",
                        rep.repair_id, rep.operation, rep.affected_canonical_ids
                    ),
                ));
            }
        }

        findings
    }

    pub fn make_d4_finding(source: &str, fault_code: &str, detail: String) -> DetectorFinding {
        let now = Utc::now();
        let uid = format!("evt_d4_{}", Uuid::new_v4().simple());
        let synth_event = OcsfEvent {
            class_uid: 2004,
            activity_name: format!("pipeline.integrity.{}", fault_code.to_lowercase()),
            time: now,
            metadata: OcsfMetadata {
                version: irongraph_contracts::PINNED_OCSF_VERSION.to_string(),
                uid,
                source: source.to_string(),
                source_account_id: None,
                profiles: Vec::new(),
                extensions: OcsfMetadataExtensions {
                    raw_sha256: "d4_synthetic_integrity_event".to_string(),
                    source_event_time: now,
                    source_received_at: now,
                },
            },
            actor_native_id: format!("collector:{source}"),
            actor_kind: "CollectorPipeline".to_string(),
            canonical_actor_uuid: Some(format!("collector:{source}")),
            target_native_id: Some(source.to_string()),
            target_canonical_id: Some(source.to_string()),
            target_kind: Some("TelemetryDomain".to_string()),
            crypto_join_keys: HashMap::new(),
            untrusted_fields: HashMap::new(),
            lineage: Default::default(),
            ai_operation: None,
            unmapped: HashMap::from([("detail".to_string(), serde_json::Value::String(detail))]),
            is_mutating: false,
            unmanaged_device: false,
            is_new_asn: false,
        };

        DetectorFinding {
            finding_id: format!("d4_{}", Uuid::new_v4().simple()),
            trigger_type: TriggerType::D4IngestionIntegrity,
            canonical_actor_id: format!("collector:{source}"),
            shared_resource_id: source.to_string(),
            primary_event: Some(synth_event),
            correlated_events: Vec::new(),
            causing_edge_ids: Vec::new(),
            traversal_chain: Vec::new(),
            affected_source: Some(source.to_string()),
            fault_code: Some(fault_code.to_string()),
            canary_touched: fault_code == "CANARY_MISS",
            emitted_at: now,
        }
    }
}
