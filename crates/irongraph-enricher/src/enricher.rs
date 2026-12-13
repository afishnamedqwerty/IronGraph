use crate::{DeterministicFeatureExtractor, GraphAdaptiveRouter, QuarantinedSummarizerClient};
use chrono::Utc;
use irongraph_contracts::{
    ActorFlags, AliasedCorrelatedEvent, AliasedPathContext, AliasedPathEdge, AliasedPrimaryEvent,
    AliasedReachability, AliasedRemediationCandidate, AliasedTraversalStep, ApmContext,
    AwfRegistry, ChangeProvenance, EnrichedSituationPayload, PositionalAliasMap,
    ReachabilityStatus, SourceFreshnessEntry, UntrustedContentFeatureEntry,
};
use irongraph_detectors::RawSituation;
use irongraph_graph::OpenGraphEngine;
use std::collections::BTreeSet;

/// Output of the Enrichment Service: both the zero-raw-string aliased payload for SGLang
/// AND the authoritative bijective `PositionalAliasMap` stored in session state (Redis/in-memory).
#[derive(Debug, Clone)]
pub struct EnrichedSituationBundle {
    pub payload: EnrichedSituationPayload,
    pub alias_map: PositionalAliasMap,
    /// Exposed/affected principal whose reachability, path, and remediation govern decisions.
    pub canonical_actor_id: String,
    /// Initiating operator/actor of the creating or triggering event (may differ from affected principal).
    pub initiating_actor_id: String,
    pub canonical_resource_id: String,
    pub raw_trust_edge_age_hours: f64,
    pub all_sources_fresh: bool,
    pub open_d4_count: usize,
}

/// Stage B + C + D — Situation Enricher, Feature Isolator & Positional Local Aliaser (§1.5).
pub struct SituationEnricher {
    extractor: DeterministicFeatureExtractor,
    summarizer: Option<QuarantinedSummarizerClient>,
}

impl SituationEnricher {
    pub fn new(awf: AwfRegistry, summarizer: Option<QuarantinedSummarizerClient>) -> Self {
        Self {
            extractor: DeterministicFeatureExtractor::new(awf),
            summarizer,
        }
    }

    pub async fn enrich(
        &self,
        raw: &RawSituation,
        graph: &OpenGraphEngine,
        apm: ApmContext,
    ) -> anyhow::Result<EnrichedSituationBundle> {
        let mut alias_map = PositionalAliasMap::new();
        let now = Utc::now();

        // 1. Register primary event, affected/exposed principal (authoritative for path/TCB/remediation!),
        //    and initiating actor (preserved separately when an admin/operator acts on another user's behalf).
        let e01 = alias_map.register_event(&raw.primary_event.metadata.uid)?;
        let affected_principal = if !raw.canonical_actor_id.trim().is_empty() {
            raw.canonical_actor_id.clone()
        } else {
            raw.primary_event
                .canonical_actor_uuid
                .clone()
                .unwrap_or_else(|| raw.primary_event.actor_native_id.clone())
        };
        let initiating_actor = raw
            .primary_event
            .canonical_actor_uuid
            .clone()
            .unwrap_or_else(|| raw.primary_event.actor_native_id.clone());

        let actor_canonical = affected_principal;
        let affected_alias = alias_map.register_node(&actor_canonical)?;
        let initiating_alias = alias_map.register_node(&initiating_actor)?;

        let primary_event = AliasedPrimaryEvent {
            alias: e01.clone(),
            ocsf_class_uid: raw.primary_event.class_uid,
            actor_alias: initiating_alias.clone(),
            actor_kind: raw.primary_event.actor_kind.clone(),
            observed_action: raw.primary_event.activity_name.clone(),
            affected_principal_alias: if initiating_actor != actor_canonical {
                Some(affected_alias)
            } else {
                None
            },
        };

        // 2. Register correlated events
        let mut correlated_ocsf_events = Vec::with_capacity(raw.correlated_events.len());
        let mut event_sources: BTreeSet<String> = BTreeSet::new();
        event_sources.insert(raw.primary_event.metadata.source.clone());

        for ev in &raw.correlated_events {
            event_sources.insert(ev.metadata.source.clone());
            let ev_alias = alias_map.register_event(&ev.metadata.uid)?;
            let ev_actor_alias = ev
                .canonical_actor_uuid
                .as_deref()
                .map(|id| alias_map.register_node(id))
                .transpose()?;
            let ev_target_alias = ev
                .target_canonical_id
                .as_deref()
                .or(ev.target_native_id.as_deref())
                .map(|id| alias_map.register_node(id))
                .transpose()?;

            correlated_ocsf_events.push(AliasedCorrelatedEvent {
                alias: ev_alias,
                class_uid: ev.class_uid,
                source: ev.metadata.source.clone(),
                action: ev.activity_name.clone(),
                actor_alias: ev_actor_alias,
                target_alias: ev_target_alias,
            });
        }

        // 3. Query OpenGraph Read Replica for reachability, best path, and min-cut remediation candidates
        let actor_node = graph.get_node(&actor_canonical);
        let reach = actor_node.map(|n| n.tier0_reachability.clone());
        let reach_status = reach
            .as_ref()
            .map(|r| r.status)
            .unwrap_or(ReachabilityStatus::Pending);
        let hops = reach.as_ref().and_then(|r| r.hops);
        let horizon = reach.as_ref().map(|r| r.horizon).unwrap_or(graph.horizon);
        let on_min_cut = reach.as_ref().map(|r| r.on_min_cut).unwrap_or(false);
        let nearest_tier0_id = reach.as_ref().and_then(|r| r.nearest_tier0_id.clone());

        let explained_paths = graph.explain_shortest_paths(&actor_canonical, 1);
        let mut best_path_aliased = Vec::new();
        let mut min_edge_age_hours = f64::INFINITY;
        let mut linked_ticket = None;
        let mut linked_pr = None;
        let mut speculative_gate_result = "LEGACY_BASELINE".to_string();
        let mut vendor_held_grant = false;

        if let Some(best) = explained_paths.first() {
            for edge in &best.edge_chain {
                let g_alias = alias_map.register_edge(&edge.edge_id)?;
                let from_a = alias_map.register_node(&edge.start)?;
                let to_a = alias_map.register_node(&edge.end)?;
                let created_a = if !edge.created_event_uid.is_empty() {
                    Some(alias_map.register_event(&edge.created_event_uid)?)
                } else {
                    None
                };

                if let Some(cm) = graph.collectors.by_collector_id(&edge.producing_collector) {
                    event_sources.insert(cm.source.clone());
                }

                let age_h = (now - edge.first_observed_at).num_seconds() as f64 / 3600.0;
                if age_h < min_edge_age_hours {
                    min_edge_age_hours = age_h;
                    linked_ticket = edge.linked_ticket.clone();
                    linked_pr = edge.linked_pr.clone();
                    speculative_gate_result = edge
                        .speculative_gate_result
                        .clone()
                        .unwrap_or_else(|| format!("{:?}", edge.change_provenance_state));
                }
                vendor_held_grant |= edge.vendor_held_grant;

                best_path_aliased.push(AliasedPathEdge {
                    alias: g_alias,
                    edge_kind: edge.kind.clone(),
                    from_alias: from_a,
                    to_alias: to_a,
                    lineage_class: edge.lineage_class,
                    producing_collector: edge.producing_collector.clone(),
                    first_observed_at: edge.first_observed_at,
                    created_event_alias: created_a,
                    source_lag_at_commit_s: edge.source_lag_at_commit_s,
                    change_provenance_state: edge.change_provenance_state,
                });
            }
        }
        let trust_edge_age_hours = if min_edge_age_hours.is_finite() {
            (min_edge_age_hours * 10.0).round() / 10.0
        } else {
            9999.0
        };

        let nearest_tier0_alias = nearest_tier0_id
            .as_deref()
            .map(|id| alias_map.register_node(id))
            .transpose()?;
        let nearest_tier0_kind = nearest_tier0_id
            .as_deref()
            .and_then(|id| graph.get_node(id))
            .and_then(|n| n.kinds.first().cloned());

        // 4. Alias D2 traversal chain
        let mut traversal_chain = Vec::with_capacity(raw.traversal_chain.len());
        for step in &raw.traversal_chain {
            let g_alias = alias_map.register_edge(&step.edge_id)?;
            let e_alias = alias_map.register_event(&step.usage_event_uid)?;
            traversal_chain.push(AliasedTraversalStep {
                step: step.step,
                edge_alias: g_alias,
                usage_event_alias: e_alias,
                lineage_proof: step.lineage_proof.clone(),
                t: step.timestamp,
            });
        }

        // 5. Compute deterministic min-cut remediation candidates (`C01..C32`, bounded to prevent alias overflow)
        let raw_candidates =
            graph.remediation_candidates_for(std::slice::from_ref(&actor_canonical));
        let mut remediation_candidates = Vec::with_capacity(raw_candidates.len().min(32));
        for cand in raw_candidates.into_iter().take(32) {
            let g_alias = alias_map.register_edge(&cand.edge_id)?;
            let c_alias = alias_map.register_candidate(&cand.edge_id)?;
            remediation_candidates.push(AliasedRemediationCandidate {
                alias: c_alias,
                edge_alias: g_alias,
                min_cut_member: cand.min_cut_member,
                usage_30d: cand.usage_30d,
                owner_team: cand.owner_team,
                linked_ticket: cand.linked_ticket,
            });
        }

        // 6. Per-source freshness & open D4 health
        let mut open_d4_set: BTreeSet<String> = raw.open_d4_uids.iter().cloned().collect();
        let mut source_freshness = Vec::new();
        let mut any_canary_missed = false;

        for src in &event_sources {
            let bound = graph.freshness.bound_for(src);
            if let Some(st) = graph.source_freshness_state(src) {
                for d4 in &st.open_d4_situations {
                    open_d4_set.insert(d4.clone());
                }
                any_canary_missed |= st.canary_missed;
                let stale = graph.is_source_stale(src);
                source_freshness.push(SourceFreshnessEntry {
                    source: src.clone(),
                    lag_seconds: st.current_lag_s,
                    freshness_bound_seconds: bound,
                    status: if stale { "STALE" } else { "FRESH" }.to_string(),
                });
            } else {
                source_freshness.push(SourceFreshnessEntry {
                    source: src.clone(),
                    lag_seconds: 0,
                    freshness_bound_seconds: bound,
                    status: "FRESH".to_string(),
                });
            }
        }
        let mut open_d4_aliases = Vec::new();
        for d4_uid in open_d4_set.iter().take(19) {
            open_d4_aliases.push(alias_map.register_d4(d4_uid)?);
        }

        // 7. Stage B: Deterministic AWF Feature Extraction + On-Demand Quarantined Summarization
        // ZERO raw attacker-writable strings enter the payload!
        let mut untrusted_content_features = Vec::new();
        let all_events = std::iter::once((e01.clone(), &raw.primary_event)).chain(
            raw.correlated_events
                .iter()
                .zip(correlated_ocsf_events.iter())
                .map(|(ev, aliased)| (aliased.alias.clone(), ev)),
        );

        for (ev_alias, ev) in all_events {
            let mut sorted_fields: Vec<(&String, &String)> = ev.untrusted_fields.iter().collect();
            sorted_fields.sort_by(|a, b| a.0.cmp(b.0));
            for (field, raw_text) in sorted_fields {
                let ref_key = format!("{}::{}", ev.metadata.uid, field);
                let u_alias = alias_map.register_untrusted(ref_key)?;
                let features = self.extractor.extract(raw_text);
                let quarantined_summary = if let Some(client) = &self.summarizer {
                    if QuarantinedSummarizerClient::should_summarize_field(field) {
                        Some(client.summarize_untrusted(field, raw_text).await)
                    } else {
                        None
                    }
                } else {
                    None
                };
                untrusted_content_features.push(UntrustedContentFeatureEntry {
                    alias: u_alias,
                    field: field.clone(),
                    source_event_alias: ev_alias.clone(),
                    features,
                    quarantined_summary,
                });
            }
        }

        // Clean-source violation applies to active within-horizon control paths (leaving BEYOND_HORIZON in T2 per §3.2)
        let clean_source_violation = !graph.is_tier0(&actor_canonical)
            && reach_status == ReachabilityStatus::ReachableWithinHorizon
            && hops.map(|h| h <= 2).unwrap_or(false);

        let actor_probationary = actor_node.map(|n| n.is_probationary).unwrap_or(false);
        let canary_touched = raw.canary_touched || actor_node.map(|n| n.is_canary).unwrap_or(false);

        // 8. Deterministic Graph-Adaptive Routing (§3.2)
        let pre_triage_policy = GraphAdaptiveRouter::assign_policy(
            reach_status,
            hops,
            on_min_cut,
            clean_source_violation,
            trust_edge_age_hours,
            &raw.trigger_types,
            &source_freshness,
            &open_d4_aliases,
            &apm,
            &untrusted_content_features,
            canary_touched,
            actor_probationary,
        );

        let all_sources_fresh = source_freshness.iter().all(|s| s.status == "FRESH");
        let open_d4_count = open_d4_aliases.len();

        let payload = EnrichedSituationPayload {
            payload_schema_version: "2.1.0".to_string(),
            situation_uid: raw.situation_uid.clone(),
            trigger_types: raw.trigger_types.clone(),
            tre_gate_phase: raw.tre_gate_phase,
            window_start_utc: raw.window_start_utc,
            window_end_utc: raw.window_end_utc,
            alias_bounds: alias_map.bounds(),
            primary_event,
            correlated_ocsf_events,
            path_context: AliasedPathContext {
                tier0_reachability: AliasedReachability {
                    status: reach_status,
                    hops,
                    horizon,
                    nearest_tier0_alias,
                    nearest_tier0_kind,
                    on_min_cut,
                },
                best_path: best_path_aliased,
                traversal_chain,
                trust_edge_age_hours,
                clean_source_violation,
                change_provenance: ChangeProvenance {
                    linked_ticket,
                    linked_pr,
                    speculative_gate_result,
                },
            },
            remediation_candidates,
            source_freshness,
            ingestion_health: irongraph_contracts::IngestionHealthSummary {
                open_d4_aliases,
                canary_status: if any_canary_missed { "MISSED" } else { "OK" }.to_string(),
            },
            apm_context: apm,
            untrusted_content_features,
            actor_flags: ActorFlags {
                probationary: actor_probationary,
                canary_touched,
                vendor_held_grant,
            },
            pre_triage_policy,
        };

        Ok(EnrichedSituationBundle {
            payload,
            alias_map,
            canonical_actor_id: actor_canonical,
            initiating_actor_id: initiating_actor,
            canonical_resource_id: nearest_tier0_id
                .unwrap_or_else(|| raw.shared_resource_id.clone()),
            raw_trust_edge_age_hours: trust_edge_age_hours,
            all_sources_fresh,
            open_d4_count,
        })
    }
}
