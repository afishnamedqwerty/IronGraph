use crate::{
    compute_exact_min_cut, compute_tier0_betweenness_centrality, ExplainedPath,
    GraphMutationRecord, OpenGraphEdge, OpenGraphNode, ReachabilityDeltaEvent,
    RemediationCandidate, SourceFreshnessState, SyntheticCanaryRecord,
};
use chrono::{DateTime, Utc};
use irongraph_contracts::{
    CollectorModelsRegistry, EdgeSemanticsRegistry, FreshnessRegistry, ReachabilityStatus,
    Tier0Reachability, Tier0Registry,
};
use std::collections::{HashMap, HashSet, VecDeque};
use uuid::Uuid;

/// Live Cross-Domain BloodHound OpenGraph CDC Engine + Dual-Mode Reachability & Min-Cut Engine (§1.3).
#[derive(Debug, Clone)]
pub struct OpenGraphEngine {
    pub esr: EdgeSemanticsRegistry,
    pub collectors: CollectorModelsRegistry,
    pub freshness: FreshnessRegistry,
    pub tier0: Tier0Registry,
    pub horizon: usize,

    nodes: HashMap<String, OpenGraphNode>,
    edges: HashMap<String, OpenGraphEdge>,
    out_edges: HashMap<String, HashSet<String>>,
    in_edges: HashMap<String, HashSet<String>>,

    /// Per-source freshness and D4 status governing deterministic `UNKNOWN_STALE` overrides.
    source_freshness: HashMap<String, SourceFreshnessState>,
    /// Last computed global Tier-0 minimum edge cut.
    global_min_cut_edges: HashSet<String>,
    global_min_cut_cardinality: usize,
    /// Append-only mutation history for `graph.diff_since`.
    mutations: Vec<GraphMutationRecord>,
    /// Active & observed synthetic canary edges for STDL & D4.
    canaries: HashMap<String, SyntheticCanaryRecord>,
}

impl OpenGraphEngine {
    pub fn new(
        esr: EdgeSemanticsRegistry,
        collectors: CollectorModelsRegistry,
        freshness: FreshnessRegistry,
        tier0: Tier0Registry,
    ) -> Self {
        let horizon = esr.horizon;
        let mut source_freshness = HashMap::new();
        for (src, _) in &freshness.sources {
            source_freshness.insert(
                src.clone(),
                SourceFreshnessState {
                    source: src.clone(),
                    current_lag_s: 0,
                    last_poll_at: Utc::now(),
                    open_d4_situations: Vec::new(),
                    canary_missed: false,
                },
            );
        }

        Self {
            esr,
            collectors,
            freshness,
            tier0,
            horizon,
            nodes: HashMap::new(),
            edges: HashMap::new(),
            out_edges: HashMap::new(),
            in_edges: HashMap::new(),
            source_freshness,
            global_min_cut_edges: HashSet::new(),
            global_min_cut_cardinality: 0,
            mutations: Vec::new(),
            canaries: HashMap::new(),
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn get_node(&self, id: &str) -> Option<&OpenGraphNode> {
        self.nodes.get(id)
    }

    pub fn get_edge(&self, edge_id: &str) -> Option<&OpenGraphEdge> {
        self.edges.get(edge_id)
    }

    pub fn all_nodes(&self) -> impl Iterator<Item = &OpenGraphNode> {
        self.nodes.values()
    }

    pub fn all_edges(&self) -> impl Iterator<Item = &OpenGraphEdge> {
        self.edges.values()
    }

    pub fn is_tier0(&self, node_id: &str) -> bool {
        self.nodes
            .get(node_id)
            .map(|n| self.tier0.is_tier0_node(&n.kinds))
            .unwrap_or(false)
    }

    pub fn tier0_node_ids(&self) -> Vec<String> {
        self.nodes
            .values()
            .filter(|n| self.tier0.is_tier0_node(&n.kinds))
            .map(|n| n.id.clone())
            .collect()
    }

    pub fn global_min_cut(&self) -> (usize, &HashSet<String>) {
        (self.global_min_cut_cardinality, &self.global_min_cut_edges)
    }

    /// Computes exact runtime fanout (distinct incoming + outgoing neighbors) of a node.
    pub fn node_fanout(&self, node_id: &str) -> usize {
        let in_c = self.in_edges.get(node_id).map(|s| s.len()).unwrap_or(0);
        let out_c = self.out_edges.get(node_id).map(|s| s.len()).unwrap_or(0);
        in_c + out_c
    }

    /// Idempotent OpenGraph node upsert. Newly created non-Tier-0 nodes start as `PENDING`
    /// until the next unbounded sweep completes (§1.1, §1.3.4).
    pub fn upsert_node(&mut self, mut node: OpenGraphNode) {
        if node.kinds.is_empty() {
            node.kinds.push("Principal".to_string());
        } else if node.kinds.len() > 3 {
            node.kinds.truncate(3);
        }
        let is_t0 = self.tier0.is_tier0_node(&node.kinds);
        let node_id = node.id.clone();

        if !self.nodes.contains_key(&node_id) {
            node.tier0_reachability = Tier0Reachability {
                status: if is_t0 {
                    ReachabilityStatus::ReachableWithinHorizon
                } else {
                    ReachabilityStatus::Pending
                },
                hops: if is_t0 { Some(0) } else { None },
                horizon: self.horizon,
                nearest_tier0_id: if is_t0 { Some(node_id.clone()) } else { None },
                on_min_cut: false,
                computed_at: Utc::now(),
                inputs_max_source_lag_s: 0,
                stale_blocking_sources: Vec::new(),
            };
        } else if let Some(existing) = self.nodes.get(&node_id) {
            // Preserve materialized reachability on metadata upsert
            node.tier0_reachability = existing.tier0_reachability.clone();
        }

        self.nodes.insert(node_id.clone(), node);
        self.mutations.push(GraphMutationRecord {
            mutation_id: format!("mut_{}", Uuid::new_v4().simple()),
            operation: "NODE_UPSERT".to_string(),
            timestamp: Utc::now(),
            node_id: Some(node_id),
            edge_id: None,
            from_node: None,
            to_node: None,
            edge_kind: None,
            producing_collector: None,
        });
    }

    /// Idempotent event-versioned CDC edge upsert + incremental horizon-bounded reverse BFS (§1.3.4).
    /// Returns all `graph.reachability.delta.v1` transitions triggered by this commit.
    pub fn upsert_edge(&mut self, mut edge: OpenGraphEdge) -> Vec<ReachabilityDeltaEvent> {
        // Idempotent event-version guard
        if let Some(existing) = self.edges.get(&edge.edge_id) {
            if edge.event_version > 0 && edge.event_version < existing.event_version {
                return Vec::new();
            }
        }

        // Enforce ESR control and lineage semantics if not explicitly set
        if let Some(spec) = self.esr.get_edge(&edge.kind) {
            edge.is_control_edge = spec.is_control_edge;
            edge.lineage_class = spec.lineage_class;
            edge.registry_version = self.esr.registry_version.clone();
        }

        // Record canary observation latency if this edge is a scheduled synthetic canary
        if let Some(canary) = self.canaries.get_mut(&edge.edge_id) {
            if canary.observed_in_graph_at.is_none() {
                let now = Utc::now();
                canary.observed_in_graph_at = Some(now);
                canary.stdl_seconds = Some((now - canary.created_at).num_seconds().max(0));
            }
            edge.is_canary = true;
        }

        let edge_id = edge.edge_id.clone();
        let start = edge.start.clone();
        let end = edge.end.clone();
        let is_ctrl = edge.is_control_edge;

        // Ensure endpoints exist as nodes (auto-materializing as PENDING if unseen)
        if !self.nodes.contains_key(&start) {
            self.upsert_node(Self::placeholder_node(&start));
        }
        if !self.nodes.contains_key(&end) {
            self.upsert_node(Self::placeholder_node(&end));
        }

        self.out_edges
            .entry(start.clone())
            .or_default()
            .insert(edge_id.clone());
        self.in_edges
            .entry(end.clone())
            .or_default()
            .insert(edge_id.clone());
        self.mutations.push(GraphMutationRecord {
            mutation_id: format!("mut_{}", Uuid::new_v4().simple()),
            operation: "EDGE_UPSERT".to_string(),
            timestamp: Utc::now(),
            node_id: None,
            edge_id: Some(edge_id.clone()),
            from_node: Some(start),
            to_node: Some(end),
            edge_kind: Some(edge.kind.clone()),
            producing_collector: Some(edge.producing_collector.clone()),
        });
        self.edges.insert(edge_id.clone(), edge);

        if is_ctrl {
            self.recompute_reachability_and_mincut(Some(edge_id), false)
        } else {
            Vec::new()
        }
    }

    /// CDC edge deletion + dirty-subgraph reverse-BFS recomputation (§1.3.4, §1.7 CDC-confirmed closure).
    pub fn delete_edge(&mut self, edge_id: &str) -> Vec<ReachabilityDeltaEvent> {
        let removed = match self.edges.remove(edge_id) {
            Some(e) => e,
            None => return Vec::new(),
        };
        if let Some(s) = self.out_edges.get_mut(&removed.start) {
            s.remove(edge_id);
        }
        if let Some(s) = self.in_edges.get_mut(&removed.end) {
            s.remove(edge_id);
        }
        self.mutations.push(GraphMutationRecord {
            mutation_id: format!("mut_{}", Uuid::new_v4().simple()),
            operation: "EDGE_DELETE".to_string(),
            timestamp: Utc::now(),
            node_id: None,
            edge_id: Some(edge_id.to_string()),
            from_node: Some(removed.start),
            to_node: Some(removed.end),
            edge_kind: Some(removed.kind),
            producing_collector: Some(removed.producing_collector),
        });

        if removed.is_control_edge {
            // Run full unbounded recomputation on deletion so formerly reachable nodes cleanly confirm UNREACHABLE.
            self.recompute_reachability_and_mincut(Some(edge_id.to_string()), true)
        } else {
            Vec::new()
        }
    }

    /// Runs the 15-minute Unbounded Reachability + Global Tier-0 Min-Cut Sweep (§1.3.4).
    /// Resolves all `PENDING` nodes cleanly into `REACHABLE_WITHIN_HORIZON`, `BEYOND_HORIZON`, or `UNREACHABLE`,
    /// applying deterministic per-source `UNKNOWN_STALE` overrides.
    pub fn run_unbounded_sweep(&mut self) -> Vec<ReachabilityDeltaEvent> {
        self.recompute_reachability_and_mincut(None, true)
    }

    /// Updates live source freshness / open D4 state and immediately re-applies `UNKNOWN_STALE` overrides.
    pub fn update_source_freshness(
        &mut self,
        source: impl Into<String>,
        current_lag_s: u64,
        open_d4_situations: Vec<String>,
        canary_missed: bool,
    ) -> Vec<ReachabilityDeltaEvent> {
        let src = source.into();
        self.source_freshness.insert(
            src.clone(),
            SourceFreshnessState {
                source: src,
                current_lag_s,
                last_poll_at: Utc::now(),
                open_d4_situations,
                canary_missed,
            },
        );
        self.recompute_reachability_and_mincut(None, true)
    }

    pub fn source_freshness_state(&self, source: &str) -> Option<&SourceFreshnessState> {
        self.source_freshness.get(source)
    }

    pub fn all_source_freshness(&self) -> Vec<SourceFreshnessState> {
        let mut v: Vec<_> = self.source_freshness.values().cloned().collect();
        v.sort_by(|a, b| a.source.cmp(&b.source));
        v
    }

    pub fn is_source_stale(&self, source: &str) -> bool {
        let bound = self.freshness.bound_for(source);
        match self.source_freshness.get(source) {
            Some(st) => {
                st.current_lag_s > bound || !st.open_d4_situations.is_empty() || st.canary_missed
            }
            None => false,
        }
    }

    /// Registers a scheduled synthetic canary edge creation for STDL tracking (§1.3.3).
    pub fn register_synthetic_canary(&mut self, source: &str, edge_id: &str) -> SyntheticCanaryRecord {
        let sla = self
            .collectors
            .by_source(source)
            .map(|c| c.canary_sla_seconds)
            .unwrap_or(600);
        let rec = SyntheticCanaryRecord {
            canary_id: format!("can_{}", Uuid::new_v4().simple()),
            source: source.to_string(),
            edge_id: edge_id.to_string(),
            created_at: Utc::now(),
            observed_in_graph_at: None,
            stdl_seconds: None,
            sla_seconds: sla,
        };
        self.canaries.insert(edge_id.to_string(), rec.clone());
        rec
    }

    pub fn missed_canaries(&self, now: DateTime<Utc>) -> Vec<SyntheticCanaryRecord> {
        self.canaries
            .values()
            .filter(|c| {
                c.observed_in_graph_at.is_none()
                    && (now - c.created_at).num_seconds() > c.sla_seconds as i64
            })
            .cloned()
            .collect()
    }

    /// Core Reverse-BFS + Global Min-Cut + Freshness `UNKNOWN_STALE` materialization.
    fn recompute_reachability_and_mincut(
        &mut self,
        causing_edge_id: Option<String>,
        unbounded: bool,
    ) -> Vec<ReachabilityDeltaEvent> {
        let tier0_ids = self.tier0_node_ids();
        let tier0_set: HashSet<String> = tier0_ids.iter().cloned().collect();

        // Reverse BFS from all Tier-0 targets along `is_control_edge == true`
        // dist[node] = (hops, nearest_tier0_id, max_path_lag_s, stale_sources_on_path)
        let mut dist: HashMap<String, (usize, String, u64, HashSet<String>)> = HashMap::new();
        let mut queue = VecDeque::new();

        for t0 in &tier0_ids {
            dist.insert(t0.clone(), (0, t0.clone(), 0, HashSet::new()));
            queue.push_back(t0.clone());
        }

        while let Some(curr) = queue.pop_front() {
            let (d, nearest_t0, path_lag, path_stale) = dist[&curr].clone();
            if !unbounded && d >= self.horizon {
                continue;
            }
            if let Some(incoming) = self.in_edges.get(&curr) {
                let mut sorted_in: Vec<&String> = incoming.iter().collect();
                sorted_in.sort();
                for eid in sorted_in {
                    if let Some(edge) = self.edges.get(eid) {
                        if !edge.is_control_edge {
                            continue;
                        }
                        let next_d = d + 1;
                        let edge_source = self
                            .collectors
                            .by_collector_id(&edge.producing_collector)
                            .map(|c| c.source.clone())
                            .unwrap_or_else(|| edge.producing_collector.clone());

                        let mut next_stale = path_stale.clone();
                        if self.is_source_stale(&edge_source) {
                            next_stale.insert(edge_source.clone());
                        }
                        let source_live_lag = self
                            .source_freshness
                            .get(&edge_source)
                            .map(|s| s.current_lag_s)
                            .unwrap_or(0);
                        let next_lag = path_lag
                            .max(edge.source_lag_at_commit_s)
                            .max(source_live_lag);

                        let should_update = match dist.get(&edge.start) {
                            None => true,
                            Some((prev_d, _, _, _)) => next_d < *prev_d,
                        };
                        if should_update {
                            dist.insert(
                                edge.start.clone(),
                                (next_d, nearest_t0.clone(), next_lag, next_stale),
                            );
                            queue.push_back(edge.start.clone());
                        }
                    }
                }
            }
        }

        // Compute global Tier-0 minimum edge cut across all reachable non-Tier-0 entry principals
        let entry_principals: Vec<String> = self
            .nodes
            .keys()
            .filter(|id| {
                !tier0_set.contains(*id)
                    && dist.contains_key(*id)
                    && self
                        .in_edges
                        .get(*id)
                        .map(|inc| {
                            inc.iter()
                                .filter_map(|e| self.edges.get(e))
                                .all(|e| !e.is_control_edge)
                        })
                        .unwrap_or(true)
            })
            .cloned()
            .collect();

        // If cycles exist so no pure entry node has 0 in-degree, use all reachable non-Tier-0 nodes
        let mincut_sources = if entry_principals.is_empty() {
            dist.keys()
                .filter(|id| !tier0_set.contains(*id))
                .cloned()
                .collect::<Vec<_>>()
        } else {
            entry_principals
        };

        let control_edges_tuples: Vec<(String, String, String)> = self
            .edges
            .values()
            .filter(|e| e.is_control_edge)
            .map(|e| (e.edge_id.clone(), e.start.clone(), e.end.clone()))
            .collect();

        let (cut_card, cut_edge_ids) =
            compute_exact_min_cut(&mincut_sources, &tier0_ids, &control_edges_tuples);
        self.global_min_cut_cardinality = cut_card;
        self.global_min_cut_edges = cut_edge_ids.clone();

        // Compute Brandes Tier-0 choke-point betweenness centrality across all nodes
        let all_node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        let centrality_map = compute_tier0_betweenness_centrality(
            &all_node_ids,
            &tier0_ids,
            &control_edges_tuples,
        );

        let mut nodes_on_min_cut: HashSet<String> = HashSet::new();
        for eid in &cut_edge_ids {
            if let Some(e) = self.edges.get(eid) {
                nodes_on_min_cut.insert(e.start.clone());
            }
        }

        // Materialize node reachability & emit deltas
        let mut deltas = Vec::new();
        let now = Utc::now();
        let mut node_ids: Vec<String> = self.nodes.keys().cloned().collect();
        node_ids.sort();

        for nid in node_ids {
            let node_kinds = self.nodes[&nid].kinds.clone();
            let prev = self.nodes[&nid].tier0_reachability.clone();

            // Check collectors capable of emitting an inbound control edge to this node's kinds
            let mut blocking_sources: HashSet<String> = HashSet::new();
            let mut max_lag = 0u64;
            for src in self.collectors.sources_affecting_node_kinds(&node_kinds) {
                if let Some(sf) = self.source_freshness.get(&src) {
                    max_lag = max_lag.max(sf.current_lag_s);
                }
                if self.is_source_stale(&src) {
                    blocking_sources.insert(src);
                }
            }

            let (mut status, hops, nearest_t0) = if let Some((d, t0, p_lag, p_stale)) = dist.get(&nid) {
                max_lag = max_lag.max(*p_lag);
                for s in p_stale {
                    blocking_sources.insert(s.clone());
                }
                if *d <= self.horizon {
                    (ReachabilityStatus::ReachableWithinHorizon, Some(*d), Some(t0.clone()))
                } else {
                    (ReachabilityStatus::BeyondHorizon, Some(*d), Some(t0.clone()))
                }
            } else if unbounded {
                (ReachabilityStatus::Unreachable, None, None)
            } else {
                // In incremental H=5 mode, preserve PENDING or BEYOND_HORIZON rather than falsely asserting UNREACHABLE
                match prev.status {
                    ReachabilityStatus::Pending => (ReachabilityStatus::Pending, None, None),
                    ReachabilityStatus::BeyondHorizon => {
                        (ReachabilityStatus::BeyondHorizon, prev.hops, prev.nearest_tier0_id.clone())
                    }
                    _ => (ReachabilityStatus::Unreachable, None, None),
                }
            };

            let mut stale_list: Vec<String> = blocking_sources.into_iter().collect();
            stale_list.sort();
            // Fail-closed freshness override: ANY stale relevant collector forces UNKNOWN_STALE
            if !stale_list.is_empty() && !tier0_set.contains(&nid) {
                status = ReachabilityStatus::UnknownStale;
            }

            let on_min_cut = nodes_on_min_cut.contains(&nid);

            let updated = Tier0Reachability {
                status,
                hops,
                horizon: self.horizon,
                nearest_tier0_id: nearest_t0.clone(),
                on_min_cut,
                computed_at: now,
                inputs_max_source_lag_s: max_lag,
                stale_blocking_sources: stale_list,
            };

            if prev.status != updated.status
                || prev.hops != updated.hops
                || prev.on_min_cut != updated.on_min_cut
            {
                deltas.push(ReachabilityDeltaEvent {
                    delta_id: format!("dlt_{}", Uuid::new_v4().simple()),
                    node_id: nid.clone(),
                    old_status: prev.status,
                    new_status: updated.status,
                    old_hops: prev.hops,
                    new_hops: updated.hops,
                    old_on_min_cut: prev.on_min_cut,
                    new_on_min_cut: updated.on_min_cut,
                    nearest_tier0_id: nearest_t0,
                    causing_edge_id: causing_edge_id.clone(),
                    emitted_at: now,
                });
            }

            if let Some(n) = self.nodes.get_mut(&nid) {
                n.tier0_reachability = updated;
                n.choke_point_centrality = *centrality_map.get(&nid).unwrap_or(&0.0);
            }
        }

        deltas
    }

    /// Authoritative Read-Replica Path Explanation Query (§1.3.5) returning up to `k` shortest control paths within horizon H=5.
    pub fn explain_shortest_paths(&self, start_node_id: &str, k: usize) -> Vec<ExplainedPath> {
        let mut results = Vec::new();
        if !self.nodes.contains_key(start_node_id) || k == 0 {
            return results;
        }
        let tier0_set: HashSet<String> = self.tier0_node_ids().into_iter().collect();
        if tier0_set.contains(start_node_id) {
            return results;
        }

        // BFS enumerating simple control paths up to `horizon` hops sorted naturally by hop length
        let mut queue: VecDeque<(Vec<String>, Vec<String>)> = VecDeque::new();
        queue.push_back((vec![start_node_id.to_string()], Vec::new()));

        while let Some((node_chain, edge_chain)) = queue.pop_front() {
            if results.len() >= k {
                break;
            }
            let curr = node_chain.last().unwrap();
            if edge_chain.len() >= self.horizon {
                continue;
            }
            if let Some(outgoing) = self.out_edges.get(curr) {
                let mut sorted_out: Vec<&String> = outgoing.iter().collect();
                sorted_out.sort();
                for eid in sorted_out {
                    let edge = &self.edges[eid];
                    if !edge.is_control_edge {
                        continue;
                    }
                    if node_chain.contains(&edge.end) {
                        continue;
                    }
                    let mut next_nodes = node_chain.clone();
                    next_nodes.push(edge.end.clone());
                    let mut next_edges = edge_chain.clone();
                    next_edges.push(eid.clone());

                    if tier0_set.contains(&edge.end) {
                        let target_kind = self
                            .nodes
                            .get(&edge.end)
                            .and_then(|n| n.kinds.first().cloned())
                            .unwrap_or_else(|| "Tier0Asset".to_string());
                        results.push(ExplainedPath {
                            tier0_target: edge.end.clone(),
                            tier0_target_kind: target_kind,
                            hops: next_edges.len(),
                            node_chain: next_nodes,
                            edge_chain: next_edges
                                .iter()
                                .filter_map(|id| self.edges.get(id).cloned())
                                .collect(),
                        });
                        if results.len() >= k {
                            break;
                        }
                    } else {
                        queue.push_back((next_nodes, next_edges));
                    }
                }
            }
        }
        results
    }

    /// Computes exact min-cut remediation candidates separating `node_ids` from `Tier0Asset` (§1.7, `graph.get_path_remediation_candidates`).
    pub fn remediation_candidates_for(&self, node_ids: &[String]) -> Vec<RemediationCandidate> {
        let tier0_ids = self.tier0_node_ids();
        let control_edges: Vec<(String, String, String)> = self
            .edges
            .values()
            .filter(|e| e.is_control_edge)
            .map(|e| (e.edge_id.clone(), e.start.clone(), e.end.clone()))
            .collect();

        let (_, cut_ids) = compute_exact_min_cut(node_ids, &tier0_ids, &control_edges);
        let mut out = Vec::new();
        let mut sorted_cut: Vec<String> = cut_ids.into_iter().collect();
        sorted_cut.sort();
        for eid in sorted_cut {
            if let Some(edge) = self.edges.get(&eid) {
                let is_reversible = self
                    .esr
                    .get_edge(&edge.kind)
                    .map(|s| s.reversible_revert)
                    .unwrap_or(false);
                out.push(RemediationCandidate {
                    edge_id: edge.edge_id.clone(),
                    from_node: edge.start.clone(),
                    to_node: edge.end.clone(),
                    edge_kind: edge.kind.clone(),
                    min_cut_member: true,
                    usage_30d: edge.usage_30d,
                    owner_team: if edge.owner_team.is_empty() {
                        "unassigned".to_string()
                    } else {
                        edge.owner_team.clone()
                    },
                    linked_ticket: edge.linked_ticket.clone(),
                    is_reversible,
                });
            }
        }
        // Sort deterministically by lowest 30d usage first (least operational disruption)
        out.sort_by(|a, b| a.usage_30d.cmp(&b.usage_30d).then(a.edge_id.cmp(&b.edge_id)));
        out
    }

    /// Returns 1..=2 hop inbound/outbound control neighborhood for `opengraph.get_node_neighborhood`.
    pub fn get_neighborhood(&self, node_id: &str, max_hops: usize) -> (Vec<OpenGraphNode>, Vec<OpenGraphEdge>) {
        let hops = max_hops.clamp(1, 2);
        let mut visited_nodes: HashSet<String> = HashSet::new();
        let mut collected_edges: HashSet<String> = HashSet::new();
        let mut queue = VecDeque::new();

        if self.nodes.contains_key(node_id) {
            visited_nodes.insert(node_id.to_string());
            queue.push_back((node_id.to_string(), 0usize));
        }

        while let Some((curr, d)) = queue.pop_front() {
            if d >= hops {
                continue;
            }
            if let Some(out_e) = self.out_edges.get(&curr) {
                for eid in out_e {
                    collected_edges.insert(eid.clone());
                    let next = &self.edges[eid].end;
                    if visited_nodes.insert(next.clone()) {
                        queue.push_back((next.clone(), d + 1));
                    }
                }
            }
            if let Some(in_e) = self.in_edges.get(&curr) {
                for eid in in_e {
                    collected_edges.insert(eid.clone());
                    let prev = &self.edges[eid].start;
                    if visited_nodes.insert(prev.clone()) {
                        queue.push_back((prev.clone(), d + 1));
                    }
                }
            }
        }

        let mut nodes: Vec<OpenGraphNode> = visited_nodes
            .into_iter()
            .filter_map(|id| self.nodes.get(&id).cloned())
            .collect();
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        let mut edges: Vec<OpenGraphEdge> = collected_edges
            .into_iter()
            .filter_map(|id| self.edges.get(&id).cloned())
            .collect();
        edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
        (nodes, edges)
    }

    /// Returns all mutations touching a node's 2-hop neighborhood since `t_prev_utc` (`graph.diff_since`).
    pub fn diff_since(&self, node_id: &str, t_prev_utc: DateTime<Utc>) -> Vec<GraphMutationRecord> {
        let (nbr_nodes, nbr_edges) = self.get_neighborhood(node_id, 2);
        let node_set: HashSet<String> = nbr_nodes.into_iter().map(|n| n.id).collect();
        let edge_set: HashSet<String> = nbr_edges.into_iter().map(|e| e.edge_id).collect();

        self.mutations
            .iter()
            .filter(|m| {
                m.timestamp >= t_prev_utc
                    && (m.node_id.as_ref().map(|id| node_set.contains(id)).unwrap_or(false)
                        || m.edge_id.as_ref().map(|id| edge_set.contains(id)).unwrap_or(false)
                        || m.from_node.as_ref().map(|id| node_set.contains(id)).unwrap_or(false)
                        || m.to_node.as_ref().map(|id| node_set.contains(id)).unwrap_or(false))
            })
            .cloned()
            .collect()
    }

    /// Computes estate-wide Tier-0 Reachability Exposure (TRE) over non-Tier-0 principals (§1.8, D5).
    pub fn compute_tre(&self) -> (f64, usize, usize) {
        let mut total_non_t0 = 0usize;
        let mut reachable_non_t0 = 0usize;
        for n in self.nodes.values() {
            if self.tier0.is_tier0_node(&n.kinds) {
                continue;
            }
            total_non_t0 += 1;
            if matches!(
                n.tier0_reachability.status,
                ReachabilityStatus::ReachableWithinHorizon | ReachabilityStatus::BeyondHorizon
            ) {
                reachable_non_t0 += 1;
            }
        }
        let ratio = if total_non_t0 == 0 {
            0.0
        } else {
            reachable_non_t0 as f64 / total_non_t0 as f64
        };
        (ratio, reachable_non_t0, total_non_t0)
    }

    pub fn edges_from(&self, node_id: &str) -> Vec<&OpenGraphEdge> {
        self.out_edges
            .get(node_id)
            .map(|ids| ids.iter().filter_map(|id| self.edges.get(id)).collect())
            .unwrap_or_default()
    }

    fn placeholder_node(id: &str) -> OpenGraphNode {
        OpenGraphNode {
            id: id.to_string(),
            kinds: vec!["Principal".to_string()],
            properties: Default::default(),
            tier0_reachability: Tier0Reachability {
                status: ReachabilityStatus::Pending,
                hops: None,
                horizon: 5,
                nearest_tier0_id: None,
                on_min_cut: false,
                computed_at: Utc::now(),
                inputs_max_source_lag_s: 0,
                stale_blocking_sources: Vec::new(),
            },
            choke_point_centrality: 0.0,
            is_probationary: false,
            is_canary: false,
            trust_boundary: None,
        }
    }
}
