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
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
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
    /// Monotonic graph revision incremented on every committed topology change.
    graph_revision: u64,
    /// Deletion tombstones (`edge_id` -> highest deleted `event_version`) preventing stale creation replays.
    deleted_edge_versions: HashMap<String, u64>,

    /// Per-source freshness and D4 status governing deterministic `UNKNOWN_STALE` overrides.
    source_freshness: HashMap<String, SourceFreshnessState>,
    // Legacy CDC has no reliable scope when a producer is missing. Latch the
    // integrity fault until an operator reconciles and rebuilds the snapshot.
    pub admission_faults: BTreeSet<String>,
    /// Last computed global Tier-0 minimum edge cut.
    global_min_cut_edges: HashSet<String>,
    global_min_cut_cardinality: usize,
    /// Append-only bounded mutation history for `graph.diff_since`.
    mutations: VecDeque<GraphMutationRecord>,
    /// Active & observed synthetic canary edges for STDL & D4.
    canaries: HashMap<String, SyntheticCanaryRecord>,
}

const MAX_MUTATION_HISTORY: usize = 50_000;

impl OpenGraphEngine {
    pub fn new(
        esr: EdgeSemanticsRegistry,
        collectors: CollectorModelsRegistry,
        freshness: FreshnessRegistry,
        tier0: Tier0Registry,
    ) -> Self {
        let horizon = esr.horizon;
        let mut source_freshness = HashMap::new();
        for src in freshness.sources.keys() {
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
            graph_revision: 0,
            deleted_edge_versions: HashMap::new(),
            source_freshness,
            admission_faults: BTreeSet::new(),
            global_min_cut_edges: HashSet::new(),
            global_min_cut_cardinality: 0,
            mutations: VecDeque::new(),
            canaries: HashMap::new(),
        }
    }

    pub fn graph_revision(&self) -> u64 {
        self.graph_revision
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

    pub fn deleted_tombstones(&self) -> &HashMap<String, u64> {
        &self.deleted_edge_versions
    }

    pub fn restore_tombstone(&mut self, edge_id: String, version: u64) {
        self.deleted_edge_versions.insert(edge_id, version);
    }

    /// Resolves a canonical or provider-prefixed node ID against the graph deterministically.
    pub fn resolve_existing_node_id(
        &self,
        canonical_id: Option<&str>,
        source: &str,
        native_id: &str,
    ) -> Option<String> {
        if let Some(cid) = canonical_id {
            if self.nodes.contains_key(cid) {
                return Some(cid.to_string());
            }
        }
        let prefixed = format!("{source}:{native_id}");
        if self.nodes.contains_key(&prefixed) {
            return Some(prefixed);
        }
        if self.nodes.contains_key(native_id) {
            return Some(native_id.to_string());
        }
        None
    }

    pub fn is_tier0(&self, node_id: &str) -> bool {
        self.nodes
            .get(node_id)
            .map(|n| self.tier0.is_tier0_node(&n.kinds))
            .unwrap_or(false)
    }

    pub fn tier0_node_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .nodes
            .values()
            .filter(|n| self.tier0.is_tier0_node(&n.kinds))
            .map(|n| n.id.clone())
            .collect();
        ids.sort();
        ids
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

    fn push_mutation(&mut self, rec: GraphMutationRecord) {
        if self.mutations.len() >= MAX_MUTATION_HISTORY {
            self.mutations.pop_front();
        }
        self.mutations.push_back(rec);
    }

    /// Idempotent OpenGraph node upsert. Recomputes reachability immediately if Tier-0 classification
    /// changes (e.g., late promotion of a placeholder node to `Tier0Asset` or demotion) and returns deltas.
    pub fn upsert_node(&mut self, mut node: OpenGraphNode) -> Vec<ReachabilityDeltaEvent> {
        if node.kinds.is_empty() {
            node.kinds.push("Principal".to_string());
        } else if node.kinds.len() > 3 {
            node.kinds.truncate(3);
        }
        let is_t0 = self.tier0.is_tier0_node(&node.kinds);
        let node_id = node.id.clone();

        let prev_is_t0 = self
            .nodes
            .get(&node_id)
            .map(|existing| self.tier0.is_tier0_node(&existing.kinds));

        if let Some(existing) = self.nodes.get(&node_id) {
            node.tier0_reachability = existing.tier0_reachability.clone();
            node.choke_point_centrality = existing.choke_point_centrality;
        } else {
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
        }

        let tier0_changed = match prev_is_t0 {
            Some(old_t0) => old_t0 != is_t0,
            None => is_t0,
        };
        let has_incident_edges = self
            .in_edges
            .get(&node_id)
            .map(|s| !s.is_empty())
            .unwrap_or(false)
            || self
                .out_edges
                .get(&node_id)
                .map(|s| !s.is_empty())
                .unwrap_or(false);

        self.nodes.insert(node_id.clone(), node);
        self.graph_revision += 1;
        self.push_mutation(GraphMutationRecord {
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

        if tier0_changed && has_incident_edges {
            self.recompute_reachability_and_mincut(None, true, false)
        } else {
            Vec::new()
        }
    }

    pub fn admission_fault(&self, edge: &OpenGraphEdge) -> Option<&'static str> {
        let Some(spec) = self.esr.get_edge(&edge.kind) else {
            return Some("ESR_UNMAPPED_KIND");
        };
        let Some(c) = self.collectors.by_collector_id(&edge.producing_collector) else {
            return Some("COLLECTOR_UNREGISTERED");
        };
        if !self.freshness.sources.contains_key(&c.source) {
            return Some("COLLECTOR_UNREGISTERED");
        }
        if !c.emitted_edge_kinds.contains(&spec.kind) {
            return Some("COLLECTOR_KIND_MISMATCH");
        }
        if edge.edge_id.is_empty()
            || edge.start.is_empty()
            || edge.end.is_empty()
            || self
                .edges
                .get(&edge.edge_id)
                .is_some_and(|e| e.producing_collector != edge.producing_collector)
        {
            return Some("INVALID_RELATION");
        }
        None
    }

    pub fn quarantine(&mut self, code: &str) -> Vec<ReachabilityDeltaEvent> {
        if !self.admission_faults.insert(code.to_owned()) {
            return vec![];
        }
        self.graph_revision += 1;
        self.recompute_reachability_and_mincut(None, true, false)
    }

    /// Idempotent event-versioned CDC edge upsert + exact reverse-BFS reachability recomputation (§1.3.4).
    /// - Rejects stale/duplicate versions (`event_version <= existing.event_version`) and post-deletion replays (`<= tombstone`).
    /// - Atomically cleans old adjacency indexes if endpoints change on a higher version.
    /// - Enforces ESR control-edge semantics authoritatively (unknown kinds are quarantined).
    pub fn upsert_edge(&mut self, mut edge: OpenGraphEdge) -> Vec<ReachabilityDeltaEvent> {
        if let Some(code) = self.admission_fault(&edge) {
            return self.quarantine(code);
        }
        let incoming_ver = edge.event_version.max(1);
        edge.event_version = incoming_ver;

        // 1. Deletion tombstone guard: reject replayed creations at or below deleted version
        if let Some(&del_ver) = self.deleted_edge_versions.get(&edge.edge_id) {
            if incoming_ver <= del_ver {
                return Vec::new();
            }
        }

        // 2. Enforce authoritative ESR control & lineage semantics (never trust caller for unknown kinds)
        if let Some(spec) = self.esr.get_edge(&edge.kind) {
            edge.is_control_edge = spec.is_control_edge;
            edge.lineage_class = spec.lineage_class;
            edge.registry_version = self.esr.registry_version.clone();
        } else {
            return self.quarantine("ESR_UNMAPPED_KIND");
        }

        // 3. Idempotent monotonic version guard & atomic endpoint re-indexing
        let mut topology_changed = true;
        let mut old_was_control = false;
        if let Some(existing) = self.edges.get(&edge.edge_id) {
            if incoming_ver <= existing.event_version {
                return Vec::new();
            }
            old_was_control = existing.is_control_edge;
            let same_topology = existing.start == edge.start
                && existing.end == edge.end
                && existing.is_control_edge == edge.is_control_edge;
            if same_topology {
                topology_changed = false;
            } else {
                // Atomically remove stale adjacency index entries for old endpoints
                let old_start = existing.start.clone();
                let old_end = existing.end.clone();
                if let Some(s) = self.out_edges.get_mut(&old_start) {
                    s.remove(&edge.edge_id);
                }
                if let Some(s) = self.in_edges.get_mut(&old_end) {
                    s.remove(&edge.edge_id);
                }
            }
        }

        // 4. Record canary observation latency if this edge is a scheduled synthetic canary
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
        self.graph_revision += 1;
        self.push_mutation(GraphMutationRecord {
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

        // Fast path: metadata-only version update with identical endpoints & control flag skips O(V+E) recompute
        if !topology_changed {
            return Vec::new();
        }

        if is_ctrl || old_was_control {
            // Exact unbounded reverse BFS + min-cut (fast O(V+E), captures 6+ hop BEYOND_HORIZON immediately!)
            // Expensive O(V*(V+E)) Brandes centrality is deferred to run_unbounded_sweep().
            self.recompute_reachability_and_mincut(Some(edge_id), true, false)
        } else {
            Vec::new()
        }
    }

    /// Source revisions order grant revocations, including a delete arriving before its create.
    pub fn delete_versioned(&mut self, id: &str, version: u64) -> Vec<ReachabilityDeltaEvent> {
        if version == 0
            || self
                .edges
                .get(id)
                .is_some_and(|e| e.event_version >= version)
            || self
                .deleted_edge_versions
                .get(id)
                .is_some_and(|v| *v >= version)
        {
            return vec![];
        }
        let deltas = self.delete_edge(id);
        self.deleted_edge_versions.insert(id.into(), version);
        deltas
    }

    /// CDC edge deletion + deletion tombstone + exact unbounded recomputation (§1.3.4, §1.7 CDC-confirmed closure).
    pub fn delete_edge(&mut self, edge_id: &str) -> Vec<ReachabilityDeltaEvent> {
        let removed = match self.edges.remove(edge_id) {
            Some(e) => e,
            None => return Vec::new(),
        };
        let tomb_ver = removed.event_version.max(1);
        self.deleted_edge_versions
            .entry(edge_id.to_string())
            .and_modify(|v| *v = (*v).max(tomb_ver))
            .or_insert(tomb_ver);

        if let Some(s) = self.out_edges.get_mut(&removed.start) {
            s.remove(edge_id);
        }
        if let Some(s) = self.in_edges.get_mut(&removed.end) {
            s.remove(edge_id);
        }
        self.graph_revision += 1;
        self.push_mutation(GraphMutationRecord {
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
            self.recompute_reachability_and_mincut(Some(edge_id.to_string()), true, false)
        } else {
            Vec::new()
        }
    }

    /// Runs the 15-minute Unbounded Reachability + Global Tier-0 Min-Cut + Brandes Centrality Sweep (§1.3.4).
    pub fn run_unbounded_sweep(&mut self) -> Vec<ReachabilityDeltaEvent> {
        self.recompute_reachability_and_mincut(None, true, true)
    }

    /// Updates live source freshness / open D4 state (preserving/merging active faults rather than overwriting)
    /// and immediately re-applies `UNKNOWN_STALE` overrides.
    pub fn update_source_freshness(
        &mut self,
        source: impl Into<String>,
        current_lag_s: u64,
        open_d4_situations: Vec<String>,
        canary_missed: bool,
    ) -> Vec<ReachabilityDeltaEvent> {
        let src = source.into();
        let entry =
            self.source_freshness
                .entry(src.clone())
                .or_insert_with(|| SourceFreshnessState {
                    source: src,
                    current_lag_s: 0,
                    last_poll_at: Utc::now(),
                    open_d4_situations: Vec::new(),
                    canary_missed: false,
                });
        entry.current_lag_s = current_lag_s;
        entry.last_poll_at = Utc::now();
        entry.canary_missed = entry.canary_missed || canary_missed;
        let mut merged: BTreeSet<String> = entry.open_d4_situations.iter().cloned().collect();
        for d4 in open_d4_situations {
            merged.insert(d4);
        }
        entry.open_d4_situations = merged.into_iter().collect();
        self.recompute_reachability_and_mincut(None, true, false)
    }

    /// Records observed event delivery lag from live telemetry ingestion without clearing active faults.
    pub fn record_observed_source_lag(
        &mut self,
        source: &str,
        lag_s: u64,
    ) -> Vec<ReachabilityDeltaEvent> {
        let entry = self
            .source_freshness
            .entry(source.to_string())
            .or_insert_with(|| SourceFreshnessState {
                source: source.to_string(),
                current_lag_s: 0,
                last_poll_at: Utc::now(),
                open_d4_situations: Vec::new(),
                canary_missed: false,
            });
        entry.current_lag_s = entry.current_lag_s.max(lag_s);
        entry.last_poll_at = Utc::now();
        let bound = self.freshness.bound_for(source);
        if entry.current_lag_s > bound {
            self.recompute_reachability_and_mincut(None, true, false)
        } else {
            Vec::new()
        }
    }

    /// Clears resolved D4 faults and resets source lag once collector health recovers.
    pub fn resolve_source_faults(&mut self, source: &str) -> Vec<ReachabilityDeltaEvent> {
        if let Some(entry) = self.source_freshness.get_mut(source) {
            entry.current_lag_s = 0;
            entry.last_poll_at = Utc::now();
            entry.open_d4_situations.clear();
            entry.canary_missed = false;
        }
        self.recompute_reachability_and_mincut(None, true, false)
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
        if !self.freshness.sources.contains_key(source) {
            return true;
        }
        let bound = self.freshness.bound_for(source);
        let now = Utc::now();
        match self.source_freshness.get(source) {
            Some(st) => {
                let poll_age_s = (now - st.last_poll_at).num_seconds().max(0) as u64;
                st.current_lag_s > bound
                    || poll_age_s > bound
                    || !st.open_d4_situations.is_empty()
                    || st.canary_missed
            }
            None => true,
        }
    }

    /// Registers a scheduled synthetic canary edge creation for STDL tracking (§1.3.3).
    pub fn register_synthetic_canary(
        &mut self,
        source: &str,
        edge_id: &str,
    ) -> SyntheticCanaryRecord {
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

    /// Finds one deterministic representative node from every source Strongly Connected Component (SCC)
    /// among reachable non-Tier-0 nodes (zero incoming control edges from outside the SCC).
    /// Captures both 0-indegree principals AND isolated source cycles (e.g. C <-> D -> T).
    fn compute_source_scc_representatives(
        &self,
        reachable_non_t0: &HashSet<String>,
    ) -> Vec<String> {
        if reachable_non_t0.is_empty() {
            return Vec::new();
        }
        let mut nodes: Vec<&str> = reachable_non_t0.iter().map(|s| s.as_str()).collect();
        nodes.sort_unstable();

        // Kosaraju pass 1: finish order on forward graph restricted to reachable_non_t0
        let mut visited: HashSet<&str> = HashSet::new();
        let mut order: Vec<&str> = Vec::with_capacity(nodes.len());

        for &start in &nodes {
            if visited.contains(start) {
                continue;
            }
            let mut stack: Vec<(&str, bool)> = vec![(start, false)];
            while let Some((u, expanded)) = stack.pop() {
                if expanded {
                    order.push(u);
                    continue;
                }
                if !visited.insert(u) {
                    continue;
                }
                stack.push((u, true));
                if let Some(eids) = self.out_edges.get(u) {
                    for eid in eids {
                        if let Some(e) = self.edges.get(eid) {
                            if e.is_control_edge
                                && reachable_non_t0.contains(&e.end)
                                && !visited.contains(e.end.as_str())
                            {
                                stack.push((e.end.as_str(), false));
                            }
                        }
                    }
                }
            }
        }

        // Kosaraju pass 2: assign SCC IDs on reverse graph
        let mut comp_id: HashMap<&str, usize> = HashMap::new();
        let mut comps: Vec<Vec<&str>> = Vec::new();
        for &u in order.iter().rev() {
            if comp_id.contains_key(u) {
                continue;
            }
            let cid = comps.len();
            let mut members = Vec::new();
            let mut q = VecDeque::new();
            comp_id.insert(u, cid);
            q.push_back(u);
            while let Some(v) = q.pop_front() {
                members.push(v);
                if let Some(eids) = self.in_edges.get(v) {
                    for eid in eids {
                        if let Some(e) = self.edges.get(eid) {
                            if e.is_control_edge
                                && reachable_non_t0.contains(&e.start)
                                && !comp_id.contains_key(e.start.as_str())
                            {
                                comp_id.insert(e.start.as_str(), cid);
                                q.push_back(e.start.as_str());
                            }
                        }
                    }
                }
            }
            members.sort_unstable();
            comps.push(members);
        }

        // Source SCCs have zero incoming control edges from any different SCC
        let mut scc_has_incoming = vec![false; comps.len()];
        for &u in &nodes {
            let cu = comp_id[u];
            if let Some(eids) = self.out_edges.get(u) {
                for eid in eids {
                    if let Some(e) = self.edges.get(eid) {
                        if e.is_control_edge {
                            if let Some(&cv) = comp_id.get(e.end.as_str()) {
                                if cu != cv {
                                    scc_has_incoming[cv] = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut reps = Vec::new();
        for (cid, members) in comps.into_iter().enumerate() {
            if !scc_has_incoming[cid] {
                if let Some(&rep) = members.first() {
                    reps.push(rep.to_string());
                }
            }
        }
        reps.sort();
        reps
    }

    /// Core Reverse-BFS + Source-SCC Global Min-Cut + Freshness `UNKNOWN_STALE` materialization.
    fn recompute_reachability_and_mincut(
        &mut self,
        causing_edge_id: Option<String>,
        unbounded: bool,
        compute_centrality: bool,
    ) -> Vec<ReachabilityDeltaEvent> {
        let tier0_ids = self.tier0_node_ids();
        let tier0_set: HashSet<String> = tier0_ids.iter().cloned().collect();

        // Reverse BFS from all sorted Tier-0 targets along `is_control_edge == true`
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

                        match dist.get_mut(&edge.start) {
                            None => {
                                dist.insert(
                                    edge.start.clone(),
                                    (next_d, nearest_t0.clone(), next_lag, next_stale),
                                );
                                queue.push_back(edge.start.clone());
                            }
                            Some((prev_d, prev_t0, prev_lag, prev_stale)) => {
                                if next_d < *prev_d {
                                    *prev_d = next_d;
                                    *prev_t0 = nearest_t0.clone();
                                    *prev_lag = next_lag;
                                    *prev_stale = next_stale;
                                    queue.push_back(edge.start.clone());
                                } else if next_d == *prev_d {
                                    // Deterministic tie-break + merge stale dependencies across equal-cost shortest paths
                                    if nearest_t0 < *prev_t0 {
                                        *prev_t0 = nearest_t0.clone();
                                    }
                                    *prev_lag = (*prev_lag).max(next_lag);
                                    for s in next_stale {
                                        prev_stale.insert(s);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Compute global Tier-0 minimum edge cut across all source SCCs of reachable non-Tier-0 nodes
        let reachable_non_t0: HashSet<String> = dist
            .keys()
            .filter(|id| !tier0_set.contains(*id))
            .cloned()
            .collect();
        let mincut_sources = self.compute_source_scc_representatives(&reachable_non_t0);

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

        let centrality_map = if compute_centrality {
            let all_node_ids: Vec<String> = self.nodes.keys().cloned().collect();
            Some(compute_tier0_betweenness_centrality(
                &all_node_ids,
                &tier0_ids,
                &control_edges_tuples,
            ))
        } else {
            None
        };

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

            let (mut status, hops, nearest_t0) =
                if let Some((d, t0, p_lag, p_stale)) = dist.get(&nid) {
                    max_lag = max_lag.max(*p_lag);
                    for s in p_stale {
                        blocking_sources.insert(s.clone());
                    }
                    if *d <= self.horizon {
                        (
                            ReachabilityStatus::ReachableWithinHorizon,
                            Some(*d),
                            Some(t0.clone()),
                        )
                    } else {
                        (
                            ReachabilityStatus::BeyondHorizon,
                            Some(*d),
                            Some(t0.clone()),
                        )
                    }
                } else if unbounded {
                    (ReachabilityStatus::Unreachable, None, None)
                } else {
                    match prev.status {
                        ReachabilityStatus::Pending => (ReachabilityStatus::Pending, None, None),
                        ReachabilityStatus::BeyondHorizon => (
                            ReachabilityStatus::BeyondHorizon,
                            prev.hops,
                            prev.nearest_tier0_id.clone(),
                        ),
                        _ => (ReachabilityStatus::Unreachable, None, None),
                    }
                };

            blocking_sources.extend(self.admission_faults.iter().cloned());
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
                if let Some(ref cmap) = centrality_map {
                    n.choke_point_centrality = *cmap.get(&nid).unwrap_or(&0.0);
                }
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
        out.sort_by(|a, b| {
            a.usage_30d
                .cmp(&b.usage_30d)
                .then(a.edge_id.cmp(&b.edge_id))
        });
        out
    }

    /// Returns 1..=2 hop inbound/outbound control neighborhood for `opengraph.get_node_neighborhood`.
    pub fn get_neighborhood(
        &self,
        node_id: &str,
        max_hops: usize,
    ) -> (Vec<OpenGraphNode>, Vec<OpenGraphEdge>) {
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
                    && (m
                        .node_id
                        .as_ref()
                        .map(|id| node_set.contains(id))
                        .unwrap_or(false)
                        || m.edge_id
                            .as_ref()
                            .map(|id| edge_set.contains(id))
                            .unwrap_or(false)
                        || m.from_node
                            .as_ref()
                            .map(|id| node_set.contains(id))
                            .unwrap_or(false)
                        || m.to_node
                            .as_ref()
                            .map(|id| node_set.contains(id))
                            .unwrap_or(false))
            })
            .cloned()
            .collect()
    }

    pub fn tre_eligible(&self, n: &OpenGraphNode) -> bool {
        !n.is_canary
            && !self.tier0.is_tier0_node(&n.kinds)
            && n.kinds.iter().any(|k| {
                matches!(
                    k.as_str(),
                    "Principal"
                        | "IDPUser"
                        | "User"
                        | "Human"
                        | "OAuthApp"
                        | "AWSRole"
                        | "AWSUser"
                        | "ServiceAccount"
                        | "GCPServiceAccount"
                        | "AzureServicePrincipal"
                        | "SnowflakeUser"
                        | "SnowflakeRole"
                        | "LLMAgent"
                        | "AgentClass"
                        | "BuildRunner"
                        | "Workload"
                        | "GHWorkflow"
                        | "VendorIntegration"
                        | "SharedServiceAccount"
                        | "BreakGlassAccount"
                        | "MCPServer"
                )
            })
    }

    /// Computes estate-wide Tier-0 Reachability Exposure (TRE) over non-Tier-0 principals (§1.8, D5).
    /// Returns `(tre_ratio, reachable_count, total_non_t0_count)`.
    pub fn compute_tre(&self) -> (f64, usize, usize) {
        let mut total_non_t0 = 0usize;
        let mut reachable_non_t0 = 0usize;
        for n in self.nodes.values() {
            if !self.tre_eligible(n) {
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

    /// Returns `(unknown_stale_count, pending_count)` among non-Tier-0 nodes so D5 freezes rollout on degraded visibility.
    pub fn compute_unknown_counts(&self) -> (usize, usize) {
        let mut stale = 0usize;
        let mut pending = 0usize;
        for n in self.nodes.values() {
            if !self.tre_eligible(n) {
                continue;
            }
            match n.tier0_reachability.status {
                ReachabilityStatus::UnknownStale => stale += 1,
                ReachabilityStatus::Pending => pending += 1,
                _ => {}
            }
        }
        (stale, pending)
    }

    pub fn edges_from(&self, node_id: &str) -> Vec<&OpenGraphEdge> {
        self.out_edges
            .get(node_id)
            .map(|ids| ids.iter().filter_map(|id| self.edges.get(id)).collect())
            .unwrap_or_default()
    }

    /// Validates internal adjacency index consistency against the canonical edge map (for differential tests).
    pub fn verify_adjacency_integrity(&self) -> bool {
        let mut expected_out: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut expected_in: HashMap<&str, HashSet<&str>> = HashMap::new();
        for (eid, e) in &self.edges {
            expected_out
                .entry(e.start.as_str())
                .or_default()
                .insert(eid.as_str());
            expected_in
                .entry(e.end.as_str())
                .or_default()
                .insert(eid.as_str());
        }
        for (node, eids) in &self.out_edges {
            for eid in eids {
                if !expected_out
                    .get(node.as_str())
                    .map(|s| s.contains(eid.as_str()))
                    .unwrap_or(false)
                {
                    return false;
                }
            }
        }
        for (node, eids) in &self.in_edges {
            for eid in eids {
                if !expected_in
                    .get(node.as_str())
                    .map(|s| s.contains(eid.as_str()))
                    .unwrap_or(false)
                {
                    return false;
                }
            }
        }
        true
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
