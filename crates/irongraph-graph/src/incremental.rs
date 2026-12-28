//! IronGraph v4 Incremental Graph Engine:
//! - Reverse 0-1 shortest-path forests per Tier-0 sink using parent pointers (no O(V·T·L) path copies)
//! - Incremental insert relaxation + subtree-bounded withdrawal repair
//! - Micro-batching with revision ranges & materialized interval index for fast `--at` explain
//! - Full-rebuild oracle verification (divergence sets P0 `engine_fault` and reverts to rebuild)
//! - Conjunctive prerequisites (AND-nodes), edge guards (conditions/denies), renewal tracking
//! - Meaningful costed cuts (cheapest edge cut, cheapest node cut, zero-legit-disruption cut) & iterative choke points
use crate::DinicMinCut;
use anyhow::{ensure, Result};
use irongraph_lineage::GuardVerdict;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IncrementalEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: String,
    pub producer: String,
    /// 0 or 1 for reverse 0-1 BFS reachability horizon.
    pub hop_cost: usize,
    pub valid_from: i64,
    pub valid_until: Option<i64>,
    #[serde(default)]
    pub guard: GuardVerdict,
    /// Optional AND-node conjunctive group ID (e.g., `iam:PassRole` + `lambda:CreateFunction`).
    #[serde(default)]
    pub conjunctive_group: Option<String>,
    /// Observed legitimate consumer count strictly from ATTRIBUTED + GOVERNED workloads
    /// (comments.md §1.5: ungoverned/unattributed traffic contributes 0 so adversaries cannot game cuts).
    #[serde(default)]
    pub observed_legit_consumers: u64,
    /// Registry-defined base remediation effort (never supplied by producer).
    #[serde(default = "default_base_effort")]
    pub registry_base_effort: u64,
}

impl IncrementalEdge {
    /// Record observed `CONSUMED_BY` traffic; only ATTRIBUTED & GOVERNED consumers add operational
    /// impact weight (prevents adversarial traffic inflation of backdoor edges).
    pub fn record_consumer_traffic(&mut self, count: u64, attributed_and_governed: bool) {
        if attributed_and_governed {
            self.observed_legit_consumers = self.observed_legit_consumers.saturating_add(count);
        }
    }
}

/// Stage A (comments.md §1.1): Single-principal / single-session conjunctive escalation rule.
/// E.g., `iam:PassRole` + `lambda:CreateFunction` held simultaneously by one IAM role collapses
/// into a single sound OR-graph edge `RoleX --[ESCALATE_VIA_LAMBDA]--> TargetRole` BEFORE Stage B
/// runs its reverse 0-1 SSSP forest (preventing cross-session false positives across disjoint roles).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConjunctiveRule {
    pub id: String,
    pub required_permissions: BTreeSet<String>,
    pub escalation_kind: String,
    pub target_role: String,
    pub hop_cost: usize,
}

/// Effective policy evaluation snapshot for a single principal / single calling session (Stage A).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrincipalPolicyState {
    pub principal_id: String,
    pub effective_allowed_permissions: BTreeSet<String>,
    pub explicit_denies: BTreeSet<String>,
    /// Optional IAM permission boundary allowlist (if present, every required perm must be inside).
    pub boundary_allowed: Option<BTreeSet<String>>,
    /// Optional organization SCP allowlist (if present, every required perm must be inside).
    pub scp_allowed: Option<BTreeSet<String>>,
    /// Permissions gated by unevaluable conditions (marks materialized escalation `Unevaluable`/`possible`).
    pub unevaluable_conditions: BTreeSet<String>,
}

/// Stage A materializer: collapses intra-principal conjunctive rules into sound OR-graph edges.
pub struct IntraPrincipalConjunctiveMaterializer;

impl IntraPrincipalConjunctiveMaterializer {
    pub fn materialize_edges(
        state: &PrincipalPolicyState,
        rules: &[ConjunctiveRule],
        producer: &str,
        valid_from: i64,
    ) -> Vec<IncrementalEdge> {
        let mut out = Vec::new();
        for rule in rules {
            if rule.required_permissions.is_empty() {
                continue;
            }
            let mut all_allowed = true;
            let mut any_unevaluable = false;
            for perm in &rule.required_permissions {
                let allowed = state.effective_allowed_permissions.contains(perm);
                let denied = state.explicit_denies.contains(perm);
                let in_boundary = state
                    .boundary_allowed
                    .as_ref()
                    .is_none_or(|b| b.contains(perm));
                let in_scp = state.scp_allowed.as_ref().is_none_or(|s| s.contains(perm));
                if !allowed || denied || !in_boundary || !in_scp {
                    all_allowed = false;
                    break;
                }
                if state.unevaluable_conditions.contains(perm) {
                    any_unevaluable = true;
                }
            }
            if all_allowed {
                out.push(IncrementalEdge {
                    id: format!("stage_a:{}:{}", state.principal_id, rule.id),
                    from: state.principal_id.clone(),
                    to: rule.target_role.clone(),
                    kind: rule.escalation_kind.clone(),
                    producer: producer.to_string(),
                    hop_cost: rule.hop_cost,
                    valid_from,
                    valid_until: None,
                    guard: if any_unevaluable {
                        GuardVerdict::Unevaluable
                    } else {
                        GuardVerdict::Allowed
                    },
                    conjunctive_group: Some(rule.id.clone()),
                    observed_legit_consumers: 0,
                    registry_base_effort: 10,
                });
            }
        }
        out
    }
}

fn default_base_effort() -> u64 {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AndPrerequisite {
    pub id: String,
    /// All prerequisite capability nodes that a principal must hold to activate this escalation.
    pub required_inputs: BTreeSet<String>,
    /// Target node reached once ALL `required_inputs` are satisfied.
    pub target: String,
    pub hop_cost: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum GraphMutation {
    Upsert(IncrementalEdge),
    Withdraw { edge_id: String },
}

/// Parent-pointer entry in a per-sink reverse 0-1 shortest-path forest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParentEntry {
    dist: usize,
    parent_node: Option<String>,
    parent_edge: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReconstructedWitness {
    pub cost: usize,
    pub edges: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BatchDelta {
    pub from_rev: u64,
    pub to_rev: u64,
    pub added_pairs: BTreeSet<(String, String)>,
    pub removed_pairs: BTreeSet<(String, String)>,
    pub engine_fault: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OracleDivergence {
    pub sink: String,
    pub node: String,
    pub incremental_dist: Option<usize>,
    pub rebuild_dist: Option<usize>,
}

/// Materialized interval index entry for fast `--at` / revision queries without full journal replay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionSnapshot {
    pub revision: u64,
    pub valid_from: i64,
    pub valid_until: Option<i64>,
    pub reachable_pairs: BTreeSet<(String, String)>,
    pub active_edge_count: usize,
}

/// Single-journal incremental reverse 0-1 SSSP engine with full-rebuild oracle verification.
#[derive(Debug, Clone)]
pub struct IncrementalGraphEngine {
    sinks: BTreeSet<String>,
    edges: BTreeMap<String, IncrementalEdge>,
    /// Reverse adjacency: `to -> Vec<edge_id>` for verified/allowed edges only.
    incoming: BTreeMap<String, BTreeSet<String>>,
    /// Forward adjacency: `from -> Vec<edge_id>` for verified/allowed edges only.
    outgoing: BTreeMap<String, BTreeSet<String>>,
    /// Unevaluable-guard edges held in `possible` (never confirmed!).
    possible_edges: BTreeMap<String, IncrementalEdge>,
    /// Conjunctive AND-node prerequisites.
    and_gates: BTreeMap<String, AndPrerequisite>,
    /// Per-sink reverse 0-1 shortest-path forests using parent pointers (no copied edge vectors).
    forests: BTreeMap<String, BTreeMap<String, ParentEntry>>,
    /// P0 fault flag latched if oracle verification ever detects divergence (freezes autonomy).
    pub engine_fault: bool,
    pub current_revision: u64,
    /// Materialized interval index for fast `--at` explain queries.
    snapshots: Vec<RevisionSnapshot>,
    /// Micro-batch staging buffer (committed in <= 250ms batches).
    pending_batch: Vec<GraphMutation>,
    batch_started_ms: Option<u64>,
    pub max_batch_window_ms: u64,
}

impl IncrementalGraphEngine {
    pub fn new(sinks: BTreeSet<String>) -> Self {
        let mut engine = Self {
            sinks: sinks.clone(),
            edges: BTreeMap::new(),
            incoming: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            possible_edges: BTreeMap::new(),
            and_gates: BTreeMap::new(),
            forests: BTreeMap::new(),
            engine_fault: false,
            current_revision: 0,
            snapshots: Vec::new(),
            pending_batch: Vec::new(),
            batch_started_ms: None,
            max_batch_window_ms: 250,
        };
        for sink in sinks {
            let mut f = BTreeMap::new();
            f.insert(
                sink.clone(),
                ParentEntry {
                    dist: 0,
                    parent_node: None,
                    parent_edge: None,
                },
            );
            engine.forests.insert(sink, f);
        }
        engine
    }

    pub fn add_sink(&mut self, sink: String) {
        if self.sinks.insert(sink.clone()) {
            let forest = self.build_forest_for_sink(&sink);
            self.forests.insert(sink, forest);
        }
    }

    pub fn register_and_prerequisite(&mut self, gate: AndPrerequisite) {
        self.and_gates.insert(gate.id.clone(), gate);
        self.rebuild_all_forests();
    }

    /// Two-Stage Pipeline entry point (comments.md §1.1):
    /// Runs Stage A (`IntraPrincipalConjunctiveMaterializer`) on every principal's single-session
    /// policy state and feeds the resulting sound OR-graph edges into Stage B's incremental
    /// reverse 0-1 SSSP forest.
    pub fn apply_principal_policy_states(
        &mut self,
        states: &[PrincipalPolicyState],
        rules: &[ConjunctiveRule],
        producer: &str,
        valid_at_s: i64,
    ) -> BatchDelta {
        let mut muts = Vec::new();
        for state in states {
            // Withdraw any previously materialized Stage A edges for this principal that no longer fire
            let materialized = IntraPrincipalConjunctiveMaterializer::materialize_edges(
                state, rules, producer, valid_at_s,
            );
            let active_ids: BTreeSet<String> = materialized.iter().map(|e| e.id.clone()).collect();
            for rule in rules {
                let eid = format!("stage_a:{}:{}", state.principal_id, rule.id);
                if !active_ids.contains(&eid)
                    && (self.edges.contains_key(&eid) || self.possible_edges.contains_key(&eid))
                {
                    muts.push(GraphMutation::Withdraw { edge_id: eid });
                }
            }
            for edge in materialized {
                muts.push(GraphMutation::Upsert(edge));
            }
        }
        let from_rev = self.current_revision;
        let to_rev = from_rev + 1;
        self.apply_micro_batch(from_rev, to_rev, muts, valid_at_s)
    }

    pub fn active_edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn possible_edge_ids(&self) -> BTreeSet<String> {
        self.possible_edges.keys().cloned().collect()
    }

    /// Stage a mutation into the micro-batch buffer; flushes automatically if >= `max_batch_window_ms`.
    pub fn stage_mutation(
        &mut self,
        mutation: GraphMutation,
        now_ms: u64,
        valid_at_s: i64,
    ) -> Option<BatchDelta> {
        if self.batch_started_ms.is_none() {
            self.batch_started_ms = Some(now_ms);
        }
        self.pending_batch.push(mutation);
        if now_ms.saturating_sub(self.batch_started_ms.unwrap_or(now_ms))
            >= self.max_batch_window_ms
        {
            Some(self.flush_batch(valid_at_s))
        } else {
            None
        }
    }

    /// Commit all staged micro-batch mutations with a single repair pass per sink.
    pub fn flush_batch(&mut self, valid_at_s: i64) -> BatchDelta {
        let batch = std::mem::take(&mut self.pending_batch);
        self.batch_started_ms = None;
        let from_rev = self.current_revision;
        let to_rev = from_rev + batch.len().max(1) as u64;
        self.apply_micro_batch(from_rev, to_rev, batch, valid_at_s)
    }

    /// Apply a batch of mutations incrementally (one bounded repair pass per sink) and record an
    /// interval-indexed snapshot for fast `--at` explain queries.
    pub fn apply_micro_batch(
        &mut self,
        from_rev: u64,
        to_rev: u64,
        mutations: Vec<GraphMutation>,
        valid_at_s: i64,
    ) -> BatchDelta {
        let before_pairs = self.reachable_pairs();
        let mut inserted_heads: BTreeSet<String> = BTreeSet::new();
        let mut invalidated_roots: BTreeSet<String> = BTreeSet::new();

        for m in mutations {
            match m {
                GraphMutation::Upsert(edge) => {
                    // Remove any previous version of this edge ID first.
                    if let Some(old) = self.remove_edge_raw(&edge.id) {
                        invalidated_roots.insert(old.from);
                    }
                    self.possible_edges.remove(&edge.id);
                    match edge.guard {
                        GuardVerdict::Denied => {
                            // Explicit deny suppresses the edge completely.
                        }
                        GuardVerdict::Unevaluable => {
                            // Unevaluable condition marks edge `possible`, never confirmed.
                            self.possible_edges.insert(edge.id.clone(), edge);
                        }
                        GuardVerdict::Allowed => {
                            let head = edge.to.clone();
                            self.insert_edge_raw(edge);
                            inserted_heads.insert(head);
                        }
                    }
                }
                GraphMutation::Withdraw { edge_id } => {
                    self.possible_edges.remove(&edge_id);
                    if let Some(old) = self.remove_edge_raw(&edge_id) {
                        invalidated_roots.insert(old.from);
                    }
                }
            }
        }

        // One incremental repair pass per Tier-0 sink.
        let sinks: Vec<String> = self.sinks.iter().cloned().collect();
        for sink in sinks {
            if !self.and_gates.is_empty() {
                // Linear-time AND/OR reverse search when conjunctive gates are present.
                let rebuilt = self.build_forest_for_sink(&sink);
                self.forests.insert(sink, rebuilt);
            } else {
                self.repair_sink(&sink, &invalidated_roots, &inserted_heads);
            }
        }

        self.current_revision = to_rev;
        let after_pairs = self.reachable_pairs();
        let added_pairs = after_pairs.difference(&before_pairs).cloned().collect();
        let removed_pairs = before_pairs.difference(&after_pairs).cloned().collect();

        if let Some(last) = self.snapshots.last_mut() {
            if last.valid_until.is_none() && valid_at_s >= last.valid_from {
                last.valid_until = Some(valid_at_s);
            }
        }
        self.snapshots.push(RevisionSnapshot {
            revision: to_rev,
            valid_from: valid_at_s,
            valid_until: None,
            reachable_pairs: after_pairs,
            active_edge_count: self.edges.len(),
        });

        BatchDelta {
            from_rev,
            to_rev,
            added_pairs,
            removed_pairs,
            engine_fault: self.engine_fault,
        }
    }

    fn insert_edge_raw(&mut self, edge: IncrementalEdge) {
        self.incoming
            .entry(edge.to.clone())
            .or_default()
            .insert(edge.id.clone());
        self.outgoing
            .entry(edge.from.clone())
            .or_default()
            .insert(edge.id.clone());
        self.edges.insert(edge.id.clone(), edge);
    }

    fn remove_edge_raw(&mut self, edge_id: &str) -> Option<IncrementalEdge> {
        let old = self.edges.remove(edge_id)?;
        if let Some(set) = self.incoming.get_mut(&old.to) {
            set.remove(edge_id);
        }
        if let Some(set) = self.outgoing.get_mut(&old.from) {
            set.remove(edge_id);
        }
        Some(old)
    }

    /// Bounded subtree invalidation + 0-1 SSSP relaxation repair for a single Tier-0 sink.
    fn repair_sink(
        &mut self,
        sink: &str,
        invalidated_roots: &BTreeSet<String>,
        inserted_heads: &BTreeSet<String>,
    ) {
        let Some(mut forest) = self.forests.remove(sink) else {
            return;
        };

        // 1. Collect the exact subtree hanging off invalidated roots (reverse parent-pointer BFS).
        let mut children_map: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (node, entry) in &forest {
            if let Some(parent) = &entry.parent_node {
                children_map
                    .entry(parent.as_str())
                    .or_default()
                    .push(node.clone());
            }
        }
        let mut affected: BTreeSet<String> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        for root in invalidated_roots {
            if root != sink && forest.contains_key(root) && affected.insert(root.clone()) {
                queue.push_back(root.clone());
            }
        }
        while let Some(u) = queue.pop_front() {
            if let Some(kids) = children_map.get(u.as_str()) {
                for k in kids {
                    if k != sink && affected.insert(k.clone()) {
                        queue.push_back(k.clone());
                    }
                }
            }
        }
        // Remove affected subtree nodes from the forest.
        for u in &affected {
            forest.remove(u);
        }

        // 2. Seed priority deque from:
        //    (a) surviving frontier neighbors of affected nodes (re-attaching from surviving out-edges)
        //    (b) heads of newly inserted edges that are already in the forest
        let mut seeds: Vec<(usize, String)> = Vec::new();
        for u in &affected {
            if let Some(out_ids) = self.outgoing.get(u) {
                for eid in out_ids {
                    if let Some(e) = self.edges.get(eid) {
                        if let Some(head_entry) = forest.get(&e.to) {
                            let cand = head_entry.dist + e.hop_cost;
                            let better = forest.get(u).is_none_or(|cur| cand < cur.dist);
                            if better {
                                forest.insert(
                                    u.clone(),
                                    ParentEntry {
                                        dist: cand,
                                        parent_node: Some(e.to.clone()),
                                        parent_edge: Some(e.id.clone()),
                                    },
                                );
                                seeds.push((cand, u.clone()));
                            }
                        }
                    }
                }
            }
        }
        for head in inserted_heads {
            if let Some(entry) = forest.get(head) {
                seeds.push((entry.dist, head.clone()));
            }
        }
        seeds.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut dq: VecDeque<String> = seeds.into_iter().map(|(_, n)| n).collect();

        // 3. Relax 0-1 BFS outward in reverse direction (from `v` to incoming neighbors `u`).
        while let Some(v) = dq.pop_front() {
            let Some(v_dist) = forest.get(&v).map(|e| e.dist) else {
                continue;
            };
            let Some(in_ids) = self.incoming.get(&v) else {
                continue;
            };
            for eid in in_ids {
                let Some(e) = self.edges.get(eid) else {
                    continue;
                };
                let cand = v_dist + e.hop_cost;
                let improve = forest.get(&e.from).is_none_or(|old| cand < old.dist);
                if improve {
                    forest.insert(
                        e.from.clone(),
                        ParentEntry {
                            dist: cand,
                            parent_node: Some(v.clone()),
                            parent_edge: Some(e.id.clone()),
                        },
                    );
                    if e.hop_cost == 0 {
                        dq.push_front(e.from.clone());
                    } else {
                        dq.push_back(e.from.clone());
                    }
                }
            }
        }

        self.forests.insert(sink.to_string(), forest);
    }

    /// Full reverse 0-1 BFS (including linear-time conjunctive AND-node prerequisites).
    fn build_forest_for_sink(&self, sink: &str) -> BTreeMap<String, ParentEntry> {
        let mut forest: BTreeMap<String, ParentEntry> = BTreeMap::new();
        forest.insert(
            sink.to_string(),
            ParentEntry {
                dist: 0,
                parent_node: None,
                parent_edge: None,
            },
        );
        let mut dq: VecDeque<String> = VecDeque::from([sink.to_string()]);
        let relax_standard = |forest: &mut BTreeMap<String, ParentEntry>,
                              dq: &mut VecDeque<String>| {
            while let Some(v) = dq.pop_front() {
                let Some(v_dist) = forest.get(&v).map(|e| e.dist) else {
                    continue;
                };
                if let Some(in_ids) = self.incoming.get(&v) {
                    for eid in in_ids {
                        let Some(e) = self.edges.get(eid) else {
                            continue;
                        };
                        let cand = v_dist + e.hop_cost;
                        if forest.get(&e.from).is_none_or(|old| cand < old.dist) {
                            forest.insert(
                                e.from.clone(),
                                ParentEntry {
                                    dist: cand,
                                    parent_node: Some(v.clone()),
                                    parent_edge: Some(e.id.clone()),
                                },
                            );
                            if e.hop_cost == 0 {
                                dq.push_front(e.from.clone());
                            } else {
                                dq.push_back(e.from.clone());
                            }
                        }
                    }
                }
            }
        };

        relax_standard(&mut forest, &mut dq);

        // Linear-time AND/OR fixed-point for conjunctive prerequisites:
        // If `gate.target` reaches `sink`, any actor `u` that has verified outgoing edges to
        // EVERY input in `gate.required_inputs` satisfies the AND-gate and reaches `gate.target`!
        if !self.and_gates.is_empty() {
            loop {
                let mut changed = false;
                for gate in self.and_gates.values() {
                    let Some(target_dist) = forest.get(&gate.target).map(|e| e.dist) else {
                        continue;
                    };
                    if gate.required_inputs.is_empty() {
                        continue;
                    }
                    // Count how many distinct required_inputs each actor `u` holds via verified edges.
                    let mut counts: BTreeMap<String, (usize, Option<String>)> = BTreeMap::new();
                    for req_in in &gate.required_inputs {
                        if let Some(in_ids) = self.incoming.get(req_in) {
                            let mut seen_u = BTreeSet::new();
                            for eid in in_ids {
                                if let Some(e) = self.edges.get(eid) {
                                    if seen_u.insert(e.from.clone()) {
                                        let entry =
                                            counts.entry(e.from.clone()).or_insert((0, None));
                                        entry.0 += 1;
                                        if entry.1.is_none() {
                                            entry.1 = Some(e.id.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    for (actor, (met, first_edge)) in counts {
                        if met == gate.required_inputs.len() {
                            let cand = target_dist + gate.hop_cost;
                            if forest.get(&actor).is_none_or(|old| cand < old.dist) {
                                forest.insert(
                                    actor.clone(),
                                    ParentEntry {
                                        dist: cand,
                                        parent_node: Some(gate.target.clone()),
                                        parent_edge: first_edge
                                            .or_else(|| Some(format!("and:{}", gate.id))),
                                    },
                                );
                                dq.push_back(actor);
                                changed = true;
                            }
                        }
                    }
                }
                if !changed {
                    break;
                }
                relax_standard(&mut forest, &mut dq);
            }
        }
        forest
    }

    fn rebuild_all_forests(&mut self) {
        let sinks: Vec<String> = self.sinks.iter().cloned().collect();
        for sink in sinks {
            let f = self.build_forest_for_sink(&sink);
            self.forests.insert(sink, f);
        }
    }

    /// Full-rebuild oracle verification (run every N batches and on restart).
    /// Any divergence is a P0 engine fault that freezes autonomy and reverts to the rebuild!
    pub fn verify_against_full_rebuild(&mut self) -> Result<(), Vec<OracleDivergence>> {
        let mut divergences = Vec::new();
        let sinks: Vec<String> = self.sinks.iter().cloned().collect();
        let mut rebuilt_all = BTreeMap::new();
        for sink in &sinks {
            let oracle = self.build_forest_for_sink(sink);
            let inc = self.forests.get(sink);
            let mut all_nodes: BTreeSet<&String> = oracle.keys().collect();
            if let Some(inc_map) = inc {
                all_nodes.extend(inc_map.keys());
            }
            for n in all_nodes {
                let inc_d = inc.and_then(|m| m.get(n)).map(|e| e.dist);
                let ora_d = oracle.get(n).map(|e| e.dist);
                if inc_d != ora_d {
                    divergences.push(OracleDivergence {
                        sink: sink.clone(),
                        node: n.clone(),
                        incremental_dist: inc_d,
                        rebuild_dist: ora_d,
                    });
                }
            }
            rebuilt_all.insert(sink.clone(), oracle);
        }
        if !divergences.is_empty() {
            self.engine_fault = true;
            self.forests = rebuilt_all;
            return Err(divergences);
        }
        Ok(())
    }

    /// Reconstruct witness edges on demand from parent pointers in O(L) time.
    pub fn witness(&self, source: &str, sink: &str) -> Option<ReconstructedWitness> {
        let forest = self.forests.get(sink)?;
        let start = forest.get(source)?;
        let mut edges = Vec::new();
        let mut cur = source;
        let mut guard = 0usize;
        while cur != sink {
            let entry = forest.get(cur)?;
            if let Some(eid) = &entry.parent_edge {
                edges.push(eid.clone());
            }
            cur = entry.parent_node.as_deref()?;
            guard += 1;
            if guard > forest.len() + 1 {
                return None;
            }
        }
        Some(ReconstructedWitness {
            cost: start.dist,
            edges,
        })
    }

    pub fn reachable_pairs(&self) -> BTreeSet<(String, String)> {
        let mut pairs = BTreeSet::new();
        for (sink, forest) in &self.forests {
            for node in forest.keys() {
                if node != sink {
                    pairs.insert((node.clone(), sink.clone()));
                }
            }
        }
        pairs
    }

    /// Fast O(log R) explain query at any historical revision or timestamp via interval index.
    pub fn explain_at_revision(&self, revision: u64) -> Option<&RevisionSnapshot> {
        let idx = self
            .snapshots
            .partition_point(|s| s.revision <= revision)
            .checked_sub(1)?;
        self.snapshots.get(idx)
    }

    pub fn explain_at_time(&self, at: i64) -> Option<&RevisionSnapshot> {
        self.snapshots
            .iter()
            .rev()
            .find(|s| s.valid_from <= at && s.valid_until.is_none_or(|end| at < end))
    }

    /// v4 Defect 7: Meaningful Costed Cuts (ignoring producer-supplied costs!).
    /// Edge capacity = registry_base_effort + operational_impact (from observed legitimate consumers).
    /// Reports all 3 cuts: cheapest edge cut, cheapest node cut, and zero-legit-disruption cut.
    pub fn compute_three_cuts(
        &self,
        entries: &BTreeSet<String>,
        legit_impact_weight: u64,
    ) -> Result<ThreeCutsReport> {
        ensure!(!entries.is_empty(), "no cut sources");
        ensure!(!self.sinks.is_empty(), "no Tier-0 sinks");

        let mut all_nodes: BTreeSet<String> = self.sinks.clone();
        all_nodes.extend(entries.iter().cloned());
        for e in self.edges.values() {
            all_nodes.insert(e.from.clone());
            all_nodes.insert(e.to.clone());
        }
        let idx: BTreeMap<String, usize> = all_nodes
            .iter()
            .enumerate()
            .map(|(i, n)| (n.clone(), i + 2))
            .collect();

        let edge_cost = |e: &IncrementalEdge| -> i64 {
            let effort = e.registry_base_effort.max(1);
            let impact = e
                .observed_legit_consumers
                .saturating_mul(legit_impact_weight.max(1));
            effort.saturating_add(impact).min(1_000_000_000) as i64
        };

        // 1. Cheapest edge cut (operational impact weighted)
        let cheapest_edge_cut = self.solve_edge_cut(&idx, entries, &edge_cost, false)?;

        // 2. Zero-legitimate-disruption cut (edges with observed_legit_consumers > 0 have INF capacity)
        let zero_legit_disruption_cut = self.solve_edge_cut(&idx, entries, &edge_cost, true).ok();

        // 3. Cheapest node cut (vertex-splitting: v_in -> v_out with capacity = node operational cost)
        let cheapest_node_cut = self.solve_node_cut(&all_nodes, entries, legit_impact_weight)?;

        Ok(ThreeCutsReport {
            cheapest_edge_cut,
            cheapest_node_cut,
            zero_legit_disruption_cut,
        })
    }

    fn solve_edge_cut<F>(
        &self,
        idx: &BTreeMap<String, usize>,
        entries: &BTreeSet<String>,
        cost_fn: &F,
        protect_legit: bool,
    ) -> Result<CostedEdgeCut>
    where
        F: Fn(&IncrementalEdge) -> i64,
    {
        let mut inf: i64 = 1;
        let mut prepared = Vec::with_capacity(self.edges.len());
        for e in self.edges.values() {
            if e.from == e.to {
                continue;
            }
            let cap = if protect_legit && e.observed_legit_consumers > 0 {
                None
            } else {
                let c = cost_fn(e);
                inf = inf.saturating_add(c);
                Some(c)
            };
            prepared.push((idx[&e.from], idx[&e.to], e.id.clone(), cap));
        }
        let mut flow = DinicMinCut::new(idx.len() + 2);
        for entry in entries {
            if !self.sinks.contains(entry) {
                flow.add_edge(0, idx[entry], inf, None);
            }
        }
        for sink in &self.sinks {
            flow.add_edge(idx[sink], 1, inf, None);
        }
        for (u, v, eid, cap) in prepared {
            flow.add_edge(u, v, cap.unwrap_or(inf), Some(eid));
        }
        let total_cost = flow.max_flow(0, 1);
        ensure!(total_cost < inf, "NO_FEASIBLE_CUT");
        let cut_edges: BTreeSet<String> = flow.min_cut_edges(0).into_iter().collect();
        let disrupted_legit_consumers: u64 = cut_edges
            .iter()
            .filter_map(|id| self.edges.get(id))
            .map(|e| e.observed_legit_consumers)
            .sum();
        Ok(CostedEdgeCut {
            total_cost,
            cut_edges,
            disrupted_legit_consumers,
        })
    }

    fn solve_node_cut(
        &self,
        all_nodes: &BTreeSet<String>,
        entries: &BTreeSet<String>,
        legit_impact_weight: u64,
    ) -> Result<CostedNodeCut> {
        let n = all_nodes.len();
        let node_idx: BTreeMap<String, usize> = all_nodes
            .iter()
            .enumerate()
            .map(|(i, name)| (name.clone(), i))
            .collect();
        // Node i has v_in = 2 + 2*i, v_out = 2 + 2*i + 1
        let v_in = |i: usize| 2 + 2 * i;
        let v_out = |i: usize| 2 + 2 * i + 1;

        let mut node_cost: BTreeMap<String, i64> = BTreeMap::new();
        for name in all_nodes {
            let legit: u64 = self
                .outgoing
                .get(name)
                .into_iter()
                .flatten()
                .filter_map(|eid| self.edges.get(eid))
                .map(|e| e.observed_legit_consumers)
                .sum();
            let base = 25u64;
            node_cost.insert(
                name.clone(),
                base.saturating_add(legit.saturating_mul(legit_impact_weight.max(1)))
                    .min(1_000_000_000) as i64,
            );
        }
        let inf: i64 = node_cost.values().copied().sum::<i64>().saturating_add(1);
        let mut flow = DinicMinCut::new(2 + 2 * n);

        for (name, &i) in &node_idx {
            let protected = entries.contains(name) || self.sinks.contains(name);
            let cap = if protected { inf } else { node_cost[name] };
            flow.add_edge(v_in(i), v_out(i), cap, Some(name.clone()));
        }
        for entry in entries {
            if !self.sinks.contains(entry) {
                flow.add_edge(0, v_in(node_idx[entry]), inf, None);
            }
        }
        for sink in &self.sinks {
            flow.add_edge(v_out(node_idx[sink]), 1, inf, None);
        }
        for e in self.edges.values() {
            if e.from != e.to {
                flow.add_edge(v_out(node_idx[&e.from]), v_in(node_idx[&e.to]), inf, None);
            }
        }
        let total_cost = flow.max_flow(0, 1);
        ensure!(total_cost < inf, "NO_FEASIBLE_NODE_CUT");
        let cut_nodes: BTreeSet<String> = flow.min_cut_edges(0).into_iter().collect();
        Ok(CostedNodeCut {
            total_cost,
            cut_nodes,
        })
    }

    /// Iterative choke-point discovery: selects nodes whose removal drops Tier-0 reachable pairs
    /// by the largest marginal amount per unit cost, recomputing after each accepted removal.
    pub fn iterative_choke_points(
        &self,
        candidate_nodes: &BTreeSet<String>,
        max_steps: usize,
        legit_impact_weight: u64,
    ) -> Vec<ChokePoint> {
        let mut working = self.clone();
        let mut remaining = candidate_nodes.clone();
        let mut out = Vec::new();
        for _ in 0..max_steps {
            let baseline_pairs = working.reachable_pairs().len();
            if baseline_pairs == 0 || remaining.is_empty() {
                break;
            }
            let mut best: Option<(String, usize, i64, f64)> = None;
            for node in &remaining {
                if working.sinks.contains(node) {
                    continue;
                }
                let incident: Vec<String> = working
                    .outgoing
                    .get(node)
                    .into_iter()
                    .flatten()
                    .chain(working.incoming.get(node).into_iter().flatten())
                    .cloned()
                    .collect();
                if incident.is_empty() {
                    continue;
                }
                let cost: i64 = incident
                    .iter()
                    .filter_map(|id| working.edges.get(id))
                    .map(|e| {
                        e.registry_base_effort.max(1).saturating_add(
                            e.observed_legit_consumers
                                .saturating_mul(legit_impact_weight.max(1)),
                        ) as i64
                    })
                    .sum::<i64>()
                    .max(1);
                let mut probe = working.clone();
                let muts = incident
                    .iter()
                    .map(|id| GraphMutation::Withdraw {
                        edge_id: id.clone(),
                    })
                    .collect();
                probe.apply_micro_batch(
                    probe.current_revision,
                    probe.current_revision + 1,
                    muts,
                    0,
                );
                let after_pairs = probe.reachable_pairs().len();
                let drop = baseline_pairs.saturating_sub(after_pairs);
                if drop == 0 {
                    continue;
                }
                let ratio = drop as f64 / cost as f64;
                if best
                    .as_ref()
                    .is_none_or(|b| ratio > b.3 || ((ratio - b.3).abs() < 1e-12 && node < &b.0))
                {
                    best = Some((node.clone(), drop, cost, ratio));
                }
            }
            let Some((node, drop, cost, ratio)) = best else {
                break;
            };
            let incident: Vec<GraphMutation> = working
                .outgoing
                .get(&node)
                .into_iter()
                .flatten()
                .chain(working.incoming.get(&node).into_iter().flatten())
                .cloned()
                .map(|edge_id| GraphMutation::Withdraw { edge_id })
                .collect();
            working.apply_micro_batch(
                working.current_revision,
                working.current_revision + 1,
                incident,
                0,
            );
            remaining.remove(&node);
            out.push(ChokePoint {
                node,
                marginal_pair_drop: drop,
                unit_cost: cost,
                drop_per_unit_cost: ratio,
                remaining_pairs_after: working.reachable_pairs().len(),
            });
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CostedEdgeCut {
    pub total_cost: i64,
    pub cut_edges: BTreeSet<String>,
    pub disrupted_legit_consumers: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CostedNodeCut {
    pub total_cost: i64,
    pub cut_nodes: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreeCutsReport {
    pub cheapest_edge_cut: CostedEdgeCut,
    pub cheapest_node_cut: CostedNodeCut,
    pub zero_legit_disruption_cut: Option<CostedEdgeCut>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChokePoint {
    pub node: String,
    pub marginal_pair_drop: usize,
    pub unit_cost: i64,
    pub drop_per_unit_cost: f64,
    pub remaining_pairs_after: usize,
}
