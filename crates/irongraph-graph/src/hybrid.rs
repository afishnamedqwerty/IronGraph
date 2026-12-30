//! Immutable, context-specific projection. No path can mix invocation grants.
mod posture;
use crate::{DinicMinCut, GraphMutation, IncrementalEdge, IncrementalGraphEngine, ThreeCutsReport};
use anyhow::{ensure, Context, Result};
use irongraph_esr::{Registry, Role};
use irongraph_lineage::{DarkIdentityCase, Fact, GuardVerdict, Trust, View};
pub use posture::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Witness {
    pub cost: usize,
    pub edges: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Exposure {
    pub eligible: usize,
    pub confirmed: usize,
    pub unknown: usize,
    pub lower_bp: Option<usize>,
    pub upper_bp: Option<usize>,
    /// v4 Defect 3: exact basis points only when `unknown == 0` and `eligible > 0`; `None` (JSON `null`) with a reason otherwise, never 0.0.
    pub exact_bp: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<String>,
}
#[derive(Debug, Serialize)]
pub struct Cut {
    pub cost: i64,
    pub actions: BTreeMap<String, String>,
}
#[derive(Debug, Clone, Default, Serialize)]
pub struct HvaExposure {
    /// Principals with a confirmed Stage B path (including read-only `DATA_ACCESS`) to any `HighValueAsset(_)`.
    pub total_readers: usize,
    /// Readers lacking full `(C3 hardware-bound + M3 mediation + cloud-enforced perimeter)` posture.
    pub unprotected_readers: usize,
    /// `irongraph_hybrid_tre_hva_unprotected_bp`: basis points of HVA readers lacking full C3+M3+Perimeter posture.
    pub unprotected_bp: usize,
    /// `HighValueAsset(_)` sinks lacking a fresh, `Authoritative`, `"ENFORCED"` cloud perimeter (`P1 HVA_PERIMETER_EXPOSED`).
    pub perimeter_exposed_sinks: BTreeSet<String>,
}

#[derive(Debug, Serialize)]
pub struct Assessment {
    pub context: Option<String>,
    /// Stage B shortest-path witnesses strictly to `SinkTier::Tier0ControlPlane` sinks (zero HVA dilution).
    pub witnesses: BTreeMap<String, BTreeMap<String, Witness>>,
    /// Stratified Stage B shortest-path witnesses strictly to `SinkTier::HighValueAsset(_)` sinks.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hva_witnesses: BTreeMap<String, BTreeMap<String, Witness>>,
    pub possible: BTreeSet<String>,
    pub impacts: BTreeSet<(String, String, String)>,
    /// `TRE`: strictly over `SinkTier::Tier0ControlPlane` sinks.
    pub exposure: Exposure,
    /// `TRE_HVA`: stratified exposure over `SinkTier::HighValueAsset(_)` sinks.
    #[serde(default)]
    pub hva_exposure: HvaExposure,
    pub tre_a: AgentExposure,
    pub standing: Standing,
    pub covered_through: Option<i64>,
    pub migration: MigrationDelta,
    pub faults: BTreeSet<String>,
    /// v4 Defect 6: dark identities discovered in this view, scored immediately by Tier-0 reach.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dark_identities: BTreeMap<String, DarkIdentityCase>,
    /// v4 Defect 3: nodes degraded by active scoped faults (nodes outside this set keep exact status).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub degraded_nodes: BTreeSet<String>,
}
pub struct Projection<'a> {
    registry: &'a Registry,
    trust: &'a Trust,
    view: &'a View,
    context: Option<&'a str>,
    active: BTreeMap<String, &'a Fact>,
    excluded: BTreeSet<String>,
}
type Adj = BTreeMap<String, Vec<(String, String, usize)>>;

impl<'a> Projection<'a> {
    pub fn new(
        registry: &'a Registry,
        trust: &'a Trust,
        view: &'a View,
        context: Option<&'a str>,
    ) -> Self {
        let active = view
            .verified()
            .filter(|f| f.change.context.is_none() || f.change.context.as_deref() == context)
            .map(|f| (f.id.clone(), f))
            .collect();
        Self {
            registry,
            trust,
            view,
            context,
            active,
            excluded: BTreeSet::new(),
        }
    }

    fn adjacency(&self, overlay: bool) -> Adj {
        let mut incoming = Adj::new();
        let facts = self
            .active
            .values()
            .copied()
            .chain(self.view.possible.iter().filter(|f| {
                overlay
                    && (f.change.context.is_none() || f.change.context.as_deref() == self.context)
            }));
        for f in facts {
            if self.excluded.contains(&f.id) {
                continue;
            }
            let c = &f.change;
            let cost = match self.registry.rule(&c.kind) {
                Some(rule) => match rule.cost {
                    Some(n) => n,
                    // v5.1 Revision I: elevate `DATA_ACCESS` (`CAN_ACCESS_RESOURCE`, `hop_cost = 1`)
                    // exclusively on edges terminating at `SinkTier::HighValueAsset(_)` sinks.
                    None if rule.class == "DATA_ACCESS"
                        && self
                            .trust
                            .nodes
                            .get(&c.to)
                            .is_some_and(irongraph_lineage::Node::is_high_value_asset) =>
                    {
                        1
                    }
                    None => continue,
                },
                None if overlay => 1,
                None => continue,
            };
            if c.kind == "AUTHENTICATES_AS"
                && self
                    .trust
                    .nodes
                    .get(&c.from)
                    .and_then(|n| n.expires_at)
                    .is_some_and(|t| t <= self.view.at)
            {
                continue;
            }
            incoming.entry(c.to.clone()).or_default().push((
                c.from.clone(),
                f.id.clone(),
                cost as usize,
            ));
        }
        // Stabilize 0-1 BFS witness ties deterministically by (cost, canonical node ID, edge ID).
        for edges in incoming.values_mut() {
            edges.sort_by(|a, b| {
                a.2.cmp(&b.2)
                    .then_with(|| a.0.cmp(&b.0))
                    .then_with(|| a.1.cmp(&b.1))
            });
        }
        incoming
    }

    // Strict relaxations keep the predecessor tree acyclic even for zero-cost SCCs.
    fn paths(adj: &Adj, target: &str) -> BTreeMap<String, Witness> {
        let mut result = BTreeMap::from([(
            target.to_owned(),
            Witness {
                cost: 0,
                edges: Vec::new(),
            },
        )]);
        let mut q = VecDeque::from([target.to_owned()]);
        while let Some(v) = q.pop_front() {
            for (u, e, w) in adj.get(&v).into_iter().flatten() {
                let cost = result[&v].cost + w;
                if result.get(u).is_some_and(|old| old.cost <= cost) {
                    continue;
                }
                let mut edges = vec![e.clone()];
                edges.extend_from_slice(&result[&v].edges);
                result.insert(u.clone(), Witness { cost, edges });
                if *w == 0 {
                    q.push_front(u.clone())
                } else {
                    q.push_back(u.clone())
                }
            }
        }
        result
    }

    pub fn assess(&self) -> Assessment {
        let confirmed = self.adjacency(false);
        let overlay = self.adjacency(true);
        let mut possible = BTreeSet::new();
        let mut witnesses = BTreeMap::new();
        let mut hva_witnesses = BTreeMap::new();
        let mut hva_perimeter_exposed = BTreeSet::new();
        let mut impacts = BTreeSet::new();
        for (sink, n) in &self.trust.nodes {
            if n.is_tier0_control_plane() {
                for (source, path) in Self::paths(&confirmed, sink) {
                    if &source != sink {
                        witnesses
                            .entry(source)
                            .or_insert_with(BTreeMap::new)
                            .insert(sink.clone(), path);
                    }
                }
                possible.extend(
                    Self::paths(&overlay, sink)
                        .into_keys()
                        .filter(|k| k != sink),
                );
            } else if n.is_high_value_asset() {
                if !n.enforced_perimeter_verified() {
                    hva_perimeter_exposed.insert(sink.clone());
                }
                for (source, path) in Self::paths(&confirmed, sink) {
                    if &source != sink {
                        hva_witnesses
                            .entry(source)
                            .or_insert_with(BTreeMap::new)
                            .insert(sink.clone(), path);
                    }
                }
            }
        }
        for f in self.active.values() {
            let c = &f.change;
            if self.excluded.contains(&f.id)
                || self.registry.rule(&c.kind).unwrap().class != "DATA_ACCESS"
            {
                continue;
            }
            for src in Self::paths(&confirmed, &c.from).into_keys() {
                impacts.insert((
                    src,
                    c.to.clone(),
                    c.action.clone().unwrap_or_else(|| c.kind.clone()),
                ));
            }
        }
        let mut faults = self.view.faults.clone();
        if !self.trust.nodes.values().any(|n| n.is_protected_sink()) {
            faults.insert("NO_TIER0_INVENTORY".into());
        }
        if self.context.is_none()
            && self.view.verified().any(|f| {
                f.change.context.is_some()
                    && self
                        .registry
                        .rule(&f.change.kind)
                        .is_some_and(|r| r.cost.is_some() || r.class == "DATA_ACCESS")
            })
        {
            faults.insert("CONTEXT_REQUIRED".into());
        }
        // A missing, incomplete, or expired authority checkpoint cannot prove non-reach.
        // When `trust.expected` is configured, check each producer only against its own
        // scoped required subjects, plus fail-closed if any eligible subject has no expected owner.
        if !self.trust.expected.is_empty() {
            let mut covered_kinds: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
            for (name, source) in &self.trust.expected {
                for (k, subjects) in &source.required {
                    let Some(rule) = self.registry.rule(k) else {
                        continue;
                    };
                    if rule.cost.is_none() && rule.class != "DATA_ACCESS" {
                        continue;
                    }
                    let entry = covered_kinds.entry(k.as_str()).or_default();
                    for id in subjects {
                        entry.insert(id.as_str());
                        if !self
                            .view
                            .complete(self.trust, id, k, self.view.at, self.view.at)
                        {
                            faults.insert(format!("COVERAGE:{name}:{k}"));
                        }
                    }
                }
            }
            let mut unassigned_nodes: BTreeSet<String> = BTreeSet::new();
            for (k, assigned) in covered_kinds {
                let rule = self.registry.rule(k).unwrap();
                for (id, node) in &self.trust.nodes {
                    if !node.is_protected_sink()
                        && rule.from.accepts(node.role)
                        && !assigned.contains(id.as_str())
                    {
                        faults.insert(format!("COVERAGE:UNASSIGNED:{k}"));
                        unassigned_nodes.insert(id.clone());
                    }
                }
            }
            if !unassigned_nodes.is_empty() {
                // Only unassigned nodes are degraded; covered healthy nodes keep exact status.
                for id in unassigned_nodes {
                    faults.insert(format!("COVERAGE:UNASSIGNED_SUBJECT:{id}"));
                }
            }
        } else {
            for (name, p) in &self.trust.producers {
                for k in &p.kinds {
                    let rule = self.registry.rule(k).unwrap();
                    if rule.cost.is_none() && rule.class != "DATA_ACCESS" {
                        continue;
                    }
                    for (id, node) in &self.trust.nodes {
                        if !node.is_protected_sink()
                            && rule.from.accepts(node.role)
                            && !self
                                .view
                                .complete(self.trust, id, k, self.view.at, self.view.at)
                        {
                            faults.insert(format!("COVERAGE:{name}:{k}"));
                            break;
                        }
                    }
                }
            }
        }
        let mut degraded_nodes = self.view.degraded_nodes(self.trust);
        if faults.contains("NO_TIER0_INVENTORY") || faults.contains("CONTEXT_REQUIRED") {
            degraded_nodes.extend(self.trust.nodes.keys().cloned());
            degraded_nodes.extend(self.view.dark_identities.keys().cloned());
        } else {
            for f in &faults {
                if let Some(sub) = f.strip_prefix("COVERAGE:UNASSIGNED_SUBJECT:") {
                    degraded_nodes.insert(sub.to_string());
                } else if f.starts_with("COVERAGE:UNASSIGNED:") {
                    // Handled per-subject via COVERAGE:UNASSIGNED_SUBJECT above.
                } else if let Some(rest) = f.strip_prefix("COVERAGE:") {
                    if let Some((prod, _kind)) = rest.split_once(':') {
                        if let Some(exp) = self.trust.expected.get(prod) {
                            for subs in exp.required.values() {
                                degraded_nodes.extend(subs.iter().cloned());
                            }
                        } else {
                            degraded_nodes.extend(self.trust.nodes.keys().cloned());
                        }
                    }
                }
            }
        }
        // Score discovered dark identities immediately by Tier-0 reach (opens P1 at OBSERVED!).
        let mut dark_identities = self.view.dark_identities.clone();
        for (dark_id, case) in &mut dark_identities {
            case.set_tier0_reach(witnesses.contains_key(dark_id));
        }
        let mut eligible = 0;
        let mut reached = 0;
        let mut unknown = 0;
        for (id, n) in &self.trust.nodes {
            if !n.role.eligible() || n.is_protected_sink() {
                continue;
            }
            eligible += 1;
            if witnesses.contains_key(id) {
                reached += 1
            } else if possible.contains(id) || degraded_nodes.contains(id) {
                unknown += 1
            }
        }
        for (id, case) in &dark_identities {
            if !case.eligible {
                continue;
            }
            eligible += 1;
            if witnesses.contains_key(id) {
                reached += 1
            } else if possible.contains(id) || degraded_nodes.contains(id) {
                unknown += 1
            }
        }
        let bp = |count: usize| (count * 10000).checked_div(eligible);
        let exact_bp = if unknown == 0 && eligible > 0 {
            bp(reached)
        } else {
            None
        };
        let unknown_reason = if exact_bp.is_some() {
            None
        } else if eligible == 0 {
            Some("NO_ELIGIBLE_PRINCIPALS".to_string())
        } else if !faults.is_empty() {
            Some(faults.iter().cloned().collect::<Vec<_>>().join(","))
        } else {
            Some("POSSIBLE_UNCERTAIN_PATHS".to_string())
        };
        let exposure = Exposure {
            eligible,
            confirmed: reached,
            unknown,
            lower_bp: bp(reached),
            upper_bp: bp(reached + unknown),
            exact_bp,
            unknown_reason,
        };
        let mut hva_total_readers = 0usize;
        let mut hva_unprotected_readers = 0usize;
        for (reader_id, sinks_map) in &hva_witnesses {
            let reader_node = self.view.node_for(self.trust, reader_id);
            if reader_node
                .as_ref()
                .is_some_and(|n| !n.role.eligible() || n.is_protected_sink())
            {
                continue;
            }
            hva_total_readers += 1;
            let has_c3_m3 = reader_node.is_some_and(|n| {
                n.credential == Some(irongraph_lineage::Credential::C3)
                    && n.mediation == Some(irongraph_lineage::Mediation::M3)
            });
            let all_sinks_perimeter_ok = sinks_map.keys().all(|s| {
                self.trust
                    .nodes
                    .get(s)
                    .is_some_and(irongraph_lineage::Node::enforced_perimeter_verified)
            });
            if !(has_c3_m3 && all_sinks_perimeter_ok) {
                hva_unprotected_readers += 1;
            }
        }
        let hva_exposure = HvaExposure {
            total_readers: hva_total_readers,
            unprotected_readers: hva_unprotected_readers,
            unprotected_bp: if hva_total_readers == 0 {
                0
            } else {
                (hva_unprotected_readers * 10000) / hva_total_readers
            },
            perimeter_exposed_sinks: hva_perimeter_exposed,
        };
        let tre_a = self.agent_exposure(&witnesses, &possible, &faults, &degraded_nodes);
        let standing = self.standing(&possible);
        let migration = self.migration(&witnesses);
        Assessment {
            tre_a,
            standing,
            migration,
            covered_through: self.view.covered_through(self.trust),
            context: self.context.map(str::to_owned),
            hva_witnesses,
            hva_exposure,
            witnesses,
            possible,
            impacts,
            exposure,
            faults,
            dark_identities,
            degraded_nodes,
        }
    }

    /// Only independently priced actions. A fact with no reviewed cost is immutable.
    pub fn cut(&self, entries: &BTreeSet<String>) -> Result<Cut> {
        ensure!(!entries.is_empty(), "no cut sources");
        let nodes = &self.trust.nodes;
        ensure!(
            nodes.values().any(|n| n.is_tier0_control_plane()),
            "no sinks"
        );
        let index: BTreeMap<_, _> = nodes
            .keys()
            .enumerate()
            .map(|(i, k)| (k.clone(), i + 2))
            .collect();
        let mut flow = DinicMinCut::new(nodes.len() + 2);
        let mut edges = vec![];
        let mut inf = 1i64;
        for (dest, links) in self.adjacency(false) {
            for (src, e, _) in links {
                if src == dest {
                    continue;
                }
                let change = &self.active[&e].change;
                let rule = self.registry.rule(&change.kind).unwrap();
                let cost = rule.remedy.as_ref().and(change.cost).map(i64::from);
                inf = inf
                    .checked_add(cost.unwrap_or_default())
                    .context("capacity overflow")?;
                edges.push((index[&src], index[&dest], e, cost));
            }
        }
        ensure!(
            inf.checked_mul(entries.len() as i64).is_some(),
            "flow overflow"
        );
        for entry in entries {
            let n = nodes.get(entry).context("unknown entry")?;
            ensure!(
                !n.is_protected_sink()
                    && (n.role.eligible()
                        || n.role == Role::UntrustedContentSource
                        || n.role == Role::Runtime),
                "invalid source"
            );
            flow.add_edge(0, index[entry], inf, None);
        }
        for (id, n) in nodes {
            if n.is_tier0_control_plane() {
                flow.add_edge(index[id], 1, inf, None)
            }
        }
        for (u, v, e, cost) in edges {
            flow.add_edge(u, v, cost.unwrap_or(inf), Some(e))
        }
        let cost = flow.max_flow(0, 1);
        ensure!(cost < inf, "NO_FEASIBLE_CUT");
        let mut actions = BTreeMap::new();
        for e in flow.min_cut_edges(0) {
            let rule = self.registry.rule(&self.active[&e].change.kind).unwrap();
            actions.insert(e, rule.remedy.clone().context("immutable cut")?);
        }
        Ok(Cut { cost, actions })
    }

    /// v4 Defect 7: Meaningful Costed Cuts (cheapest edge cut, cheapest node cut, zero-legit-disruption cut).
    /// Edge capacity = registry base effort + operational impact from observed `CONSUMED_BY` traffic;
    /// producer-supplied `cost` is strictly ignored.
    pub fn costed_cuts(
        &self,
        entries: &BTreeSet<String>,
        observed_legit_override: &BTreeMap<String, u64>,
        legit_impact_weight: u64,
    ) -> Result<ThreeCutsReport> {
        let sinks: BTreeSet<String> = self
            .trust
            .nodes
            .iter()
            .filter(|(_, n)| n.is_tier0_control_plane())
            .map(|(id, _)| id.clone())
            .collect();
        // Count observed legitimate `CONSUMED_BY` usages strictly from ATTRIBUTED & GOVERNED
        // workloads (comments.md §1.5: dark/unattributed/ungoverned traffic gets 0 impact weight so
        // adversaries cannot inflate backdoor edges to game the zero-disruption cut).
        let governed_consumers: BTreeSet<&str> = self
            .active
            .values()
            .filter(|f| {
                f.change.kind == "SPONSORED_BY"
                    && self
                        .trust
                        .nodes
                        .get(&f.change.to)
                        .is_some_and(|owner| !owner.terminated)
            })
            .map(|f| f.change.from.as_str())
            .collect();
        let mut legit_by_node: BTreeMap<String, u64> = BTreeMap::new();
        for f in self.active.values() {
            if f.change.kind == "CONSUMED_BY" {
                let consumer_is_governed = self.trust.nodes.get(&f.change.to).is_some_and(|n| {
                    n.registered == Some(true) || governed_consumers.contains(f.change.to.as_str())
                });
                if consumer_is_governed {
                    *legit_by_node.entry(f.change.from.clone()).or_default() += 1;
                    *legit_by_node.entry(f.change.to.clone()).or_default() += 1;
                }
            }
        }
        let mut engine = IncrementalGraphEngine::new(sinks);
        let mut muts = Vec::new();
        for f in self.active.values() {
            if self.excluded.contains(&f.id) {
                continue;
            }
            let Some(rule) = self.registry.rule(&f.change.kind) else {
                continue;
            };
            let Some(hop_cost) = rule.cost else {
                continue;
            };
            let legit = observed_legit_override
                .get(&f.id)
                .copied()
                .unwrap_or_else(|| legit_by_node.get(&f.change.from).copied().unwrap_or(0));
            let base_effort: u64 = match rule.remedy.as_deref() {
                Some(_) => 10,
                None => 10_000,
            };
            muts.push(GraphMutation::Upsert(IncrementalEdge {
                id: f.id.clone(),
                from: f.change.from.clone(),
                to: f.change.to.clone(),
                kind: f.change.kind.clone(),
                producer: f.producer.clone(),
                hop_cost: hop_cost as usize,
                valid_from: f.change.valid_from,
                valid_until: f.change.valid_until,
                guard: f
                    .change
                    .guard
                    .as_ref()
                    .map_or(GuardVerdict::Allowed, |g| g.verdict),
                conjunctive_group: f.change.conjunctive_group.clone(),
                observed_legit_consumers: legit,
                registry_base_effort: base_effort,
            }));
        }
        engine.apply_micro_batch(0, 1, muts, self.view.at);
        engine.compute_three_cuts(entries, legit_impact_weight)
    }

    pub fn without(mut self, edges: &BTreeSet<String>) -> Result<Self> {
        ensure!(!edges.is_empty(), "empty plan");
        for edge in edges {
            let f = self.active.get(edge).context("unknown plan edge")?;
            ensure!(
                f.change.cost.is_some()
                    && self.registry.rule(&f.change.kind).unwrap().remedy.is_some(),
                "immutable edge"
            );
        }
        self.excluded = edges.clone();
        Ok(self)
    }
}

impl Assessment {
    pub fn confirms_disconnect(&self, after: &Self, target: &str) -> bool {
        self.context == after.context
            && self.faults.is_empty()
            && after.faults.is_empty()
            && self.witnesses.contains_key(target)
            && !after.possible.contains(target)
            && after.impacts.is_subset(&self.impacts)
            && after.witnesses.iter().all(|(u, sinks)| {
                self.witnesses
                    .get(u)
                    .is_some_and(|before| sinks.keys().all(|k| before.contains_key(k)))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zero_one_witnesses_match_exhaustive_three_node_distances() {
        // Six directed links, each absent or priced at zero or one.
        for mut code in 0..729 {
            let mut adj = Adj::new();
            let mut distances = [[99usize; 3]; 3];
            for (i, row) in distances.iter_mut().enumerate() {
                for (j, d) in row.iter_mut().enumerate() {
                    if i == j {
                        *d = 0;
                        continue;
                    }
                    let choice = code % 3;
                    code /= 3;
                    if choice > 0 {
                        *d = choice - 1;
                        adj.entry(j.to_string()).or_default().push((
                            i.to_string(),
                            format!("{i}{j}"),
                            *d,
                        ));
                    }
                }
            }
            for k in 0..3 {
                for i in 0..3 {
                    for j in 0..3 {
                        distances[i][j] = distances[i][j].min(distances[i][k] + distances[k][j]);
                    }
                }
            }
            for target in 0..3 {
                let paths = Projection::paths(&adj, &target.to_string());
                for (source, row) in distances.iter().enumerate() {
                    let w = paths.get(&source.to_string());
                    assert_eq!(w.map_or(99, |w| w.cost), row[target]);
                    if let Some(w) = w {
                        assert!(w.edges.len() <= 2);
                    }
                }
            }
        }
    }
}
