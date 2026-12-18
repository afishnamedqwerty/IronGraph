//! Immutable, context-specific projection. No path can mix invocation grants.
mod posture;
use crate::DinicMinCut;
use anyhow::{ensure, Context, Result};
use irongraph_esr::{Registry, Role};
use irongraph_lineage::{Fact, Trust, View};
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
}
#[derive(Debug, Serialize)]
pub struct Cut {
    pub cost: i64,
    pub actions: BTreeMap<String, String>,
}
#[derive(Debug, Serialize)]
pub struct Assessment {
    pub context: Option<String>,
    pub witnesses: BTreeMap<String, BTreeMap<String, Witness>>,
    pub possible: BTreeSet<String>,
    pub impacts: BTreeSet<(String, String, String)>,
    pub exposure: Exposure,
    pub tre_a: AgentExposure,
    pub standing: Standing,
    pub covered_through: Option<i64>,
    pub migration: MigrationDelta,
    pub faults: BTreeSet<String>,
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
                    None => continue,
                },
                None if overlay => 1,
                None => continue,
            };
            if c.kind == "AUTHENTICATES_AS"
                && self.trust.nodes[&c.from]
                    .expires_at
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
        let mut impacts = BTreeSet::new();
        for (sink, n) in &self.trust.nodes {
            if !n.tier0 {
                continue;
            }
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
        if !self.trust.nodes.values().any(|n| n.tier0) {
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
            for (k, assigned) in covered_kinds {
                let rule = self.registry.rule(k).unwrap();
                for (id, node) in &self.trust.nodes {
                    if rule.from.accepts(node.role) && !assigned.contains(id.as_str()) {
                        faults.insert(format!("COVERAGE:UNASSIGNED:{k}"));
                        break;
                    }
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
                        if rule.from.accepts(node.role)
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
        let mut eligible = 0;
        let mut reached = 0;
        let mut unknown = 0;
        for (id, n) in &self.trust.nodes {
            if !n.role.eligible() || n.tier0 {
                continue;
            }
            eligible += 1;
            if witnesses.contains_key(id) {
                reached += 1
            } else if possible.contains(id) || !faults.is_empty() {
                unknown += 1
            }
        }
        let bp = |count: usize| (count * 10000).checked_div(eligible);
        let exposure = Exposure {
            eligible,
            confirmed: reached,
            unknown,
            lower_bp: bp(reached),
            upper_bp: bp(reached + unknown),
        };
        let tre_a = self.agent_exposure(&witnesses, &possible, &faults);
        let standing = self.standing(&possible);
        let migration = self.migration(&witnesses);
        Assessment {
            tre_a,
            standing,
            migration,
            covered_through: self.view.covered_through(self.trust),
            context: self.context.map(str::to_owned),
            witnesses,
            possible,
            impacts,
            exposure,
            faults,
        }
    }

    /// Only independently priced actions. A fact with no reviewed cost is immutable.
    pub fn cut(&self, entries: &BTreeSet<String>) -> Result<Cut> {
        ensure!(!entries.is_empty(), "no cut sources");
        let nodes = &self.trust.nodes;
        ensure!(nodes.values().any(|n| n.tier0), "no sinks");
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
                !n.tier0
                    && (n.role.eligible()
                        || n.role == Role::UntrustedContentSource
                        || n.role == Role::Runtime),
                "invalid source"
            );
            flow.add_edge(0, index[entry], inf, None);
        }
        for (id, n) in nodes {
            if n.tier0 {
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
