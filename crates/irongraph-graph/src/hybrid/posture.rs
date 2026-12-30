//! Independent origin, agent and standing-authority measurements on one projection.
use super::*;
use irongraph_lineage::{Credential, Mediation};

type Paths = BTreeMap<String, BTreeMap<String, Witness>>;

#[derive(Debug, Serialize)]
pub struct AgentRoute {
    pub origin: String,
    pub agent: String,
    pub sink: String,
    pub path: Witness,
}
#[derive(Debug, Serialize)]
pub struct AgentExposure {
    pub origins: Exposure,
    pub routes: Vec<AgentRoute>,
    pub exposed_agents: BTreeSet<String>,
    pub reachable_unmediated: BTreeSet<String>,
    pub unknown_mediation: BTreeSet<String>,
}

#[derive(Debug, Serialize, Default)]
pub struct Standing {
    /// (artifact, effective principal), including constrained static bearers
    pub static_bindings: BTreeSet<(String, String)>,
    pub issuers: BTreeSet<(String, String)>,
    pub ambient_agents: BTreeSet<(String, String)>,
    pub sessions: BTreeSet<(String, String)>,
    pub unclassified: BTreeSet<String>,
    pub protected_dependencies: BTreeSet<String>,
    pub downstream: BTreeSet<(String, String)>,
    /// v4 Rule 1 & Rule 2: effective credential class per principal/artifact = min over all live
    /// placements and sessions, capped at C1 when an unbounded `CAN_MINT_AS` edge exists.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub effective_credential_classes: BTreeMap<String, Credential>,
}

#[derive(Debug, Serialize, Default)]
pub struct MigrationDelta {
    pub lost_v2_pairs: BTreeSet<(String, String)>,
    pub gained_v3_pairs: BTreeSet<(String, String)>,
    pub reclassified: BTreeSet<String>,
}

impl Projection<'_> {
    fn included(&self) -> impl Iterator<Item = &Fact> {
        self.active
            .values()
            .copied()
            .filter(|f| !self.excluded.contains(&f.id))
    }

    pub(super) fn agent_exposure(
        &self,
        paths: &Paths,
        possible: &BTreeSet<String>,
        faults: &BTreeSet<String>,
        degraded_nodes: &BTreeSet<String>,
    ) -> AgentExposure {
        let mut origins = BTreeSet::new();
        let mut agents = BTreeSet::new();
        let mut routes = Vec::new();
        let mut reachable_unmediated = BTreeSet::new();
        let mut unknown_mediation = BTreeSet::new();
        let mut eligible = 0;
        for (id, node) in &self.trust.nodes {
            if node.role == Role::UntrustedContentSource {
                eligible += 1
            }
            if Role::Agent.accepts(node.role)
                && (node.is_protected_sink() || paths.contains_key(id))
            {
                match node.mediation {
                    Some(Mediation::M0) => {
                        reachable_unmediated.insert(id.clone());
                    }
                    None => {
                        unknown_mediation.insert(id.clone());
                    }
                    _ => {}
                }
            }
        }
        for f in self
            .included()
            .filter(|f| f.change.kind == "INGESTS_UNTRUSTED_CONTENT")
        {
            let c = &f.change;
            let direct = self
                .trust
                .nodes
                .get(&c.to)
                .is_some_and(|n| n.is_protected_sink())
                .then(|| {
                    (
                        &c.to,
                        Witness {
                            cost: 0,
                            edges: vec![],
                        },
                    )
                });
            for (sink, mut path) in paths
                .get(&c.to)
                .into_iter()
                .flatten()
                .map(|(s, p)| (s, p.clone()))
                .chain(direct)
            {
                origins.insert(c.from.clone());
                agents.insert(c.to.clone());
                path.cost += 1;
                path.edges.insert(0, f.id.clone());
                routes.push(AgentRoute {
                    origin: c.from.clone(),
                    agent: c.to.clone(),
                    sink: sink.clone(),
                    path,
                });
            }
        }
        let confirmed = origins.len();
        let unknown = self
            .trust
            .nodes
            .iter()
            .filter(|(id, n)| {
                n.role == Role::UntrustedContentSource
                    && !origins.contains(*id)
                    && (possible.contains(*id) || degraded_nodes.contains(*id))
            })
            .count();
        let exact_bp = if unknown == 0 && eligible > 0 {
            (confirmed * 10000).checked_div(eligible)
        } else {
            None
        };
        let unknown_reason = if exact_bp.is_some() {
            None
        } else if eligible == 0 {
            Some("NO_UNTRUSTED_ORIGINS".to_string())
        } else if !faults.is_empty() {
            Some(faults.iter().cloned().collect::<Vec<_>>().join(","))
        } else {
            Some("POSSIBLE_UNCERTAIN_PATHS".to_string())
        };
        AgentExposure {
            origins: Exposure {
                eligible,
                confirmed,
                unknown,
                lower_bp: (confirmed * 10000).checked_div(eligible),
                upper_bp: ((confirmed + unknown) * 10000).checked_div(eligible),
                exact_bp,
                unknown_reason,
            },
            routes,
            exposed_agents: agents,
            reachable_unmediated,
            unknown_mediation,
        }
    }

    pub(super) fn standing(&self, possible: &BTreeSet<String>) -> Standing {
        let mut s = Standing::default();
        // v5.1 Revision I: Seed `Tier0_Effective` (`standing.protected_dependencies`) EXCLUSIVELY
        // from `SinkTier::Tier0ControlPlane` — NEVER from `HighValueAsset(_)` so Cedar Rule 5b can
        // unconditionally issue reversible CAEP revocations on compromised HVA readers.
        for (id, n) in &self.trust.nodes {
            if n.is_tier0_control_plane() {
                s.protected_dependencies.insert(id.clone());
            }
        }
        let mut dependencies = Vec::new();
        for f in self.included() {
            let c = &f.change;
            let pair = (c.from.clone(), c.to.clone());
            match c.kind.as_str() {
                "AUTHENTICATES_AS" => {
                    let Some(version) = self.view.node_for(self.trust, &c.from) else {
                        continue;
                    };
                    if version.expires_at.is_some_and(|t| t <= self.view.at) {
                        continue;
                    }
                    // A credential authenticating as a Tier-0-capable principal is itself
                    // Tier0_Effective (irongraph_hybrid.md §6.5 / Appendix B #23).
                    if self
                        .trust
                        .nodes
                        .get(&c.to)
                        .is_some_and(|n| n.is_tier0_control_plane())
                        || possible.contains(&c.to)
                    {
                        s.protected_dependencies.insert(c.from.clone());
                    }
                    if let Some(cred) = version.credential {
                        // v4 Rule 1: effective class = min over all live bindings for target principal.
                        s.effective_credential_classes
                            .entry(c.to.clone())
                            .and_modify(|cur| *cur = (*cur).min(cred))
                            .or_insert(cred);
                        s.effective_credential_classes
                            .entry(c.from.clone())
                            .and_modify(|cur| *cur = (*cur).min(cred))
                            .or_insert(cred);
                    }
                    match version.credential {
                        Some(Credential::C0 | Credential::C0b) => {
                            s.static_bindings.insert(pair);
                        }
                        Some(Credential::C1 | Credential::C2 | Credential::C3)
                            if c.valid_until.or(version.expires_at).is_some_and(|end| {
                                end > c.valid_from && end - c.valid_from <= 900
                            }) => {}
                        _ => {
                            s.unclassified.insert(c.from.clone());
                        }
                    }
                }
                "CAN_MINT_AS" => {
                    s.issuers.insert(pair);
                    // v4 Rule 2: renewal without a mint-rate budget caps effective credential class at C1.
                    if c.mint_rate_budget.is_none() {
                        s.effective_credential_classes
                            .entry(c.to.clone())
                            .and_modify(|cur| *cur = (*cur).min(Credential::C1))
                            .or_insert(Credential::C1);
                    }
                }
                "AGENT_RUNS_AS" => {
                    s.ambient_agents.insert(pair);
                }
                "HAS_LIVE_SESSION" => {
                    s.sessions.insert(pair);
                }
                "TOOL_ACTS_AS" => {
                    s.downstream.insert(pair);
                }
                _ => {}
            }
            match c.kind.as_str() {
                "AUTHENTICATES_AS"
                | "AUTHORIZED_CONSUMER"
                | "CAN_MINT_AS"
                | "TOOL_ACTS_AS"
                | "CONTAINS_SECRET"
                | "GRANT_ACTS_AS"
                | "AGENT_RUNS_AS" => dependencies.push((&c.from, &c.to)),
                "INSTANTIATES_CLASS" | "INVOKES_MCP_TOOL" | "ISSUED_BY" | "MINTED_FROM" => {
                    dependencies.push((&c.to, &c.from))
                }
                _ => {}
            }
        }
        // A suspension affecting a protected runtime also implicates its class.
        loop {
            let mut changed = false;
            for (dependency, consumer) in &dependencies {
                if s.protected_dependencies.contains(*consumer) {
                    changed |= s.protected_dependencies.insert((*dependency).clone());
                }
            }
            if !changed {
                break;
            }
        }
        s
    }

    /// Hold the fact set, context, and protected inventory constant. Compare only
    /// the registry semantics. This does not emulate v2 delivery or freshness.
    pub(super) fn migration(&self, paths: &Paths) -> MigrationDelta {
        let mut adj = Adj::new();
        let mut delta = MigrationDelta::default();
        for f in self.included() {
            let c = &f.change;
            let rule = self.registry.rule(&c.kind).unwrap();
            if let Some(control) = rule.legacy_control {
                if control != rule.cost.is_some() {
                    delta.reclassified.insert(c.kind.clone());
                }
                if control {
                    adj.entry(c.to.clone())
                        .or_default()
                        .push((c.from.clone(), f.id.clone(), 1));
                }
            }
        }
        for (sink, n) in &self.trust.nodes {
            if !n.is_tier0_control_plane() {
                continue;
            }
            let old = Self::paths(&adj, sink);
            for src in old.keys() {
                if src != sink && !paths.get(src).is_some_and(|m| m.contains_key(sink)) {
                    delta.lost_v2_pairs.insert((src.clone(), sink.clone()));
                }
            }
            for (src, m) in paths {
                if m.contains_key(sink) && !old.contains_key(src) {
                    delta.gained_v3_pairs.insert((src.clone(), sink.clone()));
                }
            }
        }
        delta
    }
}
