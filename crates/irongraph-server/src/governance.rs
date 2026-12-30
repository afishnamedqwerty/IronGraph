//! Review-only lifecycle recommendations. Positive usage cannot grant authority.
//! No recommendation is authority to rotate, disable or delete an identity.
use irongraph_esr::Role;
use irongraph_graph::hybrid::Assessment;
use irongraph_lineage::{Credential, Trust, View};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Debug)]
pub struct Review {
    pub sponsors: BTreeSet<String>,
    pub authorized: BTreeSet<String>,
    pub observed: BTreeSet<String>,
    pub renewal_authorities: BTreeSet<String>,
    pub review_interval_days: u16,
    pub actions: BTreeSet<&'static str>,
}

pub fn reviews(trust: &Trust, view: &View, graph: &Assessment) -> BTreeMap<String, Review> {
    let mut out = BTreeMap::new();
    for (subject, node) in &trust.nodes {
        if !(node.role.eligible()
            || node.role == Role::SecretArtifact
            || node.role == Role::Runtime)
        {
            continue;
        }
        let facts = || {
            view.verified()
                .filter(|f| f.change.context.is_none() || f.change.context == graph.context)
        };
        let targets = |kind: &str| {
            facts()
                .filter(|f| f.change.from == *subject && f.change.kind == kind)
                .map(|f| f.change.to.clone())
                .collect::<BTreeSet<_>>()
        };
        let sponsors = targets("SPONSORED_BY");
        let authorized = targets("AUTHORIZED_CONSUMER");
        let observed = targets("CONSUMED_BY");
        let renewal_authorities = targets("CAN_MINT_AS");
        let mut actions = BTreeSet::new();
        let reachable = graph.witnesses.contains_key(subject);
        let protected = graph.standing.protected_dependencies.contains(subject)
            || node.is_protected_sink()
            || targets("AUTHENTICATES_AS")
                .union(&authorized)
                .any(|s| trust.nodes.get(s).is_some_and(|n| n.is_protected_sink()));
        if sponsors.is_empty() {
            actions.insert("REQUEST_ATTESTATION");
        }
        if sponsors
            .iter()
            .any(|s| trust.nodes.get(s).is_some_and(|n| n.terminated))
        {
            actions.insert("TRANSFER_SPONSOR");
        }
        if !renewal_authorities.is_empty() {
            actions.insert("RESTRICT_REISSUANCE");
        }
        if matches!(node.credential, Some(Credential::C0 | Credential::C0b)) {
            if node.credential == Some(Credential::C0) {
                actions.insert("REVIEW_CONTEXT_BINDING");
            }
            actions.insert("PLAN_FEDERATION");
            if !authorized.is_subset(&observed) || !observed.is_subset(&authorized) {
                actions.insert("RECONCILE_CONSUMERS");
            }
        }
        if protected && node.credential != Some(Credential::C2) {
            actions.insert("VERIFY_SENDER_BINDING");
        }
        if !graph.faults.is_empty() {
            actions.insert("RESTORE_COVERAGE");
        }
        out.insert(
            subject.clone(),
            Review {
                sponsors,
                authorized,
                observed,
                renewal_authorities,
                review_interval_days: if protected {
                    30
                } else if reachable || !graph.faults.is_empty() {
                    90
                } else {
                    180
                },
                actions,
            },
        );
    }
    out
}

#[derive(Serialize, Debug)]
pub struct ChangeImpact {
    pub new_pairs: BTreeSet<(String, String)>,
    pub lost_pairs: BTreeSet<(String, String)>,
    pub new_data_access: BTreeSet<(String, String, String)>,
    pub new_agent_routes: BTreeSet<(String, String, String)>,
    pub new_static_bindings: BTreeSet<(String, String)>,
    pub new_issuers: BTreeSet<(String, String)>,
    pub new_ambient_agents: BTreeSet<(String, String)>,
    pub new_downstream: BTreeSet<(String, String)>,
    pub new_sessions: BTreeSet<(String, String)>,
    pub new_unclassified: BTreeSet<String>,
    pub blocked: bool,
}

impl ChangeImpact {
    pub fn compare(before: &Assessment, after: &Assessment) -> Self {
        Self::compare_with_relevant_faults(before, after, &before.faults, &after.faults)
    }

    /// v4 Defect 8: Scoped prevention gate — `blocked` considers ONLY faults whose scope
    /// intersects the change's affected subgraph (e.g., a GitHub change is never blocked by
    /// a stale Snowflake producer).
    pub fn compare_scoped(
        before: &Assessment,
        after: &Assessment,
        before_relevant_faults: &BTreeSet<String>,
        after_relevant_faults: &BTreeSet<String>,
    ) -> Self {
        Self::compare_with_relevant_faults(
            before,
            after,
            before_relevant_faults,
            after_relevant_faults,
        )
    }

    fn compare_with_relevant_faults(
        before: &Assessment,
        after: &Assessment,
        before_faults: &BTreeSet<String>,
        after_faults: &BTreeSet<String>,
    ) -> Self {
        let pairs = |a: &Assessment| {
            a.witnesses
                .iter()
                .flat_map(|(s, m)| m.keys().map(move |t| (s.clone(), t.clone())))
                .collect::<BTreeSet<_>>()
        };
        let old = pairs(before);
        let new = pairs(after);
        let new_pairs: BTreeSet<_> = new.difference(&old).cloned().collect();
        let lost_pairs = old.difference(&new).cloned().collect();
        let new_data_access: BTreeSet<_> =
            after.impacts.difference(&before.impacts).cloned().collect();
        let routes = |graph: &Assessment| {
            graph
                .tre_a
                .routes
                .iter()
                .map(|r| (r.origin.clone(), r.agent.clone(), r.sink.clone()))
                .collect::<BTreeSet<_>>()
        };
        let new_agent_routes: BTreeSet<_> =
            routes(after).difference(&routes(before)).cloned().collect();
        let new_static_bindings: BTreeSet<_> = after
            .standing
            .static_bindings
            .difference(&before.standing.static_bindings)
            .cloned()
            .collect();
        let new_issuers: BTreeSet<_> = after
            .standing
            .issuers
            .difference(&before.standing.issuers)
            .cloned()
            .collect();
        let new_ambient_agents: BTreeSet<_> = after
            .standing
            .ambient_agents
            .difference(&before.standing.ambient_agents)
            .cloned()
            .collect();
        let new_sessions: BTreeSet<_> = after
            .standing
            .sessions
            .difference(&before.standing.sessions)
            .cloned()
            .collect();
        let new_unclassified: BTreeSet<_> = after
            .standing
            .unclassified
            .difference(&before.standing.unclassified)
            .cloned()
            .collect();
        let new_downstream: BTreeSet<_> = after
            .standing
            .downstream
            .difference(&before.standing.downstream)
            .cloned()
            .collect();
        let blocked = !new_downstream.is_empty()
            || !new_sessions.is_empty()
            || !new_unclassified.is_empty()
            || !new_agent_routes.is_empty()
            || !new_static_bindings.is_empty()
            || !new_issuers.is_empty()
            || !new_ambient_agents.is_empty()
            || before.context != after.context
            || !before_faults.is_empty()
            || !after_faults.is_empty()
            || !new_pairs.is_empty()
            || !new_data_access.is_empty();
        Self {
            new_downstream,
            new_sessions,
            new_unclassified,
            new_pairs,
            new_agent_routes,
            new_static_bindings,
            new_issuers,
            new_ambient_agents,
            lost_pairs,
            new_data_access,
            blocked,
        }
    }
}
