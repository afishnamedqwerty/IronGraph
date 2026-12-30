//! Deterministic lineage detection, independent of inference and the response executor.
use irongraph_esr::{Registry, Role};
use irongraph_graph::hybrid::Assessment;
use irongraph_lineage::{Credential, Decision, Mediation, Page, Trust, View};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Signal {
    pub code: String,
    pub subject: String,
    pub evidence: String,
    pub incident: bool,
}
#[derive(Debug, Serialize)]
pub struct Findings {
    pub request_links: Vec<RequestLink>,
    pub signals: BTreeSet<Signal>,
    pub placements: BTreeMap<String, &'static str>,
}

/// Both signed observations carry the same opaque request ID in binding.
/// This correlates the records, without granting access or implying a downstream effect.
#[derive(Debug, Serialize)]
pub struct RequestLink {
    pub credential: String,
    pub runtime: String,
    pub tool: String,
    pub context: String,
    pub consumption: String,
    pub invocation: String,
}

/// Collect validated historical verified observations within `[start, end]` without bypassing
/// producer authorization, tenant/scope checks, or later `Delete` tombstones.
fn validated_observations<'a>(
    registry: &Registry,
    trust: &Trust,
    rows: &'a [(i64, Page)],
    kind: &str,
    start: i64,
    end: i64,
) -> Vec<&'a irongraph_lineage::Change> {
    let Some(rule) = registry.rule(kind) else {
        return vec![];
    };
    let mut latest = BTreeMap::new();
    for (_, p) in rows {
        let Some(producer) = trust.producers.get(&p.producer) else {
            continue;
        };
        if p.tenant != trust.tenant || p.scope != producer.scope || !producer.kinds.contains(kind) {
            continue;
        }
        for c in &p.changes {
            if c.kind != kind || c.predicate != rule.predicate {
                continue;
            }
            let valid_endpoints = trust
                .nodes
                .get(&c.from)
                .zip(trust.nodes.get(&c.to))
                .is_some_and(|(a, b)| rule.from.accepts(a.role) && rule.to.accepts(b.role));
            if !valid_endpoints {
                continue;
            }
            latest.insert((p.producer.as_str(), c.relation()), c);
        }
    }
    latest
        .into_values()
        .filter(|c| {
            c.decision == Decision::Verified && c.valid_from >= start && c.valid_from <= end
        })
        .collect()
}

/// Evaluate successful use at event time, never against today's replacement grant.
pub fn detect(
    registry: &Registry,
    trust: &Trust,
    rows: &[(i64, Page)],
    view: &View,
    graph: &Assessment,
) -> Findings {
    let mut signals = BTreeSet::new();
    let mut placements = BTreeMap::new();
    let mut emit = |code: &str, subject: &str, evidence: &str, incident: bool| {
        signals.insert(Signal {
            code: code.into(),
            subject: subject.into(),
            evidence: evidence.into(),
            incident,
        });
    };
    for fault in &graph.faults {
        emit("D4", &trust.tenant, fault, true)
    }
    // v5.1 Revision I §1.2: Any `HighValueAsset(_)` node lacking a fresh, `Authoritative`,
    // `"ENFORCED"` cloud perimeter immediately emits `P1 HVA_PERIMETER_EXPOSED`.
    for exposed_sink in &graph.hva_exposure.perimeter_exposed_sinks {
        emit(
            "HVA_PERIMETER_EXPOSED",
            exposed_sink,
            "missing_or_dryrun_enforced_cloud_perimeter",
            true,
        );
    }
    let in_context = |context: &Option<String>| context.is_none() || context == &graph.context;
    let active: Vec<_> = view
        .verified()
        .filter(|f| in_context(&f.change.context))
        .collect();

    // Cache historical replays by timestamp `at` to avoid O(N * F) redundant replays.
    let mut replay_cache: BTreeMap<i64, View> = BTreeMap::new();

    // Pre-index validated historical usage observations for D7B/D7C/D8A/D8D.
    let recent_tool_calls = validated_observations(
        registry,
        trust,
        rows,
        "CALLED_TOOL",
        view.at.saturating_sub(30 * 86400),
        view.at,
    );
    let recent_resource_access = validated_observations(
        registry,
        trust,
        rows,
        "ACCESSED_RESOURCE",
        view.at.saturating_sub(30 * 86400),
        view.at,
    );
    let recent_consumptions = validated_observations(
        registry,
        trust,
        rows,
        "CONSUMED_BY",
        view.at.saturating_sub(90 * 86400),
        view.at,
    );

    for f in view.facts.iter().filter(|f| in_context(&f.change.context)) {
        let c = &f.change;
        if c.decision == Decision::Denied {
            if matches!(
                c.kind.as_str(),
                "CONSUMED_BY" | "CALLED_TOOL" | "ACCESSED_RESOURCE"
            ) {
                emit("DENIED_ATTEMPT", &c.from, &c.evidence, false)
            }
            continue;
        }
        match c.kind.as_str() {
            "CONSUMED_BY"
                if matches!(
                    view.node_for(trust, &c.from).and_then(|n| n.credential),
                    Some(Credential::C0 | Credential::C0b)
                ) =>
            {
                let at = c.valid_from;
                let then = if at == view.at {
                    view
                } else {
                    replay_cache
                        .entry(at)
                        .or_insert_with(|| View::replay(registry, trust, rows, at))
                };
                let allowed = then.verified().any(|a| {
                    a.change.kind == "AUTHORIZED_CONSUMER"
                        && a.change.from == c.from
                        && a.change.to == c.to
                        && (a.change.context.is_none() || a.change.context == c.context)
                });
                if !allowed {
                    let complete = ["AUTHORIZED_CONSUMER", "CONSUMED_BY"]
                        .iter()
                        .all(|k| view.complete(trust, &c.from, k, at, at))
                        && then.faults.is_empty();
                    emit(
                        if complete {
                            "D6A"
                        } else {
                            "D6A_COVERAGE_INSUFFICIENT"
                        },
                        &c.from,
                        &c.evidence,
                        complete,
                    );
                }
            }
            "SPONSORED_BY" if trust.nodes.get(&c.to).is_some_and(|n| n.terminated) => emit(
                "D6C",
                &c.from,
                &c.evidence,
                graph.witnesses.contains_key(&c.from)
                    || active
                        .iter()
                        .any(|a| a.change.kind == "CONSUMED_BY" && a.change.from == c.from),
            ),
            "CONTAINS_SECRET" if c.public => emit("D6D_PUBLIC", &c.to, &c.evidence, true),
            "CALLED_TOOL" | "ACCESSED_RESOURCE"
                if view
                    .node_for(trust, &c.from)
                    .is_some_and(|n| Role::Agent.accepts(n.role)) =>
            {
                let tool = c.kind == "CALLED_TOOL";
                if tool {
                    // D7B: explicit Gatehouse taint flag OR untrusted-content ingestion within
                    // 10 minutes followed by a tool call outside the agent's prior baseline.
                    let steered_window = active.iter().any(|ing| {
                        ing.change.kind == "INGESTS_UNTRUSTED_CONTENT"
                            && ing.change.to == c.from
                            && ing.change.valid_from <= c.valid_from
                            && c.valid_from - ing.change.valid_from <= 600
                    });
                    let had_prior_baseline = recent_tool_calls.iter().any(|prior| {
                        prior.from == c.from && prior.valid_from < c.valid_from.saturating_sub(600)
                    });
                    let seen_tool_in_baseline = recent_tool_calls.iter().any(|prior| {
                        prior.from == c.from
                            && prior.to == c.to
                            && prior.valid_from < c.valid_from.saturating_sub(600)
                    });
                    if c.tainted || (steered_window && had_prior_baseline && !seen_tool_in_baseline)
                    {
                        emit("D7B", &c.from, &c.evidence, true)
                    }
                } else {
                    // D7C volume spike heuristic (>3x prior hourly baseline with >=6 recent accesses)
                    let hour_start = c.valid_from.saturating_sub(3600);
                    let recent_hour = recent_resource_access
                        .iter()
                        .filter(|a| {
                            a.from == c.from
                                && a.valid_from >= hour_start
                                && a.valid_from <= c.valid_from
                        })
                        .count();
                    let prior_count = recent_resource_access
                        .iter()
                        .filter(|a| a.from == c.from && a.valid_from < hour_start)
                        .count();
                    if recent_hour >= 6 && prior_count > 0 {
                        let baseline_hourly = (prior_count / (30 * 24)).max(1);
                        if recent_hour > 3 * baseline_hourly {
                            emit(
                                "D7C",
                                &c.from,
                                &format!("volume-spike:{}", c.evidence),
                                true,
                            );
                        }
                    }
                }
                let grant = if tool {
                    "INVOKES_MCP_TOOL"
                } else {
                    "CAN_ACCESS_RESOURCE"
                };
                let then = if c.valid_from == view.at {
                    view
                } else {
                    replay_cache
                        .entry(c.valid_from)
                        .or_insert_with(|| View::replay(registry, trust, rows, c.valid_from))
                };
                if !then.verified().any(|x| {
                    x.change.kind == grant
                        && x.change.from == c.from
                        && x.change.to == c.to
                        && (x.change.context.is_none() || x.change.context == c.context)
                        && x.change.action == c.action
                }) && view.complete(trust, &c.from, grant, c.valid_from, c.valid_from)
                    && then.faults.is_empty()
                {
                    emit(if tool { "D7A" } else { "D7C" }, &c.from, &c.evidence, true);
                }
            }
            _ => {}
        }
    }

    // Build outgoing control adjacency once for transitive D8B segregation-of-duties evaluation.
    let mut control_out: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for f in &active {
        if registry
            .rule(&f.change.kind)
            .is_some_and(|r| r.cost.is_some())
        {
            control_out
                .entry(f.change.from.as_str())
                .or_default()
                .push(f.change.to.as_str());
        }
    }

    for (id, node) in &trust.nodes {
        // D6C unclaimed/sponsorless governed assets when SPONSORED_BY coverage spans >= 7 days
        if matches!(
            node.role,
            Role::SecretArtifact | Role::Workload | Role::AgentClass | Role::Runtime
        ) {
            let week_ago = view.at.saturating_sub(7 * 86400);
            if view.complete(trust, id, "SPONSORED_BY", week_ago, view.at)
                && !active
                    .iter()
                    .any(|f| f.change.kind == "SPONSORED_BY" && f.change.from == *id)
            {
                emit("D6C", id, "unclaimed-7d", graph.witnesses.contains_key(id));
            }
        }

        if node.role == Role::SecretArtifact {
            let mut vault_copies = Vec::new();
            let mut outside_copies = Vec::new();
            for f in active
                .iter()
                .filter(|f| f.change.kind == "CONTAINS_SECRET" && f.change.to == *id)
            {
                if trust.nodes.get(&f.change.from).is_some_and(|n| n.vault) {
                    vault_copies.push(f);
                } else {
                    outside_copies.push(f);
                }
            }
            let vault = !vault_copies.is_empty();
            let outside = !outside_copies.is_empty();
            let complete = view.complete(trust, id, "CONTAINS_SECRET", view.at, view.at);
            // §2.5 COPIED_OUT: correlated RETRIEVED_BY from vault copy preceding non-vault placement.
            let copied_out = vault
                && outside
                && active.iter().any(|ret| {
                    ret.change.kind == "RETRIEVED_BY"
                        && vault_copies.iter().any(|vc| {
                            vc.change.binding == ret.change.from
                                || vc.change.from == ret.change.from
                        })
                        && outside_copies
                            .iter()
                            .any(|oc| oc.change.valid_from >= ret.change.valid_from)
                });
            let state = match (vault, outside, complete, copied_out) {
                (true, true, _, true) => "COPIED_OUT",
                (true, true, _, false) => "DUPLICATED",
                (true, false, true, _) => "VAULTED_ONLY",
                (false, true, true, _) => "UNVAULTED",
                _ => "UNKNOWN",
            };
            placements.insert(id.clone(), state);
            if matches!(state, "COPIED_OUT" | "DUPLICATED" | "UNVAULTED") {
                emit("D6D", id, state, state == "COPIED_OUT")
            }
            let start = view.at - 90 * 86400;
            if view.complete(trust, id, "CONSUMED_BY", start, view.at)
                && !recent_consumptions
                    .iter()
                    .any(|c| c.from == *id && c.valid_from >= start && c.valid_from <= view.at)
            {
                emit("D8D", id, "review-schedule", false);
                if state == "VAULTED_ONLY" {
                    emit("D6D", id, "VAULT_STALE", false);
                }
            }
        }
        if Role::Agent.accepts(node.role)
            && (node.registered != Some(true)
                || matches!(node.mediation, None | Some(Mediation::M0)))
        {
            let steered = active
                .iter()
                .any(|f| f.change.kind == "INGESTS_UNTRUSTED_CONTENT" && f.change.to == *id);
            let reaches =
                graph.witnesses.contains_key(id) || graph.impacts.iter().any(|(p, _, _)| p == id);
            emit("D6B", id, "runtime-posture", steered && reaches);
        }
        if node.expires_at.is_some_and(|t| t <= view.at) {
            emit("D8C", id, "expired", false)
        }
        if node.role.eligible() || node.role == Role::Runtime {
            for write in active
                .iter()
                .filter(|f| f.change.from == *id && f.change.kind == "CAN_MODIFY_WORKFLOW")
            {
                if active.iter().any(|f| {
                    f.change.kind == "CAN_APPROVE_PR"
                        && f.change.from == *id
                        && f.change.to == write.change.to
                }) {
                    emit("D8B", id, "workflow-write-and-approve", false)
                }
            }
            // Transitive cross-boundary control reachability for D8B (e.g., User -> Group -> ProdRole + DevRole)
            let mut visited = BTreeSet::from([id.as_str()]);
            let mut queue = VecDeque::from([id.as_str()]);
            let mut environments = BTreeSet::new();
            while let Some(curr) = queue.pop_front() {
                for &next in control_out.get(curr).into_iter().flatten() {
                    if let Some(env) = trust.nodes.get(next).and_then(|n| n.environment.as_deref())
                    {
                        environments.insert(env);
                    }
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
            if environments.contains("prod") && environments.contains("dev") {
                emit("D8B", id, "prod-dev-review", false)
            }
            let start = view.at - 30 * 86400;
            if view.complete(trust, id, "ACCESSED_RESOURCE", start, view.at) {
                for edge in active.iter().filter(|f| {
                    f.change.from == *id
                        && f.change.kind == "CAN_ACCESS_RESOURCE"
                        && f.change.valid_from <= start
                }) {
                    if !recent_resource_access.iter().any(|c| {
                        c.from == *id
                            && c.to == edge.change.to
                            && c.valid_from >= start
                            && c.valid_from <= view.at
                            && c.action == edge.change.action
                            && (edge.change.context.is_none() || edge.change.context == c.context)
                    }) {
                        emit("D8A", id, &edge.change.evidence, false)
                    }
                }
            }
            // D8A on unused agent tool grants (`INVOKES_MCP_TOOL`) with complete 30d `CALLED_TOOL` coverage
            if view.complete(trust, id, "CALLED_TOOL", start, view.at) {
                for edge in active.iter().filter(|f| {
                    f.change.from == *id
                        && f.change.kind == "INVOKES_MCP_TOOL"
                        && f.change.valid_from <= start
                }) {
                    if !recent_tool_calls.iter().any(|c| {
                        c.from == *id
                            && c.to == edge.change.to
                            && c.valid_from >= start
                            && c.valid_from <= view.at
                            && (edge.change.context.is_none() || edge.change.context == c.context)
                    }) {
                        emit("D8A", id, &edge.change.evidence, false)
                    }
                }
            }
        }
    }
    let mut requests = BTreeMap::new();
    for f in &active {
        let c = &f.change;
        let Some(ctx) = c.context.as_ref() else {
            continue;
        };
        let pair = requests
            .entry((ctx, &c.binding))
            .or_insert_with(|| (Vec::new(), Vec::new()));
        match c.kind.as_str() {
            "CONSUMED_BY" => pair.0.push(c),
            "CALLED_TOOL" => pair.1.push(c),
            _ => {}
        }
    }
    let mut request_links = vec![];
    for ((context, _), (uses, calls)) in requests {
        let ([used], [call]) = (uses.as_slice(), calls.as_slice()) else {
            continue;
        };
        if used.to == call.from
            && used.valid_from <= call.valid_from
            && call.valid_from - used.valid_from <= 180
        {
            request_links.push(RequestLink {
                context: context.clone(),
                credential: used.from.clone(),
                runtime: used.to.clone(),
                tool: call.to.clone(),
                consumption: used.evidence.clone(),
                invocation: call.evidence.clone(),
            });
        }
    }
    Findings {
        request_links,
        signals,
        placements,
    }
}

/// v4 Re-hosting of D1–D5 detectors directly on the single signed v3/v4 projection so the
/// v2 HTTP graph is retired and the single signed journal is the sole source of exposure numbers.
#[derive(Debug, Clone, Serialize)]
pub struct RehostedD1D5Report {
    pub d1_new_pairs: Vec<(String, String)>,
    pub d2_traversal_alerts: Vec<Signal>,
    pub d3_precondition_exposure_bp: Option<usize>,
    pub d3_exposure_bounds_bp: (Option<usize>, Option<usize>),
    pub d4_scoped_faults: BTreeSet<String>,
    pub d5_exposure_drift_bp: Option<i64>,
}

pub fn detect_d1_d5_on_projection(
    before: Option<&Assessment>,
    after: &Assessment,
    view: &View,
) -> RehostedD1D5Report {
    let mut d1_new_pairs = Vec::new();
    let old_pairs: BTreeSet<(String, String)> = before
        .map(|b| {
            b.witnesses
                .iter()
                .flat_map(|(s, m)| m.keys().map(move |t| (s.clone(), t.clone())))
                .collect()
        })
        .unwrap_or_default();
    for (src, sinks) in &after.witnesses {
        for sink in sinks.keys() {
            let pair = (src.clone(), sink.clone());
            if !old_pairs.contains(&pair) {
                d1_new_pairs.push(pair);
            }
        }
    }
    // D2: observed traversal (CONSUMED_BY / CALLED_TOOL / ACCESSED_RESOURCE) along any Tier-0
    // reachable subject OR direct single-hop `DATA_ACCESS` / `ACCESSED_RESOURCE` targeting any
    // `HighValueAsset(_)` sink (v5.1 Revision IV §4.1: catches stolen pre-minted tokens with no login).
    let mut d2_traversal_alerts = Vec::new();
    for f in view.verified() {
        if matches!(
            f.change.kind.as_str(),
            "CONSUMED_BY" | "CALLED_TOOL" | "ACCESSED_RESOURCE"
        ) && (after.witnesses.contains_key(&f.change.from)
            || after.witnesses.contains_key(&f.change.to))
        {
            d2_traversal_alerts.push(Signal {
                code: "D2_PROJECTION_TRAVERSAL".into(),
                subject: f.change.from.clone(),
                evidence: f.change.evidence.clone(),
                incident: true,
            });
        } else if matches!(
            f.change.kind.as_str(),
            "ACCESSED_RESOURCE" | "CAN_ACCESS_RESOURCE"
        ) && after
            .hva_witnesses
            .get(&f.change.from)
            .is_some_and(|m| m.contains_key(&f.change.to))
        {
            d2_traversal_alerts.push(Signal {
                code: "D2_HVA_DATA_ACCESS".into(),
                subject: f.change.from.clone(),
                evidence: f.change.evidence.clone(),
                incident: true,
            });
        }
    }
    let d5_exposure_drift_bp = match (
        before.and_then(|b| b.exposure.exact_bp),
        after.exposure.exact_bp,
    ) {
        (Some(b), Some(a)) => Some(a as i64 - b as i64),
        _ => None,
    };
    RehostedD1D5Report {
        d1_new_pairs,
        d2_traversal_alerts,
        d3_precondition_exposure_bp: after.exposure.exact_bp,
        d3_exposure_bounds_bp: (after.exposure.lower_bp, after.exposure.upper_bp),
        d4_scoped_faults: after.faults.clone(),
        d5_exposure_drift_bp,
    }
}
