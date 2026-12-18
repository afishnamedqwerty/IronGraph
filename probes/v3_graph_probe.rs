//! Probe tests (analysis only, not proposed for merge): check how the v2.1 engine behaves
//! under the v3 lineage design before any v3 code exists.
use chrono::Utc;
use irongraph_contracts::*;
use irongraph_graph::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn contracts() -> ContractBundle {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts");
    ContractBundle::load_from_dir(dir).unwrap()
}

fn node(id: &str, kind: &str) -> OpenGraphNode {
    OpenGraphNode {
        id: id.into(),
        kinds: vec![kind.into()],
        properties: BTreeMap::new(),
        tier0_reachability: Tier0Reachability {
            status: ReachabilityStatus::Pending,
            hops: None,
            horizon: 5,
            nearest_tier0_id: None,
            on_min_cut: false,
            computed_at: Utc::now(),
            inputs_max_source_lag_s: 0,
            stale_blocking_sources: vec![],
        },
        choke_point_centrality: 0.0,
        is_probationary: false,
        is_canary: false,
        trust_boundary: None,
    }
}

fn edge(id: &str, s: &str, e: &str, kind: &str, collector: &str) -> OpenGraphEdge {
    OpenGraphEdge {
        edge_id: id.into(),
        start: s.into(),
        end: e.into(),
        kind: kind.into(),
        producing_collector: collector.into(),
        created_event_uid: format!("evt_{id}"),
        first_observed_at: Utc::now(),
        last_confirmed_at: Utc::now(),
        source_lag_at_commit_s: 10,
        is_control_edge: true, // caller claims control; engine decides from the ESR
        lineage_class: LineageClass::LineageSpecific,
        change_provenance_state: ChangeProvenanceState::LegacyBaseline,
        registry_version: "probe".into(),
        owner_team: String::new(),
        usage_30d: 0,
        linked_ticket: None,
        linked_pr: None,
        speculative_gate_result: None,
        risk_acceptance_expires_at: None,
        risk_acceptance_signers: vec![],
        is_canary: false,
        vendor_held_grant: false,
        properties: BTreeMap::new(),
        event_version: 1,
    }
}

fn engine_with(extra_control_kinds: &[&str]) -> OpenGraphEngine {
    let c = contracts();
    let mut esr = c.esr.clone();
    for k in extra_control_kinds {
        esr.edges.push(EsrEdgeSpec {
            kind: k.to_string(),
            domain: "lineage".into(),
            is_control_edge: true,
            lineage_class: LineageClass::LineageSpecific,
            hub_fanout_threshold: 50,
            creating_events: vec![],
            removing_events: vec![],
            usage_events: vec![],
            reversible_revert: true,
        });
    }
    OpenGraphEngine::new(esr, c.collectors, c.freshness, c.tier0)
}

/// Finding 1: an edge kind missing from the ESR is silently stored as non-control,
/// so a v3 derived edge (or any unmapped vendor kind) gives no Tier-0 reachability.
#[test]
fn probe_unmapped_kind_fails_open() {
    let mut g = engine_with(&[]);
    g.upsert_node(node("kms:root", "KMSRoot"));
    g.upsert_node(node("user:dev1", "IDPUser"));
    g.upsert_edge(edge("e1", "user:dev1", "kms:root", "CAN_HARVEST_SECRET", "aws_iam_esr"));
    g.run_unbounded_sweep();
    let st = g.get_node("user:dev1").unwrap().tier0_reachability.status;
    println!("unmapped CAN_HARVEST_SECRET -> user:dev1 status = {:?}", st);
    assert_eq!(st, ReachabilityStatus::Unreachable);
}

/// Finding 2: an edge from a collector that is not in the freshness registry is never
/// marked stale, so a new discovery adapter can go silent without UNKNOWN_STALE.
#[test]
fn probe_unregistered_source_never_stale() {
    let mut g = engine_with(&[]);
    g.upsert_node(node("kms:root", "KMSRoot"));
    g.upsert_node(node("user:dev2", "IDPUser"));
    g.upsert_edge(edge("e2", "user:dev2", "kms:root", "CAN_DECRYPT_SECRET", "clutch_lineage_feed"));
    g.run_unbounded_sweep();
    println!("is_source_stale(clutch_lineage_feed) = {}", g.is_source_stale("clutch_lineage_feed"));
    assert!(!g.is_source_stale("clutch_lineage_feed"));
    assert_eq!(
        g.get_node("user:dev2").unwrap().tier0_reachability.status,
        ReachabilityStatus::ReachableWithinHorizon
    );
}

/// Finding 3: one secret K (authenticating as a Tier-0 role) copied into 3 stores, each
/// readable by a different principal.
/// - v3 derived model: 3 parallel CAN_HARVEST_SECRET edges. The min-cut is 3 and the cut
///   edges are derived edges that nobody can delete directly.
/// - Path-native model: P -> Store -> Secret -> T. The min-cut is 1: revoke or rotate K.
#[test]
fn probe_derived_vs_path_native_mincut() {
    // Derived model
    let mut d = engine_with(&["CAN_HARVEST_SECRET"]);
    d.upsert_node(node("t0:deploy_role", "CICDSigningInfra"));
    for i in 1..=3 {
        let p = format!("user:p{i}");
        d.upsert_node(node(&p, "IDPUser"));
        d.upsert_edge(edge(&format!("drv{i}"), &p, "t0:deploy_role", "CAN_HARVEST_SECRET", "aws_iam_esr"));
    }
    d.run_unbounded_sweep();
    let (dc, dcut) = d.global_min_cut();
    let mut dcut: Vec<_> = dcut.iter().cloned().collect();
    dcut.sort();
    println!("derived model: min-cut = {dc}, cut edges = {:?}", dcut);

    // Path-native model
    let mut n = engine_with(&["CAN_READ_STORE", "CONTAINS_SECRET", "AUTHENTICATES_AS"]);
    n.upsert_node(node("t0:deploy_role", "CICDSigningInfra"));
    n.upsert_node(node("secret:K", "SecretArtifact"));
    n.upsert_edge(edge("auth", "secret:K", "t0:deploy_role", "AUTHENTICATES_AS", "aws_iam_esr"));
    for i in 1..=3 {
        let p = format!("user:p{i}");
        let s = format!("store:s{i}");
        n.upsert_node(node(&p, "IDPUser"));
        n.upsert_node(node(&s, "SecretStore"));
        n.upsert_edge(edge(&format!("read{i}"), &p, &s, "CAN_READ_STORE", "aws_iam_esr"));
        n.upsert_edge(edge(&format!("copy{i}"), &s, "secret:K", "CONTAINS_SECRET", "aws_iam_esr"));
    }
    n.run_unbounded_sweep();
    let (nc, ncut) = n.global_min_cut();
    let mut ncut: Vec<_> = ncut.iter().cloned().collect();
    ncut.sort();
    let hops = n.get_node("user:p1").unwrap().tier0_reachability.hops;
    println!("path-native model: min-cut = {nc}, cut edges = {:?}, user:p1 hops = {:?}", ncut, hops);

    assert_eq!(dc, 3);
    assert_eq!(nc, 1);
    assert_eq!(ncut, vec!["auth".to_string()]);
    assert_eq!(hops, Some(3)); // two extra hops: matters for every hop-based rule
}
