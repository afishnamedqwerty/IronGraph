// Standalone checks linked to the release workspace without changing the crate test suite.
use irongraph_calibrator::IsotonicCalibrator;
use irongraph_cedar::PathManagementLoop;
use irongraph_contracts::{ContractBundle, EnrichedSituationPayload};
use irongraph_graph::{compute_exact_min_cut, OpenGraphEngine};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;

type Edge = (String, String, String);

fn cuts(bundle: &ContractBundle) {
    // All 2^12 simple directed graphs on four labelled nodes, source 0, sink 3.
    // The reference enumerates the four possible source-side vertex sets.
    let nodes = ["0", "1", "2", "3"].map(String::from);
    let mut universe: Vec<Edge> = vec![];
    for u in &nodes {
        for v in &nodes {
            if u != v {
                universe.push((format!("{u}{v}"), u.clone(), v.clone()));
            }
        }
    }
    let mut base = empty_graph(bundle);
    for node in &nodes {
        add_node(&mut base, node, node == "3");
    }
    for mask in 0..4096 {
        let edges: Vec<_> = universe
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, e)| e.clone())
            .collect();
        let (count, cut) = compute_exact_min_cut(&nodes[..1], &nodes[3..], &edges);
        let choices: Vec<std::collections::HashSet<String>> = (0..4)
            .map(|part| {
                let left = |n: &str| (1 | part << 1) & (1 << n.parse::<usize>().unwrap()) != 0;
                edges
                    .iter()
                    .filter(|(_, u, v)| left(u) && !left(v))
                    .map(|(id, _, _)| id.clone())
                    .collect()
            })
            .collect();
        assert_eq!(count, choices.iter().map(|s| s.len()).min().unwrap());
        assert_eq!(count, cut.len());
        assert!(choices.contains(&cut));

        // Compute distances independently by all-pairs relaxation.
        let mut g = base.clone();
        let mut d = [[100usize; 4]; 4];
        for i in 0..4 {
            d[i][i] = 0;
        }
        for (id, u, v) in &edges {
            d[u.parse::<usize>().unwrap()][v.parse::<usize>().unwrap()] = 1;
            g.upsert_edge(edge(id, u, v));
        }
        g.run_unbounded_sweep();
        for k in 0..4 {
            for i in 0..4 {
                for j in 0..4 {
                    d[i][j] = d[i][j].min(d[i][k] + d[k][j]);
                }
            }
        }
        for (i, node) in nodes.iter().enumerate() {
            let reach = &g.get_node(node).unwrap().tier0_reachability;
            let hops = d[i][3];
            assert_eq!(reach.hops, (hops < 100).then_some(hops));
            assert_eq!(
                reach.status.as_cedar_str(),
                if hops == 100 {
                    "UNREACHABLE"
                } else {
                    "REACHABLE_WITHIN_HORIZON"
                }
            );
        }
    }
    println!("Directed cuts matched partition enumeration and swept distances matched Floyd-Warshall in 4096/4096 graphs");
}

const TS: &str = "2026-12-10T00:00:00Z";

fn empty_graph(bundle: &ContractBundle) -> OpenGraphEngine {
    OpenGraphEngine::new(
        bundle.esr.clone(),
        bundle.collectors.clone(),
        bundle.freshness.clone(),
        bundle.tier0.clone(),
    )
}

fn add_node(g: &mut OpenGraphEngine, id: &str, sink: bool) {
    let kind = if sink { "Tier0Asset" } else { "IDPUser" };
    g.upsert_node(
        serde_json::from_value(json!({
            "id":id, "kinds":[kind], "tier0_reachability":{"status":"PENDING","horizon":5,
            "on_min_cut":false,"computed_at":TS,"inputs_max_source_lag_s":0}
        }))
        .unwrap(),
    );
}

fn edge(id: &str, u: &str, v: &str) -> irongraph_graph::OpenGraphEdge {
    serde_json::from_value(json!({
        "edge_id":id,"start":u,"end":v,"kind":"HAS_OAUTH_SCOPE",
        "producing_collector":"okta_openhound","created_event_uid":"",
        "first_observed_at":TS,"last_confirmed_at":TS,"source_lag_at_commit_s":1,
        "is_control_edge":true,"lineage_class":"LINEAGE_SPECIFIC",
        "change_provenance_state":"LEGACY_BASELINE","registry_version":"2.1.0"
    }))
    .unwrap()
}

fn graph(bundle: &ContractBundle) {
    let mut g = empty_graph(bundle);
    add_node(&mut g, "T", true);
    let add = |g: &mut OpenGraphEngine, id: &str, u: &str, v: &str| {
        g.upsert_edge(edge(id, u, v));
    };
    add(&mut g, "a", "A", "T");
    add(&mut g, "b", "B", "T");
    let manager = PathManagementLoop::new();
    for eid in ["a", "missing"] {
        let pr = manager.open_remediation_pr(&g, "example", "A", vec![eid.into()]);
        println!(
            "Remove {eid} for A, state {:?}, cut {} -> {}",
            pr.state,
            pr.speculative_gate_result.old_min_cut_cardinality,
            pr.speculative_gate_result.new_min_cut_cardinality
        );
    }
    let closed = manager.process_reachability_deltas(&g.delete_edge("a"));
    println!("Closed records after deleting a: {}", closed.len());
    add(&mut g, "cd", "C", "D");
    add(&mut g, "dc", "D", "C");
    add(&mut g, "ct", "C", "T");
    g.run_unbounded_sweep();
    println!(
        "B and isolated source cycle C/D each connect to T, global cut {}, explicit B+C cut {}",
        g.global_min_cut().0,
        g.remediation_candidates_for(&["B".into(), "C".into()])
            .len()
    );
}

fn dataset(path: &str, bundle: &ContractBundle) {
    let summary = std::path::Path::new(path)
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("summarizer");
    let validator = jsonschema::validator_for(if summary {
        &bundle.summarizer_schema
    } else {
        &bundle.verdict_schema
    })
    .unwrap();
    let mut errors = BTreeMap::new();
    let mut total = 0;
    let mut invalid = 0;
    let mut outputs = 0;
    let mut bad_payloads = 0;
    let mut phase_only = 0;
    for line in fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
    {
        let row: Value = serde_json::from_str(line).unwrap();
        total += 1;
        let (output, payload) = if let Some(messages) = row["messages"].as_array() {
            let content = messages.last().unwrap()["content"].as_str().unwrap();
            let user = messages[1]["content"].as_str().unwrap();
            (
                serde_json::from_str::<Value>(content).unwrap(),
                if summary {
                    Value::Null
                } else {
                    serde_json::from_str(user.split_once('\n').unwrap().1).unwrap()
                },
            )
        } else if let Some(input) = row.get("enrichment_payload") {
            // RLVR environments have inputs and hidden labels, no reference verdict.
            (Value::Null, input.clone())
        } else {
            (
                row["trajectory"]["verdict_json"].clone(),
                row["model_input"]["enrichment_payload"].clone(),
            )
        };
        if row.get("enrichment_payload").is_none() {
            outputs += 1;
            if let Err(violations) = validator.validate(&output) {
                invalid += 1;
                for e in violations {
                    *errors.entry(e.instance_path.to_string()).or_insert(0) += 1;
                }
            }
        }
        if !summary {
            if let Err(e) = serde_json::from_value::<EnrichedSituationPayload>(payload.clone()) {
                bad_payloads += 1;
                // Diagnostic only. Never change the on-disk data.
                let mut probe = payload;
                if probe["tre_gate_phase"] == "PHASE_2_EXPANDED" {
                    probe["tre_gate_phase"] = json!("PHASE2_EXPANDED");
                }
                match serde_json::from_value::<EnrichedSituationPayload>(probe) {
                    Ok(_) => phase_only += 1,
                    Err(other) => {
                        *errors
                            .entry(format!("after phase change: {other}"))
                            .or_insert(0) += 1
                    }
                }
                *errors.entry(e.to_string()).or_insert(0) += 1;
            }
        }
    }
    println!("{path} rows {total}, invalid output {invalid}/{outputs}, unreadable input {bad_payloads}, readable after phase change {phase_only}, issues {errors:?}");
}

fn timing(bundle: &ContractBundle) {
    let mut g = empty_graph(bundle);
    for i in 0..=512 {
        add_node(&mut g, &i.to_string(), i == 512);
    }
    for i in 0..512 {
        let e = edge(&i.to_string(), &i.to_string(), &(i + 1).to_string());
        g.upsert_edge(e.clone());
        if i == 511 {
            g.run_unbounded_sweep();
            let mut times = Vec::new();
            for v in 2..=12 {
                let mut update = e.clone();
                update.event_version = v;
                let start = std::time::Instant::now();
                g.upsert_edge(update);
                times.push(start.elapsed().as_micros());
            }
            times.sort();
            println!(
                "513 node chain, median of 11 control upserts {} us",
                times[5]
            );
        }
    }
}

fn main() {
    let bundle = ContractBundle::load_from_dir("contracts").unwrap();
    if std::env::var_os("REVIEW_TIMING").is_some() {
        timing(&bundle);
    }
    cuts(&bundle);
    graph(&bundle);
    for flag in [false, true] {
        let fit = IsotonicCalibrator::fit_pava(&[(0.5, flag), (0.5, !flag)]);
        println!(
            "Tied scores, first label {flag}, prediction {}",
            fit.predict(0.5)
        );
    }
    for path in std::env::args().skip(1) {
        dataset(&path, &bundle);
    }
}
