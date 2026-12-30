use anyhow::Result;
use irongraph_contracts::ContractBundle;
use irongraph_esr::Registry;
use irongraph_graph::hybrid::Projection;
use irongraph_lineage::{fingerprint, Decision, SignedPage, Trust, View};
use irongraph_server::hybrid::Journal;
use ring::signature::Ed25519KeyPair;
use std::path::Path;

const T: i64 = 1700000000;
fn fixture() -> (Trust, Vec<SignedPage>, Registry) {
    let trust =
        serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/trust.json")).unwrap();
    let pages =
        serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/pages.json")).unwrap();
    let bundle = ContractBundle::load_from_dir(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts"),
    )
    .unwrap();
    (trust, pages, Registry::compile(&bundle).unwrap())
}
// Synthetic fixture signing key, never trusted outside this test inventory.
fn sign(p: &mut SignedPage) {
    let k = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    p.signature = hex::encode(
        k.sign(&serde_json::to_vec(&("irongraph.page.v1", &p.page)).unwrap())
            .as_ref(),
    );
}

#[test]
fn as_of_cut_and_receiver_restart() -> Result<()> {
    let (trust, pages, registry) = fixture();
    assert_eq!(registry.kinds().count(), 57);
    let path = std::env::temp_dir().join(format!("ig-{}.sqlite", uuid::Uuid::new_v4()));
    let open = || Journal::open(&path, trust.clone(), registry.clone());
    let mut j = open()?;
    for p in &pages {
        assert_eq!(j.import(p.clone(), p.page.observed_at)?, p.page.sequence)
    }
    let old = j.explain(T + 2, Some(3), Some("task1"), &["P".into()])?;
    assert_eq!(old.graph.witnesses["P"]["T"].cost, 2);
    assert_eq!(old.graph.witnesses["P"]["T"].edges.len(), 4);
    assert!(!old.graph.witnesses.contains_key("A"));
    assert!(!old.graph.witnesses.contains_key("H"));
    assert!(old
        .graph
        .impacts
        .contains(&("P".into(), "D".into(), "read".into())));
    assert_eq!(old.graph.exposure.eligible, 5);
    assert_eq!(old.findings.placements["K1"], "DUPLICATED");
    assert_eq!(
        old.findings
            .signals
            .iter()
            .map(|s| s.code.as_str())
            .collect::<Vec<_>>(),
        vec!["D6A", "D6B", "D6D", "D7B"]
    );
    let p = &old.proposals[0];
    assert!(p.disconnect_confirmed_in_simulation);
    assert_eq!(p.cut.as_ref().unwrap().cost, 1);
    assert_eq!(p.marginal_tre_bp, Some(4000));
    let check = j.compare((3, T + 2), (4, T + 3), Some("task1"), Some("P"))?;
    assert_eq!(check["readback"]["observed_disconnect"], true);
    assert_eq!(check["readback"]["provider_closure_verified"], false);
    assert_eq!(
        j.compare((3, T + 2), (4, T + 3), Some("task1"), Some("W"))?["readback"]
            ["observed_disconnect"],
        false
    );
    let after = j.explain(T + 3, None, Some("task1"), &[])?;
    assert!(!after.graph.witnesses.contains_key("P"));
    assert!(after.graph.witnesses.contains_key("W"));
    assert_eq!(after.findings.placements["K1"], "VAULTED_ONLY");
    let retired = j.explain(T + 4, None, Some("task1"), &[])?;
    assert!(!retired.graph.witnesses.contains_key("W"));
    assert!(retired.graph.witnesses.contains_key("R"));
    assert_eq!(retired.graph.tre_a.origins.lower_bp, Some(10000));
    assert_eq!(retired.graph.tre_a.routes[0].agent, "R");
    assert_eq!(retired.graph.tre_a.routes[0].origin, "U");
    assert_eq!(retired.graph.tre_a.routes[0].sink, "T");
    assert_eq!(retired.graph.tre_a.routes[0].path.edges.len(), 4);
    assert!(retired.graph.standing.static_bindings.is_empty());
    assert!(old
        .graph
        .standing
        .static_bindings
        .contains(&("K1".into(), "S".into())));
    assert_eq!(old.proposals[0].marginal_tre_a_bp, Some(0));
    assert!(retired
        .graph
        .standing
        .downstream
        .contains(&("Tool".into(), "S".into())));
    let out = j.outbox()?;
    let d6 = out.iter().find(|c| c["evidence"]["code"] == "D6A").unwrap();
    let decision = &d6["support"][0]["cedar"];
    assert_eq!(decision["target"], "R");
    assert_eq!(decision["would_allow"], false);
    assert_eq!(decision["dispatched"], false);
    let id = out[0]["case_id"].as_str().unwrap();
    j.acknowledge(id, "receipt-1")?;
    drop(j);
    let mut restored = open()?;
    assert_eq!(restored.import(pages[0].clone(), T + 5)?, 1);
    assert_eq!(restored.outbox()?.len(), out.len() - 1);
    assert!(restored.acknowledge(id, "different").is_err());
    let mut other = trust.clone();
    other.tenant = "another".into();
    assert!(Journal::open(&path, other, registry).is_err());
    drop(restored);
    std::fs::remove_file(path)?;
    Ok(())
}

#[test]
fn fail_closed_signature_gaps_and_coverage() -> Result<()> {
    let (trust, mut pages, registry) = fixture();
    let mut j = Journal::open(Path::new(":memory:"), trust, registry)?;
    assert!(j.import(pages[1].clone(), T + 1).is_err());
    let mut bad = pages[0].clone();
    bad.page.changes[0].from = "other".into();
    assert!(j.import(bad, T).is_err());
    let mut other = pages[0].clone();
    other.page.tenant = "another".into();
    sign(&mut other);
    assert!(j.import(other, T).is_err());
    assert_eq!(j.outbox()?.len(), 1);
    assert_eq!(j.outbox()?[0]["evidence"]["evidence"], "STREAM_GAP");
    assert!(j
        .explain(T, None, None, &[])?
        .graph
        .faults
        .contains("STREAM_GAP:fixture"));
    pages[2]
        .page
        .coverage
        .retain(|c| c.kind != "AUTHORIZED_CONSUMER");
    sign(&mut pages[2]);
    for p in &pages[..3] {
        j.import(p.clone(), p.page.observed_at)?;
    }
    let report = j.explain(T + 2, None, Some("task1"), &[])?;
    assert!(report
        .findings
        .signals
        .iter()
        .any(|s| s.code == "D6A_COVERAGE_INSUFFICIENT" && !s.incident));
    assert!(!report.findings.signals.iter().any(|s| s.code == "D6A"));
    let stale = j.explain(T + 400, None, None, &["P".into()])?;
    assert!(stale.graph.witnesses.is_empty());
    assert!(stale.graph.possible.contains("P"));
    assert_eq!(stale.graph.exposure.unknown, 5);
    assert!(!stale.proposals[0].disconnect_confirmed_in_simulation);
    Ok(())
}

#[test]
fn unknown_kind_overlay_and_temporal_context_isolation() -> Result<()> {
    let (trust, mut pages, r) = fixture();
    let mut additional = pages[0]
        .page
        .changes
        .iter()
        .find(|c| c.kind == "CAN_ASSUME_ROLE")
        .unwrap()
        .clone();
    additional.from = "A".into();
    additional.kind = "UNKNOWN".into();
    pages[0].page.changes.push(additional);
    let tool = pages[0]
        .page
        .changes
        .iter_mut()
        .find(|c| c.kind == "TOOL_ACTS_AS")
        .unwrap();
    tool.context = Some("task2".into());
    sign(&mut pages[0]);
    let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
    j.import(pages[0].clone(), T)?;
    for ctx in [None, Some("task1"), Some("task2")] {
        let report = j.explain(T, None, ctx, &[])?;
        assert!(!report.graph.witnesses.contains_key("R"));
        assert!(report.graph.possible.contains("A"));
        assert!(!report.graph.witnesses.contains_key("A"));
        assert!(report.graph.faults.contains("ESR_UNMAPPED_KIND"));
    }
    Ok(())
}

#[test]
fn immutable_edges_and_scoped_credential_equality() -> Result<()> {
    let (trust, mut pages, registry) = fixture();
    for c in &mut pages[0].page.changes {
        c.cost = None;
    }
    let rows = vec![(1, pages.remove(0).page)];
    let v = View::replay(&registry, &trust, &rows, T);
    let graph = Projection::new(&registry, &trust, &v, Some("task1"));
    assert_eq!(
        graph.cut(&["P".into()].into()).unwrap_err().to_string(),
        "NO_FEASIBLE_CUT"
    );
    let a = fingerprint(&[1; 32], "a", 1, "PAT", &[2; 20])?;
    assert_ne!(a, fingerprint(&[1; 32], "b", 1, "PAT", &[2; 20])?);
    assert_ne!(a, fingerprint(&[1; 32], "a", 2, "PAT", &[2; 20])?);
    assert!(fingerprint(&[1; 32], "a", 1, "PASSWORD", &[2; 20]).is_err());
    Ok(())
}

#[test]
fn later_grant_never_excuses_earlier_activity() -> Result<()> {
    let (trust, mut pages, r) = fixture();
    let mut grant = pages[0]
        .page
        .changes
        .iter()
        .find(|c| c.kind == "AUTHORIZED_CONSUMER")
        .unwrap()
        .clone();
    grant.to = "R".into();
    grant.valid_from = T + 3;
    pages[3].page.changes.push(grant);
    sign(&mut pages[3]);
    let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
    for p in &pages[..4] {
        j.import(p.clone(), p.page.observed_at)?;
    }
    assert!(j
        .explain(T + 3, None, Some("task1"), &[])?
        .findings
        .signals
        .iter()
        .any(|s| s.code == "D6A"));
    let mut conflict = pages[0].clone();
    conflict.page.changes[0].decision = Decision::Delete;
    sign(&mut conflict);
    assert!(j.import(conflict, T + 4).is_err());
    assert!(j
        .explain(T + 3, None, Some("task1"), &[])?
        .graph
        .faults
        .contains("CONFLICTING_DELIVERY:fixture"));
    assert!(!j
        .explain(T + 3, Some(4), Some("task1"), &[])?
        .graph
        .faults
        .contains("CONFLICTING_DELIVERY:fixture"));
    Ok(())
}

#[test]
fn pinned_tools_only_expose_aliases() -> Result<()> {
    use irongraph_mcp::hybrid::{Reader, Session, TOOLS};
    let (trust, pages, r) = fixture();
    let rows = pages
        .into_iter()
        .take(3)
        .map(|p| (p.page.sequence, p.page))
        .collect::<Vec<_>>();
    let view = View::replay(&r, &trust, &rows, T + 2);
    let graph = Projection::new(&r, &trust, &view, Some("task1")).assess();
    let session = |id| {
        Session::for_subject(
            Reader {
                trust: &trust,
                view: &view,
                registry: &r,
                graph: &graph,
            },
            id,
        )
    };
    assert!(session("absent").is_err());
    let mut tool = session("K1")?;
    for name in TOOLS {
        let v = if name == "agent.get_runtime_profile" {
            session("R")?.invoke(name, "N01")?
        } else {
            tool.invoke(name, "N01")?
        };
        assert_eq!(v["revision"], 3);
        let body = v.to_string();
        for raw in [
            "K1",
            "Vault",
            "CONTAINS_SECRET",
            "AUTHORIZED_CONSUMER",
            "ev-",
            "task1",
        ] {
            assert!(!body.contains(raw), "{body}");
        }
    }
    assert!(tool.invoke(TOOLS[0], "K1").is_err());
    assert!(tool.invoke(TOOLS[0], "N99").is_err());
    assert!(tool.invoke("delete", "N01").is_err());
    for _ in 0..2 {
        tool.invoke(TOOLS[0], "N01")?;
    }
    assert!(tool.invoke(TOOLS[0], "N01").is_err());
    Ok(())
}

#[test]
fn recurring_copy_reopens_case_and_adds_pair_and_data_access() -> Result<()> {
    let (trust, pages, r) = fixture();
    let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
    for p in &pages[..4] {
        j.import(p.clone(), p.page.observed_at)?;
    }
    let mut reappear = pages[4].clone();
    let mut copy = pages[0]
        .page
        .changes
        .iter()
        .find(|c| c.kind == "CONTAINS_SECRET" && c.from == "CI")
        .unwrap()
        .clone();
    copy.valid_from = T + 4;
    reappear.page.changes = vec![copy];
    sign(&mut reappear);
    j.import(reappear, T + 4)?;
    assert!(j.explain(i64::MIN, None, None, &[]).is_err());
    assert!(j.explain(T + 4, Some(6), None, &[]).is_err());
    let baseline = j.explain(T + 4, Some(4), Some("task1"), &[])?;
    let now = j.explain(T + 4, None, Some("task1"), &[])?;
    let diff = irongraph_server::governance::ChangeImpact::compare(&baseline.graph, &now.graph);
    assert!(diff.blocked && diff.new_pairs.contains(&("P".into(), "T".into())));
    assert!(now.governance["K1"].actions.contains("RECONCILE_CONSUMERS"));
    let out = j.outbox()?;
    let count = |code: &str| out.iter().filter(|v| v["evidence"]["code"] == code).count();
    assert_eq!(count("D6A"), 1);
    assert_eq!(count("D6D"), 2);
    assert_eq!(count("D1_NEW_PAIR"), 1);
    assert_eq!(count("D1_DATA_IMPACT"), 1);
    Ok(())
}

#[test]
fn metadata_join_requires_exact_version_and_caller() -> Result<()> {
    use irongraph_lineage::discovery::Batch;
    let (trust, _, registry) = fixture();
    let mut input: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/metadata.json"))?;
    let prepare =
        |v: serde_json::Value| serde_json::from_value::<Batch>(v)?.prepare(&trust, &registry);
    let mut signed = SignedPage {
        page: prepare(input.clone())?,
        signature: String::new(),
    };
    assert_eq!(signed.page.changes.len(), 6);
    let usage = &signed.page.changes[3];
    assert_eq!(usage.to, "R");
    assert_eq!(usage.context.as_deref(), Some("task1"));
    sign(&mut signed);
    let mut journal = Journal::open(Path::new(":memory:"), trust.clone(), registry.clone())?;
    journal.import(signed, T + 2)?;
    let report = journal.explain(T + 2, None, Some("task1"), &[])?;
    assert!(report.governance["K1"].sponsors.contains("H"));
    assert!(!report.findings.signals.iter().any(|s| s.code == "D6A"));
    input["observations"][3]["record"]["success"] = false.into();
    assert_eq!(
        prepare(input.clone())?.changes[3].decision,
        Decision::Denied
    );
    for path in [
        "/receipts/0/key/account",
        "/observations/3/key/version",
        "/receipts/0/session",
    ] {
        let mut other = input.clone();
        *other.pointer_mut(path).unwrap() = "wrong".into();
        assert!(prepare(other).is_err());
    }
    input["observations"][0]["secret"] = "prohibited".into();
    assert!(prepare(input).is_err());
    Ok(())
}

#[test]
fn independent_support_denied_attempt_and_expired_canary() -> Result<()> {
    let (mut trust, mut pages, r) = fixture();
    let mut other = trust.producers["fixture"].clone();
    other.kinds = ["CONTAINS_SECRET".to_string()].into();
    trust.producers.insert("secondary".into(), other);
    let mut support = pages[0].clone();
    support.page.producer = "secondary".into();
    support.page.observed_at = T + 3;
    support.page.coverage = pages[3]
        .page
        .coverage
        .iter()
        .filter(|c| c.kind == "CONTAINS_SECRET")
        .cloned()
        .collect();
    support
        .page
        .changes
        .retain(|c| c.kind == "CONTAINS_SECRET" && c.from == "CI");
    sign(&mut support);
    let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
    pages[2].page.changes[0].decision = Decision::Denied;
    sign(&mut pages[2]);
    for p in &pages[..4] {
        j.import(p.clone(), p.page.observed_at)?;
    }
    j.import(support, T + 3)?;
    let report = j.explain(T + 3, None, Some("task1"), &[])?;
    assert!(report.graph.faults.is_empty());
    assert!(report.graph.witnesses.contains_key("P"));
    assert!(!report.findings.signals.iter().any(|s| s.code == "D6A"));
    assert!(report
        .findings
        .signals
        .iter()
        .any(|s| s.code == "DENIED_ATTEMPT"));
    for c in &mut pages[4].page.coverage {
        c.canary_at = T - 1000;
    }
    sign(&mut pages[4]);
    j.import(pages[4].clone(), T + 4)?;
    let stale = j.explain(T + 4, None, Some("task1"), &[])?;
    assert!(stale
        .graph
        .faults
        .contains("COVERAGE:fixture:CAN_ASSUME_ROLE"));
    Ok(())
}

#[test]
fn attested_task_to_verified_receipt_and_standing_fallback_denial() -> Result<()> {
    use gatehouse::*;
    use irongraph_esr::Role;
    use irongraph_lineage::{digest, Coverage, ExpectedSource, Family, Mediation};
    use ring::signature::KeyPair;
    use sha2::{Digest, Sha256};
    fn public(k: &Ed25519KeyPair) -> Key {
        k.public_key().as_ref().try_into().unwrap()
    }
    let [issuer, sender, graph, resource] =
        [1, 2, 3, 4].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());
    let (mut trust, mut pages, registry) = fixture();
    let mut class = trust.nodes["R"].clone();
    class.role = Role::AgentClass;
    trust.nodes.insert("job".into(), class);
    let runtime = trust.nodes.get_mut("R").unwrap();
    runtime.registered = Some(true);
    runtime.mediation = Some(Mediation::M2);
    let req = Authority {
        context: "task".into(),
        subject: "H".into(),
        class: "job".into(),
        runtime: "R".into(),
        tool: "Tool".into(),
        manifest: [8; 32],
        downstream: "S".into(),
        operation: "read".into(),
        target: "D".into(),
        args_digest: Sha256::digest(b"args").into(),
        sender: public(&sender),
        policy_epoch: 1,
        graph_revision: 1,
        nonce: [7; 32],
        protected: false,
    };
    let mut page = pages.remove(0);
    let p = trust.producers.get_mut("fixture").unwrap();
    let mut base = page.page.changes.remove(0);
    page.page.changes.clear();
    page.page.coverage.clear();
    let mut expected = ExpectedSource {
        scope: p.scope.clone(),
        family: Family::CloudIam,
        required: Default::default(),
        verified_since: T - 31 * 86400,
        review_expires: T + 1000,
        conformance_digest: "aa".repeat(32),
    };
    p.kinds = [
        "INVOKED_BY",
        "INSTANTIATES_CLASS",
        "INVOKES_MCP_TOOL",
        "TOOL_ACTS_AS",
        "CAN_ACCESS_RESOURCE",
        "CAN_MINT_AS",
        "AGENT_RUNS_AS",
        "HAS_LIVE_SESSION",
        "AUTHENTICATES_AS",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for kind in &p.kinds {
        for (id, node) in &trust.nodes {
            if registry.rule(kind).unwrap().from.accepts(node.role) {
                expected
                    .required
                    .entry(kind.clone())
                    .or_default()
                    .insert(id.clone());
                page.page.coverage.push(Coverage {
                    kind: kind.clone(),
                    subject: id.clone(),
                    since: T - 1,
                    through: T,
                    canary_at: T,
                    reconciled: true,
                    all_pages: true,
                    permissions_ok: true,
                    transcript_digest: None,
                });
            }
        }
    }
    trust.expected.insert("fixture".into(), expected);
    base.context = Some("task".into());
    base.valid_until = Some(T + 100);
    for (kind, from, to, binding) in [
        (
            "INVOKED_BY",
            "R",
            "H",
            digest(&("irongraph.intent.v1", "synthetic", "demo", &req)),
        ),
        ("INSTANTIATES_CLASS", "R", "job", "job-receipt".into()),
        ("INVOKES_MCP_TOOL", "R", "Tool", hex::encode(req.manifest)),
        ("TOOL_ACTS_AS", "Tool", "S", hex::encode(req.manifest)),
        ("CAN_ACCESS_RESOURCE", "S", "D", "grant".into()),
    ] {
        base.from = from.into();
        base.to = to.into();
        base.kind = kind.into();
        base.predicate = registry.rule(kind).unwrap().predicate.clone();
        base.binding = binding;
        base.action = (kind == "CAN_ACCESS_RESOURCE").then(|| "read".into());
        page.page.changes.push(base.clone());
    }
    sign(&mut page);
    let mut j = Journal::open(Path::new(":memory:"), trust.clone(), registry.clone())?;
    j.import(page.clone(), T)?;
    let auth = j.attest(req.clone(), "demo", T, &graph)?;
    assert!(j.attest(req.clone(), "demo", T, &graph).is_err());
    let policy = Policy {
        tenant: "synthetic".into(),
        audience: "demo".into(),
        epoch: 1,
        expires: T + 200,
        issuer: public(&issuer),
        graph_key: public(&graph),
        approvers: Default::default(),
        tools: [(
            "Tool".into(),
            Tool {
                manifest: req.manifest,
                requires_approval: false,
                tier0: false,
                allowed: [(
                    "H".into(),
                    "job".into(),
                    "D".into(),
                    "S".into(),
                    "read".into(),
                )]
                .into(),
            },
        )]
        .into(),
    };
    let task = Task {
        authority_digest: hash(&auth.body)?,
        tenant: "synthetic".into(),
        audience: "demo".into(),
        subject: req.subject.clone(),
        class: req.class.clone(),
        instance: req.runtime.clone(),
        sender: req.sender,
        tool: req.tool.clone(),
        target: req.target.clone(),
        manifest: req.manifest,
        args_digest: req.args_digest,
        policy_epoch: 1,
        graph_revision: 1,
        nonce: req.nonce,
        issued: T,
        expires: T + 60,
    };
    let proof = Proof {
        authority: auth,
        approvals: vec![],
        approval_grant: None,
        issuer: issuer.sign(&task.message("issue")?).as_ref().to_vec(),
        sender: sender.sign(&task.message("invoke")?).as_ref().to_vec(),
        task,
    };
    let actual = Invocation {
        authenticated_sender: req.sender,
        tool: "Tool",
        target: "D",
        args: b"args",
        graph_revision: 1,
        manifest: req.manifest,
        context: "task",
        downstream: "S",
        operation: "read",
    };
    let mut receiver = Receiver::open(Path::new(":memory:"))?;
    let outcome = receiver.execute(&policy, &proof, actual, T + 1, &resource, |_, _| {
        Ok(("receipt-7".into(), true))
    })?;
    assert!(j.usage(&outcome, &public(&sender), T + 2).is_err());
    j.usage(&outcome, &public(&resource), T + 2)?;
    j.usage(&outcome, &public(&resource), T + 2)?;
    assert!(receiver.authorize(&policy, &proof, actual, T + 1).is_err());
    base.from = "K1".into();
    base.to = "S".into();
    base.kind = "AUTHENTICATES_AS".into();
    base.predicate = "active_binding".into();
    base.context = None;
    base.action = None;
    page.page.changes.push(base);
    sign(&mut page);
    let mut fallback = Journal::open(Path::new(":memory:"), trust, registry)?;
    fallback.import(page, T)?;
    assert!(fallback
        .attest(req, "demo", T, &graph)
        .unwrap_err()
        .to_string()
        .contains("standing"));
    Ok(())
}

#[test]
fn approved_change_requires_readback_and_positive_workload_control() -> Result<()> {
    use irongraph_lineage::{ExpectedSource, Family, ReviewKeys};
    use irongraph_server::hybrid::lifecycle::*;
    use irongraph_wire::*;
    use ring::signature::KeyPair;
    fn key(k: &Ed25519KeyPair) -> Key {
        k.public_key().as_ref().try_into().unwrap()
    }
    let [a, b, provider, workload] =
        [1, 2, 3, 4].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());
    let (mut trust, pages, r) = fixture();
    let mut source = ExpectedSource {
        scope: "test".into(),
        family: Family::Cicd,
        required: Default::default(),
        verified_since: T - 86400,
        review_expires: T + 3600,
        conformance_digest: "bb".repeat(32),
    };
    for c in &pages[0].page.coverage {
        source
            .required
            .entry(c.kind.clone())
            .or_default()
            .insert(c.subject.clone());
    }
    trust.expected.insert("fixture".into(), source.clone());
    trust.review = Some(ReviewKeys {
        approvers: [key(&a), key(&b)].into(),
        provider: key(&provider),
        workload: key(&workload),
        per_partition: 1,
        global: 1,
    });
    let mut j = Journal::open(Path::new(":memory:"), trust.clone(), r.clone())?;
    for p in &pages[..3] {
        j.import(p.clone(), p.page.observed_at)?;
    }
    let edge = pages[3].page.changes[0].relation();
    let plan = j.plan("P", &edge, "task1", T + 2)?;
    assert!(plan.required_jobs.contains("W"));
    let d = plan.delta()?;
    let sign_delta =
        |k| Signed::sign("synthetic", "irongraph", T + 2, T + 50, d.clone(), k).unwrap();
    let mut approval = Approval {
        plan,
        signatures: [(key(&a), sign_delta(&a)), (key(&a), sign_delta(&a))],
    };
    assert!(j.reserve(&approval, T + 2).is_err());
    approval.signatures[1] = (key(&b), sign_delta(&b));
    let mut advancing = Journal::open(Path::new(":memory:"), trust.clone(), r.clone())?;
    for p in &pages[..3] {
        advancing.import(p.clone(), p.page.observed_at)?;
    }
    assert!(advancing.reserve(&approval, T + 3).is_err());
    let mut heartbeat = pages[3].clone();
    heartbeat.page.changes.clear();
    sign(&mut heartbeat);
    advancing.import(heartbeat, T + 3)?;
    advancing.reserve(&approval, T + 3)?;
    j.reserve(&approval, T + 2)?;
    assert!(j
        .reserve(&approval, T + 2)
        .unwrap_err()
        .to_string()
        .contains("budget"));
    let receipt = |id: &str, action: &str, t, key| {
        Signed::sign(
            "synthetic",
            "irongraph",
            t,
            T + 100,
            Receipt {
                plan: d.plan,
                subject: id.into(),
                action: action.into(),
                revision: 3,
                outcome: Outcome::Applied,
                request_id: format!("req-{id}"),
            },
            key,
        )
        .unwrap()
    };
    let mut proof = Readback {
        provider: receipt(&edge, "DELETE_COPY", T + 2, &provider),
        jobs: vec![],
    };
    j.import(pages[3].clone(), T + 3)?;
    assert!(j.verify_readback(&proof, T + 3).is_err());
    proof
        .jobs
        .push(receipt("W", "SCHEDULED_RUN", T + 3, &provider));
    assert!(j.verify_readback(&proof, T + 3).is_err());
    proof.jobs[0] = receipt("W", "SCHEDULED_RUN", T + 3, &workload);
    let verified = j.verify_readback(&proof, T + 3)?;
    assert_eq!(verified["verified_change"], edge);
    assert_eq!(verified["remaining_agent_routes"][0]["agent"], "R");
    trust.expected.insert("missing".into(), source);
    let mut other = Journal::open(Path::new(":memory:"), trust, r)?;
    other.import(pages[0].clone(), T)?;
    assert!(other.monitor(T)?.contains("MISSING_SCOPE:missing"));
    assert!(other.plan("P", &edge, "task1", T).is_err());
    Ok(())
}

#[tokio::test]
async fn authenticated_service_and_delivery_reject_cross_tenant_and_stale_ack() -> Result<()> {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use irongraph_server::{
        access::{Access, Role},
        hybrid::service::*,
    };
    use irongraph_wire::*;
    use ring::signature::KeyPair;
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    let (trust, pages, r) = fixture();
    let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
    let receiver = Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
    let pk = receiver.public_key().as_ref().try_into().unwrap();
    j.import(pages[0].clone(), T)?;
    let case = j
        .outbox()?
        .into_iter()
        .find(|v| v["evidence"]["code"] == "D6B")
        .unwrap();
    let payload = dispatch_body(&case);
    assert!(payload.get("support").is_none());
    let signed = Signed::sign(
        "synthetic",
        "irongraph",
        T,
        T + 50,
        Delivery {
            case_id: case["case_id"].as_str().unwrap().into(),
            digest: hash(&payload)?,
            remote_id: "remote-1".into(),
        },
        &receiver,
    )?;
    assert!(j.confirm_delivery(&signed, &[0; 32], T).is_err());
    j.confirm_delivery(&signed, &pk, T)?;
    j.confirm_delivery(&signed, &pk, T)?;
    assert!(j.confirm_delivery(&signed, &pk, T + 51).is_err());
    let ingest = "X".repeat(40);
    let reader = "Y".repeat(40);
    let access = Access {
        tenant: "synthetic".into(),
        principals: [
            (hex::encode(Sha256::digest(&ingest)), Role::Ingest),
            (hex::encode(Sha256::digest(&reader)), Role::Analyst),
        ]
        .into(),
        groups: Default::default(),
    };
    let app = router(Service::new(j), access)?;
    for (token, scope, path, expected) in [
        ("", "synthetic", "/v3/cases", StatusCode::UNAUTHORIZED),
        (reader.as_str(), "other", "/v3/cases", StatusCode::FORBIDDEN),
        (
            reader.as_str(),
            "synthetic",
            "/v3/pages",
            StatusCode::FORBIDDEN,
        ),
        (
            ingest.as_str(),
            "synthetic",
            "/v3/cases",
            StatusCode::FORBIDDEN,
        ),
        (reader.as_str(), "synthetic", "/v3/cases", StatusCode::OK),
        (ingest.as_str(), "synthetic", "/v3/pages", StatusCode::OK),
    ] {
        let req = Request::builder()
            .uri(path)
            .method(if path.ends_with("pages") {
                "POST"
            } else {
                "GET"
            })
            .header("Authorization", format!("Bearer {token}"))
            .header("X-IronGraph-Tenant", scope)
            .body(Body::from(serde_json::to_vec(&pages[1])?))?;
        assert_eq!(app.clone().oneshot(req).await?.status(), expected);
    }
    Ok(())
}

#[test]
fn conflicting_support_is_uncertain_until_independently_withdrawn() {
    let (mut trust, pages, r) = fixture();
    trust
        .producers
        .insert("other".into(), trust.producers["fixture"].clone());
    let mut p = pages[0].page.clone();
    p.producer = "other".into();
    p.changes.retain(|c| c.kind == "AUTHENTICATES_AS");
    p.changes[0].decision = Decision::Denied;
    let view = View::replay(&r, &trust, &[(1, pages[0].page.clone()), (2, p.clone())], T);
    assert!(view.faults.contains("CONFLICTING_SUPPORT"));
    assert!(!view.verified().any(|f| f.change.kind == "AUTHENTICATES_AS"));
    p.changes[0].decision = Decision::Delete;
    let view = View::replay(&r, &trust, &[(1, pages[0].page.clone()), (2, p)], T);
    assert!(view.verified().any(|f| f.change.kind == "AUTHENTICATES_AS"));
}

fn reviewed_fixture() -> (Trust, Vec<SignedPage>, Registry, [Ed25519KeyPair; 4]) {
    use irongraph_lineage::{Coverage, Credential, ExpectedSource, Family, ReviewKeys};
    use ring::signature::KeyPair;
    let (mut trust, mut pages, r) = fixture();
    let keys = [1, 2, 3, 4].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());
    let [a, b, provider, workload] = keys
        .each_ref()
        .map(|x| x.public_key().as_ref().try_into().unwrap());
    trust.review = Some(ReviewKeys {
        approvers: [a, b].into(),
        provider,
        workload,
        per_partition: 1,
        global: 1,
    });
    let mut source = ExpectedSource {
        scope: "test".into(),
        family: Family::Cicd,
        required: Default::default(),
        verified_since: T - 32 * 86400,
        review_expires: T + 3600,
        conformance_digest: "bb".repeat(32),
    };
    let mut replacement = trust.nodes["K1"].clone();
    replacement.credential = Some(Credential::C2);
    trust.nodes.insert("K2".into(), replacement);
    let producer = trust.producers.get_mut("fixture").unwrap();
    producer.kinds.extend(
        [
            "CAN_MINT_AS",
            "HAS_LIVE_SESSION",
            "AGENT_RUNS_AS",
            "GRANT_ACTS_AS",
        ]
        .map(String::from),
    );
    for kind in &producer.kinds {
        for (id, n) in &trust.nodes {
            if r.rule(kind).unwrap().from.accepts(n.role) {
                source
                    .required
                    .entry(kind.clone())
                    .or_default()
                    .insert(id.clone());
            }
        }
    }
    for p in &mut pages {
        p.page.coverage.clear();
        for (kind, ids) in &source.required {
            for id in ids {
                p.page.coverage.push(Coverage {
                    kind: kind.clone(),
                    subject: id.clone(),
                    since: T - 86400,
                    through: p.page.observed_at,
                    canary_at: p.page.observed_at,
                    permissions_ok: true,
                    all_pages: true,
                    reconciled: true,
                    transcript_digest: None,
                });
            }
        }
        sign(p)
    }
    trust.expected.insert("fixture".into(), source);
    (trust, pages, r, keys)
}

#[test]
fn preflight_is_read_only_and_blocks_static_regression() -> Result<()> {
    let (t, pages, r, _) = reviewed_fixture();
    let mut j = Journal::open(Path::new(":memory:"), t, r)?;
    for p in &pages {
        j.import(p.clone(), p.page.observed_at)?;
    }
    let mut candidate = pages[4].page.clone();
    candidate.sequence = 6;
    candidate.event = "candidate".into();
    candidate.coverage.clear();
    candidate.changes[0].decision = Decision::Verified;
    assert!(j.preflight(candidate.clone(), 4, T + 4).is_err());
    let denied = j.preflight(candidate.clone(), 5, T + 4)?;
    assert_eq!(denied["admissible"], false);
    assert_eq!(
        denied["contexts"][0]["impact"]["new_static_bindings"][0][0],
        "K1"
    );
    candidate.changes = vec![pages[0].page.changes[0].clone()];
    candidate.changes[0].valid_from = T + 4;
    assert_eq!(j.preflight(candidate, 5, T + 4)?["admissible"], true);
    let report = j.explain(T + 4, None, Some("task1"), &[])?;
    assert_eq!(report.revision, 5);
    assert_eq!(report.coverage["inventory_current"], true);
    assert!(report.graph.standing.static_bindings.is_empty());
    Ok(())
}

#[test]
fn independent_cohort_adjudication_is_not_a_rollout_switch() -> Result<()> {
    use irongraph_server::hybrid::release::*;
    use irongraph_wire::Signed;
    use ring::signature::KeyPair;
    let (t, pages, r, [a, b, _, _]) = reviewed_fixture();
    let mut c = Cohort {
        action: "block".into(),
        risk_tier: "standard".into(),
        producers: ["fixture".into()].into(),
        mapping: r.digest.clone(),
        threshold_bp: 9500,
        start: T - 30 * 86400,
        end: T,
        stable: true,
        unresolved_critical_misses: 0,
        trials: (0..300)
            .map(|i| Trial {
                incident_family: format!("i{i}"),
                time: T - i - 1,
                score_bp: 9800,
                error: false,
            })
            .collect(),
    };
    let mut j = Journal::open(Path::new(":memory:"), t, r)?;
    j.import(pages[0].clone(), T)?;
    let sign = |body: &Cohort| Evaluation {
        adjudications: [&a, &b].map(|k| {
            (
                k.public_key().as_ref().try_into().unwrap(),
                Signed::sign("synthetic", "irongraph", T, T + 60, body.clone(), k).unwrap(),
            )
        }),
    };
    let result = j.evaluate_cohort(&sign(&c), T)?;
    assert_eq!(result["evidence_passed"], true);
    assert_eq!(result["autonomy_enabled"], false);
    c.trials[1].error = true;
    assert_eq!(j.evaluate_cohort(&sign(&c), T)?["evidence_passed"], false);
    c.trials[1].incident_family = "i0".into();
    assert!(j.evaluate_cohort(&sign(&c), T).is_err());
    Ok(())
}

#[test]
fn cutover_requires_scheduled_request_denials_and_no_reissuance() -> Result<()> {
    use irongraph_server::hybrid::cutover::*;
    use irongraph_wire::Signed;
    let (t, mut pages, r, [_, _, provider, workload]) = reviewed_fixture();
    let mut c = Cutover {
        revision: 6,
        inventory: irongraph_lineage::digest(&t),
        mapping: r.digest.clone(),
        old: "K1".into(),
        replacement: "K2".into(),
        principal: "S".into(),
        workload: "W".into(),
        context: "task1".into(),
        scheduled_request: "missing".into(),
        old_denied_at: T + 5,
        sessions_denied_at: T + 5,
        unrestricted_renewal_denied_at: T + 5,
        run_at: T + 6,
        sender_binding_verified: true,
    };
    let proof = |c: &Cutover| CutoverProof {
        provider: Signed::sign(
            "synthetic",
            "irongraph",
            T + 6,
            T + 120,
            c.clone(),
            &provider,
        )
        .unwrap(),
        workload: Signed::sign(
            "synthetic",
            "irongraph",
            T + 6,
            T + 120,
            c.clone(),
            &workload,
        )
        .unwrap(),
    };
    let mut j = Journal::open(Path::new(":memory:"), t, r.clone())?;
    pages[0].page.changes.retain(|a| a.kind != "TOOL_ACTS_AS");
    sign(&mut pages[0]);
    for p in &pages {
        j.import(p.clone(), p.page.observed_at)?;
    }
    let mut p = pages[4].clone();
    p.page.event = "replacement".into();
    p.page.sequence = 6;
    p.page.observed_at = T + 6;
    for row in &mut p.page.coverage {
        row.through = T + 6;
    }
    p.page.changes.clear();
    for (kind, to) in [
        ("AUTHENTICATES_AS", "S"),
        ("AUTHORIZED_CONSUMER", "W"),
        ("CONSUMED_BY", "W"),
    ] {
        let mut a = pages[1].page.changes[0].clone();
        a.from = "K2".into();
        a.to = to.into();
        a.kind = kind.into();
        a.predicate = r.rule(kind).unwrap().predicate.clone();
        a.evidence = "scheduled".into();
        a.binding = "K2-run".into();
        a.context = Some("task1".into());
        a.valid_from = T + 6;
        a.valid_until = Some(T + 180);
        p.page.changes.push(a);
    }
    sign(&mut p);
    j.import(p.clone(), T + 6)?;
    assert!(j.cutover(&proof(&c), T + 6).is_err());
    c.scheduled_request = "scheduled".into();
    assert_eq!(j.cutover(&proof(&c), T + 6)?["revision"], 6);
    let mut mint = p.page.changes[0].clone();
    mint.kind = "CAN_MINT_AS".into();
    mint.predicate = r.rule(&mint.kind).unwrap().predicate.clone();
    mint.from = "H".into();
    p.page.changes = vec![mint];
    p.page.event = "renewal".into();
    p.page.sequence = 7;
    sign(&mut p);
    j.import(p, T + 6)?;
    c.revision = 7;
    assert!(j
        .cutover(&proof(&c), T + 6)
        .unwrap_err()
        .to_string()
        .contains("residual"));
    Ok(())
}

#[test]
fn fusion_requires_unique_signed_task_and_request() -> Result<()> {
    for (binding, context, count) in [
        ("different", Some("task1"), 0),
        ("req", None, 0),
        ("req", Some("task1"), 1),
    ] {
        let (trust, mut pages, r) = fixture();
        pages[2].page.changes[0].context = context.map(String::from);
        pages[2].page.changes[0].binding = binding.into();
        pages[2].page.changes[1].binding = "req".into();
        sign(&mut pages[2]);
        let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
        for p in &pages[..3] {
            j.import(p.clone(), p.page.observed_at)?;
        }
        let report = j.explain(T + 2, None, Some("task1"), &[])?;
        assert_eq!(report.findings.request_links.len(), count);
        let cases = j.outbox()?;
        let case = cases
            .iter()
            .find(|v| v["evidence"]["code"] == "D6A")
            .unwrap();
        assert_eq!(
            case["support"][0]["request_links"]
                .as_array()
                .unwrap()
                .len(),
            count
        );
    }
    Ok(())
}

#[test]
fn multi_producer_scoped_coverage_and_future_canary_isolation() -> Result<()> {
    use irongraph_esr::Role;
    use irongraph_lineage::{
        Change, Coverage, Credential, ExpectedSource, Family, Node, Page, Producer,
    };
    use ring::signature::KeyPair;
    let (_, _, registry) = fixture();
    let ka = Ed25519KeyPair::from_seed_unchecked(&[11; 32]).unwrap();
    let kb = Ed25519KeyPair::from_seed_unchecked(&[12; 32]).unwrap();
    let pub_hex = |k: &Ed25519KeyPair| hex::encode(k.public_key().as_ref());
    let sign_with = |p: Page, k: &Ed25519KeyPair| SignedPage {
        signature: hex::encode(k.sign(&p.signing_bytes().unwrap()).as_ref()),
        page: p,
    };

    let node = |role, tier0, credential| Node {
        role,
        tier0,
        sink_tier: None,
        ai_ip_crown_jewel: false,
        enforced_perimeter: None,
        vpc_sc_perimeter: None,
        environment: None,
        vault: false,
        credential,
        mediation: None,
        registered: None,
        expires_at: None,
        terminated: false,
    };
    let mut trust = Trust {
        tenant: "multi-acct".into(),
        producers: [
            (
                "iam-a".into(),
                Producer {
                    public_key: pub_hex(&ka),
                    scope: "acct-a".into(),
                    kinds: ["AUTHENTICATES_AS".into()].into(),
                    max_age_s: 60,
                    canary_sla_s: 60,
                },
            ),
            (
                "iam-b".into(),
                Producer {
                    public_key: pub_hex(&kb),
                    scope: "acct-b".into(),
                    kinds: ["AUTHENTICATES_AS".into()].into(),
                    max_age_s: 60,
                    canary_sla_s: 60,
                },
            ),
        ]
        .into(),
        expected: [
            (
                "iam-a".into(),
                ExpectedSource {
                    scope: "acct-a".into(),
                    family: Family::CloudIam,
                    required: [("AUTHENTICATES_AS".into(), ["K1".into()].into())].into(),
                    verified_since: T - 100,
                    review_expires: T + 3600,
                    conformance_digest: "aa".repeat(32),
                },
            ),
            (
                "iam-b".into(),
                ExpectedSource {
                    scope: "acct-b".into(),
                    family: Family::CloudIam,
                    required: [("AUTHENTICATES_AS".into(), ["K2".into()].into())].into(),
                    verified_since: T - 100,
                    review_expires: T + 3600,
                    conformance_digest: "bb".repeat(32),
                },
            ),
        ]
        .into(),
        nodes: [
            (
                "K1".into(),
                node(Role::SecretArtifact, false, Some(Credential::C0)),
            ),
            (
                "K2".into(),
                node(Role::SecretArtifact, false, Some(Credential::C0)),
            ),
            ("S1".into(), node(Role::Workload, true, None)),
            ("S2".into(), node(Role::Workload, false, None)),
        ]
        .into(),
        review: None,
        receivers: Default::default(),
    };
    let mk_page = |producer: &str,
                   scope: &str,
                   seq: i64,
                   ev: &str,
                   obs: i64,
                   subj: &str,
                   to: &str,
                   canary: i64,
                   include_change: bool| Page {
        tenant: "multi-acct".into(),
        producer: producer.into(),
        scope: scope.into(),
        sequence: seq,
        event: ev.into(),
        observed_at: obs,
        coverage: vec![Coverage {
            kind: "AUTHENTICATES_AS".into(),
            subject: subj.into(),
            since: T,
            through: obs,
            canary_at: canary,
            reconciled: true,
            permissions_ok: true,
            all_pages: true,
            transcript_digest: None,
        }],
        changes: if include_change {
            vec![Change {
                kind: "AUTHENTICATES_AS".into(),
                from: subj.into(),
                to: to.into(),
                binding: format!("b-{subj}"),
                predicate: "active_binding".into(),
                evidence: format!("ev-{subj}"),
                decision: Decision::Verified,
                valid_from: obs,
                valid_until: None,
                context: None,
                action: None,
                public: false,
                tainted: false,
                cost: Some(1),
                source_revision: None,
                guard: None,
                mint_rate_per_hour: None,
                mint_rate_budget: None,
                conjunctive_group: None,
            }]
        } else {
            vec![]
        },
    };

    // 1. Defect 1 regression: two healthy scoped producers must pass cleanly with zero COVERAGE faults
    let mut j = Journal::open(Path::new(":memory:"), trust.clone(), registry.clone())?;
    j.import(
        sign_with(
            mk_page("iam-a", "acct-a", 1, "a1", T, "K1", "S1", T, true),
            &ka,
        ),
        T,
    )?;
    j.import(
        sign_with(
            mk_page("iam-b", "acct-b", 1, "b1", T, "K2", "S2", T, true),
            &kb,
        ),
        T,
    )?;
    let report = j.explain(T, None, None, &[])?;
    assert!(
        report.graph.faults.is_empty(),
        "unexpected faults: {:?}",
        report.graph.faults
    );
    assert!(j.health(T)?.ready);

    // Unassigned artifact K3 must still fail closed with COVERAGE:UNASSIGNED:AUTHENTICATES_AS
    trust.nodes.insert(
        "K3".into(),
        node(Role::SecretArtifact, false, Some(Credential::C0)),
    );
    let mut j_unassigned = Journal::open(Path::new(":memory:"), trust.clone(), registry.clone())?;
    j_unassigned.import(
        sign_with(
            mk_page("iam-a", "acct-a", 1, "a1", T, "K1", "S1", T, true),
            &ka,
        ),
        T,
    )?;
    j_unassigned.import(
        sign_with(
            mk_page("iam-b", "acct-b", 1, "b1", T, "K2", "S2", T, true),
            &kb,
        ),
        T,
    )?;
    assert!(j_unassigned
        .explain(T, None, None, &[])?
        .graph
        .faults
        .contains("COVERAGE:UNASSIGNED:AUTHENTICATES_AS"));

    // 2. Defect 2 regression: a future fresh canary at T+100 MUST NOT whitewash an expired canary at T
    trust.nodes.remove("K3");
    let mut j_time = Journal::open(Path::new(":memory:"), trust, registry)?;
    j_time.import(
        sign_with(
            mk_page("iam-a", "acct-a", 1, "a1", T, "K1", "S1", T - 500, true),
            &ka,
        ),
        T,
    )?;
    j_time.import(
        sign_with(
            mk_page("iam-b", "acct-b", 1, "b1", T, "K2", "S2", T, true),
            &kb,
        ),
        T,
    )?;
    j_time.import(
        sign_with(
            mk_page(
                "iam-a",
                "acct-a",
                2,
                "a2",
                T + 100,
                "K1",
                "S1",
                T + 100,
                false,
            ),
            &ka,
        ),
        T + 100,
    )?;
    j_time.import(
        sign_with(
            mk_page(
                "iam-b",
                "acct-b",
                2,
                "b2",
                T + 100,
                "K2",
                "S2",
                T + 100,
                false,
            ),
            &kb,
        ),
        T + 100,
    )?;
    let hist = j_time.explain(T, Some(4), None, &[])?;
    assert!(
        hist.graph
            .faults
            .contains("MISSING_CHECKPOINT:iam-a:AUTHENTICATES_AS:K1"),
        "future canary whitewashed historical expired canary: {:?}",
        hist.graph.faults
    );
    Ok(())
}

#[test]
fn tier0_effective_dependency_separated_from_reachability_and_upgraded_d6_d8() -> Result<()> {
    use irongraph_cedar::hybrid::HybridPdp;
    use irongraph_esr::Role;
    use irongraph_lineage::{
        Change, Coverage, ExpectedSource, Family, Mediation, Node, Page, Producer,
    };
    use ring::signature::KeyPair;
    let (_, _, registry) = fixture();
    let k = Ed25519KeyPair::from_seed_unchecked(&[15; 32]).unwrap();
    let sign_k = |p: Page| SignedPage {
        signature: hex::encode(k.sign(&p.signing_bytes().unwrap()).as_ref()),
        page: p,
    };
    let mk = |role, tier0, env: Option<&str>| Node {
        role,
        tier0,
        sink_tier: None,
        ai_ip_crown_jewel: false,
        enforced_perimeter: None,
        vpc_sc_perimeter: None,
        environment: env.map(String::from),
        vault: false,
        credential: None,
        mediation: (role == Role::Runtime).then_some(Mediation::M0),
        registered: (role == Role::Runtime).then_some(true),
        expires_at: None,
        terminated: false,
    };
    let kinds: std::collections::BTreeSet<String> = [
        "AGENT_RUNS_AS",
        "CAN_ASSUME_ROLE",
        "INSTANTIATES_CLASS",
        "MEMBER_OF",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let nodes: std::collections::BTreeMap<String, Node> = [
        ("R_ord".into(), mk(Role::Runtime, false, None)),
        ("R_signer".into(), mk(Role::Runtime, true, None)),
        ("SharedClass".into(), mk(Role::AgentClass, false, None)),
        ("DevSvc".into(), mk(Role::Workload, false, Some("dev"))),
        ("ProdGrp".into(), mk(Role::Group, false, None)),
        ("ProdRole".into(), mk(Role::Role, false, Some("prod"))),
        ("T".into(), mk(Role::Role, true, Some("prod"))),
    ]
    .into();
    let mut required =
        std::collections::BTreeMap::<String, std::collections::BTreeSet<String>>::new();
    let mut coverage = vec![];
    for kind in &kinds {
        for (id, n) in &nodes {
            if registry.rule(kind).unwrap().from.accepts(n.role) {
                required.entry(kind.clone()).or_default().insert(id.clone());
                coverage.push(Coverage {
                    kind: kind.clone(),
                    subject: id.clone(),
                    since: T,
                    through: T,
                    canary_at: T,
                    reconciled: true,
                    permissions_ok: true,
                    all_pages: true,
                    transcript_digest: None,
                });
            }
        }
    }
    let trust = Trust {
        tenant: "t0-dep".into(),
        producers: [(
            "p1".into(),
            Producer {
                public_key: hex::encode(k.public_key().as_ref()),
                scope: "s1".into(),
                kinds,
                max_age_s: 300,
                canary_sla_s: 300,
            },
        )]
        .into(),
        expected: [(
            "p1".into(),
            ExpectedSource {
                scope: "s1".into(),
                family: Family::CloudIam,
                required,
                verified_since: T - 40 * 86400,
                review_expires: T + 3600,
                conformance_digest: "cc".repeat(32),
            },
        )]
        .into(),
        nodes,
        review: None,
        receivers: Default::default(),
    };
    let ch = |kind: &str, from: &str, to: &str| Change {
        kind: kind.into(),
        from: from.into(),
        to: to.into(),
        binding: format!("{from}-{to}"),
        predicate: registry.rule(kind).unwrap().predicate.clone(),
        evidence: format!("ev-{from}-{to}"),
        decision: Decision::Verified,
        valid_from: T,
        valid_until: None,
        context: None,
        action: None,
        public: false,
        tainted: false,
        cost: Some(1),
        source_revision: None,
        guard: None,
        mint_rate_per_hour: None,
        mint_rate_budget: None,
        conjunctive_group: None,
    };
    let page = Page {
        tenant: "t0-dep".into(),
        producer: "p1".into(),
        scope: "s1".into(),
        sequence: 1,
        event: "e1".into(),
        observed_at: T,
        coverage,
        changes: vec![
            ch("AGENT_RUNS_AS", "R_ord", "DevSvc"),
            ch("CAN_ASSUME_ROLE", "DevSvc", "T"),
            ch("INSTANTIATES_CLASS", "R_ord", "SharedClass"),
            ch("INSTANTIATES_CLASS", "R_signer", "SharedClass"),
            // Transitive prod + dev SoD for R_ord: R_ord -> DevSvc (dev) and R_ord -> ProdGrp -> ProdRole (prod)
            ch("MEMBER_OF", "R_ord", "ProdGrp"),
            ch("CAN_ASSUME_ROLE", "ProdGrp", "ProdRole"),
        ],
    };
    let mut j = Journal::open(Path::new(":memory:"), trust, registry)?;
    j.import(sign_k(page), T)?;
    let report = j.explain(T, None, None, &[])?;
    // Defect 3 regression (§6.5): R_ord merely reaches T (not a Tier-0 dependency), while
    // SharedClass IS a Tier-0 dependency because R_signer (tier0=true) instantiates SharedClass!
    assert!(!report
        .graph
        .standing
        .protected_dependencies
        .contains("R_ord"));
    assert!(report
        .graph
        .standing
        .protected_dependencies
        .contains("SharedClass"));
    // Verify Cedar v4.1 allows InvokeKillSwitchInstance on R_ord, forbids InvokeKillSwitchClass on SharedClass!
    let pdp = HybridPdp::load()?;
    let mut vec: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/shadow.json"))?;
    vec["trigger_d7"] = serde_json::json!(true);
    vec["model_triage_class_tp"] = serde_json::json!(true);
    vec["calibrator_score_bp"] = serde_json::json!(9700);
    vec["calibrator_ci_width_bp"] = serde_json::json!(300);
    vec["min_evidence_collector_age_days"] = serde_json::json!(40);
    vec["kill_scope"] = serde_json::json!("INSTANCE");
    assert!(pdp.shadow(
        "InvokeKillSwitchInstance",
        "R_ord",
        Some(
            report
                .graph
                .standing
                .protected_dependencies
                .contains("R_ord")
        ),
        vec.clone()
    )?);
    vec["kill_scope"] = serde_json::json!("CLASS");
    assert!(!pdp.shadow(
        "InvokeKillSwitchClass",
        "SharedClass",
        Some(
            report
                .graph
                .standing
                .protected_dependencies
                .contains("SharedClass")
        ),
        vec
    )?);
    // Upgraded transitive D8B check: R_ord reaches both dev (DevSvc) and prod (ProdGrp -> ProdRole)
    assert!(report
        .findings
        .signals
        .iter()
        .any(|s| s.code == "D8B" && s.subject == "R_ord" && s.evidence == "prod-dev-review"));
    Ok(())
}

#[tokio::test]
async fn connected_v3_reasoning_sglang_ledger_connectors_and_gatehouse_http() -> Result<()> {
    use axum::{
        body::Body,
        http::{header, Request, StatusCode},
        routing::post,
        Router,
    };
    use irongraph_server::{
        access::{Access, Role},
        hybrid::service::*,
    };
    use irongraph_sglang::SglangClientConfig;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tower::ServiceExt;

    // 1. Spawn local mock SGLang v3 server exercising 4 hybrid MCP tools + V13/V14 verdict
    let turns = Arc::new(AtomicUsize::new(0));
    let t_clone = turns.clone();
    let mock_app = Router::new().route(
        "/v1/chat/completions",
        post(move |body: String| {
            let counter = t_clone.clone();
            async move {
                let req: Value = serde_json::from_str(&body).unwrap();
                let turn = counter.fetch_add(1, Ordering::SeqCst);
                assert!(req["messages"][0]["content"]
                    .as_str()
                    .unwrap()
                    .contains("[IRONGRAPH_PROMPT_VERSION=9.0.0]"));
                let resp = if turn == 0 {
                    json!({
                        "choices": [{
                            "index": 0,
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "c1",
                                    "type": "function",
                                    "function": {
                                        "name": "lineage.get_collector_coverage",
                                        "arguments": "{\"alias\":\"N01\"}"
                                    }
                                }]
                            }
                        }],
                        "usage": {"prompt_tokens": 200, "completion_tokens": 30, "total_tokens": 230}
                    })
                } else {
                    // Extract coverage_evidence alias from tool response message
                    let tool_msg = req["messages"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .rev()
                        .find(|m| m["role"] == "tool")
                        .unwrap()["content"]
                        .as_str()
                        .unwrap();
                    let tool_val: Value = serde_json::from_str(tool_msg).unwrap();
                    let cov_alias = tool_val["coverage_evidence"].as_str().unwrap().to_owned();
                    let verdict = json!({
                        "verdict_schema_version": "3.0.0",
                        "triage_class": "TRUE_POSITIVE",
                        "severity": "CRITICAL",
                        "hypotheses": [
                            {"id": "H1", "statement": "Unregistered consumer used static credential", "supporting": [cov_alias], "refuting": [], "status": "SUPPORTED"},
                            {"id": "H0", "statement": "Declared workload activity", "supporting": [], "refuting": [cov_alias], "status": "REFUTED"}
                        ],
                        "decisive_evidence": [cov_alias],
                        "proposed_actions": ["BlockUnregisteredSecretConsumer"]
                    });
                    json!({
                        "choices": [{
                            "index": 0,
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": verdict.to_string()
                            }
                        }],
                        "usage": {"prompt_tokens": 250, "completion_tokens": 80, "total_tokens": 330}
                    })
                };
                ([(header::CONTENT_TYPE, "application/json")], resp.to_string())
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    // 2. Boot hybrid Service wired to mock SGLang and import signed fixture pages
    let (trust, pages, registry) = fixture();
    let mut j = Journal::open(Path::new(":memory:"), trust, registry)?;
    for p in &pages[..3] {
        j.import(p.clone(), p.page.observed_at)?;
    }
    let admin_tok = "A".repeat(40);
    let analyst_tok = "B".repeat(40);
    let access = Access {
        tenant: "synthetic".into(),
        principals: [
            (hex::encode(Sha256::digest(&admin_tok)), Role::Admin),
            (hex::encode(Sha256::digest(&analyst_tok)), Role::Analyst),
        ]
        .into(),
        groups: Default::default(),
    };
    let svc = Service::with_sglang(
        j,
        Some(SglangClientConfig {
            base_url: format!("http://{addr}"),
            served_model_name: "inkling-2-mini-secgraph-v3.0".into(),
            ..Default::default()
        }),
    );
    let app = router(svc, access)?;

    // 3. Invoke POST /v3/triage -> SGLang calls lineage.get_collector_coverage -> V13 & V14 pass -> Cedar v4.1 shadow -> SQLite triage_ledger
    let req = Request::builder()
        .uri("/v3/triage")
        .method("POST")
        .header("Authorization", format!("Bearer {admin_tok}"))
        .body(Body::from(
            json!({"subject":"K1","detector":"D6A","at":T+2,"revision":3,"context":"task1"})
                .to_string(),
        ))?;
    let resp = app.clone().oneshot(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await?;
    let entry: Value = serde_json::from_slice(&body)?;
    assert_eq!(entry["sequence"], 1);
    assert_eq!(entry["record"]["triage_class"], "TRUE_POSITIVE");
    assert_eq!(entry["record"]["v13_passed"], true);
    assert_eq!(entry["record"]["v14_passed"], true);
    assert_eq!(entry["record"]["tool_calls_made"], 1);
    assert_eq!(entry["record"]["cedar_decisions"][0]["dispatched"], false);
    let case_id = entry["case_id"].as_str().unwrap().to_owned();

    // 4. Verify GET /v3/ledger returns verified SHA-256 chain
    let lreq = Request::builder()
        .uri("/v3/ledger")
        .method("GET")
        .header("Authorization", format!("Bearer {analyst_tok}"))
        .body(Body::empty())?;
    let lresp = app.clone().oneshot(lreq).await?;
    assert_eq!(lresp.status(), StatusCode::OK);
    let lval: Value =
        serde_json::from_slice(&axum::body::to_bytes(lresp.into_body(), 1024 * 1024).await?)?;
    assert_eq!(lval["chain_verified"], true);
    assert_eq!(lval["entries"].as_array().unwrap().len(), 1);

    // 5. Verify POST /v3/connectors/format works for enterprise SIEMs
    let creq = Request::builder()
        .uri("/v3/connectors/format")
        .method("POST")
        .header("Authorization", format!("Bearer {analyst_tok}"))
        .body(Body::from(
            json!({"connector":"splunk_es_hec","case_id":case_id}).to_string(),
        ))?;
    let cresp = app.clone().oneshot(creq).await?;
    assert_eq!(cresp.status(), StatusCode::OK);
    let cval: Value =
        serde_json::from_slice(&axum::body::to_bytes(cresp.into_body(), 1024 * 1024).await?)?;
    assert_eq!(
        cval["payload"]["sourcetype"],
        "irongraph:soar:decision:v3_0"
    );

    // 6. Verify POST /v3/gatehouse/delta read-only step-up check
    let greq = Request::builder()
        .uri("/v3/gatehouse/delta")
        .method("POST")
        .header("Authorization", format!("Bearer {analyst_tok}"))
        .body(Body::from(
            json!({"subject":"H","runtime":"R","tool":"Tool","downstream":"S","target":"D","context":"task1","at":T+2,"revision":3}).to_string(),
        ))?;
    let gresp = app.clone().oneshot(greq).await?;
    assert_eq!(gresp.status(), StatusCode::OK);
    let gval: Value =
        serde_json::from_slice(&axum::body::to_bytes(gresp.into_body(), 1024 * 1024).await?)?;
    assert_eq!(gval["schema"], "graph.delta.v1");
    assert_eq!(gval["signed_by_http"], false);
    assert_eq!(gval["protected_step_up_required"], true);
    Ok(())
}
