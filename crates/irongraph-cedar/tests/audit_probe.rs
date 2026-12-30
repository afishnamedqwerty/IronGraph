//! IronGraph v4 Regression Probes (Defects 1, 3, 7, 12 from `IronGraph_v4_revisions.md`).
//! Probes A, B, and C assert the inverted (fixed) invariants required by v4 data-plane integrity.
use anyhow::Result;
use irongraph_cedar::path_manager::{validate_scm_pr_url, PathManagementLoop};
use irongraph_contracts::{is_known_ocsf_version, ContractBundle, PINNED_OCSF_VERSION};
use irongraph_esr::{Registry, Role};
use irongraph_graph::{
    hybrid::Projection, GraphMutation, IncrementalEdge, IncrementalGraphEngine, OpenGraphEngine,
};
use irongraph_lineage::{
    Change, Coverage, Decision, ExpectedSource, Family, GuardVerdict, Node, Page, Producer, Trust,
    View,
};
use ring::signature::{Ed25519KeyPair, KeyPair};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn registry() -> Registry {
    let contracts = ContractBundle::load_from_dir(Path::new("../../contracts")).unwrap();
    Registry::compile(&contracts).unwrap()
}

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn change(
    kind: &str,
    from: &str,
    to: &str,
    binding: &str,
    predicate: &str,
    decision: Decision,
    valid_from: i64,
    source_revision: Option<u64>,
) -> Change {
    Change {
        kind: kind.into(),
        from: from.into(),
        to: to.into(),
        binding: binding.into(),
        predicate: predicate.into(),
        evidence: format!("ev-{binding}-{valid_from}"),
        decision,
        valid_from,
        valid_until: None,
        context: None,
        action: None,
        public: false,
        tainted: false,
        cost: Some(1),
        source_revision,
        guard: None,
        mint_rate_per_hour: None,
        mint_rate_budget: None,
        conjunctive_group: None,
    }
}

/// Probe A inverted (Defect 3):
/// After a bad page from producer X, nodes outside X's scope keep their exact reachability status;
/// TRE reports lower/upper bounds and exact_bp = None (null) with a reason (never 0.0);
/// and the fault clears automatically after X's next clean reconciled checkpoint.
#[test]
fn probe_a_scoped_fault_isolation_and_clean_checkpoint_recovery() -> Result<()> {
    let reg = registry();
    let kx = key(11);
    let ky = key(12);
    let t = 1_700_000_000i64;

    let mut nodes = BTreeMap::new();
    for (id, role, tier0) in [
        ("UserX", Role::Human, false),
        ("UserY", Role::Human, false),
        ("Tier0Sink", Role::Role, true),
    ] {
        nodes.insert(
            id.into(),
            Node {
                role,
                tier0,
                sink_tier: None,
                ai_ip_crown_jewel: false,
                enforced_perimeter: None,
                vpc_sc_perimeter: None,
                environment: Some("prod".into()),
                vault: false,
                credential: None,
                mediation: None,
                registered: Some(true),
                expires_at: None,
                terminated: false,
            },
        );
    }

    let mut producers = BTreeMap::new();
    producers.insert(
        "prod-x".into(),
        Producer {
            public_key: hex::encode(kx.public_key().as_ref()),
            scope: "acct-x".into(),
            kinds: ["CAN_ASSUME_ROLE".into()].into(),
            max_age_s: 300,
            canary_sla_s: 300,
        },
    );
    producers.insert(
        "prod-y".into(),
        Producer {
            public_key: hex::encode(ky.public_key().as_ref()),
            scope: "acct-y".into(),
            kinds: ["CAN_ASSUME_ROLE".into()].into(),
            max_age_s: 300,
            canary_sla_s: 300,
        },
    );

    let mut expected = BTreeMap::new();
    expected.insert(
        "prod-x".into(),
        ExpectedSource {
            scope: "acct-x".into(),
            family: Family::CloudIam,
            required: [("CAN_ASSUME_ROLE".into(), ["UserX".into()].into())].into(),
            verified_since: t - 3600,
            review_expires: t + 86400,
            conformance_digest: "aa".repeat(32),
        },
    );
    expected.insert(
        "prod-y".into(),
        ExpectedSource {
            scope: "acct-y".into(),
            family: Family::CloudIam,
            required: [("CAN_ASSUME_ROLE".into(), ["UserY".into()].into())].into(),
            verified_since: t - 3600,
            review_expires: t + 86400,
            conformance_digest: "bb".repeat(32),
        },
    );

    let trust = Trust {
        tenant: "probe-a".into(),
        producers,
        expected,
        nodes,
        review: None,
        receivers: BTreeMap::new(),
    };

    let cov = |subj: &str, at: i64| {
        vec![Coverage {
            kind: "CAN_ASSUME_ROLE".into(),
            subject: subj.into(),
            since: t,
            through: at,
            canary_at: at,
            reconciled: true,
            permissions_ok: true,
            all_pages: true,
            transcript_digest: Some("11".repeat(32)),
        }]
    };

    // Producer Y sends a clean page (UserY is UNREACHABLE from Tier0Sink).
    let page_y = Page {
        tenant: "probe-a".into(),
        producer: "prod-y".into(),
        scope: "acct-y".into(),
        sequence: 1,
        event: "y1".into(),
        observed_at: t,
        coverage: cov("UserY", t),
        changes: vec![],
    };
    // Producer X sends a bad page with an invalid predicate on UserX.
    let page_x_bad = Page {
        tenant: "probe-a".into(),
        producer: "prod-x".into(),
        scope: "acct-x".into(),
        sequence: 1,
        event: "x1-bad".into(),
        observed_at: t,
        coverage: cov("UserX", t),
        changes: vec![change(
            "CAN_ASSUME_ROLE",
            "UserX",
            "Tier0Sink",
            "bad-edge",
            "wrong_predicate",
            Decision::Verified,
            t,
            Some(1),
        )],
    };

    let rows = vec![(1, page_y.clone()), (2, page_x_bad)];
    let view = View::replay(&reg, &trust, &rows, t);
    let assess = Projection::new(&reg, &trust, &view, None).assess();

    // UserX is degraded, but UserY (outside prod-x's scope!) keeps its exact status!
    assert!(assess.degraded_nodes.contains("UserX"));
    assert!(!assess.degraded_nodes.contains("UserY"));
    assert!(view.complete(&trust, "UserY", "CAN_ASSUME_ROLE", t, t));
    assert!(!view.complete(&trust, "UserX", "CAN_ASSUME_ROLE", t, t));
    // Exposure reports bounds [0, 5000] bp (1 of 2 unknown) and exact_bp = None (never 0.0!)
    assert_eq!(assess.exposure.eligible, 2);
    assert_eq!(assess.exposure.confirmed, 0);
    assert_eq!(assess.exposure.unknown, 1);
    assert_eq!(assess.exposure.lower_bp, Some(0));
    assert_eq!(assess.exposure.upper_bp, Some(5000));
    assert_eq!(assess.exposure.exact_bp, None);
    assert!(assess.exposure.unknown_reason.is_some());

    // Now prod-x emits a clean reconciled checkpoint at t + 10 -> fault clears completely!
    let page_x_clean = Page {
        tenant: "probe-a".into(),
        producer: "prod-x".into(),
        scope: "acct-x".into(),
        sequence: 2,
        event: "x2-clean".into(),
        observed_at: t + 10,
        coverage: cov("UserX", t + 10),
        changes: vec![],
    };
    let page_y_2 = Page {
        sequence: 2,
        event: "y2".into(),
        observed_at: t + 10,
        coverage: cov("UserY", t + 10),
        ..page_y
    };
    let rows_recovered = vec![
        (1, rows[0].1.clone()),
        (2, rows[1].1.clone()),
        (3, page_x_clean),
        (4, page_y_2),
    ];
    let view_rec = View::replay(&reg, &trust, &rows_recovered, t + 10);
    let assess_rec = Projection::new(&reg, &trust, &view_rec, None).assess();
    assert!(assess_rec.faults.is_empty());
    assert_eq!(assess_rec.exposure.unknown, 0);
    assert_eq!(assess_rec.exposure.exact_bp, Some(0));
    assert_eq!(assess_rec.exposure.unknown_reason, None);
    Ok(())
}

/// Probe B inverted (Defect 1):
/// Foreign-producer withdrawal cannot remove another producer's support; stale-revision withdrawal
/// is rejected; authorized withdrawal at higher source_revision removes support; re-observation at
/// a higher source_revision restores the edge!
#[test]
fn probe_b_versioned_producer_scoped_withdrawal_and_reobservation() -> Result<()> {
    let reg = registry();
    let ka = key(21);
    let kb = key(22);
    let t = 1_700_000_000i64;

    let mut nodes = BTreeMap::new();
    for (id, role, tier0) in [
        ("UserA", Role::Human, false),
        ("AdminRole", Role::Role, true),
    ] {
        nodes.insert(
            id.into(),
            Node {
                role,
                tier0,
                sink_tier: None,
                ai_ip_crown_jewel: false,
                enforced_perimeter: None,
                vpc_sc_perimeter: None,
                environment: Some("prod".into()),
                vault: false,
                credential: None,
                mediation: None,
                registered: Some(true),
                expires_at: None,
                terminated: false,
            },
        );
    }
    let trust = Trust {
        tenant: "probe-b".into(),
        producers: [
            (
                "iam-primary".into(),
                Producer {
                    public_key: hex::encode(ka.public_key().as_ref()),
                    scope: "aws".into(),
                    kinds: ["CAN_ASSUME_ROLE".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
            (
                "foreign-collector".into(),
                Producer {
                    public_key: hex::encode(kb.public_key().as_ref()),
                    scope: "other".into(),
                    kinds: ["CAN_ASSUME_ROLE".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
        ]
        .into(),
        expected: BTreeMap::new(),
        nodes,
        review: None,
        receivers: BTreeMap::new(),
    };

    let assert_p = Page {
        tenant: "probe-b".into(),
        producer: "iam-primary".into(),
        scope: "aws".into(),
        sequence: 1,
        event: "a1".into(),
        observed_at: t,
        coverage: vec![],
        changes: vec![change(
            "CAN_ASSUME_ROLE",
            "UserA",
            "AdminRole",
            "grant-1",
            "joint_policy_allows",
            Decision::Verified,
            t,
            Some(10),
        )],
    };
    // Foreign producer tries to delete iam-primary's edge -> MUST NOT remove iam-primary's support!
    let foreign_del = Page {
        tenant: "probe-b".into(),
        producer: "foreign-collector".into(),
        scope: "other".into(),
        sequence: 1,
        event: "f1".into(),
        observed_at: t + 1,
        coverage: vec![],
        changes: vec![change(
            "CAN_ASSUME_ROLE",
            "UserA",
            "AdminRole",
            "grant-1",
            "joint_policy_allows",
            Decision::Delete,
            t + 1,
            Some(99),
        )],
    };
    let v1 = View::replay(
        &reg,
        &trust,
        &[(1, assert_p.clone()), (2, foreign_del.clone())],
        t + 1,
    );
    let g1 = Projection::new(&reg, &trust, &v1, None).assess();
    assert!(
        g1.witnesses.contains_key("UserA"),
        "foreign withdrawal must NOT remove primary support"
    );

    // Same producer sends a STALE source_revision (<= 10) withdrawal -> ignored!
    let stale_del = Page {
        tenant: "probe-b".into(),
        producer: "iam-primary".into(),
        scope: "aws".into(),
        sequence: 2,
        event: "a2-stale".into(),
        observed_at: t + 2,
        coverage: vec![],
        changes: vec![change(
            "CAN_ASSUME_ROLE",
            "UserA",
            "AdminRole",
            "grant-1",
            "joint_policy_allows",
            Decision::Delete,
            t + 2,
            Some(10),
        )],
    };
    let v2 = View::replay(
        &reg,
        &trust,
        &[(1, assert_p.clone()), (2, stale_del.clone())],
        t + 2,
    );
    let g2 = Projection::new(&reg, &trust, &v2, None).assess();
    assert!(
        g2.witnesses.contains_key("UserA"),
        "stale-revision withdrawal must NOT delete fact"
    );

    // Same producer sends a HIGHER source_revision (11 > 10) withdrawal -> edge removed!
    let valid_del = Page {
        sequence: 3,
        event: "a3-del".into(),
        observed_at: t + 3,
        changes: vec![change(
            "CAN_ASSUME_ROLE",
            "UserA",
            "AdminRole",
            "grant-1",
            "joint_policy_allows",
            Decision::Delete,
            t + 3,
            Some(11),
        )],
        ..assert_p.clone()
    };
    let v3 = View::replay(
        &reg,
        &trust,
        &[(1, assert_p.clone()), (2, valid_del.clone())],
        t + 3,
    );
    let g3 = Projection::new(&reg, &trust, &v3, None).assess();
    assert!(
        !g3.witnesses.contains_key("UserA"),
        "higher source_revision withdrawal removes support"
    );

    // Re-observation at higher source_revision (12 > 11) restores the edge!
    let reobs = Page {
        sequence: 4,
        event: "a4-reobs".into(),
        observed_at: t + 4,
        changes: vec![change(
            "CAN_ASSUME_ROLE",
            "UserA",
            "AdminRole",
            "grant-1",
            "joint_policy_allows",
            Decision::Verified,
            t + 4,
            Some(12),
        )],
        ..assert_p.clone()
    };
    let v4 = View::replay(
        &reg,
        &trust,
        &[(1, assert_p), (2, valid_del), (3, reobs)],
        t + 4,
    );
    let g4 = Projection::new(&reg, &trust, &v4, None).assess();
    assert!(
        g4.witnesses.contains_key("UserA"),
        "higher source_revision re-observation restores edge"
    );
    Ok(())
}

/// Probe C (Defect 7 — Costed Cuts):
/// On the probe topology (4,000 unused user->role grants vs 400 production role->KMS grants),
/// the costed cut prefers cutting the 4,000 unused user->role grants (zero legitimate disruption!)
/// over breaking the 400 production role->KMS grants.
#[test]
fn probe_c_costed_cut_prefers_unused_user_role_grants_over_prod_kms_grants() -> Result<()> {
    let mut engine = IncrementalGraphEngine::new(["KMS_Tier0".into()].into());
    let mut muts = Vec::with_capacity(4_400);
    let mut entries = BTreeSet::new();

    // 400 production roles each with a critical role -> KMS grant serving 500 legit consumers.
    for r in 0..400 {
        let role = format!("prod_role_{r}");
        muts.push(GraphMutation::Upsert(IncrementalEdge {
            id: format!("role_kms_{r}"),
            from: role.clone(),
            to: "KMS_Tier0".into(),
            kind: "CAN_ACCESS_RESOURCE".into(),
            producer: "iam".into(),
            hop_cost: 1,
            valid_from: 100,
            valid_until: None,
            guard: GuardVerdict::Allowed,
            conjunctive_group: None,
            observed_legit_consumers: 500,
            registry_base_effort: 10,
        }));
        // 10 unused user -> role grants per role = 4,000 unused grants total (0 legit consumers).
        for u in 0..10 {
            let user = format!("unused_user_{r}_{u}");
            entries.insert(user.clone());
            muts.push(GraphMutation::Upsert(IncrementalEdge {
                id: format!("user_role_{r}_{u}"),
                from: user,
                to: role.clone(),
                kind: "CAN_ASSUME_ROLE".into(),
                producer: "iam".into(),
                hop_cost: 1,
                valid_from: 100,
                valid_until: None,
                guard: GuardVerdict::Allowed,
                conjunctive_group: None,
                observed_legit_consumers: 0,
                registry_base_effort: 10,
            }));
        }
    }
    engine.apply_micro_batch(0, 1, muts, 100);

    // Legit impact weight = 100 -> each role_kms edge costs 10 + 50,000 = 50,010 (400 * 50,010 = 20,004,000),
    // while 4,000 unused user->role grants cost 4,000 * 10 = 40,000 with ZERO legitimate disruption!
    let report = engine.compute_three_cuts(&entries, 100)?;
    assert_eq!(report.cheapest_edge_cut.cut_edges.len(), 4_000);
    assert_eq!(report.cheapest_edge_cut.disrupted_legit_consumers, 0);
    assert!(report
        .cheapest_edge_cut
        .cut_edges
        .iter()
        .all(|e| e.starts_with("user_role_")));

    let zero_disrupt = report
        .zero_legit_disruption_cut
        .expect("zero-legit-disruption cut must exist");
    assert_eq!(zero_disrupt.cut_edges.len(), 4_000);
    assert_eq!(zero_disrupt.disrupted_legit_consumers, 0);
    Ok(())
}

/// Defect 12 Hygiene (updated per comments.md §1.6.1): OCSF 1.10.0 (shipped Nov 20, 2026) +
/// UserManagement [3007] support, rejecting unknown OCSF versions & synthetic PR URLs.
#[test]
fn defect_12_ocsf_1_9_0_and_real_scm_pr_url_hygiene() -> Result<()> {
    assert_eq!(PINNED_OCSF_VERSION, "1.10.0");
    assert!(is_known_ocsf_version("1.10.0"));
    assert!(is_known_ocsf_version("1.9.0"));
    assert!(!is_known_ocsf_version("9.9.9"));
    assert_eq!(
        irongraph_contracts::OcsfClassUid::from_u32(3007),
        Some(irongraph_contracts::OcsfClassUid::UserManagement)
    );
    assert!(irongraph_contracts::OcsfClassUid::UserManagement.is_identity_cdc_lane());

    // Synthetic/internal URLs must be rejected
    assert!(validate_scm_pr_url("https://github.internal/sec-iac/pull/123").is_err());
    assert!(validate_scm_pr_url("http://github.com/acme/sec/pull/123").is_err());
    assert!(validate_scm_pr_url("https://example.com/org/repo/pull/1").is_err());
    assert!(validate_scm_pr_url("https://github.com/acme/sec/issues/42").is_err());
    // Real SCM PR/MR URLs pass
    assert!(validate_scm_pr_url("https://github.com/acme/sec-iac/pull/42").is_ok());
    assert!(validate_scm_pr_url("https://gitlab.com/acme/sec-iac/-/merge_requests/19").is_ok());

    let contracts = ContractBundle::load_from_dir(Path::new("../../contracts"))?;
    let graph = OpenGraphEngine::new(
        contracts.esr,
        contracts.collectors,
        contracts.freshness,
        contracts.tier0,
    );
    let pm = PathManagementLoop::new();
    let rec = pm.open_remediation_pr(&graph, "sit_1", "user_1", vec!["e1".into()]);
    assert_eq!(
        rec.pr_url, None,
        "open_remediation_pr must never synthesize a fake PR URL"
    );
    assert!(pm
        .attach_scm_pr_url(
            &rec.remediation_id,
            "https://github.internal/sec-iac/pull/1"
        )
        .is_err());
    let updated = pm.attach_scm_pr_url(
        &rec.remediation_id,
        "https://github.com/acme/sec-iac/pull/99",
    )?;
    assert_eq!(
        updated.pr_url.as_deref(),
        Some("https://github.com/acme/sec-iac/pull/99")
    );
    Ok(())
}
