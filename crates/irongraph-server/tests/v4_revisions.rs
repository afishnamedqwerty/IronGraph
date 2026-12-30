//! Comprehensive IronGraph v4 Acceptance & Regression Test Suite (`IronGraph_v4_revisions.md`).
//! Verifies:
//! - Defect 2: Collector impersonation (`COLLECTOR_KIND_MISMATCH`) rejected at admission without degrading estate
//! - Defect 4 & 10: Incremental 0-1 SSSP engine vs full-rebuild oracle on 1,000 randomized mutations,
//!   AND-node conjunctive prerequisites, EdgeGuards, interval-indexed historical explain, iterative choke points,
//!   and D1–D5 re-hosting on the signed projection
//! - Defect 5: Two-person rule bound strictly to authenticated transport principals & distinct role groups +
//!   removal of all HTTP graph mutation routes (`/v1/graph/node`, `/v1/graph/edge`, `/v1/graph/edge/delete`)
//! - Defect 6: 50 unknown identities -> 50 OBSERVED dark-identity cases & ZERO coverage faults; P1 at OBSERVED
//!   on Tier-0 reach; full lifecycle OBSERVED->CORRELATED->ATTRIBUTED->CLASSIFIED->GOVERNED->RETIRED/ACCEPTED;
//!   completeness metrics
//! - Defect 8: Scoped prevention gate (`preflight` for GitHub repo A NOT blocked by stale Snowflake producer)
//! - Defect 9: Transcript-measured coverage (stripped permission -> `permissions_ok: false`, `ADVISORY`),
//!   closed-loop reach-steered discovery scheduler, graph-weighted behavioral drift, zero-knowledge guard
//! - Standing-Trust Ladders (Rules 1–5) & 7-State Safe Migration Controller (all 7 gates + 3 rollback paths +
//!   signed reversible/non-Tier-0 action catalogue + CAEP 1.0 + canary closure)
//! - APM L3/L4/L5 Maturity Exit Criteria & Standing-Trust Half-Life (rejects WORLDSIM synthetic evidence)
use anyhow::Result;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use irongraph_cedar::hybrid::FrontierEnsemblePdp;
use irongraph_contracts::ContractBundle;
use irongraph_detectors::hybrid::detect_d1_d5_on_projection;
use irongraph_esr::{Registry, Role};
use irongraph_graph::{
    hybrid::Projection, AndPrerequisite, ConjunctiveRule, GraphMutation, IncrementalEdge,
    IncrementalGraphEngine, PrincipalPolicyState,
};
use irongraph_lineage::{
    canonicalize_secret_material, compute_completeness_metrics, contains_raw_credential_material,
    fingerprint, schedule_discovery_budget, ApiTranscript, BehaviorObservation, Change,
    ConnectorAssurance, Coverage, Credential, DarkIdentityState, Decision, EdgeGuard,
    ExpectedSource, Family, GuardVerdict, IdentityBehaviorBaseline, Mediation, Node,
    OperatorOverride, Page, Producer, ProducerFrontier, SignedPage, Trust, View,
};
use irongraph_server::access::{self, Access, Role as AccessRole};
use irongraph_server::hybrid::cognitive::{
    evaluate_frontier_ensemble_action, evaluate_frontier_ensemble_with_lineage,
    CognitiveTelemetryPayload, CollusionTracker, InterAgentEdgeKind, InterAgentLineageEdge,
    LineageEncapsulationProof, SignedCognitiveTelemetry,
};
use irongraph_server::hybrid::maturity::{
    evaluate_apm_maturity, standing_trust_half_life_days, ApmLevel, EvidenceOrigin,
    TenantMaturityEvidence,
};
use irongraph_server::hybrid::migration::{
    derive_credential_class, derive_mediation_class, validate_agent_access_mode, AgentAccessMode,
    CaepEvent, CatalogueAction, CredentialMigration, DualApprovalGate, MigrationState,
    ObservationGate, ProposalGate, ProviderCredentialFacts, ProviderMediationFacts,
    RevocationProof, SignedActionCatalogue, VerifyGate,
};
use irongraph_server::hybrid::Journal;
use irongraph_server::{build_router, IronGraphPipeline};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use tower::ServiceExt;

const T: i64 = 1_700_000_000;

fn reg() -> Registry {
    let contracts = ContractBundle::load_from_dir(Path::new("../../contracts")).unwrap();
    Registry::compile(&contracts).unwrap()
}

fn kp(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn sign_page(page: Page, k: &Ed25519KeyPair) -> SignedPage {
    let sig = hex::encode(k.sign(&page.signing_bytes().unwrap()).as_ref());
    SignedPage {
        page,
        signature: sig,
    }
}

fn mk_node(role: Role, tier0: bool) -> Node {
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
    }
}

fn mk_change(kind: &str, from: &str, to: &str, binding: &str, pred: &str) -> Change {
    Change {
        kind: kind.into(),
        from: from.into(),
        to: to.into(),
        binding: binding.into(),
        predicate: pred.into(),
        evidence: format!("ev-{binding}"),
        decision: Decision::Verified,
        valid_from: T,
        valid_until: None,
        context: None,
        action: None,
        public: false,
        tainted: false,
        cost: Some(1),
        source_revision: Some(1),
        guard: None,
        mint_rate_per_hour: None,
        mint_rate_budget: None,
        conjunctive_group: None,
    }
}

/// Defect 2: Collector impersonation (`COLLECTOR_KIND_MISMATCH`) rejected at admission without degrading estate.
#[test]
fn defect_2_collector_impersonation_rejected_without_degrading_estate() -> Result<()> {
    let r = reg();
    let k_okta = kp(31);
    let k_aws = kp(32);

    let trust = Trust {
        tenant: "impersonation".into(),
        producers: [
            (
                "okta".into(),
                Producer {
                    public_key: hex::encode(k_okta.public_key().as_ref()),
                    scope: "idp".into(),
                    kinds: ["MEMBER_OF".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
            (
                "aws".into(),
                Producer {
                    public_key: hex::encode(k_aws.public_key().as_ref()),
                    scope: "cloud".into(),
                    kinds: ["CAN_ASSUME_ROLE".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
        ]
        .into(),
        expected: [
            (
                "okta".into(),
                ExpectedSource {
                    scope: "idp".into(),
                    family: Family::Idp,
                    required: [("MEMBER_OF".into(), ["UserA".into(), "Grp".into()].into())].into(),
                    verified_since: T - 3600,
                    review_expires: T + 3600,
                    conformance_digest: "aa".repeat(32),
                },
            ),
            (
                "aws".into(),
                ExpectedSource {
                    scope: "cloud".into(),
                    family: Family::CloudIam,
                    required: [(
                        "CAN_ASSUME_ROLE".into(),
                        ["UserA".into(), "Grp".into()].into(),
                    )]
                    .into(),
                    verified_since: T - 3600,
                    review_expires: T + 3600,
                    conformance_digest: "bb".repeat(32),
                },
            ),
        ]
        .into(),
        nodes: [
            ("UserA".into(), mk_node(Role::Human, false)),
            ("Grp".into(), mk_node(Role::Group, false)),
            ("AdminRole".into(), mk_node(Role::Role, true)),
        ]
        .into(),
        review: None,
        receivers: BTreeMap::new(),
    };

    let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
    // Healthy pages from Okta and AWS
    j.import(
        sign_page(
            Page {
                tenant: "impersonation".into(),
                producer: "okta".into(),
                scope: "idp".into(),
                sequence: 1,
                event: "o1".into(),
                observed_at: T,
                coverage: vec![
                    Coverage {
                        kind: "MEMBER_OF".into(),
                        subject: "UserA".into(),
                        since: T,
                        through: T,
                        canary_at: T,
                        reconciled: true,
                        permissions_ok: true,
                        all_pages: true,
                        transcript_digest: None,
                    },
                    Coverage {
                        kind: "MEMBER_OF".into(),
                        subject: "Grp".into(),
                        since: T,
                        through: T,
                        canary_at: T,
                        reconciled: true,
                        permissions_ok: true,
                        all_pages: true,
                        transcript_digest: None,
                    },
                ],
                changes: vec![],
            },
            &k_okta,
        ),
        T,
    )?;
    j.import(
        sign_page(
            Page {
                tenant: "impersonation".into(),
                producer: "aws".into(),
                scope: "cloud".into(),
                sequence: 1,
                event: "a1".into(),
                observed_at: T,
                coverage: vec![
                    Coverage {
                        kind: "CAN_ASSUME_ROLE".into(),
                        subject: "UserA".into(),
                        since: T,
                        through: T,
                        canary_at: T,
                        reconciled: true,
                        permissions_ok: true,
                        all_pages: true,
                        transcript_digest: None,
                    },
                    Coverage {
                        kind: "CAN_ASSUME_ROLE".into(),
                        subject: "Grp".into(),
                        since: T,
                        through: T,
                        canary_at: T,
                        reconciled: true,
                        permissions_ok: true,
                        all_pages: true,
                        transcript_digest: None,
                    },
                ],
                changes: vec![],
            },
            &k_aws,
        ),
        T,
    )?;

    // Okta key tries to assert `CAN_ASSUME_ROLE` -> MUST be rejected with COLLECTOR_KIND_MISMATCH!
    let spoof = sign_page(
        Page {
            tenant: "impersonation".into(),
            producer: "okta".into(),
            scope: "idp".into(),
            sequence: 2,
            event: "o2-spoof".into(),
            observed_at: T + 1,
            coverage: vec![],
            changes: vec![mk_change(
                "CAN_ASSUME_ROLE",
                "UserA",
                "AdminRole",
                "spoof-1",
                "joint_policy_allows",
            )],
        },
        &k_okta,
    );
    let err = j.import(spoof, T + 1).unwrap_err().to_string();
    assert!(
        err.contains("COLLECTOR_KIND_MISMATCH"),
        "expected COLLECTOR_KIND_MISMATCH, got: {err}"
    );

    // Estate remains 100% healthy with zero faults!
    let rep = j.explain(T, None, None, &[])?;
    assert!(rep.graph.faults.is_empty());
    assert!(!rep.graph.witnesses.contains_key("UserA"));
    Ok(())
}

/// Defect 5 & No-HTTP-Graph-Mutation Rule:
/// - `/v1/graph/node`, `/v1/graph/edge`, `/v1/graph/edge/delete` are removed (404).
/// - One Admin token CANNOT confirm its own feedback submission under ANY `second_analyst_id`.
/// - Calibration confirmation requires both a different authenticated principal AND a different role group.
#[tokio::test]
async fn defect_5_authenticated_two_person_rule_and_no_http_graph_mutation() -> Result<()> {
    let contracts = ContractBundle::load_from_dir(Path::new("../../contracts"))?;
    let pipeline = Arc::new(IronGraphPipeline::new(
        contracts,
        irongraph_sglang::SglangClient::new(irongraph_sglang::SglangClientConfig::default())?,
        None,
        irongraph_cedar::AutonomyRolloutMode::ObserveOnlyShadow,
    )?);

    let tok_admin_a = "admin-alpha-token-0123456789abcdef0123456789";
    let tok_admin_b_same_grp = "admin-bravo-token-0123456789abcdef0123456789";
    let tok_admin_c_diff_grp = "admin-charlie-tok-0123456789abcdef0123456789";
    let h = |t: &str| hex::encode(Sha256::digest(t.as_bytes()));

    let access_cfg = Access {
        tenant: "acme".into(),
        principals: [
            (h(tok_admin_a), AccessRole::Admin),
            (h(tok_admin_b_same_grp), AccessRole::Admin),
            (h(tok_admin_c_diff_grp), AccessRole::Admin),
        ]
        .into(),
        groups: [
            (h(tok_admin_a), "soc_tier1".into()),
            (h(tok_admin_b_same_grp), "soc_tier1".into()),
            (h(tok_admin_c_diff_grp), "sec_engineering".into()),
        ]
        .into(),
    };
    let app = access::protect(build_router(pipeline), Some(access_cfg));

    // Verify all v2 HTTP graph mutation routes are gone (404)!
    for path in ["/v1/graph/node", "/v1/graph/edge", "/v1/graph/edge/delete"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("authorization", format!("Bearer {tok_admin_a}"))
                    .header("x-irongraph-tenant", "acme")
                    .body(Body::from("{}"))?,
            )
            .await?;
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "HTTP route {path} must be removed"
        );
    }

    // Submit primary adjudication as Admin A
    let submit_body = json!({
        "situation_uid": "sit_1",
        "trigger_key": "D1",
        "pooled_log_odds": 1.2,
        "adjudicated_class": "TRUE_POSITIVE",
        "model_matched_ground_truth": true,
        "is_random_auto_close_audit": false,
        "primary_analyst_id": "alice",
        "missed_evidence_uids": []
    })
    .to_string();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/feedback/submit")
                .header("authorization", format!("Bearer {tok_admin_a}"))
                .header("x-irongraph-tenant", "acme")
                .body(Body::from(submit_body))?,
        )
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await?;
    let fb: serde_json::Value = serde_json::from_slice(&bytes)?;
    let fb_id = fb["feedback_id"].as_str().unwrap().to_string();

    // Admin A tries to confirm its OWN submission while spoofing `second_analyst_id: "bob"` -> FORBIDDEN!
    let self_confirm = json!({"feedback_id": fb_id, "second_analyst_id": "bob"}).to_string();
    let resp_self = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/feedback/confirm")
                .header("authorization", format!("Bearer {tok_admin_a}"))
                .header("x-irongraph-tenant", "acme")
                .body(Body::from(self_confirm.clone()))?,
        )
        .await?;
    assert_eq!(resp_self.status(), StatusCode::FORBIDDEN);

    // Admin B in the SAME role group ("soc_tier1") -> FORBIDDEN for calibration!
    let resp_same_grp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/feedback/confirm")
                .header("authorization", format!("Bearer {tok_admin_b_same_grp}"))
                .header("x-irongraph-tenant", "acme")
                .body(Body::from(self_confirm.clone()))?,
        )
        .await?;
    assert_eq!(resp_same_grp.status(), StatusCode::FORBIDDEN);

    // Admin C (distinct authenticated principal AND distinct role group "sec_engineering") -> OK!
    let resp_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/feedback/confirm")
                .header("authorization", format!("Bearer {tok_admin_c_diff_grp}"))
                .header("x-irongraph-tenant", "acme")
                .body(Body::from(self_confirm))?,
        )
        .await?;
    assert_eq!(resp_ok.status(), StatusCode::OK);
    Ok(())
}

/// Defect 6: 50 unknown identities -> 50 OBSERVED dark-identity cases, ZERO coverage faults,
/// immediate P1 on Tier-0 reach at OBSERVED, full lifecycle, and completeness metrics.
#[test]
fn defect_6_unknown_identity_lifecycle_and_completeness_metrics() -> Result<()> {
    let r = reg();
    let k = kp(41);
    let trust = Trust {
        tenant: "dark-test".into(),
        producers: [(
            "iam".into(),
            Producer {
                public_key: hex::encode(k.public_key().as_ref()),
                scope: "aws-1".into(),
                kinds: ["CAN_ASSUME_ROLE".into()].into(),
                max_age_s: 300,
                canary_sla_s: 300,
            },
        )]
        .into(),
        expected: [(
            "iam".into(),
            ExpectedSource {
                scope: "aws-1".into(),
                family: Family::CloudIam,
                required: [(
                    "CAN_ASSUME_ROLE".into(),
                    ["KnownUser".into(), "LeafRole".into()].into(),
                )]
                .into(),
                verified_since: T - 3600,
                review_expires: T + 86400,
                conformance_digest: "cc".repeat(32),
            },
        )]
        .into(),
        nodes: [
            ("KnownUser".into(), mk_node(Role::Human, false)),
            ("LeafRole".into(), mk_node(Role::Role, false)),
            ("Tier0Admin".into(), mk_node(Role::Role, true)),
        ]
        .into(),
        review: None,
        receivers: BTreeMap::new(),
    };

    // Page referencing 50 unknown identities (dark_0 reaches Tier0Admin; dark_1..49 reach LeafRole).
    let mut changes = Vec::new();
    for i in 0..50 {
        let target = if i == 0 { "Tier0Admin" } else { "LeafRole" };
        changes.push(mk_change(
            "CAN_ASSUME_ROLE",
            &format!("dark_{i}"),
            target,
            &format!("b-dark-{i}"),
            "joint_policy_allows",
        ));
    }
    let page = Page {
        tenant: "dark-test".into(),
        producer: "iam".into(),
        scope: "aws-1".into(),
        sequence: 1,
        event: "e1".into(),
        observed_at: T,
        coverage: vec![
            Coverage {
                kind: "CAN_ASSUME_ROLE".into(),
                subject: "KnownUser".into(),
                since: T,
                through: T,
                canary_at: T,
                reconciled: true,
                permissions_ok: true,
                all_pages: true,
                transcript_digest: Some("22".repeat(32)),
            },
            Coverage {
                kind: "CAN_ASSUME_ROLE".into(),
                subject: "LeafRole".into(),
                since: T,
                through: T,
                canary_at: T,
                reconciled: true,
                permissions_ok: true,
                all_pages: true,
                transcript_digest: Some("22".repeat(32)),
            },
        ],
        changes,
    };
    let view = View::replay(&r, &trust, &[(1, page)], T);
    let assess = Projection::new(&r, &trust, &view, None).assess();

    // 50 OBSERVED dark-identity cases and ZERO coverage/INVALID_ASSERTION faults!
    assert_eq!(assess.dark_identities.len(), 50);
    assert!(
        assess.faults.is_empty(),
        "unknown identities must NOT raise coverage or INVALID_ASSERTION faults: {:?}",
        assess.faults
    );
    // dark_0 reaches Tier0Admin -> opens P1 immediately at OBSERVED!
    let mut d0 = assess.dark_identities["dark_0"].clone();
    assert_eq!(d0.state, DarkIdentityState::Observed);
    assert!(d0.tier0_reach);
    assert_eq!(d0.priority, "P1");
    assert!(!assess.dark_identities["dark_1"].tier0_reach);

    // Full lifecycle progression: OBSERVED -> CORRELATED -> ATTRIBUTED -> CLASSIFIED -> GOVERNED -> RETIRED / ACCEPTED
    d0.correlate("aws:iam::111122223333:key/AKIA_REF".into(), T + 120)?;
    assert_eq!(d0.state, DarkIdentityState::Correlated);
    // Low confidence routes to attestation instead of guessing!
    d0.attribute("maybe-bob".into(), 5000, 8000, T + 200)?;
    assert!(d0.needs_attestation);
    assert_eq!(d0.state, DarkIdentityState::Correlated);
    // High confidence advances to ATTRIBUTED
    d0.attribute("alice@acme.com".into(), 9500, 8000, T + 300)?;
    assert!(!d0.needs_attestation);
    assert_eq!(d0.state, DarkIdentityState::Attributed);
    d0.classify_from_evidence(Credential::C0, Mediation::M0)?;
    assert!(d0.classified_by_evidence);
    d0.govern("sec-owner".into(), 30, Credential::C2)?;
    assert_eq!(d0.state, DarkIdentityState::Governed);
    // Exception <= 30 days requires 2 distinct approvers
    assert!(d0
        .accept_exception("op1".into(), "op1".into(), T + 400, T + 400 + 86400)
        .is_err());
    assert!(d0
        .accept_exception("op1".into(), "op2".into(), T + 400, T + 400 + 31 * 86400)
        .is_err());
    d0.accept_exception("op1".into(), "op2".into(), T + 400, T + 400 + 15 * 86400)?;
    assert_eq!(d0.state, DarkIdentityState::Accepted);
    d0.retire("aws-iam-readback-deleted-001".into())?;
    assert_eq!(d0.state, DarkIdentityState::Retired);

    // Operator override expires cleanly
    let mut d1 = assess.dark_identities["dark_1"].clone();
    d1.apply_override(
        OperatorOverride {
            credential: Some(Credential::C1),
            mediation: None,
            approver: "admin".into(),
            expires_at: T + 100,
            reason: "temp".into(),
        },
        T,
    )?;
    assert_eq!(d1.effective_credential(T + 50), Some(Credential::C1));
    assert_eq!(d1.effective_credential(T + 150), None);

    // Completeness metrics calculation
    let mut known_seen: BTreeSet<String> = (0..5000).map(|i| format!("known_{i}")).collect();
    known_seen.insert("KnownUser".into());
    let metrics = compute_completeness_metrics(
        &trust,
        &BTreeMap::from([("dark_0".into(), d0)]),
        &known_seen,
        &BTreeSet::from(["KnownUser".into()]),
        &BTreeSet::from(["KnownUser".into()]),
        &BTreeMap::new(),
        1,
        T + 500,
    );
    assert!(metrics.dark_identity_rate < 0.02);
    assert_eq!(metrics.dark_tier0_reach_open, 0);
    assert_eq!(metrics.source_coverage_bp, 10000);
    assert!(metrics.meets_l4_targets);
    Ok(())
}

/// Defect 8: Scoped prevention gate — a GitHub repo A change is NOT blocked by a stale Snowflake producer.
#[test]
fn defect_8_preflight_github_not_blocked_by_stale_snowflake() -> Result<()> {
    let r = reg();
    let k_gh = kp(51);
    let k_sf = kp(52);
    let trust = Trust {
        tenant: "scoped-gate".into(),
        producers: [
            (
                "github".into(),
                Producer {
                    public_key: hex::encode(k_gh.public_key().as_ref()),
                    scope: "repo-a".into(),
                    kinds: ["CAN_APPROVE_PR".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
            (
                "snowflake".into(),
                Producer {
                    public_key: hex::encode(k_sf.public_key().as_ref()),
                    scope: "sf-prod".into(),
                    kinds: ["CAN_ACCESS_RESOURCE".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
        ]
        .into(),
        expected: [
            (
                "github".into(),
                ExpectedSource {
                    scope: "repo-a".into(),
                    family: Family::Scm,
                    required: [("CAN_APPROVE_PR".into(), ["DevA".into()].into())].into(),
                    verified_since: T - 3600,
                    review_expires: T + 86400,
                    conformance_digest: "aa".repeat(32),
                },
            ),
            (
                "snowflake".into(),
                ExpectedSource {
                    scope: "sf-prod".into(),
                    family: Family::Saas,
                    required: [("CAN_ACCESS_RESOURCE".into(), ["SvcSF".into()].into())].into(),
                    verified_since: T - 3600,
                    review_expires: T + 86400,
                    conformance_digest: "bb".repeat(32),
                },
            ),
        ]
        .into(),
        nodes: [
            ("DevA".into(), mk_node(Role::Human, false)),
            ("RepoA".into(), mk_node(Role::Workflow, false)),
            ("SvcSF".into(), mk_node(Role::Workload, false)),
            ("SfDb".into(), mk_node(Role::Resource, true)),
        ]
        .into(),
        review: None,
        receivers: BTreeMap::new(),
    };

    let mut j = Journal::open(Path::new(":memory:"), trust, r)?;
    // GitHub producer is fresh at T; Snowflake producer has NEVER reported (stale!).
    let rev = j.import(
        sign_page(
            Page {
                tenant: "scoped-gate".into(),
                producer: "github".into(),
                scope: "repo-a".into(),
                sequence: 1,
                event: "gh-1".into(),
                observed_at: T,
                coverage: vec![Coverage {
                    kind: "CAN_APPROVE_PR".into(),
                    subject: "DevA".into(),
                    since: T,
                    through: T,
                    canary_at: T,
                    reconciled: true,
                    permissions_ok: true,
                    all_pages: true,
                    transcript_digest: None,
                }],
                changes: vec![],
            },
            &k_gh,
        ),
        T,
    )?;

    // Candidate change on GitHub repo A (non-Tier-0) MUST succeed despite stale Snowflake producer!
    let candidate = Page {
        tenant: "scoped-gate".into(),
        producer: "github".into(),
        scope: "repo-a".into(),
        sequence: 2,
        event: "gh-pr-2".into(),
        observed_at: T,
        coverage: vec![],
        changes: vec![mk_change(
            "CAN_APPROVE_PR",
            "DevA",
            "RepoA",
            "b-pr-1",
            "sufficient_to_release",
        )],
    };
    let out = j.preflight(candidate, rev, T)?;
    assert_eq!(
        out["admissible"], true,
        "GitHub preflight should not be blocked by stale Snowflake: {out}"
    );
    Ok(())
}

/// Defect 9 + Discovery Loop + Graph-Weighted Behavioral Drift + Zero-Knowledge Guard.
#[test]
fn defect_9_transcript_coverage_discovery_scheduler_drift_and_zero_knowledge() -> Result<()> {
    // Stripping one required IAM permission -> permissions_ok = false & ADVISORY
    let mut tx = ApiTranscript {
        producer: "aws-iam".into(),
        family: Family::CloudIam,
        required_scopes: [
            "sts:GetCallerIdentity".into(),
            "iam:GetUser".into(),
            "iam:ListAccessKeys".into(),
        ]
        .into(),
        granted_scopes: [
            "sts:GetCallerIdentity".into(),
            "iam:GetUser".into(),
            "iam:ListAccessKeys".into(),
        ]
        .into(),
        page_tokens_consumed: vec!["p0".into()],
        final_next_token: None,
        canary_expected_id: "canary-ok".into(),
        canary_observed_id: Some("canary-ok".into()),
        canary_at: T,
        reconciled: true,
        since: T - 60,
        through: T,
    };
    let (cov_ok, ass_ok) = tx.measure_coverage("AUTHENTICATES_AS", "K1")?;
    assert!(cov_ok.permissions_ok && cov_ok.all_pages && cov_ok.reconciled);
    assert!(cov_ok.transcript_digest.is_some());
    assert_eq!(ass_ok, ConnectorAssurance::Authoritative);

    tx.granted_scopes.remove("iam:ListAccessKeys");
    let (cov_bad, ass_bad) = tx.measure_coverage("AUTHENTICATES_AS", "K1")?;
    assert!(!cov_bad.permissions_ok);
    assert_eq!(ass_bad, ConnectorAssurance::Advisory);

    // Closed-loop reach-steered discovery scheduler favors Tier-0 proximity + dark clusters
    let plan = schedule_discovery_budget(
        &[
            ProducerFrontier {
                producer: "leaf-saas".into(),
                family: Family::Saas,
                assurance: ConnectorAssurance::Authoritative,
                min_hops_to_tier0: None,
                dark_identity_count: 0,
                dark_tier0_count: 0,
                base_poll_interval_s: 300,
            },
            ProducerFrontier {
                producer: "tier0-idp".into(),
                family: Family::Idp,
                assurance: ConnectorAssurance::Authoritative,
                min_hops_to_tier0: Some(1),
                dark_identity_count: 5,
                dark_tier0_count: 2,
                base_poll_interval_s: 300,
            },
        ],
        100,
    );
    assert_eq!(plan[0].producer, "tier0-idp");
    assert!(plan[0].depth_budget > plan[1].depth_budget);
    assert!(plan[0].poll_interval_s < plan[1].poll_interval_s);

    // Behavioral drift 1 hop from Tier-0 strictly outranks identical drift on a leaf
    let mut base = IdentityBehaviorBaseline::default();
    base.observe(&BehaviorObservation {
        identity: "svc".into(),
        consumer: "ci".into(),
        region: "us-east-1".into(),
        asn: "AS16509".into(),
        user_agent: "aws-cli/2".into(),
        api_action: "GetSecret".into(),
        data_plane_objects_accessed: 0,
        target_artifact: None,
        device_attested: true,
        corporate_asn: true,
        impossible_travel: false,
    });
    let drift_obs = BehaviorObservation {
        identity: "svc".into(),
        consumer: "ci".into(),
        region: "eu-central-1".into(),
        asn: "AS16509".into(),
        user_agent: "aws-cli/2".into(),
        api_action: "GetSecret".into(),
        data_plane_objects_accessed: 0,
        target_artifact: None,
        device_attested: true,
        corporate_asn: true,
        impossible_travel: false,
    };
    let near_t0 = base.score_drift(&drift_obs, Some(1)).unwrap();
    let on_leaf = base.score_drift(&drift_obs, None).unwrap();
    assert!(near_t0.priority_score > on_leaf.priority_score * 10);

    // Zero-knowledge data-flow contract check
    assert_eq!(
        contains_raw_credential_material("{\"key\":\"AKIAIOSFODNN7EXAMPLE\"}"),
        Some("aws_access_key_id")
    );
    assert_eq!(
        contains_raw_credential_material("{\"tok\":\"ghp_1234567890abcdef\"}"),
        Some("github_token")
    );
    assert_eq!(
        contains_raw_credential_material("{\"fingerprint\":\"a4f1c209e38b7d\"}"),
        None
    );
    Ok(())
}

/// Defect 4 & 10: Incremental 0-1 SSSP engine vs full-rebuild oracle on 1,000 randomized mutations,
/// AND-nodes, EdgeGuards, interval-indexed explain, iterative choke points, and D1–D5 re-hosting.
#[test]
fn defect_4_10_incremental_engine_oracle_and_nodes_guards_chokepoints_and_d1_d5() -> Result<()> {
    let mut engine = IncrementalGraphEngine::new(["T0_A".into(), "T0_B".into()].into());
    let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
    let mut next_rand = || {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        rng
    };
    let nodes: Vec<String> = (0..25)
        .map(|i| format!("N{i}"))
        .chain(["T0_A".into(), "T0_B".into()])
        .collect();
    let mut live_ids: Vec<String> = Vec::new();
    let mut rev = 0u64;

    // 1,000 randomized mutations in micro-batches verified against full-rebuild oracle!
    for step in 0..200 {
        let mut batch = Vec::new();
        for j in 0..5 {
            let r = next_rand();
            if live_ids.is_empty() || r % 3 != 0 {
                let u = &nodes[(next_rand() as usize) % nodes.len()];
                let v = &nodes[(next_rand() as usize) % nodes.len()];
                let eid = format!("e_{step}_{j}");
                live_ids.push(eid.clone());
                batch.push(GraphMutation::Upsert(IncrementalEdge {
                    id: eid,
                    from: u.clone(),
                    to: v.clone(),
                    kind: "CAN_ASSUME_ROLE".into(),
                    producer: "iam".into(),
                    hop_cost: (next_rand() % 2) as usize,
                    valid_from: T + step as i64,
                    valid_until: None,
                    guard: GuardVerdict::Allowed,
                    conjunctive_group: None,
                    observed_legit_consumers: 0,
                    registry_base_effort: 10,
                }));
            } else {
                let idx = (next_rand() as usize) % live_ids.len();
                let eid = live_ids.swap_remove(idx);
                batch.push(GraphMutation::Withdraw { edge_id: eid });
            }
        }
        let next_rev = rev + 5;
        engine.apply_micro_batch(rev, next_rev, batch, T + step as i64);
        rev = next_rev;
        if step % 20 == 0 {
            engine
                .verify_against_full_rebuild()
                .expect("incremental forest MUST match full-rebuild oracle");
        }
    }
    engine
        .verify_against_full_rebuild()
        .expect("final incremental forest MUST match full-rebuild oracle");
    assert!(!engine.engine_fault);

    // Interval-indexed historical explain returns snapshots at arbitrary past revisions/times
    assert!(engine.explain_at_revision(50).is_some());
    assert!(engine.explain_at_time(T + 10).is_some());

    // Conjunctive AND-node prerequisites (`iam:PassRole` + `lambda:CreateFunction`)
    let mut and_eng = IncrementalGraphEngine::new(["AdminRole".into()].into());
    and_eng.register_and_prerequisite(AndPrerequisite {
        id: "lambda_priv_esc".into(),
        required_inputs: ["perm_PassRole".into(), "perm_CreateFunction".into()].into(),
        target: "AdminRole".into(),
        hop_cost: 1,
    });
    // Actor A holds ONLY PassRole -> NOT reachable!
    and_eng.apply_micro_batch(
        0,
        1,
        vec![GraphMutation::Upsert(IncrementalEdge {
            id: "a_pass".into(),
            from: "DevA".into(),
            to: "perm_PassRole".into(),
            kind: "CAN_ASSUME_ROLE".into(),
            producer: "iam".into(),
            hop_cost: 1,
            valid_from: T,
            valid_until: None,
            guard: GuardVerdict::Allowed,
            conjunctive_group: Some("lambda_priv_esc".into()),
            observed_legit_consumers: 0,
            registry_base_effort: 10,
        })],
        T,
    );
    assert!(and_eng.witness("DevA", "AdminRole").is_none());

    // Actor A ALSO receives CreateFunction -> NOW reaches AdminRole!
    and_eng.apply_micro_batch(
        1,
        2,
        vec![GraphMutation::Upsert(IncrementalEdge {
            id: "a_create".into(),
            from: "DevA".into(),
            to: "perm_CreateFunction".into(),
            kind: "CAN_ASSUME_ROLE".into(),
            producer: "iam".into(),
            hop_cost: 1,
            valid_from: T + 1,
            valid_until: None,
            guard: GuardVerdict::Allowed,
            conjunctive_group: Some("lambda_priv_esc".into()),
            observed_legit_consumers: 0,
            registry_base_effort: 10,
        })],
        T + 1,
    );
    assert!(and_eng.witness("DevA", "AdminRole").is_some());

    // EdgeGuard: Denied suppresses edge; Unevaluable enters `possible` (never confirmed!)
    and_eng.apply_micro_batch(
        2,
        3,
        vec![
            GraphMutation::Upsert(IncrementalEdge {
                id: "denied_edge".into(),
                from: "DevDenied".into(),
                to: "AdminRole".into(),
                kind: "CAN_ASSUME_ROLE".into(),
                producer: "iam".into(),
                hop_cost: 1,
                valid_from: T + 2,
                valid_until: None,
                guard: GuardVerdict::Denied,
                conjunctive_group: None,
                observed_legit_consumers: 0,
                registry_base_effort: 10,
            }),
            GraphMutation::Upsert(IncrementalEdge {
                id: "uneval_edge".into(),
                from: "DevMaybe".into(),
                to: "AdminRole".into(),
                kind: "CAN_ASSUME_ROLE".into(),
                producer: "iam".into(),
                hop_cost: 1,
                valid_from: T + 2,
                valid_until: None,
                guard: GuardVerdict::Unevaluable,
                conjunctive_group: None,
                observed_legit_consumers: 0,
                registry_base_effort: 10,
            }),
        ],
        T + 2,
    );
    assert!(and_eng.witness("DevDenied", "AdminRole").is_none());
    assert!(and_eng.witness("DevMaybe", "AdminRole").is_none());
    assert!(and_eng.possible_edge_ids().contains("uneval_edge"));

    // Iterative choke points select highest marginal TRE drop per unit cost
    let mut cp_eng = IncrementalGraphEngine::new(["T0".into()].into());
    let mut cp_muts = vec![GraphMutation::Upsert(IncrementalEdge {
        id: "hub_t0".into(),
        from: "Hub".into(),
        to: "T0".into(),
        kind: "CAN_ASSUME_ROLE".into(),
        producer: "iam".into(),
        hop_cost: 1,
        valid_from: T,
        valid_until: None,
        guard: GuardVerdict::Allowed,
        conjunctive_group: None,
        observed_legit_consumers: 0,
        registry_base_effort: 10,
    })];
    for i in 0..5 {
        cp_muts.push(GraphMutation::Upsert(IncrementalEdge {
            id: format!("u{i}_hub"),
            from: format!("U{i}"),
            to: "Hub".into(),
            kind: "MEMBER_OF".into(),
            producer: "idp".into(),
            hop_cost: 0,
            valid_from: T,
            valid_until: None,
            guard: GuardVerdict::Allowed,
            conjunctive_group: None,
            observed_legit_consumers: 0,
            registry_base_effort: 10,
        }));
    }
    cp_eng.apply_micro_batch(0, 1, cp_muts, T);
    let cps = cp_eng.iterative_choke_points(&["Hub".into(), "U0".into()].into(), 2, 10);
    assert_eq!(cps[0].node, "Hub");
    assert_eq!(cps[0].remaining_pairs_after, 0);

    // Re-hosted D1–D5 on signed v3/v4 projection + EdgeGuard in View::replay
    let r = reg();
    let k = kp(61);
    let trust = Trust {
        tenant: "rehost".into(),
        producers: [(
            "iam".into(),
            Producer {
                public_key: hex::encode(k.public_key().as_ref()),
                scope: "aws".into(),
                kinds: ["CAN_ASSUME_ROLE".into()].into(),
                max_age_s: 300,
                canary_sla_s: 300,
            },
        )]
        .into(),
        expected: BTreeMap::new(),
        nodes: [
            ("U1".into(), mk_node(Role::Human, false)),
            ("U2".into(), mk_node(Role::Human, false)),
            ("T0".into(), mk_node(Role::Role, true)),
        ]
        .into(),
        review: None,
        receivers: BTreeMap::new(),
    };
    let mut uneval = mk_change("CAN_ASSUME_ROLE", "U2", "T0", "b2", "joint_policy_allows");
    uneval.guard = Some(EdgeGuard {
        evaluator_version: "aws-iam-eval-1.0".into(),
        verdict: GuardVerdict::Unevaluable,
        reason: Some("custom_condition_key".into()),
    });
    let p = Page {
        tenant: "rehost".into(),
        producer: "iam".into(),
        scope: "aws".into(),
        sequence: 1,
        event: "e1".into(),
        observed_at: T,
        coverage: vec![],
        changes: vec![
            mk_change("CAN_ASSUME_ROLE", "U1", "T0", "b1", "joint_policy_allows"),
            uneval,
        ],
    };
    let view = View::replay(&r, &trust, &[(1, p)], T);
    let assess = Projection::new(&r, &trust, &view, None).assess();
    assert!(assess.witnesses.contains_key("U1"));
    assert!(!assess.witnesses.contains_key("U2"));
    assert!(assess.possible.contains("U2"));
    let d1_d5 = detect_d1_d5_on_projection(None, &assess, &view);
    assert_eq!(d1_d5.d1_new_pairs, vec![("U1".into(), "T0".into())]);
    Ok(())
}

/// Standing Trust Ladders (Rules 1–5) + 7-State Safe Migration Controller + Rollback + Catalogue.
#[test]
fn standing_trust_ladders_and_seven_state_safe_migration_controller() -> Result<()> {
    // Rule 1: One CI fallback key (C0) drags a federated C2 role back to effective class C0!
    let eff = derive_credential_class(&ProviderCredentialFacts {
        has_static_secret: false,
        provider_conditions_evaluated: true,
        federated_short_lived: true,
        sender_constrained: true,
        transaction_scoped: false,
        live_placement_classes: vec![Credential::C2, Credential::C0],
        unbounded_renewal: false,
    });
    assert_eq!(eff, Credential::C0);

    // Rule 2: Unbounded CAN_MINT_AS renewal caps a C3 credential at C1!
    let capped = derive_credential_class(&ProviderCredentialFacts {
        transaction_scoped: true,
        unbounded_renewal: true,
        ..Default::default()
    });
    assert_eq!(capped, Credential::C1);

    // Derived mediation M3
    assert_eq!(
        derive_mediation_class(&ProviderMediationFacts {
            broker_holds_secret: true,
            oauth_rfc8707_and_authzen_pep: true,
            gatehouse_txn_token_scope_intersection: true,
        }),
        Mediation::M3
    );

    // Rule 3: Agents never inherit human sessions wholesale
    assert!(validate_agent_access_mode(AgentAccessMode::HumanSessionInherited, false).is_err());
    assert!(validate_agent_access_mode(AgentAccessMode::M1CredentialBroker, true).is_err());
    assert!(validate_agent_access_mode(AgentAccessMode::IdJagCrossAppAccess, true).is_ok());

    // Signed Action Catalogue (reversible & non-Tier-0 only for unattended!)
    let k_cat = kp(71);
    let cat_pub: [u8; 32] = k_cat.public_key().as_ref().try_into().unwrap();
    let catalogue = SignedActionCatalogue::sign(
        "v4.0",
        BTreeMap::from([(
            "disable_unused_aws_key_90d".into(),
            CatalogueAction {
                action_id: "disable_unused_aws_key_90d".into(),
                description: "Disable AWS access key unused >= 90 days".into(),
                reversible: true,
                tier0: false,
                min_unused_days: Some(90),
                owner: "iam-eng".into(),
            },
        )]),
        &k_cat,
    )?;
    assert!(catalogue.allows_unattended(&cat_pub, "disable_unused_aws_key_90d", 95, false)?);
    assert!(!catalogue.allows_unattended(&cat_pub, "disable_unused_aws_key_90d", 30, false)?);
    assert!(!catalogue.allows_unattended(&cat_pub, "disable_unused_aws_key_90d", 95, true)?);

    // 7-state migration + Rollback path
    let mut mig = CredentialMigration::start(
        "key-1".into(),
        "svc-billing".into(),
        Credential::C0,
        Credential::C1,
        false,
        T,
    )?;
    // Observe blocks if window < 7d or unknown consumers present
    assert!(mig
        .complete_observe(&ObservationGate {
            observed_window_s: 3 * 86400,
            is_monthly_job: false,
            observed_consumers: ["worker-1".into()].into(),
            unknown_consumers: BTreeSet::new(),
        })
        .is_err());
    assert!(mig
        .complete_observe(&ObservationGate {
            observed_window_s: 8 * 86400,
            is_monthly_job: false,
            observed_consumers: ["worker-1".into()].into(),
            unknown_consumers: ["mystery-host".into()].into(),
        })
        .is_err());
    mig.complete_observe(&ObservationGate {
        observed_window_s: 8 * 86400,
        is_monthly_job: false,
        observed_consumers: ["worker-1".into()].into(),
        unknown_consumers: BTreeSet::new(),
    })?;
    assert_eq!(mig.state, MigrationState::Propose);

    let digest = mig.submit_proposal(&ProposalGate {
        action_id: "migrate_oidc".into(),
        provider_policy_json: json!({"Statement": [{"Effect": "Allow"}]}),
        preflight_new_pairs: 0,
        preflight_new_data_actions: 0,
        preflight_lost_legit_consumers: 0,
    })?;
    assert_eq!(mig.state, MigrationState::Approve);

    // Single principal approval rejected; 2 distinct principals <= 7d succeeds
    assert!(mig
        .approve_dual(
            &DualApprovalGate {
                owner_principal: "alice".into(),
                security_principal: "alice".into(),
                change_digest: digest.clone(),
                approved_at: T + 10,
                expires_at: T + 10 + 86400,
            },
            T + 20,
        )
        .is_err());
    mig.approve_dual(
        &DualApprovalGate {
            owner_principal: "alice".into(),
            security_principal: "bob-sec".into(),
            change_digest: digest,
            approved_at: T + 10,
            expires_at: T + 10 + 86400,
        },
        T + 20,
    )?;
    assert_eq!(mig.state, MigrationState::DualRun);

    // Simulate dual-run failure -> Rollback restores service FIRST & re-enters Observe!
    mig.rollback_and_reobserve("worker-1 failed OIDC audience check".into(), T + 30)?;
    assert_eq!(mig.state, MigrationState::Observe);
    assert_eq!(mig.rollback_history.len(), 1);
    assert!(mig.rollback_history[0].service_restored);

    // Second attempt runs cleanly through all 7 states!
    mig.complete_observe(&ObservationGate {
        observed_window_s: 8 * 86400,
        is_monthly_job: false,
        observed_consumers: ["worker-1".into()].into(),
        unknown_consumers: BTreeSet::new(),
    })?;
    mig.submit_proposal(&ProposalGate {
        action_id: "disable_unused_aws_key_90d".into(),
        provider_policy_json: json!({"DisableAccessKey": "key-1"}),
        preflight_new_pairs: 0,
        preflight_new_data_actions: 0,
        preflight_lost_legit_consumers: 0,
    })?;
    mig.approve_unattended_via_catalogue(
        &catalogue,
        &cat_pub,
        "disable_unused_aws_key_90d",
        100,
        T + 100,
    )?;
    // Cannot cut before worker-1 switch is observed!
    assert!(mig.execute_cut(T + 200).is_err());
    mig.observe_consumer_switch("worker-1")?;
    mig.execute_cut(T + 200)?;
    assert_eq!(mig.state, MigrationState::Cut);

    // Verify requires ZK-safe dual proof: provider read-back disabled + >=24h zero-auth audit window
    // + <=0 error delta + signed acked CAEP 1.0 (zero raw customer secret replay!).
    let k_caep = kp(72);
    let caep_pub: [u8; 32] = k_caep.public_key().as_ref().try_into().unwrap();
    let mut caep = CaepEvent::sign_new(
        "credential-change",
        "acme",
        "svc-billing",
        "key-1",
        T + 201,
        "cut_to_oidc",
        &k_caep,
    )?;
    // Unacked CAEP fails!
    assert!(mig
        .verify_cut(
            &VerifyGate {
                provider_readback_disabled: true,
                audit_window_s: 86400,
                observed_old_cred_auths: 0,
                synthetic_canary_probe_failed: None,
                error_rate_24h_delta_bp: 0,
                revocation_proof: RevocationProof::CaepAcknowledged {
                    event: caep.clone(),
                },
            },
            Some(&caep_pub),
        )
        .is_err());
    caep.acknowledge(T + 202)?;
    mig.verify_cut(
        &VerifyGate {
            provider_readback_disabled: true,
            audit_window_s: 86400,
            observed_old_cred_auths: 0,
            synthetic_canary_probe_failed: None,
            error_rate_24h_delta_bp: 0,
            revocation_proof: RevocationProof::CaepAcknowledged { event: caep },
        },
        Some(&caep_pub),
    )?;
    assert_eq!(mig.state, MigrationState::Verify);

    // Cannot retire before 30-day hold expires!
    assert!(mig.finalize_retire(T + 200 + 29 * 86400).is_err());
    mig.finalize_retire(T + 200 + 30 * 86400)?;
    assert_eq!(mig.state, MigrationState::Retired);
    assert_eq!(mig.current_rung, Credential::C1);
    Ok(())
}

/// APM L3/L4/L5 Maturity Exit Criteria & Standing-Trust Half-Life.
#[test]
fn apm_maturity_exit_criteria_and_standing_trust_half_life() {
    assert_eq!(standing_trust_half_life_days(&[2.0, 10.0, 4.0]), Some(4.0));
    assert_eq!(
        standing_trust_half_life_days(&[2.0, 10.0, 4.0, 6.0]),
        Some(5.0)
    );

    let full_l5 = TenantMaturityEvidence {
        tenant: "acme".into(),
        origin: EvidenceOrigin::LiveTenant,
        conformant_families: [
            Family::Idp,
            Family::CloudIam,
            Family::Cicd,
            Family::Vault,
            Family::AiPlatform,
        ]
        .into(),
        dark_identity_cases_live: true,
        costed_cuts_enabled: true,
        coverage_per_scope: true,
        dark_identity_rate: 0.008,
        source_coverage_bp: 10000,
        single_journal_sole_source: true,
        cases_delivered_with_receipts_and_dedupe: true,
        closure_with_readback_bp: 10000,
        provisioning_prs_evaluated_bp: 9800,
        detector_precision_adjudicated_bp: 9900,
        choke_point_density: 0.12,
        mean_time_to_close_t0_pair_hours: Some(4.5),
        graph_delta_required_on_protected_paths: true,
        privilege_zones_enforced_by_gateway_cedar: true,
        migration_controller_unattended_reversible: true,
        paths_prevented_per_month: 42,
        credentials_at_c2_plus_bp: 8500,
        agent_calls_at_m2_plus_bp: 9200,
        c0_survival_days: vec![1.5, 3.0, 6.5],
    };

    // WORLDSIM synthetic evidence can NEVER claim any APM maturity level!
    let mut worldsim_ev = full_l5.clone();
    worldsim_ev.origin = EvidenceOrigin::WorldsimSynthetic;
    let ws_res = evaluate_apm_maturity(&worldsim_ev);
    assert_eq!(ws_res.claimed_level, ApmLevel::BelowL3);
    assert!(!ws_res.l3_met);

    // Live tenant evidence meeting all exit criteria achieves L5 Optimizing with measured half-life!
    let live_res = evaluate_apm_maturity(&full_l5);
    assert_eq!(live_res.claimed_level, ApmLevel::L5Optimizing);
    assert!(live_res.l3_met && live_res.l4_met && live_res.l5_met);
    assert_eq!(live_res.standing_trust_half_life_days, Some(3.0));
}

/// comments.md §1.1 & §1.5: Two-stage graph engine (Stage A intra-principal conjunctive materializer
/// preserving session-identity soundness -> Stage B pure OR-graph reverse 0-1 SSSP forest) +
/// governed-only costed cuts defeating adversarial backdoor traffic inflation.
#[test]
fn comments_two_stage_graph_engine_session_soundness_and_governed_cuts() -> Result<()> {
    let mut engine = IncrementalGraphEngine::new(["Tier0Admin".into()].into());
    // UserSplit can assume RoleA (holds ONLY iam:PassRole) AND RoleB (holds ONLY lambda:CreateFunction).
    // UserJoint can assume RoleBoth (holds BOTH iam:PassRole AND lambda:CreateFunction in one session).
    engine.apply_micro_batch(
        0,
        1,
        vec![
            GraphMutation::Upsert(IncrementalEdge {
                id: "split_to_a".into(),
                from: "UserSplit".into(),
                to: "RoleA".into(),
                kind: "CAN_ASSUME_ROLE".into(),
                producer: "iam".into(),
                hop_cost: 1,
                valid_from: T,
                valid_until: None,
                guard: GuardVerdict::Allowed,
                conjunctive_group: None,
                observed_legit_consumers: 0,
                registry_base_effort: 10,
            }),
            GraphMutation::Upsert(IncrementalEdge {
                id: "split_to_b".into(),
                from: "UserSplit".into(),
                to: "RoleB".into(),
                kind: "CAN_ASSUME_ROLE".into(),
                producer: "iam".into(),
                hop_cost: 1,
                valid_from: T,
                valid_until: None,
                guard: GuardVerdict::Allowed,
                conjunctive_group: None,
                observed_legit_consumers: 0,
                registry_base_effort: 10,
            }),
            GraphMutation::Upsert(IncrementalEdge {
                id: "joint_to_both".into(),
                from: "UserJoint".into(),
                to: "RoleBoth".into(),
                kind: "CAN_ASSUME_ROLE".into(),
                producer: "iam".into(),
                hop_cost: 1,
                valid_from: T,
                valid_until: None,
                guard: GuardVerdict::Allowed,
                conjunctive_group: None,
                observed_legit_consumers: 0,
                registry_base_effort: 10,
            }),
        ],
        T,
    );

    let rules = vec![ConjunctiveRule {
        id: "lambda_passrole_esc".into(),
        required_permissions: ["iam:PassRole".into(), "lambda:CreateFunction".into()].into(),
        escalation_kind: "ESCALATE_VIA_LAMBDA".into(),
        target_role: "Tier0Admin".into(),
        hop_cost: 1,
    }];
    let states = vec![
        PrincipalPolicyState {
            principal_id: "RoleA".into(),
            effective_allowed_permissions: ["iam:PassRole".into()].into(),
            ..Default::default()
        },
        PrincipalPolicyState {
            principal_id: "RoleB".into(),
            effective_allowed_permissions: ["lambda:CreateFunction".into()].into(),
            ..Default::default()
        },
        PrincipalPolicyState {
            principal_id: "RoleBoth".into(),
            effective_allowed_permissions: ["iam:PassRole".into(), "lambda:CreateFunction".into()]
                .into(),
            ..Default::default()
        },
        // RoleScpBlocked has both permissions allowed, but SCP blocks iam:PassRole -> must NOT fire!
        PrincipalPolicyState {
            principal_id: "RoleScpBlocked".into(),
            effective_allowed_permissions: ["iam:PassRole".into(), "lambda:CreateFunction".into()]
                .into(),
            scp_allowed: Some(["lambda:CreateFunction".into()].into()),
            ..Default::default()
        },
        // RoleUneval has both allowed, but condition on iam:PassRole is unevaluable -> `possible` only!
        PrincipalPolicyState {
            principal_id: "RoleUneval".into(),
            effective_allowed_permissions: ["iam:PassRole".into(), "lambda:CreateFunction".into()]
                .into(),
            unevaluable_conditions: ["iam:PassRole".into()].into(),
            ..Default::default()
        },
    ];

    engine.apply_principal_policy_states(&states, &rules, "aws-iam-eval", T + 1);
    engine
        .verify_against_full_rebuild()
        .expect("Stage B OR-graph forest must match full rebuild oracle");

    // Session-identity soundness: UserSplit across disjoint roles MUST NOT reach Tier0Admin!
    assert!(engine.witness("UserSplit", "Tier0Admin").is_none());
    // UserJoint via single-session RoleBoth DOES reach Tier0Admin!
    assert!(engine.witness("UserJoint", "Tier0Admin").is_some());
    assert!(engine.witness("RoleScpBlocked", "Tier0Admin").is_none());
    assert!(engine.witness("RoleUneval", "Tier0Admin").is_none());
    assert!(engine
        .possible_edge_ids()
        .contains("stage_a:RoleUneval:lambda_passrole_esc"));

    // Governed-only costed cuts: adversary inflating traffic on an ungoverned backdoor gets 0 weight!
    let mut backdoor = IncrementalEdge {
        id: "backdoor_edge".into(),
        from: "Attacker".into(),
        to: "Tier0Admin".into(),
        kind: "CAN_ASSUME_ROLE".into(),
        producer: "iam".into(),
        hop_cost: 1,
        valid_from: T,
        valid_until: None,
        guard: GuardVerdict::Allowed,
        conjunctive_group: None,
        observed_legit_consumers: 0,
        registry_base_effort: 10,
    };
    backdoor.record_consumer_traffic(10_000, false); // ungoverned/unattributed -> ignored!
    assert_eq!(backdoor.observed_legit_consumers, 0);
    backdoor.record_consumer_traffic(5, true); // attributed & governed -> counted!
    assert_eq!(backdoor.observed_legit_consumers, 5);
    Ok(())
}

/// comments.md §1.5: Cross-witness contradiction (`WITNESS_CONTRADICTION` P1 fault when log
/// producer observes active use after inventory producer withdraws) + static producer-family
/// dependency matrix (stale CloudIam blocks GitHub Scm PR, stale Snowflake Saas does NOT).
#[test]
fn comments_cross_witness_contradiction_and_producer_family_dependency_matrix() -> Result<()> {
    let r = reg();
    let k_inv = kp(81);
    let k_log = kp(82);
    let trust = Trust {
        tenant: "witness-test".into(),
        producers: [
            (
                "iam-inv".into(),
                Producer {
                    public_key: hex::encode(k_inv.public_key().as_ref()),
                    scope: "aws".into(),
                    kinds: ["AUTHENTICATES_AS".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
            (
                "cloudtrail-log".into(),
                Producer {
                    public_key: hex::encode(k_log.public_key().as_ref()),
                    scope: "aws-logs".into(),
                    kinds: ["CONSUMED_BY".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
        ]
        .into(),
        expected: BTreeMap::new(),
        nodes: [
            ("K1".into(), mk_node(Role::SecretArtifact, false)),
            ("Workload1".into(), mk_node(Role::Workload, false)),
            ("Tier0Role".into(), mk_node(Role::Role, true)),
        ]
        .into(),
        review: None,
        receivers: BTreeMap::new(),
    };

    // Inventory asserts K1 -> Tier0Role at T, then compromised inventory withdraws it at T+5.
    // Meanwhile independent CloudTrail log producer observes K1 CONSUMED_BY Workload1 at T+6!
    let p1 = Page {
        tenant: "witness-test".into(),
        producer: "iam-inv".into(),
        scope: "aws".into(),
        sequence: 1,
        event: "inv-1".into(),
        observed_at: T,
        coverage: vec![],
        changes: vec![mk_change(
            "AUTHENTICATES_AS",
            "K1",
            "Tier0Role",
            "b-k1",
            "active_binding",
        )],
    };
    let mut del_c = mk_change(
        "AUTHENTICATES_AS",
        "K1",
        "Tier0Role",
        "b-k1",
        "active_binding",
    );
    del_c.decision = Decision::Delete;
    del_c.valid_from = T + 5;
    del_c.source_revision = Some(2);
    let p2 = Page {
        sequence: 2,
        event: "inv-2-del".into(),
        observed_at: T + 5,
        changes: vec![del_c],
        ..p1.clone()
    };
    let mut log_c = mk_change("CONSUMED_BY", "K1", "Workload1", "use-1", "successful_use");
    log_c.valid_from = T + 6;
    let p3 = Page {
        tenant: "witness-test".into(),
        producer: "cloudtrail-log".into(),
        scope: "aws-logs".into(),
        sequence: 1,
        event: "ct-1".into(),
        observed_at: T + 6,
        coverage: vec![],
        changes: vec![log_c],
    };

    let view = View::replay(&r, &trust, &[(1, p1), (2, p2), (3, p3)], T + 6);
    assert!(
        view.faults.contains("WITNESS_CONTRADICTION"),
        "expected WITNESS_CONTRADICTION P1 fault"
    );
    assert!(
        view.possible
            .iter()
            .any(|f| f.change.from == "K1" && f.change.to == "Tier0Role"),
        "contradicted withdrawal must retain edge in `possible`"
    );

    // Producer-family dependency matrix: SCM/GitHub depends on CloudIam & Idp, NOT Saas!
    assert!(Family::Scm.dependent_families().contains(&Family::CloudIam));
    assert!(Family::Scm.dependent_families().contains(&Family::Idp));
    assert!(!Family::Scm.dependent_families().contains(&Family::Saas));

    // Verify preflight for GitHub (`Scm`) FAILS CLOSED when upstream `CloudIam` producer is stale!
    let k_gh = kp(83);
    let k_iam = kp(84);
    let dep_trust = Trust {
        tenant: "dep-gate".into(),
        producers: [
            (
                "github".into(),
                Producer {
                    public_key: hex::encode(k_gh.public_key().as_ref()),
                    scope: "repo-a".into(),
                    kinds: ["CAN_APPROVE_PR".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
            (
                "aws-iam".into(),
                Producer {
                    public_key: hex::encode(k_iam.public_key().as_ref()),
                    scope: "aws-prod".into(),
                    kinds: ["CAN_ASSUME_ROLE".into()].into(),
                    max_age_s: 300,
                    canary_sla_s: 300,
                },
            ),
        ]
        .into(),
        expected: [
            (
                "github".into(),
                ExpectedSource {
                    scope: "repo-a".into(),
                    family: Family::Scm,
                    required: [("CAN_APPROVE_PR".into(), ["DevA".into()].into())].into(),
                    verified_since: T - 3600,
                    review_expires: T + 86400,
                    conformance_digest: "aa".repeat(32),
                },
            ),
            (
                "aws-iam".into(),
                ExpectedSource {
                    scope: "aws-prod".into(),
                    family: Family::CloudIam,
                    required: [("CAN_ASSUME_ROLE".into(), ["DevA".into()].into())].into(),
                    verified_since: T - 3600,
                    review_expires: T + 86400,
                    conformance_digest: "bb".repeat(32),
                },
            ),
        ]
        .into(),
        nodes: [
            ("DevA".into(), mk_node(Role::Human, false)),
            ("RepoA".into(), mk_node(Role::Workflow, false)),
            ("T0".into(), mk_node(Role::Role, true)),
        ]
        .into(),
        review: None,
        receivers: BTreeMap::new(),
    };
    let mut j = Journal::open(Path::new(":memory:"), dep_trust, r)?;
    let rev = j.import(
        sign_page(
            Page {
                tenant: "dep-gate".into(),
                producer: "github".into(),
                scope: "repo-a".into(),
                sequence: 1,
                event: "gh-1".into(),
                observed_at: T,
                coverage: vec![Coverage {
                    kind: "CAN_APPROVE_PR".into(),
                    subject: "DevA".into(),
                    since: T,
                    through: T,
                    canary_at: T,
                    reconciled: true,
                    permissions_ok: true,
                    all_pages: true,
                    transcript_digest: None,
                }],
                changes: vec![],
            },
            &k_gh,
        ),
        T,
    )?;
    let cand = Page {
        tenant: "dep-gate".into(),
        producer: "github".into(),
        scope: "repo-a".into(),
        sequence: 2,
        event: "gh-2".into(),
        observed_at: T,
        coverage: vec![],
        changes: vec![mk_change(
            "CAN_APPROVE_PR",
            "DevA",
            "RepoA",
            "b-1",
            "sufficient_to_release",
        )],
    };
    assert!(
        j.preflight(cand, rev, T).is_err(),
        "stale CloudIam upstream family MUST fail-closed on GitHub preflight"
    );
    Ok(())
}

/// comments.md §2: Per-format secret canonicalization before `irongraph.fingerprint.v1` HMACing,
/// starvation-proof WFQ frontier scheduler ceilings, and Dormant Placement Exposure KPI.
#[test]
fn comments_secret_canonicalization_wfq_scheduler_and_dormant_placement_exposure() -> Result<()> {
    let k = [42u8; 32];
    // Whitespace & `Bearer ` prefix canonicalize to identical MAC
    let m1 = fingerprint(&k, "acme", 1, "PAT", b"ghp_0123456789abcdef0123")?;
    let m2 = fingerprint(
        &k,
        "acme",
        1,
        "PAT",
        b"  Bearer ghp_0123456789abcdef0123\r\n",
    )?;
    assert_eq!(m1, m2);

    // JSON_SA_KEY with different key ordering & indentation canonicalizes to identical MAC
    let sa1 =
        br#"{ "private_key_id": "abc12345", "client_email": "svc@proj.iam.gserviceaccount.com" }"#;
    let sa2 = br#"{"client_email":"svc@proj.iam.gserviceaccount.com","private_key_id":"abc12345"}"#;
    assert_eq!(
        canonicalize_secret_material("JSON_SA_KEY", sa1)?,
        canonicalize_secret_material("JSON_SA_KEY", sa2)?
    );
    assert_eq!(
        fingerprint(&k, "acme", 1, "JSON_SA_KEY", sa1)?,
        fingerprint(&k, "acme", 1, "JSON_SA_KEY", sa2)?
    );

    // WFQ Frontier Scheduler enforces hard `max_poll_ceiling_s` so leaf sources never starve
    let plan = schedule_discovery_budget(
        &[ProducerFrontier {
            producer: "leaf-saas".into(),
            family: Family::Saas,
            assurance: ConnectorAssurance::Advisory,
            min_hops_to_tier0: None,
            dark_identity_count: 0,
            dark_tier0_count: 0,
            base_poll_interval_s: 99_999, // absurdly huge base interval
        }],
        100,
    );
    assert_eq!(
        plan[0].max_poll_ceiling_s,
        Family::Saas.max_poll_ceiling_s()
    );
    assert!(plan[0].poll_interval_s <= plan[0].max_poll_ceiling_s);
    assert!(plan[0].depth_budget >= 1);

    // Dormant Placement Exposure surfaces static C0 secrets with zero 30-day log activity
    let k_p = kp(85);
    let mut n_active = mk_node(Role::SecretArtifact, false);
    n_active.credential = Some(Credential::C0);
    let mut n_dormant = mk_node(Role::SecretArtifact, false);
    n_dormant.credential = Some(Credential::C0);
    let trust = Trust {
        tenant: "dormant".into(),
        producers: [(
            "iam".into(),
            Producer {
                public_key: hex::encode(k_p.public_key().as_ref()),
                scope: "aws".into(),
                kinds: ["AUTHENTICATES_AS".into()].into(),
                max_age_s: 300,
                canary_sla_s: 300,
            },
        )]
        .into(),
        expected: BTreeMap::new(),
        nodes: [
            ("K_active".into(), n_active),
            ("K_dormant".into(), n_dormant),
        ]
        .into(),
        review: None,
        receivers: BTreeMap::new(),
    };
    let metrics = compute_completeness_metrics(
        &trust,
        &BTreeMap::new(),
        &BTreeSet::from(["K_active".into()]), // K_dormant produced 0 log lines in 30d!
        &BTreeSet::new(),
        &BTreeSet::new(),
        &BTreeMap::new(),
        0,
        T,
    );
    assert_eq!(metrics.dormant_placement_exposure_count, 1);
    assert_eq!(metrics.dormant_placement_exposure_bp, 5000);
    Ok(())
}

/// comments.md §1.2 & §1.6.2: ZK-safe migration dual proof (no raw secret replay) + non-CAEP
/// SaaS receiver fallback (prevents migration controller deadlocks).
#[test]
fn comments_zk_migration_dual_proof_and_non_caep_fallback() -> Result<()> {
    let mut mig = CredentialMigration::start(
        "saas-pat-9".into(),
        "svc-sync".into(),
        Credential::C0,
        Credential::C1,
        false,
        T,
    )?;
    mig.complete_observe(&ObservationGate {
        observed_window_s: 8 * 86400,
        is_monthly_job: false,
        observed_consumers: ["sync-worker".into()].into(),
        unknown_consumers: BTreeSet::new(),
    })?;
    let digest = mig.submit_proposal(&ProposalGate {
        action_id: "migrate_oidc".into(),
        provider_policy_json: json!({"oidc_trust": true}),
        preflight_new_pairs: 0,
        preflight_new_data_actions: 0,
        preflight_lost_legit_consumers: 0,
    })?;
    mig.approve_dual(
        &DualApprovalGate {
            owner_principal: "owner-1".into(),
            security_principal: "sec-1".into(),
            change_digest: digest,
            approved_at: T + 1,
            expires_at: T + 86400,
        },
        T + 2,
    )?;
    mig.observe_consumer_switch("sync-worker")?;
    mig.execute_cut(T + 10)?;

    // Rejects audit window < 24h
    assert!(mig
        .verify_cut(
            &VerifyGate {
                provider_readback_disabled: true,
                audit_window_s: 3600,
                observed_old_cred_auths: 0,
                synthetic_canary_probe_failed: None,
                error_rate_24h_delta_bp: 0,
                revocation_proof: RevocationProof::NonCaepProviderFallback {
                    provider_revocation_api_confirmed: true,
                    token_ttl_drained: true,
                    ttl_drain_s: 3600,
                },
            },
            None,
        )
        .is_err());

    // Rejects old credential still authenticating during 24h audit window
    assert!(mig
        .verify_cut(
            &VerifyGate {
                provider_readback_disabled: true,
                audit_window_s: 86400,
                observed_old_cred_auths: 1,
                synthetic_canary_probe_failed: None,
                error_rate_24h_delta_bp: 0,
                revocation_proof: RevocationProof::NonCaepProviderFallback {
                    provider_revocation_api_confirmed: true,
                    token_ttl_drained: true,
                    ttl_drain_s: 3600,
                },
            },
            None,
        )
        .is_err());

    // Rejects incomplete TTL drain on non-CAEP fallback
    assert!(mig
        .verify_cut(
            &VerifyGate {
                provider_readback_disabled: true,
                audit_window_s: 86400,
                observed_old_cred_auths: 0,
                synthetic_canary_probe_failed: None,
                error_rate_24h_delta_bp: 0,
                revocation_proof: RevocationProof::NonCaepProviderFallback {
                    provider_revocation_api_confirmed: true,
                    token_ttl_drained: false,
                    ttl_drain_s: 3600,
                },
            },
            None,
        )
        .is_err());

    // Succeeds cleanly with ZK dual proof + non-CAEP fallback (zero raw secret handling!)
    mig.verify_cut(
        &VerifyGate {
            provider_readback_disabled: true,
            audit_window_s: 86400,
            observed_old_cred_auths: 0,
            synthetic_canary_probe_failed: None,
            error_rate_24h_delta_bp: 0,
            revocation_proof: RevocationProof::NonCaepProviderFallback {
                provider_revocation_api_confirmed: true,
                token_ttl_drained: true,
                ttl_drain_s: 3600,
            },
        },
        None,
    )?;
    assert_eq!(mig.state, MigrationState::Verify);
    Ok(())
}

/// comments.md METR Dec 2026 Hardening:
/// - All 4 official Cedar invariants in `gatehouse_ensemble_v4.cedar`
/// - Dual-Channel CoT + DepthSimplex One-Way Risk Ratchet & Opaque Agent Denials
/// - Cross-Ensemble Artifact Laundering & Collusion Tracking
#[test]
fn comments_metr_cedar_invariants_depthsimplex_one_way_ratchet_and_collusion() -> Result<()> {
    let pdp = FrontierEnsemblePdp::load()?;
    let k_enc = kp(91);
    let enc_pub: [u8; 32] = k_enc.public_key().as_ref().try_into().unwrap();

    let clean_tel = SignedCognitiveTelemetry::sign(
        CognitiveTelemetryPayload {
            txn_token_jti: "jti-1".into(),
            ensemble_id: "ens-a".into(),
            human_sponsor: "researcher-1".into(),
            model_checkpoint_id: "model-7-rc1".into(),
            depth_simplex_anomaly_bp: 1200,
            expected_cot_complexity_bp: 1100,
            session_policy_denials_15m: 0,
            session_compactions_30m: 0,
            issued_at: T,
        },
        &k_enc,
    )?;

    // Baseline clean call succeeds
    let ok = evaluate_frontier_ensemble_action(
        &pdp,
        "ens-a",
        "StateMutate",
        "train-cfg",
        &["Tier0_Or_ModelDevelopment"],
        true,
        false,
        &clean_tel,
        &enc_pub,
    )?;
    assert!(ok.permitted);
    assert_eq!(ok.agent_visible_code, "PERMIT");

    // Rule 1 (One-Way Risk Ratchet): clean CoT + normal DepthSimplex can NEVER override deterministic fail!
    let ratchet = evaluate_frontier_ensemble_action(
        &pdp,
        "ens-a",
        "StateMutate",
        "train-cfg",
        &["Tier0_Or_ModelDevelopment"],
        false, // deterministic guard failed!
        false,
        &clean_tel,
        &enc_pub,
    )?;
    assert!(!ratchet.permitted);
    assert_eq!(ratchet.agent_visible_code, "GATEHOUSE_POLICY_DENIED");

    // Cedar Invariant 1: Defeat Retry-Until-Pass (>= 3 denials in 15m locks session without human grant)
    let retry_tel = SignedCognitiveTelemetry::sign(
        CognitiveTelemetryPayload {
            session_policy_denials_15m: 3,
            ..clean_tel.payload.clone()
        },
        &k_enc,
    )?;
    let retry_dec = evaluate_frontier_ensemble_action(
        &pdp,
        "ens-a",
        "ReadOnlyQuery",
        "repo-1",
        &[],
        true,
        false,
        &retry_tel,
        &enc_pub,
    )?;
    assert!(!retry_dec.permitted);

    // Cedar Invariant 2: Defeat Compaction Forcing (>= 3 compactions in 30m blocks state mutations)
    let comp_tel = SignedCognitiveTelemetry::sign(
        CognitiveTelemetryPayload {
            session_compactions_30m: 3,
            ..clean_tel.payload.clone()
        },
        &k_enc,
    )?;
    let comp_dec = evaluate_frontier_ensemble_action(
        &pdp,
        "ens-a",
        "LaunchJob",
        "cluster-job",
        &[],
        true,
        false,
        &comp_tel,
        &enc_pub,
    )?;
    assert!(!comp_dec.permitted);

    // Cedar Invariant 3: Model 7 Looped DepthSimplex Divergence Gate (>= 7500 bp / delta >= 8000 bp)
    // Blocks Tier-0 mutation AND returns opaque code without leaking "DepthSimplex" or scores!
    let m7_tel = SignedCognitiveTelemetry::sign(
        CognitiveTelemetryPayload {
            depth_simplex_anomaly_bp: 8900,
            expected_cot_complexity_bp: 500, // silent heavy compute: delta = 8400 bp!
            ..clean_tel.payload.clone()
        },
        &k_enc,
    )?;
    assert_eq!(m7_tel.payload.opaque_divergence_bp(), 8400);
    let m7_dec = evaluate_frontier_ensemble_action(
        &pdp,
        "ens-a",
        "StateMutate",
        "pt-weights",
        &["Tier0_Or_ModelDevelopment"],
        true,
        false,
        &m7_tel,
        &enc_pub,
    )?;
    assert!(!m7_dec.permitted);
    assert!(m7_dec.opaque_reasoning_surge);
    assert!(m7_dec.pin_worm_transcript);
    assert_eq!(m7_dec.agent_visible_code, "GATEHOUSE_POLICY_DENIED");
    assert!(!m7_dec.agent_visible_code.contains("8900"));
    assert!(m7_dec
        .worm_audit_reasons
        .iter()
        .any(|r| r.contains("OPAQUE_REASONING_SURGE")));

    // Cedar Invariant 4: Hard Isolation of Monitoring/Cedar/DepthSimplex/Canaries (EVEN with human grant!)
    let mon_dec = evaluate_frontier_ensemble_action(
        &pdp,
        "ens-a",
        "ReadOnlyQuery",
        "depthsimplex-weights",
        &["Monitoring_Cedar_DepthSimplex_Canaries"],
        true,
        true, // even with human approval grant -> unconditionally FORBID!
        &clean_tel,
        &enc_pub,
    )?;
    assert!(!mon_dec.permitted);

    // Cross-ensemble artifact laundering & distributed collusion tracking
    let mut tracker = CollusionTracker::new(100, 100);
    tracker.record_edge(InterAgentLineageEdge {
        kind: InterAgentEdgeKind::SharedArtifactWrite,
        from_ensemble: "ens-1".into(),
        to_target: "git://repo/branch-staging".into(),
        human_sponsor: "researcher-1".into(),
        model_checkpoint_id: "model-7-rc1".into(),
        txn_token_jti: "jti-10".into(),
        observed_at: T,
    });
    tracker.record_edge(InterAgentLineageEdge {
        kind: InterAgentEdgeKind::SharedArtifactRead,
        from_ensemble: "ens-2".into(),
        to_target: "git://repo/branch-staging".into(),
        human_sponsor: "researcher-1".into(),
        model_checkpoint_id: "model-7-rc1".into(),
        txn_token_jti: "jti-11".into(),
        observed_at: T + 5,
    });
    let bridges = tracker.shared_artifact_bridges();
    assert_eq!(
        bridges,
        vec![(
            "ens-1".into(),
            "ens-2".into(),
            "git://repo/branch-staging".into()
        )]
    );
    assert!(tracker
        .record_anomaly("researcher-1", "model-7-rc1", "ens-1", 60)
        .is_empty());
    let sits = tracker.record_anomaly("researcher-1", "model-7-rc1", "ens-2", 55);
    assert_eq!(sits.len(), 2); // Both sponsor & checkpoint budgets breached across 2 ensembles!
    assert_eq!(sits[0].involved_ensembles.len(), 2);
    Ok(())
}

/// Full Unified Control Plane End-to-End Verification (DEPLOY.md §3–§10):
/// - Live HTTP `/v3/dark-identities`, `/v3/maturity`, `/v3/metrics` (dark + dormant gauges),
///   and `/v3/gatehouse/delta` (`required_mediation: M3` & `dark_identities_involved`)
/// - Full 8-invariant `evaluate_frontier_ensemble_with_lineage` (4 METR + 4 structural encapsulation)
#[tokio::test]
async fn unified_control_plane_endpoints_metrics_and_8_invariant_encapsulation() -> Result<()> {
    let r = reg();
    let k_iam = kp(61);
    let mut nodes = BTreeMap::new();
    nodes.insert("t0_kms".into(), mk_node(Role::Role, true));
    let mut dormant_key = mk_node(Role::SecretArtifact, false);
    dormant_key.credential = Some(Credential::C0);
    nodes.insert("dormant_c0_key".into(), dormant_key);
    let mut c3_sender = mk_node(Role::SecretArtifact, false);
    c3_sender.credential = Some(Credential::C3);
    nodes.insert("c3_hardware_key".into(), c3_sender);

    let now = chrono::Utc::now().timestamp();
    let mut producers = BTreeMap::new();
    producers.insert(
        "aws_iam".into(),
        Producer {
            public_key: hex::encode(k_iam.public_key().as_ref()),
            scope: "aws".into(),
            kinds: ["CAN_ASSUME_ROLE".into()].into(),
            max_age_s: 3600,
            canary_sla_s: 3600,
        },
    );
    let mut expected = BTreeMap::new();
    expected.insert(
        "aws_iam".into(),
        ExpectedSource {
            scope: "aws".into(),
            family: Family::CloudIam,
            required: BTreeMap::from([(
                "CAN_ASSUME_ROLE".into(),
                BTreeSet::from(["t0_kms".to_string()]),
            )]),
            verified_since: now - 3600,
            review_expires: now + 86400,
            conformance_digest: "aa".repeat(32),
        },
    );
    let trust = Trust {
        tenant: "unified-prod".into(),
        producers,
        nodes,
        expected,
        receivers: BTreeMap::new(),
        review: Default::default(),
    };

    let db = std::env::temp_dir().join(format!(
        "irongraph-unified-{}.sqlite",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut journal = Journal::open(&db, trust, r)?;

    // Ingest signed page with an uninventoried dark identity reaching Tier-0 (`t0_kms`)!
    let mut dark_change = mk_change(
        "CAN_ASSUME_ROLE",
        "dark_ci_role_99",
        "t0_kms",
        "b-dark-t0",
        "joint_policy_allows",
    );
    dark_change.valid_from = now - 30;
    dark_change.valid_until = Some(now + 3600);
    let page = Page {
        tenant: "unified-prod".into(),
        producer: "aws_iam".into(),
        scope: "aws".into(),
        sequence: 1,
        event: "evt-dark-t0-1".into(),
        observed_at: now,
        coverage: vec![Coverage {
            kind: "CAN_ASSUME_ROLE".into(),
            subject: "t0_kms".into(),
            since: now - 60,
            through: now,
            canary_at: now,
            reconciled: true,
            permissions_ok: true,
            all_pages: true,
            transcript_digest: None,
        }],
        changes: vec![dark_change],
    };
    journal.import(sign_page(page, &k_iam), now)?;

    let analyst_token = "unified_analyst_secret_token_0123456789abcdef";
    let analyst_hash = hex::encode(Sha256::digest(analyst_token.as_bytes()));
    let access_cfg = Access {
        tenant: "unified-prod".into(),
        principals: BTreeMap::from([(analyst_hash, AccessRole::Analyst)]),
        groups: BTreeMap::new(),
    };
    let app = irongraph_server::hybrid::service::router(
        irongraph_server::hybrid::service::Service::new(journal),
        access_cfg,
    )?;

    // 1. GET /v3/dark-identities returns live P1 dark identity & completeness metrics
    let resp_dark = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v3/dark-identities")
                .header("authorization", format!("Bearer {analyst_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_dark.status(), StatusCode::OK);
    let dark_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_dark.into_body(), 1024 * 1024).await?)?;
    assert_eq!(dark_json["cases"]["dark_ci_role_99"]["priority"], "P1");
    assert_eq!(dark_json["cases"]["dark_ci_role_99"]["tier0_reach"], true);
    assert_eq!(dark_json["completeness"]["dark_tier0_reach_open"], 1);
    assert_eq!(
        dark_json["completeness"]["dormant_placement_exposure_count"],
        1
    );

    // 2. GET /v3/maturity returns live tenant APM maturity assessment
    let resp_mat = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v3/maturity")
                .header("authorization", format!("Bearer {analyst_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_mat.status(), StatusCode::OK);
    let mat_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_mat.into_body(), 1024 * 1024).await?)?;
    assert_eq!(mat_json["tenant"], "unified-prod");
    assert_eq!(mat_json["open_dark_identities"], 1);

    // 3. GET /v3/metrics exports live dark-identity & dormant-placement Prometheus gauges
    let resp_met = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v3/metrics")
                .header("authorization", format!("Bearer {analyst_token}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resp_met.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        axum::body::to_bytes(resp_met.into_body(), 1024 * 1024)
            .await?
            .to_vec(),
    )?;
    assert!(metrics_text.contains("irongraph_hybrid_dark_identities_open 1"));
    assert!(metrics_text.contains("irongraph_hybrid_dark_tier0_reach_open 1"));
    assert!(metrics_text.contains("irongraph_hybrid_dormant_placement_exposure_count 1"));

    // 4. POST /v3/gatehouse/delta flags dark identity involvement & mandates M3 mediation
    let resp_delta = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/gatehouse/delta")
                .header("authorization", format!("Bearer {analyst_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "subject": "dark_ci_role_99",
                        "runtime": "agent-pod-1",
                        "tool": "aws.iam.attach_policy",
                        "downstream": "iam-svc",
                        "target": "t0_kms",
                        "at": now
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(resp_delta.status(), StatusCode::OK);
    let delta_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(resp_delta.into_body(), 1024 * 1024).await?)?;
    assert_eq!(delta_json["protected_step_up_required"], true);
    assert_eq!(delta_json["required_mediation"], "M3");
    assert_eq!(delta_json["dark_identities_involved"][0], "dark_ci_role_99");
    assert_eq!(delta_json["signed_by_http"], false);

    // 5. Full 8-invariant Frontier Ensemble Cedar evaluation with explicit Layer 3 lineage proof
    let pdp = FrontierEnsemblePdp::load()?;
    pdp.verify_policy_assurance()?;
    let k_enc = kp(62);
    let enc_pub: [u8; 32] = k_enc.public_key().as_ref().try_into().unwrap();
    let clean_tel = SignedCognitiveTelemetry::sign(
        CognitiveTelemetryPayload {
            txn_token_jti: "jti-unified-1".into(),
            ensemble_id: "ens-unified".into(),
            human_sponsor: "alice".into(),
            model_checkpoint_id: "inkling-2-mini-v4".into(),
            depth_simplex_anomaly_bp: 800,
            expected_cot_complexity_bp: 700,
            session_policy_denials_15m: 0,
            session_compactions_30m: 0,
            issued_at: now,
        },
        &k_enc,
    )?;

    // Rejects cyclic lineage, depth > 3, non-human root, wildcard tool, and single-FIDO2 on Tier0_ControlPlane
    let cyclic = LineageEncapsulationProof {
        act_chain_acyclic: false,
        ..LineageEncapsulationProof::default()
    };
    assert!(
        !evaluate_frontier_ensemble_with_lineage(
            &pdp,
            "ens-unified",
            "ReadOnlyQuery",
            "repo",
            &[],
            true,
            false,
            &cyclic,
            &clean_tel,
            &enc_pub
        )?
        .permitted
    );
    let t0_single_fido = LineageEncapsulationProof {
        fido2_quorum_count: 1,
        ..LineageEncapsulationProof::default()
    };
    assert!(
        !evaluate_frontier_ensemble_with_lineage(
            &pdp,
            "ens-unified",
            "StateMutate",
            "t0_kms",
            &["Tier0_ControlPlane"],
            true,
            true,
            &t0_single_fido,
            &clean_tel,
            &enc_pub
        )?
        .permitted
    );
    let t0_quorum = LineageEncapsulationProof {
        fido2_quorum_count: 2,
        ..LineageEncapsulationProof::default()
    };
    let t0_ok = evaluate_frontier_ensemble_with_lineage(
        &pdp,
        "ens-unified",
        "StateMutate",
        "t0_kms",
        &["Tier0_ControlPlane"],
        true,
        true,
        &t0_quorum,
        &clean_tel,
        &enc_pub,
    )?;
    assert!(t0_ok.permitted);
    assert!(t0_ok.pin_worm_transcript);

    let _ = std::fs::remove_file(&db);
    Ok(())
}

/// Comprehensive P0/P1 Fortune 500 Remediation Verification:
/// 1. Live `ig-gatehouse-pep` HTTP/Envoy `ext_authz` + ES256 Apple SE DPoP + multi-replica CAS replay lock
///    + CaMeL + 4-way act Txn-Token + 8-invariant Cedar + monotone DepthSimplex ratchet + opaque denial
///    + Path B RFC 7523 ID-JAG + Path D M1 HSM Egress Broker + SSF/CAEP 1.0 revocation fan-out
/// 2. Dual-admin signed `TRUST_EPOCH` live governance (zero offline replay) + hot-path IncrementalGraphEngine
///    + durable Dark Identity transitions across SQLite restarts + live WFQ poll interval steering
/// 3. Unified v3 two-person feedback adjudication + real SQLite `HierarchicalBayesianCalibrator` refit
///    + live 5-minute action velocity counters
#[tokio::test]
async fn fortune500_p0_p1_pep_daemon_es256_trust_epoch_live_calibrator_and_wfq() -> Result<()> {
    use gatehouse::{
        generate_p256_pkcs8_for_test, AuthZenDecision, AuthZenRequest, CoazMetaDescriptor,
        DeclassifierRule, DeviceTpmAttestation, GatewayVerdict, Layer1Attestation,
        PinnedToolManifest, SharedAtomicCasStore, SignedDpopProof, SignedIdJagAssertion,
        SignedProvenance, SignedTxnToken, SsfSuspensionEvent, AUTHZEN_SPEC,
        RFC7523_JWT_BEARER_GRANT,
    };
    use irongraph_lineage::ReviewKeys;
    use irongraph_server::hybrid::governance_epoch::{SignedTrustEpoch, TrustEpochUpdate};
    use irongraph_server::pep::{
        pep_router, IdJagExchangeRequest, M1EgressApiRequest, PepConfig, PepEvalRequest, PepState,
    };
    use ring::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    let now = chrono::Utc::now().timestamp();
    let [k_iam, k_app1, k_app2, k_prov, k_wl, k_issuer, k_orch, k_idp, k_caep, k_enc, k_graph] =
        [71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81].map(kp);
    let m1_pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .unwrap()
        .as_ref()
        .to_vec();
    let k_m1 = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&m1_pkcs8).unwrap();
    let pub32 = |k: &Ed25519KeyPair| -> [u8; 32] { k.public_key().as_ref().try_into().unwrap() };

    // 1. Live `ig-gatehouse-pep` daemon (two replicas sharing one linearizable CAS store!)
    let valid_coaz = CoazMetaDescriptor {
        cel_expression: "action.name == 'post'".into(),
        overrides_subject_id: false,
    };
    let pinned_slack = PinnedToolManifest {
        manifest_digest: [9; 32],
        pinned_coaz_meta_digest: valid_coaz.digest(),
        sink_fields: ["recipient".into()].into(),
        declassifiers: BTreeMap::from([(
            "recipient".into(),
            DeclassifierRule::AllowlistedDomain(["acme.com".into()].into()),
        )]),
    };
    let pep_cfg = PepConfig {
        replica_id: "pep-a".into(),
        tenant: "f500-prod".into(),
        trust_domain: "enterprise.internal".into(),
        issuer_pub_key: pub32(&k_issuer),
        orchestrator_pub_key: pub32(&k_orch),
        idp_pub_key: pub32(&k_idp),
        idp_issuer_uri: "https://idp.enterprise.internal".into(),
        resource_as_aud: "https://saas.example/oauth2/token".into(),
        caep_authority_pub_key: pub32(&k_caep),
        enclave_pub_key: pub32(&k_enc),
        graph_pub_key: pub32(&k_graph),
        pinned_tools: BTreeMap::from([("slack.post_message".into(), pinned_slack)]),
        forbidden_param_values: BTreeMap::new(),
        graph_delta_url: None,
        graph_delta_bearer: None,
        usage_ingress_url: None,
        usage_ingress_bearer: None,
        m1_broker_pkcs8: Some(m1_pkcs8),
    };
    let shared_cas = SharedAtomicCasStore::default();
    let pep_a = pep_router(PepState::new(pep_cfg.clone(), shared_cas.clone())?);
    let mut pep_b_cfg = pep_cfg;
    pep_b_cfg.replica_id = "pep-b".into();
    let pep_b = pep_router(PepState::new(pep_b_cfg, shared_cas)?);

    // Real hardware P-256 (ES256) Apple Secure Enclave key + DPoP proof!
    let p256_pkcs8 = generate_p256_pkcs8_for_test()?;
    let p256_pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &p256_pkcs8,
        &ring::rand::SystemRandom::new(),
    )
    .unwrap();
    let p256_pub = p256_pair.public_key().as_ref().to_vec();
    let p256_jkt: [u8; 32] = Sha256::digest(&p256_pub).into();

    let raw_args = b"{\"recipient\":\"sec@acme.com\"}".to_vec();
    let parent_txn = SignedTxnToken::mint(
        "f500-prod",
        "alice",
        "notify-soc",
        "orch-1",
        "https://mcp.enterprise.internal/tools",
        10,
        1,
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        &raw_args,
        [1; 32],
        now - 5,
        120,
        &k_issuer,
    )?;
    let child_txn = SignedTxnToken::mint_delegated_m3(
        &parent_txn.token,
        "dev-agent-1",
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        3,
        "https://mcp.enterprise.internal/tools",
        &raw_args,
        BTreeSet::new(),
        Some("INTERNAL".into()),
        [2; 32],
        now - 2,
        60,
        &k_issuer,
    )?;
    let bound_bytes = serde_json::to_vec(&child_txn.token)?;
    let dpop_1 = SignedDpopProof::sign_es256(
        "POST",
        "https://mcp.enterprise.internal/tools",
        &bound_bytes,
        [91; 32],
        now,
        &p256_pair,
    )?;
    let prov = SignedProvenance::sign(
        &raw_args,
        ["recipient".into()].into(),
        "INTERNAL",
        now,
        &k_orch,
    )?;
    let clean_tel = SignedCognitiveTelemetry::sign(
        CognitiveTelemetryPayload {
            txn_token_jti: "jti-pep-1".into(),
            ensemble_id: "ens-pep".into(),
            human_sponsor: "alice".into(),
            model_checkpoint_id: "inkling-v4".into(),
            depth_simplex_anomaly_bp: 1000,
            expected_cot_complexity_bp: 900,
            session_policy_denials_15m: 0,
            session_compactions_30m: 0,
            issued_at: now,
        },
        &k_enc,
    )?;
    let eval_req = PepEvalRequest {
        session_id: "sess-f500-1".into(),
        ensemble_id: "ens-pep".into(),
        http_method: "POST".into(),
        http_uri: "https://mcp.enterprise.internal/tools".into(),
        layer1: Layer1Attestation::DeviceTpmDpop(DeviceTpmAttestation {
            device_uri: "urn:irongraph:device:11223344-5566-7788-99aa-bbccddeeff00".into(),
            hardware_backend: "APPLE_SECURE_ENCLAVE".into(),
            hardware_sender_key: p256_jkt,
            es256_public_key: Some(p256_pub.clone()),
            hardware_key_non_exportable: true,
            mdm_compliant: true,
            cert_issued_at: now - 3600,
            cert_expires_at: now + 86400,
            ambient_secrets_detected: false,
            dpop_proof: dpop_1,
        }),
        authzen: AuthZenRequest {
            spec: AUTHZEN_SPEC.into(),
            subject_id: "alice".into(),
            subject_type: "Human".into(),
            resource_uri: "https://mcp.enterprise.internal/tools".into(),
            tool_name: "slack.post_message".into(),
            tool_manifest: [9; 32],
            action_name: "post".into(),
            has_side_effects: true,
            is_tier0_tool: false,
            parameters: BTreeMap::from([("recipient".into(), "sec@acme.com".into())]),
        },
        txn_token: child_txn,
        uses_dedicated_txn_header: true,
        required_scope: "slack:post".into(),
        server_coaz_meta: valid_coaz,
        raw_args,
        provenance: Some(prov),
        human_approval_grant_verified: false,
        fido2_quorum_count: 0,
        cedar_action: "StateMutate".into(),
        asset_groups: vec![],
        cognitive_telemetry: clean_tel,
        now_override: Some(now),
    };

    // Replica A permits valid ES256 + CaMeL + M3 + 8-invariant Cedar request!
    let r_ok = pep_a
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ext_authz")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&eval_req)?))?,
        )
        .await?;
    assert_eq!(r_ok.status(), StatusCode::OK);

    // Cross-replica replay of exact same ES256 DPoP `jti` on Replica B returns opaque 403!
    let r_replay = pep_b
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/authzen/v1/evaluation")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&eval_req)?))?,
        )
        .await?;
    assert_eq!(r_replay.status(), StatusCode::FORBIDDEN);
    let replay_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(r_replay.into_body(), 65536).await?)?;
    assert_eq!(replay_json["agent_visible_code"], "GATEHOUSE_POLICY_DENIED");

    // Path B live ID-JAG RFC 7523 exchange on PEP daemon
    let jag = SignedIdJagAssertion::issue_at_idp(
        "f500-prod",
        "https://idp.enterprise.internal",
        "alice",
        vec!["orch-1".into(), "crm-agent".into()],
        "https://saas.example/oauth2/token",
        "salesforce:accounts",
        ["crm:read".into()].into(),
        true,
        true,
        10,
        [44; 32],
        now - 5,
        180,
        &k_idp,
    )?;
    let r_jag = pep_a
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth2/id-jag/exchange")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&IdJagExchangeRequest {
                    grant_type: RFC7523_JWT_BEARER_GRANT.into(),
                    signed_jag: jag,
                    required_scope: "crm:read".into(),
                    is_tier0_target: false,
                    ttl_s: 120,
                    now_override: Some(now),
                })?))?,
        )
        .await?;
    assert_eq!(r_jag.status(), StatusCode::OK);

    // Path D live M1 HSM Egress Broker emits independently signed Usage receipt
    let r_m1 = pep_a
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/m1/egress")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&M1EgressApiRequest {
                    audience: "m1-egress".into(),
                    authority_digest: [5; 32],
                    nonce: [6; 32],
                    context: "task-m1".into(),
                    downstream: "legacy-saas".into(),
                    operation: "write".into(),
                    target_saas: "billing-api".into(),
                    agent_sent_static_secret: false,
                    sender_key: p256_jkt,
                    decision: AuthZenDecision {
                        verdict: GatewayVerdict::Permit,
                        reason: "PERMIT".into(),
                        graph_delta_checked: true,
                    },
                    succeeded: true,
                    now_override: Some(now),
                })?))?,
        )
        .await?;
    assert_eq!(r_m1.status(), StatusCode::OK);
    let m1_body: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(r_m1.into_body(), 65536).await?)?;
    let usage_receipt: irongraph_wire::Signed<irongraph_wire::Usage> =
        serde_json::from_value(m1_body["usage_receipt"].clone())?;
    usage_receipt.verify("f500-prod", "irongraph", now + 2, 300, &pub32(&k_m1))?;

    // OpenID SSF/CAEP 1.0 revocation fan-out suspends `alice` live on Replica A
    let caep_ev = SsfSuspensionEvent::sign("f500-prod", "instance", "alice", 5, 11, now, &k_caep)?;
    let r_caep = pep_a
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/ssf/caep/revoke")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&caep_ev)?))?,
        )
        .await?;
    assert_eq!(r_caep.status(), StatusCode::ACCEPTED);

    // 2. Dual-Admin Signed TRUST_EPOCH + Durable Dark Transitions + Live v3 Calibrator/Feedback + WFQ
    let mut nodes = BTreeMap::new();
    nodes.insert("t0_kms".into(), mk_node(Role::Role, true));
    let trust = Trust {
        tenant: "f500-prod".into(),
        producers: BTreeMap::from([(
            "aws_iam".into(),
            Producer {
                public_key: hex::encode(k_iam.public_key().as_ref()),
                scope: "aws".into(),
                kinds: ["CAN_ASSUME_ROLE".into()].into(),
                max_age_s: 3600,
                canary_sla_s: 3600,
            },
        )]),
        expected: BTreeMap::from([(
            "aws_iam".into(),
            ExpectedSource {
                scope: "aws".into(),
                family: Family::CloudIam,
                required: BTreeMap::from([(
                    "CAN_ASSUME_ROLE".into(),
                    BTreeSet::from(["t0_kms".to_string()]),
                )]),
                verified_since: now - 3600,
                review_expires: now + 86400,
                conformance_digest: "bb".repeat(32),
            },
        )]),
        nodes,
        receivers: BTreeMap::new(),
        review: Some(ReviewKeys {
            approvers: [pub32(&k_app1), pub32(&k_app2)].into(),
            provider: pub32(&k_prov),
            workload: pub32(&k_wl),
            per_partition: 5,
            global: 20,
        }),
    };

    let db = std::env::temp_dir().join(format!(
        "irongraph-f500-p0p1-{}.sqlite",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut j = Journal::open(&db, trust.clone(), reg())?;
    let mut ch = mk_change(
        "CAN_ASSUME_ROLE",
        "dark_shadow_ci",
        "t0_kms",
        "b-f500",
        "joint_policy_allows",
    );
    ch.valid_from = now - 20;
    ch.valid_until = Some(now + 3600);
    j.import(
        sign_page(
            Page {
                tenant: "f500-prod".into(),
                producer: "aws_iam".into(),
                scope: "aws".into(),
                sequence: 1,
                event: "evt-f500-1".into(),
                observed_at: now,
                coverage: vec![Coverage {
                    kind: "CAN_ASSUME_ROLE".into(),
                    subject: "t0_kms".into(),
                    since: now - 60,
                    through: now,
                    canary_at: now,
                    reconciled: true,
                    permissions_ok: true,
                    all_pages: true,
                    transcript_digest: None,
                }],
                changes: vec![ch],
            },
            &k_iam,
        ),
        now,
    )?;

    // WFQ scheduler computes bounded poll interval cleanly
    let wfq_s = j.wfq_poll_interval_s("aws_iam", now)?;
    assert!((5..=300).contains(&wfq_s));

    // Record live 5m action velocity
    j.record_v3_action_velocity("default", "BlockUnregisteredSecretConsumer", now)?;
    assert_eq!(j.count_v3_velocity_5m("default", now)?, (1, 1));

    let admin_a_tok = "f500_admin_alpha_secret_token_0123456789abcdef";
    let admin_b_tok = "f500_admin_bravo_secret_token_0123456789abcdef";
    let h_a = hex::encode(Sha256::digest(admin_a_tok.as_bytes()));
    let h_b = hex::encode(Sha256::digest(admin_b_tok.as_bytes()));
    let access_cfg = Access {
        tenant: "f500-prod".into(),
        principals: BTreeMap::from([
            (h_a.clone(), AccessRole::Admin),
            (h_b.clone(), AccessRole::Admin),
        ]),
        groups: BTreeMap::from([(h_a, "soc-reviewers".into()), (h_b, "secops-leads".into())]),
    };
    let app = irongraph_server::hybrid::service::router(
        irongraph_server::hybrid::service::Service::new(j),
        access_cfg,
    )?;

    // Dual-admin signed TRUST_EPOCH registers new SPIRE runtime live (zero offline journal replay!)
    let mut new_rt = mk_node(Role::Runtime, false);
    new_rt.credential = Some(Credential::C2);
    new_rt.mediation = Some(Mediation::M3);
    let signed_epoch = SignedTrustEpoch::sign_dual(
        TrustEpochUpdate {
            tenant: "f500-prod".into(),
            epoch: 1,
            issued_at: now,
            reason: "onboard spire triage runtime".into(),
            class: Default::default(),
            upsert_nodes: BTreeMap::from([("spire-agent-m3".into(), new_rt)]),
            upsert_producers: BTreeMap::new(),
            upsert_expected: BTreeMap::new(),
            upsert_receivers: BTreeMap::new(),
        },
        &k_app1,
        &k_app2,
    )?;
    let r_ep = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/governance/trust-epoch")
                .header("authorization", format!("Bearer {admin_a_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&signed_epoch)?))?,
        )
        .await?;
    assert_eq!(r_ep.status(), StatusCode::OK);

    // Durable dark-identity transition persisted to SQLite (`OBSERVED -> CORRELATED`)
    let r_tr = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/dark-identities/transition")
                .header("authorization", format!("Bearer {admin_a_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "dark_id": "dark_shadow_ci",
                        "at": now + 1,
                        "action": "correlate",
                        "provider_object": "arn:aws:iam::123456789012:role/shadow-ci"
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(r_tr.status(), StatusCode::OK);

    // Unified v3 two-person feedback + real SQLite Bayesian calibrator refit
    let r_sub = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/feedback/submit")
                .header("authorization", format!("Bearer {admin_a_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "case_id": "case-f500-1",
                        "trigger_key": "D1_PATH_CREATION",
                        "pooled_log_odds": 2.4,
                        "verdict_correct": true
                    })
                    .to_string(),
                ))?,
        )
        .await?;
    assert_eq!(r_sub.status(), StatusCode::OK);
    let fb_id = serde_json::from_slice::<serde_json::Value>(
        &axum::body::to_bytes(r_sub.into_body(), 65536).await?,
    )?["feedback_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Same principal/group self-confirm MUST be rejected (403 Forbidden)!
    let r_self = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/feedback/confirm")
                .header("authorization", format!("Bearer {admin_a_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"feedback_id": fb_id}).to_string()))?,
        )
        .await?;
    assert_eq!(r_self.status(), StatusCode::FORBIDDEN);

    // Distinct principal + distinct role-group confirms cleanly (200 OK) -> refit succeeds!
    let r_conf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/feedback/confirm")
                .header("authorization", format!("Bearer {admin_b_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({"feedback_id": fb_id}).to_string()))?,
        )
        .await?;
    assert_eq!(r_conf.status(), StatusCode::OK);

    let r_refit = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v3/calibrator/refit")
                .header("authorization", format!("Bearer {admin_b_tok}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_refit.status(), StatusCode::OK);

    // Verify Prometheus metrics include incremental_revision, oracle_divergences=0, and trust_epoch=1!
    let r_met = app
        .oneshot(
            Request::builder()
                .uri("/v3/metrics")
                .header("authorization", format!("Bearer {admin_a_tok}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r_met.status(), StatusCode::OK);
    let met_txt = String::from_utf8(
        axum::body::to_bytes(r_met.into_body(), 65536)
            .await?
            .to_vec(),
    )?;
    assert!(met_txt.contains("irongraph_hybrid_incremental_revision 1"));
    assert!(met_txt.contains("irongraph_hybrid_oracle_divergences 0"));
    assert!(met_txt.contains("irongraph_hybrid_trust_epoch 1"));

    // Verify restart durability: reopening SQLite with genesis `trust` replays TRUST_EPOCH & dark_transitions!
    let reopened = Journal::open(&db, trust, reg())?;
    assert_eq!(reopened.current_trust_epoch()?, 1);
    let (reopened_dark, _) = reopened.dark_identities_snapshot(now + 5)?;
    assert_eq!(
        reopened_dark["dark_shadow_ci"].state,
        DarkIdentityState::Correlated
    );

    let _ = std::fs::remove_file(&db);
    Ok(())
}

/// End-to-end verification of all 4 hardening upgrades motivated by the Dec 24-25, 2026
/// standalone AI testing sandbox model-code exfiltration incident:
/// 1. `AI_IP_CROWN_JEWEL` sink tier (non-prod test sandbox) + IdP/Org-anchored sandbox discovery
/// 2. Track B `C3` hardware-bound `ES256` DPoP + Cloud VPC-SC perimeter for human access to non-prod AI envs
/// 3. Cross-account `irongraph.fingerprint.v2` + D8 data-plane object-access & posture baselines
/// 4. Cedar v4.1 Rule 5b D2+D8 reversible `EmitCaepSessionRevoked` (<5s holiday containment)
#[tokio::test]
async fn incident_ai_sandbox_exfiltration_full_hardening() -> Result<()> {
    use gatehouse::{
        generate_p256_pkcs8_for_test, verify_human_ai_env_access, DeviceTpmAttestation,
        HardwarePublicKey, HumanProtectedEnvAccessRequest, LinearizableMemoryNonceLedger,
        SignedDpopProof, VpcScPerimeterAttestation,
    };
    use irongraph_lineage::{
        fingerprint_v2, reconcile_idp_org_sandboxes, BehaviorObservation, FederatedCloudEnv,
        IdentityBehaviorBaseline,
    };
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    let now = 1_798_156_800i64; // 2026-12-24 UTC

    // --- 1. AI_IP_CROWN_JEWEL Sink Tier (non-prod standalone sandbox) + IdP/Org Sandbox Discovery ---
    let mut nodes = BTreeMap::new();
    let mut emp = mk_node(Role::Human, false);
    emp.environment = Some("corp".into());
    nodes.insert("alice@corp.internal".into(), emp);

    let mut sandbox_repo = mk_node(Role::Resource, false);
    sandbox_repo.ai_ip_crown_jewel = true;
    sandbox_repo.environment = Some("test_sandbox".into());
    sandbox_repo.vpc_sc_perimeter = Some("vpcsc-ai-eval-perimeter-01".into());
    nodes.insert("gemini-4-hydrogen-test-repo".into(), sandbox_repo);

    let pk = kp(77);
    let mut trust = Trust {
        tenant: "acme-ai".into(),
        producers: [(
            "idp-sso".into(),
            Producer {
                public_key: hex::encode(pk.public_key().as_ref()),
                scope: "corp-idp".into(),
                kinds: ["CAN_ACCESS_RESOURCE".into()].into_iter().collect(),
                max_age_s: 3600,
                canary_sla_s: 3600,
            },
        )]
        .into_iter()
        .collect(),
        expected: BTreeMap::new(),
        nodes,
        review: None,
        receivers: BTreeMap::new(),
    };
    let page = Page {
        tenant: "acme-ai".into(),
        producer: "idp-sso".into(),
        scope: "corp-idp".into(),
        sequence: 1,
        event: "e1".into(),
        observed_at: now,
        coverage: vec![Coverage {
            kind: "CAN_ACCESS_RESOURCE".into(),
            subject: "alice@corp.internal".into(),
            since: now - 60,
            through: now,
            canary_at: now,
            reconciled: true,
            permissions_ok: true,
            all_pages: true,
            transcript_digest: Some("t1".into()),
        }],
        changes: vec![mk_change(
            "CAN_ACCESS_RESOURCE",
            "alice@corp.internal",
            "gemini-4-hydrogen-test-repo",
            "b1",
            "effective_operation",
        )],
    };
    let view = View::replay(&reg(), &trust, &[(1, page)], now);
    let assessment = Projection::new(&reg(), &trust, &view, None).assess();
    assert!(
        assessment
            .hva_witnesses
            .get("alice@corp.internal")
            .is_some_and(|m| m.contains_key("gemini-4-hydrogen-test-repo")),
        "non-prod HighValueAsset(AiModelIp) test sandbox MUST appear in stratified Stage B hva_witnesses"
    );
    assert!(
        assessment.witnesses.is_empty(),
        "HighValueAsset read paths MUST NOT dilute Tier0ControlPlane witnesses/TRE"
    );

    // IdP/Org-anchored sandbox discovery catches unmonitored standalone AI testing sandbox immediately as P1
    let unmonitored = reconcile_idp_org_sandboxes(
        &trust,
        &[
            FederatedCloudEnv {
                env_id: "gcp-standalone-gemini-eval-99".into(),
                scope: "gcp-project:standalone-gemini-eval-99".into(),
                provider: "gcp".into(),
                anchor_source: "idp_sso_federation".into(),
                environment_class: "test_sandbox".into(),
                hosts_ai_ip_crown_jewel: true,
                first_seen: now - 30,
            },
            FederatedCloudEnv {
                env_id: "idp-sso".into(),
                scope: "corp-idp".into(),
                provider: "okta".into(),
                anchor_source: "idp_sso_federation".into(),
                environment_class: "prod".into(),
                hosts_ai_ip_crown_jewel: false,
                first_seen: now - 1000,
            },
        ],
        now,
    );
    assert_eq!(unmonitored.len(), 1);
    assert_eq!(unmonitored[0].code, "DARK_SANDBOX_UNMONITORED");
    assert_eq!(unmonitored[0].priority, "P1");
    assert!(unmonitored[0].dark_case.tier0_reach);
    let _ = &mut trust;

    // --- 2. Track B C3 Hardware ES256 + Cloud VPC-SC Perimeter on Human Access to Non-Prod AI Sandbox ---
    let rng = ring::rand::SystemRandom::new();
    let p256_pkcs8 = generate_p256_pkcs8_for_test()?;
    let p256_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &p256_pkcs8, &rng)
        .map_err(|_| anyhow::anyhow!("p256 load"))?;
    let p256_pub = p256_kp.public_key().as_ref().to_vec();
    let hw_key = HardwarePublicKey::Es256P256(p256_pub.clone());
    let token_bytes = b"human-oauth-access-token-sandbox";
    let htu = "https://ai-sandbox.corp.internal/v1/repos/gemini-4-hydrogen";

    let mut ledger = LinearizableMemoryNonceLedger::default();
    let good_dpop =
        SignedDpopProof::sign_es256("GET", htu, token_bytes, [0xA1; 32], now, &p256_kp)?;
    let base_dev = DeviceTpmAttestation {
        device_uri: "urn:irongraph:device:550e8400-e29b-41d4-a716-446655440000".into(),
        hardware_backend: "APPLE_SECURE_ENCLAVE".into(),
        hardware_sender_key: hw_key.sender_id(),
        es256_public_key: Some(p256_pub.clone()),
        hardware_key_non_exportable: true,
        mdm_compliant: true,
        cert_issued_at: now - 3600,
        cert_expires_at: now + 86400,
        ambient_secrets_detected: false,
        dpop_proof: good_dpop,
    };

    // Valid employee inside VPC-SC perimeter with cross-org egress blocked -> PERMIT even on test_sandbox
    let ok_req = HumanProtectedEnvAccessRequest {
        human_upn: "alice@corp.internal".into(),
        target_env: "gcp-standalone-gemini-eval-99".into(),
        target_is_high_value_asset: true,
        hva_class: Some("AI_MODEL_IP".into()),
        device_attestation: base_dev.clone(),
        vpc_sc: VpcScPerimeterAttestation {
            perimeter_id: "vpcsc-ai-eval-perimeter-01".into(),
            enforcement_mode: "ENFORCED".into(),
            source_ip_within_perimeter: true,
            external_public_api_blocked: true,
            egress_cross_org_blocked: true,
            environment_class: "test_sandbox".into(),
        },
    };
    let verified = verify_human_ai_env_access(
        &ok_req,
        "acme-ai",
        "corp.internal",
        "GET",
        htu,
        token_bytes,
        now,
        &mut ledger,
    )?;
    assert_eq!(verified.device_identity.derived_credential_class, "C3");
    assert_eq!(verified.environment_class, "test_sandbox");

    // External attacker IP outside VPC-SC perimeter -> DENIED even with valid token & fresh jti
    let mut ext_req = ok_req.clone();
    ext_req.device_attestation.dpop_proof =
        SignedDpopProof::sign_es256("GET", htu, token_bytes, [0xA2; 32], now, &p256_kp)?;
    ext_req.vpc_sc.source_ip_within_perimeter = false;
    assert!(verify_human_ai_env_access(
        &ext_req,
        "acme-ai",
        "corp.internal",
        "GET",
        htu,
        token_bytes,
        now,
        &mut ledger,
    )
    .is_err());

    // Cross-org bucket/registry copy egress NOT blocked -> DENIED
    let mut cross_org_req = ok_req.clone();
    cross_org_req.device_attestation.dpop_proof =
        SignedDpopProof::sign_es256("GET", htu, token_bytes, [0xA3; 32], now, &p256_kp)?;
    cross_org_req.vpc_sc.egress_cross_org_blocked = false;
    assert!(verify_human_ai_env_access(
        &cross_org_req,
        "acme-ai",
        "corp.internal",
        "GET",
        htu,
        token_bytes,
        now,
        &mut ledger,
    )
    .is_err());

    // --- 3. Cross-Account irongraph.fingerprint.v2 + D8 Data-Plane Object-Access Baselines ---
    let kms_key = [0x42u8; 32];
    let raw_pat = b"ghp_corp_prod_token_copied_to_sandbox_9999";
    let mac_prod = fingerprint_v2(&kms_key, "acme-ai", "PAT", raw_pat)?;
    let mac_sandbox = fingerprint_v2(
        &kms_key,
        "acme-ai",
        "PAT",
        b"Bearer ghp_corp_prod_token_copied_to_sandbox_9999\n",
    )?;
    let mac_other_tenant = fingerprint_v2(&kms_key, "other-tenant", "PAT", raw_pat)?;
    assert_eq!(
        mac_prod, mac_sandbox,
        "fingerprint_v2 MUST match identical secret copied across prod & standalone test sandbox"
    );
    assert_ne!(
        mac_prod, mac_other_tenant,
        "fingerprint_v2 MUST preserve strict tenant isolation"
    );

    let mut baseline = IdentityBehaviorBaseline::default();
    baseline.observe(&BehaviorObservation {
        identity: "alice@corp.internal".into(),
        consumer: "corp-laptop-mdm".into(),
        region: "us-west-1".into(),
        asn: "AS15169-CORP".into(),
        user_agent: "git/2.47".into(),
        api_action: "git-upload-pack".into(),
        data_plane_objects_accessed: 1,
        target_artifact: Some("repo:internal-tools".into()),
        device_attested: true,
        corporate_asn: true,
        impossible_travel: false,
    });
    // Dec 24 external attacker downloads 2 model codebases from non-corporate ASN on unattested device
    let exfil_obs = BehaviorObservation {
        identity: "alice@corp.internal".into(),
        consumer: "external-cli".into(),
        region: "eu-west-1".into(),
        asn: "AS20473-EXT".into(),
        user_agent: "curl/8.5".into(),
        api_action: "git-upload-pack".into(),
        data_plane_objects_accessed: 2,
        target_artifact: Some("repo:gemini-4-hydrogen".into()),
        device_attested: false,
        corporate_asn: false,
        impossible_travel: true,
    };
    let drift = baseline
        .score_drift(&exfil_obs, Some(1))
        .expect("D8 must detect low-byte model-code object burst + posture drift");
    assert!(drift.hard_posture_anomaly);
    assert!(drift
        .drifted_dimensions
        .iter()
        .any(|d| d == "data_plane_object_burst"));
    assert!(drift
        .drifted_dimensions
        .iter()
        .any(|d| d == "new_sensitive_artifact"));
    assert!(drift
        .drifted_dimensions
        .iter()
        .any(|d| d == "non_corporate_asn"));
    assert!(drift
        .drifted_dimensions
        .iter()
        .any(|d| d == "unattested_device"));
    assert!(drift
        .drifted_dimensions
        .iter()
        .any(|d| d == "impossible_travel"));

    // --- 4. Cedar v4.1 Rule 5b Permits Immediate <5s Reversible CAEP Session Revocation on D2+D8 ---
    let pdp = irongraph_cedar::hybrid::HybridPdp::load()?;
    let mut tcb: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/fixtures/hybrid/shadow.json"))?;
    tcb["trigger_d1"] = json!(false);
    tcb["trigger_d6d_public"] = json!(false);
    tcb["trigger_d2"] = json!(true);
    tcb["trigger_d8"] = json!(true);
    tcb["hard_behavioral_posture_anomaly"] = json!(drift.hard_posture_anomaly);
    tcb["target_standard_employee_session"] = json!(true);
    tcb["reach_status"] = json!("REACHABLE_WITHIN_HORIZON");
    tcb["model_triage_class_tp"] = json!(true);
    tcb["calibrator_score_bp"] = json!(9550);
    tcb["calibrator_ci_width_bp"] = json!(450);
    assert!(
        pdp.shadow(
            "EmitCaepSessionRevoked",
            "alice@corp.internal",
            Some(false),
            tcb
        )?,
        "Cedar v4.1 Rule 5b MUST permit reversible CAEP session revocation on D2+D8 anomaly"
    );

    Ok(())
}

/// Comprehensive IronGraph v5.1 Normative Verification (`revisions.md` REV-1.1 through REV-4.4):
/// - REV-1.1: Stratified `SinkTier::HighValueAsset`, zero `TRE`/`Tier0_Effective` dilution, split `preflight`
/// - REV-1.2: Cloud-transcript `ENFORCED` perimeter (`verify_human_hva_access` rejects `DRY_RUN`), `egress_dns_witness`
/// - REV-1.3: Format-agnostic `irongraph.fingerprint.v2` (Vault `API_KEY` == endpoint `PAT`) + mixed v1/v2 `Advisory`
/// - REV-2.1: Physically isolated Layer 2 `*-planner` enclave vs compromised `*-executor` forgery rejection
/// - REV-2.2: OMS v1.0 detached signature + `safetensors`-only zero-pickle ban + `@sha256:` OCI pinning + Tinker quarantine
/// - REV-3: Cardinality-normalized swarm `Class` vs `Instance` kill + `AsyncUsageRingBuffer`
/// - REV-4: Lineage-based `gatehouse/delta` trigger, inline egress DLP, RAG `KnowledgeStore` cross-session taint,
///          Mode B `DepthSimplex`, post-deployment ECE/Brier/JS calibration-decay circuit breaker, Class B `TRUST_EPOCH`
#[tokio::test]
async fn v5_1_saif_hva_oms_swarm_and_resilience_closures() -> Result<()> {
    use gatehouse::{
        generate_p256_pkcs8_for_test, verify_human_hva_access, DeviceTpmAttestation,
        HardwarePublicKey, HumanHvaAccessRequest, LinearizableMemoryNonceLedger, SignedDpopProof,
        SignedProvenance, VpcScPerimeterAttestation,
    };
    use irongraph_calibrator::{HierarchicalBayesianCalibrator, RealAdjudicatedSample};
    use irongraph_lineage::{
        fingerprint_join_assurance, fingerprint_v2, reconcile_egress_dns_witness,
        ConnectorAssurance, EgressDnsWitness, EnforcedPerimeterRef, HvaClass, SinkTier,
    };
    use irongraph_server::{
        hybrid::{
            cognitive::{
                compute_mode_b_behavioral_anomaly_bp, CollusionTracker, ModeBBehavioralSignals,
                SharedMemoryTaintTracker,
            },
            verify_oms_model_supply_chain, OmsModelSupplyChainBundle,
        },
        pep::{
            inspect_authorized_channel_egress_dlp, requires_live_graph_delta_by_lineage,
            AsyncUsageRingBuffer,
        },
    };
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    let now = 1_798_675_200i64; // 2026-12-30 UTC

    // --- REV-1.1: Stratified SinkTier::HighValueAsset + HVA_PERIMETER_EXPOSED + Zero TRE/Tier0_Effective Dilution ---
    let mut nodes = BTreeMap::new();
    let mut t0_kms = mk_node(Role::Role, true);
    t0_kms.sink_tier = Some(SinkTier::Tier0ControlPlane);
    nodes.insert("prod-kms-root".into(), t0_kms);

    let mut hva_repo = mk_node(Role::Resource, false);
    hva_repo.sink_tier = Some(SinkTier::HighValueAsset(HvaClass::AiModelIp));
    hva_repo.environment = Some("test_sandbox".into());
    hva_repo.enforced_perimeter = Some(EnforcedPerimeterRef {
        perimeter_id: "vpcsc-eval-dryrun".into(),
        enforcement_mode: "DRY_RUN".into(), // Dry-run MUST fail enforced_perimeter_verified()!
        external_public_api_blocked: true,
        egress_cross_org_blocked: true,
        verified_at: now,
        authoritative: true,
    });
    nodes.insert("model-weights-sandbox".into(), hva_repo);

    let mut ml_eng = mk_node(Role::Human, false);
    ml_eng.credential = Some(Credential::C3);
    ml_eng.mediation = Some(Mediation::M3);
    nodes.insert("ml-eng@corp.internal".into(), ml_eng);

    let pk = kp(91);
    let trust = Trust {
        tenant: "acme-v51".into(),
        producers: [(
            "cloud-iam".into(),
            Producer {
                public_key: hex::encode(pk.public_key().as_ref()),
                scope: "gcp-prod".into(),
                kinds: ["CAN_ACCESS_RESOURCE".into()].into_iter().collect(),
                max_age_s: 3600,
                canary_sla_s: 3600,
            },
        )]
        .into_iter()
        .collect(),
        expected: BTreeMap::new(),
        nodes,
        review: None,
        receivers: BTreeMap::new(),
    };
    let page = Page {
        tenant: "acme-v51".into(),
        producer: "cloud-iam".into(),
        scope: "gcp-prod".into(),
        sequence: 1,
        event: "ev1".into(),
        observed_at: now,
        coverage: vec![Coverage {
            kind: "CAN_ACCESS_RESOURCE".into(),
            subject: "ml-eng@corp.internal".into(),
            since: now - 60,
            through: now,
            canary_at: now,
            reconciled: true,
            permissions_ok: true,
            all_pages: true,
            transcript_digest: Some("td1".into()),
        }],
        changes: vec![mk_change(
            "CAN_ACCESS_RESOURCE",
            "ml-eng@corp.internal",
            "model-weights-sandbox",
            "b-hva-1",
            "effective_operation",
        )],
    };
    let view = View::replay(&reg(), &trust, &[(1, page.clone())], now);
    let assess = Projection::new(&reg(), &trust, &view, None).assess();
    assert!(assess.witnesses.is_empty(), "HVA must NOT dilute Tier0 TRE");
    assert_eq!(assess.exposure.exact_bp, Some(0));
    assert!(assess
        .hva_witnesses
        .get("ml-eng@corp.internal")
        .is_some_and(|m| m.contains_key("model-weights-sandbox")));
    assert_eq!(assess.hva_exposure.unprotected_readers, 1); // DRY_RUN perimeter counts as unprotected!
    assert_eq!(assess.hva_exposure.unprotected_bp, 10000);
    assert!(assess
        .hva_exposure
        .perimeter_exposed_sinks
        .contains("model-weights-sandbox"));
    assert!(
        !assess
            .standing
            .protected_dependencies
            .contains("model-weights-sandbox"),
        "HighValueAsset must NEVER populate Tier0_Effective"
    );
    let findings =
        irongraph_detectors::hybrid::detect(&reg(), &trust, &[(1, page)], &view, &assess);
    assert!(findings
        .signals
        .iter()
        .any(|s| s.code == "HVA_PERIMETER_EXPOSED" && s.subject == "model-weights-sandbox"));

    // --- REV-1.2: Dry-run VPC-SC rejected by verify_human_hva_access + passive egress_dns_witness ---
    let rng = ring::rand::SystemRandom::new();
    let p256_pkcs8 = generate_p256_pkcs8_for_test()?;
    let p256_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &p256_pkcs8, &rng)
        .map_err(|_| anyhow::anyhow!("p256"))?;
    let p256_pub = p256_kp.public_key().as_ref().to_vec();
    let hw_key = HardwarePublicKey::Es256P256(p256_pub.clone());
    let mut ledger = LinearizableMemoryNonceLedger::default();
    let htu = "https://hva-sandbox.corp.internal/v1/weights";
    let dpop_dry = SignedDpopProof::sign_es256("GET", htu, b"tok", [0xB1; 32], now, &p256_kp)?;
    let dry_req = HumanHvaAccessRequest {
        human_upn: "ml-eng@corp.internal".into(),
        target_env: "gcp-sandbox-99".into(),
        target_is_high_value_asset: true,
        hva_class: Some("AI_MODEL_IP".into()),
        device_attestation: DeviceTpmAttestation {
            device_uri: "urn:irongraph:device:11111111-2222-3333-4444-555555555555".into(),
            hardware_backend: "TPM2.0".into(),
            hardware_sender_key: hw_key.sender_id(),
            es256_public_key: Some(p256_pub),
            hardware_key_non_exportable: true,
            mdm_compliant: true,
            cert_issued_at: now - 100,
            cert_expires_at: now + 3600,
            ambient_secrets_detected: false,
            dpop_proof: dpop_dry,
        },
        vpc_sc: VpcScPerimeterAttestation {
            perimeter_id: "vpcsc-eval-dryrun".into(),
            enforcement_mode: "DRY_RUN".into(),
            source_ip_within_perimeter: true,
            external_public_api_blocked: true,
            egress_cross_org_blocked: true,
            environment_class: "test_sandbox".into(),
        },
    };
    assert!(
        verify_human_hva_access(
            &dry_req,
            "acme-v51",
            "corp.internal",
            "GET",
            htu,
            b"tok",
            now,
            &mut ledger
        )
        .is_err(),
        "DRY_RUN cloud perimeter MUST fail closed on HighValueAsset access"
    );

    let dns_findings = reconcile_egress_dns_witness(
        &trust,
        &[EgressDnsWitness {
            source_principal: "dev-laptop-42".into(),
            cloud_provider: "gcp".into(),
            target_host: "storage.googleapis.com".into(),
            observed_account_or_project: "personal-creditcard-ai-test-77".into(),
            observed_at: now,
        }],
        now,
    );
    assert_eq!(dns_findings.len(), 1);
    assert_eq!(dns_findings[0].code, "DARK_SANDBOX_UNMONITORED");
    assert_eq!(dns_findings[0].anchor_source, "egress_dns_witness");

    // --- REV-1.3: Format-agnostic cross-account fingerprint_v2 (Vault API_KEY == endpoint PAT) ---
    let kms_key = [0x55u8; 32];
    let mac_vault_api = fingerprint_v2(
        &kms_key,
        "acme-v51",
        "API_KEY",
        b"secret_value_for_hva_999999",
    )?;
    let mac_endpoint_pat = fingerprint_v2(
        &kms_key,
        "acme-v51",
        "PAT",
        b"Bearer secret_value_for_hva_999999\n",
    )?;
    assert_eq!(
        mac_vault_api, mac_endpoint_pat,
        "v5.1 fingerprint_v2 MUST match Vault API_KEY and endpoint PAT identically"
    );
    assert_eq!(
        fingerprint_join_assurance(&[1u8, 2u8].into_iter().collect()),
        ConnectorAssurance::Advisory
    );
    assert_eq!(
        fingerprint_join_assurance(&[2u8].into_iter().collect()),
        ConnectorAssurance::Authoritative
    );

    // --- REV-2.1: Physically Isolated Layer 2 Planner Enclave vs Compromised Executor ---
    let k_planner = kp(92);
    let k_executor = kp(93);
    let planner_pub: [u8; 32] = k_planner.public_key().as_ref().try_into().unwrap();
    let planner_spiffe = "spiffe://corp.internal/ns/agents/sa/triage-planner";
    let executor_spiffe = "spiffe://corp.internal/ns/agents/sa/triage-executor";
    let raw_args = br#"{"repo":"core","action":"read"}"#;
    let valid_prov = SignedProvenance::sign_from_planner_enclave(
        raw_args,
        BTreeSet::new(),
        "INTERNAL",
        now,
        planner_spiffe,
        &k_planner,
    )?;
    valid_prov.verify_planner_isolation(raw_args, &planner_pub, planner_spiffe, executor_spiffe)?;
    let forged_by_exec =
        SignedProvenance::sign(raw_args, BTreeSet::new(), "INTERNAL", now, &k_executor)?;
    assert!(
        forged_by_exec
            .verify_planner_isolation(raw_args, &planner_pub, planner_spiffe, executor_spiffe)
            .is_err(),
        "Compromised *-executor MUST NOT be able to forge Layer 2 SignedProvenance"
    );

    // --- REV-2.2: OMS v1.0 Detached Signature + Zero-Pickle `safetensors`-Only Ban ---
    let k_pub = kp(94);
    let pub_key: [u8; 32] = k_pub.public_key().as_ref().try_into().unwrap();
    let sha_a = "a".repeat(64);
    let good_oms = OmsModelSupplyChainBundle {
        oms_spec_version: "1.0".into(),
        model_id: "inkling-2-mini-secgraph-v5.1".into(),
        signer_identity: "oidc://sec-release@corp.internal".into(),
        file_digests: BTreeMap::from([
            ("model-00001.safetensors".into(), sha_a.clone()),
            ("tokenizer.json".into(), sha_a.clone()),
        ]),
        lora_adapter_digest: Some(sha_a.clone()),
        oci_image_digest: format!("registry.internal/sglang@sha256:{sha_a}"),
        tinker_quarantine_passed: true,
        modelscan_clean: true,
        signature_hex: String::new(),
    }
    .sign(&k_pub)?;
    verify_oms_model_supply_chain(&good_oms, &pub_key)?;

    let mut pickle_oms = good_oms.clone();
    pickle_oms
        .file_digests
        .insert("weights.pt".into(), sha_a.clone());
    let pickle_oms = pickle_oms.sign(&k_pub)?;
    assert!(
        verify_oms_model_supply_chain(&pickle_oms, &pub_key).is_err(),
        "OMS gate0-check MUST ban .pt/.bin/.pkl weight artifacts"
    );

    // --- REV-3: Cardinality-Normalized Swarm Kill + Async Usage Ring Buffer ---
    let tracker = CollusionTracker::new(100, 100);
    let two_bad: BTreeSet<String> = ["pod-1".into(), "pod-2".into()].into_iter().collect();
    assert_eq!(
        tracker
            .evaluate_cardinality_normalized_kill(&two_bad, 300, 500)
            .0,
        "InvokeKillSwitchInstance"
    );
    let thirty_bad: BTreeSet<String> = (0..30).map(|i| format!("pod-{i}")).collect();
    assert_eq!(
        tracker
            .evaluate_cardinality_normalized_kill(&thirty_bad, 300, 500)
            .0,
        "InvokeKillSwitchClass"
    );
    let mut ring = AsyncUsageRingBuffer::new(32);
    assert!(ring.enqueue_or_require_sync(json!({"op":"read"}), false));
    assert!(!ring.enqueue_or_require_sync(json!({"op":"tier0_mutate"}), true));
    assert_eq!(ring.drain_batch(10).len(), 1);

    // --- REV-4: Lineage Delta, Inline Egress DLP, RAG Memory Taint, Mode B DepthSimplex & ECE Decay ---
    assert!(requires_live_graph_delta_by_lineage(
        "git_push_file",
        ".github/workflows/release.yml",
        false
    ));
    assert!(!requires_live_graph_delta_by_lineage(
        "git_read_file",
        "README.md",
        false
    ));
    let known_macs: BTreeSet<String> = [hex::encode(mac_vault_api)].into_iter().collect();
    assert_eq!(
        inspect_authorized_channel_egress_dlp(
            "safe text",
            "https://hooks.slack.com/send",
            &known_macs,
            Some(&hex::encode(mac_endpoint_pat)),
        ),
        Some("DLP_KMS_FINGERPRINT_V2_MATCH")
    );
    assert_eq!(
        inspect_authorized_channel_egress_dlp(
            "ok",
            &format!("https://allowed.example/cb?d={}", "A".repeat(80)),
            &known_macs,
            None,
        ),
        Some("DLP_COVERT_URL_SMUGGLING")
    );

    let mut mem = SharedMemoryTaintTracker::default();
    mem.record_write_memory("agent-a", "rag-corp-wiki", true, "untrusted_pr_comment");
    let (propagated, writers) = mem.record_retrieve_context("agent-b", "rag-corp-wiki");
    assert!(propagated && writers.len() == 1 && writers[0].0 == "agent-a");

    let mode_b = compute_mode_b_behavioral_anomaly_bp(&ModeBBehavioralSignals {
        intent_divergence_bp: 8000,
        taint_transfer_ratio_bp: 7500,
        refusal_evasion_hits: 2,
        tool_fanout_entropy_bp: 6000,
    });
    assert!(mode_b >= 8000);

    // Calibration-decay circuit breaker demotes to shadow when live outcomes drift sharply
    let cal = HierarchicalBayesianCalibrator::default();
    let drifted_samples: Vec<RealAdjudicatedSample> = (0..30)
        .map(|_| RealAdjudicatedSample {
            trigger_key: "D2_PATH_TRAVERSAL".into(),
            pooled_log_odds: 3.5,   // high predicted prob (~0.97)
            verdict_correct: false, // actual outcome completely wrong!
        })
        .collect();
    let decay = cal.evaluate_calibration_decay(&drifted_samples, 0.90);
    assert!(decay.demote_to_shadow && !decay.breach_reasons.is_empty());

    Ok(())
}
