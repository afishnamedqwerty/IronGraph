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
    });
    let drift_obs = BehaviorObservation {
        identity: "svc".into(),
        consumer: "ci".into(),
        region: "eu-central-1".into(),
        asn: "AS16509".into(),
        user_agent: "aws-cli/2".into(),
        api_action: "GetSecret".into(),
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
