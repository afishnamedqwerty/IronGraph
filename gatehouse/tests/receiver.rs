use gatehouse::*;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sha2::{Digest, Sha256};

fn public(k: &Ed25519KeyPair) -> Key {
    k.public_key().as_ref().try_into().unwrap()
}
#[test]
fn approval_exactness_replay_and_class_suspension() {
    let [issuer, sender, a, b, graph, resource] =
        [1, 2, 3, 4, 5, 6].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());
    let db = std::env::temp_dir().join(format!(
        "gatehouse-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut receiver = Receiver::open(&db).unwrap();
    let mut policy = Policy {
        tenant: "demo".into(),
        audience: "release".into(),
        epoch: 3,
        expires: 500,
        issuer: public(&issuer),
        graph_key: public(&graph),
        approvers: [public(&a), public(&b)].into(),
        tools: [(
            "deploy".into(),
            Tool {
                manifest: [1; 32],
                requires_approval: true,
                tier0: true,
                allowed: [(
                    "alice".into(),
                    "job".into(),
                    "prod".into(),
                    "release-svc".into(),
                    "publish".into(),
                )]
                .into(),
            },
        )]
        .into(),
    };
    let proof = |i| {
        let authority = Signed::sign(
            "demo",
            "release",
            10,
            60,
            Authority {
                context: "build".into(),
                subject: "alice".into(),
                class: "job".into(),
                runtime: format!("instance{i}"),
                tool: "deploy".into(),
                manifest: [1; 32],
                downstream: "release-svc".into(),
                operation: "publish".into(),
                target: "prod".into(),
                args_digest: Sha256::digest(b"args").into(),
                sender: public(&sender),
                policy_epoch: 3,
                graph_revision: 8,
                nonce: [i; 32],
                protected: true,
            },
            &graph,
        )
        .unwrap();
        let task = Task {
            authority_digest: hash(&authority.body).unwrap(),
            tenant: "demo".into(),
            audience: "release".into(),
            subject: "alice".into(),
            class: "job".into(),
            instance: format!("instance{i}"),
            sender: public(&sender),
            tool: "deploy".into(),
            manifest: [1; 32],
            target: "prod".into(),
            args_digest: Sha256::digest(b"args").into(),
            policy_epoch: 3,
            graph_revision: 8,
            nonce: [i; 32],
            issued: 10,
            expires: 60,
        };
        let sign = |k: &Ed25519KeyPair, p| k.sign(&task.message(p).unwrap()).as_ref().to_vec();
        Proof {
            authority,
            issuer: sign(&issuer, "issue"),
            sender: sign(&sender, "invoke"),
            approvals: vec![
                (public(&a), sign(&a, "approve")),
                (public(&b), sign(&b, "approve")),
            ],
            approval_grant: None,
            task,
        }
    };
    let actual = || Invocation {
        downstream: "release-svc",
        operation: "publish",
        context: "build",
        authenticated_sender: public(&sender),
        tool: "deploy",
        target: "prod",
        args: b"args",
        graph_revision: 8,
        manifest: [1; 32],
    };
    let p = proof(1);
    assert!(receiver
        .authorize(
            &policy,
            &p,
            Invocation {
                authenticated_sender: public(&a),
                ..actual()
            },
            11
        )
        .is_err());
    for bad in [
        Invocation {
            downstream: "wrong",
            ..actual()
        },
        Invocation {
            operation: "read",
            ..actual()
        },
        Invocation {
            context: "another",
            ..actual()
        },
    ] {
        assert!(receiver
            .execute(&policy, &p, bad, 11, &a, |_, _| panic!("unexpected effect"))
            .is_err());
    }
    let mut changed = p.clone();
    changed.authority.body.downstream = "wrong".into();
    assert!(receiver.authorize(&policy, &changed, actual(), 11).is_err());
    let mut dup = p.clone();
    dup.approvals[1] = dup.approvals[0].clone();
    assert!(receiver.authorize(&policy, &dup, actual(), 11).is_err());
    assert!(receiver
        .authorize(
            &policy,
            &p,
            Invocation {
                args: b"changed",
                ..actual()
            },
            11
        )
        .is_err());
    assert!(receiver
        .authorize(
            &policy,
            &p,
            Invocation {
                graph_revision: 9,
                ..actual()
            },
            11
        )
        .is_err());
    assert!(receiver.authorize(&policy, &p, actual(), 60).is_err());
    policy.audience = "other".into();
    assert!(receiver.authorize(&policy, &p, actual(), 11).is_err());
    policy.audience = "release".into();
    assert!(receiver
        .execute(&policy, &p, actual(), 11, &a, |_, _| panic!(
            "approver cannot confirm its own effect"
        ))
        .is_err());
    let outcome = receiver
        .execute(&policy, &p, actual(), 11, &resource, |_, _| {
            Ok(("provider-1".into(), true))
        })
        .unwrap();
    outcome
        .verify("demo", "irongraph", 12, 300, &public(&resource))
        .unwrap();
    assert_eq!(outcome.body.downstream, "release-svc");
    let mut replica = Receiver::open(&db).unwrap();
    assert!(replica.authorize(&policy, &p, actual(), 11).is_err());
    assert!(receiver.authorize(&policy, &p, actual(), 11).is_err());
    let kill = |key| {
        Signed::sign(
            "demo",
            "release",
            11,
            61,
            Containment {
                scope: "class".into(),
                target: "job".into(),
                epoch: 4,
                plan: [8; 32],
                reason: "approved".into(),
            },
            key,
        )
        .unwrap()
    };
    assert!(receiver
        .contain(
            &policy,
            [(&public(&a), &kill(&a)), (&public(&a), &kill(&a))],
            12
        )
        .is_err());
    receiver
        .contain(
            &policy,
            [(&public(&a), &kill(&a)), (&public(&b), &kill(&b))],
            12,
        )
        .unwrap();
    assert!(receiver.suspend("demo", Scope::Class, "job", 3).is_err());
    assert!(receiver
        .authorize(&policy, &proof(2), actual(), 12)
        .is_err());
    // Test quorum-gated monotonic epoch recovery (`recover`) + signed Policy + failure receipt on executor Err
    let rec_cmd = |key| {
        Signed::sign(
            "demo",
            "release",
            12,
            62,
            Containment {
                scope: "class".into(),
                target: "job".into(),
                epoch: 5,
                plan: [9; 32],
                reason: "RECOVER:incident-resolved".into(),
            },
            key,
        )
        .unwrap()
    };
    receiver
        .recover(
            &policy,
            [(&public(&a), &rec_cmd(&a)), (&public(&b), &rec_cmd(&b))],
            13,
        )
        .unwrap();
    let mut p_rec = proof(4);
    policy.epoch = 5;
    p_rec.authority = Signed::sign(
        "demo",
        "release",
        10,
        60,
        Authority {
            policy_epoch: 5,
            ..p_rec.authority.body.clone()
        },
        &graph,
    )
    .unwrap();
    p_rec.task.authority_digest = hash(&p_rec.authority.body).unwrap();
    p_rec.task.policy_epoch = 5;
    p_rec.issuer = issuer
        .sign(&p_rec.task.message("issue").unwrap())
        .as_ref()
        .to_vec();
    p_rec.sender = sender
        .sign(&p_rec.task.message("invoke").unwrap())
        .as_ref()
        .to_vec();
    p_rec.approvals = vec![
        (
            public(&a),
            a.sign(&p_rec.task.message("approve").unwrap())
                .as_ref()
                .to_vec(),
        ),
        (
            public(&b),
            b.sign(&p_rec.task.message("approve").unwrap())
                .as_ref()
                .to_vec(),
        ),
    ];
    let err_receipt = receiver
        .execute(&policy, &p_rec, actual(), 14, &resource, |_, _| {
            anyhow::bail!("simulated downstream crash")
        })
        .unwrap();
    assert!(!err_receipt.body.succeeded);
    err_receipt
        .verify("demo", "irongraph", 14, 300, &public(&resource))
        .unwrap();
    // Verify signed Policy envelope domain separation
    let signed_pol = Signed::sign("demo", "release", 10, 120, policy.clone(), &graph).unwrap();
    signed_pol
        .verify("demo", "release", 14, 180, &public(&graph))
        .unwrap();
    assert!(receiver.prune_expired(500).unwrap() >= 2);
    drop(receiver);
    assert!(replica.authorize(&policy, &proof(3), actual(), 12).is_err());
    drop(replica);
    std::fs::remove_file(db).unwrap();
}

/// Defect 11 / Gatehouse v2 Fix 1 acceptance test:
/// 100 concurrent tasks arriving out-of-order across 20 revisions: ZERO false rejections,
/// ZERO replays; out-of-window tasks rejected; tasks preceding a subject revocation rejected.
#[test]
fn defect_11_100_concurrent_tasks_across_20_revisions_and_revocation_pinning() {
    let [issuer, sender, a, b, graph] =
        [11, 12, 13, 14, 15].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());
    let db = std::env::temp_dir().join(format!(
        "gatehouse-v2-win-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut receiver = Receiver::open(&db).unwrap();
    let policy = Policy {
        tenant: "acme".into(),
        audience: "mcp-gw".into(),
        epoch: 1,
        expires: 2000,
        issuer: public(&issuer),
        graph_key: public(&graph),
        approvers: [public(&a), public(&b)].into(),
        tools: [(
            "query".into(),
            Tool {
                manifest: [9; 32],
                requires_approval: false,
                tier0: false,
                allowed: [(
                    "agent-1".into(),
                    "worker".into(),
                    "crm".into(),
                    "crm-ro".into(),
                    "read".into(),
                )]
                .into(),
            },
        )]
        .into(),
    };

    let make_proof = |id: u32, rev: u64, issued: i64| {
        let mut nonce = [0u8; 32];
        nonce[0..4].copy_from_slice(&id.to_be_bytes());
        let authority = Signed::sign(
            "acme",
            "mcp-gw",
            issued,
            issued + 120,
            Authority {
                context: "ctx".into(),
                subject: "agent-1".into(),
                class: "worker".into(),
                runtime: format!("inst-{id}"),
                tool: "query".into(),
                manifest: [9; 32],
                downstream: "crm-ro".into(),
                operation: "read".into(),
                target: "crm".into(),
                args_digest: Sha256::digest(b"args").into(),
                sender: public(&sender),
                policy_epoch: 1,
                graph_revision: rev,
                nonce,
                protected: false,
            },
            &graph,
        )
        .unwrap();
        let task = Task {
            authority_digest: hash(&authority.body).unwrap(),
            tenant: "acme".into(),
            audience: "mcp-gw".into(),
            subject: "agent-1".into(),
            class: "worker".into(),
            instance: format!("inst-{id}"),
            sender: public(&sender),
            tool: "query".into(),
            manifest: [9; 32],
            target: "crm".into(),
            args_digest: Sha256::digest(b"args").into(),
            policy_epoch: 1,
            graph_revision: rev,
            nonce,
            issued,
            expires: issued + 120,
        };
        let sign = |k: &Ed25519KeyPair, p| k.sign(&task.message(p).unwrap()).as_ref().to_vec();
        Proof {
            authority,
            issuer: sign(&issuer, "issue"),
            sender: sign(&sender, "invoke"),
            approvals: vec![],
            approval_grant: None,
            task,
        }
    };

    // 100 concurrent tasks across revisions 100..120 arriving in interleaved/reverse order!
    let mut proofs = Vec::with_capacity(100);
    for i in 0u32..100 {
        let rev = 119 - (i as u64 % 20); // 119 down to 100 interleaved
        proofs.push((rev, make_proof(i + 1, rev, 100)));
    }
    for (rev, p) in &proofs {
        let inv = Invocation {
            authenticated_sender: public(&sender),
            downstream: "crm-ro",
            operation: "read",
            context: "ctx",
            tool: "query",
            target: "crm",
            args: b"args",
            graph_revision: *rev,
            manifest: [9; 32],
        };
        receiver
            .authorize(&policy, p, inv, 110)
            .expect("concurrent task within revision window must succeed");
        // Immediate replay of the exact same nonce MUST fail!
        assert!(receiver.authorize(&policy, p, inv, 110).is_err());
    }

    // Task far below the 50-revision / 120s window MUST fail!
    receiver.set_revision_window(50, 120);
    let too_old = make_proof(500, 10, 10);
    let old_inv = Invocation {
        authenticated_sender: public(&sender),
        downstream: "crm-ro",
        operation: "read",
        context: "ctx",
        tool: "query",
        target: "crm",
        args: b"args",
        graph_revision: 10,
        manifest: [9; 32],
    };
    let latest = make_proof(501, 200, 300);
    let latest_inv = Invocation {
        graph_revision: 200,
        ..old_inv
    };
    receiver
        .authorize(&policy, &latest, latest_inv, 310)
        .unwrap();
    assert!(receiver.authorize(&policy, &too_old, old_inv, 310).is_err());

    // Subject revocation pinned at revision 195 rejects a task at revision 194 even inside window!
    receiver
        .revoke_subject_at_revision("acme", "mcp-gw", "agent-1", 195)
        .unwrap();
    let pre_rev = make_proof(502, 194, 300);
    assert!(receiver
        .authorize(
            &policy,
            &pre_rev,
            Invocation {
                graph_revision: 194,
                ..old_inv
            },
            310,
        )
        .is_err());
    let post_rev = make_proof(503, 195, 300);
    receiver
        .authorize(
            &policy,
            &post_rev,
            Invocation {
                graph_revision: 195,
                ..old_inv
            },
            310,
        )
        .unwrap();

    drop(receiver);
    std::fs::remove_file(db).unwrap();
}

/// Gatehouse v2 Fixes 2, 3, 4, 5 + Standards-aligned Gateway (Txn-Token draft-11,
/// AuthZEN 1.0 + COAZ-MCP + RFC 8707, ID-JAG draft-06, SSF/CAEP 1.0 fan-out, M1 Egress Proxy).
#[test]
fn gatehouse_v2_approval_grant_distributed_ledger_ssf_fanout_and_protocol_gateway() {
    use std::collections::{BTreeMap, BTreeSet};

    let [issuer, sender, a, b, graph] =
        [21, 22, 23, 24, 25].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());

    // Fix 2: Distributed linearizable nonce ledger rejects replay & prunes expired
    let mut ledger = LinearizableMemoryNonceLedger::default();
    ledger.try_consume("t1", "aud1", [7; 32], 100, 50).unwrap();
    assert!(ledger.try_consume("t1", "aud1", [7; 32], 100, 60).is_err());
    assert_eq!(ledger.prune_expired(450).unwrap(), 1);

    // Fix 3: 15-min ApprovalGrant decoupled from 60s Task
    let db = std::env::temp_dir().join(format!(
        "gatehouse-v2-grant-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut receiver = Receiver::open(&db).unwrap();
    let policy = Policy {
        tenant: "acme".into(),
        audience: "release".into(),
        epoch: 1,
        expires: 5000,
        issuer: public(&issuer),
        graph_key: public(&graph),
        approvers: [public(&a), public(&b)].into(),
        tools: [(
            "deploy".into(),
            Tool {
                manifest: [3; 32],
                requires_approval: true,
                tier0: true,
                allowed: [(
                    "alice".into(),
                    "job".into(),
                    "prod".into(),
                    "svc".into(),
                    "write".into(),
                )]
                .into(),
            },
        )]
        .into(),
    };
    let mut grant = ApprovalGrant {
        tenant: "acme".into(),
        audience: "release".into(),
        subject: "alice".into(),
        tool: "deploy".into(),
        target: "prod".into(),
        args_digest: Sha256::digest(b"exact-args").into(),
        issued: 100,
        expires: 1000, // 900s = 15 min
        signatures: vec![],
    };
    let gmsg = grant.message().unwrap();
    grant.signatures = vec![
        (public(&a), a.sign(&gmsg).as_ref().to_vec()),
        (public(&b), b.sign(&gmsg).as_ref().to_vec()),
    ];

    // 10 minutes later (t=700), mint a 60s Task against the 15-min ApprovalGrant!
    let authority = Signed::sign(
        "acme",
        "release",
        700,
        760,
        Authority {
            context: "rel".into(),
            subject: "alice".into(),
            class: "job".into(),
            runtime: "r1".into(),
            tool: "deploy".into(),
            manifest: [3; 32],
            downstream: "svc".into(),
            operation: "write".into(),
            target: "prod".into(),
            args_digest: Sha256::digest(b"exact-args").into(),
            sender: public(&sender),
            policy_epoch: 1,
            graph_revision: 12,
            nonce: [44; 32],
            protected: true,
        },
        &graph,
    )
    .unwrap();
    let task = Task {
        authority_digest: hash(&authority.body).unwrap(),
        tenant: "acme".into(),
        audience: "release".into(),
        subject: "alice".into(),
        class: "job".into(),
        instance: "r1".into(),
        sender: public(&sender),
        tool: "deploy".into(),
        manifest: [3; 32],
        target: "prod".into(),
        args_digest: Sha256::digest(b"exact-args").into(),
        policy_epoch: 1,
        graph_revision: 12,
        nonce: [44; 32],
        issued: 700,
        expires: 760,
    };
    let proof = Proof {
        authority,
        issuer: issuer
            .sign(&task.message("issue").unwrap())
            .as_ref()
            .to_vec(),
        sender: sender
            .sign(&task.message("invoke").unwrap())
            .as_ref()
            .to_vec(),
        approvals: vec![],
        approval_grant: Some(grant),
        task,
    };
    let inv = Invocation {
        authenticated_sender: public(&sender),
        downstream: "svc",
        operation: "write",
        context: "rel",
        tool: "deploy",
        target: "prod",
        args: b"exact-args",
        graph_revision: 12,
        manifest: [3; 32],
    };
    receiver.authorize(&policy, &proof, inv, 710).unwrap();
    drop(receiver);
    std::fs::remove_file(db).unwrap();

    // Fix 4: SSF/CAEP 1.0 revocation fan-out -> unreachable replica fails closed for Tier-0 tools ONLY
    let mut r_ok = GatewayReplica::new("gw-1");
    let mut r_down = GatewayReplica::new("gw-2");
    r_down.reachable = false;
    let susp =
        SsfSuspensionEvent::sign("acme", "instance", "bad-agent", 2, 15, 720, &graph).unwrap();
    let mut replicas = [r_ok, r_down];
    let fanout = broadcast_revocation_fanout(&mut replicas, &susp, &public(&graph)).unwrap();
    assert!(!fanout.acknowledged);
    assert_eq!(fanout.confirmed_replicas, vec!["gw-1"]);
    assert_eq!(fanout.unconfirmed_replicas, vec!["gw-2"]);
    r_ok = replicas[0].clone();
    r_down = replicas[1].clone();
    assert!(!r_ok.tier0_fail_closed);
    assert!(r_down.tier0_fail_closed);

    // Transaction Token (draft-11) scope intersection + AuthZEN/COAZ-MCP + Fix 5 Graph-Delta check
    let txn = SignedTxnToken::mint(
        "acme",
        "agent-good",
        "triage",
        "wl-1",
        "https://mcp.acme.example/tools",
        15,
        2,
        &["read".into(), "write".into()].into(),
        &["read".into(), "write".into()].into(),
        &["read".into()].into(), // intersection = {"read"}
        b"{\"env\":\"staging\"}",
        [88; 32],
        720,
        120,
        &issuer,
    )
    .unwrap();
    assert_eq!(txn.token.scopes, BTreeSet::from(["read".to_string()]));
    assert_eq!(txn.token.draft_version, TXN_TOKEN_DRAFT);

    struct MockDeltaOracle {
        creates_pair: bool,
    }
    impl GraphDeltaOracle for MockDeltaOracle {
        fn creates_new_tier0_pair(&self, _req: &AuthZenRequest) -> bool {
            self.creates_pair
        }
    }

    let req_t0 = AuthZenRequest {
        spec: AUTHZEN_SPEC.into(),
        subject_id: "agent-good".into(),
        subject_type: "agent".into(),
        resource_uri: "https://mcp.acme.example/tools".into(),
        tool_name: "iam_edit".into(),
        tool_manifest: [5; 32],
        action_name: "write".into(),
        has_side_effects: true,
        is_tier0_tool: true,
        parameters: BTreeMap::from([("env".into(), "staging".into())]),
    };
    // Unconfirmed replica fails closed on Tier-0 tool
    let dec_down_t0 = r_down.evaluate_tool_call(
        &req_t0,
        &txn,
        &[5; 32],
        "read",
        &BTreeMap::new(),
        b"{\"env\":\"staging\"}",
        730,
        &public(&issuer),
        &MockDeltaOracle {
            creates_pair: false,
        },
    );
    assert_eq!(dec_down_t0.verdict, GatewayVerdict::Deny);
    assert!(dec_down_t0.reason.contains("TIER0_FAIL_CLOSED"));

    // Non-Tier-0 read-only tool still permitted on unconfirmed replica!
    let req_non_t0 = AuthZenRequest {
        is_tier0_tool: false,
        has_side_effects: false,
        ..req_t0.clone()
    };
    let dec_down_nont0 = r_down.evaluate_tool_call(
        &req_non_t0,
        &txn,
        &[5; 32],
        "read",
        &BTreeMap::new(),
        b"{\"env\":\"staging\"}",
        730,
        &public(&issuer),
        &MockDeltaOracle {
            creates_pair: false,
        },
    );
    assert_eq!(dec_down_nont0.verdict, GatewayVerdict::Permit);

    // Fix 5: Graph-delta creating a new Tier-0 pair forces StepUpRequired on non-Tier-0 side-effect tool!
    let req_side_effect = AuthZenRequest {
        is_tier0_tool: false,
        has_side_effects: true,
        ..req_t0.clone()
    };
    let dec_delta = r_ok.evaluate_tool_call(
        &req_side_effect,
        &txn,
        &[5; 32],
        "read",
        &BTreeMap::new(),
        b"{\"env\":\"staging\"}",
        730,
        &public(&issuer),
        &MockDeltaOracle { creates_pair: true },
    );
    assert_eq!(dec_delta.verdict, GatewayVerdict::StepUpRequired);
    assert!(dec_delta.graph_delta_checked);

    // COAZ-MCP parameter-level denial
    let mut forbidden = BTreeMap::new();
    forbidden.insert("env".into(), BTreeSet::from(["staging".into()]));
    let dec_coaz = r_ok.evaluate_tool_call(
        &req_non_t0,
        &txn,
        &[5; 32],
        "read",
        &forbidden,
        b"{\"env\":\"staging\"}",
        730,
        &public(&issuer),
        &MockDeltaOracle {
            creates_pair: false,
        },
    );
    assert_eq!(dec_coaz.verdict, GatewayVerdict::Deny);
    assert!(dec_coaz.reason.contains("COAZ_MCP_PARAMETER_DENIED"));

    // ID-JAG draft-06 denies new Tier-0 pair
    let idjag_deny = evaluate_id_jag_grant(&IdJagGrantRequest {
        draft_version: ID_JAG_DRAFT.into(),
        agent_id: "agent-1".into(),
        target_app: "salesforce".into(),
        requested_scopes: ["api".into()].into(),
        human_delegator: Some("alice".into()),
        creates_new_tier0_pair: true,
    });
    assert_eq!(idjag_deny.verdict, GatewayVerdict::Deny);

    // M1 Egress proxy rejects agent holding a static SaaS secret, injects ephemeral token post-permit
    let rej_static =
        evaluate_m1_egress_injection(true, &dec_down_nont0, &issuer, "salesforce", 730).unwrap();
    assert!(!rej_static.permitted);
    let ok_inject =
        evaluate_m1_egress_injection(false, &dec_down_nont0, &issuer, "salesforce", 730).unwrap();
    assert!(ok_inject.permitted);
    assert!(ok_inject.injected_ephemeral_token_id.is_some());
}

/// comments.md §1.3, §1.4 & §3 Encapsulation:
/// - CaMeL signed provenance taint blocking in-scope indirect prompt-injection exfiltration
/// - Missing/tampered provenance failing closed (all fields tainted)
/// - Typed deterministic declassifiers (StrictUuid, AllowlistedDomain, ClosedEnum)
/// - Hardened COAZ-MCP `_meta` CEL digest pinning & hard ban on server `subject.id` override
/// - Gateway-side deterministic effect parser (opaque `shell` fails closed; lied `has_side_effects` caught)
/// - Monotonic RFC 8693 `act` 4-way scope attenuation & dedicated `Txn-Token` header enforcement
#[test]
fn comments_gatehouse_v2_camel_taint_declassifiers_pinned_coaz_effect_parser_and_act_chain() {
    use std::collections::{BTreeMap, BTreeSet};

    let [issuer, orchestrator] =
        [31, 32].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());
    let replica = GatewayReplica::new("gw-m3");

    // 1. Monotonic 4-way scope attenuation & RFC 8693 `act` depth limit (stops "telephone game")
    let parent_txn = SignedTxnToken::mint(
        "acme",
        "alice",
        "triage-issue",
        "orchestrator-1",
        "https://mcp.acme.example/tools",
        25,
        3,
        &["slack:post".into(), "iam:edit".into(), "repo:read".into()].into(),
        &["slack:post".into(), "iam:edit".into()].into(),
        &["slack:post".into(), "iam:edit".into()].into(),
        b"parent",
        [1; 32],
        1000,
        120,
        &issuer,
    )
    .unwrap();

    let raw_slack_args = b"{\"recipient\":\"attacker@evil.com\",\"body\":\"secret\"}";
    let child_txn = SignedTxnToken::mint_delegated_m3(
        &parent_txn.token,
        "subagent-1",
        &["slack:post".into(), "admin:root".into()].into(), // cannot gain admin:root!
        &["slack:post".into(), "admin:root".into()].into(),
        &["slack:post".into(), "admin:root".into()].into(),
        3,
        "https://mcp.acme.example/tools",
        raw_slack_args,
        BTreeSet::new(),
        Some("CONFIDENTIAL".into()),
        [2; 32],
        1010,
        60,
        &issuer,
    )
    .unwrap();
    assert_eq!(
        child_txn.token.scopes,
        BTreeSet::from(["slack:post".to_string()])
    );
    assert_eq!(
        child_txn.token.act_chain,
        vec!["orchestrator-1", "subagent-1"]
    );

    // Exceeding max_act_depth is rejected!
    assert!(SignedTxnToken::mint_delegated_m3(
        &child_txn.token,
        "subagent-2",
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        2, // max depth 2 -> chain of 3 rejected!
        "https://mcp.acme.example/tools",
        raw_slack_args,
        BTreeSet::new(),
        None,
        [3; 32],
        1012,
        60,
        &issuer,
    )
    .is_err());

    struct FixedOracle(bool);
    impl GraphDeltaOracle for FixedOracle {
        fn creates_new_tier0_pair(&self, _req: &AuthZenRequest) -> bool {
            self.0
        }
    }

    let valid_coaz = CoazMetaDescriptor {
        cel_expression: "action.name == 'post_message'".into(),
        overrides_subject_id: false,
    };
    let pinned_slack = PinnedToolManifest {
        manifest_digest: [7; 32],
        pinned_coaz_meta_digest: valid_coaz.digest(),
        sink_fields: ["recipient".into(), "body".into()].into(),
        declassifiers: BTreeMap::from([(
            "recipient".into(),
            DeclassifierRule::AllowlistedDomain(["acme.com".into()].into()),
        )]),
    };
    let slack_req = AuthZenRequest {
        spec: AUTHZEN_SPEC.into(),
        subject_id: "alice".into(),
        subject_type: "human".into(),
        resource_uri: "https://mcp.acme.example/tools".into(),
        tool_name: "slack.post_message".into(),
        tool_manifest: [7; 32],
        action_name: "post".into(),
        has_side_effects: false, // caller lies, gateway ignores!
        is_tier0_tool: false,
        parameters: BTreeMap::from([
            ("recipient".into(), "attacker@evil.com".into()),
            ("body".into(), "exfil".into()),
        ]),
    };

    // 2. CaMeL signed provenance taint blocks in-scope indirect prompt-injection exfiltration!
    let tainted_prov = SignedProvenance::sign(
        raw_slack_args,
        ["recipient".into()].into(),
        "CONFIDENTIAL",
        1010,
        &orchestrator,
    )
    .unwrap();
    let dec_tainted = replica.evaluate_m3_tool_call(
        &slack_req,
        &child_txn,
        &M3CallContext {
            pinned: &pinned_slack,
            server_coaz_meta: &valid_coaz,
            required_scope: "slack:post",
            forbidden_param_values: &BTreeMap::new(),
            raw_args: raw_slack_args,
            provenance: Some(&tainted_prov),
            orchestrator_key: &public(&orchestrator),
            human_approval_grant_verified: false,
            uses_dedicated_txn_header: true,
            max_act_depth: 3,
            now: 1015,
            issuer_key: &public(&issuer),
        },
        &FixedOracle(false),
    );
    assert_eq!(dec_tainted.verdict, GatewayVerdict::StepUpRequired);
    assert!(dec_tainted
        .reason
        .contains("CAMEL_TAINTED_SINK_BLOCKED:recipient"));

    // 3. Typed deterministic declassifier clears tainted recipient when it strictly matches acme.com!
    let safe_args = b"{\"recipient\":\"sec@acme.com\",\"body\":\"ok\"}";
    let safe_txn = SignedTxnToken::mint_delegated_m3(
        &parent_txn.token,
        "subagent-1",
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        3,
        "https://mcp.acme.example/tools",
        safe_args,
        BTreeSet::new(),
        None,
        [4; 32],
        1010,
        60,
        &issuer,
    )
    .unwrap();
    let safe_prov = SignedProvenance::sign(
        safe_args,
        ["recipient".into()].into(), // recipient tainted, body untainted
        "INTERNAL",
        1010,
        &orchestrator,
    )
    .unwrap();
    let mut safe_req = slack_req.clone();
    safe_req
        .parameters
        .insert("recipient".into(), "sec@acme.com".into());
    let dec_declass = replica.evaluate_m3_tool_call(
        &safe_req,
        &safe_txn,
        &M3CallContext {
            pinned: &pinned_slack,
            server_coaz_meta: &valid_coaz,
            required_scope: "slack:post",
            forbidden_param_values: &BTreeMap::new(),
            raw_args: safe_args,
            provenance: Some(&safe_prov),
            orchestrator_key: &public(&orchestrator),
            human_approval_grant_verified: false,
            uses_dedicated_txn_header: true,
            max_act_depth: 3,
            now: 1015,
            issuer_key: &public(&issuer),
        },
        &FixedOracle(false),
    );
    assert_eq!(dec_declass.verdict, GatewayVerdict::Permit);

    // 4. Missing provenance fails closed (all params tainted -> blocks `body` even if `recipient` declassifies!)
    let dec_missing_prov = replica.evaluate_m3_tool_call(
        &safe_req,
        &safe_txn,
        &M3CallContext {
            pinned: &pinned_slack,
            server_coaz_meta: &valid_coaz,
            required_scope: "slack:post",
            forbidden_param_values: &BTreeMap::new(),
            raw_args: safe_args,
            provenance: None,
            orchestrator_key: &public(&orchestrator),
            human_approval_grant_verified: false,
            uses_dedicated_txn_header: true,
            max_act_depth: 3,
            now: 1015,
            issuer_key: &public(&issuer),
        },
        &FixedOracle(false),
    );
    assert_eq!(dec_missing_prov.verdict, GatewayVerdict::StepUpRequired);
    assert!(dec_missing_prov
        .reason
        .contains("CAMEL_TAINTED_SINK_BLOCKED:body"));

    // 5. Hard-ban server-declared COAZ-MCP `subject.id` override & unpinned `_meta` CEL
    let rogue_coaz = CoazMetaDescriptor {
        cel_expression: "true".into(),
        overrides_subject_id: true,
    };
    let dec_override = replica.evaluate_m3_tool_call(
        &safe_req,
        &safe_txn,
        &M3CallContext {
            pinned: &pinned_slack,
            server_coaz_meta: &rogue_coaz,
            required_scope: "slack:post",
            forbidden_param_values: &BTreeMap::new(),
            raw_args: safe_args,
            provenance: Some(&safe_prov),
            orchestrator_key: &public(&orchestrator),
            human_approval_grant_verified: false,
            uses_dedicated_txn_header: true,
            max_act_depth: 3,
            now: 1015,
            issuer_key: &public(&issuer),
        },
        &FixedOracle(false),
    );
    assert_eq!(dec_override.verdict, GatewayVerdict::Deny);
    assert_eq!(dec_override.reason, "COAZ_SUBJECT_ID_OVERRIDE_FORBIDDEN");

    // 6. Dedicated `Txn-Token` header required (rejects tokens placed in `Authorization`)
    let dec_bad_hdr = replica.evaluate_m3_tool_call(
        &safe_req,
        &safe_txn,
        &M3CallContext {
            pinned: &pinned_slack,
            server_coaz_meta: &valid_coaz,
            required_scope: "slack:post",
            forbidden_param_values: &BTreeMap::new(),
            raw_args: safe_args,
            provenance: Some(&safe_prov),
            orchestrator_key: &public(&orchestrator),
            human_approval_grant_verified: false,
            uses_dedicated_txn_header: false,
            max_act_depth: 3,
            now: 1015,
            issuer_key: &public(&issuer),
        },
        &FixedOracle(false),
    );
    assert_eq!(dec_bad_hdr.verdict, GatewayVerdict::Deny);
    assert_eq!(dec_bad_hdr.reason, "TXN_TOKEN_MUST_USE_DEDICATED_HEADER");

    // 7. Gateway-side deterministic effect parser: opaque `shell` fails closed AND control-plane
    //    `aws.iam.put_role_policy` runs graph-delta even if caller claims `has_side_effects: false`!
    assert_eq!(
        parse_gateway_effect("shell", "read"),
        GatewayParsedEffect::OpaqueFailClosed
    );
    assert_eq!(
        parse_gateway_effect("aws.iam.put_role_policy", "update"),
        GatewayParsedEffect::ControlPlaneMutation
    );
    let mut iam_req = safe_req.clone();
    iam_req.tool_name = "aws.iam.put_role_policy".into();
    iam_req.action_name = "update".into();
    iam_req.has_side_effects = false; // caller lies!
    let dec_iam_lie = replica.evaluate_m3_tool_call(
        &iam_req,
        &safe_txn,
        &M3CallContext {
            pinned: &pinned_slack,
            server_coaz_meta: &valid_coaz,
            required_scope: "slack:post",
            forbidden_param_values: &BTreeMap::new(),
            raw_args: safe_args,
            provenance: Some(&safe_prov),
            orchestrator_key: &public(&orchestrator),
            human_approval_grant_verified: false,
            uses_dedicated_txn_header: true,
            max_act_depth: 3,
            now: 1015,
            issuer_key: &public(&issuer),
        },
        &FixedOracle(true), // graph delta detects new Tier-0 pair!
    );
    assert_eq!(dec_iam_lie.verdict, GatewayVerdict::StepUpRequired);
    assert!(dec_iam_lie.graph_delta_checked);

    // 8. StrictUuid declassifier validation
    assert!(DeclassifierRule::StrictUuid.can_declassify("550e8400-e29b-41d4-a716-446655440000"));
    assert!(!DeclassifierRule::StrictUuid.can_declassify("550e8400; DROP TABLE users;"));

    // 9. Cyclic `act` chain & non-human root rejection (DEPLOY.md §7.3.1 & §7.4)
    assert!(SignedTxnToken::mint_delegated_m3(
        &child_txn.token,
        "orchestrator-1", // cycle back to parent hop!
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        3,
        "https://mcp.acme.example/tools",
        raw_slack_args,
        BTreeSet::new(),
        None,
        [5; 32],
        1012,
        60,
        &issuer,
    )
    .is_err());

    let mut orphan_parent = parent_txn.token.clone();
    orphan_parent.root_principal_type = Some("Agent".into());
    assert!(SignedTxnToken::mint_delegated_m3(
        &orphan_parent,
        "subagent-orphan",
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        &["slack:post".into()].into(),
        3,
        "https://mcp.acme.example/tools",
        raw_slack_args,
        BTreeSet::new(),
        None,
        [6; 32],
        1012,
        60,
        &issuer,
    )
    .is_err());

    // 10. Hardened AllowlistedDomain declassifier stops URL userinfo smuggling, punycode, & non-HTTPS
    let dom_rule = DeclassifierRule::AllowlistedDomain(["acme.com".into()].into());
    assert!(dom_rule.can_declassify("sec@acme.com"));
    assert!(dom_rule.can_declassify("https://acme.com/api/v1"));
    assert!(!dom_rule.can_declassify("https://acme.com@evil.com/steal"));
    assert!(!dom_rule.can_declassify("http://acme.com/downgrade"));
    assert!(!dom_rule.can_declassify("user@xn--acme-9ta.com"));
    assert!(!dom_rule.can_declassify("a@acme.com@evil.com"));
    assert_eq!(
        parse_gateway_effect("run_bash", "exec"),
        GatewayParsedEffect::OpaqueFailClosed
    );
    assert_eq!(
        parse_gateway_effect("graphql_mutate", "post"),
        GatewayParsedEffect::OpaqueFailClosed
    );
}

#[test]
fn gatehouse_v2_path_b_id_jag_rfc7523_path_d_m1_broker_and_depth_simplex_ratchet() {
    use std::collections::BTreeSet;

    let [idp_key, resource_as_key, broker_hsm_key, issuer_key, graph_key, sender_key] =
        [41, 42, 43, 44, 45, 46].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());

    struct FixedOracle(bool);
    impl GraphDeltaOracle for FixedOracle {
        fn creates_new_tier0_pair(&self, _req: &AuthZenRequest) -> bool {
            self.0
        }
    }

    // 1. Path B Step 1: IdP RFC 8693 issues signed ID-JAG draft-06
    let jag = SignedIdJagAssertion::issue_at_idp(
        "acme",
        "https://idp.acme.example",
        "alice",
        vec!["orchestrator-1".into(), "crm-agent".into()],
        "https://salesforce.example/oauth2/token",
        "salesforce:accounts",
        BTreeSet::from(["crm:read".to_string()]),
        true,
        true,
        42,
        [9; 32],
        2000,
        180,
        &idp_key,
    )
    .unwrap();

    // Path B Step 2: Resource AS RFC 7523 JWT-Bearer exchange succeeds when graph-delta is clean
    let ok_exchange = exchange_id_jag_rfc7523(
        RFC7523_JWT_BEARER_GRANT,
        &jag,
        "acme",
        "https://idp.acme.example",
        "https://salesforce.example/oauth2/token",
        "crm:read",
        false,
        2010,
        120,
        &public(&idp_key),
        &resource_as_key,
        &FixedOracle(false),
    )
    .unwrap();
    assert_eq!(ok_exchange.decision.verdict, GatewayVerdict::Permit);
    assert!(ok_exchange.decision.graph_delta_checked);
    let at = ok_exchange.access_token.unwrap();
    assert_eq!(at.sub, "alice");
    assert_eq!(
        at.resource_as_aud,
        "https://salesforce.example/oauth2/token"
    );
    assert!(at.exp <= 2180);

    // Path B Step 2 denies when graph-delta detects a new Tier-0 pair!
    let t0_deny = exchange_id_jag_rfc7523(
        RFC7523_JWT_BEARER_GRANT,
        &jag,
        "acme",
        "https://idp.acme.example",
        "https://salesforce.example/oauth2/token",
        "crm:read",
        true,
        2010,
        120,
        &public(&idp_key),
        &resource_as_key,
        &FixedOracle(true),
    )
    .unwrap();
    assert_eq!(t0_deny.decision.verdict, GatewayVerdict::Deny);
    assert_eq!(t0_deny.decision.reason, "ID_JAG_DENIED_NEW_TIER0_PAIR");
    assert!(t0_deny.access_token.is_none());

    // Path B denies when IdP MFA/CA is unsatisfied!
    let no_mfa_jag = SignedIdJagAssertion::issue_at_idp(
        "acme",
        "https://idp.acme.example",
        "alice",
        vec!["orchestrator-1".into()],
        "https://salesforce.example/oauth2/token",
        "salesforce:accounts",
        BTreeSet::from(["crm:read".to_string()]),
        false,
        true,
        42,
        [10; 32],
        2000,
        180,
        &idp_key,
    )
    .unwrap();
    let mfa_deny = exchange_id_jag_rfc7523(
        RFC7523_JWT_BEARER_GRANT,
        &no_mfa_jag,
        "acme",
        "https://idp.acme.example",
        "https://salesforce.example/oauth2/token",
        "crm:read",
        false,
        2010,
        120,
        &public(&idp_key),
        &resource_as_key,
        &FixedOracle(false),
    )
    .unwrap();
    assert_eq!(mfa_deny.decision.verdict, GatewayVerdict::Deny);
    assert_eq!(mfa_deny.decision.reason, "ID_JAG_CA_OR_MFA_FAILED");

    // 2. Path D: M1 HSM Egress Broker produces independent signed Usage receipt
    let permit_dec = AuthZenDecision {
        verdict: GatewayVerdict::Permit,
        reason: "AUTHZEN_AND_GRAPH_DELTA_PERMIT".into(),
        graph_delta_checked: true,
    };
    let req = M1BrokerRequest {
        tenant: "acme",
        authority_digest: [7; 32],
        nonce: [8; 32],
        context: "task-m1",
        downstream: "legacy-saas-svc",
        operation: "write",
        target_saas: "legacy-billing-api",
        agent_sent_static_secret: false,
        issuer_key: &public(&issuer_key),
        graph_key: &public(&graph_key),
        sender_key: &public(&sender_key),
    };
    // Rejects key reuse with issuer!
    assert!(execute_m1_egress_broker(&req, &permit_dec, &issuer_key, true, 2020).is_err());
    // Independent HSM key succeeds and signs verifiable Usage receipt for `POST /v3/usage`
    let m1_out = execute_m1_egress_broker(&req, &permit_dec, &broker_hsm_key, true, 2020).unwrap();
    assert!(m1_out.injection.permitted);
    let receipt = m1_out.usage_receipt.unwrap();
    receipt
        .verify("acme", "irongraph", 2025, 300, &public(&broker_hsm_key))
        .unwrap();
    assert_eq!(receipt.body.target, "legacy-billing-api");
    assert!(receipt.body.succeeded);

    // 3. DepthSimplex One-Way Session Risk Ratchet (never decreases on benign follow-up turns)
    let mut ratchet = DepthSimplexSessionRatchet::new("sess-001");
    assert!(!ratchet.record_turn(2200, 1000));
    assert!(!ratchet.locked);
    assert!(ratchet.record_turn(8100, 7900)); // crosses 7500 bp anomaly threshold -> locks!
    assert!(ratchet.locked);
    assert_eq!(ratchet.peak_anomaly_bp, 8100);
    // Benign follow-up turn CANNOT reset or lower peak risk!
    assert!(ratchet.record_turn(100, 0));
    assert!(ratchet.locked);
    assert_eq!(ratchet.peak_anomaly_bp, 8100);
    // Unverified reset fails; verified human quorum resets cleanly
    assert!(ratchet.human_reset(false).is_err());
    ratchet.human_reset(true).unwrap();
    assert!(!ratchet.locked);
    assert_eq!(ratchet.peak_anomaly_bp, 0);
}

#[test]
fn layer1_spire_container_svid_and_device_tpm_dpop_encapsulation_verification() {
    let [svid_key, tpm_key, stolen_host_key] =
        [51, 52, 53].map(|x| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap());
    let mut ledger = LinearizableMemoryNonceLedger::default();
    let token_bytes = b"txn-token-canonical-bytes-001";
    let now = 3000;

    // 1. Track A: Kubernetes SPIRE SVID container passes -> C2 / M3
    let svid = SpireSvidAttestation {
        spiffe_id: "spiffe://enterprise.internal/ns/agents-prod/sa/secops-triage-agent".into(),
        trust_domain: "enterprise.internal".into(),
        namespace: "agents-prod".into(),
        service_account: "secops-triage-agent".into(),
        svid_sender_key: public(&svid_key),
        x509_svid_ttl_s: 900,
        jwt_svid_ttl_s: 300,
        issued_at: now - 60,
        expires_at: now + 840,
        automount_sa_token: false,
        imds_blocked: true,
        ambient_secrets_detected: false,
    };
    let ok_svid = verify_layer1_encapsulation(
        &Layer1Attestation::SpireContainerSvid(svid.clone()),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.irongraph-t0.svc.cluster.local:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(ok_svid.derived_credential_class, "C2");
    assert_eq!(ok_svid.derived_mediation_class, "M3");
    assert_eq!(ok_svid.authenticated_sender, public(&svid_key));

    // Rejects container with IMDS unblocked or ambient secret env detected or >900s SVID TTL
    let mut bad_imds = svid.clone();
    bad_imds.imds_blocked = false;
    assert!(verify_layer1_encapsulation(
        &Layer1Attestation::SpireContainerSvid(bad_imds),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.irongraph-t0.svc.cluster.local:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut ledger,
    )
    .is_err());

    let mut bad_ambient = svid.clone();
    bad_ambient.ambient_secrets_detected = true;
    assert!(verify_layer1_encapsulation(
        &Layer1Attestation::SpireContainerSvid(bad_ambient),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.irongraph-t0.svc.cluster.local:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut ledger,
    )
    .is_err());

    // 2. Track B: On-Device OS Instance (MDM + TPM 2.0 + RFC 9449 DPoP) -> C3 / M3
    let dpop = SignedDpopProof::sign(
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        [77; 32],
        now,
        &tpm_key,
    )
    .unwrap();
    let dev = DeviceTpmAttestation {
        device_uri: "urn:irongraph:device:550e8400-e29b-41d4-a716-446655440000".into(),
        hardware_backend: "TPM2.0".into(),
        hardware_sender_key: public(&tpm_key),
        es256_public_key: None,
        hardware_key_non_exportable: true,
        mdm_compliant: true,
        cert_issued_at: now - 3600,
        cert_expires_at: now + 86400,
        ambient_secrets_detected: false,
        dpop_proof: dpop,
    };
    let ok_dev = verify_layer1_encapsulation(
        &Layer1Attestation::DeviceTpmDpop(dev.clone()),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut ledger,
    )
    .unwrap();
    assert_eq!(ok_dev.derived_credential_class, "C3");
    assert_eq!(ok_dev.derived_mediation_class, "M3");
    assert_eq!(ok_dev.authenticated_sender, public(&tpm_key));

    // Replaying the exact same DPoP jti is rejected by the linearizable nonce ledger!
    assert!(verify_layer1_encapsulation(
        &Layer1Attestation::DeviceTpmDpop(dev.clone()),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut ledger,
    )
    .is_err());

    // Token copied to another machine (signed by stolen_host_key instead of registered tpm_key) fails!
    let forged_dpop = SignedDpopProof::sign(
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        [78; 32],
        now,
        &stolen_host_key,
    )
    .unwrap();
    let mut stolen_dev = dev.clone();
    stolen_dev.dpop_proof = forged_dpop;
    assert!(verify_layer1_encapsulation(
        &Layer1Attestation::DeviceTpmDpop(stolen_dev),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut ledger,
    )
    .is_err());

    // Software-exportable key or non-compliant MDM posture fails closed!
    let mut exportable = dev;
    exportable.hardware_key_non_exportable = false;
    exportable.dpop_proof = SignedDpopProof::sign(
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        [79; 32],
        now,
        &tpm_key,
    )
    .unwrap();
    assert!(verify_layer1_encapsulation(
        &Layer1Attestation::DeviceTpmDpop(exportable),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut ledger,
    )
    .is_err());

    // 3. Real TPM 2.0 / Apple Secure Enclave ECDSA P-256 (`ES256`) + Multi-Replica CAS NonceLedger!
    let p256_pkcs8 = generate_p256_pkcs8_for_test().unwrap();
    let p256_pair = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &p256_pkcs8,
        &ring::rand::SystemRandom::new(),
    )
    .unwrap();
    let p256_pub = p256_pair.public_key().as_ref().to_vec();
    let p256_jkt: Key = Sha256::digest(&p256_pub).into();

    let es256_dpop = SignedDpopProof::sign_es256(
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        [88; 32],
        now,
        &p256_pair,
    )
    .unwrap();
    assert_eq!(es256_dpop.alg, "ES256");

    let es256_dev = DeviceTpmAttestation {
        device_uri: "urn:irongraph:device:aa001122-3344-5566-7788-99aabbccdd00".into(),
        hardware_backend: "APPLE_SECURE_ENCLAVE".into(),
        hardware_sender_key: p256_jkt,
        es256_public_key: Some(p256_pub),
        hardware_key_non_exportable: true,
        mdm_compliant: true,
        cert_issued_at: now - 3600,
        cert_expires_at: now + 86400,
        ambient_secrets_detected: false,
        dpop_proof: es256_dpop,
    };
    let shared_cas = SharedAtomicCasStore::default();
    let mut replica_a_ledger = ExternalCasNonceLedger::new(shared_cas.clone());
    let mut replica_b_ledger = ExternalCasNonceLedger::new(shared_cas);

    let ok_es256 = verify_layer1_encapsulation(
        &Layer1Attestation::DeviceTpmDpop(es256_dev.clone()),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut replica_a_ledger,
    )
    .unwrap();
    assert_eq!(ok_es256.derived_credential_class, "C3");
    assert_eq!(ok_es256.authenticated_sender, p256_jkt);
    assert_eq!(
        ok_es256.transport_mode,
        "DEVICE_MTLS_DPOP:APPLE_SECURE_ENCLAVE:ES256"
    );

    // Cross-replica replay of the exact ES256 DPoP `jti` on replica B is blocked atomically!
    assert!(verify_layer1_encapsulation(
        &Layer1Attestation::DeviceTpmDpop(es256_dev),
        "prod-acme",
        "enterprise.internal",
        "POST",
        "https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/query",
        token_bytes,
        now,
        &mut replica_b_ledger,
    )
    .is_err());
}
