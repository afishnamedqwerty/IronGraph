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
