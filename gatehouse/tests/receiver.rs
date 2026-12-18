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
