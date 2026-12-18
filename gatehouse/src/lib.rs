//! Resource-side verifier for a single, non-renewable invocation.
//! Trust anchors and clock come from the receiver, never the caller.
use anyhow::{ensure, Context, Result};
use ring::signature::{UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub use irongraph_wire::{hash, Authority, Containment, Key, Signed, Usage};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub authority_digest: Key,
    pub tenant: String,
    pub audience: String,
    pub subject: String,
    pub class: String,
    pub instance: String,
    pub sender: Key,
    pub tool: String,
    pub manifest: Key,
    pub target: String,
    pub args_digest: Key,
    pub policy_epoch: i64,
    pub graph_revision: u64,
    pub nonce: Key,
    pub issued: i64,
    pub expires: i64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub authority: Signed<Authority>,
    pub task: Task,
    pub issuer: Vec<u8>,
    pub sender: Vec<u8>,
    pub approvals: Vec<(Key, Vec<u8>)>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub manifest: Key,
    pub requires_approval: bool,
    pub tier0: bool,
    /// Subject, class, target, downstream identity and operation form ONE entitlement.
    pub allowed: BTreeSet<(String, String, String, String, String)>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub tenant: String,
    pub audience: String,
    pub epoch: i64,
    pub expires: i64,
    pub issuer: Key,
    pub graph_key: Key,
    pub approvers: BTreeSet<Key>,
    pub tools: BTreeMap<String, Tool>,
}
impl irongraph_wire::Message for Policy {
    const DOMAIN: &'static str = "gatehouse.policy.v1";
}

/// Bind the actual operation handed to the executor, including its exact encoded bytes.
/// Only the receiver's typed, validated arguments should enter this interface.
#[derive(Clone, Copy)]
pub struct Invocation<'a> {
    /// Public key established by the receiver's authenticated transport.
    pub authenticated_sender: Key,
    pub downstream: &'a str,
    pub operation: &'a str,
    pub context: &'a str,
    pub tool: &'a str,
    pub target: &'a str,
    pub args: &'a [u8],
    pub graph_revision: u64,
    pub manifest: Key,
}

impl Task {
    pub fn message(&self, purpose: &str) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&("gatehouse.task.v2", purpose, self))?)
    }
}
fn verify(key: &Key, data: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(data, sig)
        .is_ok()
}

pub struct Receiver {
    db: Connection,
}

#[derive(Clone, Copy)]
pub enum Scope {
    Instance,
    Class,
    Fleet,
}
impl Scope {
    fn tag(self) -> &'static str {
        match self {
            Self::Instance => "instance",
            Self::Class => "class",
            Self::Fleet => "fleet",
        }
    }
}

impl Receiver {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS consumed(tenant TEXT,nonce BLOB,expires INTEGER,PRIMARY KEY(tenant,nonce));
        CREATE TABLE IF NOT EXISTS graph_revisions(tenant TEXT PRIMARY KEY, revision INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS epochs(tenant TEXT PRIMARY KEY,epoch INTEGER);
        CREATE TABLE IF NOT EXISTS denied(tenant TEXT,scope TEXT,target TEXT,epoch INTEGER,PRIMARY KEY(tenant,scope,target));")?;
        Ok(Self { db })
    }

    /// Prune consumed nonces whose expiry + 300s skew margin has passed to bound disk growth.
    pub fn prune_expired(&mut self, now: i64) -> Result<usize> {
        let cutoff = now.saturating_sub(300);
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute("DELETE FROM consumed WHERE expires <= ?", params![cutoff])?;
        tx.commit()?;
        Ok(n)
    }

    /// Local administrative operation. A caller must independently authorize the kill.
    /// There is intentionally no client-controlled unkill operation.
    pub fn suspend(&mut self, tenant: &str, scope: Scope, target: &str, epoch: i64) -> Result<()> {
        ensure!(
            epoch > 0 && !tenant.is_empty() && !target.is_empty(),
            "invalid revocation"
        );
        let target = if matches!(scope, Scope::Fleet) {
            "*"
        } else {
            target
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("INSERT INTO epochs VALUES (?,?) ON CONFLICT(tenant) DO UPDATE SET epoch=excluded.epoch WHERE excluded.epoch>=epochs.epoch",params![tenant,epoch])?==1,"policy rollback");
        ensure!(tx.execute("INSERT INTO denied VALUES (?,?,?,?)
          ON CONFLICT(tenant,scope,target) DO UPDATE SET epoch=excluded.epoch WHERE excluded.epoch>=denied.epoch",
          params![tenant,scope.tag(),target,epoch])?==1,"stale revocation");
        tx.commit()?;
        Ok(())
    }

    /// Apply an out-of-band suspension only with two independent administrator signatures.
    pub fn contain(
        &mut self,
        policy: &Policy,
        approvals: [(&Key, &Signed<Containment>); 2],
        now: i64,
    ) -> Result<()> {
        let [(left, a), (right, b)] = approvals;
        ensure!(
            left != right
                && a.body == b.body
                && a.body.epoch >= policy.epoch
                && now < policy.expires
                && !a.body.reason.is_empty(),
            "invalid containment quorum"
        );
        for (key, msg) in approvals {
            ensure!(
                policy.approvers.contains(key) && *key != policy.issuer && *key != policy.graph_key,
                "untrusted administrator"
            );
            msg.verify(&policy.tenant, &policy.audience, now, 60, key)?;
        }
        let scope = match a.body.scope.as_str() {
            "instance" => Scope::Instance,
            "class" => Scope::Class,
            "fleet" if a.body.target == "*" => Scope::Fleet,
            _ => anyhow::bail!("invalid suspension scope"),
        };
        self.suspend(&policy.tenant, scope, &a.body.target, a.body.epoch)
    }

    /// Quorum-authorized, strictly monotonic epoch-gated recovery from an earlier suspension.
    pub fn recover(
        &mut self,
        policy: &Policy,
        approvals: [(&Key, &Signed<Containment>); 2],
        now: i64,
    ) -> Result<()> {
        let [(left, a), (right, b)] = approvals;
        ensure!(
            left != right
                && a.body == b.body
                && a.body.epoch > policy.epoch
                && now < policy.expires
                && a.body.reason.starts_with("RECOVER:"),
            "invalid recovery quorum"
        );
        for (key, msg) in approvals {
            ensure!(
                policy.approvers.contains(key) && *key != policy.issuer && *key != policy.graph_key,
                "untrusted administrator"
            );
            msg.verify(&policy.tenant, &policy.audience, now, 60, key)?;
        }
        let scope = match a.body.scope.as_str() {
            "instance" => Scope::Instance,
            "class" => Scope::Class,
            "fleet" if a.body.target == "*" => Scope::Fleet,
            _ => anyhow::bail!("invalid recovery scope"),
        };
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            tx.execute(
                "INSERT INTO epochs VALUES (?,?) ON CONFLICT(tenant) DO UPDATE SET epoch=excluded.epoch WHERE excluded.epoch>epochs.epoch",
                params![policy.tenant, a.body.epoch]
            )? == 1,
            "recovery requires strictly higher epoch"
        );
        tx.execute(
            "DELETE FROM denied WHERE tenant=? AND scope=? AND target=? AND epoch<?",
            params![policy.tenant, scope.tag(), a.body.target, a.body.epoch],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Consume before calling the resource. A failed or interrupted operation is
    /// never retried with this nonce. Always signs a Usage receipt once authorized
    /// (including `succeeded=false` if the executor fails) for reconciliation.
    pub fn execute<F>(
        &mut self,
        policy: &Policy,
        proof: &Proof,
        actual: Invocation<'_>,
        now: i64,
        receiver: &ring::signature::Ed25519KeyPair,
        executor: F,
    ) -> Result<Signed<Usage>>
    where
        F: FnOnce(&Invocation<'_>, Key) -> Result<(String, bool)>,
    {
        use ring::signature::KeyPair;
        let key = receiver.public_key().as_ref();
        ensure!(
            key != policy.issuer
                && key != policy.graph_key
                && key != proof.task.sender
                && !policy.approvers.iter().any(|k| k == key),
            "receiver must sign independently"
        );
        self.authorize(policy, proof, actual, now)?;
        let (request_id, succeeded) = match executor(&actual, proof.task.nonce) {
            Ok((req_id, ok)) if !req_id.is_empty() => (req_id, ok),
            _ => (
                format!(
                    "err-{}",
                    proof
                        .task
                        .nonce
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                ),
                false,
            ),
        };
        let a = &proof.authority.body;
        Signed::sign(
            &policy.tenant,
            "irongraph",
            now,
            now.checked_add(300).context("clock overflow")?,
            Usage {
                authority: proof.task.authority_digest,
                nonce: a.nonce,
                context: a.context.clone(),
                downstream: a.downstream.clone(),
                operation: a.operation.clone(),
                target: a.target.clone(),
                request_id,
                succeeded,
            },
            receiver,
        )
    }

    /// Consume authorization before effect. Downstream systems still need idempotency.
    pub fn authorize(
        &mut self,
        policy: &Policy,
        proof: &Proof,
        actual: Invocation<'_>,
        now: i64,
    ) -> Result<()> {
        let t = &proof.task;
        let snapshot = &proof.authority;
        snapshot.verify(
            &policy.tenant,
            &policy.audience,
            now,
            180,
            &policy.graph_key,
        )?;
        let a = &snapshot.body;
        ensure!(
            policy.graph_key != policy.issuer
                && policy.graph_key != t.sender
                && hash(a)? == t.authority_digest
                && t.issued >= snapshot.issued
                && t.expires <= snapshot.expires
                && a.sender == t.sender
                && a.subject == t.subject
                && a.class == t.class
                && a.runtime == t.instance
                && a.tool == t.tool
                && a.target == t.target
                && a.manifest == t.manifest
                && a.args_digest == t.args_digest
                && a.nonce == t.nonce
                && a.graph_revision == t.graph_revision
                && a.policy_epoch == t.policy_epoch
                && !actual.context.is_empty()
                && actual.context == a.context
                && !actual.downstream.is_empty()
                && actual.downstream == a.downstream
                && !actual.operation.is_empty()
                && actual.operation == a.operation,
            "unbound downstream operation"
        );
        ensure!(
            now >= 0
                && t.issued >= 0
                && t.issued <= now
                && now < t.expires
                && t.expires - t.issued <= 180
                && t.expires <= policy.expires
                && policy.epoch > 0
                && t.policy_epoch == policy.epoch,
            "expired or stale authority"
        );
        ensure!(
            !t.tenant.is_empty()
                && !t.audience.is_empty()
                && !t.subject.is_empty()
                && !t.instance.is_empty()
                && !t.class.is_empty()
                && !t.target.is_empty()
                && t.tenant == policy.tenant
                && t.audience == policy.audience
                && t.tool == actual.tool
                && t.target == actual.target
                && actual.graph_revision == t.graph_revision
                && t.args_digest == <[u8; 32]>::from(Sha256::digest(actual.args)),
            "invocation mismatch"
        );
        let tool = policy.tools.get(actual.tool).context("unclassified tool")?;
        ensure!(
            tool.manifest == t.manifest
                && actual.manifest == t.manifest
                && tool.allowed.contains(&(
                    t.subject.clone(),
                    t.class.clone(),
                    t.target.clone(),
                    a.downstream.clone(),
                    a.operation.clone()
                )),
            "not entitled"
        );
        ensure!(
            actual.authenticated_sender == t.sender
                && policy.issuer != t.sender
                && verify(&policy.issuer, &t.message("issue")?, &proof.issuer)
                && verify(&t.sender, &t.message("invoke")?, &proof.sender),
            "invalid issuer or sender"
        );
        let protected = tool.tier0 || a.protected;
        if protected || tool.requires_approval {
            let approval = t.message("approve")?;
            let approvals = proof
                .approvals
                .iter()
                .filter(|(key, sig)| {
                    *key != policy.issuer
                        && *key != policy.graph_key
                        && *key != t.sender
                        && policy.approvers.contains(key)
                        && verify(key, &approval, sig)
                })
                .map(|(key, _)| *key)
                .collect::<BTreeSet<_>>()
                .len();
            ensure!(
                t.expires - t.issued <= 60 && approvals >= if protected { 2 } else { 1 },
                "missing step-up"
            );
        }
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            tx.execute(
                "INSERT INTO epochs VALUES (?,?) ON CONFLICT(tenant)
            DO UPDATE SET epoch=excluded.epoch WHERE excluded.epoch>=epochs.epoch",
                params![t.tenant, t.policy_epoch]
            )? == 1,
            "policy rollback"
        );
        ensure!(t.graph_revision>0 && tx.execute("INSERT INTO graph_revisions VALUES(?,?) ON CONFLICT(tenant)
            DO UPDATE SET revision=excluded.revision WHERE excluded.revision>=graph_revisions.revision",
            params![t.tenant,t.graph_revision])?==1,"graph revision rollback");
        let blocked: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM denied WHERE tenant=? AND
            (scope='fleet' OR (scope='class' AND target=?) OR (scope='instance' AND target=?)))",
            params![t.tenant, t.class, t.instance],
            |r| r.get(0),
        )?;
        ensure!(!blocked, "suspended");
        tx.execute(
            "DELETE FROM consumed WHERE tenant=? AND expires<=?",
            params![t.tenant, now.saturating_sub(300)],
        )?;
        tx.execute(
            "INSERT INTO consumed VALUES(?,?,?)",
            params![t.tenant, t.nonce, t.expires],
        )
        .context("replay or unavailable ledger")?;
        tx.commit()?;
        Ok(())
    }
}
