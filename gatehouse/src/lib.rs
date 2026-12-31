//! Resource-side verifier and Gatehouse v2 gateway for single, non-renewable invocations.
//! Trust anchors and clock come from the receiver, never the caller.
pub mod gateway;
use anyhow::{ensure, Context, Result};
pub use gateway::*;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub use irongraph_wire::{
    hash, Authority, Containment, Key, MlDsa87KeyPair, MlDsa87PublicKey, PubKey, Signed, Usage,
};

/// Default Gatehouse v2 revision window (Fix 1 / Defect 11): accept concurrent tasks within
/// `W = 50` revisions or `120 s` of the highest seen for `(tenant, audience, subject)`.
pub const DEFAULT_REVISION_WINDOW_REVS: u64 = 50;
pub const DEFAULT_REVISION_WINDOW_SECS: i64 = 120;
/// Gatehouse v2 Fix 3: human approval grant validity ceiling (15 minutes = 900 s).
pub const MAX_APPROVAL_GRANT_TTL_S: i64 = 900;

/// Fix 2: Linearizable distributed nonce ledger trait keyed by `(tenant, audience, nonce)`.
/// Production clusters plug etcd, Spanner, or DynamoDB conditional writes; SQLite remains for single-host.
pub trait NonceLedger {
    fn try_consume(
        &mut self,
        tenant: &str,
        audience: &str,
        nonce: Key,
        expires: i64,
        now: i64,
    ) -> Result<()>;
    fn prune_expired(&mut self, now: i64) -> Result<usize>;
}

/// Linearizable in-memory CAS nonce ledger for multi-replica cluster testing.
#[derive(Default, Debug, Clone)]
pub struct LinearizableMemoryNonceLedger {
    consumed: BTreeMap<(String, String, Key), i64>,
}

impl NonceLedger for LinearizableMemoryNonceLedger {
    fn try_consume(
        &mut self,
        tenant: &str,
        audience: &str,
        nonce: Key,
        expires: i64,
        now: i64,
    ) -> Result<()> {
        let cutoff = now.saturating_sub(300);
        self.consumed.retain(|_, exp| *exp > cutoff);
        let key = (tenant.to_string(), audience.to_string(), nonce);
        ensure!(
            !self.consumed.contains_key(&key),
            "replay detected in distributed nonce ledger"
        );
        self.consumed.insert(key, expires);
        Ok(())
    }

    fn prune_expired(&mut self, now: i64) -> Result<usize> {
        let cutoff = now.saturating_sub(300);
        let before = self.consumed.len();
        self.consumed.retain(|_, exp| *exp > cutoff);
        Ok(before.saturating_sub(self.consumed.len()))
    }
}

/// Linearizable external compare-and-set (CAS) store abstraction for multi-replica HA Gatehouse PEP
/// clusters backed by PostgreSQL `SERIALIZABLE`, CockroachDB, etcd/Raft, or DynamoDB conditional writes.
pub trait LinearizableCasStore: Send + Sync {
    /// Atomically insert `(key -> expires)` ONLY if `key` is absent or expired (`<= cutoff`).
    /// Returns `Ok(true)` if inserted (nonce claimed), `Ok(false)` if already live (replay!).
    fn put_if_absent(&self, key: &str, expires: i64, cutoff: i64) -> Result<bool>;
    fn delete_expired(&self, cutoff: i64) -> Result<usize>;
}

/// Thread-safe linearizable CAS store shared across concurrent Gatehouse PEP replicas.
#[derive(Default, Debug, Clone)]
pub struct SharedAtomicCasStore {
    inner: std::sync::Arc<std::sync::Mutex<BTreeMap<String, i64>>>,
}

impl LinearizableCasStore for SharedAtomicCasStore {
    fn put_if_absent(&self, key: &str, expires: i64, cutoff: i64) -> Result<bool> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("distributed CAS store lock poisoned"))?;
        map.retain(|_, exp| *exp > cutoff);
        if map.contains_key(key) {
            return Ok(false);
        }
        map.insert(key.to_string(), expires);
        Ok(true)
    }

    fn delete_expired(&self, cutoff: i64) -> Result<usize> {
        let mut map = self
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("distributed CAS store lock poisoned"))?;
        let before = map.len();
        map.retain(|_, exp| *exp > cutoff);
        Ok(before.saturating_sub(map.len()))
    }
}

/// Distributed `NonceLedger` backed by any `LinearizableCasStore` (PostgreSQL/etcd/DynamoDB/SharedAtomic).
pub struct ExternalCasNonceLedger<S: LinearizableCasStore> {
    store: S,
}

impl<S: LinearizableCasStore> ExternalCasNonceLedger<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }
}

impl<S: LinearizableCasStore> NonceLedger for ExternalCasNonceLedger<S> {
    fn try_consume(
        &mut self,
        tenant: &str,
        audience: &str,
        nonce: Key,
        expires: i64,
        now: i64,
    ) -> Result<()> {
        let cutoff = now.saturating_sub(300);
        let nonce_hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let key = format!("ig:nonce:{tenant}:{audience}:{nonce_hex}");
        ensure!(
            self.store.put_if_absent(&key, expires, cutoff)?,
            "replay detected in linearizable CAS nonce ledger"
        );
        Ok(())
    }

    fn prune_expired(&mut self, now: i64) -> Result<usize> {
        self.store.delete_expired(now.saturating_sub(300))
    }
}

/// Fix 3: Human approval grant decoupled from 60 s task execution (valid up to 15 min = 900 s),
/// bound to exact `args_digest`, `target`, `tool`, `subject`, `tenant`, and `audience`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalGrant {
    pub tenant: String,
    pub audience: String,
    pub subject: String,
    pub tool: String,
    pub target: String,
    pub args_digest: Key,
    pub issued: i64,
    pub expires: i64,
    #[serde(with = "irongraph_wire::serde_pub_sig_pairs")]
    pub signatures: Vec<(PubKey, Vec<u8>)>,
}

impl ApprovalGrant {
    pub fn message(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "gatehouse.approval_grant.v2",
            &self.tenant,
            &self.audience,
            &self.subject,
            &self.tool,
            &self.target,
            &self.args_digest,
            self.issued,
            self.expires,
        ))?)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Task {
    pub authority_digest: Key,
    pub tenant: String,
    pub audience: String,
    pub subject: String,
    pub class: String,
    pub instance: String,
    pub sender: PubKey,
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
    #[serde(with = "irongraph_wire::serde_sig_bytes")]
    pub issuer: Vec<u8>,
    #[serde(with = "irongraph_wire::serde_sig_bytes")]
    pub sender: Vec<u8>,
    #[serde(with = "irongraph_wire::serde_pub_sig_pairs")]
    pub approvals: Vec<(PubKey, Vec<u8>)>,
    /// Fix 3: Optional 15-min pre-signed human approval grant against which the 60 s task is minted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_grant: Option<ApprovalGrant>,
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
    pub issuer: PubKey,
    pub graph_key: PubKey,
    pub approvers: BTreeSet<PubKey>,
    pub tools: BTreeMap<String, Tool>,
}
impl irongraph_wire::Message for Policy {
    const DOMAIN: &'static str = "gatehouse.policy.v1";
}

/// Bind the actual operation handed to the executor, including its exact encoded bytes.
/// Only the receiver's typed, validated arguments should enter this interface.
#[derive(Clone)]
pub struct Invocation<'a> {
    /// Public key established by the receiver's authenticated transport.
    pub authenticated_sender: PubKey,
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
fn verify(key: &PubKey, data: &[u8], sig: &[u8]) -> bool {
    key.verify(data, sig).is_ok()
}

pub struct Receiver {
    db: Connection,
    revision_window_revs: u64,
    revision_window_secs: i64,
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
        CREATE TABLE IF NOT EXISTS consumed(tenant TEXT,audience TEXT NOT NULL DEFAULT '',nonce BLOB,expires INTEGER,PRIMARY KEY(tenant,audience,nonce));
        CREATE TABLE IF NOT EXISTS subject_revisions(tenant TEXT,audience TEXT,subject TEXT,max_revision INTEGER NOT NULL,max_issued INTEGER NOT NULL,revoked_at_revision INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(tenant,audience,subject));
        CREATE TABLE IF NOT EXISTS epochs(tenant TEXT PRIMARY KEY,epoch INTEGER);
        CREATE TABLE IF NOT EXISTS denied(tenant TEXT,scope TEXT,target TEXT,epoch INTEGER,PRIMARY KEY(tenant,scope,target));")?;
        Ok(Self {
            db,
            revision_window_revs: DEFAULT_REVISION_WINDOW_REVS,
            revision_window_secs: DEFAULT_REVISION_WINDOW_SECS,
        })
    }

    pub fn set_revision_window(&mut self, max_revs: u64, max_secs: i64) {
        self.revision_window_revs = max_revs;
        self.revision_window_secs = max_secs;
    }

    /// Pin a subject revocation to a specific graph revision: any task with
    /// `task.graph_revision < rev` is rejected even if inside the revision window (Fix 1).
    pub fn revoke_subject_at_revision(
        &mut self,
        tenant: &str,
        audience: &str,
        subject: &str,
        revocation_revision: u64,
    ) -> Result<()> {
        ensure!(
            revocation_revision > 0
                && !tenant.is_empty()
                && !audience.is_empty()
                && !subject.is_empty(),
            "invalid subject revocation revision"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO subject_revisions(tenant,audience,subject,max_revision,max_issued,revoked_at_revision)
             VALUES(?,?,?,0,0,?)
             ON CONFLICT(tenant,audience,subject) DO UPDATE SET
               revoked_at_revision = MAX(subject_revisions.revoked_at_revision, excluded.revoked_at_revision)",
            params![tenant, audience, subject, revocation_revision as i64],
        )?;
        tx.commit()?;
        Ok(())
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
        approvals: [(&PubKey, &Signed<Containment>); 2],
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
        approvals: [(&PubKey, &Signed<Containment>); 2],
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
        receiver: &MlDsa87KeyPair,
        executor: F,
    ) -> Result<Signed<Usage>>
    where
        F: FnOnce(&Invocation<'_>, Key) -> Result<(String, bool)>,
    {
        let key = receiver.public_key();
        ensure!(
            key != &policy.issuer
                && key != &policy.graph_key
                && key != &proof.task.sender
                && !policy.approvers.contains(key),
            "receiver must sign independently"
        );
        self.authorize(policy, proof, actual.clone(), now)?;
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
            let need = if protected { 2 } else { 1 };
            let approvals = if let Some(grant) = &proof.approval_grant {
                // Fix 3: 15-min human approval grant bound to exact args_digest, target, tool, subject.
                ensure!(
                    grant.tenant == t.tenant
                        && grant.audience == t.audience
                        && grant.subject == t.subject
                        && grant.tool == t.tool
                        && grant.target == t.target
                        && grant.args_digest == t.args_digest
                        && grant.issued >= 0
                        && grant.expires > grant.issued
                        && grant.expires - grant.issued <= MAX_APPROVAL_GRANT_TTL_S
                        && t.issued >= grant.issued
                        && t.issued < grant.expires
                        && now < grant.expires,
                    "invalid or expired approval grant"
                );
                let msg = grant.message()?;
                grant
                    .signatures
                    .iter()
                    .filter(|(key, sig)| {
                        *key != policy.issuer
                            && *key != policy.graph_key
                            && *key != t.sender
                            && policy.approvers.contains(key)
                            && verify(key, &msg, sig)
                    })
                    .map(|(key, _)| key.clone())
                    .collect::<BTreeSet<_>>()
                    .len()
            } else {
                let approval = t.message("approve")?;
                proof
                    .approvals
                    .iter()
                    .filter(|(key, sig)| {
                        *key != policy.issuer
                            && *key != policy.graph_key
                            && *key != t.sender
                            && policy.approvers.contains(key)
                            && verify(key, &approval, sig)
                    })
                    .map(|(key, _)| key.clone())
                    .collect::<BTreeSet<_>>()
                    .len()
            };
            ensure!(
                t.expires - t.issued <= 60 && approvals >= need,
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
        // Fix 1 (Defect 11): Revision window per (tenant, audience, subject), NOT a global ratchet!
        // Reject below window OR whenever a subject revocation landed after the task's graph revision.
        ensure!(t.graph_revision > 0, "invalid graph revision");
        let existing: Option<(i64, i64, i64)> = tx
            .query_row(
                "SELECT max_revision, max_issued, revoked_at_revision FROM subject_revisions
                 WHERE tenant=? AND audience=? AND subject=?",
                params![t.tenant, t.audience, t.subject],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((max_rev, max_issued, revoked_rev)) = existing {
            ensure!(
                revoked_rev <= 0 || t.graph_revision >= revoked_rev as u64,
                "revoked after task graph revision"
            );
            let within_revs =
                t.graph_revision.saturating_add(self.revision_window_revs) >= max_rev as u64;
            let within_time = max_issued.saturating_sub(t.issued) <= self.revision_window_secs;
            ensure!(within_revs || within_time, "graph revision outside window");
        }
        tx.execute(
            "INSERT INTO subject_revisions(tenant,audience,subject,max_revision,max_issued,revoked_at_revision)
             VALUES(?,?,?,?,?,0)
             ON CONFLICT(tenant,audience,subject) DO UPDATE SET
               max_revision = MAX(subject_revisions.max_revision, excluded.max_revision),
               max_issued = MAX(subject_revisions.max_issued, excluded.max_issued)",
            params![
                t.tenant,
                t.audience,
                t.subject,
                t.graph_revision as i64,
                t.issued
            ],
        )?;
        let blocked: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM denied WHERE tenant=? AND
            (scope='fleet' OR (scope='class' AND target=?) OR (scope='instance' AND target=?)))",
            params![t.tenant, t.class, t.instance],
            |r| r.get(0),
        )?;
        ensure!(!blocked, "suspended");
        tx.execute(
            "DELETE FROM consumed WHERE tenant=? AND audience=? AND expires<=?",
            params![t.tenant, t.audience, now.saturating_sub(300)],
        )?;
        tx.execute(
            "INSERT INTO consumed(tenant,audience,nonce,expires) VALUES(?,?,?,?)",
            params![t.tenant, t.audience, t.nonce, t.expires],
        )
        .context("replay or unavailable ledger")?;
        tx.commit()?;
        Ok(())
    }
}

impl NonceLedger for Receiver {
    fn try_consume(
        &mut self,
        tenant: &str,
        audience: &str,
        nonce: Key,
        expires: i64,
        now: i64,
    ) -> Result<()> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM consumed WHERE tenant=? AND audience=? AND expires<=?",
            params![tenant, audience, now.saturating_sub(300)],
        )?;
        tx.execute(
            "INSERT INTO consumed(tenant,audience,nonce,expires) VALUES(?,?,?,?)",
            params![tenant, audience, nonce, expires],
        )
        .context("replay or unavailable ledger")?;
        tx.commit()?;
        Ok(())
    }

    fn prune_expired(&mut self, now: i64) -> Result<usize> {
        Receiver::prune_expired(self, now)
    }
}
