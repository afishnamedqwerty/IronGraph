//! Local operator interface for shadow deployment. Every write and outbox publication
//! shares a SQLite transaction. The journal is authoritative, projections are disposable.
mod admission;
pub use admission::{verify_oms_model_supply_chain, OmsModelSupplyChainBundle};
mod authority;
pub mod cognitive;
pub mod cutover;
mod decision;
pub mod governance_epoch;
pub mod health;
pub mod lifecycle;
pub mod maturity;
pub mod migration;
pub mod release;
pub mod service;
pub mod triage;
use crate::governance::{reviews, ChangeImpact, Review};
use anyhow::{ensure, Context, Result};
use clap::{Args, Subcommand};
use irongraph_cedar::hybrid::HybridPdp;
use irongraph_contracts::ContractBundle;
use irongraph_detectors::hybrid::{detect, Findings, Signal};
use irongraph_esr::Registry;
use irongraph_graph::hybrid::{Assessment, Cut, Projection};
use irongraph_lineage::{digest, Decision, Fact, Page, SignedPage, Trust, View};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

#[derive(Debug, Args)]
pub struct HybridArgs {
    /// Locally approved inventory, scope and producer verification keys.
    #[arg(long)]
    trust: PathBuf,
    /// Use a dedicated SQLite file per tenant and pinned trust/contract version.
    #[arg(long)]
    db: PathBuf,
    #[command(subcommand)]
    command: Operation,
}
#[derive(Debug, Subcommand)]
enum Operation {
    /// Trusted issuer only. Sign one current, graph-backed operation.
    Attest {
        request: PathBuf,
        #[arg(long)]
        audience: String,
        #[arg(long)]
        graph_key: PathBuf,
    },
    /// Reconcile a signed execution receipt using the pinned receiver key.
    Usage {
        receipt: PathBuf,
        #[arg(long)]
        audience: String,
    },
    /// Audit the journal and show current source and delivery readiness.
    Status {
        #[arg(long)]
        require_ready: bool,
    },
    /// Validate credentials and integration configuration without binding a socket.
    CheckConfig {
        #[arg(long)]
        access: PathBuf,
        #[arg(long)]
        integrations: Option<PathBuf>,
        #[arg(long)]
        conformance: Option<PathBuf>,
    },
    /// Verify signed workload cutover controls and scheduled use.
    Cutover { proof: PathBuf },
    /// Check a proposed metadata page without accepting it into the journal.
    Preflight {
        candidate: PathBuf,
        #[arg(long)]
        revision: i64,
        #[arg(long)]
        at: Option<i64>,
    },
    /// Evaluate an independently adjudicated shadow cohort.
    Cohort { evaluation: PathBuf },
    /// Receive signed pages, monitor coverage and optionally poll, triage and deliver over HTTPS.
    Listen {
        #[arg(long)]
        access: PathBuf,
        #[arg(long)]
        integrations: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:8081")]
        bind: std::net::SocketAddr,
        /// Optional self-hosted SGLang server URL for v3 lineage OODA triage (`POST /v3/triage`).
        #[arg(long, env = "SGLANG_VERDICT_URL")]
        sglang_verdict_url: Option<String>,
        #[arg(
            long,
            env = "SGLANG_VERDICT_MODEL",
            default_value = "inkling-2-mini-secgraph-v3.0"
        )]
        sglang_verdict_model: String,
    },
    /// Run v3 lineage-enriched SGLang OODA triage + 4 hybrid MCP tools + Cedar v4.1 shadow PDP.
    Triage {
        subject: String,
        #[arg(long, default_value = "D6A")]
        detector: String,
        #[arg(long)]
        at: Option<i64>,
        #[arg(long)]
        revision: Option<i64>,
        #[arg(long)]
        context: Option<String>,
        #[arg(long, env = "SGLANG_VERDICT_URL")]
        sglang_verdict_url: Option<String>,
        #[arg(
            long,
            env = "SGLANG_VERDICT_MODEL",
            default_value = "inkling-2-mini-secgraph-v3.0"
        )]
        sglang_verdict_model: String,
    },
    /// Verify and ingest a JSON array of signed pages in journal order.
    Import {
        pages: PathBuf,
        /// Simulate recorded time from page timestamps in an isolated exercise.
        #[arg(long)]
        replay: bool,
    },
    /// Reconstruct lineage as known at a revision, evaluated at Unix time.
    Explain {
        #[arg(long)]
        at: Option<i64>,
        #[arg(long)]
        revision: Option<i64>,
        #[arg(long)]
        context: Option<String>,
        #[arg(long, value_delimiter = ',')]
        entry: Vec<String>,
    },
    /// Run a v3 read-only tool against one pinned view. Root alias is N01.
    Tool {
        name: String,
        subject: String,
        #[arg(long)]
        at: Option<i64>,
        #[arg(long)]
        revision: Option<i64>,
        #[arg(long)]
        context: Option<String>,
    },
    /// Compare two revisions, optionally checking a specific entry for observed path loss.
    Compare {
        before: i64,
        after: i64,
        #[arg(long)]
        baseline_at: Option<i64>,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long)]
        at: i64,
        #[arg(long)]
        context: Option<String>,
    },
    /// Evaluate an offline TCB test vector. No dispatch or reservation of an action budget.
    Shadow {
        action: String,
        target: String,
        vector: PathBuf,
        #[arg(long)]
        at: Option<i64>,
        #[arg(long)]
        revision: Option<i64>,
        #[arg(long)]
        context: Option<String>,
    },
    /// Evaluate a scoped withdrawal, returning the exact document for approval.
    Plan {
        entry: String,
        edge: String,
        #[arg(long, default_value = "")]
        context: String,
        #[arg(long)]
        at: Option<i64>,
    },
    /// Reserve a reviewed plan using two independently signed approvals. No remote dispatch.
    Reserve { approval: PathBuf },
    /// Verify signed provider and workload receipts against independent graph evidence.
    Readback { proof: PathBuf },
    /// Export durable analyst cases. Delivery acknowledgment never verifies remediation.
    Outbox,
    /// Record an operator-confirmed case delivery receipt.
    Ack { case_id: String, receipt: String },
}

pub struct Journal {
    conn: Connection,
    trust: Trust,
    registry: Registry,
    /// Thread-safe in-memory cache of cryptographically verified journal pages (verified on open
    /// and incrementally extended on commit, avoiding O(N^2) Ed25519 re-verification).
    cache: std::sync::Mutex<VerifiedCache>,
}

struct VerifiedCache {
    rows: Vec<(i64, Page)>,
    sequences: BTreeMap<String, i64>,
    incremental: irongraph_graph::IncrementalGraphEngine,
    incremental_revision: i64,
    batches_since_oracle: u64,
    last_oracle_ts: i64,
    oracle_in_flight: std::sync::Arc<std::sync::atomic::AtomicBool>,
    oracle_divergences: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl VerifiedCache {
    fn new(sinks: BTreeSet<String>) -> Self {
        Self {
            rows: Vec::new(),
            sequences: BTreeMap::new(),
            incremental: irongraph_graph::IncrementalGraphEngine::new(sinks),
            incremental_revision: 0,
            batches_since_oracle: 0,
            last_oracle_ts: 0,
            oracle_in_flight: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            oracle_divergences: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub(super) fn reset_incremental(&mut self, sinks: BTreeSet<String>) {
        self.incremental = irongraph_graph::IncrementalGraphEngine::new(sinks);
        self.incremental_revision = 0;
        self.batches_since_oracle = 0;
    }

    /// Incrementally apply any unapplied pages in `self.rows` to the Stage B `IncrementalGraphEngine`
    /// and schedule the asynchronous single-flight WAL-snapshot full-rebuild oracle on hybrid cadence
    /// `max(25 micro-batches, 600s wall-clock)` — zero write-lock stalls on `POST /v3/pages` (v5.1 §2.3).
    fn sync_incremental(&mut self) {
        use std::sync::atomic::Ordering;
        const ORACLE_MIN_BATCHES: u64 = 25;
        const ORACLE_MIN_WALL_SECS: i64 = 600;
        let start = self
            .rows
            .partition_point(|(rev, _)| *rev <= self.incremental_revision);
        if start >= self.rows.len() {
            return;
        }
        let mut mutations = Vec::new();
        let mut max_rev = self.incremental_revision;
        let mut max_ts = 0i64;
        for (rev, page) in &self.rows[start..] {
            max_rev = max_rev.max(*rev);
            max_ts = max_ts.max(page.observed_at);
            for ch in &page.changes {
                let id = ch.relation();
                match ch.decision {
                    Decision::Verified => mutations.push(irongraph_graph::GraphMutation::Upsert(
                        irongraph_graph::IncrementalEdge {
                            id,
                            from: ch.from.clone(),
                            to: ch.to.clone(),
                            kind: ch.kind.clone(),
                            producer: page.producer.clone(),
                            hop_cost: usize::from(ch.kind != "MEMBER_OF"),
                            valid_from: ch.valid_from,
                            valid_until: ch.valid_until,
                            guard: ch
                                .guard
                                .as_ref()
                                .map(|g| g.verdict)
                                .unwrap_or(irongraph_lineage::GuardVerdict::Allowed),
                            conjunctive_group: None,
                            observed_legit_consumers: 0,
                            registry_base_effort: 1,
                        },
                    )),
                    Decision::Delete => {
                        mutations.push(irongraph_graph::GraphMutation::Withdraw { edge_id: id });
                    }
                    Decision::Unknown | Decision::Denied => {}
                }
            }
        }
        if !mutations.is_empty() {
            let from_rev = (self.incremental_revision + 1).max(1) as u64;
            self.incremental
                .apply_micro_batch(from_rev, max_rev.max(1) as u64, mutations, max_ts);
            self.batches_since_oracle = self.batches_since_oracle.saturating_add(1);
            let wall_elapsed = max_ts.saturating_sub(self.last_oracle_ts);
            if self.batches_since_oracle >= ORACLE_MIN_BATCHES
                && wall_elapsed >= ORACLE_MIN_WALL_SECS
                && self
                    .oracle_in_flight
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                self.batches_since_oracle = 0;
                self.last_oracle_ts = max_ts;
                let mut snapshot = self.incremental.clone();
                let in_flight = self.oracle_in_flight.clone();
                let divs = self.oracle_divergences.clone();
                std::thread::spawn(move || {
                    if snapshot.verify_against_full_rebuild().is_err() {
                        divs.fetch_add(1, Ordering::AcqRel);
                    }
                    in_flight.store(false, Ordering::Release);
                });
            }
        }
        self.incremental_revision = max_rev;
    }
}

#[derive(Serialize)]
pub struct Report {
    pub tenant: String,
    pub revision: i64,
    pub valid_at: i64,
    pub mapping_digest: String,
    pub facts: Vec<Fact>,
    pub uncertain: Vec<Fact>,
    pub graph: Assessment,
    pub available_contexts: BTreeSet<String>,
    pub findings: Findings,
    pub coverage: Value,
    pub freshness_deadline: Option<i64>,
    pub governance: std::collections::BTreeMap<String, Review>,
    pub proposals: Vec<Proposal>,
    pub shadow_only: bool,
}

#[derive(Serialize)]
pub struct Proposal {
    pub entry: String,
    pub cut: Option<Cut>,
    pub disconnect_confirmed_in_simulation: bool,
    pub marginal_tre_bp: Option<i64>,
    pub marginal_tre_a_bp: Option<i64>,
    pub lost_pairs: BTreeSet<(String, String)>,
    pub reason: Option<String>,
}

fn history_since(
    db: &Connection,
    trust: &Trust,
    after_revision: i64,
    up_to_revision: i64,
    sequences: &mut BTreeMap<String, i64>,
    existing_len: usize,
) -> Result<Vec<(i64, Page)>> {
    let mut stmt = db.prepare(
        "SELECT revision,envelope,recorded,producer,sequence,event FROM journal WHERE revision>? AND revision<=? ORDER BY revision",
    )?;
    let mut cursor = stmt.query(params![after_revision, up_to_revision])?;
    let mut pages = Vec::new();
    while let Some(row) = cursor.next()? {
        let envelope: SignedPage = serde_json::from_slice(&row.get::<_, Vec<u8>>(1)?)?;
        trust.verify(&envelope, row.get(2)?)?;
        let page = envelope.page;
        let seq = sequences.entry(page.producer.clone()).or_default();
        *seq += 1;
        let revision: i64 = row.get(0)?;
        ensure!(
            revision == (existing_len + pages.len()) as i64 + 1
                && *seq == page.sequence
                && row.get::<_, String>(3)? == page.producer
                && row.get::<_, i64>(4)? == page.sequence
                && row.get::<_, String>(5)? == page.event,
            "journal discontinuity or mismatched signed metadata"
        );
        pages.push((revision, page));
    }
    Ok(pages)
}

/// Synchronize the in-memory verified history cache with SQLite in O(delta) crypto.
/// Rejects truncation/rollback if SQLite max revision ever drops below the cached watermark.
fn sync_rows(
    db: &Connection,
    trust: &Trust,
    cache_lock: &std::sync::Mutex<VerifiedCache>,
    up_to: i64,
) -> Result<Vec<(i64, Page)>> {
    let max_rev: i64 = db.query_row("SELECT COALESCE(MAX(revision),0) FROM journal", [], |r| {
        r.get(0)
    })?;
    let mut cache = cache_lock
        .lock()
        .map_err(|_| anyhow::anyhow!("verified cache poisoned"))?;
    let cached_len = cache.rows.len() as i64;
    ensure!(
        max_rev >= cached_len,
        "journal truncation or rollback detected"
    );
    if max_rev > cached_len {
        let mut seqs = cache.sequences.clone();
        let extra = history_since(db, trust, cached_len, max_rev, &mut seqs, cache.rows.len())?;
        cache.rows.extend(extra);
        cache.sequences = seqs;
    }
    cache.sync_incremental();
    let end = cache.rows.partition_point(|(rev, _)| *rev <= up_to);
    Ok(cache.rows[..end].to_vec())
}

impl Journal {
    /// Full cryptographic audit of every stored page signature and sequence on disk.
    pub fn audit_history(&self) -> Result<usize> {
        let mut sequences = BTreeMap::new();
        Ok(history_since(&self.conn, &self.trust, 0, i64::MAX, &mut sequences, 0)?.len())
    }
    pub(super) fn rows(&self, up_to: i64) -> Result<Vec<(i64, Page)>> {
        sync_rows(&self.conn, &self.trust, &self.cache, up_to)
    }
}

// Only authenticated producer faults can degrade current coverage. Signed forks
// require a new reconciled journal. A sequence gap clears on contiguous replay.
fn stream_faults(db: &Connection) -> Result<BTreeSet<String>> {
    let mut stmt = db.prepare("SELECT producer,code FROM stream_faults")?;
    let faults = stmt
        .query_map([], |r| {
            Ok(format!(
                "{}:{}",
                r.get::<_, String>(1)?,
                r.get::<_, String>(0)?
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(faults)
}

fn reject_delivery(tx: rusqlite::Transaction<'_>, page: &Page, code: &str) -> Result<i64> {
    tx.execute(
        "INSERT INTO stream_faults VALUES(?,?,?) ON CONFLICT(producer,code)
        DO UPDATE SET watermark=MAX(watermark,excluded.watermark)",
        params![page.producer, code, page.sequence],
    )?;
    let revision: i64 = tx.query_row("SELECT COALESCE(MAX(revision),0) FROM journal", [], |r| {
        r.get(0)
    })?;
    let id = digest(&(&page.tenant, &page.producer, code, page.sequence));
    let payload = json!({"case_id":id,"tenant":page.tenant,"revision":revision,"shadow_only":true,
        "evidence":{"code":"D4","subject":page.producer,"evidence":code,"incident":true}});
    tx.execute(
        "INSERT OR IGNORE INTO cases(id,revision,payload) VALUES(?,?,?)",
        params![id, revision, serde_json::to_vec(&payload)?],
    )?;
    tx.commit()?;
    anyhow::bail!("D4 {code}")
}

impl Journal {
    pub fn open(path: &Path, trust: Trust, registry: Registry) -> Result<Self> {
        trust.validate(&registry)?;
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS cutovers(id TEXT PRIMARY KEY,revision INTEGER,proof BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS plans(id BLOB PRIMARY KEY,partition TEXT NOT NULL,reserved INTEGER NOT NULL,expires INTEGER NOT NULL,approval BLOB NOT NULL,readback BLOB,verified INTEGER);
            CREATE TABLE IF NOT EXISTS attestations(nonce BLOB PRIMARY KEY,authority BLOB NOT NULL,receipt BLOB);
            CREATE TABLE IF NOT EXISTS binding (slot INTEGER PRIMARY KEY CHECK(slot=1),digest TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS journal (revision INTEGER PRIMARY KEY,producer TEXT NOT NULL,sequence INTEGER NOT NULL,
              event TEXT NOT NULL,recorded INTEGER NOT NULL,envelope BLOB NOT NULL,
              UNIQUE(producer,sequence),UNIQUE(producer,event));
            CREATE TABLE IF NOT EXISTS stream_faults (producer TEXT,code TEXT,watermark INTEGER NOT NULL,PRIMARY KEY(producer,code));
            CREATE TABLE IF NOT EXISTS episodes(fingerprint TEXT PRIMARY KEY,id TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS case_history(id TEXT,revision INTEGER,payload BLOB NOT NULL,receipt TEXT,PRIMARY KEY(id,revision));
            CREATE TABLE IF NOT EXISTS monitored(fault TEXT PRIMARY KEY,id TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS active_signals (fingerprint TEXT PRIMARY KEY,seen INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS cases (id TEXT PRIMARY KEY,revision INTEGER NOT NULL,payload BLOB NOT NULL,receipt TEXT);
            CREATE TABLE IF NOT EXISTS triage_ledger (sequence INTEGER PRIMARY KEY,case_id TEXT NOT NULL,revision INTEGER NOT NULL,recorded_at INTEGER NOT NULL,prev_sha256 TEXT NOT NULL,entry_sha256 TEXT NOT NULL,payload BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS trust_epochs (epoch INTEGER PRIMARY KEY, recorded_at INTEGER NOT NULL, envelope BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS dark_transitions (id INTEGER PRIMARY KEY AUTOINCREMENT, dark_id TEXT NOT NULL, recorded_at INTEGER NOT NULL, payload BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS v3_feedback (id TEXT PRIMARY KEY, case_id TEXT NOT NULL, trigger_key TEXT NOT NULL, pooled_log_odds REAL NOT NULL, verdict_correct INTEGER NOT NULL, submitter_principal TEXT NOT NULL, submitter_group TEXT NOT NULL, submitted_at INTEGER NOT NULL, confirmer_principal TEXT, confirmer_group TEXT, confirmed_at INTEGER);
            CREATE TABLE IF NOT EXISTS v3_calibrator_state (slot INTEGER PRIMARY KEY CHECK(slot=1), updated_at INTEGER NOT NULL, state BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS v3_action_velocity (id INTEGER PRIMARY KEY AUTOINCREMENT, partition TEXT NOT NULL, action TEXT NOT NULL, recorded_at INTEGER NOT NULL);")?;
        let pin = digest(&(&trust, &registry.digest));
        conn.execute("INSERT OR IGNORE INTO binding VALUES (1,?)", [&pin])?;
        let bound: String =
            conn.query_row("SELECT digest FROM binding WHERE slot=1", [], |r| r.get(0))?;
        ensure!(
            bound == pin,
            "tenant, trust or contract changed. Replay in a new journal"
        );
        // Construct journal, replay dynamic dual-admin TRUST_EPOCH governance pages,
        // then verify existing rows and synchronize the hot-path IncrementalGraphEngine.
        let mut journal = Self {
            conn,
            registry,
            trust,
            cache: std::sync::Mutex::new(VerifiedCache::new(BTreeSet::new())),
        };
        journal.replay_trust_epochs()?;
        let sinks: BTreeSet<String> = journal
            .trust
            .nodes
            .iter()
            .filter(|(_, n)| n.is_protected_sink())
            .map(|(id, _)| id.clone())
            .collect();
        let mut sequences = BTreeMap::new();
        let rows = history_since(
            &journal.conn,
            &journal.trust,
            0,
            i64::MAX,
            &mut sequences,
            0,
        )?;
        {
            let mut cache = journal
                .cache
                .lock()
                .map_err(|_| anyhow::anyhow!("verified cache poisoned"))?;
            *cache = VerifiedCache::new(sinks);
            cache.rows = rows;
            cache.sequences = sequences;
            cache.sync_incremental();
            // Run full-rebuild oracle verification on every restart!
            if cache.incremental.verify_against_full_rebuild().is_err() {
                cache
                    .oracle_divergences
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        Ok(journal)
    }

    pub fn import(&mut self, envelope: SignedPage, now: i64) -> Result<i64> {
        let trust = &self.trust;
        let registry = &self.registry;
        trust.verify_for_registry(registry, &envelope, now)?;
        let page = &envelope.page;
        let encoded = serde_json::to_vec(&envelope)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some((rev, bytes)) = tx
            .query_row(
                "SELECT revision,envelope FROM journal WHERE producer=? AND event=?",
                params![page.producer, page.event],
                |r| Ok((r.get(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
        {
            if bytes != encoded {
                return reject_delivery(tx, page, "CONFLICTING_DELIVERY");
            }
            return Ok(rev);
        }
        let prev: i64 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0) FROM journal WHERE producer=?",
            [&page.producer],
            |r| r.get(0),
        )?;
        if prev.checked_add(1) != Some(page.sequence) {
            return reject_delivery(
                tx,
                page,
                if page.sequence <= prev {
                    "CONFLICTING_DELIVERY"
                } else {
                    "STREAM_GAP"
                },
            );
        }
        let mut rows = sync_rows(&tx, trust, &self.cache, i64::MAX)?;
        tx.execute(
            "DELETE FROM stream_faults WHERE producer=? AND code='STREAM_GAP' AND watermark<=?",
            params![page.producer, page.sequence],
        )?;
        tx.execute(
            "INSERT INTO journal(producer,sequence,event,recorded,envelope) VALUES(?,?,?,?,?)",
            params![page.producer, page.sequence, page.event, now, encoded],
        )?;
        let revision = tx.last_insert_rowid();
        // Append the already-verified incoming page locally; update shared cache only after commit.
        rows.push((revision, page.clone()));
        let mut view = View::replay(registry, trust, &rows, now);
        view.faults.extend(stream_faults(&tx)?);
        let previous = View::replay(registry, trust, &rows[..rows.len() - 1], now);
        let contexts: BTreeSet<_> = view
            .facts
            .iter()
            .chain(&view.possible)
            .filter_map(|f| f.change.context.as_deref())
            .collect();
        // Unconditional facts are present in each scoped projection. Keep just one case per
        // signal, with all distinct supporting contexts attached to that case.
        let mut pending = std::collections::BTreeMap::<Signal, Vec<Value>>::new();
        for context in contexts
            .iter()
            .copied()
            .map(Some)
            .chain(contexts.is_empty().then_some(None))
        {
            let graph = Projection::new(registry, trust, &view, context).assess();
            let mut findings = detect(registry, trust, &rows, &view, &graph);
            if revision > 1 {
                let baseline = Projection::new(registry, trust, &previous, context).assess();
                let delta = ChangeImpact::compare(&baseline, &graph);
                for (subject, sink) in delta.new_pairs {
                    if view
                        .node_for(trust, &subject)
                        .is_some_and(|n| n.role.eligible())
                    {
                        findings.signals.insert(Signal {
                            code: if view.dark_identities.contains_key(&subject) {
                                "DARK_IDENTITY_TIER0_REACH".into()
                            } else {
                                "D1_NEW_PAIR".into()
                            },
                            subject,
                            evidence: sink,
                            incident: true,
                        });
                    }
                }
                for (subject, resource, action) in delta.new_data_access {
                    if view
                        .node_for(trust, &subject)
                        .is_some_and(|n| n.role.eligible())
                    {
                        findings.signals.insert(Signal {
                            code: "D1_DATA_IMPACT".into(),
                            subject,
                            evidence: digest(&(resource, action)),
                            incident: true,
                        });
                    }
                }
            }
            // v4 Defect 6: any newly observed dark identity opens a case immediately (P1 if Tier-0 reachable).
            for (dark_id, dark_case) in &view.dark_identities {
                let reaches_t0 = graph.witnesses.contains_key(dark_id);
                findings.signals.insert(Signal {
                    code: if reaches_t0 {
                        "DARK_IDENTITY_TIER0_REACH".into()
                    } else {
                        "DARK_IDENTITY_OBSERVED".into()
                    },
                    subject: dark_id.clone(),
                    evidence: dark_case.evidence.clone(),
                    incident: reaches_t0,
                });
            }
            let governance = reviews(trust, &view, &graph);
            for signal in findings.signals {
                let related: Vec<_> = view
                    .facts
                    .iter()
                    .filter(|f| {
                        f.change.evidence == signal.evidence
                            && (f.change.context.is_none()
                                || f.change.context.as_deref() == context)
                    })
                    .collect();
                let impacts: Vec<_> = graph
                    .impacts
                    .iter()
                    .filter(|(s, _, _)| *s == signal.subject)
                    .collect();
                let decision = decision::review(trust, &view, &graph, &signal, &related)
                    .unwrap_or_else(
                        |_| json!({"blocked":"CEDAR_EVALUATION_ERROR","dispatched":false}),
                    );
                let links: Vec<_> = findings
                    .request_links
                    .iter()
                    .filter(|l| {
                        (l.consumption == signal.evidence && l.credential == signal.subject)
                            || (l.invocation == signal.evidence && l.runtime == signal.subject)
                    })
                    .collect();
                let support = json!({"request_links":links,"cedar":decision,"context":context,"witnesses":graph.witnesses.get(&signal.subject),
                    "impacts":impacts,"coverage":graph.faults,"governance":governance.get(&signal.subject),"facts":related});
                pending.entry(signal).or_default().push(support);
            }
        }
        for (signal, support) in pending {
            let fingerprint = digest(&(&trust.tenant, &signal));
            let active: Option<String> = tx
                .query_row(
                    "SELECT id FROM episodes WHERE fingerprint=?",
                    [&fingerprint],
                    |r| r.get(0),
                )
                .optional()?;
            let id = active.unwrap_or_else(|| digest(&(&fingerprint, revision)));
            tx.execute(
                "INSERT OR REPLACE INTO active_signals VALUES(?,?)",
                params![fingerprint, revision],
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO episodes VALUES(?,?)",
                params![fingerprint, id],
            )?;
            let changed = if let Some(old) = tx
                .query_row("SELECT payload FROM cases WHERE id=?", [&id], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .optional()?
            {
                let old: Value = serde_json::from_slice(&old)?;
                old["support"] != json!(support)
            } else {
                true
            };
            if changed {
                tx.execute("INSERT OR IGNORE INTO case_history SELECT id,revision,payload,receipt FROM cases WHERE id=?",[&id])?;
                let payload = json!({"case_id":id,"fingerprint":fingerprint,"tenant":trust.tenant,"revision":revision,
                    "evidence":signal,"mapping_digest":registry.digest,"shadow_only":true,"support":support});
                tx.execute(
                    "INSERT OR REPLACE INTO cases(id,revision,payload,receipt) VALUES(?,?,?,NULL)",
                    params![id, revision, serde_json::to_vec(&payload)?],
                )?;
            }
        }
        tx.execute("DELETE FROM episodes WHERE fingerprint IN (SELECT fingerprint FROM active_signals WHERE seen<>?)",[revision])?;
        tx.execute("DELETE FROM active_signals WHERE seen<>?", [revision])?;
        tx.commit()?;
        if let Ok(mut cache) = self.cache.lock() {
            if cache.rows.len() as i64 + 1 == revision {
                cache.rows.push((revision, envelope.page.clone()));
                *cache
                    .sequences
                    .entry(envelope.page.producer.clone())
                    .or_default() = envelope.page.sequence;
                cache.sync_incremental();
            }
        }
        Ok(revision)
    }

    pub fn explain(
        &self,
        at: i64,
        known: Option<i64>,
        context: Option<&str>,
        entries: &[String],
    ) -> Result<Report> {
        ensure!(at >= 0, "invalid time");
        let rows = self.rows(known.unwrap_or(i64::MAX))?;
        let mut view = View::replay(&self.registry, &self.trust, &rows, at);
        if known.is_none() {
            view.faults.extend(stream_faults(&self.conn)?);
        }
        ensure!(
            at >= 0 && known.is_none_or(|r| r > 0 && view.revision == r),
            "invalid as-of time or revision"
        );
        let projection = || Projection::new(&self.registry, &self.trust, &view, context);
        let available_contexts: BTreeSet<_> = view
            .verified()
            .filter_map(|f| f.change.context.clone())
            .collect();
        ensure!(
            context.is_none_or(|c| available_contexts.contains(c)),
            "unobserved context"
        );
        let graph = projection().assess();
        let findings = detect(&self.registry, &self.trust, &rows, &view, &graph);
        let mut proposals = vec![];
        for entry in entries {
            let mut proposal = Proposal {
                entry: entry.clone(),
                cut: None,
                disconnect_confirmed_in_simulation: false,
                marginal_tre_bp: None,
                marginal_tre_a_bp: None,
                lost_pairs: Default::default(),
                reason: None,
            };
            match projection().cut(&BTreeSet::from([entry.clone()])) {
                Ok(cut) if !cut.actions.is_empty() => {
                    let after = projection()
                        .without(&cut.actions.keys().cloned().collect())?
                        .assess();
                    proposal.disconnect_confirmed_in_simulation =
                        graph.confirms_disconnect(&after, entry);
                    if proposal.disconnect_confirmed_in_simulation {
                        proposal.lost_pairs = ChangeImpact::compare(&graph, &after).lost_pairs;
                        proposal.marginal_tre_a_bp = graph
                            .tre_a
                            .origins
                            .lower_bp
                            .zip(after.tre_a.origins.lower_bp)
                            .map(|(x, y)| x as i64 - y as i64);
                        proposal.marginal_tre_bp = graph
                            .exposure
                            .lower_bp
                            .zip(after.exposure.lower_bp)
                            .map(|(x, y)| x as i64 - y as i64);
                    } else {
                        proposal.reason = Some("INCOMPLETE_OR_RESIDUAL_EXPOSURE".into())
                    }
                    proposal.cut = Some(cut);
                }
                Ok(_) => proposal.reason = Some("NO_CONFIRMED_PATH".into()),
                Err(err) => proposal.reason = Some(err.to_string()),
            }
            proposals.push(proposal);
        }
        let governance = reviews(&self.trust, &view, &graph);
        let coverage = self.coverage(&view, &graph, &findings);
        Ok(Report {
            coverage,
            freshness_deadline: view.freshness_deadline(&self.trust),
            governance,
            tenant: self.trust.tenant.clone(),
            revision: view.revision,
            valid_at: at,
            mapping_digest: self.registry.digest.clone(),
            available_contexts,
            facts: view.facts,
            uncertain: view.possible,
            graph,
            findings,
            proposals,
            shadow_only: true,
        })
    }

    /// Require positive, same-source withdrawal evidence on each former witness.
    /// This checks a projection only. It cannot attest provider effects or close a case.
    pub fn compare(
        &self,
        before: (i64, i64),
        after: (i64, i64),
        context: Option<&str>,
        entry: Option<&str>,
    ) -> Result<Value> {
        ensure!(
            before.0 < after.0 && before.1 <= after.1,
            "baseline must precede candidate"
        );
        let a = self.explain(before.1, Some(before.0), context, &[])?;
        let b = self.explain(after.1, Some(after.0), context, &[])?;
        let impact = ChangeImpact::compare(&a.graph, &b.graph);
        let mut result =
            json!({"baseline":before,"candidate":after,"impact":impact,"shadow_only":true});
        if let Some(entry) = entry {
            ensure!(self.trust.nodes.contains_key(entry), "unknown entry");
            let rows = self.rows(after.0)?;
            let mut latest = BTreeMap::new();
            for (revision, page) in &rows {
                if *revision <= before.0 {
                    continue;
                }
                for change in &page.changes {
                    if change.valid_from <= after.1 {
                        latest.insert(
                            (change.relation(), page.producer.clone()),
                            (page.observed_at, change),
                        );
                    }
                }
            }
            let mut receipts = BTreeSet::new();
            let mut withdrawn = BTreeSet::new();
            for f in a
                .facts
                .iter()
                .filter(|f| f.change.decision == Decision::Verified)
            {
                let key = (f.id.clone(), f.producer.clone());
                let Some((at, c)) = latest.get(&key) else {
                    continue;
                };
                if *at > before.1
                    && *at <= after.1
                    && c.valid_from > before.1
                    && c.decision == Decision::Delete
                {
                    receipts.insert((f.id.clone(), f.producer.clone(), c.evidence.clone()));
                    withdrawn.insert(key);
                }
            }
            let observed = stream_faults(&self.conn)?.is_empty()
                && a.graph.confirms_disconnect(&b.graph, entry)
                && a.graph.witnesses[entry].values().all(|path| {
                    path.edges.iter().any(|edge| {
                        let mut supports = a
                            .facts
                            .iter()
                            .filter(|f| &f.id == edge && f.change.decision == Decision::Verified);
                        supports.clone().next().is_some()
                            && supports
                                .all(|f| withdrawn.contains(&(f.id.clone(), f.producer.clone())))
                    })
                });
            result["readback"] = json!({"entry":entry,"observed_disconnect":observed,"withdrawals":receipts,"provider_closure_verified":false});
        }
        Ok(result)
    }

    pub fn outbox(&self) -> Result<Vec<Value>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM cases WHERE receipt IS NULL ORDER BY revision,id")?;
        let mut cursor = stmt.query([])?;
        let mut events = vec![];
        while let Some(row) = cursor.next()? {
            events.push(serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)?)
        }
        Ok(events)
    }

    pub fn acknowledge(&self, id: &str, receipt: &str) -> Result<()> {
        ensure!(
            !receipt.trim().is_empty() && receipt.len() <= 192,
            "invalid receipt"
        );
        ensure!(
            self.conn.execute(
                "UPDATE cases SET receipt=? WHERE id=? AND (receipt IS NULL OR receipt=?)",
                params![receipt, id, receipt]
            )? == 1,
            "unknown case or conflicting receipt"
        );
        Ok(())
    }
}
impl HybridArgs {
    pub async fn run(self, bundle: &ContractBundle) -> Result<()> {
        let trust: Trust =
            serde_json::from_slice(&std::fs::read(self.trust)?).context("inventory")?;
        let pdp = HybridPdp::load()?;
        let mut journal = Journal::open(&self.db, trust, Registry::compile(bundle)?)?;
        let now = chrono::Utc::now().timestamp();
        let result = match self.command {
            Operation::Attest {
                request,
                audience,
                graph_key,
            } => {
                let key = ring::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(
                    &std::fs::read(graph_key)?,
                )
                .map_err(|_| anyhow::anyhow!("invalid graph key"))?;
                ensure!(
                    journal.trust.receivers.contains_key(&audience),
                    "unconfigured receiver"
                );
                json!(journal.attest(
                    serde_json::from_slice(&std::fs::read(request)?)?,
                    &audience,
                    now,
                    &key
                )?)
            }
            Operation::Usage { receipt, audience } => {
                let msg: irongraph_wire::Signed<irongraph_wire::Usage> =
                    serde_json::from_slice(&std::fs::read(receipt)?)?;
                let key = journal
                    .trust
                    .receivers
                    .get(&audience)
                    .context("unknown receiver")?
                    .resource;
                journal.usage(&msg, &key, now)?;
                json!({"recorded":true,"succeeded":msg.body.succeeded})
            }
            Operation::Status { require_ready } => {
                let status = journal.health(now)?;
                println!("{}", serde_json::to_string_pretty(&status)?);
                ensure!(!require_ready || status.ready, "source readiness failed");
                return Ok(());
            }
            Operation::CheckConfig {
                access,
                integrations,
                conformance,
            } => {
                service::check_config(&journal, access, integrations, conformance, now)?;
                json!({"valid":true,"shadow_only":true})
            }
            Operation::Listen {
                access,
                bind,
                integrations,
                sglang_verdict_url,
                sglang_verdict_model,
            } => {
                let sglang_cfg =
                    sglang_verdict_url.map(|base_url| irongraph_sglang::SglangClientConfig {
                        base_url,
                        served_model_name: sglang_verdict_model,
                        ..Default::default()
                    });
                return service::listen(journal, access, bind, integrations, sglang_cfg).await;
            }
            Operation::Triage {
                subject,
                detector,
                at,
                revision,
                context,
                sglang_verdict_url,
                sglang_verdict_model,
            } => {
                let req = triage::TriageRequest {
                    subject,
                    detector,
                    at,
                    revision,
                    context,
                    case_id: None,
                    hard_behavioral_posture_anomaly: false,
                    cryptographic_unattested_external_posture: false,
                };
                let snap = journal.prepare_triage_snapshot(&req, now)?;
                let cfg = sglang_verdict_url.map(|base_url| irongraph_sglang::SglangClientConfig {
                    base_url,
                    served_model_name: sglang_verdict_model,
                    ..Default::default()
                });
                let rec = triage::execute_v3_ooda(&snap, &req, cfg.as_ref()).await?;
                let entry = journal.append_triage_ledger(&rec, now)?;
                serde_json::to_value(entry)?
            }
            Operation::Import { pages, replay } => {
                let pages: Vec<SignedPage> = serde_json::from_slice(&std::fs::read(pages)?)?;
                let revisions = pages
                    .into_iter()
                    .map(|p| {
                        let clock = if replay {
                            p.page.observed_at.min(now)
                        } else {
                            now
                        };
                        journal.import(p, clock)
                    })
                    .collect::<Result<Vec<_>>>()?;
                json!({"revisions":revisions,"shadow_only":true})
            }
            Operation::Explain {
                at,
                revision,
                context,
                entry,
            } => serde_json::to_value(journal.explain(
                at.unwrap_or(now),
                revision,
                context.as_deref(),
                &entry,
            )?)?,
            Operation::Tool {
                name,
                subject,
                at,
                revision,
                context,
            } => {
                use irongraph_mcp::hybrid::{Reader, Session};
                ensure!(at.unwrap_or(now) >= 0, "invalid time");
                let rows = journal.rows(revision.unwrap_or(i64::MAX))?;
                let mut view =
                    View::replay(&journal.registry, &journal.trust, &rows, at.unwrap_or(now));
                if revision.is_none() {
                    view.faults.extend(stream_faults(&journal.conn)?);
                }
                ensure!(
                    view.at >= 0 && revision.is_none_or(|r| r > 0 && view.revision == r),
                    "unknown revision"
                );
                ensure!(
                    context.is_none() || view.verified().any(|f| f.change.context == context),
                    "unobserved context"
                );
                let graph =
                    Projection::new(&journal.registry, &journal.trust, &view, context.as_deref())
                        .assess();
                Session::for_subject(
                    Reader {
                        trust: &journal.trust,
                        view: &view,
                        registry: &journal.registry,
                        graph: &graph,
                    },
                    &subject,
                )?
                .invoke(&name, "N01")?
            }
            Operation::Compare {
                before,
                after,
                baseline_at,
                entry,
                at,
                context,
            } => journal.compare(
                (before, baseline_at.unwrap_or(at)),
                (after, at),
                context.as_deref(),
                entry.as_deref(),
            )?,
            Operation::Shadow {
                action,
                target,
                vector,
                context,
                at,
                revision,
            } => {
                let mut data: Value = serde_json::from_slice(&std::fs::read(vector)?)?;
                ensure!(data.is_object(), "expected a TCB vector");
                let report =
                    journal.explain(at.unwrap_or(now), revision, context.as_deref(), &[])?;
                let node = journal.trust.nodes.get(&target).context("unknown target")?;
                let graph = &report.graph;
                let protected = node.is_protected_sink()
                    || graph.standing.protected_dependencies.contains(&target)
                    || !graph.faults.is_empty()
                    || !stream_faults(&journal.conn)?.is_empty()
                    || graph.impacts.iter().any(|(from, to, _)| {
                        from == &target && journal.trust.nodes[to].is_protected_sink()
                    });
                if !graph.faults.is_empty() {
                    data["open_d4_in_region"] = json!(true);
                    data["coverage_complete"] = json!(false);
                }
                let allow = pdp.shadow(&action, &target, Some(protected), data)?;
                json!({"shadow_only":true,"revision":report.revision,"target":target,"protected":protected,
                    "action":action,"would_allow":allow,"dispatched":false})
            }
            Operation::Plan {
                entry,
                edge,
                context,
                at,
            } => {
                let plan = journal.plan(&entry, &edge, &context, at.unwrap_or(now))?;
                json!({"plan":plan,"delta":plan.delta()?,"dispatched":false})
            }
            Operation::Reserve { approval } => {
                json!({"reserved":journal.reserve(&serde_json::from_slice(&std::fs::read(approval)?)?,now)?,"dispatched":false})
            }
            Operation::Readback { proof } => {
                journal.verify_readback(&serde_json::from_slice(&std::fs::read(proof)?)?, now)?
            }
            Operation::Cohort { evaluation } => journal
                .evaluate_cohort(&serde_json::from_slice(&std::fs::read(evaluation)?)?, now)?,
            Operation::Preflight {
                candidate,
                revision,
                at,
            } => journal.preflight(
                serde_json::from_slice(&std::fs::read(candidate)?)?,
                revision,
                at.unwrap_or(now),
            )?,
            Operation::Cutover { proof } => {
                journal.cutover(&serde_json::from_slice(&std::fs::read(proof)?)?, now)?
            }
            Operation::Outbox => json!(journal.outbox()?),
            Operation::Ack { case_id, receipt } => {
                journal.acknowledge(&case_id, &receipt)?;
                json!({"delivery_acknowledged":case_id})
            }
        };
        println!("{}", serde_json::to_string_pretty(&result)?);
        ensure!(
            result.get("admissible") != Some(&Value::Bool(false)),
            "change blocked"
        );
        ensure!(
            result.get("evidence_passed") != Some(&Value::Bool(false)),
            "cohort below release threshold"
        );
        Ok(())
    }
}
