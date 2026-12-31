//! Single-tenant signed ingestion and at-least-once case delivery.
//! No network I/O inside a SQLite transaction or the journal mutex.
use super::*;
use crate::access::{protect, Access, AuthenticatedPrincipal};
use axum::{
    extract::{Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use irongraph_wire::{hash, Delivery, Signed};
use reqwest::{Client, Url};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone)]
pub struct Service {
    journal: Arc<Mutex<Journal>>,
    health_cache: Arc<std::sync::RwLock<Option<(i64, health::Health)>>>,
    sglang: Option<irongraph_sglang::SglangClientConfig>,
}
impl Service {
    pub fn new(j: Journal) -> Self {
        Self::with_sglang(j, None)
    }
    pub fn with_sglang(j: Journal, sglang: Option<irongraph_sglang::SglangClientConfig>) -> Self {
        Self {
            journal: Arc::new(Mutex::new(j)),
            health_cache: Arc::new(std::sync::RwLock::new(None)),
            sglang,
        }
    }
    pub fn invalidate_health(&self) {
        if let Ok(mut guard) = self.health_cache.write() {
            *guard = None;
        }
    }
    async fn cached_health(&self) -> Result<health::Health> {
        let now = chrono::Utc::now().timestamp();
        if let Ok(guard) = self.health_cache.read() {
            if let Some((ts, ref h)) = *guard {
                if now - ts <= 1 {
                    return Ok(h.clone());
                }
            }
        }
        let h = self.with(move |j| j.health(now)).await?;
        if let Ok(mut guard) = self.health_cache.write() {
            *guard = Some((now, h.clone()));
        }
        Ok(h)
    }
    async fn with<T: Send + 'static>(
        &self,
        func: impl FnOnce(&mut Journal) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.journal.clone();
        tokio::task::spawn_blocking(move || {
            let mut j = db
                .lock()
                .map_err(|_| anyhow::anyhow!("journal unavailable"))?;
            func(&mut j)
        })
        .await?
    }
}

fn reply(code: StatusCode, v: Value) -> Response {
    (code, [("content-type", "application/json")], v.to_string()).into_response()
}
async fn ingest(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    // Parse JSON before acquiring the journal mutex to minimize lock hold time.
    let page: SignedPage = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed signed page payload");
            return reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error":"rejected or unavailable, check journal and sequence"}),
            );
        }
    };
    let res = state
        .with(move |j| j.import(page, chrono::Utc::now().timestamp()))
        .await;
    state.invalidate_health();
    match res {
        Ok(revision) => reply(StatusCode::OK, json!({"revision":revision})),
        Err(err) => {
            tracing::warn!(error = %err, "rejected signed page on /v3/pages");
            reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error":"rejected or unavailable, check journal and sequence"}),
            )
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    at: Option<i64>,
    revision: Option<i64>,
    context: Option<String>,
    #[serde(default)]
    entry: Vec<String>,
}
async fn explain(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let q: Query = match serde_json::from_slice(&body) {
        Ok(q) => q,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/explain query");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    if q.entry.len() > 16 {
        tracing::warn!(
            entries = q.entry.len(),
            "rejected /v3/explain: too many entries"
        );
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    match state
        .with(move |j| {
            Ok(serde_json::to_value(j.explain(
                q.at.unwrap_or_else(|| chrono::Utc::now().timestamp()),
                q.revision,
                q.context.as_deref(),
                &q.entry,
            )?)?)
        })
        .await
    {
        Ok(value) => reply(StatusCode::OK, value),
        Err(err) => {
            tracing::warn!(error = %err, "rejected /v3/explain query");
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
    }
}
async fn cases(State(state): State<Service>) -> Response {
    match state.with(|j| j.outbox()).await {
        Ok(value) => reply(StatusCode::OK, json!(value)),
        Err(err) => {
            tracing::error!(error = %err, "failed to read /v3/cases outbox");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
async fn ready(State(state): State<Service>) -> Response {
    match state.cached_health().await {
        Ok(health) => reply(
            if health.ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            json!(health),
        ),
        Err(err) => {
            tracing::error!(error = %err, "failed /v3/ready health evaluation");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
async fn metrics(State(state): State<Service>) -> Response {
    match state.cached_health().await {
        Ok(health) => (
            [("content-type", "text/plain; version=0.0.4")],
            health.metrics(),
        )
            .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "failed /v3/metrics evaluation");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UsageIngress {
    audience: String,
    receipt: irongraph_wire::Signed<irongraph_wire::Usage>,
}
async fn usage_ingress(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let payload: UsageIngress = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/usage payload");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    let succeeded = payload.receipt.body.succeeded;
    let res = state
        .with(move |j| {
            let key = j
                .trust
                .receivers
                .get(&payload.audience)
                .context("unknown receiver audience")?
                .resource
                .clone();
            j.usage(&payload.receipt, &key, chrono::Utc::now().timestamp())
        })
        .await;
    state.invalidate_health();
    match res {
        Ok(()) => reply(
            StatusCode::OK,
            json!({"recorded": true, "succeeded": succeeded}),
        ),
        Err(err) => {
            tracing::warn!(error = %err, "rejected /v3/usage signed receipt");
            reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "invalid or unmatched signed usage receipt"}),
            )
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightQuery {
    revision: i64,
    at: Option<i64>,
    candidate: Page,
}
async fn preflight_handler(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let q: PreflightQuery = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/preflight request");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    match state
        .with(move |j| {
            j.preflight(
                q.candidate,
                q.revision,
                q.at.unwrap_or_else(|| chrono::Utc::now().timestamp()),
            )
        })
        .await
    {
        Ok(val) => reply(StatusCode::OK, val),
        Err(err) => {
            tracing::warn!(error = %err, "rejected /v3/preflight evaluation");
            reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": err.to_string()}),
            )
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GatehouseDeltaQuery {
    subject: String,
    runtime: String,
    tool: String,
    downstream: String,
    target: String,
    context: Option<String>,
    at: Option<i64>,
    revision: Option<i64>,
}
/// Read-only `graph.delta.v1` step-up check for Gatehouse / approval services (§5.1, §9.1.2).
/// Never signs or issues credentials inside the HTTP listener.
async fn gatehouse_delta(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let q: GatehouseDeltaQuery = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/gatehouse/delta query");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    match state
        .with(move |j| {
            let at = q.at.unwrap_or_else(|| chrono::Utc::now().timestamp());
            let report = j.explain(at, q.revision, q.context.as_deref(), &[])?;
            let g = &report.graph;
            let ids = [
                q.subject.as_str(),
                q.runtime.as_str(),
                q.tool.as_str(),
                q.downstream.as_str(),
                q.target.as_str(),
            ];
            let (dark_cases, _) = j.dark_identities_snapshot(at)?;
            let dark_involved: Vec<&str> = ids
                .iter()
                .copied()
                .filter(|id| dark_cases.contains_key(*id))
                .collect();
            let protected = !g.faults.is_empty()
                || !dark_involved.is_empty()
                || ids.iter().any(|id| {
                    g.possible.contains(*id)
                        || g.standing.protected_dependencies.contains(*id)
                        || j.trust
                            .nodes
                            .get(*id)
                            .is_some_and(|n| n.is_protected_sink())
                });
            Ok(json!({
                "schema": "graph.delta.v1",
                "tenant": report.tenant,
                "revision": report.revision,
                "valid_at": report.valid_at,
                "mapping_digest": report.mapping_digest,
                "covered_through": g.covered_through,
                "protected_step_up_required": protected,
                "required_mediation": if protected { "M3" } else { "M2" },
                "dark_identities_involved": dark_involved,
                "faults": g.faults,
                "standing": g.standing,
                "signed_by_http": false
            }))
        })
        .await
    {
        Ok(val) => reply(StatusCode::OK, val),
        Err(err) => {
            tracing::warn!(error = %err, "failed /v3/gatehouse/delta query");
            StatusCode::UNPROCESSABLE_ENTITY.into_response()
        }
    }
}

async fn v3_triage(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let req: triage::TriageRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/triage payload");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    let req_clone = req.clone();
    let now = chrono::Utc::now().timestamp();
    let snap = match state
        .with(move |j| j.prepare_triage_snapshot(&req_clone, now))
        .await
    {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "failed to prepare /v3/triage snapshot");
            return reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": err.to_string()}),
            );
        }
    };
    let rec = match triage::execute_v3_ooda(&snap, &req, state.sglang.as_ref()).await {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(error = %err, "v3 OODA triage execution failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match state
        .with(move |j| j.append_triage_ledger(&rec, chrono::Utc::now().timestamp()))
        .await
    {
        Ok(entry) => reply(StatusCode::OK, json!(entry)),
        Err(err) => {
            tracing::error!(error = %err, "failed to append v3 triage ledger");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn v3_ledger(State(state): State<Service>) -> Response {
    match state.with(|j| j.triage_ledger()).await {
        Ok((entries, verified)) => reply(
            StatusCode::OK,
            json!({"chain_verified": verified, "entries": entries}),
        ),
        Err(err) => {
            tracing::error!(error = %err, "failed to read /v3/ledger");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V3ConnectorRequest {
    connector: crate::connectors::SocSoarConnectorKind,
    case_id: String,
}
async fn v3_connector_format(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let req: V3ConnectorRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/connectors/format request");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    let conn = req.connector;
    match state
        .with(move |j| j.format_connector(conn, &req.case_id))
        .await
    {
        Ok(payload) => reply(
            StatusCode::OK,
            json!({"connector": conn, "payload": payload}),
        ),
        Err(err) => {
            tracing::warn!(error = %err, "v3 connector format lookup failed");
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

async fn v3_dark_identities(State(state): State<Service>) -> Response {
    let now = chrono::Utc::now().timestamp();
    match state
        .with(move |j| {
            let (cases, completeness) = j.dark_identities_snapshot(now)?;
            Ok(json!({
                "tenant": j.trust.tenant,
                "checked_at": now,
                "cases": cases,
                "completeness": completeness,
                "shadow_only": true
            }))
        })
        .await
    {
        Ok(val) => reply(StatusCode::OK, val),
        Err(err) => {
            tracing::error!(error = %err, "failed /v3/dark-identities evaluation");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn v3_maturity(State(state): State<Service>) -> Response {
    let now = chrono::Utc::now().timestamp();
    match state.with(move |j| j.maturity_snapshot(now)).await {
        Ok(val) => reply(StatusCode::OK, val),
        Err(err) => {
            tracing::error!(error = %err, "failed /v3/maturity evaluation");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn v3_trust_epoch(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let signed: governance_epoch::SignedTrustEpoch = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/governance/trust-epoch");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    let res = state.with(move |j| j.apply_trust_epoch(signed)).await;
    state.invalidate_health();
    match res {
        Ok(epoch) => reply(
            StatusCode::OK,
            json!({"applied": true, "trust_epoch": epoch}),
        ),
        Err(err) => {
            tracing::warn!(error = %err, "rejected /v3/governance/trust-epoch");
            reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": err.to_string()}),
            )
        }
    }
}

async fn v3_dark_transition(State(state): State<Service>, body: axum::body::Bytes) -> Response {
    let req: governance_epoch::DarkTransitionRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "rejected malformed /v3/dark-identities/transition");
            return StatusCode::UNPROCESSABLE_ENTITY.into_response();
        }
    };
    let res = state.with(move |j| j.record_dark_transition(req)).await;
    state.invalidate_health();
    match res {
        Ok(case) => reply(StatusCode::OK, json!({"updated": true, "case": case})),
        Err(err) => {
            tracing::warn!(error = %err, "rejected /v3/dark-identities/transition");
            reply(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": err.to_string()}),
            )
        }
    }
}

async fn v3_feedback_submit(
    State(state): State<Service>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    body: axum::body::Bytes,
) -> Response {
    let req: governance_epoch::V3FeedbackSubmitRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    };
    let now = chrono::Utc::now().timestamp();
    match state
        .with(move |j| j.submit_v3_feedback(&req, &principal, now))
        .await
    {
        Ok(id) => reply(StatusCode::OK, json!({"feedback_id": id})),
        Err(err) => reply(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": err.to_string()}),
        ),
    }
}

async fn v3_feedback_confirm(
    State(state): State<Service>,
    Extension(principal): Extension<AuthenticatedPrincipal>,
    body: axum::body::Bytes,
) -> Response {
    let req: governance_epoch::V3FeedbackConfirmRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    };
    let now = chrono::Utc::now().timestamp();
    match state
        .with(move |j| j.confirm_v3_feedback(&req.feedback_id, &principal, now))
        .await
    {
        Ok(()) => reply(StatusCode::OK, json!({"confirmed": true})),
        Err(err) => reply(StatusCode::FORBIDDEN, json!({"error": err.to_string()})),
    }
}

async fn v3_calibrator_refit(State(state): State<Service>) -> Response {
    let now = chrono::Utc::now().timestamp();
    match state.with(move |j| j.refit_v3_calibrator(now)).await {
        Ok(val) => reply(StatusCode::OK, val),
        Err(err) => reply(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": err.to_string()}),
        ),
    }
}

pub fn router(state: Service, access: Access) -> Result<Router> {
    ensure!(
        state
            .journal
            .lock()
            .map_err(|_| anyhow::anyhow!("journal unavailable"))?
            .trust
            .tenant
            == access.tenant,
        "access tenant mismatch"
    );
    Ok(protect(
        Router::new()
            .route("/v3/pages", post(ingest))
            .route("/v3/usage", post(usage_ingress))
            .route("/v3/explain", post(explain))
            .route("/v3/preflight", post(preflight_handler))
            .route("/v3/gatehouse/delta", post(gatehouse_delta))
            .route("/v3/triage", post(v3_triage))
            .route("/v3/ledger", get(v3_ledger))
            .route("/v3/connectors/format", post(v3_connector_format))
            .route("/v3/cases", get(cases))
            .route("/v3/dark-identities", get(v3_dark_identities))
            .route("/v3/dark-identities/transition", post(v3_dark_transition))
            .route("/v3/governance/trust-epoch", post(v3_trust_epoch))
            .route("/v3/feedback/submit", post(v3_feedback_submit))
            .route("/v3/feedback/confirm", post(v3_feedback_confirm))
            .route("/v3/calibrator/refit", post(v3_calibrator_refit))
            .route("/v3/maturity", get(v3_maturity))
            .route("/v3/live", get(|| async { StatusCode::NO_CONTENT }))
            .route("/v3/ready", get(ready))
            .route("/v3/metrics", get(metrics))
            .with_state(state),
        Some(access),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Endpoint {
    url: String,
    token_file: PathBuf,
}
impl Endpoint {
    fn url(&self) -> Result<Url> {
        let u = Url::parse(&self.url)?;
        ensure!(
            u.scheme() == "https"
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none(),
            "endpoint must be HTTPS without credentials or query"
        );
        Ok(u)
    }
    fn token(&self) -> Result<String> {
        let token = std::fs::read_to_string(&self.token_file)?.trim().to_owned();
        ensure!(token.len() >= 32, "missing endpoint credential");
        Ok(token)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sink {
    endpoint: Endpoint,
    receipt_key: irongraph_wire::PubKey,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Integrations {
    #[serde(default)]
    sources: BTreeMap<String, Endpoint>,
    sink: Option<Sink>,
}

async fn bounded<T: serde::de::DeserializeOwned>(mut resp: reqwest::Response) -> Result<T> {
    ensure!(resp.status().is_success(), "unsuccessful receiver response");
    let mut bytes = vec![];
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            chunk.len() + bytes.len() <= 8 * 1024 * 1024,
            "oversize response"
        );
        bytes.extend(chunk);
    }
    Ok(serde_json::from_slice(&bytes)?)
}

async fn poll(
    client: &Client,
    state: &Service,
    producer: String,
    endpoint: &Endpoint,
) -> Result<()> {
    let name = producer.clone();
    let seq = state
        .with(move |j| {
            Ok(j.conn.query_row(
                "SELECT COALESCE(max(sequence),0) FROM journal WHERE producer=?",
                [name],
                |r| r.get::<_, i64>(0),
            )?)
        })
        .await?;
    let response = client
        .get(endpoint.url()?)
        .bearer_auth(endpoint.token()?)
        .query(&[("after", seq)])
        .send()
        .await?;
    let pages: Vec<SignedPage> = bounded(response).await?;
    let res = state
        .with(move |j| {
            for p in pages {
                ensure!(p.page.producer == producer, "feed binding mismatch");
                j.import(p, chrono::Utc::now().timestamp())?;
            }
            Ok(())
        })
        .await;
    state.invalidate_health();
    res
}

/// Outbound payload is intentionally small. Keep evidence references and identities local.
pub fn dispatch_body(case: &Value) -> Value {
    json!({"tenant":case["tenant"],"case_id":case["case_id"],"revision":case["revision"],
        "code":case["evidence"]["code"],"incident":case["evidence"]["incident"],
        "shadow_only":true,"content_digest":digest(case)})
}
impl Journal {
    pub fn confirm_delivery(
        &self,
        receipt: &Signed<Delivery>,
        key: &irongraph_wire::PubKey,
        now: i64,
    ) -> Result<()> {
        receipt.verify(&self.trust.tenant, "irongraph", now, 300, key)?;
        let d = &receipt.body;
        let raw: Vec<u8> =
            self.conn
                .query_row("SELECT payload FROM cases WHERE id=?", [&d.case_id], |r| {
                    r.get(0)
                })?;
        let current: Value = serde_json::from_slice(&raw)?;
        ensure!(
            hash(&dispatch_body(&current))? == d.digest
                && !d.remote_id.trim().is_empty()
                && d.remote_id.len() <= 192,
            "mismatched version"
        );
        ensure!(self.conn.execute("UPDATE cases SET receipt=? WHERE id=? AND payload=? AND (receipt IS NULL OR receipt=?)",
            params![d.remote_id,d.case_id,raw,d.remote_id])?==1,"conflicting or stale delivery");
        Ok(())
    }
    pub fn monitor(&mut self, at: i64) -> Result<BTreeSet<String>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rows = sync_rows(&tx, &self.trust, &self.cache, i64::MAX)?;
        let view = View::replay(&self.registry, &self.trust, &rows, at);
        let mut faults = view.faults;
        faults.extend(stream_faults(&tx)?);
        if self.trust.expected.is_empty() {
            faults.insert("MISSING_EXPECTED_INVENTORY".into());
        }
        let prior = tx
            .prepare("SELECT fault FROM monitored")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        for recovered in prior.difference(&faults) {
            tx.execute("DELETE FROM monitored WHERE fault=?", [recovered])?;
        }
        for fault in faults.difference(&prior) {
            let id = digest(&("monitor", &self.trust.tenant, view.revision, fault, at));
            tx.execute("INSERT INTO monitored VALUES(?,?)", params![fault, id])?;
            let payload = json!({"case_id":id,"revision":view.revision,"tenant":self.trust.tenant,"shadow_only":true,
                "evidence":{"code":"D4","subject":self.trust.tenant,"evidence":fault,"incident":true}});
            tx.execute(
                "INSERT OR IGNORE INTO cases(id,revision,payload) VALUES(?,?,?)",
                params![id, view.revision, serde_json::to_vec(&payload)?],
            )?;
        }
        tx.commit()?;
        Ok(faults)
    }
}

async fn deliver(client: &Client, state: &Service, sink: &Sink, case: Value) -> Result<()> {
    let body = dispatch_body(&case);
    let response = client
        .post(sink.endpoint.url()?)
        .bearer_auth(sink.endpoint.token()?)
        .header("Idempotency-Key", digest(&body))
        .json(&body)
        .send()
        .await?;
    let receipt: Signed<Delivery> = bounded(response).await?;
    ensure!(
        receipt.body.digest == hash(&body)? && receipt.body.case_id == body["case_id"],
        "unrelated callback"
    );
    let key = sink.receipt_key.clone();
    state
        .with(move |j| j.confirm_delivery(&receipt, &key, chrono::Utc::now().timestamp()))
        .await
}

fn load_integrations(journal: &Journal, integrations: Option<PathBuf>) -> Result<Integrations> {
    let config: Integrations = match integrations {
        None => Default::default(),
        Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
    };
    for (name, source) in &config.sources {
        ensure!(
            journal.trust.producers.contains_key(name),
            "unregistered source"
        );
        source.url()?;
        source.token()?;
    }
    if let Some(sink) = &config.sink {
        sink.endpoint.url()?;
        sink.endpoint.token()?;
    }
    Ok(config)
}
pub(super) fn check_config(
    journal: &Journal,
    access: PathBuf,
    integrations: Option<PathBuf>,
    conformance: Option<PathBuf>,
    now: i64,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let cfg = Access::load(access)?;
    let trust = &journal.trust;
    ensure!(cfg.tenant == trust.tenant, "access tenant mismatch");
    let config = load_integrations(journal, integrations)?;
    if let Some(dir) = conformance {
        ensure!(
            trust.nodes.values().any(|n| n.is_protected_sink())
                && trust.expected.keys().eq(trust.producers.keys()),
            "require Tier-0 inventory and matching registered and expected sources"
        );
        ensure!(
            cfg.principals
                .values()
                .any(|r| *r == crate::access::Role::Analyst)
                && (cfg
                    .principals
                    .values()
                    .any(|r| *r == crate::access::Role::Ingest)
                    || config.sources.len() == trust.expected.len()),
            "missing service roles"
        );
        let synthetic_fixture_pub = irongraph_wire::MlDsa87KeyPair::from_seed(&[42; 32])
            .public_key()
            .to_hex();
        let mut keys = BTreeSet::new();
        for (name, source) in &trust.expected {
            let producer = &trust.producers[name];
            let pk = irongraph_wire::MlDsa87PublicKey::from_hex(&producer.public_key)?;
            ensure!(
                keys.insert(pk.clone())
                    && !pk.is_zero()
                    && !pk.to_hex().eq_ignore_ascii_case(&synthetic_fixture_pub),
                "duplicate, empty or fixture key"
            );
            ensure!(
                source.scope == producer.scope
                    && source.verified_since <= now
                    && source.review_expires > now
                    && source.required.keys().all(|k| producer.kinds.contains(k)),
                "unverified scope"
            );
            let file = dir.join(source.conformance_digest.to_lowercase());
            ensure!(
                hex::encode(Sha256::digest(std::fs::read(file)?))
                    == source.conformance_digest.to_lowercase(),
                "conformance digest mismatch"
            );
        }
    }
    Ok(())
}

pub async fn listen(
    journal: Journal,
    access: PathBuf,
    bind: SocketAddr,
    integrations: Option<PathBuf>,
    sglang: Option<irongraph_sglang::SglangClientConfig>,
) -> Result<()> {
    let config = load_integrations(&journal, integrations)?;
    let client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()?;
    let state = Service::with_sglang(journal, sglang);
    let app = router(state.clone(), Access::load(access)?)?;
    let listener = tokio::net::TcpListener::bind(bind).await?;
    for (name, endpoint) in config.sources {
        let client = client.clone();
        let db = state.clone();
        tokio::spawn(async move {
            loop {
                if poll(&client, &db, name.clone(), &endpoint).await.is_err() {
                    tracing::warn!(producer=%name,"feed failed, retrying durable cursor");
                }
                let producer_for_wfq = name.clone();
                let wait_s = db
                    .with(move |j| {
                        j.wfq_poll_interval_s(&producer_for_wfq, chrono::Utc::now().timestamp())
                    })
                    .await
                    .unwrap_or(15);
                tokio::time::sleep(Duration::from_secs(wait_s)).await;
            }
        });
    }
    let db = state.clone();
    tokio::spawn(async move {
        loop {
            if db
                .with(|j| j.monitor(chrono::Utc::now().timestamp()))
                .await
                .is_err()
            {
                tracing::error!("coverage check failed");
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
    if let Some(sink) = config.sink {
        tokio::spawn(async move {
            loop {
                match state.with(|j| j.outbox()).await {
                    Ok(cases) => {
                        for case in cases {
                            if deliver(&client, &state, &sink, case).await.is_err() {
                                tracing::warn!("delivery pending");
                            }
                        }
                    }
                    Err(_) => tracing::error!("outbox unavailable"),
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {_ =term.recv()=>{},_ =tokio::signal::ctrl_c()=>{}}
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
