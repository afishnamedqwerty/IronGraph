use crate::{IronGraphPipeline, SocSoarConnectorKind};
use axum::{
    extract::State,
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use irongraph_cedar::{
    AutonomyRolloutMode, CedarPolicySymbolicVerifier, Fido2QuorumAttestation,
    PresignedTier0Playbook,
};
use irongraph_contracts::{ApmContext, OcsfEvent, TriageClass};
use irongraph_detectors::RawSituation;
use irongraph_graph::{OpenGraphEdge, OpenGraphNode, SpeculativePlanDiff};
use irongraph_telemetry::RawVendorEvent;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

fn json_resp<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    let body = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

fn parse_body<T: for<'de> Deserialize<'de>>(body: &str) -> Result<T, Box<Response>> {
    serde_json::from_str(body).map_err(|e| {
        Box::new(json_resp(
            StatusCode::BAD_REQUEST,
            &json!({ "error": e.to_string() }),
        ))
    })
}

#[derive(Debug, Deserialize)]
pub struct IngestRawRequest {
    pub raw: RawVendorEvent,
    #[serde(default)]
    pub apm: ApmContext,
}

#[derive(Debug, Deserialize)]
pub struct CdcEdgeRequest {
    pub edge: OpenGraphEdge,
    pub creating_event: Option<OcsfEvent>,
}

#[derive(Debug, Deserialize)]
pub struct DeleteEdgeRequest {
    pub edge_id: String,
}

#[derive(Debug, Deserialize)]
pub struct TriageSituationRequest {
    pub situation: RawSituation,
    #[serde(default)]
    pub apm: ApmContext,
    pub quorum: Option<Fido2QuorumAttestation>,
    pub presigned_playbook: Option<PresignedTier0Playbook>,
}

#[derive(Debug, Deserialize)]
pub struct RolloutModeRequest {
    pub mode: AutonomyRolloutMode,
}

#[derive(Debug, Deserialize)]
pub struct SubmitFeedbackRequest {
    pub situation_uid: String,
    pub trigger_key: String,
    pub pooled_log_odds: f64,
    pub adjudicated_class: TriageClass,
    pub model_matched_ground_truth: bool,
    pub is_random_auto_close_audit: bool,
    pub primary_analyst_id: String,
    #[serde(default)]
    pub missed_evidence_uids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConfirmFeedbackRequest {
    pub feedback_id: String,
    pub second_analyst_id: String,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub manifest_version: String,
    pub model_artifact: String,
    pub nodes: usize,
    pub edges: usize,
    pub tre_ratio: f64,
    pub min_cut_cardinality: usize,
    pub cedar_policy_sha256: String,
    pub stale_sources: Vec<String>,
    pub worm_ledger_entries: usize,
    pub auto_triage_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct FormatConnectorRequest {
    pub connector: SocSoarConnectorKind,
    pub situation_uid: String,
}

pub fn build_router(pipeline: Arc<IronGraphPipeline>) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        .route("/v1/telemetry/raw", post(ingest_raw_handler))
        .route("/v1/graph/node", post(cdc_node_handler))
        .route("/v1/graph/edge", post(cdc_edge_handler))
        .route("/v1/graph/edge/delete", post(cdc_delete_edge_handler))
        .route("/v1/graph/speculative-gate", post(speculative_gate_handler))
        .route("/v1/detectors/d4/audit", post(d4_audit_handler))
        .route("/v1/detectors/d5/snapshot", post(d5_snapshot_handler))
        .route("/v1/triage/situation", post(triage_situation_handler))
        .route("/v1/cedar/verify", get(cedar_verify_handler))
        .route("/v1/cedar/rollout-mode", post(set_rollout_mode_handler))
        .route("/v1/remediations", get(list_remediations_handler))
        .route("/v1/ledger/worm", get(worm_ledger_handler))
        .route("/v1/connectors/format", post(format_connector_handler))
        .route("/v1/feedback/submit", post(submit_feedback_handler))
        .route("/v1/feedback/confirm", post(confirm_feedback_handler))
        .route("/v1/calibrator/refit", post(refit_calibrator_handler))
        .with_state(pipeline)
}

async fn health_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    let g = p.graph.read().await;
    let (tre, _, _) = g.compute_tre();
    let (cut, _) = g.global_min_cut();
    let stale_sources: Vec<String> = g
        .all_source_freshness()
        .into_iter()
        .filter(|s| g.is_source_stale(&s.source))
        .map(|s| s.source)
        .collect();
    let worm_entries = p.worm_ledger.read().await.entries().len();
    json_resp(
        StatusCode::OK,
        &HealthResponse {
            status: if stale_sources.is_empty() {
                "ok".to_string()
            } else {
                "degraded_stale_sources".to_string()
            },
            manifest_version: p.contracts.manifest.manifest_version.clone(),
            model_artifact: p.contracts.manifest.model_artifact.clone(),
            nodes: g.node_count(),
            edges: g.edge_count(),
            tre_ratio: tre,
            min_cut_cardinality: cut,
            cedar_policy_sha256: p.cedar_pdp.policy_sha256.clone(),
            stale_sources,
            worm_ledger_entries: worm_entries,
            auto_triage_enabled: p.auto_triage_enabled,
        },
    )
}

async fn ready_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    let g = p.graph.read().await;
    let stale_sources: Vec<String> = g
        .all_source_freshness()
        .into_iter()
        .filter(|s| g.is_source_stale(&s.source))
        .map(|s| s.source)
        .collect();
    let worm_ok = p.worm_ledger.read().await.verify_chain_integrity();
    let ready = worm_ok && stale_sources.is_empty();
    let code = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    json_resp(
        code,
        &json!({
            "ready": ready,
            "worm_chain_verified": worm_ok,
            "stale_sources": stale_sources,
            "graph_revision": g.graph_revision(),
        }),
    )
}

async fn ingest_raw_handler(State(p): State<Arc<IronGraphPipeline>>, body: String) -> Response {
    let req: IngestRawRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match p.ingest_raw_event(req.raw, req.apm).await {
        Ok((ocsf, situations)) => json_resp(
            StatusCode::OK,
            &json!({
                "event": ocsf,
                "situations": situations
            }),
        ),
        Err(dlq) => json_resp(StatusCode::UNPROCESSABLE_ENTITY, &json!({ "dlq": dlq })),
    }
}

async fn cdc_node_handler(State(p): State<Arc<IronGraphPipeline>>, body: String) -> Response {
    let node: OpenGraphNode = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let d1_situations = p.cdc_upsert_node(node).await;
    json_resp(
        StatusCode::OK,
        &json!({ "status": "committed", "d1_situations": d1_situations }),
    )
}

async fn cdc_edge_handler(State(p): State<Arc<IronGraphPipeline>>, body: String) -> Response {
    let req: CdcEdgeRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (deltas, situations) = p
        .cdc_upsert_edge(req.edge, req.creating_event.as_ref())
        .await;
    json_resp(
        StatusCode::OK,
        &json!({
            "reachability_deltas": deltas,
            "d1_situations": situations
        }),
    )
}

async fn cdc_delete_edge_handler(
    State(p): State<Arc<IronGraphPipeline>>,
    body: String,
) -> Response {
    let req: DeleteEdgeRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let (deltas, closed) = p.cdc_delete_edge(&req.edge_id).await;
    json_resp(
        StatusCode::OK,
        &json!({
            "reachability_deltas": deltas,
            "cdc_closed_remediations": closed
        }),
    )
}

async fn speculative_gate_handler(
    State(p): State<Arc<IronGraphPipeline>>,
    body: String,
) -> Response {
    let diff: SpeculativePlanDiff = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let res = p.evaluate_speculative_pr(&diff).await;
    json_resp(StatusCode::OK, &res)
}

async fn d4_audit_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    let sits = p.run_d4_integrity_audit(&[]).await;
    json_resp(StatusCode::OK, &json!({ "d4_situations": sits }))
}

async fn d5_snapshot_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    let posture = p.run_d5_posture_snapshot().await;
    json_resp(StatusCode::OK, &posture)
}

async fn triage_situation_handler(
    State(p): State<Arc<IronGraphPipeline>>,
    body: String,
) -> Response {
    let req: TriageSituationRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match p
        .triage_and_act_on_situation(
            &req.situation,
            req.apm,
            req.quorum.as_ref(),
            req.presigned_playbook.as_ref(),
        )
        .await
    {
        Ok(rec) => json_resp(StatusCode::OK, &rec),
        Err(e) => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": e.to_string() }),
        ),
    }
}

async fn cedar_verify_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    let results = CedarPolicySymbolicVerifier::verify_all_theorems(&p.cedar_pdp);
    let all_passed = results.iter().all(|r| r.passed);
    json_resp(
        StatusCode::OK,
        &json!({ "all_passed": all_passed, "theorems": results }),
    )
}

async fn set_rollout_mode_handler(
    State(p): State<Arc<IronGraphPipeline>>,
    body: String,
) -> Response {
    let req: RolloutModeRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    *p.rollout_mode.write().await = req.mode;
    json_resp(StatusCode::OK, &json!({ "rollout_mode": req.mode }))
}

async fn list_remediations_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    json_resp(
        StatusCode::OK,
        &json!({ "remediations": p.path_manager.list_all() }),
    )
}

async fn submit_feedback_handler(
    State(p): State<Arc<IronGraphPipeline>>,
    body: String,
) -> Response {
    let req: SubmitFeedbackRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let rec = p.flywheel.write().await.submit_primary(
        req.situation_uid,
        req.trigger_key,
        req.pooled_log_odds,
        req.adjudicated_class,
        req.model_matched_ground_truth,
        req.is_random_auto_close_audit,
        req.primary_analyst_id,
        req.missed_evidence_uids,
    );
    json_resp(StatusCode::OK, &rec)
}

async fn confirm_feedback_handler(
    State(p): State<Arc<IronGraphPipeline>>,
    body: String,
) -> Response {
    let req: ConfirmFeedbackRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match p
        .flywheel
        .write()
        .await
        .confirm_secondary(&req.feedback_id, &req.second_analyst_id)
    {
        Ok(rec) => json_resp(StatusCode::OK, &rec),
        Err(e) => json_resp(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() })),
    }
}

async fn refit_calibrator_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    let samples = p.flywheel.read().await.confirmed_calibration_samples();
    let count = samples.len();
    p.calibrator
        .write()
        .await
        .refit_on_real_adjudications(&samples);
    let precision = p.flywheel.read().await.random_auto_close_audit_precision();
    json_resp(
        StatusCode::OK,
        &json!({
            "refitted_confirmed_samples": count,
            "random_auto_close_audit_precision": precision
        }),
    )
}

async fn worm_ledger_handler(State(p): State<Arc<IronGraphPipeline>>) -> Response {
    let ledger = p.worm_ledger.read().await;
    json_resp(
        StatusCode::OK,
        &json!({
            "chain_verified": ledger.verify_chain_integrity(),
            "entry_count": ledger.entries().len(),
            "entries": ledger.entries()
        }),
    )
}

async fn format_connector_handler(
    State(p): State<Arc<IronGraphPipeline>>,
    body: String,
) -> Response {
    let req: FormatConnectorRequest = match parse_body(&body) {
        Ok(v) => v,
        Err(r) => return *r,
    };
    let ledger = p.triage_ledger.read().await;
    if let Some(rec) = ledger
        .iter()
        .rev()
        .find(|r| r.situation_uid == req.situation_uid)
    {
        let formatted = req.connector.format_dispatch_payload(rec);
        json_resp(
            StatusCode::OK,
            &json!({
                "connector": req.connector,
                "payload": formatted
            }),
        )
    } else {
        json_resp(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("situation '{}' not found in ledger", req.situation_uid) }),
        )
    }
}
