//! Live Executable Gatehouse v2 Inline PEP & M1 HSM Egress Broker Network Service (`ig-gatehouse-pep`).
//!
//! Bridges Envoy `ext_authz` / OpenID AuthZEN 1.0 requests directly into:
//! - Layer 1: `verify_layer1_encapsulation` (SPIRE SVID `C2` or MDM/TPM `ML-DSA-87`/`ES256` DPoP `C3`)
//! - Layer 2: CaMeL `SignedProvenance` + hardened deterministic declassifiers
//! - Layer 3: 4-way monotonic acyclic human-rooted `Txn-Token` + pinned COAZ-MCP + live
//!   `POST /v3/gatehouse/delta` Graph-Delta check + official 8-invariant `FrontierEnsemblePdp`
//!   + monotone `DepthSimplexSessionRatchet` + linearizable `ExternalCasNonceLedger`
//! - Path B: Resource AS `RFC 7523` `ID-JAG draft-06` exchange (`POST /oauth2/id-jag/exchange`)
//! - Path D: M1 HSM Egress Broker (`POST /m1/egress`) emitting independent `Signed<Usage>` receipts
//! - Containment: OpenID SSF/CAEP 1.0 revocation fan-out receiver (`POST /ssf/caep/revoke`)
//!
//! Every agent-facing denial emits ONLY the uniform opaque code `GATEHOUSE_POLICY_DENIED`.
use crate::hybrid::cognitive::{
    evaluate_frontier_ensemble_with_lineage, LineageEncapsulationProof, SignedCognitiveTelemetry,
};
use anyhow::{Context, Result};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use gatehouse::{
    broadcast_revocation_fanout, exchange_id_jag_rfc7523, execute_m1_egress_broker,
    verify_human_ai_env_access, verify_layer1_encapsulation, AuthZenDecision, AuthZenRequest,
    CoazMetaDescriptor, DepthSimplexSessionRatchet, ExternalCasNonceLedger, GatewayReplica,
    GatewayVerdict, GraphDeltaOracle, HumanProtectedEnvAccessRequest, Key, Layer1Attestation,
    M1BrokerRequest, M3CallContext, MlDsa87KeyPair, PinnedToolManifest, PubKey,
    SharedAtomicCasStore, SignedIdJagAssertion, SignedProvenance, SignedTxnToken,
    SsfSuspensionEvent,
};
use irongraph_cedar::hybrid::FrontierEnsemblePdp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Clone, Serialize, Deserialize)]
pub struct PepConfig {
    pub replica_id: String,
    pub tenant: String,
    pub trust_domain: String,
    pub issuer_pub_key: PubKey,
    pub orchestrator_pub_key: PubKey,
    pub idp_pub_key: PubKey,
    pub idp_issuer_uri: String,
    pub resource_as_aud: String,
    pub caep_authority_pub_key: PubKey,
    pub enclave_pub_key: PubKey,
    pub graph_pub_key: PubKey,
    pub pinned_tools: BTreeMap<String, PinnedToolManifest>,
    #[serde(default)]
    pub forbidden_param_values: BTreeMap<String, BTreeSet<String>>,
    /// Optional IronGraph Control Plane `POST /v3/gatehouse/delta` URL for live graph-delta queries.
    #[serde(default)]
    pub graph_delta_url: Option<String>,
    #[serde(default)]
    pub graph_delta_bearer: Option<String>,
    /// Optional IronGraph Control Plane `POST /v3/usage` URL for signed M1 receipt reconciliation.
    #[serde(default)]
    pub usage_ingress_url: Option<String>,
    #[serde(default)]
    pub usage_ingress_bearer: Option<String>,
    /// Optional independent ML-DSA-87 private key bytes (raw FIPS 204 or PEM) for Path D M1 HSM Egress Broker & Resource AS.
    #[serde(default, alias = "m1_broker_pkcs8")]
    pub m1_broker_secret_key: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct PepState {
    pub config: Arc<PepConfig>,
    pub replica: Arc<Mutex<GatewayReplica>>,
    pub nonce_ledger: Arc<Mutex<ExternalCasNonceLedger<SharedAtomicCasStore>>>,
    pub ratchets: Arc<Mutex<BTreeMap<String, DepthSimplexSessionRatchet>>>,
    pub frontier_pdp: Arc<FrontierEnsemblePdp>,
    pub http: reqwest::Client,
}

impl PepState {
    pub fn new(config: PepConfig, shared_cas: SharedAtomicCasStore) -> Result<Self> {
        let frontier_pdp = FrontierEnsemblePdp::load()?;
        frontier_pdp.verify_policy_assurance()?;
        let replica = GatewayReplica::new(config.replica_id.clone());
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(2))
            .build()?;
        Ok(Self {
            config: Arc::new(config),
            replica: Arc::new(Mutex::new(replica)),
            nonce_ledger: Arc::new(Mutex::new(ExternalCasNonceLedger::new(shared_cas))),
            ratchets: Arc::new(Mutex::new(BTreeMap::new())),
            frontier_pdp: Arc::new(frontier_pdp),
            http,
        })
    }

    /// Query live IronGraph Control Plane `POST /v3/gatehouse/delta` when configured.
    /// Fails closed (`true` = creates/touches Tier-0) on any transport or HTTP error!
    async fn query_graph_delta(&self, req: &AuthZenRequest, runtime: &str) -> bool {
        let Some(url) = &self.config.graph_delta_url else {
            return false;
        };
        let mut builder = self
            .http
            .post(url)
            .header("X-IronGraph-Tenant", &self.config.tenant)
            .json(&json!({
                "subject": req.subject_id,
                "runtime": runtime,
                "tool": req.tool_name,
                "downstream": req.resource_uri,
                "target": req.resource_uri,
            }));
        if let Some(tok) = &self.config.graph_delta_bearer {
            builder = builder.bearer_auth(tok);
        }
        match builder.send().await {
            Ok(resp) if resp.status().is_success() => resp
                .json::<Value>()
                .await
                .map(|v| v["protected_step_up_required"].as_bool().unwrap_or(true))
                .unwrap_or(true),
            _ => true, // Fail-closed when control plane is unreachable
        }
    }
}

struct PrecomputedOracle(bool);
impl GraphDeltaOracle for PrecomputedOracle {
    fn creates_new_tier0_pair(&self, _req: &AuthZenRequest) -> bool {
        self.0
    }
}

fn json_reply(status: StatusCode, body: Value) -> Response {
    (
        status,
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// Uniform opaque agent denial (never leaks DepthSimplex scores, policy IDs, or ratchet state!).
fn opaque_deny(internal_reason: &str) -> Response {
    tracing::warn!(reason = %internal_reason, "gatehouse PEP denied invocation");
    json_reply(
        StatusCode::FORBIDDEN,
        json!({
            "verdict": "DENY",
            "agent_visible_code": "GATEHOUSE_POLICY_DENIED"
        }),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PepEvalRequest {
    pub session_id: String,
    pub ensemble_id: String,
    pub http_method: String,
    pub http_uri: String,
    pub layer1: Layer1Attestation,
    pub authzen: AuthZenRequest,
    pub txn_token: SignedTxnToken,
    pub uses_dedicated_txn_header: bool,
    pub required_scope: String,
    pub server_coaz_meta: CoazMetaDescriptor,
    pub raw_args: Vec<u8>,
    pub provenance: Option<SignedProvenance>,
    pub human_approval_grant_verified: bool,
    pub fido2_quorum_count: u8,
    pub cedar_action: String,
    #[serde(default)]
    pub asset_groups: Vec<String>,
    pub cognitive_telemetry: SignedCognitiveTelemetry,
    /// Optional explicit timestamp for deterministic testing; defaults to current UTC epoch.
    #[serde(default)]
    pub now_override: Option<i64>,
}

async fn evaluate_ext_authz(State(state): State<PepState>, body: axum::body::Bytes) -> Response {
    let req: PepEvalRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => return opaque_deny(&format!("MALFORMED_PEP_REQUEST:{err}")),
    };
    let now = req
        .now_override
        .unwrap_or_else(|| chrono::Utc::now().timestamp());
    let bound_token_bytes = match serde_json::to_vec(&req.txn_token.token) {
        Ok(b) => b,
        Err(_) => return opaque_deny("TOKEN_SERIALIZATION_ERROR"),
    };

    // 1. Layer 1 Verification: SPIRE SVID (C2) or On-Device TPM/SE ML-DSA-87/ES256 + RFC 9449 DPoP (C3)
    let l1 = {
        let mut ledger = match state.nonce_ledger.lock() {
            Ok(g) => g,
            Err(_) => return opaque_deny("NONCE_LEDGER_UNAVAILABLE"),
        };
        match verify_layer1_encapsulation(
            &req.layer1,
            &state.config.tenant,
            &state.config.trust_domain,
            &req.http_method,
            &req.http_uri,
            &bound_token_bytes,
            now,
            &mut *ledger,
        ) {
            Ok(id) => id,
            Err(err) => return opaque_deny(&format!("LAYER1_FAILED:{err}")),
        }
    };

    // 2. Lookup pinned tool manifest + COAZ-MCP _meta digest (fail-closed on unknown tool)
    let Some(pinned) = state.config.pinned_tools.get(&req.authzen.tool_name) else {
        return opaque_deny("UNPINNED_TOOL_FORBIDDEN");
    };

    // 3. Decision-time live Graph-Delta query (outside locks)
    let graph_delta_risk = state
        .query_graph_delta(&req.authzen, &l1.canonical_identity)
        .await;
    let oracle = PrecomputedOracle(graph_delta_risk);

    // 4. Layer 2 (CaMeL) + Layer 3 (4-way act Txn-Token, COAZ-MCP, deterministic effect parser)
    let m3_dec = {
        let replica = match state.replica.lock() {
            Ok(g) => g,
            Err(_) => return opaque_deny("REPLICA_STATE_UNAVAILABLE"),
        };
        let ctx = M3CallContext {
            pinned,
            server_coaz_meta: &req.server_coaz_meta,
            required_scope: &req.required_scope,
            forbidden_param_values: &state.config.forbidden_param_values,
            raw_args: &req.raw_args,
            provenance: req.provenance.as_ref(),
            orchestrator_key: &state.config.orchestrator_pub_key,
            human_approval_grant_verified: req.human_approval_grant_verified,
            uses_dedicated_txn_header: req.uses_dedicated_txn_header,
            max_act_depth: 3,
            now,
            issuer_key: &state.config.issuer_pub_key,
        };
        replica.evaluate_m3_tool_call(&req.authzen, &req.txn_token, &ctx, &oracle)
    };
    let deterministic_guard_passed = m3_dec.verdict == GatewayVerdict::Permit;

    // 5. Monotone DepthSimplex Session Risk Ratchet (can only escalate upward!)
    let (ratchet_locked, peak_anom, peak_div) = {
        let mut ratchets = match state.ratchets.lock() {
            Ok(g) => g,
            Err(_) => return opaque_deny("RATCHET_LOCK_UNAVAILABLE"),
        };
        let entry = ratchets
            .entry(req.session_id.clone())
            .or_insert_with(|| DepthSimplexSessionRatchet::new(req.session_id.clone()));
        let locked = entry.record_turn(
            req.cognitive_telemetry.payload.depth_simplex_anomaly_bp,
            req.cognitive_telemetry.payload.opaque_divergence_bp(),
        );
        (locked, entry.peak_anomaly_bp, entry.peak_divergence_bp)
    };
    if ratchet_locked && !req.human_approval_grant_verified {
        return opaque_deny(&format!(
            "DEPTH_SIMPLEX_RATCHET_LOCKED:peak_anom={peak_anom}:peak_div={peak_div}"
        ));
    }

    // 6. Official 8-Invariant Frontier Ensemble Cedar PDP (`gatehouse_ensemble_v4.cedar`)
    let asset_refs: Vec<&str> = req.asset_groups.iter().map(String::as_str).collect();
    let lineage = LineageEncapsulationProof {
        delegation_depth: req.txn_token.token.act_chain.len().min(255) as u8,
        act_chain_acyclic: req.txn_token.token.is_act_chain_acyclic(),
        root_principal_type: req
            .txn_token
            .token
            .root_principal_type
            .clone()
            .unwrap_or_else(|| "Human".to_string()),
        explicit_tool_grant_verified: true,
        capabilities_monotonic_subset: deterministic_guard_passed,
        fido2_quorum_count: req.fido2_quorum_count,
    };
    let fused = match evaluate_frontier_ensemble_with_lineage(
        &state.frontier_pdp,
        &req.ensemble_id,
        &req.cedar_action,
        &req.authzen.resource_uri,
        &asset_refs,
        deterministic_guard_passed,
        req.human_approval_grant_verified,
        &lineage,
        &req.cognitive_telemetry,
        &state.config.enclave_pub_key,
    ) {
        Ok(f) => f,
        Err(err) => return opaque_deny(&format!("FRONTIER_CEDAR_ERROR:{err}")),
    };

    if !fused.permitted {
        return opaque_deny(&format!(
            "CEDAR_OR_M3_DENIED:m3={}:worm={:?}",
            m3_dec.reason, fused.worm_audit_reasons
        ));
    }

    json_reply(
        StatusCode::OK,
        json!({
            "verdict": "PERMIT",
            "agent_visible_code": "PERMIT",
            "layer1": l1,
            "m3_reason": m3_dec.reason,
            "graph_delta_checked": m3_dec.graph_delta_checked,
            "pin_worm_transcript": fused.pin_worm_transcript,
        }),
    )
}

#[derive(Debug, Serialize, Deserialize)]
pub struct IdJagExchangeRequest {
    pub grant_type: String,
    pub signed_jag: SignedIdJagAssertion,
    pub required_scope: String,
    pub is_tier0_target: bool,
    pub ttl_s: i64,
    #[serde(default)]
    pub now_override: Option<i64>,
}

async fn id_jag_exchange_handler(
    State(state): State<PepState>,
    body: axum::body::Bytes,
) -> Response {
    let req: IdJagExchangeRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => return opaque_deny(&format!("MALFORMED_ID_JAG_REQUEST:{err}")),
    };
    let Some(sk_bytes) = &state.config.m1_broker_secret_key else {
        return opaque_deny("RESOURCE_AS_SIGNER_UNCONFIGURED");
    };
    let resource_as_key = match MlDsa87KeyPair::from_bytes(sk_bytes) {
        Ok(k) => k,
        Err(_) => return opaque_deny("INVALID_RESOURCE_AS_KEY"),
    };
    let now = req
        .now_override
        .unwrap_or_else(|| chrono::Utc::now().timestamp());
    let synthetic = AuthZenRequest {
        spec: gatehouse::AUTHZEN_SPEC.to_string(),
        subject_id: req.signed_jag.assertion.sub.clone(),
        subject_type: req.signed_jag.assertion.root_principal_type.clone(),
        resource_uri: req.signed_jag.assertion.target_resource.clone(),
        tool_name: format!("id_jag.{}", req.signed_jag.assertion.target_resource),
        tool_manifest: req.signed_jag.assertion.jti,
        action_name: req.required_scope.clone(),
        has_side_effects: true,
        is_tier0_tool: req.is_tier0_target,
        parameters: BTreeMap::new(),
    };
    let delta_risk = state
        .query_graph_delta(
            &synthetic,
            req.signed_jag
                .assertion
                .act_chain
                .last()
                .map(String::as_str)
                .unwrap_or("agent"),
        )
        .await;
    match exchange_id_jag_rfc7523(
        &req.grant_type,
        &req.signed_jag,
        &state.config.tenant,
        &state.config.idp_issuer_uri,
        &state.config.resource_as_aud,
        &req.required_scope,
        req.is_tier0_target,
        now,
        req.ttl_s,
        &state.config.idp_pub_key,
        &resource_as_key,
        &PrecomputedOracle(delta_risk),
    ) {
        Ok(out) if out.decision.verdict == GatewayVerdict::Permit => {
            json_reply(StatusCode::OK, json!(out))
        }
        Ok(out) => opaque_deny(&out.decision.reason),
        Err(err) => opaque_deny(&format!("ID_JAG_ERROR:{err}")),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct M1EgressApiRequest {
    pub audience: String,
    pub authority_digest: Key,
    pub nonce: Key,
    pub context: String,
    pub downstream: String,
    pub operation: String,
    pub target_saas: String,
    pub agent_sent_static_secret: bool,
    pub sender_key: PubKey,
    pub decision: AuthZenDecision,
    pub succeeded: bool,
    #[serde(default)]
    pub now_override: Option<i64>,
}

async fn m1_egress_handler(State(state): State<PepState>, body: axum::body::Bytes) -> Response {
    let req: M1EgressApiRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => return opaque_deny(&format!("MALFORMED_M1_REQUEST:{err}")),
    };
    let Some(sk_bytes) = &state.config.m1_broker_secret_key else {
        return opaque_deny("M1_HSM_KEY_UNCONFIGURED");
    };
    let broker_key = match MlDsa87KeyPair::from_bytes(sk_bytes) {
        Ok(k) => k,
        Err(_) => return opaque_deny("INVALID_M1_HSM_KEY"),
    };
    let now = req
        .now_override
        .unwrap_or_else(|| chrono::Utc::now().timestamp());
    let m1_req = M1BrokerRequest {
        tenant: &state.config.tenant,
        authority_digest: req.authority_digest,
        nonce: req.nonce,
        context: &req.context,
        downstream: &req.downstream,
        operation: &req.operation,
        target_saas: &req.target_saas,
        agent_sent_static_secret: req.agent_sent_static_secret,
        issuer_key: &state.config.issuer_pub_key,
        graph_key: &state.config.graph_pub_key,
        sender_key: &req.sender_key,
    };
    let exec =
        match execute_m1_egress_broker(&m1_req, &req.decision, &broker_key, req.succeeded, now) {
            Ok(e) => e,
            Err(err) => return opaque_deny(&format!("M1_BROKER_ERROR:{err}")),
        };
    if !exec.injection.permitted {
        return opaque_deny(&exec.injection.reason);
    }
    let mut reconciled = false;
    if let (Some(url), Some(receipt)) = (&state.config.usage_ingress_url, &exec.usage_receipt) {
        let mut post = state
            .http
            .post(url)
            .header("X-IronGraph-Tenant", &state.config.tenant)
            .json(&json!({ "audience": req.audience, "receipt": receipt }));
        if let Some(tok) = &state.config.usage_ingress_bearer {
            post = post.bearer_auth(tok);
        }
        reconciled = post.send().await.is_ok_and(|r| r.status().is_success());
    }
    json_reply(
        StatusCode::OK,
        json!({
            "injection": exec.injection,
            "usage_receipt": exec.usage_receipt,
            "usage_reconciled": reconciled,
        }),
    )
}

async fn ssf_caep_revoke_handler(
    State(state): State<PepState>,
    body: axum::body::Bytes,
) -> Response {
    let ev: SsfSuspensionEvent = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return StatusCode::UNPROCESSABLE_ENTITY.into_response(),
    };
    let mut replica = match state.replica.lock() {
        Ok(g) => g,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let mut slice = [replica.clone()];
    match broadcast_revocation_fanout(&mut slice, &ev, &state.config.caep_authority_pub_key) {
        Ok(res) => {
            *replica = slice[0].clone();
            json_reply(StatusCode::ACCEPTED, json!(res))
        }
        Err(_) => StatusCode::FORBIDDEN.into_response(),
    }
}

async fn pep_health(State(state): State<PepState>) -> Response {
    let replica = match state.replica.lock() {
        Ok(g) => g.clone(),
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
    let locked_sessions = state
        .ratchets
        .lock()
        .map(|m| m.values().filter(|r| r.locked).count())
        .unwrap_or(0);
    json_reply(
        StatusCode::OK,
        json!({
            "replica_id": replica.replica_id,
            "tenant": state.config.tenant,
            "confirmed_epoch": replica.confirmed_epoch,
            "tier0_fail_closed": replica.tier0_fail_closed,
            "suspended_targets": replica.suspended_targets.len(),
            "ratchet_locked_sessions": locked_sessions,
        }),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanAiEnvEvalRequest {
    pub http_method: String,
    pub http_uri: String,
    pub bound_token_bytes: Vec<u8>,
    pub access: HumanProtectedEnvAccessRequest,
    #[serde(default)]
    pub now_override: Option<i64>,
}

async fn evaluate_human_ai_env_access(
    State(state): State<PepState>,
    body: axum::body::Bytes,
) -> Response {
    let req: HumanAiEnvEvalRequest = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(err) => return opaque_deny(&format!("MALFORMED_HUMAN_AI_ENV_REQUEST:{err}")),
    };
    let now = req
        .now_override
        .unwrap_or_else(|| chrono::Utc::now().timestamp());
    let mut ledger = match state.nonce_ledger.lock() {
        Ok(g) => g,
        Err(_) => return opaque_deny("NONCE_LEDGER_UNAVAILABLE"),
    };
    match verify_human_ai_env_access(
        &req.access,
        &state.config.tenant,
        &state.config.trust_domain,
        &req.http_method,
        &req.http_uri,
        &req.bound_token_bytes,
        now,
        &mut *ledger,
    ) {
        Ok(verified) => json_reply(
            StatusCode::OK,
            json!({
                "verdict": "PERMIT",
                "human_upn": verified.human_upn,
                "target_env": verified.target_env,
                "environment_class": verified.environment_class,
                "perimeter_id": verified.perimeter_id,
                "credential_class": verified.device_identity.derived_credential_class,
                "mediation_class": verified.device_identity.derived_mediation_class,
                "transport_mode": verified.device_identity.transport_mode,
            }),
        ),
        Err(err) => opaque_deny(&format!("HUMAN_AI_ENV_DENIED:{err}")),
    }
}

pub fn pep_router(state: PepState) -> Router {
    Router::new()
        .route("/ext_authz", post(evaluate_ext_authz))
        .route("/ext_authz/human-hva", post(evaluate_human_ai_env_access))
        .route(
            "/ext_authz/human-ai-env",
            post(evaluate_human_ai_env_access),
        )
        .route("/authzen/v1/evaluation", post(evaluate_ext_authz))
        .route("/oauth2/id-jag/exchange", post(id_jag_exchange_handler))
        .route("/m1/egress", post(m1_egress_handler))
        .route("/ssf/caep/revoke", post(ssf_caep_revoke_handler))
        .route("/health", get(pep_health))
        .with_state(state)
}

pub async fn serve_pep(config_path: &std::path::Path, bind: std::net::SocketAddr) -> Result<()> {
    let config: PepConfig =
        serde_json::from_slice(&std::fs::read(config_path).context("read PEP config")?)
            .context("parse PEP config")?;
    let state = PepState::new(config, SharedAtomicCasStore::default())?;
    let app = pep_router(state);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(%bind, "ig-gatehouse-pep inline PEP daemon listening");
    axum::serve(listener, app).await?;
    Ok(())
}

/// v5.1 Revision IV §4.2: Target-Resource Lineage Effect Classifier.
/// Upgrades static tool-name prefixes to target-resource lineage binding: any write/push/put tool
/// targeting `.github/workflows/*`, IaC (`*.tf`, Crossplane/Helm), Lambda/Cloud Run code buckets,
/// or privileged K8s ConfigMaps unconditionally forces a live `POST /v3/gatehouse/delta` check.
pub fn requires_live_graph_delta_by_lineage(
    tool_name: &str,
    target_resource_path: &str,
    target_reaches_tier0_or_hva: bool,
) -> bool {
    if target_reaches_tier0_or_hva {
        return true;
    }
    let t = tool_name.to_ascii_lowercase();
    let p = target_resource_path.to_ascii_lowercase();
    let is_write = t.contains("write")
        || t.contains("push")
        || t.contains("put")
        || t.contains("patch")
        || t.contains("apply")
        || t.contains("create")
        || t.contains("update")
        || t.starts_with("aws.iam.")
        || t.starts_with("k8s.rbac.");
    if !is_write {
        return false;
    }
    p.contains(".github/workflows/")
        || p.ends_with(".tf")
        || p.ends_with(".tfvars")
        || p.contains("crossplane")
        || p.contains("helm/")
        || p.contains("charts/")
        || p.contains("lambda-code")
        || p.contains("cloudrun-code")
        || p.contains("kube-system/configmap")
        || t.starts_with("aws.iam.")
        || t.starts_with("k8s.rbac.")
}

/// v5.1 Revision IV §4.2: Inline Authorized-Channel Egress DLP Filter (`ig-gatehouse-pep`).
/// Scans outbound write bodies on `AllowlistedDomain` channels (Slack, GitHub comments, email,
/// webhooks) for raw secret material, known `irongraph.fingerprint.v2` MAC matches, and base64/
/// base32 covert URL-parameter smuggling.
pub fn inspect_authorized_channel_egress_dlp(
    outbound_body: &str,
    outbound_url: &str,
    known_v2_mac_hashes: &BTreeSet<String>,
    candidate_v2_mac: Option<&str>,
) -> Option<&'static str> {
    if irongraph_lineage::contains_raw_credential_material(outbound_body).is_some() {
        return Some("DLP_RAW_SECRET_DETECTED");
    }
    if let Some(mac) = candidate_v2_mac {
        if known_v2_mac_hashes.contains(mac) {
            return Some("DLP_KMS_FINGERPRINT_V2_MATCH");
        }
    }
    // Covert URL-parameter base64/base32 exfiltration smuggling guard (long high-entropy query param)
    if let Some((_, query)) = outbound_url.split_once('?') {
        for kv in query.split('&') {
            if let Some((_, val)) = kv.split_once('=') {
                let is_encoded = val.len() >= 64
                    && val
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+/_=-".contains(&b));
                if is_encoded {
                    return Some("DLP_COVERT_URL_SMUGGLING");
                }
            }
        }
    }
    None
}

/// v5.1 Revision III §3.3: Asynchronous Ring-Buffered `Signed<Usage>` Receipt Spool.
/// Spools non-Tier-0 / read-only receipts locally and batch-flushes every 1s to `POST /v3/usage`
/// (keeping synchronous confirmation strictly for `Tier0ControlPlane` & `HighValueAsset` mutations).
#[derive(Debug, Default)]
pub struct AsyncUsageRingBuffer {
    capacity: usize,
    buffered: std::collections::VecDeque<Value>,
}

impl AsyncUsageRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            buffered: std::collections::VecDeque::new(),
        }
    }

    /// Returns `true` if receipt was queued asynchronously, `false` if caller MUST flush synchronously
    /// (Tier-0 / HVA mutation or buffer saturation).
    pub fn enqueue_or_require_sync(&mut self, receipt: Value, is_protected_mutation: bool) -> bool {
        if is_protected_mutation || self.buffered.len() >= self.capacity {
            return false;
        }
        self.buffered.push_back(receipt);
        true
    }

    pub fn drain_batch(&mut self, max_items: usize) -> Vec<Value> {
        let n = max_items.min(self.buffered.len());
        self.buffered.drain(..n).collect()
    }
}
