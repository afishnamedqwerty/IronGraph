//! IronGraph v4 Gatehouse v2 Gateway:
//! - IETF Transaction Token Service (`draft-ietf-oauth-transaction-tokens-11`)
//! - OpenID AuthZEN Authorization API 1.0 Final PEP->PDP + COAZ-MCP parameter checks + RFC 8707
//! - IETF Identity Assertion JWT Authorization Grant (`ID-JAG` draft-06) policy gate
//! - OpenID SSF/CAEP 1.0 Final Revocation Fan-Out (unconfirmed replica fails closed for Tier-0 tools only)
//! - Decision-time Graph-Delta Check (new principal-sink pair -> StepUpRequired / Deny)
//! - M1 Egress Proxy with short-lived credential injection (agent never holds SaaS secrets)
use crate::Key;
use anyhow::{ensure, Result};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Pinned Internet-Draft and Final standard versions (checked 18 December 2026).
pub const TXN_TOKEN_DRAFT: &str = "draft-ietf-oauth-transaction-tokens-11";
pub const ID_JAG_DRAFT: &str = "draft-ietf-oauth-identity-assertion-authz-grant-06";
pub const WIMSE_DRAFT: &str = "draft-ietf-wimse-arch-08";
pub const AUTHZEN_SPEC: &str = "openid-authzen-1.0-final";
pub const CAEP_SPEC: &str = "openid-caep-1.0-final";
pub const MCP_AUTHZ_SPEC: &str = "mcp-authorization-2026-07-28";

/// 1. IETF Transaction Token (`draft-ietf-oauth-transaction-tokens-11`):
///    Carries subject, purpose, requesting workload, audience, graph revision, and intersected scopes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxnToken {
    pub draft_version: String,
    pub tenant: String,
    pub sub: String,
    pub purp: String,
    pub req_wl: String,
    pub aud: String,
    pub graph_rev: u64,
    pub policy_epoch: i64,
    pub scopes: BTreeSet<String>,
    pub args_digest: Key,
    pub jti: Key,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTxnToken {
    pub token: TxnToken,
    pub signature: Vec<u8>,
}

impl SignedTxnToken {
    /// Mint a Transaction Token whose scope is strictly the intersection of
    /// `invoker_scopes ∩ task_scopes ∩ tool_scopes` (Mediation M3).
    #[allow(clippy::too_many_arguments)]
    pub fn mint(
        tenant: &str,
        sub: &str,
        purp: &str,
        req_wl: &str,
        aud: &str,
        graph_rev: u64,
        policy_epoch: i64,
        invoker_scopes: &BTreeSet<String>,
        task_scopes: &BTreeSet<String>,
        tool_scopes: &BTreeSet<String>,
        args_bytes: &[u8],
        jti: Key,
        now: i64,
        ttl_s: i64,
        issuer: &Ed25519KeyPair,
    ) -> Result<Self> {
        ensure!(
            !tenant.is_empty()
                && !sub.is_empty()
                && !purp.is_empty()
                && !req_wl.is_empty()
                && !aud.is_empty()
                && graph_rev > 0
                && ttl_s > 0
                && ttl_s <= 300,
            "invalid transaction token parameters"
        );
        let scopes: BTreeSet<String> = invoker_scopes
            .intersection(task_scopes)
            .cloned()
            .collect::<BTreeSet<_>>()
            .intersection(tool_scopes)
            .cloned()
            .collect();
        ensure!(
            !scopes.is_empty(),
            "empty scope intersection between invoker, task, and tool"
        );
        let token = TxnToken {
            draft_version: TXN_TOKEN_DRAFT.to_string(),
            tenant: tenant.to_string(),
            sub: sub.to_string(),
            purp: purp.to_string(),
            req_wl: req_wl.to_string(),
            aud: aud.to_string(),
            graph_rev,
            policy_epoch,
            scopes,
            args_digest: Sha256::digest(args_bytes).into(),
            jti,
            iat: now,
            exp: now + ttl_s,
        };
        let bytes = serde_json::to_vec(&("gatehouse.txn_token.v2", &token))?;
        let signature = issuer.sign(&bytes).as_ref().to_vec();
        Ok(Self { token, signature })
    }

    pub fn verify(
        &self,
        expected_tenant: &str,
        expected_aud: &str,
        expected_args: &[u8],
        now: i64,
        issuer_key: &Key,
    ) -> Result<()> {
        ensure!(
            self.token.draft_version == TXN_TOKEN_DRAFT,
            "unsupported Transaction Token draft version"
        );
        ensure!(
            self.token.tenant == expected_tenant && self.token.aud == expected_aud,
            "RFC 8707 audience or tenant mismatch"
        );
        ensure!(
            now >= self.token.iat && now < self.token.exp,
            "transaction token expired or not yet valid"
        );
        let actual_digest: Key = Sha256::digest(expected_args).into();
        ensure!(
            self.token.args_digest == actual_digest,
            "transaction token argument digest mismatch"
        );
        let bytes = serde_json::to_vec(&("gatehouse.txn_token.v2", &self.token))?;
        UnparsedPublicKey::new(&ED25519, issuer_key)
            .verify(&bytes, &self.signature)
            .map_err(|_| anyhow::anyhow!("invalid transaction token signature"))
    }
}

/// 2. OpenID AuthZEN 1.0 Final + COAZ-MCP PEP->PDP Authorization Request & Decision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthZenRequest {
    pub spec: String,
    pub subject_id: String,
    pub subject_type: String,
    pub resource_uri: String, // RFC 8707 target resource audience
    pub tool_name: String,
    pub tool_manifest: Key,
    pub action_name: String,
    pub has_side_effects: bool,
    pub is_tier0_tool: bool,
    pub parameters: BTreeMap<String, String>, // COAZ-MCP parameter-level checks
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GatewayVerdict {
    Permit,
    StepUpRequired,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthZenDecision {
    pub verdict: GatewayVerdict,
    pub reason: String,
    pub graph_delta_checked: bool,
}

/// Decision-time Graph-Delta oracle interface (Fix 5).
pub trait GraphDeltaOracle {
    /// Returns `true` if permitting the tool call's declared effect would create a new
    /// principal -> Tier-0 sink pair.
    fn creates_new_tier0_pair(&self, req: &AuthZenRequest) -> bool;
}

/// 3. Revocation Fan-Out over SSF/CAEP 1.0 (Fix 4):
///    Publishes suspensions to every gateway replica and requires confirmation before ack;
///    an unconfirmed replica fails closed strictly for Tier-0 tools only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsfSuspensionEvent {
    pub spec: String,
    pub tenant: String,
    pub scope: String,
    pub target: String,
    pub epoch: i64,
    pub graph_revision: u64,
    pub issued_at: i64,
    pub signature: Vec<u8>,
}

impl SsfSuspensionEvent {
    pub fn sign(
        tenant: &str,
        scope: &str,
        target: &str,
        epoch: i64,
        graph_revision: u64,
        issued_at: i64,
        key: &Ed25519KeyPair,
    ) -> Result<Self> {
        let payload = serde_json::to_vec(&(
            CAEP_SPEC,
            tenant,
            scope,
            target,
            epoch,
            graph_revision,
            issued_at,
        ))?;
        let signature = key.sign(&payload).as_ref().to_vec();
        Ok(Self {
            spec: CAEP_SPEC.to_string(),
            tenant: tenant.to_string(),
            scope: scope.to_string(),
            target: target.to_string(),
            epoch,
            graph_revision,
            issued_at,
            signature,
        })
    }

    pub fn verify(&self, pub_key: &Key) -> Result<()> {
        ensure!(self.spec == CAEP_SPEC, "unsupported CAEP spec");
        let payload = serde_json::to_vec(&(
            CAEP_SPEC,
            &self.tenant,
            &self.scope,
            &self.target,
            self.epoch,
            self.graph_revision,
            self.issued_at,
        ))?;
        UnparsedPublicKey::new(&ED25519, pub_key)
            .verify(&payload, &self.signature)
            .map_err(|_| anyhow::anyhow!("invalid SSF suspension signature"))
    }
}

#[derive(Debug, Clone)]
pub struct GatewayReplica {
    pub replica_id: String,
    pub reachable: bool,
    pub confirmed_epoch: i64,
    pub tier0_fail_closed: bool,
    pub suspended_targets: BTreeSet<String>,
}

impl GatewayReplica {
    pub fn new(replica_id: impl Into<String>) -> Self {
        Self {
            replica_id: replica_id.into(),
            reachable: true,
            confirmed_epoch: 0,
            tier0_fail_closed: false,
            suspended_targets: BTreeSet::new(),
        }
    }

    /// Evaluate an MCP / AuthZEN / COAZ-MCP tool call on this replica (RFC 8707 + manifest +
    /// parameter check + Tier-0 fail-closed + Fix 5 graph-delta check).
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_tool_call(
        &self,
        req: &AuthZenRequest,
        txn: &SignedTxnToken,
        expected_manifest: &Key,
        required_scope: &str,
        forbidden_param_values: &BTreeMap<String, BTreeSet<String>>,
        raw_args: &[u8],
        now: i64,
        issuer_key: &Key,
        oracle: &dyn GraphDeltaOracle,
    ) -> AuthZenDecision {
        // Fix 4: if replica missed an SSF revocation ack, fail closed for Tier-0 tools ONLY.
        if self.tier0_fail_closed && req.is_tier0_tool {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "REPLICA_REVOCATION_UNCONFIRMED_TIER0_FAIL_CLOSED".into(),
                graph_delta_checked: false,
            };
        }
        if self.suspended_targets.contains(&req.subject_id) || self.suspended_targets.contains("*")
        {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "SUBJECT_SUSPENDED".into(),
                graph_delta_checked: false,
            };
        }
        if req.tool_manifest != *expected_manifest {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "MANIFEST_PIN_MISMATCH".into(),
                graph_delta_checked: false,
            };
        }
        if let Err(err) = txn.verify(
            &txn.token.tenant,
            &req.resource_uri,
            raw_args,
            now,
            issuer_key,
        ) {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: format!("TXN_TOKEN_INVALID:{err}"),
                graph_delta_checked: false,
            };
        }
        if !txn.token.scopes.contains(required_scope) {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "SCOPE_INTERSECTION_INSUFFICIENT".into(),
                graph_delta_checked: false,
            };
        }
        // COAZ-MCP parameter-level guard
        for (k, forbidden) in forbidden_param_values {
            if let Some(val) = req.parameters.get(k) {
                if forbidden.contains(val) {
                    return AuthZenDecision {
                        verdict: GatewayVerdict::Deny,
                        reason: format!("COAZ_MCP_PARAMETER_DENIED:{k}"),
                        graph_delta_checked: false,
                    };
                }
            }
        }
        // Fix 5: Decision-time graph-delta check for any tool call with side effects!
        if req.has_side_effects {
            if oracle.creates_new_tier0_pair(req) {
                return AuthZenDecision {
                    verdict: if req.is_tier0_tool {
                        GatewayVerdict::Deny
                    } else {
                        GatewayVerdict::StepUpRequired
                    },
                    reason: "GRAPH_DELTA_NEW_TIER0_PAIR".into(),
                    graph_delta_checked: true,
                };
            }
            return AuthZenDecision {
                verdict: GatewayVerdict::Permit,
                reason: "AUTHZEN_AND_GRAPH_DELTA_PERMIT".into(),
                graph_delta_checked: true,
            };
        }
        AuthZenDecision {
            verdict: GatewayVerdict::Permit,
            reason: "AUTHZEN_READ_ONLY_PERMIT".into(),
            graph_delta_checked: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FanoutResult {
    pub acknowledged: bool,
    pub confirmed_replicas: Vec<String>,
    pub unconfirmed_replicas: Vec<String>,
}

/// Broadcasts a signed SSF/CAEP 1.0 suspension to every gateway replica before returning ack.
pub fn broadcast_revocation_fanout(
    replicas: &mut [GatewayReplica],
    event: &SsfSuspensionEvent,
    authority_key: &Key,
) -> Result<FanoutResult> {
    event.verify(authority_key)?;
    let mut confirmed = Vec::new();
    let mut unconfirmed = Vec::new();
    for r in replicas.iter_mut() {
        if r.reachable {
            r.confirmed_epoch = r.confirmed_epoch.max(event.epoch);
            r.suspended_targets.insert(event.target.clone());
            r.tier0_fail_closed = false;
            confirmed.push(r.replica_id.clone());
        } else {
            // Unconfirmed replica fails closed strictly for Tier-0 tools only!
            r.tier0_fail_closed = true;
            unconfirmed.push(r.replica_id.clone());
        }
    }
    Ok(FanoutResult {
        acknowledged: unconfirmed.is_empty(),
        confirmed_replicas: confirmed,
        unconfirmed_replicas: unconfirmed,
    })
}

/// 4. IETF ID-JAG (`draft-06`) Cross-App Agent Access Gate:
///    Denies if the requested cross-app grant would create a new principal -> Tier-0 sink pair.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdJagGrantRequest {
    pub draft_version: String,
    pub agent_id: String,
    pub target_app: String,
    pub requested_scopes: BTreeSet<String>,
    pub human_delegator: Option<String>,
    pub creates_new_tier0_pair: bool,
}

pub fn evaluate_id_jag_grant(req: &IdJagGrantRequest) -> AuthZenDecision {
    if req.draft_version != ID_JAG_DRAFT {
        return AuthZenDecision {
            verdict: GatewayVerdict::Deny,
            reason: "UNSUPPORTED_ID_JAG_DRAFT".into(),
            graph_delta_checked: false,
        };
    }
    if req.creates_new_tier0_pair {
        return AuthZenDecision {
            verdict: GatewayVerdict::Deny,
            reason: "ID_JAG_DENIED_NEW_TIER0_PAIR".into(),
            graph_delta_checked: true,
        };
    }
    AuthZenDecision {
        verdict: GatewayVerdict::Permit,
        reason: "ID_JAG_PERMITTED".into(),
        graph_delta_checked: true,
    }
}

/// 5. M1 Egress Proxy with short-lived credential injection:
///    Ensures the agent never holds the SaaS secret and injects an ephemeral token only after
///    policy + graph-delta approval.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EgressInjectionResult {
    pub permitted: bool,
    pub injected_ephemeral_token_id: Option<String>,
    pub reason: String,
}

pub fn evaluate_m1_egress_injection(
    agent_sent_static_secret: bool,
    decision: &AuthZenDecision,
    signer: &Ed25519KeyPair,
    target_saas: &str,
    now: i64,
) -> Result<EgressInjectionResult> {
    if agent_sent_static_secret {
        return Ok(EgressInjectionResult {
            permitted: false,
            injected_ephemeral_token_id: None,
            reason: "AGENT_MUST_NOT_HOLD_SAAS_SECRET".into(),
        });
    }
    if decision.verdict != GatewayVerdict::Permit {
        return Ok(EgressInjectionResult {
            permitted: false,
            injected_ephemeral_token_id: None,
            reason: decision.reason.clone(),
        });
    }
    let material = serde_json::to_vec(&(
        "m1.ephemeral",
        target_saas,
        now,
        signer.public_key().as_ref(),
    ))?;
    let digest = Sha256::digest(&material);
    let token_id = format!(
        "eph-{}",
        digest
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    Ok(EgressInjectionResult {
        permitted: true,
        injected_ephemeral_token_id: Some(token_id),
        reason: "EPHEMERAL_TOKEN_INJECTED".into(),
    })
}
