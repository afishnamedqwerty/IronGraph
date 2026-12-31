//! IronGraph v4 Gatehouse v2 Gateway:
//! - IETF Transaction Token Service (`draft-ietf-oauth-transaction-tokens-11`)
//! - OpenID AuthZEN Authorization API 1.0 Final PEP->PDP + COAZ-MCP parameter checks + RFC 8707
//! - IETF Identity Assertion JWT Authorization Grant (`ID-JAG` draft-06) policy gate
//! - OpenID SSF/CAEP 1.0 Final Revocation Fan-Out (unconfirmed replica fails closed for Tier-0 tools only)
//! - Decision-time Graph-Delta Check (new principal-sink pair -> StepUpRequired / Deny)
//! - M1 Egress Proxy with short-lived credential injection (agent never holds SaaS secrets)
use crate::{Key, MlDsa87KeyPair, PubKey};
use anyhow::{ensure, Result};
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING,
};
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
pub const DPOP_SPEC: &str = "rfc-9449-dpop";
pub const DPOP_TYP: &str = "dpop+jwt";
pub const SPIRE_MAX_X509_TTL_S: i64 = 900;
pub const SPIRE_MAX_JWT_TTL_S: i64 = 300;
pub const DPOP_MAX_SKEW_S: i64 = 60;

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
    /// RFC 8693 `act` delegation chain (human -> orchestrator -> sub_agent); strictly bounded depth.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub act_chain: Vec<String>,
    /// Root principal classification anchoring the `act` chain (must be `"Human"` for M3 delegation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_principal_type: Option<String>,
    /// Transaction Token `rctx` CaMeL taint summary (comments.md §1.3).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub rctx_tainted_fields: BTreeSet<String>,
    /// Data classification ceiling carried in `rctx` (e.g., "INTERNAL", "CONFIDENTIAL", "RESTRICTED").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rctx_classification_ceiling: Option<String>,
}

impl TxnToken {
    /// Returns `true` iff every workload hop in the RFC 8693 `act` chain is distinct (acyclic).
    pub fn is_act_chain_acyclic(&self) -> bool {
        let mut seen = BTreeSet::new();
        for hop in &self.act_chain {
            if hop.trim().is_empty() || !seen.insert(hop.as_str()) {
                return false;
            }
        }
        true
    }

    /// Returns `true` iff the delegation lineage is anchored to an authenticated human principal.
    pub fn is_human_rooted(&self) -> bool {
        !self.sub.trim().is_empty()
            && self
                .root_principal_type
                .as_deref()
                .is_none_or(|t| t == "Human")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTxnToken {
    pub token: TxnToken,
    #[serde(with = "irongraph_wire::serde_sig_bytes")]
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
        issuer: &MlDsa87KeyPair,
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
            act_chain: Vec::new(),
            root_principal_type: Some("Human".to_string()),
            rctx_tainted_fields: BTreeSet::new(),
            rctx_classification_ceiling: None,
        };
        let bytes = serde_json::to_vec(&("gatehouse.txn_token.v2", &token))?;
        let signature = issuer.sign(&bytes)?;
        Ok(Self { token, signature })
    }

    /// Mint a delegated M3 Transaction Token enforcing monotonic 4-way capability attenuation
    /// (`parent_scopes ∩ sub_agent_scopes ∩ task_scopes ∩ tool_scopes`), bounded RFC 8693 `act`
    /// chain depth (stops METR "telephone game" scope creep), and CaMeL `rctx` provenance taint.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_delegated_m3(
        parent: &TxnToken,
        sub_agent_id: &str,
        sub_agent_scopes: &BTreeSet<String>,
        task_scopes: &BTreeSet<String>,
        tool_scopes: &BTreeSet<String>,
        max_act_depth: usize,
        aud: &str,
        args_bytes: &[u8],
        rctx_tainted_fields: BTreeSet<String>,
        rctx_classification_ceiling: Option<String>,
        jti: Key,
        now: i64,
        ttl_s: i64,
        issuer: &MlDsa87KeyPair,
    ) -> Result<Self> {
        ensure!(
            !sub_agent_id.is_empty() && !aud.is_empty() && ttl_s > 0 && ttl_s <= 60,
            "invalid M3 delegated token parameters (60s max execution window)"
        );
        ensure!(
            parent.is_human_rooted(),
            "RFC 8693 delegation requires an authenticated Human root principal"
        );
        ensure!(
            parent.is_act_chain_acyclic(),
            "parent RFC 8693 act chain contains a cycle"
        );
        ensure!(
            sub_agent_id != parent.sub,
            "sub-agent cannot spoof human root principal in act chain"
        );
        let mut act_chain = parent.act_chain.clone();
        if act_chain.is_empty() {
            act_chain.push(parent.req_wl.clone());
        }
        ensure!(
            !act_chain.iter().any(|hop| hop == sub_agent_id),
            "cyclic RFC 8693 act delegation detected for sub-agent '{sub_agent_id}'"
        );
        act_chain.push(sub_agent_id.to_string());
        ensure!(
            act_chain.len() <= max_act_depth,
            "RFC 8693 act chain depth {} exceeds max {}",
            act_chain.len(),
            max_act_depth
        );
        // Monotonic capability attenuation: child scope is strictly a subset of parent scope!
        let scopes: BTreeSet<String> = parent
            .scopes
            .intersection(sub_agent_scopes)
            .cloned()
            .collect::<BTreeSet<_>>()
            .intersection(task_scopes)
            .cloned()
            .collect::<BTreeSet<_>>()
            .intersection(tool_scopes)
            .cloned()
            .collect();
        ensure!(
            !scopes.is_empty(),
            "empty monotonic scope intersection across delegation chain"
        );
        // Propagate parent taint monotonically (child can never drop parent taint unilaterally).
        let mut combined_taint = parent.rctx_tainted_fields.clone();
        combined_taint.extend(rctx_tainted_fields);
        let token = TxnToken {
            draft_version: TXN_TOKEN_DRAFT.to_string(),
            tenant: parent.tenant.clone(),
            sub: parent.sub.clone(),
            purp: parent.purp.clone(),
            req_wl: sub_agent_id.to_string(),
            aud: aud.to_string(),
            graph_rev: parent.graph_rev,
            policy_epoch: parent.policy_epoch,
            scopes,
            args_digest: Sha256::digest(args_bytes).into(),
            jti,
            iat: now,
            exp: now + ttl_s,
            act_chain,
            root_principal_type: parent
                .root_principal_type
                .clone()
                .or_else(|| Some("Human".to_string())),
            rctx_tainted_fields: combined_taint,
            rctx_classification_ceiling: rctx_classification_ceiling
                .or_else(|| parent.rctx_classification_ceiling.clone()),
        };
        let bytes = serde_json::to_vec(&("gatehouse.txn_token.v2", &token))?;
        let signature = issuer.sign(&bytes)?;
        Ok(Self { token, signature })
    }

    pub fn verify(
        &self,
        expected_tenant: &str,
        expected_aud: &str,
        expected_args: &[u8],
        now: i64,
        issuer_key: &PubKey,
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
        issuer_key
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
    #[serde(with = "irongraph_wire::serde_sig_bytes")]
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
        key: &MlDsa87KeyPair,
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
        let signature = key.sign(&payload)?;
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

    pub fn verify(&self, pub_key: &PubKey) -> Result<()> {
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
        pub_key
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
        issuer_key: &PubKey,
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
    authority_key: &PubKey,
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

/// Cryptographic Path B Step 1 (`RFC 8693` -> `ID-JAG draft-06` `oauth-id-jag+jwt`):
/// Issued exclusively by the Enterprise IdP after validating MFA & Conditional Access policies.
pub const ID_JAG_TYP: &str = "oauth-id-jag+jwt";
pub const RFC7523_JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdJagAssertion {
    pub typ: String,
    pub draft_version: String,
    pub tenant: String,
    pub iss: String,
    pub sub: String,
    pub root_principal_type: String,
    pub act_chain: Vec<String>,
    pub aud: String, // Target Resource Authorization Server URI
    pub target_resource: String,
    pub scopes: BTreeSet<String>,
    pub mfa_verified: bool,
    pub ca_policies_satisfied: bool,
    pub graph_rev: u64,
    pub jti: Key,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedIdJagAssertion {
    pub assertion: IdJagAssertion,
    #[serde(with = "irongraph_wire::serde_sig_bytes")]
    pub signature: Vec<u8>,
}

impl SignedIdJagAssertion {
    /// Step 1 (Enterprise IdP `RFC 8693` Token Exchange): Mint a signed `ID-JAG` bound to
    /// the target Resource Authorization Server, human root, bounded acyclic `act` chain, and
    /// verified Conditional Access + MFA posture.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_at_idp(
        tenant: &str,
        idp_issuer_uri: &str,
        human_sub: &str,
        act_chain: Vec<String>,
        resource_as_aud: &str,
        target_resource: &str,
        scopes: BTreeSet<String>,
        mfa_verified: bool,
        ca_policies_satisfied: bool,
        graph_rev: u64,
        jti: Key,
        now: i64,
        ttl_s: i64,
        idp_key: &MlDsa87KeyPair,
    ) -> Result<Self> {
        ensure!(
            !tenant.is_empty()
                && !idp_issuer_uri.is_empty()
                && !human_sub.is_empty()
                && !resource_as_aud.is_empty()
                && !target_resource.is_empty()
                && !scopes.is_empty()
                && graph_rev > 0
                && ttl_s > 0
                && ttl_s <= 300,
            "invalid ID-JAG assertion parameters"
        );
        ensure!(
            !act_chain.is_empty() && act_chain.len() <= 3,
            "ID-JAG act chain must be non-empty and depth <= 3"
        );
        let mut seen = BTreeSet::new();
        for hop in &act_chain {
            ensure!(
                !hop.trim().is_empty() && seen.insert(hop.as_str()),
                "cyclic or empty hop in ID-JAG act chain"
            );
        }
        let assertion = IdJagAssertion {
            typ: ID_JAG_TYP.to_string(),
            draft_version: ID_JAG_DRAFT.to_string(),
            tenant: tenant.to_string(),
            iss: idp_issuer_uri.to_string(),
            sub: human_sub.to_string(),
            root_principal_type: "Human".to_string(),
            act_chain,
            aud: resource_as_aud.to_string(),
            target_resource: target_resource.to_string(),
            scopes,
            mfa_verified,
            ca_policies_satisfied,
            graph_rev,
            jti,
            iat: now,
            exp: now + ttl_s,
        };
        let bytes = serde_json::to_vec(&("gatehouse.id_jag.v1", &assertion))?;
        let signature = idp_key.sign(&bytes)?;
        Ok(Self {
            assertion,
            signature,
        })
    }

    pub fn verify(
        &self,
        expected_tenant: &str,
        expected_idp_iss: &str,
        expected_resource_as_aud: &str,
        now: i64,
        idp_pub_key: &PubKey,
    ) -> Result<()> {
        let a = &self.assertion;
        ensure!(
            a.typ == ID_JAG_TYP && a.draft_version == ID_JAG_DRAFT,
            "invalid ID-JAG typ or draft version"
        );
        ensure!(
            a.tenant == expected_tenant
                && a.iss == expected_idp_iss
                && a.aud == expected_resource_as_aud,
            "ID-JAG tenant, issuer, or audience mismatch"
        );
        ensure!(
            now >= a.iat && now < a.exp && a.exp - a.iat <= 300,
            "ID-JAG expired or exceeds 300s ceiling"
        );
        let bytes = serde_json::to_vec(&("gatehouse.id_jag.v1", a))?;
        idp_pub_key
            .verify(&bytes, &self.signature)
            .map_err(|_| anyhow::anyhow!("invalid IdP signature on ID-JAG assertion"))
    }
}

/// Path B Step 2 (`RFC 7523` JWT-Bearer Grant) single-audience ephemeral access token minted by
/// the target Resource Authorization Server after verifying the signed `ID-JAG` & Graph-Delta.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceAsAccessToken {
    pub grant_type: String,
    pub resource_as_aud: String,
    pub target_resource: String,
    pub sub: String,
    pub act_chain: Vec<String>,
    pub scopes: BTreeSet<String>,
    pub token_id: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdJagExchangeOutcome {
    pub decision: AuthZenDecision,
    pub access_token: Option<ResourceAsAccessToken>,
}

/// Step 2 (Resource AS `RFC 7523` JWT-Bearer Exchange): Verifies the IdP-signed `ID-JAG`,
/// enforces MFA + Conditional Access + human-rooted acyclic `act` chain + decision-time
/// Graph-Delta check, and mints a single-audience short-lived access token (TTL <= 300s).
#[allow(clippy::too_many_arguments)]
pub fn exchange_id_jag_rfc7523(
    grant_type: &str,
    signed_jag: &SignedIdJagAssertion,
    expected_tenant: &str,
    expected_idp_iss: &str,
    expected_resource_as_aud: &str,
    required_scope: &str,
    is_tier0_target: bool,
    now: i64,
    ttl_s: i64,
    idp_pub_key: &PubKey,
    resource_as_key: &MlDsa87KeyPair,
    oracle: &dyn GraphDeltaOracle,
) -> Result<IdJagExchangeOutcome> {
    if grant_type != RFC7523_JWT_BEARER_GRANT {
        return Ok(IdJagExchangeOutcome {
            decision: AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "UNSUPPORTED_RFC7523_GRANT_TYPE".into(),
                graph_delta_checked: false,
            },
            access_token: None,
        });
    }
    if let Err(err) = signed_jag.verify(
        expected_tenant,
        expected_idp_iss,
        expected_resource_as_aud,
        now,
        idp_pub_key,
    ) {
        return Ok(IdJagExchangeOutcome {
            decision: AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: format!("ID_JAG_VERIFICATION_FAILED:{err}"),
                graph_delta_checked: false,
            },
            access_token: None,
        });
    }
    let a = &signed_jag.assertion;
    if !a.mfa_verified || !a.ca_policies_satisfied {
        return Ok(IdJagExchangeOutcome {
            decision: AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "ID_JAG_CA_OR_MFA_FAILED".into(),
                graph_delta_checked: false,
            },
            access_token: None,
        });
    }
    if a.root_principal_type != "Human" || a.act_chain.is_empty() || a.act_chain.len() > 3 {
        return Ok(IdJagExchangeOutcome {
            decision: AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "ID_JAG_LINEAGE_INVARIANT_FAILED".into(),
                graph_delta_checked: false,
            },
            access_token: None,
        });
    }
    if !a.scopes.contains(required_scope) {
        return Ok(IdJagExchangeOutcome {
            decision: AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "ID_JAG_SCOPE_INSUFFICIENT".into(),
                graph_delta_checked: false,
            },
            access_token: None,
        });
    }
    let synthetic_req = AuthZenRequest {
        spec: AUTHZEN_SPEC.to_string(),
        subject_id: a.sub.clone(),
        subject_type: a.root_principal_type.clone(),
        resource_uri: a.target_resource.clone(),
        tool_name: format!("id_jag.{}", a.target_resource),
        tool_manifest: a.jti,
        action_name: required_scope.to_string(),
        has_side_effects: true,
        is_tier0_tool: is_tier0_target,
        parameters: BTreeMap::new(),
    };
    if oracle.creates_new_tier0_pair(&synthetic_req) {
        return Ok(IdJagExchangeOutcome {
            decision: AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "ID_JAG_DENIED_NEW_TIER0_PAIR".into(),
                graph_delta_checked: true,
            },
            access_token: None,
        });
    }
    let bounded_ttl = ttl_s.clamp(1, 300).min(a.exp.saturating_sub(now));
    let digest = Sha256::digest(serde_json::to_vec(&(
        "gatehouse.rfc7523.at.v1",
        &a.jti,
        &a.aud,
        now,
        resource_as_key.public_key().as_bytes(),
    ))?);
    let token_id = format!(
        "jag-at-{}",
        digest
            .iter()
            .take(8)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    Ok(IdJagExchangeOutcome {
        decision: AuthZenDecision {
            verdict: GatewayVerdict::Permit,
            reason: "ID_JAG_RFC7523_EXCHANGE_PERMITTED".into(),
            graph_delta_checked: true,
        },
        access_token: Some(ResourceAsAccessToken {
            grant_type: RFC7523_JWT_BEARER_GRANT.to_string(),
            resource_as_aud: a.aud.clone(),
            target_resource: a.target_resource.clone(),
            sub: a.sub.clone(),
            act_chain: a.act_chain.clone(),
            scopes: a.scopes.clone(),
            token_id,
            iat: now,
            exp: now + bounded_ttl,
        }),
    })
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
    signer: &MlDsa87KeyPair,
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
        signer.public_key().as_bytes(),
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

/// Path D: Full M1 HSM Egress Broker execution producing an independent signed `Usage` receipt
/// for `POST /v3/usage` reconciliation. Agent never sees or holds the upstream secret.
#[derive(Debug, Clone)]
pub struct M1BrokerRequest<'a> {
    pub tenant: &'a str,
    pub authority_digest: Key,
    pub nonce: Key,
    pub context: &'a str,
    pub downstream: &'a str,
    pub operation: &'a str,
    pub target_saas: &'a str,
    pub agent_sent_static_secret: bool,
    pub issuer_key: &'a PubKey,
    pub graph_key: &'a PubKey,
    pub sender_key: &'a PubKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct M1BrokerExecution {
    pub injection: EgressInjectionResult,
    pub usage_receipt: Option<irongraph_wire::Signed<irongraph_wire::Usage>>,
}

pub fn execute_m1_egress_broker(
    req: &M1BrokerRequest<'_>,
    decision: &AuthZenDecision,
    broker_hsm_key: &MlDsa87KeyPair,
    succeeded: bool,
    now: i64,
) -> Result<M1BrokerExecution> {
    let broker_pub = broker_hsm_key.public_key();
    ensure!(
        broker_pub != req.issuer_key && broker_pub != req.graph_key && broker_pub != req.sender_key,
        "M1 egress broker key must be cryptographically independent from issuer, graph, and sender"
    );
    let injection = evaluate_m1_egress_injection(
        req.agent_sent_static_secret,
        decision,
        broker_hsm_key,
        req.target_saas,
        now,
    )?;
    if !injection.permitted {
        return Ok(M1BrokerExecution {
            injection,
            usage_receipt: None,
        });
    }
    let request_id = injection
        .injected_ephemeral_token_id
        .clone()
        .unwrap_or_else(|| "eph-unknown".to_string());
    let receipt = irongraph_wire::Signed::sign(
        req.tenant,
        "irongraph",
        now,
        now.checked_add(300)
            .ok_or_else(|| anyhow::anyhow!("clock overflow"))?,
        irongraph_wire::Usage {
            authority: req.authority_digest,
            nonce: req.nonce,
            context: req.context.to_string(),
            downstream: req.downstream.to_string(),
            operation: req.operation.to_string(),
            target: req.target_saas.to_string(),
            request_id,
            succeeded,
        },
        broker_hsm_key,
    )?;
    Ok(M1BrokerExecution {
        injection,
        usage_receipt: Some(receipt),
    })
}

/// 5b. DepthSimplex One-Way Session Risk Ratchet (DEPLOY.md §7.4 & comments.md §4):
/// Cumulative session risk can ONLY ratchet upward within a session — benign follow-up turns
/// can NEVER reset or reduce peak risk. Once locked, privileged tools remain locked until an
/// authenticated human quorum explicitly resets the session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DepthSimplexSessionRatchet {
    pub session_id: String,
    pub peak_anomaly_bp: u16,
    pub peak_divergence_bp: u16,
    pub anomaly_lock_threshold_bp: u16,
    pub divergence_lock_threshold_bp: u16,
    pub locked: bool,
    pub turns_recorded: u64,
}

impl DepthSimplexSessionRatchet {
    pub fn new(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            peak_anomaly_bp: 0,
            peak_divergence_bp: 0,
            anomaly_lock_threshold_bp: 7500,
            divergence_lock_threshold_bp: 8000,
            locked: false,
            turns_recorded: 0,
        }
    }

    /// Monotonically ratchets session risk upward; returns `true` if the session is now locked.
    pub fn record_turn(&mut self, anomaly_bp: u16, divergence_bp: u16) -> bool {
        self.turns_recorded = self.turns_recorded.saturating_add(1);
        self.peak_anomaly_bp = self.peak_anomaly_bp.max(anomaly_bp.min(10000));
        self.peak_divergence_bp = self.peak_divergence_bp.max(divergence_bp.min(10000));
        if self.peak_anomaly_bp >= self.anomaly_lock_threshold_bp
            || self.peak_divergence_bp >= self.divergence_lock_threshold_bp
        {
            self.locked = true;
        }
        self.locked
    }

    /// Only an authenticated human quorum reset may unlock a ratcheted session.
    pub fn human_reset(&mut self, human_quorum_verified: bool) -> Result<()> {
        ensure!(
            human_quorum_verified,
            "DepthSimplex session ratchet requires verified human quorum to reset"
        );
        self.peak_anomaly_bp = 0;
        self.peak_divergence_bp = 0;
        self.locked = false;
        Ok(())
    }
}

/// 6. CaMeL Signed Provenance Labels (v5.1 Revision II §2.1):
///    Physically isolated Planner Enclave (`*-planner` SPIFFE ID) binds taint metadata to exact
///    canonical argument bytes. Missing, tampered, or `*-executor` self-signed proofs default to TAINTED!
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenanceLabel {
    pub canonical_args_digest: Key,
    pub tainted_fields: BTreeSet<String>,
    pub data_classification_ceiling: String,
    pub issued_at: i64,
    /// Optional registered Planner Enclave SPIFFE ID (`spiffe://<domain>/ns/<ns>/sa/<class>-planner`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_spiffe_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedProvenance {
    pub label: ProvenanceLabel,
    #[serde(with = "irongraph_wire::serde_sig_bytes")]
    pub signature: Vec<u8>,
}

impl SignedProvenance {
    pub fn sign(
        raw_args: &[u8],
        tainted_fields: BTreeSet<String>,
        data_classification_ceiling: &str,
        issued_at: i64,
        orchestrator_key: &MlDsa87KeyPair,
    ) -> Result<Self> {
        let label = ProvenanceLabel {
            canonical_args_digest: Sha256::digest(raw_args).into(),
            tainted_fields,
            data_classification_ceiling: data_classification_ceiling.to_string(),
            issued_at,
            signer_spiffe_id: None,
        };
        let bytes = serde_json::to_vec(&("gatehouse.camel.provenance.v1", &label))?;
        let signature = orchestrator_key.sign(&bytes)?;
        Ok(Self { label, signature })
    }

    /// Sign provenance from a physically isolated Layer 2 Planner Enclave (`*-planner` SPIFFE ID).
    pub fn sign_from_planner_enclave(
        raw_args: &[u8],
        tainted_fields: BTreeSet<String>,
        data_classification_ceiling: &str,
        issued_at: i64,
        planner_spiffe_id: &str,
        planner_key: &MlDsa87KeyPair,
    ) -> Result<Self> {
        ensure!(
            planner_spiffe_id.starts_with("spiffe://") && planner_spiffe_id.ends_with("-planner"),
            "L2_ISOLATION_VIOLATION: planner_spiffe_id must be a registered *-planner SPIFFE identity"
        );
        let label = ProvenanceLabel {
            canonical_args_digest: Sha256::digest(raw_args).into(),
            tainted_fields,
            data_classification_ceiling: data_classification_ceiling.to_string(),
            issued_at,
            signer_spiffe_id: Some(planner_spiffe_id.to_string()),
        };
        let bytes = serde_json::to_vec(&("gatehouse.camel.provenance.v1", &label))?;
        let signature = planner_key.sign(&bytes)?;
        Ok(Self { label, signature })
    }

    pub fn verify(&self, raw_args: &[u8], orchestrator_pub_key: &PubKey) -> Result<()> {
        let expected: Key = Sha256::digest(raw_args).into();
        ensure!(
            self.label.canonical_args_digest == expected,
            "provenance digest mismatch against canonical arguments"
        );
        let bytes = serde_json::to_vec(&("gatehouse.camel.provenance.v1", &self.label))?;
        orchestrator_pub_key
            .verify(&bytes, &self.signature)
            .map_err(|_| anyhow::anyhow!("invalid CaMeL provenance signature"))
    }

    /// v5.1 Revision II §2.1: Strictly verify that provenance was signed by the isolated `*-planner`
    /// enclave and NOT forged/self-signed by a compromised `*-executor` container.
    pub fn verify_planner_isolation(
        &self,
        raw_args: &[u8],
        planner_pub_key: &PubKey,
        expected_planner_spiffe_id: &str,
        executor_spiffe_id: &str,
    ) -> Result<()> {
        let signer = self.label.signer_spiffe_id.as_deref().ok_or_else(|| {
            anyhow::anyhow!("L2_ISOLATION_VIOLATION: missing planner signer_spiffe_id")
        })?;
        ensure!(
            signer == expected_planner_spiffe_id
                && signer.ends_with("-planner")
                && signer != executor_spiffe_id,
            "L2_ISOLATION_VIOLATION: provenance must come from isolated *-planner, never *-executor"
        );
        self.verify(raw_args, planner_pub_key)
    }
}

/// Narrow, typed deterministic declassifier (comments.md §4): clears taint on a specific field
/// ONLY when the raw value strictly parses into a closed, verified domain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DeclassifierRule {
    StrictUuid,
    ClosedEnum(BTreeSet<String>),
    AllowlistedDomain(BTreeSet<String>),
}

impl DeclassifierRule {
    pub fn can_declassify(&self, value: &str) -> bool {
        let v = value.trim();
        match self {
            Self::StrictUuid => {
                // Canonical 36-char hyphenated UUIDv4/v7 format: 8-4-4-4-12 hex chars
                if v.len() != 36 {
                    return false;
                }
                for (i, b) in v.bytes().enumerate() {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        if b != b'-' {
                            return false;
                        }
                    } else if !b.is_ascii_hexdigit() {
                        return false;
                    }
                }
                true
            }
            Self::ClosedEnum(allowed) => allowed.contains(v),
            Self::AllowlistedDomain(domains) => {
                // Reject whitespace, control chars, backslashes, or punycode homograph smuggling
                if v.is_empty()
                    || v.bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
                    || v.contains('\\')
                {
                    return false;
                }
                let host = if let Some(rest) = v.strip_prefix("https://") {
                    let authority = rest.split('/').next().unwrap_or("");
                    // Hard-reject userinfo (`https://acme.com@evil.com`), ports, queries, fragments
                    if authority.contains('@')
                        || authority.contains(':')
                        || authority.contains('?')
                        || authority.contains('#')
                    {
                        return false;
                    }
                    authority
                } else if v.contains("://") {
                    // Reject non-HTTPS schemes (http://, javascript://, file://, etc.)
                    return false;
                } else if let Some((local, dom)) = v.split_once('@') {
                    // Reject multiple '@' or invalid email local-part / domain characters
                    if local.is_empty()
                        || dom.contains('@')
                        || dom.contains('/')
                        || dom.contains(':')
                        || !local.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
                        })
                    {
                        return false;
                    }
                    dom
                } else {
                    if v.contains('/') || v.contains(':') || v.contains('?') || v.contains('#') {
                        return false;
                    }
                    v
                };
                let host_lc = host.to_ascii_lowercase();
                if host_lc.is_empty()
                    || host_lc.starts_with('.')
                    || host_lc.ends_with('.')
                    || host_lc.contains("..")
                    || host_lc.split('.').any(|lbl| {
                        lbl.is_empty()
                            || lbl.starts_with("xn--")
                            || !lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    return false;
                }
                domains.contains(&host_lc)
            }
        }
    }
}

/// 7. Hardened COAZ-MCP `_meta` Pinning (comments.md §1.4):
///    Pins BOTH the tool manifest digest AND the `_meta["net.openid.authzen/coaz-mcp"]` CEL digest,
///    and hard-rejects any server-declared `subject.id` override!
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoazMetaDescriptor {
    pub cel_expression: String,
    pub overrides_subject_id: bool,
}

impl CoazMetaDescriptor {
    pub fn digest(&self) -> Key {
        Sha256::digest(
            serde_json::to_vec(&(
                "coaz-mcp.meta.v1",
                &self.cel_expression,
                self.overrides_subject_id,
            ))
            .expect("serializable"),
        )
        .into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedToolManifest {
    pub manifest_digest: Key,
    pub pinned_coaz_meta_digest: Key,
    /// Policy-designated egress/exfiltration sink parameter names (e.g., `recipient`, `body`, `url`).
    pub sink_fields: BTreeSet<String>,
    /// Optional narrow deterministic declassifiers per parameter field.
    pub declassifiers: BTreeMap<String, DeclassifierRule>,
}

/// 8. Gateway-Side Deterministic Effect Parser (comments.md §1.4):
///    Never trusts agent- or server-declared `has_side_effects`!
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GatewayParsedEffect {
    ReadOnly,
    ControlPlaneMutation,
    DataPlaneSideEffect,
    OpaqueFailClosed,
}

/// Deterministically classifies a tool invocation's real effect on the gateway side.
pub fn parse_gateway_effect(tool_name: &str, action_name: &str) -> GatewayParsedEffect {
    let tool_lc = tool_name.to_ascii_lowercase();
    let act_lc = action_name.to_ascii_lowercase();
    // Opaque general-purpose side-effecting tools MUST fail closed / require approval grant!
    if matches!(
        tool_lc.as_str(),
        "shell"
            | "bash"
            | "run_bash"
            | "exec"
            | "code_exec"
            | "python_exec"
            | "run_command"
            | "ssh_exec"
            | "http_request"
            | "curl"
            | "arbitrary_sql"
            | "raw_sql"
            | "graphql_mutate"
            | "graphql_query_raw"
            | "eval"
    ) || tool_lc.starts_with("shell.")
        || tool_lc.starts_with("http.")
    {
        return GatewayParsedEffect::OpaqueFailClosed;
    }
    // Known control-plane tool schemas drive the graph-delta check deterministically
    let is_cp = tool_lc.starts_with("aws.iam.")
        || tool_lc.starts_with("okta.")
        || tool_lc.starts_with("entra.")
        || tool_lc.starts_with("github.iam")
        || tool_lc.starts_with("github.merge")
        || tool_lc.starts_with("k8s.rbac.")
        || tool_lc.contains("iam_edit")
        || tool_lc.contains("policy");
    if is_cp {
        if matches!(act_lc.as_str(), "read" | "get" | "list" | "describe") {
            return GatewayParsedEffect::ReadOnly;
        }
        return GatewayParsedEffect::ControlPlaneMutation;
    }
    if matches!(
        act_lc.as_str(),
        "send" | "post" | "write" | "comment" | "delete" | "create" | "update" | "publish"
    ) || tool_lc.contains("send")
        || tool_lc.contains("post_message")
        || tool_lc.contains("comment")
    {
        return GatewayParsedEffect::DataPlaneSideEffect;
    }
    GatewayParsedEffect::ReadOnly
}

/// Complete M3 invocation context evaluated by `GatewayReplica::evaluate_m3_tool_call`.
#[derive(Debug, Clone)]
pub struct M3CallContext<'a> {
    pub pinned: &'a PinnedToolManifest,
    pub server_coaz_meta: &'a CoazMetaDescriptor,
    pub required_scope: &'a str,
    pub forbidden_param_values: &'a BTreeMap<String, BTreeSet<String>>,
    pub raw_args: &'a [u8],
    pub provenance: Option<&'a SignedProvenance>,
    pub orchestrator_key: &'a PubKey,
    pub human_approval_grant_verified: bool,
    /// Dedicated `Txn-Token` HTTP header transport check (never carried in `Authorization`).
    pub uses_dedicated_txn_header: bool,
    pub max_act_depth: usize,
    pub now: i64,
    pub issuer_key: &'a PubKey,
}

impl GatewayReplica {
    /// Hardened M3 Gatehouse v2 evaluation (comments.md §1.3, §1.4, §3):
    /// 1. Enforces dedicated `Txn-Token` header separation & bounded RFC 8693 `act` chain depth.
    /// 2. Pins both tool manifest AND COAZ-MCP `_meta` CEL digest; hard-bans `subject.id` overrides.
    /// 3. Verifies signed CaMeL provenance (missing/invalid defaults to FULLY TAINTED!), applies
    ///    typed deterministic declassifiers, and blocks tainted sinks unless human-approved.
    /// 4. Uses gateway-side deterministic effect parser (opaque tools fail closed; control-plane
    ///    mutations always trigger decision-time graph-delta check regardless of caller claim!).
    pub fn evaluate_m3_tool_call(
        &self,
        req: &AuthZenRequest,
        txn: &SignedTxnToken,
        ctx: &M3CallContext<'_>,
        oracle: &dyn GraphDeltaOracle,
    ) -> AuthZenDecision {
        if !ctx.uses_dedicated_txn_header {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "TXN_TOKEN_MUST_USE_DEDICATED_HEADER".into(),
                graph_delta_checked: false,
            };
        }
        if !txn.token.is_human_rooted() {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "ACT_CHAIN_NOT_HUMAN_ROOTED".into(),
                graph_delta_checked: false,
            };
        }
        if !txn.token.is_act_chain_acyclic() {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "ACT_CHAIN_CYCLE_DETECTED".into(),
                graph_delta_checked: false,
            };
        }
        if txn.token.act_chain.len() > ctx.max_act_depth {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "ACT_CHAIN_DEPTH_EXCEEDED".into(),
                graph_delta_checked: false,
            };
        }
        // Hard-ban server-declared COAZ-MCP subject.id override (comments.md §1.4)!
        if ctx.server_coaz_meta.overrides_subject_id {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "COAZ_SUBJECT_ID_OVERRIDE_FORBIDDEN".into(),
                graph_delta_checked: false,
            };
        }
        if ctx.server_coaz_meta.digest() != ctx.pinned.pinned_coaz_meta_digest {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "COAZ_META_CEL_PIN_MISMATCH".into(),
                graph_delta_checked: false,
            };
        }
        // Anchor subject strictly to validated Transaction Token `sub`
        if req.subject_id != txn.token.sub {
            return AuthZenDecision {
                verdict: GatewayVerdict::Deny,
                reason: "SUBJECT_NOT_ANCHORED_TO_TXN_TOKEN".into(),
                graph_delta_checked: false,
            };
        }

        // Base checks (Tier-0 fail-closed, suspension, manifest pin, Txn-Token verify, scope, COAZ params)
        // Note: pass `has_side_effects: false` to base check so the gateway-side deterministic parser
        // drives effect enforcement exclusively below!
        let base_req = AuthZenRequest {
            has_side_effects: false,
            ..req.clone()
        };
        let base_dec = self.evaluate_tool_call(
            &base_req,
            txn,
            &ctx.pinned.manifest_digest,
            ctx.required_scope,
            ctx.forbidden_param_values,
            ctx.raw_args,
            ctx.now,
            ctx.issuer_key,
            oracle,
        );
        if base_dec.verdict != GatewayVerdict::Permit {
            return base_dec;
        }

        // CaMeL Taint Tracking: missing or invalid provenance signature defaults to ALL parameters tainted!
        let mut effective_tainted: BTreeSet<String> = txn.token.rctx_tainted_fields.clone();
        match ctx.provenance {
            Some(prov) if prov.verify(ctx.raw_args, ctx.orchestrator_key).is_ok() => {
                effective_tainted.extend(prov.label.tainted_fields.iter().cloned());
            }
            _ => {
                // Fail-closed: unsigned or missing provenance marks every parameter tainted!
                effective_tainted.extend(req.parameters.keys().cloned());
            }
        }
        // Apply narrow typed deterministic declassifiers where configured
        for (field, rule) in &ctx.pinned.declassifiers {
            if effective_tainted.contains(field) {
                if let Some(val) = req.parameters.get(field) {
                    if rule.can_declassify(val) {
                        effective_tainted.remove(field);
                    }
                }
            }
        }
        // Block tainted fields reaching policy-designated sinks unless human approval grant verified
        for sink in &ctx.pinned.sink_fields {
            if req.parameters.contains_key(sink)
                && effective_tainted.contains(sink)
                && !ctx.human_approval_grant_verified
            {
                return AuthZenDecision {
                    verdict: GatewayVerdict::StepUpRequired,
                    reason: format!("CAMEL_TAINTED_SINK_BLOCKED:{sink}"),
                    graph_delta_checked: false,
                };
            }
        }

        // Gateway-side deterministic effect parser (never trusts caller-claimed `has_side_effects`!)
        match parse_gateway_effect(&req.tool_name, &req.action_name) {
            GatewayParsedEffect::OpaqueFailClosed => {
                if !ctx.human_approval_grant_verified {
                    return AuthZenDecision {
                        verdict: GatewayVerdict::StepUpRequired,
                        reason: "OPAQUE_TOOL_FAIL_CLOSED_APPROVAL_REQUIRED".into(),
                        graph_delta_checked: false,
                    };
                }
                AuthZenDecision {
                    verdict: GatewayVerdict::Permit,
                    reason: "OPAQUE_TOOL_APPROVED_BY_HUMAN_GRANT".into(),
                    graph_delta_checked: false,
                }
            }
            GatewayParsedEffect::ControlPlaneMutation => {
                if oracle.creates_new_tier0_pair(req) && !ctx.human_approval_grant_verified {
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
                AuthZenDecision {
                    verdict: GatewayVerdict::Permit,
                    reason: "M3_CONTROL_PLANE_PERMIT".into(),
                    graph_delta_checked: true,
                }
            }
            GatewayParsedEffect::DataPlaneSideEffect => AuthZenDecision {
                verdict: GatewayVerdict::Permit,
                reason: "M3_DATA_PLANE_PERMIT".into(),
                graph_delta_checked: false,
            },
            GatewayParsedEffect::ReadOnly => AuthZenDecision {
                verdict: GatewayVerdict::Permit,
                reason: "M3_READ_ONLY_PERMIT".into(),
                graph_delta_checked: false,
            },
        }
    }
}

/// 9. Layer 1 Identity Federation Verifiers:
///    - Track A: Kubernetes Container SPIRE X.509/JWT-SVID + CSI Driver (`C2`/`M3`)
///    - Track B: On-Device OS Instance MDM + TPM 2.0 / Secure Enclave + RFC 9449 DPoP (`C3`/`M3`)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DpopProof {
    pub spec: String,
    pub typ: String,
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub jti: Key,
    /// SHA-256 hash of the bound access or transaction token (`ath`).
    pub ath: Key,
    /// SHA-256 thumbprint of the non-exportable hardware public key (`jkt`).
    pub jkt: Key,
}

fn default_dpop_alg() -> String {
    "ML-DSA-87".to_string()
}

/// Hardware public key supporting NIST FIPS 204 ML-DSA-87 (`ML-DSA-87`, CNSA 2.0 default)
/// and NIST P-256 (`ES256` — native to existing TPM 2.0 TCG PC Client Profile, Apple Secure
/// Enclave, and Windows CNG silicon). Ed25519 is retired per NSA PQ replacement guidance.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum HardwarePublicKey {
    MlDsa87(PubKey),
    /// Uncompressed 65-byte SEC1 P-256 point (`0x04 || X(32) || Y(32)`).
    Es256P256(Vec<u8>),
}

impl HardwarePublicKey {
    pub fn alg_name(&self) -> &'static str {
        match self {
            Self::MlDsa87(_) => "ML-DSA-87",
            Self::Es256P256(_) => "ES256",
        }
    }

    pub fn raw_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa87(k) => k.as_bytes(),
            Self::Es256P256(b) => b,
        }
    }

    pub fn thumbprint_jkt(&self) -> Key {
        Sha256::digest(self.raw_bytes()).into()
    }

    /// Canonical 32-byte sender thumbprint bound into Layer 1 device attestations.
    pub fn sender_id(&self) -> Key {
        self.thumbprint_jkt()
    }

    pub fn verify_signature(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        match self {
            Self::MlDsa87(k) => k
                .verify(msg, sig)
                .map_err(|_| anyhow::anyhow!("invalid ML-DSA-87 hardware DPoP signature")),
            Self::Es256P256(b) => {
                ensure!(
                    b.len() == 65 && b[0] == 0x04,
                    "invalid uncompressed SEC1 P-256 hardware public key"
                );
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, b)
                    .verify(msg, sig)
                    .map_err(|_| anyhow::anyhow!("invalid ES256 P-256 hardware DPoP signature"))
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedDpopProof {
    pub proof: DpopProof,
    #[serde(default = "default_dpop_alg")]
    pub alg: String,
    #[serde(with = "irongraph_wire::serde_sig_bytes")]
    pub signature: Vec<u8>,
}

impl SignedDpopProof {
    /// Sign an RFC 9449 DPoP proof using NIST FIPS 204 ML-DSA-87 (`alg: "ML-DSA-87"`).
    pub fn sign(
        htm: &str,
        htu: &str,
        bound_token_bytes: &[u8],
        jti: Key,
        now: i64,
        hardware_key: &MlDsa87KeyPair,
    ) -> Result<Self> {
        ensure!(
            !htm.trim().is_empty()
                && htu.starts_with("https://")
                && !bound_token_bytes.is_empty()
                && jti != [0; 32],
            "invalid RFC 9449 DPoP proof parameters"
        );
        let pub_bytes = hardware_key.public_key().as_bytes();
        let proof = DpopProof {
            spec: DPOP_SPEC.to_string(),
            typ: DPOP_TYP.to_string(),
            htm: htm.to_ascii_uppercase(),
            htu: htu.to_string(),
            iat: now,
            jti,
            ath: Sha256::digest(bound_token_bytes).into(),
            jkt: Sha256::digest(pub_bytes).into(),
        };
        let bytes = serde_json::to_vec(&("gatehouse.dpop.v1", &proof))?;
        let signature = hardware_key.sign(&bytes)?;
        Ok(Self {
            proof,
            alg: "ML-DSA-87".to_string(),
            signature,
        })
    }

    /// Sign an RFC 9449 DPoP proof using native TPM 2.0 / Apple Secure Enclave ECDSA P-256 (`ES256`).
    pub fn sign_es256(
        htm: &str,
        htu: &str,
        bound_token_bytes: &[u8],
        jti: Key,
        now: i64,
        hardware_p256_key: &EcdsaKeyPair,
    ) -> Result<Self> {
        ensure!(
            !htm.trim().is_empty()
                && htu.starts_with("https://")
                && !bound_token_bytes.is_empty()
                && jti != [0; 32],
            "invalid RFC 9449 ES256 DPoP proof parameters"
        );
        let pub_bytes = hardware_p256_key.public_key().as_ref();
        ensure!(
            pub_bytes.len() == 65 && pub_bytes[0] == 0x04,
            "expected uncompressed SEC1 P-256 public key"
        );
        let proof = DpopProof {
            spec: DPOP_SPEC.to_string(),
            typ: DPOP_TYP.to_string(),
            htm: htm.to_ascii_uppercase(),
            htu: htu.to_string(),
            iat: now,
            jti,
            ath: Sha256::digest(bound_token_bytes).into(),
            jkt: Sha256::digest(pub_bytes).into(),
        };
        let bytes = serde_json::to_vec(&("gatehouse.dpop.v1", &proof))?;
        let rng = SystemRandom::new();
        let signature = hardware_p256_key
            .sign(&rng, &bytes)
            .map_err(|_| anyhow::anyhow!("ES256 DPoP signing failed"))?
            .as_ref()
            .to_vec();
        Ok(Self {
            proof,
            alg: "ES256".to_string(),
            signature,
        })
    }

    pub fn verify(
        &self,
        expected_htm: &str,
        expected_htu: &str,
        bound_token_bytes: &[u8],
        now: i64,
        hardware_pub_key: &PubKey,
    ) -> Result<()> {
        self.verify_with_key(
            expected_htm,
            expected_htu,
            bound_token_bytes,
            now,
            &HardwarePublicKey::MlDsa87(hardware_pub_key.clone()),
        )
    }

    pub fn verify_with_key(
        &self,
        expected_htm: &str,
        expected_htu: &str,
        bound_token_bytes: &[u8],
        now: i64,
        hardware_pub_key: &HardwarePublicKey,
    ) -> Result<()> {
        let p = &self.proof;
        ensure!(
            p.spec == DPOP_SPEC && p.typ == DPOP_TYP && self.alg == hardware_pub_key.alg_name(),
            "invalid DPoP spec, typ, or key algorithm mismatch"
        );
        ensure!(
            p.htm == expected_htm.to_ascii_uppercase() && p.htu == expected_htu,
            "DPoP htm/htu request binding mismatch"
        );
        ensure!(
            (now - p.iat).abs() <= DPOP_MAX_SKEW_S && p.jti != [0; 32],
            "DPoP proof expired or outside 60s freshness window"
        );
        let expected_ath: Key = Sha256::digest(bound_token_bytes).into();
        let expected_jkt: Key = hardware_pub_key.thumbprint_jkt();
        ensure!(
            p.ath == expected_ath && p.jkt == expected_jkt,
            "DPoP token hash (ath) or hardware key thumbprint (jkt) mismatch"
        );
        let bytes = serde_json::to_vec(&("gatehouse.dpop.v1", p))?;
        hardware_pub_key.verify_signature(&bytes, &self.signature)
    }
}

/// Generate a fresh P-256 `EcdsaKeyPair` PKCS#8 blob for testing & rehearsal harnesses.
pub fn generate_p256_pkcs8_for_test() -> Result<Vec<u8>> {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .map_err(|_| anyhow::anyhow!("P-256 key generation failed"))?;
    Ok(doc.as_ref().to_vec())
}

/// Track A: Kubernetes Container SPIRE SVID attestation extracted from mTLS peer cert & pod posture.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpireSvidAttestation {
    pub spiffe_id: String,
    pub trust_domain: String,
    pub namespace: String,
    pub service_account: String,
    pub svid_sender_key: Key,
    pub x509_svid_ttl_s: i64,
    pub jwt_svid_ttl_s: i64,
    pub issued_at: i64,
    pub expires_at: i64,
    pub automount_sa_token: bool,
    pub imds_blocked: bool,
    pub ambient_secrets_detected: bool,
}

/// Track B: On-Device OS Instance MDM + TPM 2.0 / Apple Secure Enclave + RFC 9449 DPoP attestation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceTpmAttestation {
    pub device_uri: String,
    pub hardware_backend: String, // e.g. "TPM2.0", "APPLE_SECURE_ENCLAVE", "WINDOWS_TPM_CNG"
    /// Canonical 32-byte SHA-256 thumbprint (`jkt`) of the bound ML-DSA-87 or ES256 hardware key.
    pub hardware_sender_key: Key,
    /// Optional 2,592-byte NIST FIPS 204 ML-DSA-87 hardware public key (CNSA 2.0 default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_87_public_key: Option<PubKey>,
    /// Optional uncompressed 65-byte SEC1 P-256 public key for native TPM 2.0 / Apple Secure Enclave (`ES256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub es256_public_key: Option<Vec<u8>>,
    pub hardware_key_non_exportable: bool,
    pub mdm_compliant: bool,
    pub cert_issued_at: i64,
    pub cert_expires_at: i64,
    pub ambient_secrets_detected: bool,
    pub dpop_proof: SignedDpopProof,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Layer1Attestation {
    SpireContainerSvid(SpireSvidAttestation),
    DeviceTpmDpop(DeviceTpmAttestation),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedLayer1Identity {
    pub canonical_identity: String,
    pub authenticated_sender: Key,
    pub derived_credential_class: String,
    pub derived_mediation_class: String,
    pub transport_mode: String,
}

/// Deterministically verifies Layer 1 workload/device encapsulation for BOTH Kubernetes SPIRE SVID
/// containers (`C2`/`M3`) and on-device OS TPM/Secure-Enclave + DPoP hosts (`C3`/`M3`), enforcing
/// zero ambient secrets, bounded SVID TTLs, hardware key non-exportability, and DPoP replay protection.
#[allow(clippy::too_many_arguments)]
pub fn verify_layer1_encapsulation(
    attestation: &Layer1Attestation,
    expected_tenant: &str,
    expected_trust_domain: &str,
    expected_htm: &str,
    expected_htu: &str,
    bound_token_bytes: &[u8],
    now: i64,
    nonce_ledger: &mut dyn crate::NonceLedger,
) -> Result<VerifiedLayer1Identity> {
    match attestation {
        Layer1Attestation::SpireContainerSvid(s) => {
            ensure!(
                !s.ambient_secrets_detected,
                "L1_VIOLATION: ambient static secrets detected in agent container"
            );
            ensure!(
                !s.automount_sa_token && s.imds_blocked,
                "L1_VIOLATION: container must disable automountServiceAccountToken and block IMDS"
            );
            ensure!(
                s.trust_domain == expected_trust_domain
                    && !s.namespace.trim().is_empty()
                    && !s.service_account.trim().is_empty(),
                "L1_VIOLATION: SPIFFE trust domain, namespace, or service account invalid"
            );
            let expected_uri = format!(
                "spiffe://{}/ns/{}/sa/{}",
                s.trust_domain, s.namespace, s.service_account
            );
            ensure!(
                s.spiffe_id == expected_uri,
                "L1_VIOLATION: SPIFFE URI does not match attested namespace/service account"
            );
            ensure!(
                s.x509_svid_ttl_s > 0
                    && s.x509_svid_ttl_s <= SPIRE_MAX_X509_TTL_S
                    && s.jwt_svid_ttl_s > 0
                    && s.jwt_svid_ttl_s <= SPIRE_MAX_JWT_TTL_S
                    && s.issued_at <= now
                    && now < s.expires_at
                    && s.expires_at - s.issued_at <= SPIRE_MAX_X509_TTL_S,
                "L1_VIOLATION: SPIRE SVID expired or exceeds bounded TTL ceiling"
            );
            ensure!(
                s.svid_sender_key != [0; 32],
                "L1_VIOLATION: empty SPIRE SVID sender public key"
            );
            Ok(VerifiedLayer1Identity {
                canonical_identity: s.spiffe_id.clone(),
                authenticated_sender: s.svid_sender_key,
                derived_credential_class: "C2".to_string(),
                derived_mediation_class: "M3".to_string(),
                transport_mode: "SPIRE_X509_MTLS".to_string(),
            })
        }
        Layer1Attestation::DeviceTpmDpop(d) => {
            ensure!(
                !d.ambient_secrets_detected,
                "L1_VIOLATION: ambient static secrets detected on device runtime"
            );
            ensure!(
                d.hardware_key_non_exportable && d.mdm_compliant,
                "L1_VIOLATION: device requires MDM compliance and non-exportable TPM/Secure-Enclave key"
            );
            ensure!(
                d.device_uri.starts_with("urn:irongraph:device:")
                    && d.device_uri.len() > "urn:irongraph:device:".len(),
                "L1_VIOLATION: invalid device certificate SAN URI"
            );
            ensure!(
                matches!(
                    d.hardware_backend.as_str(),
                    "TPM2.0" | "APPLE_SECURE_ENCLAVE" | "WINDOWS_TPM_CNG"
                ),
                "L1_VIOLATION: unsupported hardware key backend '{}'",
                d.hardware_backend
            );
            ensure!(
                d.cert_issued_at <= now && now < d.cert_expires_at,
                "L1_VIOLATION: device hardware certificate expired or not yet valid"
            );
            let hw_key = match (&d.ml_dsa_87_public_key, &d.es256_public_key) {
                (Some(pq), None) => {
                    let key = HardwarePublicKey::MlDsa87(pq.clone());
                    ensure!(
                        d.hardware_sender_key == key.sender_id(),
                        "L1_VIOLATION: ML-DSA-87 hardware_sender_key must equal key SHA-256 thumbprint"
                    );
                    key
                }
                (None, Some(p256)) => {
                    let key = HardwarePublicKey::Es256P256(p256.clone());
                    ensure!(
                        d.hardware_sender_key == key.sender_id(),
                        "L1_VIOLATION: ES256 hardware_sender_key must equal P-256 key thumbprint"
                    );
                    key
                }
                _ => anyhow::bail!(
                    "L1_VIOLATION: device attestation must provide exactly one of ml_dsa_87_public_key or es256_public_key"
                ),
            };
            d.dpop_proof.verify_with_key(
                expected_htm,
                expected_htu,
                bound_token_bytes,
                now,
                &hw_key,
            )?;
            nonce_ledger.try_consume(
                expected_tenant,
                "dpop",
                d.dpop_proof.proof.jti,
                d.dpop_proof.proof.iat + DPOP_MAX_SKEW_S,
                now,
            )?;
            Ok(VerifiedLayer1Identity {
                canonical_identity: d.device_uri.clone(),
                authenticated_sender: hw_key.sender_id(),
                derived_credential_class: "C3".to_string(),
                derived_mediation_class: "M3".to_string(),
                transport_mode: format!(
                    "DEVICE_MTLS_DPOP:{}:{}",
                    d.hardware_backend,
                    hw_key.alg_name()
                ),
            })
        }
    }
}

fn default_enforced_mode() -> String {
    "ENFORCED".to_string()
}

fn default_true_flag() -> bool {
    true
}

/// Cloud-transcript-verified VPC Service Controls / private egress perimeter attestation for
/// `Tier0ControlPlane` and `HighValueAsset(_)` environments (including standalone `test_sandbox`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpcScPerimeterAttestation {
    pub perimeter_id: String,
    /// Must equal `"ENFORCED"` (dry-run / audit-only mode fails closed).
    #[serde(default = "default_enforced_mode")]
    pub enforcement_mode: String,
    /// True iff the calling source IP / Private Service Connect endpoint is inside the cloud VPC-SC perimeter.
    pub source_ip_within_perimeter: bool,
    /// True iff cloud perimeter blocks external public API ingress (closing direct-to-API bypass).
    #[serde(default = "default_true_flag")]
    pub external_public_api_blocked: bool,
    /// True iff cross-org bucket, Git repo, and Artifact Registry copy/egress rules are blocked at perimeter level.
    pub egress_cross_org_blocked: bool,
    /// Environment classification (e.g. `"prod"`, `"staging"`, `"test_sandbox"`).
    /// Non-prod / standalone sandboxes hosting `HighValueAsset(AiModelIp)` receive IDENTICAL C3 + VPC-SC enforcement.
    pub environment_class: String,
}

/// Generalized human access request targeting any `HighValueAsset(_)` environment (AI model IP,
/// regulated PII, core source code, financial ledgers — prod OR standalone test sandbox).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HumanHvaAccessRequest {
    pub human_upn: String,
    pub target_env: String,
    #[serde(alias = "target_is_ai_ip_crown_jewel")]
    pub target_is_high_value_asset: bool,
    #[serde(default)]
    pub hva_class: Option<String>,
    pub device_attestation: DeviceTpmAttestation,
    pub vpc_sc: VpcScPerimeterAttestation,
}

/// Backward-compatible alias for v5.0 callers.
pub type HumanProtectedEnvAccessRequest = HumanHvaAccessRequest;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedHumanHvaAccess {
    pub human_upn: String,
    pub target_env: String,
    pub environment_class: String,
    pub perimeter_id: String,
    pub device_identity: VerifiedLayer1Identity,
}

pub type VerifiedHumanAiEnvAccess = VerifiedHumanHvaAccess;

/// v5.1 Revision I §1.2: Enforce Track B `C3` hardware-bound sender-constrained auth (MDM + TPM 2.0 /
/// Apple Secure Enclave `ML-DSA-87`/`ES256` + per-request `RFC 9449` DPoP + linearizable CAS anti-replay)
/// **AND** cloud-transcript-verified `"ENFORCED"` VPC Service Controls perimeter for human access to
/// any `HighValueAsset(_)` environment across `["prod", "staging", "test_sandbox"]`.
#[allow(clippy::too_many_arguments)]
pub fn verify_human_hva_access(
    req: &HumanHvaAccessRequest,
    expected_tenant: &str,
    expected_trust_domain: &str,
    expected_htm: &str,
    expected_htu: &str,
    bound_token_bytes: &[u8],
    now: i64,
    nonce_ledger: &mut dyn crate::NonceLedger,
) -> Result<VerifiedHumanHvaAccess> {
    ensure!(
        req.human_upn.contains('@') && !req.human_upn.contains(' ') && !req.target_env.is_empty(),
        "HUMAN_HVA_VIOLATION: invalid human UPN or target environment"
    );
    // 1. Enforce Track B C3 hardware-bound sender-constrained device proof (never software-only / stolen bearer).
    let device_identity = verify_layer1_encapsulation(
        &Layer1Attestation::DeviceTpmDpop(req.device_attestation.clone()),
        expected_tenant,
        expected_trust_domain,
        expected_htm,
        expected_htu,
        bound_token_bytes,
        now,
        nonce_ledger,
    )?;
    ensure!(
        device_identity.derived_credential_class == "C3",
        "HUMAN_HVA_VIOLATION: hardware-bound C3 credential required for HighValueAsset access"
    );
    // 2. Enforce live cloud-transcript `"ENFORCED"` VPC-SC perimeter even on standalone test/eval sandboxes.
    if req.target_is_high_value_asset {
        ensure!(
            !req.vpc_sc.perimeter_id.trim().is_empty(),
            "VPC_SC_VIOLATION: missing VPC Service Controls perimeter on HVA env '{}'",
            req.target_env
        );
        ensure!(
            req.vpc_sc.enforcement_mode == "ENFORCED",
            "VPC_SC_VIOLATION: perimeter '{}' is in '{}' mode; only ENFORCED satisfies HVA policy",
            req.vpc_sc.perimeter_id,
            req.vpc_sc.enforcement_mode
        );
        ensure!(
            req.vpc_sc.external_public_api_blocked,
            "VPC_SC_VIOLATION: external public API access must be blocked on perimeter '{}'",
            req.vpc_sc.perimeter_id
        );
        ensure!(
            req.vpc_sc.source_ip_within_perimeter,
            "VPC_SC_VIOLATION: external source IP rejected outside perimeter '{}' for env '{}'",
            req.vpc_sc.perimeter_id,
            req.target_env
        );
        ensure!(
            req.vpc_sc.egress_cross_org_blocked,
            "VPC_SC_VIOLATION: cross-org bucket/registry egress must be blocked on perimeter '{}'",
            req.vpc_sc.perimeter_id
        );
    }
    Ok(VerifiedHumanHvaAccess {
        human_upn: req.human_upn.clone(),
        target_env: req.target_env.clone(),
        environment_class: req.vpc_sc.environment_class.clone(),
        perimeter_id: req.vpc_sc.perimeter_id.clone(),
        device_identity,
    })
}

/// Backward-compatible alias delegating to `verify_human_hva_access`.
#[allow(clippy::too_many_arguments)]
pub fn verify_human_ai_env_access(
    req: &HumanProtectedEnvAccessRequest,
    expected_tenant: &str,
    expected_trust_domain: &str,
    expected_htm: &str,
    expected_htu: &str,
    bound_token_bytes: &[u8],
    now: i64,
    nonce_ledger: &mut dyn crate::NonceLedger,
) -> Result<VerifiedHumanAiEnvAccess> {
    verify_human_hva_access(
        req,
        expected_tenant,
        expected_trust_domain,
        expected_htm,
        expected_htu,
        bound_token_bytes,
        now,
        nonce_ledger,
    )
}
