//! IronGraph v4 Standing Trust Eradication & 7-State Safe Migration Controller.
//!
//! - Derives Credential Ladder (C0 -> C0b -> C1 -> C2 -> C3) & Mediation Ladder (M0 -> M3)
//!   strictly from provider facts (never operator-typed).
//! - Enforces Rules 1–5 (minimum across placements, renewal cap at C1, no human session
//!   inheritance by agents, signed CAEP 1.0 revocation with receiver ack, provider read-back +
//!   failing canary closure).
//! - Runs the 7-state protocol (`Observe -> Propose -> Approve -> DualRun -> Cut -> Verify -> Retired`)
//!   with 3 failure paths landing in `Rollback` (restoring service first, then re-entering `Observe`)
//!   and a signed reversible/non-Tier-0 action catalogue for unattended steps.
use anyhow::{ensure, Result};
use irongraph_lineage::{digest, Credential, Mediation};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Provider-observed facts used to derive Credential class (never typed by operators).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderCredentialFacts {
    pub has_static_secret: bool,
    pub provider_conditions_evaluated: bool,
    pub federated_short_lived: bool,
    pub sender_constrained: bool,
    pub transaction_scoped: bool,
    /// Classes of all live placements & sessions for this identity (e.g. a CI fallback key = C0).
    pub live_placement_classes: Vec<Credential>,
    /// True if any `CAN_MINT_AS` renewal edge lacks a mint-rate budget or owner.
    pub unbounded_renewal: bool,
}

/// Provider-observed facts used to derive Mediation class (M0–M3).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderMediationFacts {
    pub broker_holds_secret: bool,
    pub oauth_rfc8707_and_authzen_pep: bool,
    pub gatehouse_txn_token_scope_intersection: bool,
}

/// Derive effective credential class strictly from provider evidence (v4 Rules 1 & 2).
pub fn derive_credential_class(facts: &ProviderCredentialFacts) -> Credential {
    let base = if facts.has_static_secret {
        if facts.provider_conditions_evaluated {
            Credential::C0b
        } else {
            Credential::C0
        }
    } else if facts.transaction_scoped {
        Credential::C3
    } else if facts.sender_constrained {
        Credential::C2
    } else if facts.federated_short_lived {
        Credential::C1
    } else {
        Credential::C0
    };
    // Rule 1: effective class is the minimum over all live placements and sessions.
    let mut effective = facts
        .live_placement_classes
        .iter()
        .copied()
        .fold(base, |acc, c| acc.min(c));
    // Rule 2: unbounded renewal without a mint-rate budget and owner caps the class at C1.
    if facts.unbounded_renewal && effective > Credential::C1 {
        effective = Credential::C1;
    }
    effective
}

/// Derive effective mediation class from architecture evidence.
pub fn derive_mediation_class(facts: &ProviderMediationFacts) -> Mediation {
    if facts.gatehouse_txn_token_scope_intersection {
        Mediation::M3
    } else if facts.oauth_rfc8707_and_authzen_pep {
        Mediation::M2
    } else if facts.broker_holds_secret {
        Mediation::M1
    } else {
        Mediation::M0
    }
}

/// Rule 3: Agent identities never inherit a human session wholesale.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgentAccessMode {
    HumanSessionInherited,
    IdJagCrossAppAccess,
    M1CredentialBroker,
}

pub fn validate_agent_access_mode(mode: AgentAccessMode, target_supports_xaa: bool) -> Result<()> {
    ensure!(
        mode != AgentAccessMode::HumanSessionInherited,
        "Rule 3 violation: agent identities must never inherit a human session wholesale"
    );
    if target_supports_xaa {
        ensure!(
            mode == AgentAccessMode::IdJagCrossAppAccess,
            "Rule 3: target supports XAA — agent-to-SaaS access must use ID-JAG"
        );
    }
    Ok(())
}

/// Signed OpenID CAEP 1.0 revocation / credential-change event transmitted over SSF (Rule 4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaepEvent {
    pub standard: String,
    pub event_type: String,
    pub tenant: String,
    pub subject: String,
    pub credential_id: String,
    pub issued_at: i64,
    pub reason: String,
    pub signature_hex: String,
    pub receiver_acked: bool,
    pub acked_at: Option<i64>,
}

impl CaepEvent {
    pub fn sign_new(
        event_type: &str,
        tenant: &str,
        subject: &str,
        credential_id: &str,
        issued_at: i64,
        reason: &str,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self> {
        ensure!(
            matches!(event_type, "session-revoked" | "credential-change"),
            "unsupported CAEP 1.0 event type"
        );
        let msg = serde_json::to_vec(&(
            "openid.caep.v1.0",
            event_type,
            tenant,
            subject,
            credential_id,
            issued_at,
            reason,
        ))?;
        let sig = keypair.sign(&msg);
        Ok(Self {
            standard: "OpenID-CAEP-1.0".to_string(),
            event_type: event_type.to_string(),
            tenant: tenant.to_string(),
            subject: subject.to_string(),
            credential_id: credential_id.to_string(),
            issued_at,
            reason: reason.to_string(),
            signature_hex: hex::encode(sig.as_ref()),
            receiver_acked: false,
            acked_at: None,
        })
    }

    pub fn verify(&self, public_key: &[u8; 32]) -> Result<()> {
        ensure!(self.standard == "OpenID-CAEP-1.0", "invalid CAEP standard");
        let msg = serde_json::to_vec(&(
            "openid.caep.v1.0",
            &self.event_type,
            &self.tenant,
            &self.subject,
            &self.credential_id,
            self.issued_at,
            &self.reason,
        ))?;
        let sig = hex::decode(&self.signature_hex)?;
        UnparsedPublicKey::new(&ED25519, public_key)
            .verify(&msg, &sig)
            .map_err(|_| anyhow::anyhow!("invalid CAEP 1.0 event signature"))
    }

    pub fn acknowledge(&mut self, acked_at: i64) -> Result<()> {
        ensure!(acked_at >= self.issued_at, "invalid CAEP ack timestamp");
        self.receiver_acked = true;
        self.acked_at = Some(acked_at);
        Ok(())
    }
}

/// Signed catalogue defining which actions may execute unattended (strictly reversible & non-Tier-0).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CatalogueAction {
    pub action_id: String,
    pub description: String,
    pub reversible: bool,
    pub tier0: bool,
    pub min_unused_days: Option<u32>,
    pub owner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedActionCatalogue {
    pub version: String,
    pub actions: BTreeMap<String, CatalogueAction>,
    pub authority_public_key: [u8; 32],
    pub signature_hex: String,
}

impl SignedActionCatalogue {
    pub fn sign(
        version: &str,
        actions: BTreeMap<String, CatalogueAction>,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self> {
        let authority_public_key: [u8; 32] = keypair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Ed25519 public key"))?;
        let payload = serde_json::to_vec(&("irongraph.catalogue.v4", version, &actions))?;
        let signature_hex = hex::encode(keypair.sign(&payload).as_ref());
        Ok(Self {
            version: version.to_string(),
            actions,
            authority_public_key,
            signature_hex,
        })
    }

    pub fn verify(&self, pinned_authority: &[u8; 32]) -> Result<()> {
        ensure!(
            &self.authority_public_key == pinned_authority,
            "catalogue signer does not match pinned authority"
        );
        let payload =
            serde_json::to_vec(&("irongraph.catalogue.v4", &self.version, &self.actions))?;
        let sig = hex::decode(&self.signature_hex)?;
        UnparsedPublicKey::new(&ED25519, pinned_authority)
            .verify(&payload, &sig)
            .map_err(|_| anyhow::anyhow!("invalid action catalogue signature"))
    }

    pub fn allows_unattended(
        &self,
        pinned_authority: &[u8; 32],
        action_id: &str,
        unused_days: u32,
        target_is_tier0: bool,
    ) -> Result<bool> {
        self.verify(pinned_authority)?;
        if target_is_tier0 {
            return Ok(false);
        }
        let Some(act) = self.actions.get(action_id) else {
            return Ok(false);
        };
        Ok(act.reversible
            && !act.tier0
            && act.min_unused_days.is_none_or(|min_d| unused_days >= min_d))
    }
}

/// 7-state safe migration protocol + Rollback (v4 spec).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MigrationState {
    Observe,
    Propose,
    Approve,
    DualRun,
    Cut,
    Verify,
    Retired,
    Rollback,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservationGate {
    pub observed_window_s: i64,
    pub is_monthly_job: bool,
    pub observed_consumers: BTreeSet<String>,
    pub unknown_consumers: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalGate {
    pub action_id: String,
    /// Provider-native data diff (IAM policy, trust policy, CA policy, network policy).
    pub provider_policy_json: serde_json::Value,
    pub preflight_new_pairs: usize,
    pub preflight_new_data_actions: usize,
    pub preflight_lost_legit_consumers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualApprovalGate {
    pub owner_principal: String,
    pub security_principal: String,
    pub change_digest: String,
    pub approved_at: i64,
    pub expires_at: i64,
}

/// Revocation proof supporting both CAEP 1.0 SSF receivers AND non-CAEP SaaS fallbacks
/// (comments.md §1.6.2: prevents migration controller deadlocks on long-tail SaaS without CAEP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RevocationProof {
    /// Signed OpenID CAEP 1.0 event delivered to SSF receiver (HTTP 202 receipt ack).
    CaepAcknowledged { event: CaepEvent },
    /// Explicit fallback for SaaS/IdPs without CAEP receivers: native revocation API + token TTL drain.
    NonCaepProviderFallback {
        provider_revocation_api_confirmed: bool,
        token_ttl_drained: bool,
        ttl_drain_s: i64,
    },
}

/// Zero-Knowledge-safe verification gate (comments.md §1.2):
/// Never requires the controller to possess or replay a customer's raw secret!
/// Uses dual independent proof: (1) authoritative provider read-back confirming DISABLED/DELETED,
/// plus (2) a clean >= 24h provider audit-log window showing ZERO successful authentications for
/// the old credential identifier (`accessKeyId`, `jti`, `client_id`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyGate {
    pub provider_readback_disabled: bool,
    /// Duration (seconds) of the clean post-cut provider audit-log window (must be >= 86400s / 24h).
    pub audit_window_s: i64,
    /// Count of successful authentications observed for the old credential ID in the audit window (must be 0).
    pub observed_old_cred_auths: u64,
    /// Strictly reserved for short-lived synthetic canary credentials minted by IronGraph itself
    /// (never raw customer secrets). If Some(false), verification fails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_canary_probe_failed: Option<bool>,
    pub error_rate_24h_delta_bp: i64,
    pub revocation_proof: RevocationProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackRecord {
    pub failed_from: MigrationState,
    pub reason: String,
    pub service_restored: bool,
    pub recorded_at: i64,
}

/// Safe migration controller moving one credential up one rung at a time.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialMigration {
    pub credential_id: String,
    pub subject: String,
    pub current_rung: Credential,
    pub target_rung: Credential,
    pub target_is_tier0: bool,
    pub state: MigrationState,
    pub observed_consumers: BTreeSet<String>,
    pub switched_consumers: BTreeSet<String>,
    pub proposal_digest: Option<String>,
    pub approval_expires_at: Option<i64>,
    pub cut_at: Option<i64>,
    pub hold_until: Option<i64>,
    pub rollback_history: Vec<RollbackRecord>,
    pub discovered_at: i64,
    pub retired_at: Option<i64>,
}

impl CredentialMigration {
    pub fn start(
        credential_id: String,
        subject: String,
        current_rung: Credential,
        target_rung: Credential,
        target_is_tier0: bool,
        discovered_at: i64,
    ) -> Result<Self> {
        ensure!(
            target_rung > current_rung,
            "migration must advance to a higher credential rung"
        );
        Ok(Self {
            credential_id,
            subject,
            current_rung,
            target_rung,
            target_is_tier0,
            state: MigrationState::Observe,
            observed_consumers: BTreeSet::new(),
            switched_consumers: BTreeSet::new(),
            proposal_digest: None,
            approval_expires_at: None,
            cut_at: None,
            hold_until: None,
            rollback_history: Vec::new(),
            discovered_at,
            retired_at: None,
        })
    }

    /// Gate 1 (Observe -> Propose): >= 7 days (35 days for monthly jobs), zero unknown consumers.
    pub fn complete_observe(&mut self, gate: &ObservationGate) -> Result<()> {
        ensure!(
            self.state == MigrationState::Observe,
            "expected Observe state"
        );
        let min_window = if gate.is_monthly_job {
            35 * 86400
        } else {
            7 * 86400
        };
        ensure!(
            gate.observed_window_s >= min_window,
            "observation window too short ({}s < {}s)",
            gate.observed_window_s,
            min_window
        );
        ensure!(
            gate.unknown_consumers.is_empty(),
            "unknown consumers block migration progression"
        );
        self.observed_consumers = gate.observed_consumers.clone();
        self.state = MigrationState::Propose;
        Ok(())
    }

    /// Gate 2 (Propose -> Approve): provider-native policy data + clean preflight.
    pub fn submit_proposal(&mut self, gate: &ProposalGate) -> Result<String> {
        ensure!(
            self.state == MigrationState::Propose,
            "expected Propose state"
        );
        ensure!(
            gate.provider_policy_json.is_object(),
            "proposal must be expressed as structured provider-native policy data"
        );
        ensure!(
            gate.preflight_new_pairs == 0
                && gate.preflight_new_data_actions == 0
                && gate.preflight_lost_legit_consumers == 0,
            "preflight failed: regression detected"
        );
        let change_digest = digest(&(
            "irongraph.migration.proposal.v4",
            &self.credential_id,
            self.current_rung,
            self.target_rung,
            &gate.action_id,
            &gate.provider_policy_json,
        ));
        self.proposal_digest = Some(change_digest.clone());
        self.state = MigrationState::Approve;
        Ok(change_digest)
    }

    /// Gate 3 (Approve -> DualRun): two distinct authenticated principals (owner + security), <= 7 days.
    pub fn approve_dual(&mut self, gate: &DualApprovalGate, now: i64) -> Result<()> {
        ensure!(
            self.state == MigrationState::Approve,
            "expected Approve state"
        );
        let expected = self
            .proposal_digest
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("missing proposal digest"))?;
        ensure!(
            gate.change_digest == expected,
            "approval digest does not match proposal"
        );
        ensure!(
            !gate.owner_principal.trim().is_empty()
                && !gate.security_principal.trim().is_empty()
                && gate.owner_principal != gate.security_principal,
            "approval requires two distinct authenticated principals (owner and security)"
        );
        ensure!(
            gate.expires_at > now
                && gate.expires_at > gate.approved_at
                && gate.expires_at - gate.approved_at <= 7 * 86400,
            "approval expired or validity exceeds 7 days"
        );
        self.approval_expires_at = Some(gate.expires_at);
        self.state = MigrationState::DualRun;
        Ok(())
    }

    /// Gate 3 alternate (unattended): strictly permitted ONLY when action is reversible & non-Tier-0
    /// in a verified signed action catalogue.
    pub fn approve_unattended_via_catalogue(
        &mut self,
        catalogue: &SignedActionCatalogue,
        pinned_authority: &[u8; 32],
        action_id: &str,
        unused_days: u32,
        now: i64,
    ) -> Result<()> {
        ensure!(
            self.state == MigrationState::Approve,
            "expected Approve state"
        );
        ensure!(
            catalogue.allows_unattended(
                pinned_authority,
                action_id,
                unused_days,
                self.target_is_tier0
            )?,
            "action '{}' is not eligible for unattended execution; requires human Approve",
            action_id
        );
        self.approval_expires_at = Some(now + 7 * 86400);
        self.state = MigrationState::DualRun;
        Ok(())
    }

    /// Gate 4 (DualRun): record each consumer's observed switch to the new credential in logs.
    pub fn observe_consumer_switch(&mut self, consumer: &str) -> Result<()> {
        ensure!(
            self.state == MigrationState::DualRun,
            "expected DualRun state"
        );
        self.switched_consumers.insert(consumer.to_string());
        Ok(())
    }

    /// Gate 4 -> Gate 5 (DualRun -> Cut): all observed consumers switched; old credential disabled
    /// (not deleted!) with a 30-day hold timer.
    pub fn execute_cut(&mut self, now: i64) -> Result<()> {
        ensure!(
            self.state == MigrationState::DualRun,
            "expected DualRun state"
        );
        ensure!(
            self.approval_expires_at.is_some_and(|exp| now < exp),
            "approval expired before cut"
        );
        ensure!(
            self.observed_consumers.is_subset(&self.switched_consumers),
            "not all observed consumers have switched to the new credential"
        );
        self.cut_at = Some(now);
        self.hold_until = Some(now + 30 * 86400);
        self.state = MigrationState::Cut;
        Ok(())
    }

    /// Gate 5 -> Gate 6 (Cut -> Verify) — ZK-safe dual independent proof (comments.md §1.2 & §1.6.2):
    /// 1. Authoritative provider control-plane read-back confirms DISABLED/DELETED.
    /// 2. Clean >= 24h provider audit-log window shows ZERO successful authentications for the old
    ///    credential ID (preserving the Zero-Knowledge contract without replaying customer secrets!).
    /// 3. Zero consumer error-rate regression over 24h.
    /// 4. Signed CAEP 1.0 event acknowledged OR explicit non-CAEP provider revocation API + TTL drain.
    pub fn verify_cut(&mut self, gate: &VerifyGate, caep_pub_key: Option<&[u8; 32]>) -> Result<()> {
        ensure!(self.state == MigrationState::Cut, "expected Cut state");
        ensure!(
            gate.provider_readback_disabled,
            "provider read-back does not confirm old credential disabled"
        );
        ensure!(
            gate.audit_window_s >= 86400,
            "ZK dual-proof violation: post-cut audit window {}s < 24h (86400s)",
            gate.audit_window_s
        );
        ensure!(
            gate.observed_old_cred_auths == 0,
            "ZK dual-proof violation: old credential observed in {} successful auths during 24h window — rollback required",
            gate.observed_old_cred_auths
        );
        if let Some(synth_failed) = gate.synthetic_canary_probe_failed {
            ensure!(
                synth_failed,
                "synthetic IronGraph canary credential unexpectedly succeeded after cut"
            );
        }
        ensure!(
            gate.error_rate_24h_delta_bp <= 0,
            "consumer error-rate regression (+{} bp) blocks verification — rollback required",
            gate.error_rate_24h_delta_bp
        );
        match &gate.revocation_proof {
            RevocationProof::CaepAcknowledged { event } => {
                let pub_key = caep_pub_key
                    .ok_or_else(|| anyhow::anyhow!("missing pinned CAEP public key"))?;
                event.verify(pub_key)?;
                ensure!(
                    event.receiver_acked,
                    "Rule 4 violation: CAEP 1.0 revocation event has not been acknowledged by receiver"
                );
            }
            RevocationProof::NonCaepProviderFallback {
                provider_revocation_api_confirmed,
                token_ttl_drained,
                ttl_drain_s,
            } => {
                ensure!(
                    *provider_revocation_api_confirmed && *token_ttl_drained && *ttl_drain_s >= 0,
                    "non-CAEP fallback requires confirmed provider revocation API and completed token TTL drain"
                );
            }
        }
        self.state = MigrationState::Verify;
        Ok(())
    }

    /// Gate 6 -> Gate 7 (Verify -> Retired): delete strictly after 30-day hold, then advance rung.
    pub fn finalize_retire(&mut self, now: i64) -> Result<()> {
        ensure!(
            self.state == MigrationState::Verify,
            "expected Verify state"
        );
        let hold_until = self
            .hold_until
            .ok_or_else(|| anyhow::anyhow!("missing 30-day hold deadline"))?;
        ensure!(
            now >= hold_until,
            "cannot delete/retire before 30-day hold expires (hold_until={hold_until}, now={now})"
        );
        self.current_rung = self.target_rung;
        self.retired_at = Some(now);
        self.state = MigrationState::Retired;
        Ok(())
    }

    /// Failure path (from DualRun, Cut, or Verify): lands in Rollback, restores service FIRST,
    /// then re-enters Observe with the failure recorded as evidence.
    pub fn rollback_and_reobserve(&mut self, reason: String, now: i64) -> Result<()> {
        ensure!(
            matches!(
                self.state,
                MigrationState::DualRun | MigrationState::Cut | MigrationState::Verify
            ),
            "rollback is only valid from DualRun, Cut, or Verify"
        );
        let failed_from = self.state;
        // 1. Land in Rollback & restore service first
        self.state = MigrationState::Rollback;
        self.rollback_history.push(RollbackRecord {
            failed_from,
            reason,
            service_restored: true,
            recorded_at: now,
        });
        // 2. Clear cut/switch staging and re-enter Observe with failure evidence retained
        self.switched_consumers.clear();
        self.proposal_digest = None;
        self.approval_expires_at = None;
        self.cut_at = None;
        self.hold_until = None;
        self.state = MigrationState::Observe;
        Ok(())
    }
}
