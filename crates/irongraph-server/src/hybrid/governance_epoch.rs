//! Dynamic Enterprise Governance Over the Single Signed SQLite Journal:
//! 1. Dual-admin-signed `TRUST_EPOCH` pages (rotate producer keys, register SPIRE/TPM runtimes,
//!    onboard AWS accounts, and promote dark identities WITHOUT offline journal replay!).
//! 2. Durable Dark Identity lifecycle transitions persisted across restarts (`dark_transitions`).
//! 3. Live v3 two-person feedback adjudication, SQLite-persisted `HierarchicalBayesianCalibrator`
//!    refit, and durable 5-minute action velocity counters (retiring the v2/v3 server split).
//! 4. Live closed-loop WFQ frontier scheduler helper (`wfq_poll_interval_s`) driving `listen`.
use super::*;
use crate::access::AuthenticatedPrincipal;
use irongraph_calibrator::{HierarchicalBayesianCalibrator, RealAdjudicatedSample};
use irongraph_lineage::{
    schedule_discovery_budget, ConnectorAssurance, Credential, DarkIdentityCase, ExpectedSource,
    Mediation, Node, OperatorOverride, Producer, ProducerFrontier, ReceiverKeys,
};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};

/// Dual-admin-signed dynamic trust evolution appended directly to SQLite `trust_epochs`.
/// Genesis `binding` remains pinned while day-2 node registrations, dark-identity promotions,
/// new accounts, and collector key rotations execute live with zero offline journal replay.
/// v5.1 Revision IV §4.4: Tiered `TRUST_EPOCH` Authorization Lanes.
/// - `ClassA`: Governance / Policy / `Tier0ControlPlane` / Approver or Producer rotation -> STRICT dual-admin Ed25519 quorum.
/// - `ClassB`: Automated Workload / Device Enrollment (non-Tier-0 Runtime/Host nodes ONLY) -> backed by verified SPIRE/MDM hardware attestation key.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustEpochClass {
    #[default]
    ClassA,
    ClassB,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustEpochUpdate {
    pub tenant: String,
    pub epoch: i64,
    pub issued_at: i64,
    pub reason: String,
    #[serde(default)]
    pub class: TrustEpochClass,
    #[serde(default)]
    pub upsert_nodes: BTreeMap<String, Node>,
    #[serde(default)]
    pub upsert_producers: BTreeMap<String, Producer>,
    #[serde(default)]
    pub upsert_expected: BTreeMap<String, ExpectedSource>,
    #[serde(default)]
    pub upsert_receivers: BTreeMap<String, ReceiverKeys>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTrustEpoch {
    pub update: TrustEpochUpdate,
    /// Class A: >= 2 distinct Ed25519 keys from `trust.review.approvers`.
    /// Class B: >= 1 verified automated workload/MDM attestation key (`trust.review.workload`), strictly non-Tier-0 nodes only.
    pub approvals: Vec<([u8; 32], Vec<u8>)>,
}

impl SignedTrustEpoch {
    pub fn sign_dual(
        update: TrustEpochUpdate,
        approver_a: &Ed25519KeyPair,
        approver_b: &Ed25519KeyPair,
    ) -> Result<Self> {
        let msg = serde_json::to_vec(&("irongraph.trust_epoch.v1", &update))?;
        let key_a: [u8; 32] = approver_a
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Ed25519 key"))?;
        let key_b: [u8; 32] = approver_b
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Ed25519 key"))?;
        ensure!(
            key_a != key_b,
            "trust epoch requires two distinct approvers"
        );
        Ok(Self {
            update,
            approvals: vec![
                (key_a, approver_a.sign(&msg).as_ref().to_vec()),
                (key_b, approver_b.sign(&msg).as_ref().to_vec()),
            ],
        })
    }

    /// Sign a Class B automated SPIRE/MDM workload enrollment epoch (strictly non-Tier-0 nodes only).
    pub fn sign_class_b_automated(
        mut update: TrustEpochUpdate,
        attestation_ca_key: &Ed25519KeyPair,
    ) -> Result<Self> {
        update.class = TrustEpochClass::ClassB;
        let msg = serde_json::to_vec(&("irongraph.trust_epoch.v1", &update))?;
        let key_bytes: [u8; 32] = attestation_ca_key
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid Ed25519 key"))?;
        Ok(Self {
            update,
            approvals: vec![(key_bytes, attestation_ca_key.sign(&msg).as_ref().to_vec())],
        })
    }

    pub fn verify(&self, trust: &Trust) -> Result<()> {
        ensure!(
            self.update.tenant == trust.tenant
                && self.update.epoch > 0
                && !self.update.reason.trim().is_empty(),
            "invalid trust epoch metadata"
        );
        let review = trust
            .review
            .as_ref()
            .context("trust.review.approvers required for dynamic trust epochs")?;
        let msg = serde_json::to_vec(&("irongraph.trust_epoch.v1", &self.update))?;
        match self.update.class {
            TrustEpochClass::ClassA => {
                let mut valid_keys = BTreeSet::new();
                for (k, sig) in &self.approvals {
                    if review.approvers.contains(k)
                        && UnparsedPublicKey::new(&ED25519, k)
                            .verify(&msg, sig)
                            .is_ok()
                    {
                        valid_keys.insert(*k);
                    }
                }
                ensure!(
                    valid_keys.len() >= 2,
                    "Class A trust epoch requires >= 2 distinct verified approvers"
                );
            }
            TrustEpochClass::ClassB => {
                // Class B strictly forbids Tier-0/HVA sink mutations, producer/expected/receiver changes!
                ensure!(
                    self.update.upsert_producers.is_empty()
                        && self.update.upsert_expected.is_empty()
                        && self.update.upsert_receivers.is_empty()
                        && !self.update.upsert_nodes.is_empty()
                        && self
                            .update
                            .upsert_nodes
                            .values()
                            .all(|n| !n.is_protected_sink() && matches!(n.credential, Some(Credential::C2 | Credential::C3))),
                    "Class B automated enrollment strictly limited to non-sink C2/C3 workloads/devices"
                );
                let attested = self.approvals.iter().any(|(k, sig)| {
                    *k == review.workload
                        && UnparsedPublicKey::new(&ED25519, k)
                            .verify(&msg, sig)
                            .is_ok()
                });
                ensure!(
                    attested,
                    "Class B trust epoch requires verified SPIRE/MDM hardware attestation root signature"
                );
            }
        }
        Ok(())
    }
}

fn merge_trust_epoch(trust: &mut Trust, update: &TrustEpochUpdate) {
    for (k, v) in &update.upsert_nodes {
        trust.nodes.insert(k.clone(), v.clone());
    }
    for (k, v) in &update.upsert_producers {
        trust.producers.insert(k.clone(), v.clone());
    }
    for (k, v) in &update.upsert_expected {
        trust.expected.insert(k.clone(), v.clone());
    }
    for (k, v) in &update.upsert_receivers {
        trust.receivers.insert(k.clone(), v.clone());
    }
}

/// Durable dark-identity lifecycle transition stored in SQLite `dark_transitions`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DarkTransitionAction {
    Correlate {
        provider_object: String,
    },
    Attribute {
        actor: String,
        confidence_bp: u16,
        #[serde(default = "default_min_conf")]
        min_confidence_bp: u16,
    },
    Classify {
        credential: Credential,
        mediation: Mediation,
    },
    Override {
        credential: Option<Credential>,
        mediation: Option<Mediation>,
        approver: String,
        expires_at: i64,
        reason: String,
    },
    Govern {
        owner: String,
        review_interval_days: u16,
        migration_target: Credential,
    },
    AcceptException {
        approver_a: String,
        approver_b: String,
        expires_at: i64,
    },
    Retire {
        provider_read_evidence: String,
    },
}

fn default_min_conf() -> u16 {
    8000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DarkTransitionRequest {
    pub dark_id: String,
    pub at: i64,
    #[serde(flatten)]
    pub transition: DarkTransitionAction,
}

pub(super) fn apply_dark_transition_to_case(
    case: &mut DarkIdentityCase,
    req: &DarkTransitionRequest,
) -> Result<()> {
    match &req.transition {
        DarkTransitionAction::Correlate { provider_object } => {
            case.correlate(provider_object.clone(), req.at)
        }
        DarkTransitionAction::Attribute {
            actor,
            confidence_bp,
            min_confidence_bp,
        } => case.attribute(actor.clone(), *confidence_bp, *min_confidence_bp, req.at),
        DarkTransitionAction::Classify {
            credential,
            mediation,
        } => case.classify_from_evidence(*credential, *mediation),
        DarkTransitionAction::Override {
            credential,
            mediation,
            approver,
            expires_at,
            reason,
        } => case.apply_override(
            OperatorOverride {
                credential: *credential,
                mediation: *mediation,
                approver: approver.clone(),
                expires_at: *expires_at,
                reason: reason.clone(),
            },
            req.at,
        ),
        DarkTransitionAction::Govern {
            owner,
            review_interval_days,
            migration_target,
        } => case.govern(owner.clone(), *review_interval_days, *migration_target),
        DarkTransitionAction::AcceptException {
            approver_a,
            approver_b,
            expires_at,
        } => case.accept_exception(approver_a.clone(), approver_b.clone(), req.at, *expires_at),
        DarkTransitionAction::Retire {
            provider_read_evidence,
        } => case.retire(provider_read_evidence.clone()),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V3FeedbackSubmitRequest {
    pub case_id: String,
    pub trigger_key: String,
    pub pooled_log_odds: f64,
    pub verdict_correct: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct V3FeedbackConfirmRequest {
    pub feedback_id: String,
}

impl Journal {
    /// Replay persisted dual-admin-signed `TRUST_EPOCH` rows on top of genesis `self.trust`.
    pub(super) fn replay_trust_epochs(&mut self) -> Result<()> {
        let mut stmt = self
            .conn
            .prepare("SELECT epoch, envelope FROM trust_epochs ORDER BY epoch")?;
        let mut cursor = stmt.query([])?;
        let mut last = 0i64;
        while let Some(row) = cursor.next()? {
            let epoch: i64 = row.get(0)?;
            let raw: Vec<u8> = row.get(1)?;
            let signed: SignedTrustEpoch = serde_json::from_slice(&raw)?;
            ensure!(
                epoch == signed.update.epoch && epoch > last,
                "invalid stored trust epoch order"
            );
            signed.verify(&self.trust)?;
            let mut candidate = self.trust.clone();
            merge_trust_epoch(&mut candidate, &signed.update);
            candidate.validate(&self.registry)?;
            self.trust = candidate;
            last = epoch;
        }
        Ok(())
    }

    /// Apply a dual-admin-signed `TRUST_EPOCH` live without offline journal replay.
    pub fn apply_trust_epoch(&mut self, signed: SignedTrustEpoch) -> Result<i64> {
        signed.verify(&self.trust)?;
        let mut candidate = self.trust.clone();
        merge_trust_epoch(&mut candidate, &signed.update);
        candidate.validate(&self.registry)?;

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev: i64 = tx.query_row(
            "SELECT COALESCE(MAX(epoch), 0) FROM trust_epochs",
            [],
            |r| r.get(0),
        )?;
        ensure!(
            signed.update.epoch > prev,
            "trust epoch {} must exceed current epoch {}",
            signed.update.epoch,
            prev
        );
        let encoded = serde_json::to_vec(&signed)?;
        tx.execute(
            "INSERT INTO trust_epochs(epoch, recorded_at, envelope) VALUES(?,?,?)",
            params![signed.update.epoch, signed.update.issued_at, encoded],
        )?;
        tx.commit()?;
        self.trust = candidate;
        // Refresh incremental graph engine sink set in case new Tier-0 or AI_IP_CROWN_JEWEL sinks were registered
        if let Ok(mut cache) = self.cache.lock() {
            let sinks: BTreeSet<String> = self
                .trust
                .nodes
                .iter()
                .filter(|(_, n)| n.is_protected_sink())
                .map(|(id, _)| id.clone())
                .collect();
            cache.reset_incremental(sinks);
        }
        Ok(signed.update.epoch)
    }

    pub fn current_trust_epoch(&self) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(MAX(epoch), 0) FROM trust_epochs",
            [],
            |r| r.get(0),
        )?)
    }

    /// Validate and durably persist a dark-identity lifecycle transition.
    pub fn record_dark_transition(
        &mut self,
        req: DarkTransitionRequest,
    ) -> Result<DarkIdentityCase> {
        ensure!(!req.dark_id.trim().is_empty(), "missing dark_id");
        let (mut cases, _) = self.dark_identities_snapshot(req.at)?;
        let case = cases
            .get_mut(&req.dark_id)
            .context("unknown dark identity")?;
        apply_dark_transition_to_case(case, &req)?;
        let updated = case.clone();
        let encoded = serde_json::to_vec(&req)?;
        self.conn.execute(
            "INSERT INTO dark_transitions(dark_id, recorded_at, payload) VALUES(?,?,?)",
            params![req.dark_id, req.at, encoded],
        )?;
        Ok(updated)
    }

    pub(super) fn load_dark_transitions(&self) -> Result<Vec<DarkTransitionRequest>> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload FROM dark_transitions ORDER BY id")?;
        let mut cursor = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(row) = cursor.next()? {
            let raw: Vec<u8> = row.get(0)?;
            out.push(serde_json::from_slice(&raw)?);
        }
        Ok(out)
    }

    /// Submit a real-world triage adjudication label (Step 1 of authenticated two-person rule).
    pub fn submit_v3_feedback(
        &mut self,
        req: &V3FeedbackSubmitRequest,
        submitter: &AuthenticatedPrincipal,
        now: i64,
    ) -> Result<String> {
        ensure!(
            !req.case_id.trim().is_empty()
                && !req.trigger_key.trim().is_empty()
                && req.pooled_log_odds.is_finite()
                && (-10.0..=10.0).contains(&req.pooled_log_odds),
            "invalid v3 feedback submission"
        );
        let id = digest(&(
            "irongraph.v3.feedback",
            &self.trust.tenant,
            &req.case_id,
            &submitter.principal_id,
            now,
        ));
        self.conn.execute(
            "INSERT INTO v3_feedback(id, case_id, trigger_key, pooled_log_odds, verdict_correct, submitter_principal, submitter_group, submitted_at)
             VALUES(?,?,?,?,?,?,?,?)",
            params![
                id,
                req.case_id,
                req.trigger_key,
                req.pooled_log_odds,
                req.verdict_correct as i64,
                submitter.principal_id,
                submitter.group,
                now
            ],
        )?;
        Ok(id)
    }

    /// Confirm a submitted adjudication label (Step 2: strictly enforces distinct authenticated
    /// transport principal AND distinct role group!).
    pub fn confirm_v3_feedback(
        &mut self,
        feedback_id: &str,
        confirmer: &AuthenticatedPrincipal,
        now: i64,
    ) -> Result<()> {
        let (sub_principal, sub_group, already_confirmed): (String, String, Option<i64>) =
            self.conn.query_row(
                "SELECT submitter_principal, submitter_group, confirmed_at FROM v3_feedback WHERE id=?",
                [feedback_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
        ensure!(already_confirmed.is_none(), "feedback already confirmed");
        ensure!(
            sub_principal != confirmer.principal_id && sub_group != confirmer.group,
            "two-person rule violation: confirmer must have a distinct authenticated principal AND distinct role group"
        );
        self.conn.execute(
            "UPDATE v3_feedback SET confirmer_principal=?, confirmer_group=?, confirmed_at=? WHERE id=?",
            params![confirmer.principal_id, confirmer.group, now, feedback_id],
        )?;
        Ok(())
    }

    /// Load persisted `HierarchicalBayesianCalibrator` (or default Regime 1 prior).
    pub fn load_v3_calibrator(&self) -> Result<HierarchicalBayesianCalibrator> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT state FROM v3_calibrator_state WHERE slot=1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(bytes) => Ok(serde_json::from_slice(&bytes)?),
            None => Ok(HierarchicalBayesianCalibrator::default()),
        }
    }

    /// Refit the live SQLite `HierarchicalBayesianCalibrator` strictly on dual-confirmed real samples.
    pub fn refit_v3_calibrator(&mut self, now: i64) -> Result<Value> {
        let mut stmt = self.conn.prepare(
            "SELECT trigger_key, pooled_log_odds, verdict_correct FROM v3_feedback WHERE confirmed_at IS NOT NULL",
        )?;
        let samples: Vec<RealAdjudicatedSample> = stmt
            .query_map([], |r| {
                Ok(RealAdjudicatedSample {
                    trigger_key: r.get(0)?,
                    pooled_log_odds: r.get(1)?,
                    verdict_correct: r.get::<_, i64>(2)? != 0,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        ensure!(
            !samples.is_empty(),
            "no dual-confirmed adjudications available for calibrator refit"
        );
        let mut cal = self.load_v3_calibrator()?;
        cal.refit_on_real_adjudications(&samples);
        let encoded = serde_json::to_vec(&cal)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO v3_calibrator_state(slot, updated_at, state) VALUES(1,?,?)",
            params![now, encoded],
        )?;
        Ok(json!({
            "refitted": true,
            "confirmed_samples": samples.len(),
            "artifact_version": cal.artifact_version,
            "updated_at": now,
        }))
    }

    /// Record a Cedar-evaluated action execution event for durable 5-minute velocity accounting.
    pub fn record_v3_action_velocity(
        &mut self,
        partition: &str,
        action: &str,
        now: i64,
    ) -> Result<()> {
        ensure!(
            !partition.trim().is_empty() && !action.trim().is_empty(),
            "invalid velocity record"
        );
        self.conn.execute(
            "INSERT INTO v3_action_velocity(partition, action, recorded_at) VALUES(?,?,?)",
            params![partition, action, now],
        )?;
        Ok(())
    }

    /// Return `(partition_actions_5m, global_actions_5m)` from durable SQLite velocity log.
    pub fn count_v3_velocity_5m(&self, partition: &str, now: i64) -> Result<(i64, i64)> {
        let cutoff = now.saturating_sub(300);
        let part: i64 = self.conn.query_row(
            "SELECT count(*) FROM v3_action_velocity WHERE partition=? AND recorded_at>=?",
            params![partition, cutoff],
            |r| r.get(0),
        )?;
        let global: i64 = self.conn.query_row(
            "SELECT count(*) FROM v3_action_velocity WHERE recorded_at>=?",
            params![cutoff],
            |r| r.get(0),
        )?;
        Ok((part, global))
    }

    /// v5.1 Revision IV §4.1: Durable 15-minute per-principal CAEP cooldown check
    /// (prevents holiday-travel revocation loops from burning velocity budgets).
    pub fn is_caep_cooldown_active_15m(&self, principal: &str, now: i64) -> Result<bool> {
        let cutoff = now.saturating_sub(900);
        let cnt: i64 = self.conn.query_row(
            "SELECT count(*) FROM v3_action_velocity WHERE partition=? AND action='EmitCaepSessionRevoked' AND recorded_at>=?",
            params![principal, cutoff],
            |r| r.get(0),
        )?;
        Ok(cnt > 0)
    }

    /// v5.1 Revision IV §4.3: Priority-reserved velocity quota check isolating `p1_tier0_hva_reserve_5m`
    /// from `standard_sandbox_budget_5m` so low-privilege bursts cannot exhaust P1 containment ceilings.
    pub fn check_tier_reserved_velocity(
        &self,
        is_p1_tier0_or_hva: bool,
        p1_reserve_5m: i64,
        standard_budget_5m: i64,
        now: i64,
    ) -> Result<bool> {
        let cutoff = now.saturating_sub(300);
        let bucket = if is_p1_tier0_or_hva {
            "p1_tier0_hva"
        } else {
            "standard_sandbox"
        };
        let used: i64 = self.conn.query_row(
            "SELECT count(*) FROM v3_action_velocity WHERE partition=? AND recorded_at>=?",
            params![bucket, cutoff],
            |r| r.get(0),
        )?;
        Ok(used
            < if is_p1_tier0_or_hva {
                p1_reserve_5m
            } else {
                standard_budget_5m
            })
    }

    /// Compute starvation-proof WFQ discovery poll interval (seconds) for `producer` using live
    /// Tier-0 proximity & dark-identity clustering (`schedule_discovery_budget`).
    pub fn wfq_poll_interval_s(&self, producer: &str, now: i64) -> Result<u64> {
        let (dark_cases, _) = self.dark_identities_snapshot(now)?;
        let rows = self.rows(i64::MAX)?;
        let live = View::replay(&self.registry, &self.trust, &rows, now);
        let assessment = Projection::new(&self.registry, &self.trust, &live, None).assess();
        let mut frontiers = Vec::new();
        for (name, exp) in &self.trust.expected {
            let dark_cnt = dark_cases.values().filter(|c| c.producer == *name).count();
            let dark_t0 = dark_cases
                .values()
                .filter(|c| c.producer == *name && c.tier0_reach)
                .count();
            let min_hops = exp
                .required
                .values()
                .flatten()
                .filter_map(|subj| assessment.witnesses.get(subj))
                .flat_map(|w| w.values().map(|p| p.edges.len()))
                .min();
            let has_fault = live.faults.iter().any(|f| f.ends_with(&format!(":{name}")));
            frontiers.push(ProducerFrontier {
                producer: name.clone(),
                family: exp.family,
                assurance: if has_fault {
                    ConnectorAssurance::Advisory
                } else {
                    ConnectorAssurance::Authoritative
                },
                min_hops_to_tier0: min_hops,
                dark_identity_count: dark_cnt,
                dark_tier0_count: dark_t0,
                base_poll_interval_s: self
                    .trust
                    .producers
                    .get(name)
                    .map(|p| (p.max_age_s / 4).clamp(5, 300) as u64)
                    .unwrap_or(30),
            });
        }
        let schedule = schedule_discovery_budget(&frontiers, 100);
        Ok(schedule
            .into_iter()
            .find(|s| s.producer == producer)
            .map(|s| s.poll_interval_s.clamp(5, s.max_poll_ceiling_s))
            .unwrap_or(15))
    }
}
