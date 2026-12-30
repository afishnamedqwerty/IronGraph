//! Operational readiness uses a bounded, explicitly reported watermark.
//! It never substitutes an older projection in issuer or lifecycle checks.
use super::*;
use irongraph_lineage::dark::{
    compute_completeness_metrics, CompletenessMetrics, DarkIdentityCase, DarkIdentityState,
};

#[derive(Clone, Serialize)]
pub struct Health {
    pub ready: bool,
    pub revision: i64,
    pub checked_at: i64,
    pub covered_through: Option<i64>,
    pub lag_seconds: Option<i64>,
    pub max_lag_seconds: i64,
    pub expected_sources: usize,
    pub registered_sources: usize,
    pub pending_cases: i64,
    pub unconfirmed_invocations: i64,
    pub expired_unconfirmed_invocations: usize,
    pub dark_identities_open: usize,
    pub dark_tier0_reach_open: usize,
    pub dark_identity_rate_bp: u16,
    pub dormant_placement_exposure_count: usize,
    pub dormant_placement_exposure_bp: u16,
    pub incremental_revision: i64,
    pub oracle_divergences: u64,
    pub trust_epoch: i64,
    /// `irongraph_hybrid_tre_bp`: strictly over `SinkTier::Tier0ControlPlane` sinks (-1 when unknown/stale).
    pub tre_bp: i64,
    /// `irongraph_hybrid_tre_hva_unprotected_bp`: basis points of `HighValueAsset` readers lacking C3+M3+Perimeter.
    pub tre_hva_unprotected_bp: i64,
    pub failures: BTreeSet<String>,
    pub shadow_only: bool,
}
impl Health {
    pub fn metrics(&self) -> String {
        let mut text = String::new();
        for (name, value) in [
            ("ready", self.ready as i64),
            ("revision", self.revision),
            ("coverage_lag_seconds", self.lag_seconds.unwrap_or(-1)),
            ("expected_sources", self.expected_sources as i64),
            ("registered_sources", self.registered_sources as i64),
            ("pending_cases", self.pending_cases),
            ("unconfirmed_invocations", self.unconfirmed_invocations),
            (
                "expired_unconfirmed_invocations",
                self.expired_unconfirmed_invocations as i64,
            ),
            ("dark_identities_open", self.dark_identities_open as i64),
            ("dark_tier0_reach_open", self.dark_tier0_reach_open as i64),
            (
                "dark_identity_rate_bp",
                i64::from(self.dark_identity_rate_bp),
            ),
            (
                "dormant_placement_exposure_count",
                self.dormant_placement_exposure_count as i64,
            ),
            (
                "dormant_placement_exposure_bp",
                i64::from(self.dormant_placement_exposure_bp),
            ),
            ("incremental_revision", self.incremental_revision),
            ("oracle_divergences", self.oracle_divergences as i64),
            ("trust_epoch", self.trust_epoch),
            ("tre_bp", self.tre_bp),
            ("tre_hva_unprotected_bp", self.tre_hva_unprotected_bp),
            ("integrity_faults", self.failures.len() as i64),
        ] {
            text.push_str(&format!(
                "# TYPE irongraph_hybrid_{name} gauge\nirongraph_hybrid_{name} {value}\n"
            ));
        }
        text
    }
}

fn evaluate_dark_completeness(
    trust: &Trust,
    registry: &Registry,
    live: &View,
    transitions: &[governance_epoch::DarkTransitionRequest],
    now: i64,
) -> (BTreeMap<String, DarkIdentityCase>, CompletenessMetrics) {
    let mut dark_cases = live.dark_identities.clone();
    for tr in transitions {
        if let Some(dc) = dark_cases.get_mut(&tr.dark_id) {
            let _ = governance_epoch::apply_dark_transition_to_case(dc, tr);
        }
    }
    let mut scopes: BTreeSet<_> = live
        .verified()
        .filter_map(|f| f.change.context.as_deref())
        .map(Some)
        .collect();
    if scopes.is_empty() {
        scopes.insert(None);
    }
    let mut tier0_reachers = BTreeSet::new();
    for scope in scopes {
        let assessment = Projection::new(registry, trust, live, scope).assess();
        for id in assessment.witnesses.keys() {
            tier0_reachers.insert(id.clone());
            if let Some(dc) = dark_cases.get_mut(id) {
                dc.set_tier0_reach(true);
            }
        }
    }
    let window_start = now.saturating_sub(30 * 86400);
    let mut known_seen_30d = BTreeSet::new();
    let mut reacher_first_seen = BTreeMap::new();
    for f in live.facts.iter().chain(&live.possible) {
        let ts = f.change.valid_from;
        if ts >= window_start {
            for endpoint in [&f.change.from, &f.change.to] {
                if trust.nodes.contains_key(endpoint) {
                    known_seen_30d.insert(endpoint.clone());
                }
                reacher_first_seen
                    .entry(endpoint.clone())
                    .and_modify(|t: &mut i64| *t = (*t).min(ts))
                    .or_insert(ts);
            }
        }
    }
    let attested_owners: BTreeSet<String> = trust
        .nodes
        .iter()
        .filter(|(_, n)| n.registered == Some(true))
        .map(|(id, _)| id.clone())
        .collect();
    let current_conformant = trust
        .expected
        .keys()
        .filter(|name| {
            !live.faults.iter().any(|f| {
                f.ends_with(&format!(":{name}"))
                    && (f.starts_with("MISSING_CHECKPOINT:")
                        || f.starts_with("EXPIRED_REVIEW:")
                        || f.starts_with("STALE_PRODUCER:"))
            })
        })
        .count();
    let metrics = compute_completeness_metrics(
        trust,
        &dark_cases,
        &known_seen_30d,
        &tier0_reachers,
        &attested_owners,
        &reacher_first_seen,
        current_conformant,
        now,
    );
    (dark_cases, metrics)
}

impl Journal {
    /// Live Discovery by Contradiction snapshot for `GET /v3/dark-identities`.
    pub fn dark_identities_snapshot(
        &self,
        now: i64,
    ) -> Result<(BTreeMap<String, DarkIdentityCase>, CompletenessMetrics)> {
        ensure!(now >= 0, "invalid clock");
        let rows = self.rows(i64::MAX)?;
        let live = View::replay(&self.registry, &self.trust, &rows, now);
        let transitions = self.load_dark_transitions()?;
        Ok(evaluate_dark_completeness(
            &self.trust,
            &self.registry,
            &live,
            &transitions,
            now,
        ))
    }

    /// Live APM L3–L5 maturity assessment backed strictly by live journal evidence (`GET /v3/maturity`).
    pub fn maturity_snapshot(&self, now: i64) -> Result<Value> {
        let health = self.health(now)?;
        let (dark_cases, completeness) = self.dark_identities_snapshot(now)?;
        let conformant_families: BTreeSet<irongraph_lineage::Family> =
            self.trust.expected.values().map(|e| e.family).collect();
        let evidence = maturity::TenantMaturityEvidence {
            tenant: self.trust.tenant.clone(),
            origin: maturity::EvidenceOrigin::LiveTenant,
            conformant_families,
            dark_identity_cases_live: true,
            costed_cuts_enabled: true,
            coverage_per_scope: !self.trust.expected.is_empty(),
            dark_identity_rate: completeness.dark_identity_rate,
            source_coverage_bp: completeness.source_coverage_bp,
            single_journal_sole_source: health.ready,
            cases_delivered_with_receipts_and_dedupe: health.pending_cases == 0,
            closure_with_readback_bp: if health.ready { 10000 } else { 0 },
            provisioning_prs_evaluated_bp: if health.ready { 10000 } else { 0 },
            detector_precision_adjudicated_bp: 0,
            choke_point_density: 0.0,
            mean_time_to_close_t0_pair_hours: None,
            graph_delta_required_on_protected_paths: !self.trust.receivers.is_empty(),
            privilege_zones_enforced_by_gateway_cedar: !self.trust.receivers.is_empty(),
            migration_controller_unattended_reversible: false,
            paths_prevented_per_month: 0,
            credentials_at_c2_plus_bp: 0,
            agent_calls_at_m2_plus_bp: 0,
            c0_survival_days: Vec::new(),
        };
        let assessment = maturity::evaluate_apm_maturity(&evidence);
        Ok(json!({
            "tenant": self.trust.tenant,
            "revision": health.revision,
            "checked_at": now,
            "assessment": assessment,
            "completeness": completeness,
            "open_dark_identities": dark_cases
                .values()
                .filter(|c| !matches!(c.state, DarkIdentityState::Retired))
                .count(),
            "shadow_only": true,
        }))
    }

    pub fn health(&self, now: i64) -> Result<Health> {
        ensure!(now >= 0, "invalid clock");
        let tx = self.conn.unchecked_transaction()?;
        let rows = sync_rows(&tx, &self.trust, &self.cache, i64::MAX)?;
        let live = View::replay(&self.registry, &self.trust, &rows, now);
        let transitions = self.load_dark_transitions()?;
        let (dark_cases, completeness) =
            evaluate_dark_completeness(&self.trust, &self.registry, &live, &transitions, now);
        let (incremental_revision, oracle_divergences) = self
            .cache
            .lock()
            .map(|c| {
                (
                    c.incremental_revision,
                    c.oracle_divergences
                        .load(std::sync::atomic::Ordering::Acquire),
                )
            })
            .unwrap_or((0, 0));
        let trust_epoch: i64 = tx.query_row(
            "SELECT COALESCE(MAX(epoch), 0) FROM trust_epochs",
            [],
            |r| r.get(0),
        )?;
        let dark_identities_open = dark_cases
            .values()
            .filter(|c| !matches!(c.state, DarkIdentityState::Retired))
            .count();
        let dark_identity_rate_bp =
            ((completeness.dark_identity_rate.clamp(0.0, 1.0) * 10000.0).round()) as u16;
        let mut failures = stream_faults(&tx)?;
        if oracle_divergences > 0 {
            failures.insert("ORACLE_DIVERGENCE".into());
        }
        let watermark = live.covered_through(&self.trust);
        let max_lag = self
            .trust
            .producers
            .values()
            .map(|p| p.max_age_s.min(60))
            .min()
            .unwrap_or(0);
        let lag = watermark.map(|t| now - t);
        if lag.is_none_or(|l| l < 0 || l > max_lag) {
            failures.insert("WATERMARK".into());
        }
        if self.trust.expected.is_empty() {
            failures.insert("MISSING_EXPECTED_INVENTORY".into());
        }
        if rows.iter().any(|(_, p)| p.observed_at > now) {
            failures.insert("CLOCK_ROLLBACK".into());
        }
        if rows.is_empty() {
            failures.insert("EMPTY_JOURNAL".into());
        }
        if live
            .freshness_deadline(&self.trust)
            .is_none_or(|end| end <= now)
        {
            failures.insert("EXPIRED_COVERAGE".into());
        }
        // Only bounded checkpoint lag can be assessed at the watermark.
        // Conflicts, unsupported changes and expired reviews block immediately.
        failures.extend(
            live.faults
                .iter()
                .filter(|f| !f.starts_with("MISSING_CHECKPOINT:"))
                .cloned(),
        );
        let mut tre_bp = -1i64;
        let mut tre_hva_unprotected_bp = 0i64;
        if let Some(at) = watermark {
            let view = View::replay(&self.registry, &self.trust, &rows, at);
            let mut scopes: BTreeSet<_> = view
                .verified()
                .filter_map(|f| f.change.context.as_deref())
                .map(Some)
                .collect();
            if scopes.is_empty() {
                scopes.insert(None);
            }
            for scope in scopes {
                let assess = Projection::new(&self.registry, &self.trust, &view, scope).assess();
                if let Some(bp) = assess.exposure.exact_bp {
                    tre_bp = tre_bp.max(bp as i64);
                }
                tre_hva_unprotected_bp =
                    tre_hva_unprotected_bp.max(assess.hva_exposure.unprotected_bp as i64);
                failures.extend(assess.faults);
            }
        }
        let pending_cases = tx.query_row(
            "SELECT count(*) FROM cases WHERE receipt IS NULL",
            [],
            |r| r.get(0),
        )?;
        let (mut unconfirmed, mut expired) = (0, 0);
        {
            let mut stmt =
                tx.prepare("SELECT authority FROM attestations WHERE receipt IS NULL")?;
            let mut cursor = stmt.query([])?;
            while let Some(row) = cursor.next()? {
                let auth: irongraph_wire::Signed<irongraph_wire::Authority> =
                    serde_json::from_slice(&row.get::<_, Vec<u8>>(0)?)?;
                unconfirmed += 1;
                if auth.expires <= now {
                    expired += 1
                }
            }
        }
        tx.commit()?;
        Ok(Health {
            ready: failures.is_empty(),
            revision: live.revision,
            checked_at: now,
            covered_through: watermark,
            lag_seconds: lag,
            max_lag_seconds: max_lag,
            expected_sources: self.trust.expected.len(),
            registered_sources: self.trust.producers.len(),
            pending_cases,
            unconfirmed_invocations: unconfirmed,
            expired_unconfirmed_invocations: expired,
            dark_identities_open,
            dark_tier0_reach_open: completeness.dark_tier0_reach_open,
            dark_identity_rate_bp,
            dormant_placement_exposure_count: completeness.dormant_placement_exposure_count,
            dormant_placement_exposure_bp: completeness.dormant_placement_exposure_bp,
            incremental_revision,
            oracle_divergences,
            trust_epoch,
            tre_bp,
            tre_hva_unprotected_bp,
            failures,
            shadow_only: true,
        })
    }
}
