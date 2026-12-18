//! Operational readiness uses a bounded, explicitly reported watermark.
//! It never substitutes an older projection in issuer or lifecycle checks.
use super::*;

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
            ("integrity_faults", self.failures.len() as i64),
        ] {
            text.push_str(&format!(
                "# TYPE irongraph_hybrid_{name} gauge\nirongraph_hybrid_{name} {value}\n"
            ));
        }
        text
    }
}
impl Journal {
    pub fn health(&self, now: i64) -> Result<Health> {
        ensure!(now >= 0, "invalid clock");
        let tx = self.conn.unchecked_transaction()?;
        let rows = sync_rows(&tx, &self.trust, &self.cache, i64::MAX)?;
        let live = View::replay(&self.registry, &self.trust, &rows, now);
        let mut failures = stream_faults(&tx)?;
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
                failures.extend(
                    Projection::new(&self.registry, &self.trust, &view, scope)
                        .assess()
                        .faults,
                );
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
            failures,
            shadow_only: true,
        })
    }
}
