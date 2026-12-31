//! Evidence assessment only. Cohort qualification cannot switch a runtime mode.
use super::*;
use irongraph_wire::{Message, PubKey, Signed};
use serde::Deserialize;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cohort {
    pub action: String,
    pub risk_tier: String,
    pub producers: BTreeSet<String>,
    pub mapping: String,
    pub threshold_bp: u16,
    pub start: i64,
    pub end: i64,
    pub stable: bool,
    pub unresolved_critical_misses: u32,
    pub trials: Vec<Trial>,
}
impl Message for Cohort {
    const DOMAIN: &'static str = "irongraph.adjudication.v1";
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trial {
    pub incident_family: String,
    pub time: i64,
    pub score_bp: u16,
    pub error: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    pub adjudications: [(PubKey, Signed<Cohort>); 2],
}

// Invert the binomial CDF for a one-sided 95% upper confidence bound.
// Log-sum-exp avoids underflow for large cohorts.
fn upper(n: usize, k: usize) -> f64 {
    if k >= n {
        return 1.0;
    }
    if k == 0 {
        return 1.0 - 0.05f64.powf(1.0 / n as f64);
    }
    let (mut lo, mut hi) = (0.0_f64, 1.0_f64);
    for _ in 0..52 {
        let p = (lo + hi) / 2.;
        let q = (-p).ln_1p();
        let mut term = (n as f64) * q;
        let mut total = term;
        for i in 1..=k {
            term += ((n - i + 1) as f64 / i as f64).ln() + p.ln() - q;
            total = term.max(total) + (-(term - total).abs()).exp().ln_1p();
        }
        if total > 0.05f64.ln() {
            lo = p
        } else {
            hi = p
        }
    }
    hi
}

impl Journal {
    pub fn evaluate_cohort(&self, e: &Evaluation, now: i64) -> Result<Value> {
        let keys = self.trust.review.as_ref().context("review disabled")?;
        let [(a, left), (b, right)] = &e.adjudications;
        ensure!(
            a != b && digest(&left.body) == digest(&right.body),
            "independent agreement required"
        );
        for (key, msg) in &e.adjudications {
            ensure!(
                keys.approvers.contains(key) && msg.issued >= msg.body.end,
                "untrusted review"
            );
            msg.verify(&self.trust.tenant, "irongraph", now, 86400, key)?;
        }
        let c = &left.body;
        ensure!(
            c.start >= 0
                && c.end > c.start
                && c.end <= now
                && !c.risk_tier.trim().is_empty()
                && !c.producers.is_empty()
                && !c.action.trim().is_empty()
                && c.mapping == self.registry.digest
                && (1..=10000).contains(&c.threshold_bp)
                && c.trials.len() <= 100000,
            "invalid cohort"
        );
        let mut qualified =
            c.end - c.start >= 30 * 86400 && c.stable && c.unresolved_critical_misses == 0;
        for source in &c.producers {
            let scope = self
                .trust
                .expected
                .get(source)
                .context("missing verification")?;
            qualified &= scope.verified_since <= c.start && scope.review_expires > now;
        }
        let mut families = BTreeSet::new();
        let mut errors = 0;
        for trial in &c.trials {
            ensure!(
                trial.time >= c.start && trial.time < c.end && trial.score_bp <= 10000,
                "invalid trial"
            );
            if trial.score_bp < c.threshold_bp {
                continue;
            }
            ensure!(
                !trial.incident_family.trim().is_empty() && families.insert(&trial.incident_family),
                "duplicate trial family"
            );
            errors += usize::from(trial.error)
        }
        let n = families.len();
        let limit = upper(n, errors);
        let rows = self.rows(i64::MAX)?;
        let view = View::replay(&self.registry, &self.trust, &rows, now);
        let mut contexts: BTreeSet<_> = view
            .verified()
            .filter_map(|f| f.change.context.as_deref())
            .map(Some)
            .collect();
        if contexts.is_empty() {
            contexts.insert(None);
        }
        qualified &= contexts.into_iter().all(|ctx| {
            Projection::new(&self.registry, &self.trust, &view, ctx)
                .assess()
                .faults
                .is_empty()
        }) && n >= 300
            && limit <= 0.01
            && view.faults.is_empty()
            && stream_faults(&self.conn)?.is_empty();
        Ok(
            json!({"action":c.action,"collectors":c.producers,"risk_tier":c.risk_tier,"n":n,
            "errors":errors,"upper_95":limit,"evidence_passed":qualified,"autonomy_enabled":false}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_sample_bound() {
        assert!(upper(300, 0) < 0.01);
        assert!(upper(300, 1) > 0.01);
        assert!(upper(500, 1) < 0.01);
        assert_eq!(upper(0, 0), 1.0);
        assert!((upper(2, 1) - 0.95f64.sqrt()).abs() < 1e-10);
    }
}
