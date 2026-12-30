use crate::IsotonicCalibrator;
use irongraph_contracts::{
    EnrichedSituationPayload, GraphTrust, HypothesisStatus, ReachabilityStatus, RehydratedVerdict,
    Severity, TriageClass, TriggerType,
};
use irongraph_sglang::OodaTraceDiagnostics;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const REGIME2_MIN_REAL_TPS: usize = 100;
pub const REGIME2_MIN_REAL_NEGS: usize = 500;
pub const ECE_ALERT_THRESHOLD: f64 = 0.04;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CalibrationRegime {
    Regime1HierarchicalBayesian,
    Regime2PerTriggerIsotonic,
}

/// Output delivered to Cedar TCB Context Builder (§3.4, §3.5).
/// Integer basis points (`0..10000`) eliminating floating-point non-determinism in Cedar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationResult {
    /// Conservative lower 10th percentile of posterior predictive probability (0..10000 bp).
    pub calibrator_score_bp: u64,
    /// Width of the 90% credible interval (95th - 5th percentile) in basis points (0..10000 bp).
    pub calibrator_ci_width_bp: u64,
    pub posterior_mean_prob: f64,
    pub raw_pooled_log_odds: f64,
    pub regime: CalibrationRegime,
    pub trigger_key: String,
    pub ece_alert_triggered: bool,
}

/// Adjudicated real-world sample used exclusively for real-distribution calibration (§3.4).
/// Never mixes WORLDSIM synthetic class ratios.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealAdjudicatedSample {
    pub trigger_key: String,
    pub pooled_log_odds: f64,
    /// True if the model's triage decision matched dual-adjudicated ground truth.
    pub verdict_correct: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerClassPosterior {
    pub trigger_key: String,
    pub alpha: f64,
    pub beta: f64,
    pub n_real_tp: usize,
    pub n_real_neg: usize,
    pub isotonic: Option<IsotonicCalibrator>,
}

/// External Hierarchical Bayesian Calibrator (`secgraph-calibrator`, §3.4).
/// Runs sub-5ms CPU inference replacing any self-reported LLM probability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HierarchicalBayesianCalibrator {
    pub artifact_version: String,
    /// Global enterprise prior slope & intercept (mu_alpha, mu_beta)
    pub global_mu_alpha: f64,
    pub global_mu_beta: f64,
    /// Empirical-Bayes shrinkage pseudo-count tau
    pub shrinkage_tau: f64,
    /// Per-trigger class posteriors (graduating to Regime 2 Isotonic when n_TP >= 100 && n_neg >= 500)
    pub per_trigger: HashMap<String, TriggerClassPosterior>,
}

impl Default for HierarchicalBayesianCalibrator {
    fn default() -> Self {
        Self::new("secgraph-bayesian-calibrator-2026.12.10")
    }
}

impl HierarchicalBayesianCalibrator {
    pub fn new(artifact_version: impl Into<String>) -> Self {
        let mut per_trigger = HashMap::new();
        for key in [
            "D1_PATH_CREATION",
            "D2_PATH_TRAVERSAL",
            "D3_PATH_PRECONDITION",
            "D4_INGESTION_INTEGRITY",
            "ROUTINE_LEAF",
        ] {
            per_trigger.insert(
                key.to_string(),
                TriggerClassPosterior {
                    trigger_key: key.to_string(),
                    alpha: 1.05,
                    beta: 0.15,
                    n_real_tp: 42, // Initial shadow-mode prior (Regime 1)
                    n_real_neg: 280,
                    isotonic: None,
                },
            );
        }
        Self {
            artifact_version: artifact_version.into(),
            global_mu_alpha: 1.05,
            global_mu_beta: 0.10,
            shrinkage_tau: 25.0,
            per_trigger,
        }
    }

    /// Extracts pooled GBDT-style regularized additive log-odds score from verdict structure,
    /// OODA trace diagnostics, and authoritative payload priors (§3.4).
    pub fn compute_pooled_log_odds(
        payload: &EnrichedSituationPayload,
        verdict: &RehydratedVerdict,
        diag: &OodaTraceDiagnostics,
    ) -> f64 {
        // Hard penalties for fail-closed fallback or INDETERMINATE
        if diag.fallback_triggered || verdict.triage_class == TriageClass::Indeterminate {
            return -2.5;
        }

        let mut log_odds = 0.0f64;

        // 1. Verdict structure features
        let supported_cnt = verdict
            .hypotheses
            .iter()
            .filter(|h| h.status == HypothesisStatus::Supported)
            .count();
        let refuted_cnt = verdict
            .hypotheses
            .iter()
            .filter(|h| h.status == HypothesisStatus::Refuted)
            .count();
        let evidence_cnt = verdict.decisive_evidence_canonical.len();
        let absent_expected_cnt: usize = verdict
            .hypotheses
            .iter()
            .map(|h| h.absent_expected_evidence.len())
            .sum();

        // Clear hypothesis separation (1 supported, >=1 refuted) boosts calibration
        if supported_cnt == 1 && refuted_cnt >= 1 {
            log_odds += 1.55;
        } else if supported_cnt == 0 || supported_cnt > 1 {
            log_odds -= 1.20;
        }

        log_odds += (evidence_cnt.min(5) as f64) * 0.32;
        log_odds += (absent_expected_cnt.min(3) as f64) * 0.18;

        // 2. Ingestion & graph trust coherence
        let all_fresh = payload.source_freshness.iter().all(|s| s.status == "FRESH");
        let stale = payload.path_context.tier0_reachability.status
            == ReachabilityStatus::UnknownStale
            || !all_fresh
            || !payload.ingestion_health.open_d4_aliases.is_empty();

        if stale {
            if verdict.ingestion_assessment.graph_trust == GraphTrust::Trusted {
                // Severe penalty: model claimed TRUSTED despite stale sources!
                log_odds -= 3.50;
            } else if diag.audit_tool_invoked {
                log_odds += 0.65;
            }
        } else if verdict.ingestion_assessment.graph_trust == GraphTrust::Trusted {
            log_odds += 0.55;
        }

        // 3. Trace diagnostics
        if diag.static_fsm_enforced {
            log_odds += 0.25;
        }
        if diag.tool_calls_made > 0 {
            log_odds += 0.45;
        }
        if diag.reasoning_token_ratio >= 0.15 && diag.reasoning_token_ratio <= 0.88 {
            log_odds += 0.20;
        }

        // 4. Authoritative payload prior alignment
        match verdict.triage_class {
            TriageClass::TruePositive => {
                if payload.path_context.trust_edge_age_hours < 72.0 {
                    log_odds += 0.65;
                }
                if !payload.path_context.traversal_chain.is_empty() {
                    log_odds += 0.70;
                }
                if payload.apm_context.max_z() >= 3.0 {
                    log_odds += 0.45;
                }
                if payload
                    .path_context
                    .change_provenance
                    .speculative_gate_result
                    == "NOT_EVALUATED_CLICKOPS"
                {
                    log_odds += 0.45;
                }
                if matches!(verdict.severity, Severity::Critical | Severity::High) {
                    log_odds += 0.25;
                }
            }
            TriageClass::BenignPositive | TriageClass::FalsePositive => {
                if payload.path_context.tier0_reachability.status == ReachabilityStatus::Unreachable
                    && all_fresh
                    && payload.path_context.trust_edge_age_hours >= 72.0
                    && payload.apm_context.max_z() < 3.0
                {
                    log_odds += 1.40;
                } else {
                    // Attempting benign close on reachable or noisy situation -> penalize
                    log_odds -= 1.60;
                }
            }
            TriageClass::Indeterminate => {}
        }

        log_odds.clamp(-6.0, 6.0)
    }

    /// Scores a completed OODA trace in <5ms CPU time, outputting `calibrator_score_bp` (lower 10th pct)
    /// and `calibrator_ci_width_bp` (90% credible interval width) for Amazon Cedar (§3.4).
    pub fn score(
        &self,
        payload: &EnrichedSituationPayload,
        verdict: &RehydratedVerdict,
        diag: &OodaTraceDiagnostics,
    ) -> CalibrationResult {
        let trigger_key = Self::primary_trigger_key(&payload.trigger_types);
        let raw_s = Self::compute_pooled_log_odds(payload, verdict, diag);
        self.score_log_odds(&trigger_key, raw_s)
    }

    /// Scores a precomputed pooled log-odds value using the fitted Hierarchical Bayesian (Regime 1)
    /// or Per-Trigger Isotonic (Regime 2) posterior for `trigger_key`.
    pub fn score_log_odds(&self, trigger_key: &str, raw_s: f64) -> CalibrationResult {
        let post = self.per_trigger.get(trigger_key);
        let (regime, mean_p, lower_10_p, ci_width_p, ece_alert) = match post {
            Some(p)
                if p.n_real_tp >= REGIME2_MIN_REAL_TPS
                    && p.n_real_neg >= REGIME2_MIN_REAL_NEGS
                    && p.isotonic.is_some() =>
            {
                let iso = p.isotonic.as_ref().unwrap();
                let sig_s = sigmoid(raw_s);
                let mean = iso.predict(sig_s);
                let n_eff = (p.n_real_tp + p.n_real_neg) as f64;
                let se = (mean * (1.0 - mean) / n_eff.max(1.0)).sqrt();
                let lower10 = (mean - 1.2816 * se).clamp(0.0, 1.0);
                let upper95 = (mean + 1.6449 * se).clamp(0.0, 1.0);
                let lower05 = (mean - 1.6449 * se).clamp(0.0, 1.0);
                (
                    CalibrationRegime::Regime2PerTriggerIsotonic,
                    mean,
                    lower10,
                    (upper95 - lower05).clamp(0.0, 1.0),
                    iso.rolling_ece > ECE_ALERT_THRESHOLD,
                )
            }
            _ => {
                let (alpha_k, beta_k, n_k) = match post {
                    Some(p) => {
                        let n = (p.n_real_tp + p.n_real_neg) as f64;
                        let w = n / (n + self.shrinkage_tau);
                        let a = w * p.alpha + (1.0 - w) * self.global_mu_alpha;
                        let b = w * p.beta + (1.0 - w) * self.global_mu_beta;
                        (a, b, n)
                    }
                    None => (self.global_mu_alpha, self.global_mu_beta, 0.0),
                };

                let eta = alpha_k * raw_s + beta_k;
                let mean = sigmoid(eta);

                let effective_n = n_k + self.shrinkage_tau;
                let var_eta = (1.0 + 0.15 * raw_s * raw_s) / effective_n.max(10.0);
                let sd_eta = var_eta.sqrt();

                let lower10 = sigmoid(eta - 1.2816 * sd_eta);
                let lower05 = sigmoid(eta - 1.6449 * sd_eta);
                let upper95 = sigmoid(eta + 1.6449 * sd_eta);
                let ci_width = (upper95 - lower05).clamp(0.0, 1.0);

                (
                    CalibrationRegime::Regime1HierarchicalBayesian,
                    mean,
                    lower10,
                    ci_width,
                    false,
                )
            }
        };

        CalibrationResult {
            calibrator_score_bp: (lower_10_p * 10_000.0).round().clamp(0.0, 10_000.0) as u64,
            calibrator_ci_width_bp: (ci_width_p * 10_000.0).round().clamp(0.0, 10_000.0) as u64,
            posterior_mean_prob: mean_p,
            raw_pooled_log_odds: raw_s,
            regime,
            trigger_key: trigger_key.to_string(),
            ece_alert_triggered: ece_alert,
        }
    }

    /// Weekly / Gate 4 mandatory refit strictly on real dual-adjudicated labels & unbiased auto-close audits (§3.4).
    pub fn refit_on_real_adjudications(&mut self, samples: &[RealAdjudicatedSample]) {
        let mut by_trigger: HashMap<String, Vec<&RealAdjudicatedSample>> = HashMap::new();
        for s in samples {
            by_trigger.entry(s.trigger_key.clone()).or_default().push(s);
        }

        for (key, group) in by_trigger {
            let n_tp = group.iter().filter(|s| s.verdict_correct).count();
            let n_neg = group.len() - n_tp;

            // Regularized gradient descent for Platt parameters (alpha, beta) with L2 shrinkage to global prior
            let mut alpha = self.global_mu_alpha;
            let mut beta = self.global_mu_beta;
            let lr = 0.02;
            let l2 = 0.05;
            for _ in 0..80 {
                let mut g_a = l2 * (alpha - self.global_mu_alpha);
                let mut g_b = l2 * (beta - self.global_mu_beta);
                for s in &group {
                    let p = sigmoid(alpha * s.pooled_log_odds + beta);
                    let y = if s.verdict_correct { 1.0 } else { 0.0 };
                    let diff = p - y;
                    g_a += diff * s.pooled_log_odds / group.len() as f64;
                    g_b += diff / group.len() as f64;
                }
                alpha -= lr * g_a;
                beta -= lr * g_b;
            }

            let isotonic = if n_tp >= REGIME2_MIN_REAL_TPS && n_neg >= REGIME2_MIN_REAL_NEGS {
                let pairs: Vec<(f64, bool)> = group
                    .iter()
                    .map(|s| (sigmoid(s.pooled_log_odds), s.verdict_correct))
                    .collect();
                Some(IsotonicCalibrator::fit_pava(&pairs))
            } else {
                None
            };

            self.per_trigger.insert(
                key.clone(),
                TriggerClassPosterior {
                    trigger_key: key,
                    alpha: alpha.clamp(0.2, 3.0),
                    beta: beta.clamp(-2.0, 2.0),
                    n_real_tp: n_tp,
                    n_real_neg: n_neg,
                    isotonic,
                },
            );
        }
    }

    fn primary_trigger_key(triggers: &[TriggerType]) -> String {
        if triggers.contains(&TriggerType::D2PathTraversal) {
            "D2_PATH_TRAVERSAL".to_string()
        } else if triggers.contains(&TriggerType::D1PathCreation) {
            "D1_PATH_CREATION".to_string()
        } else if triggers.contains(&TriggerType::D4IngestionIntegrity) {
            "D4_INGESTION_INTEGRITY".to_string()
        } else if triggers.contains(&TriggerType::D3PathPrecondition) {
            "D3_PATH_PRECONDITION".to_string()
        } else {
            "ROUTINE_LEAF".to_string()
        }
    }
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

/// v5.1 Revision IV §4.4: Post-Deployment Calibration-Decay Circuit Breaker Report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationDecayReport {
    pub sample_count: usize,
    pub rolling_ece: f64,
    pub brier_score: f64,
    pub js_divergence_base_rate: f64,
    pub max_wilson_ci_width_bp: u64,
    /// True iff any qualification bound breached — caller MUST flip `autonomy_enabled = false`
    /// (`OBSERVE_ONLY_SHADOW`) and emit `P1 CALIBRATOR_DRIFT_DEMOTION`.
    pub demote_to_shadow: bool,
    pub breach_reasons: Vec<String>,
}

impl HierarchicalBayesianCalibrator {
    /// Evaluate rolling 14-day Expected Calibration Error (ECE), Brier score, Wilson CI width, and
    /// Jensen-Shannon base-rate divergence against Tier-1 baseline prior (`baseline_tp_rate`).
    pub fn evaluate_calibration_decay(
        &self,
        samples: &[RealAdjudicatedSample],
        baseline_tp_rate: f64,
    ) -> CalibrationDecayReport {
        if samples.is_empty() {
            return CalibrationDecayReport {
                sample_count: 0,
                rolling_ece: 0.0,
                brier_score: 0.0,
                js_divergence_base_rate: 0.0,
                max_wilson_ci_width_bp: 0,
                demote_to_shadow: false,
                breach_reasons: Vec::new(),
            };
        }
        let mut bins: [(usize, f64, f64); 10] = [(0, 0.0, 0.0); 10];
        let mut brier_sum = 0.0f64;
        let mut max_ci_bp = 0u64;
        let mut live_correct = 0usize;
        for s in samples {
            let res = self.score_log_odds(&s.trigger_key, s.pooled_log_odds);
            let p = res.posterior_mean_prob.clamp(0.0, 1.0);
            let y = if s.verdict_correct { 1.0 } else { 0.0 };
            if s.verdict_correct {
                live_correct += 1;
            }
            brier_sum += (p - y).powi(2);
            max_ci_bp = max_ci_bp.max(res.calibrator_ci_width_bp);
            let idx = ((p * 10.0).floor() as usize).min(9);
            bins[idx].0 += 1;
            bins[idx].1 += p;
            bins[idx].2 += y;
        }
        let n = samples.len() as f64;
        let ece: f64 = bins
            .iter()
            .filter(|(c, _, _)| *c > 0)
            .map(|(c, sp, sy)| ((*c as f64) / n) * ((sp / *c as f64) - (sy / *c as f64)).abs())
            .sum();
        let brier = brier_sum / n;
        let live_rate = (live_correct as f64 / n).clamp(1e-6, 1.0 - 1e-6);
        let base_rate = baseline_tp_rate.clamp(1e-6, 1.0 - 1e-6);
        let m = 0.5 * (live_rate + base_rate);
        let kl = |p: f64, q: f64| p * (p / q).ln() + (1.0 - p) * ((1.0 - p) / (1.0 - q)).ln();
        let js_div = (0.5 * kl(live_rate, m) + 0.5 * kl(base_rate, m)).max(0.0);

        let mut breach_reasons = Vec::new();
        if ece > ECE_ALERT_THRESHOLD {
            breach_reasons.push(format!("ECE_BREACH:{ece:.4}>{ECE_ALERT_THRESHOLD:.4}"));
        }
        if brier > 0.15 {
            breach_reasons.push(format!("BRIER_BREACH:{brier:.4}>0.1500"));
        }
        if js_div > 0.10 {
            breach_reasons.push(format!("JS_BASE_RATE_DRIFT:{js_div:.4}>0.1000"));
        }
        if max_ci_bp > 2000 {
            breach_reasons.push(format!("WILSON_CI_WIDE:{max_ci_bp}bp>2000bp"));
        }
        CalibrationDecayReport {
            sample_count: samples.len(),
            rolling_ece: ece,
            brier_score: brier,
            js_divergence_base_rate: js_div,
            max_wilson_ci_width_bp: max_ci_bp,
            demote_to_shadow: !breach_reasons.is_empty(),
            breach_reasons,
        }
    }
}
