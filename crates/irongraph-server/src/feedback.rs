use chrono::{DateTime, Utc};
use irongraph_calibrator::RealAdjudicatedSample;
use irongraph_contracts::TriageClass;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Gate 4 Dual-Analyst Adjudication Record published to `analyst.feedback.v1` (§3.6 Gate 4).
/// Requires second-analyst confirmation before entering any calibration or WORLDSIM flywheel queue,
/// eliminating single-analyst poisoning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalystFeedbackRecord {
    pub feedback_id: String,
    pub situation_uid: String,
    pub trigger_key: String,
    pub pooled_log_odds: f64,
    pub adjudicated_class: TriageClass,
    pub model_matched_ground_truth: bool,
    pub is_random_auto_close_audit: bool,
    pub primary_analyst_id: String,
    pub second_analyst_id: Option<String>,
    pub dual_confirmed: bool,
    pub missed_evidence_uids: Vec<String>,
    pub submitted_at: DateTime<Utc>,
    pub confirmed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default)]
pub struct DualAdjudicationFlywheel {
    records: HashMap<String, AnalystFeedbackRecord>,
}

impl DualAdjudicationFlywheel {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn submit_primary(
        &mut self,
        situation_uid: String,
        trigger_key: String,
        pooled_log_odds: f64,
        adjudicated_class: TriageClass,
        model_matched_ground_truth: bool,
        is_random_auto_close_audit: bool,
        primary_analyst_id: String,
        missed_evidence_uids: Vec<String>,
    ) -> AnalystFeedbackRecord {
        let id = format!("fb_{}", Uuid::new_v4().simple());
        let rec = AnalystFeedbackRecord {
            feedback_id: id.clone(),
            situation_uid,
            trigger_key,
            pooled_log_odds,
            adjudicated_class,
            model_matched_ground_truth,
            is_random_auto_close_audit,
            primary_analyst_id,
            second_analyst_id: None,
            dual_confirmed: false,
            missed_evidence_uids,
            submitted_at: Utc::now(),
            confirmed_at: None,
        };
        self.records.insert(id, rec.clone());
        rec
    }

    /// Second-analyst confirmation gate: rejects self-approval by the primary analyst!
    pub fn confirm_secondary(
        &mut self,
        feedback_id: &str,
        second_analyst_id: &str,
    ) -> anyhow::Result<AnalystFeedbackRecord> {
        let rec = self
            .records
            .get_mut(feedback_id)
            .ok_or_else(|| anyhow::anyhow!("feedback '{feedback_id}' not found"))?;
        if rec.primary_analyst_id == second_analyst_id {
            anyhow::bail!(
                "Dual-adjudication violation: second analyst must differ from primary analyst"
            );
        }
        rec.second_analyst_id = Some(second_analyst_id.to_string());
        rec.dual_confirmed = true;
        rec.confirmed_at = Some(Utc::now());
        Ok(rec.clone())
    }

    /// Exports strictly dual-confirmed real-world samples for weekly calibrator refitting (§3.4, §3.6 Gate 4).
    pub fn confirmed_calibration_samples(&self) -> Vec<RealAdjudicatedSample> {
        self.records
            .values()
            .filter(|r| r.dual_confirmed)
            .map(|r| RealAdjudicatedSample {
                trigger_key: r.trigger_key.clone(),
                pooled_log_odds: r.pooled_log_odds,
                verdict_correct: r.model_matched_ground_truth,
            })
            .collect()
    }

    /// Computes live Auto-Close Precision on the unbiased random auto-close audit sample (§1.8 SLO >= 99.5%).
    pub fn random_auto_close_audit_precision(&self) -> Option<f64> {
        let audits: Vec<_> = self
            .records
            .values()
            .filter(|r| r.dual_confirmed && r.is_random_auto_close_audit)
            .collect();
        if audits.is_empty() {
            return None;
        }
        let ok = audits
            .iter()
            .filter(|r| r.model_matched_ground_truth)
            .count();
        Some(ok as f64 / audits.len() as f64)
    }
}
