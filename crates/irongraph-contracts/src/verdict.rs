use crate::{AliasError, PositionalAliasMap};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerdictValidationError {
    #[error("JSON schema violation: {0}")]
    SchemaViolation(String),
    #[error("Positional alias bounds violation: {0}")]
    AliasBounds(#[from] AliasError),
    #[error("Hypothesis contract violated: at least 2 competing hypotheses required")]
    InsufficientHypotheses,
    #[error("Situation UID mismatch: expected {expected}, got {got}")]
    SituationUidMismatch { expected: String, got: String },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TriageClass {
    TruePositive,
    BenignPositive,
    FalsePositive,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HypothesisStatus {
    Supported,
    Refuted,
    Inconclusive,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GraphTrust {
    Trusted,
    Degraded,
    Untrusted,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hypothesis {
    pub id: String,
    pub statement: String,
    pub supporting: Vec<String>,
    pub refuting: Vec<String>,
    #[serde(default)]
    pub absent_expected_evidence: Vec<String>,
    pub status: HypothesisStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestionAssessment {
    pub graph_trust: GraphTrust,
    pub suspected_faults: Vec<String>,
    pub affected_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathAssessment {
    pub path_change_authorized: String, // YES | NO | UNKNOWN | NOT_APPLICABLE
    pub remediation_candidates_ranked: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation_rationale_code: Option<String>,
}

/// Grammar-Locked Verdict Contract v2.1.0 (§1.6, §3.1).
/// Note: Intentionally contains ZERO self-reported confidence or probability field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasedVerdict {
    pub verdict_schema_version: String,
    pub situation_uid: String,
    pub triage_class: TriageClass,
    pub severity: Severity,
    pub hypotheses: Vec<Hypothesis>,
    pub decisive_evidence: Vec<String>,
    pub ingestion_assessment: IngestionAssessment,
    pub path_assessment: PathAssessment,
    pub proposed_action_ladder: Vec<String>,
    pub open_questions: Vec<String>,
}

/// Re-hydrated canonical forensic audit record stored on `soar.proposals.v1` (§1.6).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RehydratedVerdict {
    pub verdict_schema_version: String,
    pub situation_uid: String,
    pub triage_class: TriageClass,
    pub severity: Severity,
    pub hypotheses: Vec<Hypothesis>,
    pub decisive_evidence_canonical: Vec<String>,
    pub ingestion_assessment: IngestionAssessment,
    pub path_assessment: PathAssessment,
    pub proposed_action_ladder: Vec<String>,
    pub open_questions: Vec<String>,
    /// Analyst narrative only; never relied upon for formal audit or Cedar context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_narrative: Option<String>,
}

impl AliasedVerdict {
    /// Parses and validates raw JSON against the static XGrammar schema BEFORE deserializing into Rust
    /// (ensuring `additionalProperties: false` catches forbidden fields like self-reported `confidence`),
    /// verifies unique hypothesis IDs, and performs deterministic positional alias bounds checking + re-hydration (§3.1).
    pub fn parse_validate_and_rehydrate(
        raw_json: &str,
        expected_situation_uid: &str,
        schema: &serde_json::Value,
        alias_map: &PositionalAliasMap,
        reasoning_narrative: Option<String>,
    ) -> Result<RehydratedVerdict, VerdictValidationError> {
        let raw_val: serde_json::Value = serde_json::from_str(raw_json)
            .map_err(|e| VerdictValidationError::SchemaViolation(e.to_string()))?;
        let validator = jsonschema::validator_for(schema)
            .map_err(|e| VerdictValidationError::SchemaViolation(e.to_string()))?;
        if let Err(errors) = validator.validate(&raw_val) {
            let msg = errors.map(|e| e.to_string()).collect::<Vec<_>>().join("; ");
            return Err(VerdictValidationError::SchemaViolation(msg));
        }
        let parsed: Self = serde_json::from_value(raw_val)
            .map_err(|e| VerdictValidationError::SchemaViolation(e.to_string()))?;
        parsed.validate_and_rehydrate(
            expected_situation_uid,
            schema,
            alias_map,
            reasoning_narrative,
        )
    }

    /// Validates the verdict against the static JSON schema and performs strict deterministic
    /// post-decode positional alias bounds checking + re-hydration (§3.1).
    pub fn validate_and_rehydrate(
        &self,
        expected_situation_uid: &str,
        schema: &serde_json::Value,
        alias_map: &PositionalAliasMap,
        reasoning_narrative: Option<String>,
    ) -> Result<RehydratedVerdict, VerdictValidationError> {
        let val = serde_json::to_value(self)
            .map_err(|e| VerdictValidationError::SchemaViolation(e.to_string()))?;
        let validator = jsonschema::validator_for(schema)
            .map_err(|e| VerdictValidationError::SchemaViolation(e.to_string()))?;
        if let Err(errors) = validator.validate(&val) {
            let msg = errors.map(|e| e.to_string()).collect::<Vec<_>>().join("; ");
            return Err(VerdictValidationError::SchemaViolation(msg));
        }

        if self.situation_uid != expected_situation_uid {
            return Err(VerdictValidationError::SituationUidMismatch {
                expected: expected_situation_uid.to_string(),
                got: self.situation_uid.clone(),
            });
        }
        if self.hypotheses.len() < 2 {
            return Err(VerdictValidationError::InsufficientHypotheses);
        }
        let mut seen_h = std::collections::HashSet::new();
        for h in &self.hypotheses {
            if !seen_h.insert(h.id.as_str()) {
                return Err(VerdictValidationError::SchemaViolation(format!(
                    "Duplicate hypothesis id '{}'",
                    h.id
                )));
            }
        }

        let mut rehydrated_hypotheses = Vec::with_capacity(self.hypotheses.len());
        for h in &self.hypotheses {
            let mut sup = Vec::with_capacity(h.supporting.len());
            for a in &h.supporting {
                sup.push(alias_map.resolve(a)?.to_string());
            }
            let mut refut = Vec::with_capacity(h.refuting.len());
            for a in &h.refuting {
                refut.push(alias_map.resolve(a)?.to_string());
            }
            rehydrated_hypotheses.push(Hypothesis {
                id: h.id.clone(),
                statement: h.statement.clone(),
                supporting: sup,
                refuting: refut,
                absent_expected_evidence: h.absent_expected_evidence.clone(),
                status: h.status,
            });
        }

        let mut decisive_canonical = Vec::with_capacity(self.decisive_evidence.len());
        for a in &self.decisive_evidence {
            decisive_canonical.push(alias_map.resolve(a)?.to_string());
        }

        let mut ranked_canonical =
            Vec::with_capacity(self.path_assessment.remediation_candidates_ranked.len());
        for a in &self.path_assessment.remediation_candidates_ranked {
            ranked_canonical.push(alias_map.resolve(a)?.to_string());
        }

        Ok(RehydratedVerdict {
            verdict_schema_version: self.verdict_schema_version.clone(),
            situation_uid: self.situation_uid.clone(),
            triage_class: self.triage_class,
            severity: self.severity,
            hypotheses: rehydrated_hypotheses,
            decisive_evidence_canonical: decisive_canonical,
            ingestion_assessment: self.ingestion_assessment.clone(),
            path_assessment: PathAssessment {
                path_change_authorized: self.path_assessment.path_change_authorized.clone(),
                remediation_candidates_ranked: ranked_canonical,
                remediation_rationale_code: self.path_assessment.remediation_rationale_code.clone(),
            },
            proposed_action_ladder: self.proposed_action_ladder.clone(),
            open_questions: self.open_questions.clone(),
            reasoning_narrative,
        })
    }
}
