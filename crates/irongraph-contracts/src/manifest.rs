use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Gate0Error {
    #[error("Breaking semantic contract mismatch on '{field}': training={training}, production={production}")]
    SemanticMajorMismatch {
        field: String,
        training: String,
        production: String,
    },
    #[error("Invalid semver string '{0}'")]
    InvalidSemver(String),
    #[error("Behavioral equivalence CI report missing for implementation digest update")]
    MissingEquivalenceReport,
    #[error("IO/Parse error: {0}")]
    Io(#[from] anyhow::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticContracts {
    pub ocsf_schema: String,
    pub esr: String,
    pub collector_models: String,
    pub freshness_registry: String,
    pub awf_registry: String,
    pub tier0_registry: String,
    pub payload_schema: String,
    pub tool_api: String,
    pub prompt: String,
    pub verdict_schema: String,
    pub cedar_bundle: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImplementationDigests {
    pub vector_normalizer: String,
    pub flink_detectors_d1_d5: String,
    pub enricher_alias_service: String,
    pub cedar_tcb_context_builder: String,
    pub behavioral_equivalence_ci_report: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContractManifest {
    pub manifest_type: String,
    pub manifest_version: String,
    pub model_artifact: String,
    pub summarizer_artifact: String,
    pub calibrator_artifact: String,
    pub semantic_contracts: SemanticContracts,
    pub implementation_digests: ImplementationDigests,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Gate0Decision {
    /// Identical semantic contracts & digests -> immediate ship.
    ExactMatch,
    /// Same semantic contracts, updated container/implementation digests -> requires 5,000-world behavioral equivalence report.
    ImplementationPatchFastPath {
        changed_components: Vec<String>,
        equivalence_report: String,
    },
    /// Minor semantic contract bump -> requires Gate 1 offline evaluation re-run before promotion.
    RequiresGate1Rerun { minor_bumps: Vec<String> },
}

fn parse_semver(v: &str) -> Result<(u32, u32, u32), Gate0Error> {
    let parts: Vec<&str> = v.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(Gate0Error::InvalidSemver(v.to_string()));
    }
    let maj = parts[0]
        .parse::<u32>()
        .map_err(|_| Gate0Error::InvalidSemver(v.to_string()))?;
    let min = parts[1]
        .parse::<u32>()
        .map_err(|_| Gate0Error::InvalidSemver(v.to_string()))?;
    let pat = parts[2]
        .parse::<u32>()
        .map_err(|_| Gate0Error::InvalidSemver(v.to_string()))?;
    Ok((maj, min, pat))
}

impl ContractManifest {
    pub fn load_yaml(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let manifest: Self = serde_yaml::from_str(&raw)?;
        anyhow::ensure!(
            crate::is_known_ocsf_version(&manifest.semantic_contracts.ocsf_schema),
            "unknown OCSF schema version '{}' (pinned {})",
            manifest.semantic_contracts.ocsf_schema,
            crate::PINNED_OCSF_VERSION
        );
        Ok(manifest)
    }

    /// Gate 0 Admission Controller check comparing the model's training manifest against the production deployment manifest.
    /// - Any major bump on a semantic contract HARD BLOCKS deployment (requires WORLDSIM regen + retrain).
    /// - Minor bumps require Gate 1 offline re-run.
    /// - Implementation digest changes (routine OS/CVE patches) take the v2.1 fast-path requiring a signed 5,000-world Behavioral Equivalence CI report.
    pub fn verify_gate0_compatibility(
        training: &ContractManifest,
        production: &ContractManifest,
    ) -> Result<Gate0Decision, Gate0Error> {
        if !crate::is_known_ocsf_version(&training.semantic_contracts.ocsf_schema) {
            return Err(Gate0Error::InvalidSemver(format!(
                "unknown OCSF version '{}'",
                training.semantic_contracts.ocsf_schema
            )));
        }
        if !crate::is_known_ocsf_version(&production.semantic_contracts.ocsf_schema) {
            return Err(Gate0Error::InvalidSemver(format!(
                "unknown OCSF version '{}'",
                production.semantic_contracts.ocsf_schema
            )));
        }
        let pairs: [(&str, &str, &str); 11] = [
            (
                "ocsf_schema",
                &training.semantic_contracts.ocsf_schema,
                &production.semantic_contracts.ocsf_schema,
            ),
            (
                "esr",
                &training.semantic_contracts.esr,
                &production.semantic_contracts.esr,
            ),
            (
                "collector_models",
                &training.semantic_contracts.collector_models,
                &production.semantic_contracts.collector_models,
            ),
            (
                "freshness_registry",
                &training.semantic_contracts.freshness_registry,
                &production.semantic_contracts.freshness_registry,
            ),
            (
                "awf_registry",
                &training.semantic_contracts.awf_registry,
                &production.semantic_contracts.awf_registry,
            ),
            (
                "tier0_registry",
                &training.semantic_contracts.tier0_registry,
                &production.semantic_contracts.tier0_registry,
            ),
            (
                "payload_schema",
                &training.semantic_contracts.payload_schema,
                &production.semantic_contracts.payload_schema,
            ),
            (
                "tool_api",
                &training.semantic_contracts.tool_api,
                &production.semantic_contracts.tool_api,
            ),
            (
                "prompt",
                &training.semantic_contracts.prompt,
                &production.semantic_contracts.prompt,
            ),
            (
                "verdict_schema",
                &training.semantic_contracts.verdict_schema,
                &production.semantic_contracts.verdict_schema,
            ),
            (
                "cedar_bundle",
                &training.semantic_contracts.cedar_bundle,
                &production.semantic_contracts.cedar_bundle,
            ),
        ];

        let mut minor_bumps = Vec::new();
        for (field, t_ver, p_ver) in pairs {
            let (t_maj, t_min, t_pat) = parse_semver(t_ver)?;
            let (p_maj, p_min, p_pat) = parse_semver(p_ver)?;
            if t_maj != p_maj {
                return Err(Gate0Error::SemanticMajorMismatch {
                    field: field.to_string(),
                    training: t_ver.to_string(),
                    production: p_ver.to_string(),
                });
            }
            if t_min != p_min || t_pat != p_pat {
                minor_bumps.push(format!("{field}: {t_ver} -> {p_ver}"));
            }
        }

        if !minor_bumps.is_empty() {
            return Ok(Gate0Decision::RequiresGate1Rerun { minor_bumps });
        }

        let mut changed_components = Vec::new();
        let digest_pairs = [
            (
                "vector_normalizer",
                &training.implementation_digests.vector_normalizer,
                &production.implementation_digests.vector_normalizer,
            ),
            (
                "flink_detectors_d1_d5",
                &training.implementation_digests.flink_detectors_d1_d5,
                &production.implementation_digests.flink_detectors_d1_d5,
            ),
            (
                "enricher_alias_service",
                &training.implementation_digests.enricher_alias_service,
                &production.implementation_digests.enricher_alias_service,
            ),
            (
                "cedar_tcb_context_builder",
                &training.implementation_digests.cedar_tcb_context_builder,
                &production.implementation_digests.cedar_tcb_context_builder,
            ),
        ];
        for (name, t_dig, p_dig) in digest_pairs {
            if t_dig != p_dig {
                changed_components.push(name.to_string());
            }
        }

        if changed_components.is_empty() {
            Ok(Gate0Decision::ExactMatch)
        } else {
            if production
                .implementation_digests
                .behavioral_equivalence_ci_report
                .trim()
                .is_empty()
            {
                return Err(Gate0Error::MissingEquivalenceReport);
            }
            Ok(Gate0Decision::ImplementationPatchFastPath {
                changed_components,
                equivalence_report: production
                    .implementation_digests
                    .behavioral_equivalence_ci_report
                    .clone(),
            })
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehavioralEquivalenceReport {
    pub report_id: String,
    pub world_count: usize,
    pub matched_worlds: usize,
    pub diverged_worlds: usize,
    pub payload_parity_pct: f64,
    pub reachability_parity_pct: f64,
    pub detector_parity_pct: f64,
    pub passed: bool,
    pub digest_sha256: String,
    pub component_digests: HashMap<String, String>,
}
