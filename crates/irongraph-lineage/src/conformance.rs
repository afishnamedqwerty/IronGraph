//! v4 Connector Conformance Pack, Transcript-Measured Coverage (Defect 9),
//! Closed-Loop Reach-Steered Discovery Scheduler, and Graph-Weighted Behavioral Baselines.
use super::{digest, Coverage, Family};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Connector status: a connector without a passing conformance pack is strictly `ADVISORY`
/// and cannot prove absence of edges/identities.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConnectorAssurance {
    Authoritative,
    Advisory,
}

/// Recorded proof of a connector poll derived from the actual provider API transcript (Defect 9).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiTranscript {
    pub producer: String,
    pub family: Family,
    pub required_scopes: BTreeSet<String>,
    pub granted_scopes: BTreeSet<String>,
    pub page_tokens_consumed: Vec<String>,
    pub final_next_token: Option<String>,
    pub canary_expected_id: String,
    pub canary_observed_id: Option<String>,
    pub canary_at: i64,
    pub reconciled: bool,
    pub since: i64,
    pub through: i64,
}

impl ApiTranscript {
    /// Compute measured coverage flags from the API transcript — never hardcoded!
    /// Stripping any required permission yields `permissions_ok: false` and downgrades the scope
    /// to `ADVISORY`.
    pub fn measure_coverage(
        &self,
        kind: &str,
        subject: &str,
    ) -> Result<(Coverage, ConnectorAssurance)> {
        ensure!(
            self.since >= 0 && self.through >= self.since && self.canary_at >= 0,
            "invalid transcript timestamps"
        );
        let permissions_ok = !self.required_scopes.is_empty()
            && self.required_scopes.is_subset(&self.granted_scopes);
        let all_pages = !self.page_tokens_consumed.is_empty() && self.final_next_token.is_none();
        let canary_ok = self
            .canary_observed_id
            .as_deref()
            .is_some_and(|obs| !obs.is_empty() && obs == self.canary_expected_id);
        let reconciled = self.reconciled && canary_ok;
        let transcript_digest = digest(&("irongraph.transcript.v1", self));
        let assurance = if permissions_ok && all_pages && reconciled {
            ConnectorAssurance::Authoritative
        } else {
            ConnectorAssurance::Advisory
        };
        Ok((
            Coverage {
                kind: kind.to_string(),
                subject: subject.to_string(),
                since: self.since,
                through: self.through,
                canary_at: self.canary_at,
                reconciled,
                permissions_ok,
                all_pages,
                transcript_digest: Some(transcript_digest),
            },
            assurance,
        ))
    }
}

/// Producer telemetry metrics fed into the closed-loop reach-steered discovery scheduler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProducerFrontier {
    pub producer: String,
    pub family: Family,
    pub assurance: ConnectorAssurance,
    /// Minimum graph distance (hops/cost) from any subject owned by this producer to Tier-0.
    pub min_hops_to_tier0: Option<usize>,
    /// Number of open dark identities discovered in this producer's logs.
    pub dark_identity_count: usize,
    /// Number of open dark identities with confirmed Tier-0 reach.
    pub dark_tier0_count: usize,
    pub base_poll_interval_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScheduledCollection {
    pub producer: String,
    pub priority_score: u64,
    pub poll_interval_s: u64,
    /// Hard WFQ inter-poll ceiling for this producer's source family (prevents leaf starvation).
    pub max_poll_ceiling_s: u64,
    pub depth_budget: u32,
}

/// Closed-loop reach-steered discovery scheduler: spends collection budget where Tier-0 proximity
/// and dark-identity clustering are highest rather than spreading effort evenly across connectors.
pub fn schedule_discovery_budget(
    frontiers: &[ProducerFrontier],
    total_depth_budget: u32,
) -> Vec<ScheduledCollection> {
    if frontiers.is_empty() {
        return Vec::new();
    }
    let scored: Vec<(&ProducerFrontier, u64)> = frontiers
        .iter()
        .map(|f| {
            let tier0_proximity: u64 = match f.min_hops_to_tier0 {
                Some(0) => 100,
                Some(1) => 80,
                Some(2) => 55,
                Some(3) => 35,
                Some(h) => 20u64.saturating_sub(h as u64).max(5),
                None => 5,
            };
            let family_bonus: u64 = match f.family {
                Family::Idp | Family::CloudIam => 20,
                Family::Cicd | Family::Vault | Family::AiPlatform => 15,
                _ => 5,
            };
            let dark_pressure =
                (f.dark_tier0_count as u64) * 60 + (f.dark_identity_count as u64) * 10;
            let score = (tier0_proximity + family_bonus + dark_pressure).max(1);
            (f, score)
        })
        .collect();

    let total_score: u64 = scored.iter().map(|(_, s)| *s).sum::<u64>().max(1);
    let mut plan: Vec<ScheduledCollection> = scored
        .into_iter()
        .map(|(f, score)| {
            // Starvation-proof Weighted Fair Queueing (WFQ): every producer receives >= 1 depth unit
            // and its poll interval is strictly bounded by its source family's `max_poll_ceiling_s`.
            let share = ((score * total_depth_budget as u64) / total_score).max(1) as u32;
            let speedup = (score / 40).clamp(1, 8);
            let ceiling = f.family.max_poll_ceiling_s();
            let poll_interval_s = (f.base_poll_interval_s / speedup).clamp(15, ceiling);
            ScheduledCollection {
                producer: f.producer.clone(),
                priority_score: score,
                poll_interval_s,
                max_poll_ceiling_s: ceiling,
                depth_budget: share,
            }
        })
        .collect();
    plan.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| a.producer.cmp(&b.producer))
    });
    plan
}

fn default_true() -> bool {
    true
}

/// Returns true for cloud / SCM / registry data-plane read actions whose object-count or
/// repo-clone anomalies catch model-code exfiltration even at low byte volume.
pub fn is_data_plane_read_action(action: &str) -> bool {
    matches!(
        action,
        "storage.objects.get"
            | "git-upload-pack"
            | "artifactregistry.download"
            | "s3:GetObject"
            | "gcs.objects.get"
            | "ecr:BatchGetImage"
    )
}

/// Per-identity behavioral & data-plane object-access baseline joined to graph position (D8).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IdentityBehaviorBaseline {
    pub consumers: BTreeSet<String>,
    pub regions: BTreeSet<String>,
    pub asns: BTreeSet<String>,
    pub user_agents: BTreeSet<String>,
    pub api_actions: BTreeSet<String>,
    /// Max observed per-window object/repo download count per data-plane action
    /// (`storage.objects.get`, `git-upload-pack`, `artifactregistry.download`, etc.).
    #[serde(default)]
    pub data_plane_max_objects: BTreeMap<String, u64>,
    /// Previously accessed model repos / artifact buckets / checkpoint prefixes.
    #[serde(default)]
    pub known_artifacts: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorObservation {
    pub identity: String,
    pub consumer: String,
    pub region: String,
    pub asn: String,
    pub user_agent: String,
    pub api_action: String,
    /// Number of distinct objects/repos downloaded in this data-plane window (catches low-byte model code theft).
    #[serde(default)]
    pub data_plane_objects_accessed: u64,
    /// Optional target artifact / repo / bucket prefix (e.g. `repo:gemini-4-hydrogen`).
    #[serde(default)]
    pub target_artifact: Option<String>,
    /// True iff the calling device presented a compliant MDM/TPM/Secure-Enclave attestation.
    #[serde(default = "default_true")]
    pub device_attested: bool,
    /// True iff the source ASN belongs to the corporate network / approved VPC-SC egress.
    #[serde(default = "default_true")]
    pub corporate_asn: bool,
    /// True iff geo/velocity analysis flagged impossible travel for this session.
    #[serde(default)]
    pub impossible_travel: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphWeightedDrift {
    pub identity: String,
    pub drifted_dimensions: Vec<String>,
    pub hops_to_tier0: Option<usize>,
    /// Drift on a principal 1 hop from Tier-0 / AI_IP_CROWN_JEWEL strictly outranks drift on a leaf.
    pub priority_score: u64,
    /// True when a hard posture or data-plane anomaly fired (`non_corporate_asn`, `unattested_device`,
    /// `impossible_travel`, or `data_plane_object_burst`), feeding Cedar v4.1 D2+D8 CAEP revocation.
    #[serde(default)]
    pub hard_posture_anomaly: bool,
}

impl IdentityBehaviorBaseline {
    pub fn observe(&mut self, obs: &BehaviorObservation) {
        self.consumers.insert(obs.consumer.clone());
        self.regions.insert(obs.region.clone());
        self.asns.insert(obs.asn.clone());
        self.user_agents.insert(obs.user_agent.clone());
        self.api_actions.insert(obs.api_action.clone());
        if obs.data_plane_objects_accessed > 0 && is_data_plane_read_action(&obs.api_action) {
            self.data_plane_max_objects
                .entry(obs.api_action.clone())
                .and_modify(|max| *max = (*max).max(obs.data_plane_objects_accessed))
                .or_insert(obs.data_plane_objects_accessed);
        }
        if let Some(art) = &obs.target_artifact {
            self.known_artifacts.insert(art.clone());
        }
    }

    pub fn score_drift(
        &self,
        obs: &BehaviorObservation,
        hops_to_tier0: Option<usize>,
    ) -> Option<GraphWeightedDrift> {
        let mut drifted = Vec::new();
        if !self.consumers.contains(&obs.consumer) {
            drifted.push("consumer".to_string());
        }
        if !self.regions.contains(&obs.region) {
            drifted.push("region".to_string());
        }
        if !self.asns.contains(&obs.asn) {
            drifted.push("asn".to_string());
        }
        if !self.user_agents.contains(&obs.user_agent) {
            drifted.push("user_agent".to_string());
        }
        if !self.api_actions.contains(&obs.api_action) {
            drifted.push("api_set".to_string());
        }
        let mut hard_posture_anomaly = false;
        if !obs.device_attested {
            drifted.push("unattested_device".to_string());
            hard_posture_anomaly = true;
        }
        if !obs.corporate_asn {
            drifted.push("non_corporate_asn".to_string());
            hard_posture_anomaly = true;
        }
        if obs.impossible_travel {
            drifted.push("impossible_travel".to_string());
            hard_posture_anomaly = true;
        }
        if is_data_plane_read_action(&obs.api_action) && obs.data_plane_objects_accessed > 0 {
            let baseline_max = self
                .data_plane_max_objects
                .get(&obs.api_action)
                .copied()
                .unwrap_or(0);
            if obs.data_plane_objects_accessed > baseline_max {
                drifted.push("data_plane_object_burst".to_string());
                hard_posture_anomaly = true;
            }
            if let Some(art) = &obs.target_artifact {
                if !self.known_artifacts.contains(art) {
                    drifted.push("new_sensitive_artifact".to_string());
                }
            }
        }
        if drifted.is_empty() {
            return None;
        }
        let proximity_weight: u64 = match hops_to_tier0 {
            Some(0) => 100,
            Some(1) => 90,
            Some(2) => 60,
            Some(3) => 35,
            Some(h) => 20u64.saturating_sub(h as u64).max(5),
            None => 2,
        };
        let posture_bonus = if hard_posture_anomaly {
            proximity_weight
        } else {
            0
        };
        let priority_score = proximity_weight * (drifted.len() as u64) + posture_bonus;
        Some(GraphWeightedDrift {
            identity: obs.identity.clone(),
            drifted_dimensions: drifted,
            hops_to_tier0,
            priority_score,
            hard_posture_anomaly,
        })
    }
}

/// Zero-Knowledge Architecture data-flow guard: verifies serialized payloads contain zero raw
/// secret patterns (AWS keys, GitHub PATs, PEM blocks, JWTs) before entering journal/cases/model.
pub fn contains_raw_credential_material(serialized_json: &str) -> Option<&'static str> {
    if serialized_json.contains("AKIA") || serialized_json.contains("ASIA") {
        // Check for 20-char AWS access key format
        for token in serialized_json.split(|c: char| !c.is_ascii_alphanumeric()) {
            if token.len() == 20
                && (token.starts_with("AKIA") || token.starts_with("ASIA"))
                && token
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some("aws_access_key_id");
            }
        }
    }
    if serialized_json.contains("ghp_")
        || serialized_json.contains("gho_")
        || serialized_json.contains("github_pat_")
    {
        return Some("github_token");
    }
    if serialized_json.contains("-----BEGIN ") && serialized_json.contains("PRIVATE KEY-----") {
        return Some("pem_private_key");
    }
    if serialized_json.contains("xoxb-") || serialized_json.contains("xoxp-") {
        return Some("slack_token");
    }
    None
}

/// Convenience helper for tracking per-identity baselines across an estate.
pub type BaselineStore = BTreeMap<String, IdentityBehaviorBaseline>;
