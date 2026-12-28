use chrono::{DateTime, Utc};
use dashmap::DashMap;
use irongraph_contracts::{
    AwfRegistry, OcsfClassUid, OcsfEvent, OcsfMetadata, OcsfMetadataExtensions,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum NormalizationError {
    #[error("Unsupported OCSF schema version '{0}', expected '1.10.0'")]
    UnsupportedVersion(String),
    #[error("Unsupported OCSF class_uid '{0}'")]
    UnsupportedClassUid(u32),
    #[error("Missing mandatory field '{0}'")]
    MissingField(&'static str),
    #[error("AI/MCP source '{0}' missing mandatory ai_operation profile")]
    MissingAiOperationProfile(String),
    #[error("Raw payload failed JSON parsing: {0}")]
    InvalidJson(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawVendorEvent {
    pub source: String,
    pub source_account_id: String,
    pub received_at: DateTime<Utc>,
    pub raw_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlqRecord {
    pub dlq_id: String,
    pub source: String,
    pub raw_sha256: String,
    pub error_reason: String,
    pub failed_at: DateTime<Utc>,
    pub raw_payload: serde_json::Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourcePipelineStats {
    pub source: String,
    pub total_events: u64,
    pub dlq_events: u64,
    pub null_field_events: u64,
    pub max_observed_lag_s: u64,
    pub last_event_received_at: Option<DateTime<Utc>>,
}

impl SourcePipelineStats {
    pub fn dlq_rate(&self) -> f64 {
        if self.total_events == 0 {
            0.0
        } else {
            self.dlq_events as f64 / self.total_events as f64
        }
    }

    pub fn null_rate(&self) -> f64 {
        if self.total_events == 0 {
            0.0
        } else {
            self.null_field_events as f64 / self.total_events as f64
        }
    }
}

/// Canonical OCSF v1.10.0 Telemetry Plane Normalizer & Schema Validator (§1.2).
/// Zero silent drops: every violation routes to `ocsf.dlq.v1` and updates `pipeline.health.v1` stats.
pub struct OcsfNormalizer {
    pinned_version: String,
    awf: AwfRegistry,
    stats: DashMap<String, SourcePipelineStats>,
    dlq: DashMap<String, Vec<DlqRecord>>,
}

impl OcsfNormalizer {
    pub fn new(pinned_version: impl Into<String>, awf: AwfRegistry) -> Self {
        Self {
            pinned_version: pinned_version.into(),
            awf,
            stats: DashMap::new(),
            dlq: DashMap::new(),
        }
    }

    pub fn sha256_json(val: &serde_json::Value) -> String {
        let bytes = serde_json::to_vec(val).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        hex::encode(hasher.finalize())
    }

    /// Validates an already-structured OCSF v1.10.0 event envelope and isolates AWF fields.
    pub fn validate_event(&self, mut event: OcsfEvent) -> Result<OcsfEvent, Box<DlqRecord>> {
        let source = event.metadata.source.clone();
        let mut stat = self
            .stats
            .entry(source.clone())
            .or_insert_with(|| SourcePipelineStats {
                source: source.clone(),
                ..Default::default()
            });
        stat.total_events += 1;
        stat.last_event_received_at = Some(event.metadata.extensions.source_received_at);

        let err: Option<NormalizationError> = if event.metadata.version != self.pinned_version {
            Some(NormalizationError::UnsupportedVersion(
                event.metadata.version.clone(),
            ))
        } else if OcsfClassUid::from_u32(event.class_uid).is_none() {
            Some(NormalizationError::UnsupportedClassUid(event.class_uid))
        } else if event.metadata.extensions.raw_sha256.trim().is_empty() {
            Some(NormalizationError::MissingField(
                "metadata.extensions.raw_sha256",
            ))
        } else if event.actor_native_id.trim().is_empty() {
            Some(NormalizationError::MissingField("actor_native_id"))
        } else if (source == "mcp_gateway" || source == "llm_gateway")
            && event.ai_operation.is_none()
        {
            Some(NormalizationError::MissingAiOperationProfile(
                source.clone(),
            ))
        } else {
            None
        };

        if let Some(e) = err {
            stat.dlq_events += 1;
            let raw_val = serde_json::to_value(&event).unwrap_or(serde_json::Value::Null);
            let rec = DlqRecord {
                dlq_id: format!("dlq_{}", Uuid::new_v4().simple()),
                source: source.clone(),
                raw_sha256: if event.metadata.extensions.raw_sha256.is_empty() {
                    Self::sha256_json(&raw_val)
                } else {
                    event.metadata.extensions.raw_sha256.clone()
                },
                error_reason: e.to_string(),
                failed_at: Utc::now(),
                raw_payload: raw_val,
            };
            self.dlq.entry(source).or_default().push(rec.clone());
            return Err(Box::new(rec));
        }

        // Enforce AWF Registry hygiene: move any forbidden join keys out of crypto_join_keys into untrusted_fields.
        let forbidden: Vec<String> = event
            .crypto_join_keys
            .keys()
            .filter(|k| self.awf.is_forbidden_join_key(k))
            .cloned()
            .collect();
        for k in forbidden {
            if let Some(v) = event.crypto_join_keys.remove(&k) {
                event.untrusted_fields.insert(k, v);
            }
        }

        // Track null/missing target rate & lag
        if event.target_native_id.is_none() {
            stat.null_field_events += 1;
        }
        let lag = event.source_lag_seconds() as u64;
        if lag > stat.max_observed_lag_s {
            stat.max_observed_lag_s = lag;
        }

        // Ensure ai_operation profile tag is recorded if ai_operation present
        if event.ai_operation.is_some()
            && !event.metadata.profiles.iter().any(|p| p == "ai_operation")
        {
            event.metadata.profiles.push("ai_operation".to_string());
        }

        Ok(event)
    }

    /// Normalizes a raw vendor JSON envelope into strict OCSF v1.10.0, routing failures to DLQ.
    pub fn normalize_raw(&self, raw: RawVendorEvent) -> Result<OcsfEvent, Box<DlqRecord>> {
        let raw_sha = Self::sha256_json(&raw.raw_json);
        let obj = match raw.raw_json.as_object() {
            Some(o) => o,
            None => {
                return self.push_raw_dlq(
                    &raw.source,
                    &raw_sha,
                    "raw payload is not a JSON object",
                    raw.raw_json,
                );
            }
        };

        let class_uid = obj
            .get("class_uid")
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .unwrap_or(6003);
        let activity_name = obj
            .get("activity_name")
            .or_else(|| obj.get("action"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let actor_native_id = obj
            .get("actor_native_id")
            .or_else(|| obj.get("actor_id"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let actor_kind = obj
            .get("actor_kind")
            .and_then(|v| v.as_str())
            .unwrap_or("IDPUser")
            .to_string();

        if activity_name.is_empty() || actor_native_id.is_empty() {
            return self.push_raw_dlq(
                &raw.source,
                &raw_sha,
                "missing mandatory activity_name or actor_native_id",
                raw.raw_json,
            );
        }

        let source_event_time = obj
            .get("event_time")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(raw.received_at);

        let uid = obj
            .get("uid")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("evt_{}", &raw_sha[..16]));

        let mut untrusted_fields = HashMap::new();
        let mut unmapped = HashMap::new();
        let known_keys = [
            "class_uid",
            "activity_name",
            "action",
            "actor_native_id",
            "actor_id",
            "actor_kind",
            "target_native_id",
            "target_kind",
            "event_time",
            "uid",
            "is_mutating",
            "crypto_join_keys",
            "untrusted_fields",
            "lineage",
            "ai_operation",
        ];

        for (k, v) in obj {
            if self.awf.is_untrusted_field(k) {
                if let Some(s) = v.as_str() {
                    untrusted_fields.insert(k.clone(), s.to_string());
                }
            } else if !known_keys.contains(&k.as_str()) {
                unmapped.insert(k.clone(), v.clone());
            }
        }

        if let Some(uf) = obj.get("untrusted_fields").and_then(|v| v.as_object()) {
            for (k, v) in uf {
                if let Some(s) = v.as_str() {
                    untrusted_fields.insert(k.clone(), s.to_string());
                }
            }
        }

        let crypto_join_keys: HashMap<String, String> = obj
            .get("crypto_join_keys")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let lineage: irongraph_contracts::CryptographicLineage = obj
            .get("lineage")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let ai_operation = obj
            .get("ai_operation")
            .and_then(|v| serde_json::from_value(v.clone()).ok());

        let event = OcsfEvent {
            class_uid,
            activity_name,
            time: source_event_time,
            metadata: OcsfMetadata {
                version: self.pinned_version.clone(),
                uid,
                source: raw.source.clone(),
                source_account_id: if raw.source_account_id.trim().is_empty() {
                    None
                } else {
                    Some(raw.source_account_id.clone())
                },
                profiles: if ai_operation.is_some() {
                    vec!["ai_operation".to_string()]
                } else {
                    vec![]
                },
                extensions: OcsfMetadataExtensions {
                    raw_sha256: raw_sha,
                    source_event_time,
                    source_received_at: raw.received_at,
                },
            },
            actor_native_id,
            actor_kind,
            canonical_actor_uuid: None,
            target_native_id: obj
                .get("target_native_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            target_canonical_id: None,
            target_kind: obj
                .get("target_kind")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            crypto_join_keys,
            untrusted_fields,
            lineage,
            ai_operation,
            unmapped,
            is_mutating: obj
                .get("is_mutating")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            unmanaged_device: obj
                .get("unmanaged_device")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            is_new_asn: obj
                .get("is_new_asn")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        };

        self.validate_event(event)
    }

    fn push_raw_dlq(
        &self,
        source: &str,
        raw_sha: &str,
        reason: &str,
        raw_payload: serde_json::Value,
    ) -> Result<OcsfEvent, Box<DlqRecord>> {
        let mut stat =
            self.stats
                .entry(source.to_string())
                .or_insert_with(|| SourcePipelineStats {
                    source: source.to_string(),
                    ..Default::default()
                });
        stat.total_events += 1;
        stat.dlq_events += 1;
        let rec = DlqRecord {
            dlq_id: format!("dlq_{}", Uuid::new_v4().simple()),
            source: source.to_string(),
            raw_sha256: raw_sha.to_string(),
            error_reason: reason.to_string(),
            failed_at: Utc::now(),
            raw_payload,
        };
        self.dlq
            .entry(source.to_string())
            .or_default()
            .push(rec.clone());
        Err(Box::new(rec))
    }

    pub fn stats_for(&self, source: &str) -> Option<SourcePipelineStats> {
        self.stats.get(source).map(|r| r.clone())
    }

    pub fn all_stats(&self) -> Vec<SourcePipelineStats> {
        self.stats.iter().map(|r| r.value().clone()).collect()
    }

    pub fn dlq_records(&self, source: &str) -> Vec<DlqRecord> {
        self.dlq
            .get(source)
            .map(|r| r.value().clone())
            .unwrap_or_default()
    }
}
