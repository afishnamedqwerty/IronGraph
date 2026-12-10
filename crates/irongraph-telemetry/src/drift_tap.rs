use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use irongraph_contracts::OcsfEvent;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::atomic::{AtomicU64, Ordering};

type HmacSha256 = Hmac<Sha256>;

/// Privacy-preserving, topology-preserving anonymized drift sample published to `worldsim.drift_calibration.v1` (§1.2.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftCalibrationSample {
    pub sample_uid: String,
    pub source: String,
    pub class_uid: u32,
    pub activity_name: String,
    pub actor_kind: String,
    pub actor_structural_hmac: String,
    pub target_structural_hmac: Option<String>,
    pub source_lag_seconds: i64,
    pub unmapped_key_names: Vec<String>,
    pub observed_at: DateTime<Utc>,
}

/// Samples 0.1% (default 1 in 1000) of production events stripped of PII via HMAC structural hashing
/// to continuously recalibrate WORLDSIM's Collector and Activity Models.
pub struct WorldsimDriftTap {
    hmac_key: Vec<u8>,
    sample_every_n: u64,
    counter: AtomicU64,
}

impl WorldsimDriftTap {
    pub fn new(hmac_key: Vec<u8>, sample_every_n: u64) -> Self {
        Self {
            hmac_key,
            sample_every_n: sample_every_n.max(1),
            counter: AtomicU64::new(0),
        }
    }

    pub fn maybe_sample(&self, event: &OcsfEvent) -> Option<DriftCalibrationSample> {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        if n % self.sample_every_n != 0 {
            return None;
        }
        let mut unmapped_keys: Vec<String> = event.unmapped.keys().cloned().collect();
        unmapped_keys.sort();

        Some(DriftCalibrationSample {
            sample_uid: format!("drift_{n}"),
            source: event.metadata.source.clone(),
            class_uid: event.class_uid,
            activity_name: event.activity_name.clone(),
            actor_kind: event.actor_kind.clone(),
            actor_structural_hmac: self.hash_structural(
                event
                    .canonical_actor_uuid
                    .as_deref()
                    .unwrap_or(&event.actor_native_id),
            ),
            target_structural_hmac: event
                .target_canonical_id
                .as_deref()
                .or(event.target_native_id.as_deref())
                .map(|t| self.hash_structural(t)),
            source_lag_seconds: event.source_lag_seconds(),
            unmapped_key_names: unmapped_keys,
            observed_at: Utc::now(),
        })
    }

    fn hash_structural(&self, value: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC accepts any key length");
        mac.update(value.as_bytes());
        hex::encode(&mac.finalize().into_bytes()[..16])
    }
}
