use crate::EndToEndTriageRecord;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Tamper-evident SHA-256 hash-chained WORM Forensic Reasoning Ledger entry (`soar.decisions.v1` 7-year retention).
/// Captures re-hydrated canonical evidence pointers, competing hypotheses, external calibration bounds,
/// and authoritative Cedar PDP decisions for legal and incident-command review.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WormLedgerEntry {
    pub sequence: u64,
    pub recorded_at: DateTime<Utc>,
    pub prev_entry_sha256: String,
    pub entry_sha256: String,
    pub record: EndToEndTriageRecord,
}

#[derive(Debug, Default)]
pub struct WormForensicLedger {
    entries: Vec<WormLedgerEntry>,
}

impl WormForensicLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, record: EndToEndTriageRecord) -> WormLedgerEntry {
        let sequence = (self.entries.len() as u64) + 1;
        let recorded_at = Utc::now();
        let prev_entry_sha256 = self
            .entries
            .last()
            .map(|e| e.entry_sha256.clone())
            .unwrap_or_else(|| "0".repeat(64));

        let payload_json = serde_json::to_string(&record).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(sequence.to_be_bytes());
        hasher.update(recorded_at.to_rfc3339().as_bytes());
        hasher.update(prev_entry_sha256.as_bytes());
        hasher.update(payload_json.as_bytes());
        let entry_sha256 = hex::encode(hasher.finalize());

        let entry = WormLedgerEntry {
            sequence,
            recorded_at,
            prev_entry_sha256,
            entry_sha256,
            record,
        };
        self.entries.push(entry.clone());
        entry
    }

    /// Cryptographically verifies the entire WORM hash chain from genesis to head.
    pub fn verify_chain_integrity(&self) -> bool {
        let mut expected_prev = "0".repeat(64);
        for entry in &self.entries {
            if entry.prev_entry_sha256 != expected_prev {
                return false;
            }
            let payload_json = serde_json::to_string(&entry.record).unwrap_or_default();
            let mut hasher = Sha256::new();
            hasher.update(entry.sequence.to_be_bytes());
            hasher.update(entry.recorded_at.to_rfc3339().as_bytes());
            hasher.update(entry.prev_entry_sha256.as_bytes());
            hasher.update(payload_json.as_bytes());
            let computed = hex::encode(hasher.finalize());
            if computed != entry.entry_sha256 {
                return false;
            }
            expected_prev = entry.entry_sha256.clone();
        }
        true
    }

    pub fn entries(&self) -> &[WormLedgerEntry] {
        &self.entries
    }

    pub fn restore_entries(&mut self, entries: Vec<WormLedgerEntry>) -> anyhow::Result<()> {
        self.entries = entries;
        if !self.verify_chain_integrity() {
            anyhow::bail!("Restored WORM forensic ledger failed SHA-256 chain integrity check");
        }
        Ok(())
    }
}
