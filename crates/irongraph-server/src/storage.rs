use crate::WormLedgerEntry;
use irongraph_cedar::PathRemediationRecord;
use irongraph_graph::{OpenGraphEdge, OpenGraphNode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Durable on-disk snapshot preserving graph nodes, edges, deletion tombstones,
/// open remediations, and the SHA-256 hash-chained WORM forensic ledger across restarts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DurableRuntimeState {
    pub nodes: Vec<OpenGraphNode>,
    pub edges: Vec<OpenGraphEdge>,
    pub deleted_tombstones: HashMap<String, u64>,
    #[serde(default)]
    pub admission_faults: std::collections::BTreeSet<String>,
    pub remediations: Vec<PathRemediationRecord>,
    pub worm_entries: Vec<WormLedgerEntry>,
}

pub struct StatePersistence {
    state_file: PathBuf,
}

impl StatePersistence {
    pub fn new(state_dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let dir = state_dir.as_ref();
        std::fs::create_dir_all(dir)?;
        Ok(Self {
            state_file: dir.join("irongraph_state.v2.1.json"),
        })
    }

    pub fn load(&self) -> anyhow::Result<Option<DurableRuntimeState>> {
        if !self.state_file.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(&self.state_file)?;
        Ok(Some(serde_json::from_str(&raw)?))
    }

    /// Atomically persists runtime state via write-temp + fsync + rename + dir fsync so crashes never corrupt state.
    pub fn save(&self, state: &DurableRuntimeState) -> anyhow::Result<()> {
        use std::io::Write;
        let tmp = self.state_file.with_extension("json.tmp");
        let bytes = serde_json::to_vec(state)?;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &self.state_file)?;
        if let Some(parent) = self.state_file.parent() {
            if let Ok(dir) = std::fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}
