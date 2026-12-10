use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AliasError {
    #[error("Alias capacity exhausted for namespace '{0}'")]
    CapacityExhausted(&'static str),
    #[error("Out-of-bounds or unknown positional alias '{0}'")]
    OutOfBounds(String),
    #[error("Invalid alias syntax '{0}'")]
    InvalidSyntax(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliasBounds {
    pub max_e: usize,
    pub max_g: usize,
    pub max_n: usize,
    pub max_c: usize,
    pub max_u: usize,
    pub max_d: usize,
}

/// Deterministic, bijective, monotonically extensible per-Situation Positional Local Alias Map (§1.5 Stage C, §3.1).
/// - `E01..E99`: OCSF Event UIDs
/// - `G01..G99`: OpenGraph Edge IDs
/// - `N01..N99`: OpenGraph Node / Canonical Principal IDs
/// - `C01..C32`: Min-cut Remediation Candidate Edge IDs
/// - `U01..U99`: Untrusted Content Feature References (also accepts `R01..R32` lookups for compatibility)
/// - `D01..D19`: Open D4 Ingestion Integrity Situation UIDs
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PositionalAliasMap {
    e_to_canonical: Vec<String>,
    canonical_to_e: HashMap<String, String>,

    g_to_canonical: Vec<String>,
    canonical_to_g: HashMap<String, String>,

    n_to_canonical: Vec<String>,
    canonical_to_n: HashMap<String, String>,

    c_to_canonical: Vec<String>,
    canonical_to_c: HashMap<String, String>,

    u_to_canonical: Vec<String>,
    canonical_to_u: HashMap<String, String>,

    d_to_canonical: Vec<String>,
    canonical_to_d: HashMap<String, String>,
}

impl PositionalAliasMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bounds(&self) -> AliasBounds {
        AliasBounds {
            max_e: self.e_to_canonical.len(),
            max_g: self.g_to_canonical.len(),
            max_n: self.n_to_canonical.len(),
            max_c: self.c_to_canonical.len(),
            max_u: self.u_to_canonical.len(),
            max_d: self.d_to_canonical.len(),
        }
    }

    pub fn register_event(&mut self, event_uid: impl Into<String>) -> Result<String, AliasError> {
        let uid = event_uid.into();
        if let Some(a) = self.canonical_to_e.get(&uid) {
            return Ok(a.clone());
        }
        if self.e_to_canonical.len() >= 99 {
            return Err(AliasError::CapacityExhausted("E"));
        }
        let idx = self.e_to_canonical.len() + 1;
        let alias = format!("E{idx:02}");
        self.e_to_canonical.push(uid.clone());
        self.canonical_to_e.insert(uid, alias.clone());
        Ok(alias)
    }

    pub fn register_edge(&mut self, edge_id: impl Into<String>) -> Result<String, AliasError> {
        let id = edge_id.into();
        if let Some(a) = self.canonical_to_g.get(&id) {
            return Ok(a.clone());
        }
        if self.g_to_canonical.len() >= 99 {
            return Err(AliasError::CapacityExhausted("G"));
        }
        let idx = self.g_to_canonical.len() + 1;
        let alias = format!("G{idx:02}");
        self.g_to_canonical.push(id.clone());
        self.canonical_to_g.insert(id, alias.clone());
        Ok(alias)
    }

    pub fn register_node(&mut self, node_id: impl Into<String>) -> Result<String, AliasError> {
        let id = node_id.into();
        if let Some(a) = self.canonical_to_n.get(&id) {
            return Ok(a.clone());
        }
        if self.n_to_canonical.len() >= 99 {
            return Err(AliasError::CapacityExhausted("N"));
        }
        let idx = self.n_to_canonical.len() + 1;
        let alias = format!("N{idx:02}");
        self.n_to_canonical.push(id.clone());
        self.canonical_to_n.insert(id, alias.clone());
        Ok(alias)
    }

    pub fn register_candidate(&mut self, edge_id: impl Into<String>) -> Result<String, AliasError> {
        let id = edge_id.into();
        if let Some(a) = self.canonical_to_c.get(&id) {
            return Ok(a.clone());
        }
        if self.c_to_canonical.len() >= 32 {
            return Err(AliasError::CapacityExhausted("C"));
        }
        let idx = self.c_to_canonical.len() + 1;
        let alias = format!("C{idx:02}");
        self.c_to_canonical.push(id.clone());
        self.canonical_to_c.insert(id, alias.clone());
        Ok(alias)
    }

    pub fn register_untrusted(&mut self, ref_id: impl Into<String>) -> Result<String, AliasError> {
        let id = ref_id.into();
        if let Some(a) = self.canonical_to_u.get(&id) {
            return Ok(a.clone());
        }
        if self.u_to_canonical.len() >= 99 {
            return Err(AliasError::CapacityExhausted("U"));
        }
        let idx = self.u_to_canonical.len() + 1;
        let alias = format!("U{idx:02}");
        self.u_to_canonical.push(id.clone());
        self.canonical_to_u.insert(id, alias.clone());
        Ok(alias)
    }

    pub fn register_d4(&mut self, d4_uid: impl Into<String>) -> Result<String, AliasError> {
        let id = d4_uid.into();
        if let Some(a) = self.canonical_to_d.get(&id) {
            return Ok(a.clone());
        }
        if self.d_to_canonical.len() >= 19 {
            return Err(AliasError::CapacityExhausted("D"));
        }
        let idx = self.d_to_canonical.len() + 1;
        let alias = format!("D{idx:02}");
        self.d_to_canonical.push(id.clone());
        self.canonical_to_d.insert(id, alias.clone());
        Ok(alias)
    }

    /// Deterministic bounds-checked resolution of any positional alias back to its authoritative canonical ID.
    pub fn resolve(&self, alias: &str) -> Result<&str, AliasError> {
        let bytes = alias.as_bytes();
        if bytes.len() != 3 {
            return Err(AliasError::InvalidSyntax(alias.to_string()));
        }
        let prefix = bytes[0] as char;
        let idx: usize = alias[1..]
            .parse()
            .map_err(|_| AliasError::InvalidSyntax(alias.to_string()))?;
        if idx == 0 {
            return Err(AliasError::OutOfBounds(alias.to_string()));
        }
        let vec = match prefix {
            'E' => &self.e_to_canonical,
            'G' => &self.g_to_canonical,
            'N' => &self.n_to_canonical,
            'C' => &self.c_to_canonical,
            'U' | 'R' => &self.u_to_canonical,
            'D' => &self.d_to_canonical,
            _ => return Err(AliasError::InvalidSyntax(alias.to_string())),
        };
        vec.get(idx - 1)
            .map(|s| s.as_str())
            .ok_or_else(|| AliasError::OutOfBounds(alias.to_string()))
    }

    pub fn lookup_node_alias(&self, canonical_id: &str) -> Option<&str> {
        self.canonical_to_n.get(canonical_id).map(|s| s.as_str())
    }

    pub fn lookup_edge_alias(&self, edge_id: &str) -> Option<&str> {
        self.canonical_to_g.get(edge_id).map(|s| s.as_str())
    }
}
