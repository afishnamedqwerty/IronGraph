use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LineageClass {
    LineageSpecific,
    SharedHub,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ChangeProvenanceState {
    TicketedSpeculativePass,
    TicketedUnverified,
    ClickopsUnprovenanced,
    LegacyBaseline,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EsrEdgeSpec {
    pub kind: String,
    pub domain: String,
    pub is_control_edge: bool,
    #[serde(alias = "fanout_class")]
    pub lineage_class: LineageClass,
    pub hub_fanout_threshold: usize,
    #[serde(default)]
    pub creating_events: Vec<String>,
    #[serde(default)]
    pub removing_events: Vec<String>,
    #[serde(default)]
    pub usage_events: Vec<String>,
    #[serde(default)]
    pub reversible_revert: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeSemanticsRegistry {
    pub registry_version: String,
    pub horizon: usize,
    pub default_hub_fanout_threshold: usize,
    pub edges: Vec<EsrEdgeSpec>,
}

impl EdgeSemanticsRegistry {
    pub fn load_yaml(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn get_edge(&self, kind: &str) -> Option<&EsrEdgeSpec> {
        let base_kind = match kind.split_once(':') {
            Some(("HAS_OAUTH_SCOPE", scope)) if !scope.is_empty() => "HAS_OAUTH_SCOPE",
            _ => kind,
        };
        self.edges.iter().find(|e| e.kind == base_kind)
    }

    pub fn edge_kinds_for_usage_action(&self, action: &str) -> Vec<&EsrEdgeSpec> {
        self.edges
            .iter()
            .filter(|e| e.usage_events.iter().any(|u| u == action))
            .collect()
    }

    pub fn is_control_edge(&self, kind: &str) -> bool {
        self.get_edge(kind)
            .map(|e| e.is_control_edge)
            .unwrap_or(false)
    }

    pub fn lineage_class(&self, kind: &str) -> LineageClass {
        self.get_edge(kind)
            .map(|e| e.lineage_class)
            .unwrap_or(LineageClass::SharedHub)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorModel {
    pub collector_id: String,
    pub source: String,
    pub domain: String,
    pub poll_interval_seconds: u64,
    pub freshness_bound_seconds: u64,
    pub canary_sla_seconds: u64,
    pub emitted_edge_kinds: Vec<String>,
    pub target_node_kinds: Vec<String>,
    pub required_scopes: Vec<String>,
    pub reconciliation_diff_tolerance: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorModelsRegistry {
    pub version: String,
    pub collectors: Vec<CollectorModel>,
}

impl CollectorModelsRegistry {
    pub fn load_yaml(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn by_source(&self, source: &str) -> Option<&CollectorModel> {
        self.collectors.iter().find(|c| c.source == source)
    }

    pub fn by_collector_id(&self, id: &str) -> Option<&CollectorModel> {
        self.collectors.iter().find(|c| c.collector_id == id)
    }

    /// Returns all sources capable of emitting an inbound control edge to any of the given node kinds.
    pub fn sources_affecting_node_kinds(&self, node_kinds: &[String]) -> Vec<String> {
        let mut out = HashSet::new();
        for c in &self.collectors {
            if c.target_node_kinds
                .iter()
                .any(|tk| node_kinds.iter().any(|nk| nk == tk))
            {
                out.insert(c.source.clone());
            }
        }
        let mut v: Vec<String> = out.into_iter().collect();
        v.sort();
        v
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceFreshnessSpec {
    pub freshness_bound_seconds: u64,
    pub dlq_rate_threshold: f64,
    pub null_rate_threshold: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreshnessRegistry {
    pub version: String,
    pub sources: HashMap<String, SourceFreshnessSpec>,
}

impl FreshnessRegistry {
    pub fn load_yaml(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn bound_for(&self, source: &str) -> u64 {
        self.sources
            .get(source)
            .map(|s| s.freshness_bound_seconds)
            .unwrap_or(600)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwfRegistry {
    pub version: String,
    pub forbidden_join_keys: Vec<String>,
    pub untrusted_prompt_fields: Vec<String>,
    pub known_good_lookalike_targets: Vec<String>,
    pub ioc_patterns: Vec<String>,
}

impl AwfRegistry {
    pub fn load_yaml(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn is_forbidden_join_key(&self, key: &str) -> bool {
        self.forbidden_join_keys.iter().any(|k| k == key)
    }

    pub fn is_untrusted_field(&self, field: &str) -> bool {
        self.untrusted_prompt_fields.iter().any(|f| f == field)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0Registry {
    pub version: String,
    pub dual_signoff_required: bool,
    pub tier0_asset_classes: Vec<String>,
}

impl Tier0Registry {
    pub fn load_yaml(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&raw)?)
    }

    pub fn is_tier0_kind(&self, kind: &str) -> bool {
        self.tier0_asset_classes.iter().any(|k| k == kind)
    }

    pub fn is_tier0_node(&self, kinds: &[String]) -> bool {
        kinds.iter().any(|k| self.is_tier0_kind(k))
    }
}

/// Unified bundle of all Part IV registries loaded from the `contracts/` directory.
#[derive(Debug, Clone)]
pub struct ContractBundle {
    pub manifest: crate::ContractManifest,
    pub esr: EdgeSemanticsRegistry,
    pub collectors: CollectorModelsRegistry,
    pub freshness: FreshnessRegistry,
    pub awf: AwfRegistry,
    pub tier0: Tier0Registry,
    pub verdict_schema: serde_json::Value,
    pub summarizer_schema: serde_json::Value,
    pub system_prompt: String,
    pub cedar_policy_src: String,
}

fn resolve_contract_file(dir: &Path, primary: &str, fallback: &str) -> std::path::PathBuf {
    let p = dir.join(primary);
    if p.exists() {
        p
    } else {
        dir.join(fallback)
    }
}

impl ContractBundle {
    pub fn load_from_dir(dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        let dir = dir.as_ref();
        let manifest = crate::ContractManifest::load_yaml(resolve_contract_file(
            dir,
            "manifest.yaml",
            "manifest.v2.1.yaml",
        ))?;
        let esr = EdgeSemanticsRegistry::load_yaml(resolve_contract_file(
            dir,
            "esr.yaml",
            "esr.v2.1.yaml",
        ))?;
        let collectors = CollectorModelsRegistry::load_yaml(resolve_contract_file(
            dir,
            "collector_models.yaml",
            "collector_models.v1.2.yaml",
        ))?;
        let freshness = FreshnessRegistry::load_yaml(resolve_contract_file(
            dir,
            "freshness_registry.yaml",
            "freshness_registry.v1.3.yaml",
        ))?;
        let awf = AwfRegistry::load_yaml(resolve_contract_file(
            dir,
            "awf_registry.yaml",
            "awf_registry.v1.1.yaml",
        ))?;
        let tier0 = Tier0Registry::load_yaml(resolve_contract_file(
            dir,
            "tier0_registry.yaml",
            "tier0_registry.v2.2.yaml",
        ))?;
        let verdict_schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
            resolve_contract_file(dir, "verdict_schema.json", "verdict_schema.v2.1.json"),
        )?)?;
        let summarizer_schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
            resolve_contract_file(dir, "summarizer_schema.json", "summarizer_schema.v2.1.json"),
        )?)?;
        let system_prompt = std::fs::read_to_string(resolve_contract_file(
            dir,
            "system_prompt.v8.0.0.txt",
            "system_prompt.txt",
        ))?;
        let cedar_policy_src = std::fs::read_to_string(resolve_contract_file(
            dir,
            "policies/track_a_v2.1.cedar",
            "policies/track_a.cedar",
        ))?;

        let mut kinds = HashSet::new();
        for spec in &esr.edges {
            anyhow::ensure!(
                kinds.insert(&spec.kind) && !spec.kind.is_empty() && spec.hub_fanout_threshold > 0,
                "invalid or duplicate ESR kind {}",
                spec.kind
            );
        }
        let mut ids = HashSet::new();
        let mut sources = HashSet::new();
        for c in &collectors.collectors {
            anyhow::ensure!(
                !c.collector_id.is_empty()
                    && ids.insert(&c.collector_id)
                    && sources.insert(&c.source),
                "duplicate or invalid collector {}",
                c.collector_id
            );
            anyhow::ensure!(
                freshness
                    .sources
                    .get(&c.source)
                    .is_some_and(|s| s.freshness_bound_seconds == c.freshness_bound_seconds
                        && s.freshness_bound_seconds > 0)
                    && c.canary_sla_seconds > 0,
                "invalid freshness registration for {}",
                c.source
            );
            anyhow::ensure!(
                c.emitted_edge_kinds.iter().all(|k| kinds.contains(k)),
                "unmapped collector kind for {}",
                c.source
            );
        }
        Ok(Self {
            manifest,
            esr,
            collectors,
            freshness,
            awf,
            tier0,
            verdict_schema,
            summarizer_schema,
            system_prompt,
            cedar_policy_src,
        })
    }
}
