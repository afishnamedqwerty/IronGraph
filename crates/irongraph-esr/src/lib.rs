//! Compiled hybrid registry. The approved semantic contract is pinned into the binary.
use anyhow::{ensure, Context, Result};
use irongraph_contracts::{ContractBundle, LineageClass};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const CONTRACT: &str = include_str!("../../../contracts/tier1/esr_semantic.v3.yaml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Ord, PartialOrd)]
pub enum Role {
    Asset,
    Principal,
    Human,
    Group,
    Role,
    OAuthApp,
    Grant,
    Mailbox,
    Workflow,
    State,
    Workload,
    Agent,
    AgentClass,
    Runtime,
    Tool,
    Resource,
    SecretStore,
    SecretArtifact,
    Host,
    UntrustedContentSource,
    Team,
    Copy,
    Issuer,
    /// v4 Discovery by Contradiction: identity observed in authoritative logs before inventory registration.
    Unclassified,
    /// v5.1 Revision IV §4.2: Vector DBs, enterprise RAG corpora, shared wikis/Jira stores.
    KnowledgeStore,
    /// v5.1 Revision IV §4.2: Persistent agent thread checkpoints and MEMORY.md stores.
    AgentMemory,
}

impl Role {
    pub fn accepts(self, actual: Self) -> bool {
        use crate::Role::*;
        self == actual
            || match self {
                Asset => true,
                Principal => matches!(
                    actual,
                    Human
                        | Group
                        | Role
                        | OAuthApp
                        | Workflow
                        | Workload
                        | Agent
                        | AgentClass
                        | Runtime
                        | Mailbox
                        | Unclassified
                ),
                Agent => matches!(actual, AgentClass | Runtime),
                Workload => matches!(actual, Workflow | Agent | AgentClass | Runtime),
                _ => false,
            }
    }
    pub fn eligible(self) -> bool {
        Role::Principal.accepts(self)
            && !matches!(self, Self::Runtime | Self::Group | Self::Mailbox)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    esr_version: String,
    horizon_cost: u8,
    default_admission: String,
    default_fanout_new: LineageClass,
    classes: BTreeMap<String, Option<u8>>,
    kinds: BTreeMap<String, (String, Role, Role, String, String)>,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub class: String,
    pub from: Role,
    pub to: Role,
    pub predicate: String,
    pub remedy: Option<String>,
    pub cost: Option<u8>,
    pub legacy_control: Option<bool>,
    pub fanout: LineageClass,
    pub threshold: usize,
}
#[derive(Debug, Clone)]
pub struct Registry {
    pub digest: String,
    pub horizon: u8,
    rules: BTreeMap<String, Rule>,
}

impl Registry {
    pub fn compile(bundle: &ContractBundle) -> Result<Self> {
        // Parse through Value to reject duplicate mapping keys at every depth.
        let value: serde_yaml::Value = serde_yaml::from_str(CONTRACT)?;
        let contract: Contract = serde_yaml::from_value(value)?;
        ensure!(
            contract.esr_version == "3.0.0"
                && contract.default_admission == "QUARANTINE_AND_D4"
                && contract.horizon_cost > 0
                && contract.default_fanout_new == LineageClass::SharedHub,
            "invalid ESR defaults"
        );
        let mut rules = BTreeMap::new();
        for (name, (class, from, to, predicate, remedy)) in contract.kinds {
            let cost = *contract.classes.get(&class).context("missing ESR class")?;
            ensure!(
                cost.is_none_or(|c| c <= 1) && !predicate.is_empty(),
                "invalid cost or predicate"
            );
            ensure!(
                cost.is_some() || remedy == "NONE",
                "non-control fact cannot be cut"
            );
            let old = bundle.esr.get_edge(&name);
            rules.insert(
                name,
                Rule {
                    class,
                    from,
                    to,
                    predicate,
                    cost,
                    legacy_control: old.map(|r| r.is_control_edge),
                    remedy: (remedy != "NONE").then_some(remedy),
                    fanout: old
                        .map(|r| r.lineage_class)
                        .unwrap_or(contract.default_fanout_new),
                    threshold: old
                        .map(|r| r.hub_fanout_threshold)
                        .unwrap_or(bundle.esr.default_hub_fanout_threshold),
                },
            );
        }
        for edge in &bundle.esr.edges {
            ensure!(
                rules.contains_key(&edge.kind),
                "unmapped legacy kind {}",
                edge.kind
            );
        }
        let mut hash = Sha256::new();
        hash.update(CONTRACT);
        hash.update(serde_json::to_vec(&bundle.esr)?);
        hash.update(serde_json::to_vec(&bundle.tier0)?);
        Ok(Self {
            rules,
            horizon: contract.horizon_cost,
            digest: hex::encode(hash.finalize()),
        })
    }

    pub fn rule(&self, kind: &str) -> Option<&Rule> {
        self.rules.get(kind)
    }
    pub fn kinds(&self) -> impl Iterator<Item = &String> {
        self.rules.keys()
    }
}
