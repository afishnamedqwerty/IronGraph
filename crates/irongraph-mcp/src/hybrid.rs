//! Separate v3 read-only surface. Does not change the nine-tool v2 inference contract.
use anyhow::{ensure, Context, Result};
use irongraph_contracts::PositionalAliasMap;
use irongraph_esr::{Registry, Role};
use irongraph_graph::hybrid::Assessment;
use irongraph_lineage::{Trust, View};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const TOOLS: [&str; 4] = [
    "lineage.get_secret_blast_radius",
    "lineage.get_sponsor_chain",
    "agent.get_runtime_profile",
    "lineage.get_collector_coverage",
];

/// OpenAI/SGLang tool definitions for the four v3 read-only hybrid investigation tools (Tool API 3.0.0).
pub fn hybrid_tool_definitions_openai() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|name| {
            let desc = match *name {
                "lineage.get_secret_blast_radius" => "Return stores, read principals, authenticated principal, Tier-0 reachability, and aliased edges for a secret artifact (alias N01..N99).",
                "lineage.get_sponsor_chain" => "Return sponsor, team ownership, deployer, and creator provenance edges for a governed node alias.",
                "agent.get_runtime_profile" => "Return mediation posture, registration status, and aliased runtime/tool edges for an agent alias.",
                _ => "Return scoped collector coverage (declarations, usage, placements, calls) and coverage evidence alias E01..E99 for negative-evidence verification.",
            };
            json!({
                "type": "function",
                "function": {
                    "name": name,
                    "description": desc,
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "alias": {
                                "type": "string",
                                "pattern": "^N(0[1-9]|[1-9][0-9])$",
                                "description": "Positional node alias (e.g. N01)"
                            }
                        },
                        "required": ["alias"],
                        "additionalProperties": false
                    }
                }
            })
        })
        .collect()
}

pub struct Reader<'a> {
    pub trust: &'a Trust,
    pub view: &'a View,
    pub registry: &'a Registry,
    pub graph: &'a Assessment,
}

pub struct Session<'a> {
    reader: Reader<'a>,
    aliases: PositionalAliasMap,
    kinds: BTreeMap<String, String>,
    calls: usize,
}

impl<'a> Session<'a> {
    pub fn for_subject(reader: Reader<'a>, id: &str) -> Result<Self> {
        ensure!(reader.trust.nodes.contains_key(id), "unknown node");
        let mut session = Self {
            reader,
            aliases: Default::default(),
            kinds: Default::default(),
            calls: 0,
        };
        session.aliases.register_node(id)?;
        Ok(session)
    }
    pub fn calls_made(&self) -> usize {
        self.calls
    }
    pub fn alias_map(&self) -> &PositionalAliasMap {
        &self.aliases
    }
    pub fn register_node_alias(&mut self, id: &str) -> Result<String> {
        Ok(self.aliases.register_node(id)?)
    }
    pub fn register_edge_alias(&mut self, id: &str) -> Result<String> {
        Ok(self.aliases.register_edge(id)?)
    }
    pub fn register_event_alias(&mut self, id: &str) -> Result<String> {
        Ok(self.aliases.register_event(id)?)
    }
    pub fn vendor_kind_alias(&mut self, kind: &str) -> Result<String> {
        let next = self.kinds.len() + 1;
        ensure!(
            next <= 32 || self.kinds.contains_key(kind),
            "vendor alias capacity exceeded"
        );
        Ok(self
            .kinds
            .entry(kind.to_owned())
            .or_insert_with(|| format!("V{next:02}"))
            .clone())
    }
    pub fn resolve_alias(&self, alias: &str) -> Result<String> {
        Ok(self.aliases.resolve(alias)?.to_owned())
    }
    pub fn invoke(&mut self, tool: &str, alias: &str) -> Result<Value> {
        let reader = &self.reader;
        ensure!(self.calls < 8, "hybrid tool budget exhausted");
        self.calls += 1;
        ensure!(alias.starts_with('N'), "expected a positional node alias");
        let id = self.aliases.resolve(alias)?.to_owned();
        let node = reader.trust.nodes.get(&id).context("unknown node")?;
        let facts: Vec<_> = reader
            .view
            .verified()
            .filter(|f| f.change.context.is_none() || f.change.context == reader.graph.context)
            .collect();
        let mut selected = BTreeSet::new();
        let mut response = json!({"node":alias,"revision":reader.view.revision,"complete":reader.graph.faults.is_empty()});
        match tool {
            "lineage.get_secret_blast_radius" => {
                ensure!(
                    node.role == Role::SecretArtifact,
                    "expected versioned artifact"
                );
                let mut stores = BTreeSet::new();
                for f in &facts {
                    if f.change.to == id && f.change.kind == "CONTAINS_SECRET" {
                        stores.insert(&f.change.from);
                    }
                    if f.change.from == id || f.change.to == id {
                        selected.insert(&f.id);
                    }
                }
                for f in &facts {
                    if f.change.kind == "CAN_READ_STORE" && stores.contains(&f.change.to) {
                        selected.insert(&f.id);
                    }
                }
                if let Some(paths) = reader.graph.witnesses.get(&id) {
                    for path in paths.values() {
                        selected.extend(&path.edges);
                    }
                }
                response["credential"] = json!(node.credential);
                response["reaches_tier0"] = json!(reader.graph.witnesses.contains_key(&id));
                let mut resources = vec![];
                for (source, target, _) in &reader.graph.impacts {
                    if source == &id {
                        resources.push(self.aliases.register_node(target)?);
                    }
                }
                response["resources"] = json!(resources);
            }
            "lineage.get_sponsor_chain" => {
                for f in &facts {
                    if f.change.from == id
                        && matches!(
                            f.change.kind.as_str(),
                            "SPONSORED_BY"
                                | "OWNED_BY_TEAM"
                                | "DEPLOYED_BY"
                                | "CREATED_BY"
                                | "MODIFIED_BY"
                        )
                    {
                        selected.insert(&f.id);
                    }
                }
            }
            "agent.get_runtime_profile" => {
                ensure!(Role::Agent.accepts(node.role), "expected agent");
                response["mediation"] = json!(node.mediation);
                response["registered"] = json!(node.registered);
                for f in &facts {
                    if f.change.from == id || f.change.to == id {
                        selected.insert(&f.id);
                    }
                }
            }
            "lineage.get_collector_coverage" => {
                let mut result = BTreeMap::new();
                for (label, k) in [
                    ("declarations", "AUTHORIZED_CONSUMER"),
                    ("usage", "CONSUMED_BY"),
                    ("placements", "CONTAINS_SECRET"),
                    ("calls", "CALLED_TOOL"),
                ] {
                    result.insert(
                        label,
                        reader
                            .view
                            .complete(reader.trust, &id, k, reader.view.at, reader.view.at),
                    );
                }
                response["coverage"] = json!(result);
                let evidence = irongraph_lineage::digest(&(
                    "coverage.v1",
                    &reader.trust.tenant,
                    &id,
                    reader.view.revision,
                    reader.view.at,
                    &reader.graph.context,
                    &result,
                ));
                response["coverage_evidence"] = json!(self.aliases.register_event(&evidence)?);
                response["valid_at"] = json!(reader.view.at);
            }
            _ => anyhow::bail!("unknown hybrid tool"),
        }
        let mut edges = vec![];
        for f in facts {
            if !selected.remove(&f.id) {
                continue;
            }
            let c = &f.change;
            let rule = reader.registry.rule(&c.kind).context("unknown rule")?;
            let next = self.kinds.len() + 1;
            ensure!(
                next <= 32 || self.kinds.contains_key(&c.kind),
                "vendor alias capacity exceeded"
            );
            let kind = self
                .kinds
                .entry(c.kind.clone())
                .or_insert_with(|| format!("V{next:02}"));
            edges.push(json!({"edge":self.aliases.register_edge(&f.id)?,"class":rule.class,
                "from":self.aliases.register_node(&c.from)?,"to":self.aliases.register_node(&c.to)?,
                "vendor_kind":kind,"remediation":rule.remedy,"evidence":self.aliases.register_event(&c.evidence)?}));
        }
        response["edges"] = json!(edges);
        Ok(response)
    }
}
