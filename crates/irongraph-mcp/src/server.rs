use chrono::{DateTime, Duration, Utc};
use irongraph_contracts::{AliasError, OcsfEvent, PositionalAliasMap};
use irongraph_graph::OpenGraphEngine;
use irongraph_telemetry::SourcePipelineStats;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum McpToolError {
    #[error("Unknown or unauthorized MCP tool '{0}' (strictly 9 read-only tools permitted)")]
    UnknownTool(String),
    #[error("Per-session MCP tool budget exhausted ({0} calls max)")]
    RateLimitExceeded(usize),
    #[error("Invalid tool parameter '{0}'")]
    InvalidParameter(String),
    #[error("Positional alias resolution error: {0}")]
    Alias(#[from] AliasError),
    #[error("Entity not found: {0}")]
    NotFound(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthGrantMetadata {
    pub app_id: String,
    pub consenting_principal_id: String,
    pub granted_scopes: Vec<String>,
    pub app_verified: bool,
    pub created_at: DateTime<Utc>,
    pub vendor_held: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityApmBaseline {
    pub entity_id: String,
    pub bandwidth_mean_mb: f64,
    pub bandwidth_stddev_mb: f64,
    pub unique_object_reads_mean: f64,
    pub unique_object_reads_stddev: f64,
    pub geo_asn_entropy_mean: f64,
    pub geo_asn_entropy_stddev: f64,
}

/// Read-only backing stores queried by the 9 MCP tools (mirrors OpenGraph Read Replica, OCSF store, IdP metadata, OTel APM store, Pipeline Health).
pub struct McpBackingStores<'a> {
    pub graph: &'a OpenGraphEngine,
    pub ocsf_events: &'a [OcsfEvent],
    pub oauth_grants: &'a HashMap<String, OAuthGrantMetadata>,
    pub apm_baselines: &'a HashMap<String, EntityApmBaseline>,
    pub pipeline_stats: &'a HashMap<String, SourcePipelineStats>,
}

/// Bounded Read-Only MCP Tool Runtime with Bidirectional Positional Alias Proxy (§3.3).
/// - Zero arbitrary Cypher execution
/// - Translates aliases -> canonical IDs on ingress
/// - Monotonically registers newly discovered UIDs into `alias_map` on egress
/// - Enforces per-session call budget
pub struct McpSessionRuntime {
    pub max_tool_calls: usize,
    pub calls_made: usize,
    pub audit_tool_invoked: bool,
    pub invoked_tools: Vec<String>,
}

impl McpSessionRuntime {
    pub fn new(max_tool_calls: usize) -> Self {
        Self {
            max_tool_calls,
            calls_made: 0,
            audit_tool_invoked: false,
            invoked_tools: Vec::new(),
        }
    }

    pub fn invoke(
        &mut self,
        tool_name: &str,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        if self.calls_made >= self.max_tool_calls {
            return Err(McpToolError::RateLimitExceeded(self.max_tool_calls));
        }

        let result = match tool_name {
            "opengraph.get_node_neighborhood" => {
                self.tool_get_node_neighborhood(args, alias_map, stores)
            }
            "opengraph.check_tier0_chokepoints" => {
                self.tool_check_tier0_chokepoints(args, alias_map, stores)
            }
            "ocsf.get_actor_timeline" => self.tool_get_actor_timeline(args, alias_map, stores),
            "idp.get_oauth_grant_metadata" => {
                self.tool_get_oauth_grant_metadata(args, alias_map, stores)
            }
            "apm.get_entity_baseline" => self.tool_get_entity_baseline(args, alias_map, stores),
            "graph.get_edge_provenance" => self.tool_get_edge_provenance(args, alias_map, stores),
            "pipeline.get_source_health" => self.tool_get_source_health(args, alias_map, stores),
            "graph.diff_since" => self.tool_diff_since(args, alias_map, stores),
            "graph.get_path_remediation_candidates" => {
                self.tool_get_path_remediation_candidates(args, alias_map, stores)
            }
            _ => return Err(McpToolError::UnknownTool(tool_name.to_string())),
        }?;

        self.calls_made += 1;
        self.invoked_tools.push(tool_name.to_string());
        if crate::AUDIT_TOOL_NAMES.contains(&tool_name) {
            self.audit_tool_invoked = true;
        }

        Ok(json!({
            "tool": tool_name,
            "updated_alias_bounds": alias_map.bounds(),
            "data": result
        }))
    }

    fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, McpToolError> {
        args.get(key)
            .and_then(|v| v.as_str())
            .ok_or_else(|| McpToolError::InvalidParameter(key.to_string()))
    }

    fn tool_get_node_neighborhood(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let node_alias = Self::req_str(args, "node_alias")?;
        let max_hops = args
            .get("max_hops")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .clamp(1, 2) as usize;
        let canonical = alias_map.resolve(node_alias)?.to_string();

        let (nodes, edges) = stores.graph.get_neighborhood(&canonical, max_hops);
        let mut aliased_nodes = Vec::with_capacity(nodes.len());
        for n in nodes {
            let na = alias_map.register_node(&n.id)?;
            aliased_nodes.push(json!({
                "alias": na,
                "kinds": n.kinds,
                "reachability_status": n.tier0_reachability.status,
                "hops": n.tier0_reachability.hops,
                "on_min_cut": n.tier0_reachability.on_min_cut
            }));
        }

        let mut aliased_edges = Vec::with_capacity(edges.len());
        for e in edges {
            let ga = alias_map.register_edge(&e.edge_id)?;
            let fa = alias_map.register_node(&e.start)?;
            let ta = alias_map.register_node(&e.end)?;
            aliased_edges.push(json!({
                "alias": ga,
                "from_alias": fa,
                "to_alias": ta,
                "kind": e.kind,
                "is_control_edge": e.is_control_edge,
                "lineage_class": e.lineage_class,
                "producing_collector": e.producing_collector,
                "first_observed_at": e.first_observed_at,
                "last_confirmed_at": e.last_confirmed_at,
                "source_lag_at_commit_s": e.source_lag_at_commit_s,
                "change_provenance_state": e.change_provenance_state
            }));
        }

        Ok(json!({
            "center_alias": node_alias,
            "max_hops": max_hops,
            "nodes": aliased_nodes,
            "edges": aliased_edges
        }))
    }

    fn tool_check_tier0_chokepoints(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let node_alias = Self::req_str(args, "node_alias")?;
        let k = args
            .get("k")
            .and_then(|v| v.as_u64())
            .unwrap_or(3)
            .clamp(1, 5) as usize;
        let canonical = alias_map.resolve(node_alias)?.to_string();

        let node = stores
            .graph
            .get_node(&canonical)
            .ok_or_else(|| McpToolError::NotFound(node_alias.to_string()))?;
        let nearest_alias = node
            .tier0_reachability
            .nearest_tier0_id
            .as_deref()
            .map(|id| alias_map.register_node(id))
            .transpose()?;

        let paths = stores.graph.explain_shortest_paths(&canonical, k);
        let mut aliased_paths = Vec::with_capacity(paths.len());
        for p in paths {
            let t0_alias = alias_map.register_node(&p.tier0_target)?;
            let mut node_aliases = Vec::new();
            for nid in &p.node_chain {
                node_aliases.push(alias_map.register_node(nid)?);
            }
            let mut edge_objs = Vec::new();
            for e in &p.edge_chain {
                let ga = alias_map.register_edge(&e.edge_id)?;
                edge_objs.push(json!({
                    "alias": ga,
                    "kind": e.kind,
                    "lineage_class": e.lineage_class,
                    "producing_collector": e.producing_collector,
                    "first_observed_at": e.first_observed_at,
                    "source_lag_at_commit_s": e.source_lag_at_commit_s
                }));
            }
            aliased_paths.push(json!({
                "tier0_target_alias": t0_alias,
                "tier0_target_kind": p.tier0_target_kind,
                "hops": p.hops,
                "node_chain": node_aliases,
                "edge_chain": edge_objs
            }));
        }

        Ok(json!({
            "node_alias": node_alias,
            "choke_point_centrality": node.choke_point_centrality,
            "tier0_reachability": {
                "status": node.tier0_reachability.status,
                "hops": node.tier0_reachability.hops,
                "horizon": node.tier0_reachability.horizon,
                "nearest_tier0_alias": nearest_alias,
                "on_min_cut": node.tier0_reachability.on_min_cut,
                "inputs_max_source_lag_s": node.tier0_reachability.inputs_max_source_lag_s,
                "stale_blocking_sources": node.tier0_reachability.stale_blocking_sources
            },
            "paths": aliased_paths
        }))
    }

    fn tool_get_actor_timeline(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let node_alias = Self::req_str(args, "node_alias")?;
        let lookback_min = args
            .get("lookback_min")
            .and_then(|v| v.as_i64())
            .unwrap_or(60)
            .clamp(1, 1440);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(20)
            .clamp(1, 50) as usize;
        let canonical = alias_map.resolve(node_alias)?.to_string();
        let cutoff = Utc::now() - Duration::minutes(lookback_min);

        let mut matched: Vec<&OcsfEvent> = stores
            .ocsf_events
            .iter()
            .filter(|e| {
                e.time >= cutoff
                    && (e.canonical_actor_uuid.as_deref() == Some(canonical.as_str())
                        || e.actor_native_id == canonical
                        || e.target_canonical_id.as_deref() == Some(canonical.as_str()))
            })
            .collect();
        matched.sort_by(|a, b| b.time.cmp(&a.time));
        matched.truncate(limit);

        let mut events_out = Vec::with_capacity(matched.len());
        for ev in matched {
            let ea = alias_map.register_event(&ev.metadata.uid)?;
            let target_a = ev
                .target_canonical_id
                .as_deref()
                .map(|id| alias_map.register_node(id))
                .transpose()?;
            events_out.push(json!({
                "alias": ea,
                "class_uid": ev.class_uid,
                "source": ev.metadata.source,
                "action": ev.activity_name,
                "time": ev.time,
                "source_lag_s": ev.source_lag_seconds(),
                "target_alias": target_a,
                "is_mutating": ev.is_mutating
            }));
        }

        Ok(json!({
            "node_alias": node_alias,
            "lookback_min": lookback_min,
            "events": events_out
        }))
    }

    fn tool_get_oauth_grant_metadata(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let node_alias = Self::req_str(args, "node_alias")?;
        let canonical = alias_map.resolve(node_alias)?.to_string();

        if let Some(meta) = stores.oauth_grants.get(&canonical) {
            let consenter_a = alias_map.register_node(&meta.consenting_principal_id)?;
            Ok(json!({
                "node_alias": node_alias,
                "consenting_principal_alias": consenter_a,
                "granted_scopes": meta.granted_scopes,
                "app_verified": meta.app_verified,
                "created_at": meta.created_at,
                "vendor_held": meta.vendor_held
            }))
        } else {
            Ok(json!({
                "node_alias": node_alias,
                "found": false
            }))
        }
    }

    fn tool_get_entity_baseline(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let node_alias = Self::req_str(args, "node_alias")?;
        let metric_family = Self::req_str(args, "metric_family")?;
        let canonical = alias_map.resolve(node_alias)?.to_string();

        if let Some(b) = stores.apm_baselines.get(&canonical) {
            Ok(json!({
                "node_alias": node_alias,
                "metric_family": metric_family,
                "bandwidth_mean_mb": b.bandwidth_mean_mb,
                "bandwidth_stddev_mb": b.bandwidth_stddev_mb,
                "unique_object_reads_mean": b.unique_object_reads_mean,
                "unique_object_reads_stddev": b.unique_object_reads_stddev,
                "geo_asn_entropy_mean": b.geo_asn_entropy_mean,
                "geo_asn_entropy_stddev": b.geo_asn_entropy_stddev
            }))
        } else {
            Ok(json!({
                "node_alias": node_alias,
                "metric_family": metric_family,
                "baseline_available": false
            }))
        }
    }

    fn tool_get_edge_provenance(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let edge_alias = Self::req_str(args, "edge_alias")?;
        let canonical_eid = alias_map.resolve(edge_alias)?.to_string();
        let edge = stores
            .graph
            .get_edge(&canonical_eid)
            .ok_or_else(|| McpToolError::NotFound(edge_alias.to_string()))?;

        let created_ev_a = if !edge.created_event_uid.is_empty() {
            Some(alias_map.register_event(&edge.created_event_uid)?)
        } else {
            None
        };

        Ok(json!({
            "edge_alias": edge_alias,
            "kind": edge.kind,
            "producing_collector": edge.producing_collector,
            "created_event_alias": created_ev_a,
            "first_observed_at": edge.first_observed_at,
            "last_confirmed_at": edge.last_confirmed_at,
            "source_lag_at_commit_s": edge.source_lag_at_commit_s,
            "is_control_edge": edge.is_control_edge,
            "lineage_class": edge.lineage_class,
            "change_provenance_state": edge.change_provenance_state,
            "linked_ticket": edge.linked_ticket,
            "linked_pr": edge.linked_pr,
            "speculative_gate_result": edge.speculative_gate_result,
            "registry_version": edge.registry_version
        }))
    }

    fn tool_get_source_health(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let source_id = Self::req_str(args, "source_id")?;
        let bound = stores.graph.freshness.bound_for(source_id);
        let stale = stores.graph.is_source_stale(source_id);
        let sf = stores.graph.source_freshness_state(source_id);
        let stats = stores.pipeline_stats.get(source_id);

        let mut open_d4_aliases = Vec::new();
        if let Some(st) = sf {
            for d4 in &st.open_d4_situations {
                open_d4_aliases.push(alias_map.register_d4(d4)?);
            }
        }

        Ok(json!({
            "source_id": source_id,
            "freshness_bound_seconds": bound,
            "current_lag_seconds": sf.map(|s| s.current_lag_s).unwrap_or(0),
            "freshness_status": if stale { "STALE" } else { "FRESH" },
            "last_successful_poll_at": sf.map(|s| s.last_poll_at),
            "canary_status": if sf.map(|s| s.canary_missed).unwrap_or(false) { "MISSED" } else { "OK" },
            "open_d4_aliases": open_d4_aliases,
            "dlq_rate": stats.map(|s| s.dlq_rate()).unwrap_or(0.0),
            "null_rate": stats.map(|s| s.null_rate()).unwrap_or(0.0),
            "total_events_observed": stats.map(|s| s.total_events).unwrap_or(0)
        }))
    }

    fn tool_diff_since(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let node_alias = Self::req_str(args, "node_alias")?;
        let t_prev_str = Self::req_str(args, "t_prev_utc")?;
        let t_prev = DateTime::parse_from_rfc3339(t_prev_str)
            .map_err(|_| McpToolError::InvalidParameter("t_prev_utc".to_string()))?
            .with_timezone(&Utc);
        let canonical = alias_map.resolve(node_alias)?.to_string();

        let diffs = stores.graph.diff_since(&canonical, t_prev);
        let mut out = Vec::with_capacity(diffs.len());
        for d in diffs {
            let na = d
                .node_id
                .as_deref()
                .map(|id| alias_map.register_node(id))
                .transpose()?;
            let ea = d
                .edge_id
                .as_deref()
                .map(|id| alias_map.register_edge(id))
                .transpose()?;
            let fa = d
                .from_node
                .as_deref()
                .map(|id| alias_map.register_node(id))
                .transpose()?;
            let ta = d
                .to_node
                .as_deref()
                .map(|id| alias_map.register_node(id))
                .transpose()?;
            out.push(json!({
                "operation": d.operation,
                "timestamp": d.timestamp,
                "node_alias": na,
                "edge_alias": ea,
                "from_alias": fa,
                "to_alias": ta,
                "edge_kind": d.edge_kind,
                "producing_collector": d.producing_collector
            }));
        }

        Ok(json!({
            "node_alias": node_alias,
            "t_prev_utc": t_prev,
            "mutations": out
        }))
    }

    fn tool_get_path_remediation_candidates(
        &self,
        args: &Value,
        alias_map: &mut PositionalAliasMap,
        stores: &McpBackingStores<'_>,
    ) -> Result<Value, McpToolError> {
        let arr = args
            .get("node_aliases")
            .and_then(|v| v.as_array())
            .ok_or_else(|| McpToolError::InvalidParameter("node_aliases".to_string()))?;

        let mut canonical_nodes = Vec::with_capacity(arr.len());
        for item in arr {
            let a = item
                .as_str()
                .ok_or_else(|| McpToolError::InvalidParameter("node_aliases[]".to_string()))?;
            canonical_nodes.push(alias_map.resolve(a)?.to_string());
        }

        let candidates = stores.graph.remediation_candidates_for(&canonical_nodes);
        let mut out = Vec::with_capacity(candidates.len());
        for c in candidates {
            let ga = alias_map.register_edge(&c.edge_id)?;
            let ca = alias_map.register_candidate(&c.edge_id)?;
            let fa = alias_map.register_node(&c.from_node)?;
            let ta = alias_map.register_node(&c.to_node)?;
            out.push(json!({
                "alias": ca,
                "edge_alias": ga,
                "from_alias": fa,
                "to_alias": ta,
                "edge_kind": c.edge_kind,
                "min_cut_member": c.min_cut_member,
                "usage_30d": c.usage_30d,
                "owner_team": c.owner_team,
                "linked_ticket": c.linked_ticket,
                "is_reversible": c.is_reversible
            }));
        }

        Ok(json!({
            "candidates": out
        }))
    }
}
