use serde_json::{json, Value};

/// Audit tools prioritized during TA_GRAPH_AUDIT routing and tracked by the external calibrator.
pub const AUDIT_TOOL_NAMES: &[&str] = &[
    "pipeline.get_source_health",
    "graph.get_edge_provenance",
    "graph.diff_since",
];

/// Returns the immutable OpenAI/SGLang function-calling tool definitions for all 9 parameterized
/// read-only MCP tools (`tool_api` v1.3.0, §3.3). Deterministic ordering preserves RadixAttention KV prefix caching.
pub fn mcp_tool_definitions_openai() -> Vec<Value> {
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "opengraph.get_node_neighborhood",
                "description": "Retrieve 1-2 hop inbound/outbound control edges with lineage_class and full collector provenance for a positional node alias.",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["node_alias", "max_hops"],
                    "properties": {
                        "node_alias": { "type": "string", "pattern": "^N(0[1-9]|[1-9][0-9])$" },
                        "max_hops": { "type": "integer", "minimum": 1, "maximum": 2 }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "opengraph.check_tier0_chokepoints",
                "description": "Query authoritative tier0_reachability object and top-k shortest control paths to Tier-0 assets within horizon H=5.",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["node_alias", "k"],
                    "properties": {
                        "node_alias": { "type": "string", "pattern": "^N(0[1-9]|[1-9][0-9])$" },
                        "k": { "type": "integer", "minimum": 1, "maximum": 5 }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "ocsf.get_actor_timeline",
                "description": "Retrieve retention- and lag-aware normalized OCSF v1.10.0 timeline for a principal alias (auto-assigned next E aliases).",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["node_alias", "lookback_min", "limit"],
                    "properties": {
                        "node_alias": { "type": "string", "pattern": "^N(0[1-9]|[1-9][0-9])$" },
                        "lookback_min": { "type": "integer", "minimum": 1, "maximum": 1440 },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "idp.get_oauth_grant_metadata",
                "description": "Inspect OAuth grant metadata: consenting principal, granted scopes, app verification status, creation timestamp, vendor-held flag.",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["node_alias"],
                    "properties": {
                        "node_alias": { "type": "string", "pattern": "^N(0[1-9]|[1-9][0-9])$" }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "apm.get_entity_baseline",
                "description": "Fetch 30-day OpenTelemetry rolling mean/stddev baseline for bandwidth, unique object reads, or geo-ASN entropy.",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["node_alias", "metric_family"],
                    "properties": {
                        "node_alias": { "type": "string", "pattern": "^N(0[1-9]|[1-9][0-9])$" },
                        "metric_family": {
                            "type": "string",
                            "enum": ["bandwidth", "unique_object_reads", "geo_asn_entropy", "all"]
                        }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "graph.get_edge_provenance",
                "description": "Audit edge provenance: producing_collector, created_event_alias, first_observed_at, last_confirmed_at, commit lag, change provenance.",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["edge_alias"],
                    "properties": {
                        "edge_alias": { "type": "string", "pattern": "^G(0[1-9]|[1-9][0-9])$" }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "pipeline.get_source_health",
                "description": "Audit telemetry source health: current lag, freshness bound/status, DLQ rate, last successful poll, canary SLA status, open D4 faults.",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["source_id"],
                    "properties": {
                        "source_id": { "type": "string", "minLength": 2, "maxLength": 48 }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "graph.diff_since",
                "description": "Retrieve all node/edge CDC mutations affecting a principal's 2-hop neighborhood since t_prev_utc.",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["node_alias", "t_prev_utc"],
                    "properties": {
                        "node_alias": { "type": "string", "pattern": "^N(0[1-9]|[1-9][0-9])$" },
                        "t_prev_utc": { "type": "string" }
                    }
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "graph.get_path_remediation_candidates",
                "description": "Compute deterministic Tier-0 minimum edge cuts separating principals from Tier-0 with owner, 30d usage, and linked tickets (C aliases).",
                "parameters": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["node_aliases"],
                    "properties": {
                        "node_aliases": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 10,
                            "items": { "type": "string", "pattern": "^N(0[1-9]|[1-9][0-9])$" }
                        }
                    }
                }
            }
        }),
    ]
}
