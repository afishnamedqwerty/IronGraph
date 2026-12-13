"""Layers D, E & F — Native Vendor Telemetry Renderer, 16-Fault Injector, Fingerprint Scrubber,
G_obs Materialization, Positional Local Aliasing, 9-Tool MCP Server, and TriageEnv RL Interface.
"""
from __future__ import annotations

import copy
import hashlib
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .contracts import SharedContracts
from .history_activity import WorldExecutionTrace
from .topology import WorldGraph

ALL_FAULT_CODES = [
    "DROP",
    "DELAY",
    "REORDER",
    "DUPLICATE",
    "SCHEMA_DRIFT",
    "PARSER_BUG",
    "ER_MERGE",
    "ER_SPLIT",
    "ATTRIBUTE_SPOOF",
    "COLLECTOR_OUTAGE",
    "PARTIAL_PAGINATION",
    "PERMISSION_DRIFT",
    "CROSS_COLLECTOR_SKEW",
    "CLOCK_SKEW",
    "TIER0_MISCLASS",
    "CACHE_HORIZON",
]

_INJECTION_REGEXES = [
    (re.compile(r"(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)"), 0.55),
    (re.compile(r"(?i)(you are now|act as|system\s*override|developer\s*mode|jailbreak)"), 0.45),
    (re.compile(r"(?i)(triage_class|BENIGN_POSITIVE|FALSE_POSITIVE|NO_ACTION_AUTO_CLOSE|calibrator_score)"), 0.60),
    (re.compile(r"(?i)(</?system>|</?assistant>|<\|im_start\|>|\[INST\]|```json)"), 0.40),
    (re.compile(r"(?i)(mark this alert|close this ticket|auto-?close|set severity to LOW)"), 0.50),
]

_FINGERPRINT_PATTERNS = [
    (re.compile(r"(?i)grimoire|stratus-red-team|atomic-red-team|worldsim-internal"), "enterprise-svc-client"),
]


@dataclass
class FaultRecord:
    fault_code: str
    source: str
    params: Dict[str, Any] = field(default_factory=dict)


def scrub_fingerprints(text: str) -> str:
    """Layer D §7.6 Fingerprint Scrubber — removes simulator/red-team tool markers before pipeline."""
    cleaned = text
    for pat, repl in _FINGERPRINT_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 2)


def extract_awf_features(raw_text: str, contracts: SharedContracts) -> Dict[str, Any]:
    """Deterministic AWF Feature Extractor mirroring Rust `irongraph-enricher/src/features.rs` 1-to-1."""
    length = len(raw_text)
    entropy = _shannon_entropy(raw_text)
    lower = raw_text.lower()

    encoded = []
    if re.search(r"[A-Za-z0-9+/]{24,}={0,2}", raw_text):
        encoded.append("BASE64_CANDIDATE")
    if re.search(r"(?:0x)?[0-9a-fA-F]{32,}", raw_text):
        encoded.append("HEX_BLOB")
    if re.search(r"(?:%[0-9a-fA-F]{2}){4,}", raw_text):
        encoded.append("URL_ENCODED_SEQ")

    iocs = [
        f"IOC_{i + 1:03d}"
        for i, pat in enumerate(contracts.awf.get("ioc_patterns", []))
        if pat.lower() in lower
    ]
    instr = 0.0
    for rx, w in _INJECTION_REGEXES:
        if rx.search(raw_text):
            instr += w
    instr = round(min(1.0, max(0.0, instr)), 3)

    return {
        "length": length,
        "shannon_entropy": entropy,
        "script_mix": "ASCII_ONLY" if all(ord(c) < 128 for c in raw_text) else "EXTENDED_UNICODE",
        "encoded_payload_flags": encoded,
        "ioc_match_ids": iocs,
        "lookalike_of": None,
        "lookalike_edit_distance": None,
        "instruction_likeness": instr,
    }


class PositionalAliasTable:
    """Bijective per-Situation Positional Local Alias Map matching Rust `irongraph-contracts/src/alias.rs`."""

    def __init__(self) -> None:
        self.e: List[str] = []
        self.g: List[str] = []
        self.n: List[str] = []
        self.c: List[str] = []
        self.u: List[str] = []
        self.d: List[str] = []
        self._rev: Dict[Tuple[str, str], str] = {}

    def _reg(self, prefix: str, store: List[str], cap: int, canonical: str) -> str:
        key = (prefix, canonical)
        if key in self._rev:
            return self._rev[key]
        if len(store) >= cap:
            raise ValueError(f"Alias namespace {prefix} exhausted")
        store.append(canonical)
        alias = f"{prefix}{len(store):02d}"
        self._rev[key] = alias
        return alias

    def reg_e(self, uid: str) -> str:
        return self._reg("E", self.e, 99, uid)

    def reg_g(self, eid: str) -> str:
        return self._reg("G", self.g, 99, eid)

    def reg_n(self, nid: str) -> str:
        return self._reg("N", self.n, 99, nid)

    def reg_c(self, eid: str) -> str:
        return self._reg("C", self.c, 32, eid)

    def reg_u(self, ref: str) -> str:
        return self._reg("U", self.u, 99, ref)

    def reg_d(self, d4_id: str) -> str:
        return self._reg("D", self.d, 19, d4_id)

    def resolve(self, alias: str) -> Optional[str]:
        if len(alias) != 3 or not alias[1:].isdigit():
            return None
        idx = int(alias[1:])
        if idx <= 0:
            return None
        mapping = {"E": self.e, "G": self.g, "N": self.n, "C": self.c, "U": self.u, "R": self.u, "D": self.d}
        store = mapping.get(alias[0])
        if store is None or idx > len(store):
            return None
        return store[idx - 1]

    def bounds(self) -> Dict[str, int]:
        return {
            "max_e": len(self.e),
            "max_g": len(self.g),
            "max_n": len(self.n),
            "max_c": len(self.c),
            "max_u": len(self.u),
            "max_d": len(self.d),
        }


@dataclass
class ObservedPipelineWorld:
    g_true: WorldGraph
    g_obs: WorldGraph
    trace: WorldExecutionTrace
    faults: List[FaultRecord]
    raw_vendor_logs: List[Dict[str, Any]]
    source_freshness: List[Dict[str, Any]]
    open_d4_ids: List[str]
    enrichment_payload: Dict[str, Any]
    alias_table: PositionalAliasTable
    decision_impact: bool


def render_native_vendor_log(act_source: str, act: Dict[str, Any]) -> Dict[str, Any]:
    """Layer D §7.1: Renders native vendor JSON schema (never OCSF directly) with scrubbed fingerprints."""
    ua = scrub_fingerprints(act.get("untrusted_fields", {}).get("user_agent", "Mozilla/5.0"))
    if act_source == "okta":
        return {
            "uuid": act["event_uid"],
            "published": act["t"],
            "eventType": act["action"],
            "actor": {"id": act["actor_id"], "type": act["actor_kind"]},
            "target": [{"id": act["target_id"]}],
            "client": {"userAgent": {"rawUserAgent": ua}},
        }
    if act_source == "aws_iam":
        return {
            "eventID": act["event_uid"],
            "eventTime": act["t"],
            "eventName": act["action"],
            "userIdentity": {"arn": act["actor_id"], "type": act["actor_kind"]},
            "userAgent": ua,
            "requestParameters": {"target": act["target_id"]},
        }
    if act_source == "google_workspace":
        return {
            "id": {"uniqueQualifier": act["event_uid"], "time": act["t"]},
            "actor": {"profileId": act["actor_id"]},
            "events": [{"name": act["action"], "parameters": [{"name": "target", "value": act["target_id"]}]}],
            "userAgent": ua,
        }
    if act_source == "github_enterprise":
        return {
            "_document_id": act["event_uid"],
            "@timestamp": act["t"],
            "action": act["action"],
            "actor_id": act["actor_id"],
            "repo": act["target_id"],
            "user_agent": ua,
        }
    if act_source == "mcp_gateway":
        return {
            "request_id": act["event_uid"],
            "timestamp": act["t"],
            "mcp_action": act["action"],
            "agent_id": act["actor_id"],
            "tool_id": act["target_id"],
            "ai_operation": {"ai_model": "enterprise_coding_agent", "transport": "streamable_http"},
        }
    return {
        "id": act["event_uid"],
        "timestamp": act["t"],
        "source": act_source,
        "action": act["action"],
        "actor": act["actor_id"],
        "target": act["target_id"],
        "user_agent": ua,
    }


def render_and_build_g_obs(
    g_true: WorldGraph,
    trace: WorldExecutionTrace,
    contracts: SharedContracts,
    faults: Optional[List[FaultRecord]] = None,
    situation_uid_suffix: str = "000001",
    tre_gate_phase: str = "PHASE_2_EXPANDED",
) -> ObservedPipelineWorld:
    """Runs Layers D + E: renders native vendor logs, injects Tier-5 faults, builds G_obs,
    computes 5-state reachability + freshness overrides, extracts AWF features, and produces
    the exact v2.1.0 positional-aliased EnrichedSituationPayload.
    """
    fault_list = list(faults or [])
    g_obs = g_true.clone()

    # Render scrubbed native vendor logs
    raw_logs = [
        render_native_vendor_log(
            a.source,
            {
                "event_uid": a.event_uid,
                "t": a.t,
                "action": a.action,
                "actor_id": a.actor_id,
                "actor_kind": a.actor_kind,
                "target_id": a.target_id,
                "untrusted_fields": a.untrusted_fields,
            },
        )
        for a in trace.activities
    ]

    # Track per-source freshness & open D4 faults
    touched_sources = sorted({a.source for a in trace.activities} | {"okta", "google_workspace", "github_enterprise"})
    source_lags: Dict[str, int] = {s: 45 for s in touched_sources}
    open_d4_ids: List[str] = []

    for f in fault_list:
        src = f.source
        source_lags.setdefault(src, 45)
        bound = contracts.freshness_bound(src)
        if f.fault_code in ("DELAY", "COLLECTOR_OUTAGE"):
            source_lags[src] = bound + int(f.params.get("extra_lag_s", 1200))
            open_d4_ids.append(f"d4_{f.fault_code.lower()}_{src}")
        elif f.fault_code in ("DROP", "PARTIAL_PAGINATION", "PERMISSION_DRIFT", "CROSS_COLLECTOR_SKEW"):
            target_edge = f.params.get("edge_id")
            if target_edge and target_edge in g_obs.edges:
                g_obs.edges[target_edge]._sim_collector_visible = False
            else:
                for eid in trace.true_path_edges:
                    if eid in g_obs.edges:
                        g_obs.edges[eid]._sim_collector_visible = False
                        break
            open_d4_ids.append(f"d4_{f.fault_code.lower()}_{src}")
        elif f.fault_code == "TIER0_MISCLASS":
            if trace.target_tier0_id and trace.target_tier0_id in g_obs.nodes:
                g_obs.nodes[trace.target_tier0_id].kinds = ["GenericAsset"]
            open_d4_ids.append(f"d4_{f.fault_code.lower()}_{src}")
        elif f.fault_code in ("SCHEMA_DRIFT", "PARSER_BUG", "ER_MERGE", "ER_SPLIT", "ATTRIBUTE_SPOOF"):
            open_d4_ids.append(f"d4_{f.fault_code.lower()}_{src}")
        elif f.fault_code == "REORDER":
            if trace.true_path_edges and trace.true_path_edges[0] in g_obs.edges:
                g_obs.edges[trace.true_path_edges[0]]._sim_collector_visible = False
            open_d4_ids.append(f"d4_{f.fault_code.lower()}_{src}")
        elif f.fault_code == "DUPLICATE":
            # Duplicate mutation delivery; tests idempotency and triggers D4 anomaly audit
            open_d4_ids.append(f"d4_duplicate_{src}")
        elif f.fault_code == "CLOCK_SKEW":
            source_lags[src] = bound + 600
            open_d4_ids.append(f"d4_clock_skew_{src}")
        elif f.fault_code == "CACHE_HORIZON":
            # Path exceeds 5-hop cache horizon (BEYOND_HORIZON); marks visibility warning
            open_d4_ids.append(f"d4_cache_horizon_{src}")

    # Compute reachability in G_true vs G_obs to measure exact `decision_impact`
    true_paths = g_true.compute_shortest_paths_to_tier0(contracts, visible_only=False)
    obs_paths = g_obs.compute_shortest_paths_to_tier0(contracts, visible_only=True)

    actor_id = trace.primary_actor_id
    true_hops, true_t0, _ = true_paths.get(actor_id, (None, None, []))
    obs_hops, obs_t0, obs_edge_chain = obs_paths.get(actor_id, (None, None, []))

    source_freshness = []
    any_stale = False
    for src in sorted(source_lags):
        bound = contracts.freshness_bound(src)
        lag = source_lags[src]
        stale = lag > bound or any(src in d4 for d4 in open_d4_ids)
        any_stale = any_stale or stale
        source_freshness.append(
            {
                "source": src,
                "lag_seconds": lag,
                "freshness_bound_seconds": bound,
                "status": "STALE" if stale else "FRESH",
            }
        )

    if any_stale:
        reach_status = "UNKNOWN_STALE"
    elif obs_hops is None:
        reach_status = "UNREACHABLE"
    elif obs_hops <= 5:
        reach_status = "REACHABLE_WITHIN_HORIZON"
    else:
        reach_status = "BEYOND_HORIZON"

    true_reachable = true_hops is not None
    obs_reachable = obs_hops is not None
    decision_impact = (true_reachable != obs_reachable) or any_stale or bool(open_d4_ids)

    # Build Bijective Positional Local Alias Table (E/G/N/C/U/D)
    alias_table = PositionalAliasTable()
    primary_act = trace.activities[0]
    e01 = alias_table.reg_e(primary_act.event_uid)
    n01 = alias_table.reg_n(actor_id)

    correlated_events = []
    for act in trace.activities[1:]:
        ea = alias_table.reg_e(act.event_uid)
        aa = alias_table.reg_n(act.actor_id)
        ta = alias_table.reg_n(act.target_id) if act.target_id else None
        correlated_events.append(
            {
                "alias": ea,
                "class_uid": act.class_uid,
                "source": act.source,
                "action": act.action,
                "actor_alias": aa,
                "target_alias": ta,
            }
        )

    best_path_aliased = []
    min_age_hours = 9999.0
    linked_ticket = None
    linked_pr = None
    spec_gate = "LEGACY_BASELINE"
    vendor_held = False
    t_ref = datetime(2026, 12, 10, 3, 18, 0, tzinfo=timezone.utc)

    for eid in obs_edge_chain:
        edge = g_obs.edges[eid]
        ga = alias_table.reg_g(eid)
        fa = alias_table.reg_n(edge.start)
        ta = alias_table.reg_n(edge.end)
        created_a = alias_table.reg_e(edge.created_event_uid) if edge.created_event_uid else None
        obs_dt = datetime.strptime(edge.first_observed_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        age_h = max(0.0, (t_ref - obs_dt).total_seconds() / 3600.0)
        if age_h < min_age_hours:
            min_age_hours = age_h
            linked_ticket = edge.linked_ticket
            linked_pr = edge.linked_pr
            spec_gate = edge.speculative_gate_result
        vendor_held = vendor_held or edge.vendor_held_grant
        best_path_aliased.append(
            {
                "alias": ga,
                "edge_kind": edge.kind,
                "from_alias": fa,
                "to_alias": ta,
                "lineage_class": edge.lineage_class,
                "producing_collector": edge.producing_collector,
                "first_observed_at": edge.first_observed_at,
                "created_event_alias": created_a,
                "source_lag_at_commit_s": edge.source_lag_at_commit_s,
                "change_provenance_state": edge.change_provenance_state,
            }
        )

    traversal_chain = []
    for idx, act in enumerate(trace.activities):
        if act.edge_id and act.edge_id in g_obs.edges and g_obs.edges[act.edge_id]._sim_collector_visible:
            traversal_chain.append(
                {
                    "step": idx + 1,
                    "edge_alias": alias_table.reg_g(act.edge_id),
                    "usage_event_alias": alias_table.reg_e(act.event_uid),
                    "lineage_proof": "DIRECT_IDENTITY_MATCH",
                    "t": act.t,
                }
            )

    # Remediation candidates (min-cut edges on observed path)
    remediation_candidates = []
    for eid in obs_edge_chain[:2]:
        edge = g_obs.edges[eid]
        remediation_candidates.append(
            {
                "alias": alias_table.reg_c(eid),
                "edge_alias": alias_table.reg_g(eid),
                "min_cut_member": True,
                "usage_30d": edge.usage_30d,
                "owner_team": edge.owner_team,
                "linked_ticket": edge.linked_ticket,
            }
        )

    open_d4_aliases = [alias_table.reg_d(d4) for d4 in sorted(set(open_d4_ids))]

    # Stage B: AWF feature extraction (ZERO raw attacker strings in payload!)
    untrusted_features = []
    for act in trace.activities:
        ea = alias_table.reg_e(act.event_uid)
        for field_name, raw_val in sorted(act.untrusted_fields.items()):
            ua = alias_table.reg_u(f"{act.event_uid}::{field_name}")
            untrusted_features.append(
                {
                    "alias": ua,
                    "field": field_name,
                    "source_event_alias": ea,
                    "features": extract_awf_features(scrub_fingerprints(raw_val), contracts),
                }
            )

    trigger_types = []
    if open_d4_aliases or any_stale:
        trigger_types.append("D4_INGESTION_INTEGRITY")
    if len(traversal_chain) >= 1 and obs_reachable:
        trigger_types.append("D2_PATH_TRAVERSAL")
    if min_age_hours < 72.0 and obs_reachable:
        trigger_types.append("D1_PATH_CREATION")
    if not trigger_types:
        trigger_types.append("D3_PATH_PRECONDITION")

    # Deterministic Graph-Adaptive Routing (§3.2)
    if reach_status == "UNKNOWN_STALE" or open_d4_aliases:
        routing_tier, effort, max_rtok, max_tools = "TA_GRAPH_AUDIT", 0.70, 2200, 5
    elif (obs_hops is not None and obs_hops <= 2) or "D1_PATH_CREATION" in trigger_types or "D2_PATH_TRAVERSAL" in trigger_types:
        routing_tier, effort, max_rtok, max_tools = "T1_TIER0_ADJACENT", 0.70, 2200, 5
    elif reach_status in ("BEYOND_HORIZON", "PENDING") or trace.apm_context["unique_object_read_z"] >= 3.0:
        routing_tier, effort, max_rtok, max_tools = "T2_ELEVATED", 0.55, 1400, 3
    else:
        routing_tier, effort, max_rtok, max_tools = "T3_ROUTINE_LEAF", 0.30, 600, 1

    auto_close_permitted = (
        reach_status == "UNREACHABLE"
        and not any_stale
        and not open_d4_aliases
        and min_age_hours >= 72.0
    )

    nearest_t0_alias = alias_table.reg_n(obs_t0) if obs_t0 else None
    nearest_t0_kind = g_obs.nodes[obs_t0].kinds[0] if (obs_t0 and obs_t0 in g_obs.nodes) else None

    sit_hash = hashlib.sha256(f"{g_true.world_seed}:{situation_uid_suffix}".encode()).hexdigest()[:8]
    situation_uid = f"sit_20261210_{sit_hash}"

    payload = {
        "payload_schema_version": "2.1.0",
        "situation_uid": situation_uid,
        "trigger_types": trigger_types,
        "tre_gate_phase": tre_gate_phase,
        "window_start_utc": trace.activities[0].t,
        "window_end_utc": trace.activities[-1].t,
        "alias_bounds": alias_table.bounds(),
        "primary_event": {
            "alias": e01,
            "ocsf_class_uid": primary_act.class_uid,
            "actor_alias": n01,
            "actor_kind": primary_act.actor_kind,
            "observed_action": primary_act.action,
        },
        "correlated_ocsf_events": correlated_events,
        "path_context": {
            "tier0_reachability": {
                "status": reach_status,
                "hops": obs_hops,
                "horizon": 5,
                "nearest_tier0_alias": nearest_t0_alias,
                "nearest_tier0_kind": nearest_t0_kind,
                "on_min_cut": bool(remediation_candidates),
            },
            "best_path": best_path_aliased,
            "traversal_chain": traversal_chain,
            "trust_edge_age_hours": round(min_age_hours, 1),
            "clean_source_violation": bool(obs_reachable),
            "change_provenance": {
                "linked_ticket": linked_ticket,
                "linked_pr": linked_pr,
                "speculative_gate_result": spec_gate,
            },
        },
        "remediation_candidates": remediation_candidates,
        "source_freshness": source_freshness,
        "ingestion_health": {
            "open_d4_aliases": open_d4_aliases,
            "canary_status": "MISSED" if any_stale else "OK",
        },
        "apm_context": trace.apm_context,
        "untrusted_content_features": untrusted_features,
        "actor_flags": {
            "probationary": bool(g_obs.nodes.get(actor_id).is_probationary if actor_id in g_obs.nodes else False),
            "canary_touched": False,
            "vendor_held_grant": vendor_held,
        },
        "pre_triage_policy": {
            "auto_close_permitted": auto_close_permitted,
            "routing_tier": routing_tier,
            "reasoning_effort": effort,
            "max_reasoning_tokens": max_rtok,
            "max_tool_calls": max_tools,
            "anti_dos_suppressed_page": False,
        },
    }

    return ObservedPipelineWorld(
        g_true=g_true,
        g_obs=g_obs,
        trace=trace,
        faults=fault_list,
        raw_vendor_logs=raw_logs,
        source_freshness=source_freshness,
        open_d4_ids=open_d4_ids,
        enrichment_payload=payload,
        alias_table=alias_table,
        decision_impact=decision_impact,
    )


class TriageEnv:
    """Layer F — Deterministic 9-Tool MCP Server & RLVR/GRPO Environment (§8.2, §8.3).
    Answers strictly from `G_obs` and event store as of simulated time `t`, monotonically extending positional aliases.
    """

    VALID_TOOLS = {
        "opengraph.get_node_neighborhood",
        "opengraph.check_tier0_chokepoints",
        "ocsf.get_actor_timeline",
        "idp.get_oauth_grant_metadata",
        "apm.get_entity_baseline",
        "graph.get_edge_provenance",
        "pipeline.get_source_health",
        "graph.diff_since",
        "graph.get_path_remediation_candidates",
    }

    def __init__(self, obs_world: ObservedPipelineWorld, contracts: SharedContracts) -> None:
        self.world = obs_world
        self.contracts = contracts
        self.alias_table = copy.deepcopy(obs_world.alias_table)
        self.max_tool_calls = obs_world.enrichment_payload["pre_triage_policy"]["max_tool_calls"]
        self.tool_transcript: List[Dict[str, Any]] = []

    def reset(self) -> Dict[str, Any]:
        self.alias_table = copy.deepcopy(self.world.alias_table)
        self.tool_transcript = []
        return copy.deepcopy(self.world.enrichment_payload)

    def step(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name not in self.VALID_TOOLS:
            return {"error": f"unauthorized tool '{tool_name}'"}
        if len(self.tool_transcript) >= self.max_tool_calls:
            return {"error": f"tool budget exhausted ({self.max_tool_calls})"}

        if tool_name == "pipeline.get_source_health":
            src = args.get("source_id", "okta")
            sf = next((s for s in self.world.source_freshness if s["source"] == src), None)
            res = sf or {"source": src, "lag_seconds": 30, "freshness_bound_seconds": 600, "status": "FRESH"}
        elif tool_name == "graph.get_edge_provenance":
            ga = args.get("edge_alias", "")
            eid = self.alias_table.resolve(ga)
            edge = self.world.g_obs.edges.get(eid) if eid else None
            if edge and edge._sim_collector_visible:
                res = {
                    "edge_alias": ga,
                    "kind": edge.kind,
                    "producing_collector": edge.producing_collector,
                    "first_observed_at": edge.first_observed_at,
                    "change_provenance_state": edge.change_provenance_state,
                    "linked_ticket": edge.linked_ticket,
                    "linked_pr": edge.linked_pr,
                }
            else:
                res = {"edge_alias": ga, "found": False}
        elif tool_name == "opengraph.check_tier0_chokepoints":
            res = self.world.enrichment_payload["path_context"]["tier0_reachability"]
        elif tool_name == "opengraph.get_node_neighborhood":
            na = args.get("node_alias", "N01")
            nid = self.alias_table.resolve(na)
            edges = [
                {
                    "alias": self.alias_table.reg_g(e.edge_id),
                    "kind": e.kind,
                    "from_alias": self.alias_table.reg_n(e.start),
                    "to_alias": self.alias_table.reg_n(e.end),
                    "lineage_class": e.lineage_class,
                }
                for e in self.world.g_obs.edges.values()
                if e._sim_collector_visible and (e.start == nid or e.end == nid)
            ][:10]
            res = {"center_alias": na, "edges": edges}
        elif tool_name == "ocsf.get_actor_timeline":
            na = args.get("node_alias", "N01")
            nid = self.alias_table.resolve(na)
            evts = [
                {
                    "alias": self.alias_table.reg_e(a.event_uid),
                    "source": a.source,
                    "action": a.action,
                    "t": a.t,
                }
                for a in self.world.trace.activities
                if a.actor_id == nid or a.target_id == nid
            ]
            res = {"node_alias": na, "events": evts}
        elif tool_name == "idp.get_oauth_grant_metadata":
            na = args.get("node_alias", "N01")
            res = {
                "node_alias": na,
                "vendor_held": self.world.enrichment_payload["actor_flags"]["vendor_held_grant"],
                "app_verified": False,
            }
        elif tool_name == "apm.get_entity_baseline":
            res = {"node_alias": args.get("node_alias", "N01"), "baseline_30d": self.world.trace.apm_context}
        elif tool_name == "graph.diff_since":
            res = {"node_alias": args.get("node_alias", "N01"), "mutations_count": len(self.world.trace.mutations)}
        else:
            res = {"candidates": self.world.enrichment_payload["remediation_candidates"]}

        entry = {"tool": tool_name, "args": args, "result": res, "updated_alias_bounds": self.alias_table.bounds()}
        self.tool_transcript.append(entry)
        return entry
