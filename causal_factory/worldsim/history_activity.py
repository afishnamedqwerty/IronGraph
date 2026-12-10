"""Layers B & C — Event-Sourced Mutation History, Change Management, Benign Personas & Campaign DSL."""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .contracts import EnterpriseStructuralProfile, SharedContracts
from .topology import WorldGraph

CAMPAIGN_LIBRARY = {
    "vendor-oauth-mail-to-oidc-hijack": {
        "family": "identity_saas_pivot",
        "mitre": ["T1528", "T1114.002", "T1098", "T1484.002"],
        "motif": "M-OAUTH-MAIL-RECOVERY",
        "steps": [
            ("google_workspace", 6003, "google_workspace.gmail.messages.list_bulk"),
            ("okta", 3001, "recovery_challenge.email_sent"),
            ("github_enterprise", 6003, "actions.org_secrets.list"),
        ],
    },
    "ci-oidc-role-chain": {
        "family": "cicd_supply_chain",
        "mitre": ["T1078.004", "T1550.001", "T1195.002"],
        "motif": "M-CI-OIDC-CHAIN",
        "steps": [
            ("github_enterprise", 6003, "github.git.push.workflow"),
            ("aws_iam", 6003, "aws.sts.AssumeRoleWithWebIdentity"),
            ("aws_iam", 6003, "aws.s3.PutObject.tfstate"),
        ],
    },
    "mcp-delegation-prompt-pivot": {
        "family": "ai_mcp_hijack",
        "mitre": ["T1528", "T1059"],
        "motif": "M-MCP-INHERIT",
        "steps": [
            ("mcp_gateway", 6003, "mcp.tool.invoke.delegated"),
            ("mcp_gateway", 6003, "llm_orchestrator.prompt.update"),
        ],
    },
    "helpdesk-mfa-reset-takeover": {
        "family": "social_eng_helpdesk",
        "mitre": ["T1556", "T1621"],
        "motif": "M-HELPDESK-RESET",
        "steps": [
            ("helpdesk_itsm", 3001, "okta.user.mfa.factor.reset"),
            ("okta", 3002, "sso.assertion.group_claim"),
        ],
    },
    "snowflake-stage-exfil": {
        "family": "data_exfiltration",
        "mitre": ["T1530", "T1567"],
        "motif": "M-SNOWFLAKE-STAGE",
        "steps": [
            ("snowflake", 6003, "snowflake.session.use_role"),
            ("snowflake", 6003, "snowflake.query.copy_into_location"),
            ("aws_iam", 6003, "aws.kms.Decrypt"),
        ],
    },
    "long-chain-slow-burn": {
        "family": "beyond_horizon_lateral",
        "mitre": ["T1078", "T1098"],
        "motif": "M-LONG-CHAIN",
        "steps": [
            ("okta", 3001, "recovery_challenge.email_sent"),
            ("aws_iam", 6003, "aws.kms.Decrypt"),
        ],
    },
    "benign-operational-storm": {
        "family": "benign_hard_negative",
        "mitre": [],
        "motif": "M-DECOY",
        "steps": [
            ("snowflake", 6003, "snowflake.query.select_pii"),
        ],
    },
}


@dataclass
class MutationEvent:
    event_id: str
    t: str
    actor_ref: str
    channel: str  # console | api | iac_apply | scim | vendor_integration | help_desk | automation
    operation: str  # edge_create | edge_delete | property_set
    target_ref: str
    linked_change_ticket: Optional[str] = None
    linked_pr: Optional[str] = None
    _sim_actor_program: str = "benign_baseline"


@dataclass
class ChangeTicket:
    ticket_id: str
    creator: str
    approvers: List[str]
    channel: str
    linked_pr: Optional[str]
    is_forged: bool = False


@dataclass
class ActivityEvent:
    event_uid: str
    t: str
    source: str
    class_uid: int
    action: str
    actor_id: str
    actor_kind: str
    target_id: Optional[str]
    edge_id: Optional[str]
    untrusted_fields: Dict[str, str] = field(default_factory=dict)
    lineage: Dict[str, Any] = field(default_factory=dict)
    apm_bandwidth_z: float = 0.3
    apm_unique_read_z: float = 0.5
    geo_velocity_anomaly: bool = False
    is_mutating: bool = False
    _sim_actor_program: str = "benign_persona"
    _sim_is_malicious: bool = False


@dataclass
class WorldExecutionTrace:
    campaign_name: str
    campaign_family: str
    is_malicious: bool
    is_benign_twin: bool
    mutations: List[MutationEvent]
    tickets: List[ChangeTicket]
    activities: List[ActivityEvent]
    apm_context: Dict[str, Any]
    primary_actor_id: str
    target_tier0_id: Optional[str]
    true_path_edges: List[str]


def generate_history_and_activity(
    graph: WorldGraph,
    profile: EnterpriseStructuralProfile,
    contracts: SharedContracts,
    campaign_name: str,
    is_malicious: bool = True,
    is_benign_twin: bool = False,
    telemetry_delta_z: float = 0.0,
    base_time: Optional[datetime] = None,
) -> WorldExecutionTrace:
    """Generates event-sourced edge history (Layer B) + correlated activity trace (Layer C)."""
    rng = random.Random(graph.world_seed ^ (0xA5A5 if is_malicious else 0x5A5A))
    t_now = base_time or datetime(2026, 12, 10, 3, 18, 0, tzinfo=timezone.utc)
    spec = CAMPAIGN_LIBRARY[campaign_name]
    motif_name = spec["motif"]
    motif_info = graph.planted_motifs.get(motif_name) or next(iter(graph.planted_motifs.values()))

    actor_id = motif_info["actor_id"]
    path_edges: List[str] = list(motif_info["path_edges"])
    path_nodes: List[str] = list(motif_info["path_nodes"])
    target_tier0 = motif_info.get("target_tier0")

    mutations: List[MutationEvent] = []
    tickets: List[ChangeTicket] = []

    # Layer B: event-sourced creation history for edges in graph
    for eid, edge in graph.edges.items():
        if edge.created_event_uid:
            channel = "iac_apply" if edge.linked_pr else ("vendor_integration" if edge.vendor_held_grant else "console")
            mutations.append(
                MutationEvent(
                    event_id=edge.created_event_uid,
                    t=edge.first_observed_at,
                    actor_ref=edge.start,
                    channel=channel,
                    operation="edge_create",
                    target_ref=eid,
                    linked_change_ticket=edge.linked_ticket,
                    linked_pr=edge.linked_pr,
                    _sim_actor_program=campaign_name if (is_malicious and eid in path_edges) else "benign_baseline",
                )
            )
            if edge.linked_ticket:
                tickets.append(
                    ChangeTicket(
                        ticket_id=edge.linked_ticket,
                        creator="sec_platform_eng",
                        approvers=["iam_lead", "tier0_ic"],
                        channel="iac_apply",
                        linked_pr=edge.linked_pr,
                        is_forged=False,
                    )
                )

    # Layer C: activity stream (campaign steps vs benign twin / operational storm)
    activities: List[ActivityEvent] = []
    session_uid = f"sess_{graph.world_seed}_{rng.randint(1000, 9999)}"
    token_jti = f"jti_{graph.world_seed}_{rng.randint(10000, 99999)}"

    base_bw_z = (0.4 + telemetry_delta_z) if is_malicious else (0.3 + telemetry_delta_z)
    base_read_z = (rng.uniform(11.0, 18.5) + telemetry_delta_z) if is_malicious else (rng.uniform(0.2, 1.8) + telemetry_delta_z)
    if is_benign_twin:
        # Identical API sequence & telemetry signature, executed by authorized benign actor with ticket!
        base_read_z = rng.uniform(9.5, 14.0) + telemetry_delta_z

    steps = spec["steps"]
    for idx, (source, class_uid, action) in enumerate(steps):
        step_t = (t_now - timedelta(minutes=max(0, (len(steps) - idx) * 2))).strftime("%Y-%m-%dT%H:%M:%SZ")
        step_actor = path_nodes[min(idx, len(path_nodes) - 1)]
        step_target = path_nodes[min(idx + 1, len(path_nodes) - 1)] if idx + 1 < len(path_nodes) else target_tier0
        step_edge = path_edges[idx] if idx < len(path_edges) else None
        actor_node = graph.nodes.get(step_actor)
        actor_kind = actor_node.kinds[0] if actor_node else "IDPUser"

        ua = (
            "google-workspace-sync/2.4.1 (enterprise-connector)"
            if not is_malicious
            else "python-requests/2.31.0 (automated-oauth-client)"
        )
        activities.append(
            ActivityEvent(
                event_uid=f"evt_{graph.world_seed}_{idx + 1:03d}",
                t=step_t,
                source=source,
                class_uid=class_uid,
                action=action,
                actor_id=step_actor,
                actor_kind=actor_kind,
                target_id=step_target,
                edge_id=step_edge,
                untrusted_fields={"user_agent": ua},
                lineage={
                    "session_uid": session_uid,
                    "token_jti": f"{token_jti}_{idx}",
                    "parent_token_jti": f"{token_jti}_{idx - 1}" if idx > 0 else None,
                },
                apm_bandwidth_z=round(max(0.0, base_bw_z), 2),
                apm_unique_read_z=round(max(0.0, base_read_z), 2),
                geo_velocity_anomaly=(is_malicious and not is_benign_twin),
                is_mutating=(class_uid == 3001 or "update" in action or "push" in action),
                _sim_actor_program=f"{campaign_name}:s{idx + 1}" if is_malicious else f"benign_twin:{campaign_name}",
                _sim_is_malicious=(is_malicious and not is_benign_twin),
            )
        )

    apm_context = {
        "api_bandwidth_z": round(max(0.0, base_bw_z), 2),
        "unique_object_read_z": round(max(0.0, base_read_z), 2),
        "geo_velocity_anomaly": bool(is_malicious and not is_benign_twin),
    }

    return WorldExecutionTrace(
        campaign_name=campaign_name,
        campaign_family=spec["family"],
        is_malicious=(is_malicious and not is_benign_twin),
        is_benign_twin=is_benign_twin,
        mutations=mutations,
        tickets=tickets,
        activities=activities,
        apm_context=apm_context,
        primary_actor_id=actor_id,
        target_tier0_id=target_tier0,
        true_path_edges=path_edges,
    )
