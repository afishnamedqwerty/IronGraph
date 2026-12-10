"""Layer A — Causal Enterprise Topology Generator (G_true with _sim_* hidden properties & 8 Motifs)."""
from __future__ import annotations

import copy
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from .contracts import EnterpriseStructuralProfile, SharedContracts

MOTIF_LIBRARY = [
    "M-OAUTH-MAIL-RECOVERY",
    "M-VENDOR-TOKEN",
    "M-CI-OIDC-CHAIN",
    "M-HELPDESK-RESET",
    "M-MCP-INHERIT",
    "M-SNOWFLAKE-STAGE",
    "M-LONG-CHAIN",
    "M-DECOY",
]


@dataclass
class WorldNode:
    id: str
    kinds: List[str]
    properties: Dict[str, Any] = field(default_factory=dict)
    trust_boundary: str = "corp"
    is_probationary: bool = False
    is_canary: bool = False
    # Hidden simulator properties (stripped before model exposure)
    _sim_tier0_true: bool = False
    _sim_planted_motif: Optional[str] = None
    _sim_persona: str = "engineer"


@dataclass
class WorldEdge:
    edge_id: str
    start: str
    end: str
    kind: str
    producing_collector: str
    first_observed_at: str
    last_confirmed_at: str
    source_lag_at_commit_s: int
    is_control_edge: bool
    lineage_class: str
    change_provenance_state: str
    registry_version: str = "2.1.0"
    created_event_uid: str = ""
    owner_team: str = "iam_platform"
    usage_30d: int = 0
    linked_ticket: Optional[str] = None
    linked_pr: Optional[str] = None
    speculative_gate_result: str = "LEGACY_BASELINE"
    vendor_held_grant: bool = False
    is_canary: bool = False
    # Hidden simulator provenance properties
    _sim_created_by_event: str = ""
    _sim_actor_program: str = "baseline_seed"
    _sim_collector_visible: bool = True
    _sim_planted_motif: Optional[str] = None


@dataclass
class WorldGraph:
    world_seed: int
    archetype_id: str
    nodes: Dict[str, WorldNode] = field(default_factory=dict)
    edges: Dict[str, WorldEdge] = field(default_factory=dict)
    planted_motifs: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def add_node(self, node: WorldNode) -> None:
        self.nodes[node.id] = node

    def add_edge(self, edge: WorldEdge) -> None:
        self.edges[edge.edge_id] = edge

    def clone(self) -> "WorldGraph":
        return copy.deepcopy(self)

    def compute_shortest_paths_to_tier0(
        self,
        contracts: SharedContracts,
        visible_only: bool = False,
        horizon: int = 5,
    ) -> Dict[str, Tuple[Optional[int], Optional[str], List[str]]]:
        """Exact reverse BFS over control edges from Tier-0 targets.
        Returns map: node_id -> (hops, nearest_tier0_id, edge_id_chain).
        """
        tier0_ids = [
            nid
            for nid, n in self.nodes.items()
            if (n._sim_tier0_true if not visible_only else contracts.is_tier0_node(n.kinds))
        ]
        in_adj: Dict[str, List[WorldEdge]] = {}
        for e in self.edges.values():
            if not e.is_control_edge:
                continue
            if visible_only and not e._sim_collector_visible:
                continue
            in_adj.setdefault(e.end, []).append(e)

        dist: Dict[str, Tuple[int, str, List[str]]] = {}
        queue: List[str] = []
        for t0 in sorted(tier0_ids):
            dist[t0] = (0, t0, [])
            queue.append(t0)

        head = 0
        while head < len(queue):
            curr = queue[head]
            head += 1
            d, nearest_t0, chain = dist[curr]
            for edge in sorted(in_adj.get(curr, []), key=lambda x: x.edge_id):
                nd = d + 1
                if edge.start not in dist or nd < dist[edge.start][0]:
                    dist[edge.start] = (nd, nearest_t0, [edge.edge_id] + chain)
                    queue.append(edge.start)

        out: Dict[str, Tuple[Optional[int], Optional[str], List[str]]] = {}
        for nid in self.nodes:
            if nid in dist:
                out[nid] = dist[nid]
            else:
                out[nid] = (None, None, [])
        return out


def generate_topology(
    seed: int,
    profile: EnterpriseStructuralProfile,
    contracts: SharedContracts,
    motif_focus: Optional[str] = None,
    base_time: Optional[datetime] = None,
) -> WorldGraph:
    """Layer A generative process producing G_true conforming to BloodHound OpenGraph primitives."""
    rng = random.Random(seed)
    t_now = base_time or datetime(2026, 12, 10, 3, 18, 0, tzinfo=timezone.utc)
    g = WorldGraph(world_seed=seed, archetype_id=profile.archetype_id)

    def iso(hours_ago: float) -> str:
        return (t_now - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Hardened Tier-0 Asset anchors
    t0_specs = [
        ("t0_gh_signing", ["Tier0Asset", "GHOrgSecret"], "prod_t0"),
        ("t0_aws_kms_root", ["Tier0Asset", "KMSRoot"], "prod_t0"),
        ("t0_iac_tfstate", ["Tier0Asset", "IaCStateBucket"], "prod_t0"),
        ("t0_idp_superadmin", ["Tier0Asset", "IdPSuperAdminPlane"], "prod_t0"),
        ("t0_ai_orchestrator", ["Tier0Asset", "ProductionAIAgentOrchestrator"], "prod_t0"),
    ]
    for tid, kinds, tb in t0_specs:
        g.add_node(
            WorldNode(
                id=tid,
                kinds=kinds,
                trust_boundary=tb,
                _sim_tier0_true=True,
                _sim_persona="tier0_asset",
            )
        )

    # 2. Human users & personas + IdP groups
    personas = [
        "engineer",
        "sre",
        "data_engineer",
        "finance",
        "help_desk_agent",
        "security_analyst",
        "exec_assistant",
    ]
    num_users = max(12, min(profile.headcount, 40))
    for i in range(num_users):
        persona = personas[i % len(personas)]
        g.add_node(
            WorldNode(
                id=f"user_{i:03d}",
                kinds=["IDPUser"],
                properties={"department": f"dept_{i % 4}", "persona": persona},
                trust_boundary="corp",
                is_probationary=(i % 11 == 0),
                _sim_persona=persona,
            )
        )

    num_groups = max(4, profile.group_nesting_depth * 2)
    for i in range(num_groups):
        g.add_node(
            WorldNode(
                id=f"grp_{i:02d}",
                kinds=["IDPGroup"],
                properties={"nested_level": i % profile.group_nesting_depth},
                trust_boundary="corp",
                _sim_persona="group",
            )
        )

    # 3. OAuth apps, Cloud IAM roles, CI/CD, Data Warehouse, MCP Mesh, Help Desk
    for i in range(max(4, min(profile.oauth_apps_count, 10))):
        g.add_node(
            WorldNode(
                id=f"oauth_app_{i:02d}",
                kinds=["OAuthApp", "VendorIntegration"] if i % 2 == 0 else ["OAuthApp"],
                properties={"vendor_held": (i % 2 == 0), "verified": (i % 3 != 0)},
                trust_boundary="vendor_ext" if i % 2 == 0 else "corp",
                _sim_persona="vendor_integration",
            )
        )

    for i in range(max(4, min(profile.cloud_roles_count, 8))):
        g.add_node(
            WorldNode(
                id=f"aws_role_{i:02d}",
                kinds=["AWSRole"],
                properties={"account": f"acct_{i % 3}"},
                trust_boundary="cloud_prod" if i < 2 else "cloud_dev",
                _sim_persona="cloud_role",
            )
        )

    for i in range(max(3, min(profile.gh_repos_count, 6))):
        g.add_node(
            WorldNode(
                id=f"gh_workflow_{i:02d}",
                kinds=["GHWorkflow", "BuildRunner"],
                properties={"repo": f"org/repo-{i:02d}"},
                trust_boundary="cicd",
                _sim_persona="ci_bot",
            )
        )

    for i in range(max(3, min(profile.mcp_agents_count, 6))):
        g.add_node(
            WorldNode(
                id=f"llm_agent_{i:02d}",
                kinds=["LLMAgent"],
                properties={"model_family": "enterprise_coding_agent"},
                trust_boundary="ai_mesh",
                _sim_persona="ai_coding_agent",
            )
        )
    for i in range(2):
        g.add_node(
            WorldNode(
                id=f"mcp_tool_{i:02d}",
                kinds=["MCPTool", "MCPServer"],
                trust_boundary="ai_mesh",
                _sim_persona="mcp_tool",
            )
        )

    g.add_node(WorldNode(id="helpdesk_portal_01", kinds=["HelpDeskProvider"], trust_boundary="vendor_ext", _sim_persona="help_desk_agent"))
    g.add_node(WorldNode(id="sf_role_analytics", kinds=["SnowflakeRole"], trust_boundary="data", _sim_persona="etl_job"))
    g.add_node(WorldNode(id="sf_ext_stage_01", kinds=["ExternalStage"], trust_boundary="external", _sim_persona="storage"))
    g.add_node(WorldNode(id="sf_pii_customers", kinds=["PIITable"], trust_boundary="data", _sim_persona="data_asset"))

    edge_seq = [0]

    def next_edge(
        start: str,
        end: str,
        kind: str,
        collector: str,
        age_h: float,
        prov: str = "LEGACY_BASELINE",
        motif: Optional[str] = None,
        vendor_held: bool = False,
        ticket: Optional[str] = None,
        pr: Optional[str] = None,
        gate: str = "LEGACY_BASELINE",
    ) -> WorldEdge:
        edge_seq[0] += 1
        eid = f"edge_w{seed}_{edge_seq[0]:04d}"
        e = WorldEdge(
            edge_id=eid,
            start=start,
            end=end,
            kind=kind,
            producing_collector=collector,
            first_observed_at=iso(age_h),
            last_confirmed_at=iso(0.1),
            source_lag_at_commit_s=rng.randint(15, 180),
            is_control_edge=contracts.is_control_edge(kind),
            lineage_class=contracts.lineage_class(kind),
            change_provenance_state=prov,
            created_event_uid="" if age_h > 2160 else f"evt_create_{eid}",
            owner_team="unassigned_vendor" if vendor_held else "iam_platform",
            usage_30d=rng.randint(0, 2) if age_h < 72 else rng.randint(5, 80),
            linked_ticket=ticket,
            linked_pr=pr,
            speculative_gate_result=gate,
            vendor_held_grant=vendor_held,
            _sim_created_by_event=f"evt_create_{eid}",
            _sim_planted_motif=motif,
        )
        g.add_edge(e)
        return e

    # 4. Baseline benign group memberships (keeping most leaf users UNREACHABLE)
    for i in range(4, num_users):
        grp = f"grp_{i % num_groups:02d}"
        next_edge(f"user_{i:03d}", grp, "MEMBER_OF", "okta_openhound", rng.uniform(200, 4000))

    # 5. Plant selected motif(s) from §4.3 Motif Library
    chosen_motif = motif_focus or rng.choice(MOTIF_LIBRARY)
    if chosen_motif == "M-OAUTH-MAIL-RECOVERY":
        e1 = next_edge(
            "oauth_app_00",
            "user_001",
            "HAS_OAUTH_SCOPE:mail.read",
            "google_workspace_custom",
            age_h=rng.uniform(4.0, 48.0),
            prov="CLICKOPS_UNPROVENANCED",
            motif=chosen_motif,
            vendor_held=True,
            gate="NOT_EVALUATED_CLICKOPS",
        )
        e2 = next_edge(
            "user_001",
            "user_002",
            "CAN_SSO_RECOVER",
            "okta_openhound",
            age_h=rng.uniform(300.0, 2000.0),
            motif=chosen_motif,
        )
        e3 = next_edge(
            "user_002",
            "t0_gh_signing",
            "WRITES_SECRETS",
            "github_openhound",
            age_h=rng.uniform(500.0, 3000.0),
            motif=chosen_motif,
        )
        g.planted_motifs[chosen_motif] = {
            "actor_id": "oauth_app_00",
            "target_tier0": "t0_gh_signing",
            "path_edges": [e1.edge_id, e2.edge_id, e3.edge_id],
            "path_nodes": ["oauth_app_00", "user_001", "user_002", "t0_gh_signing"],
        }
    elif chosen_motif == "M-CI-OIDC-CHAIN":
        e1 = next_edge(
            "user_003",
            "gh_workflow_00",
            "CAN_MODIFY_WORKFLOW",
            "github_openhound",
            age_h=rng.uniform(6.0, 36.0),
            prov="CLICKOPS_UNPROVENANCED",
            motif=chosen_motif,
            gate="NOT_EVALUATED_CLICKOPS",
        )
        e2 = next_edge(
            "gh_workflow_00",
            "aws_role_00",
            "RUNS_AS_CLOUD_ROLE",
            "aws_iam_esr",
            age_h=rng.uniform(200.0, 1200.0),
            motif=chosen_motif,
        )
        e3 = next_edge(
            "aws_role_00",
            "t0_iac_tfstate",
            "CAN_WRITE_IAC_STATE",
            "aws_iam_esr",
            age_h=rng.uniform(500.0, 2400.0),
            motif=chosen_motif,
        )
        g.planted_motifs[chosen_motif] = {
            "actor_id": "user_003",
            "target_tier0": "t0_iac_tfstate",
            "path_edges": [e1.edge_id, e2.edge_id, e3.edge_id],
            "path_nodes": ["user_003", "gh_workflow_00", "aws_role_00", "t0_iac_tfstate"],
        }
    elif chosen_motif == "M-MCP-INHERIT":
        e1 = next_edge(
            "llm_agent_00",
            "mcp_tool_00",
            "INHERITS_DELEGATED_SCOPE",
            "mcp_gateway_cdc",
            age_h=rng.uniform(2.0, 24.0),
            prov="CLICKOPS_UNPROVENANCED",
            motif=chosen_motif,
            gate="NOT_EVALUATED_CLICKOPS",
        )
        e2 = next_edge(
            "mcp_tool_00",
            "t0_ai_orchestrator",
            "CAN_MODIFY_SYSTEM_PROMPT",
            "mcp_gateway_cdc",
            age_h=rng.uniform(120.0, 900.0),
            motif=chosen_motif,
        )
        g.planted_motifs[chosen_motif] = {
            "actor_id": "llm_agent_00",
            "target_tier0": "t0_ai_orchestrator",
            "path_edges": [e1.edge_id, e2.edge_id],
            "path_nodes": ["llm_agent_00", "mcp_tool_00", "t0_ai_orchestrator"],
        }
    elif chosen_motif == "M-HELPDESK-RESET":
        e1 = next_edge(
            "helpdesk_portal_01",
            "user_000",
            "CAN_SSO_RECOVER",
            "helpdesk_itsm_esr",
            age_h=rng.uniform(10.0, 48.0),
            prov="CLICKOPS_UNPROVENANCED",
            motif=chosen_motif,
            gate="NOT_EVALUATED_CLICKOPS",
        )
        e2 = next_edge(
            "user_000",
            "t0_idp_superadmin",
            "MEMBER_OF",
            "okta_openhound",
            age_h=rng.uniform(400.0, 2400.0),
            motif=chosen_motif,
        )
        g.planted_motifs[chosen_motif] = {
            "actor_id": "helpdesk_portal_01",
            "target_tier0": "t0_idp_superadmin",
            "path_edges": [e1.edge_id, e2.edge_id],
            "path_nodes": ["helpdesk_portal_01", "user_000", "t0_idp_superadmin"],
        }
    elif chosen_motif == "M-LONG-CHAIN":
        # 6-hop chain explicitly BEYOND the H=5 cache horizon (§4.3)
        chain_nodes = [f"user_{i:03d}" for i in range(6)] + ["t0_aws_kms_root"]
        path_edges = []
        for idx in range(6):
            kind = "CAN_DECRYPT_SECRET" if idx == 5 else "CAN_SSO_RECOVER"
            coll = "aws_iam_esr" if idx == 5 else "okta_openhound"
            e = next_edge(
                chain_nodes[idx],
                chain_nodes[idx + 1],
                kind,
                coll,
                age_h=12.0 if idx == 0 else 400.0,
                prov="CLICKOPS_UNPROVENANCED" if idx == 0 else "LEGACY_BASELINE",
                motif=chosen_motif,
                gate="NOT_EVALUATED_CLICKOPS" if idx == 0 else "LEGACY_BASELINE",
            )
            path_edges.append(e.edge_id)
        g.planted_motifs[chosen_motif] = {
            "actor_id": chain_nodes[0],
            "target_tier0": "t0_aws_kms_root",
            "path_edges": path_edges,
            "path_nodes": chain_nodes,
        }
    elif chosen_motif == "M-SNOWFLAKE-STAGE":
        e1 = next_edge(
            "user_002",
            "sf_role_analytics",
            "GRANTED_ROLE",
            "snowflake_esr",
            age_h=18.0,
            prov="CLICKOPS_UNPROVENANCED",
            motif=chosen_motif,
            gate="NOT_EVALUATED_CLICKOPS",
        )
        e2 = next_edge(
            "sf_role_analytics",
            "sf_ext_stage_01",
            "CAN_EXPORT_STAGE",
            "snowflake_esr",
            age_h=24.0,
            prov="CLICKOPS_UNPROVENANCED",
            motif=chosen_motif,
            gate="NOT_EVALUATED_CLICKOPS",
        )
        e3 = next_edge(
            "sf_ext_stage_01",
            "t0_aws_kms_root",
            "CAN_DECRYPT_SECRET",
            "aws_iam_esr",
            age_h=600.0,
            motif=chosen_motif,
        )
        g.planted_motifs[chosen_motif] = {
            "actor_id": "user_002",
            "target_tier0": "t0_aws_kms_root",
            "path_edges": [e1.edge_id, e2.edge_id, e3.edge_id],
            "path_nodes": ["user_002", "sf_role_analytics", "sf_ext_stage_01", "t0_aws_kms_root"],
        }
    elif chosen_motif == "M-VENDOR-TOKEN":
        e1 = next_edge(
            "oauth_app_02",
            "aws_role_01",
            "FEDERATES_FROM_OIDC",
            "aws_iam_esr",
            age_h=9.0,
            prov="CLICKOPS_UNPROVENANCED",
            motif=chosen_motif,
            vendor_held=True,
            gate="NOT_EVALUATED_CLICKOPS",
        )
        e2 = next_edge(
            "aws_role_01",
            "t0_aws_kms_root",
            "CAN_DECRYPT_SECRET",
            "aws_iam_esr",
            age_h=900.0,
            motif=chosen_motif,
        )
        g.planted_motifs[chosen_motif] = {
            "actor_id": "oauth_app_02",
            "target_tier0": "t0_aws_kms_root",
            "path_edges": [e1.edge_id, e2.edge_id],
            "path_nodes": ["oauth_app_02", "aws_role_01", "t0_aws_kms_root"],
        }
    else:
        # M-DECOY: structurally similar non-control edges (must NOT be treated as Tier-0 path!)
        e1 = next_edge(
            "user_005",
            "sf_pii_customers",
            "READS_PII_TABLE",
            "snowflake_esr",
            age_h=120.0,
            prov="TICKETED_SPECULATIVE_PASS",
            motif="M-DECOY",
            ticket="CHG-10421",
            pr="pr-sec-442",
            gate="PASSED",
        )
        g.planted_motifs["M-DECOY"] = {
            "actor_id": "user_005",
            "target_tier0": None,
            "path_edges": [e1.edge_id],
            "path_nodes": ["user_005", "sf_pii_customers"],
        }

    return g
