"""Shared Part IV Contract Loader & Enterprise Structural Profiles for WORLDSIM."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List
import yaml


@dataclass
class EnterpriseStructuralProfile:
    """Distribution parameters characterizing an organization's identity estate.
    Can be chosen from built-in archetypes or fitted directly from an org's Tier-1 onboarding data.
    """
    archetype_id: str = "arch_ai_frontier_m"
    org_name_surrogate: str = "acme-frontier-corp"
    headcount: int = 80
    dept_tree_depth: int = 3
    group_nesting_depth: int = 3
    avg_groups_per_user: float = 2.4
    oauth_apps_count: int = 12
    vendor_integrations_count: int = 6
    cloud_roles_count: int = 14
    gh_repos_count: int = 10
    snowflake_roles_count: int = 6
    mcp_agents_count: int = 8
    mcp_servers_count: int = 4
    pre_window_edge_fraction: float = 0.55
    ticket_hygiene_rate: float = 0.78
    motif_planting_rate: float = 0.35
    benign_replay_sequences: List[Dict[str, Any]] = field(default_factory=list)
    tier1_base_rates: Dict[str, float] = field(
        default_factory=lambda: {
            "TRUE_POSITIVE": 0.14,
            "BENIGN_POSITIVE": 0.46,
            "FALSE_POSITIVE": 0.40,
        }
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_json(cls, path: Path) -> "EnterpriseStructuralProfile":
        data = json.loads(path.read_text(encoding="utf-8"))
        return cls(**data)

    def save_json(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")


BUILTIN_ARCHETYPES: Dict[str, EnterpriseStructuralProfile] = {
    "arch_ai_frontier_m": EnterpriseStructuralProfile(
        archetype_id="arch_ai_frontier_m",
        org_name_surrogate="nebula-ai-labs",
        headcount=90,
        mcp_agents_count=12,
        mcp_servers_count=5,
        oauth_apps_count=14,
        cloud_roles_count=16,
    ),
    "arch_finserv_l": EnterpriseStructuralProfile(
        archetype_id="arch_finserv_l",
        org_name_surrogate="meridian-capital-sys",
        headcount=120,
        group_nesting_depth=4,
        snowflake_roles_count=12,
        ticket_hygiene_rate=0.88,
        mcp_agents_count=6,
    ),
    "arch_hyperscaler_xl": EnterpriseStructuralProfile(
        archetype_id="arch_hyperscaler_xl",
        org_name_surrogate="stratos-cloud-corp",
        headcount=140,
        cloud_roles_count=22,
        gh_repos_count=18,
        vendor_integrations_count=10,
        pre_window_edge_fraction=0.65,
    ),
    "arch_saas_growth": EnterpriseStructuralProfile(
        archetype_id="arch_saas_growth",
        org_name_surrogate="kestrel-saas-io",
        headcount=65,
        oauth_apps_count=18,
        vendor_integrations_count=12,
        ticket_hygiene_rate=0.62,
    ),
}


class SharedContracts:
    """Loads the exact Part IV contracts shared between Rust production services and WORLDSIM."""

    @staticmethod
    def _resolve(contracts_dir: Path, primary: str, fallback: str) -> Path:
        p = contracts_dir / primary
        return p if p.exists() else contracts_dir / fallback

    def __init__(self, contracts_dir: Path) -> None:
        self.contracts_dir = contracts_dir
        self.manifest: Dict[str, Any] = yaml.safe_load(
            self._resolve(contracts_dir, "manifest.yaml", "manifest.v2.1.yaml").read_text(encoding="utf-8")
        )
        self.esr: Dict[str, Any] = yaml.safe_load(
            self._resolve(contracts_dir, "esr.yaml", "esr.v2.1.yaml").read_text(encoding="utf-8")
        )
        self.collectors: Dict[str, Any] = yaml.safe_load(
            self._resolve(contracts_dir, "collector_models.yaml", "collector_models.v1.2.yaml").read_text(encoding="utf-8")
        )
        self.freshness: Dict[str, Any] = yaml.safe_load(
            self._resolve(contracts_dir, "freshness_registry.yaml", "freshness_registry.v1.3.yaml").read_text(encoding="utf-8")
        )
        self.awf: Dict[str, Any] = yaml.safe_load(
            self._resolve(contracts_dir, "awf_registry.yaml", "awf_registry.v1.1.yaml").read_text(encoding="utf-8")
        )
        self.tier0: Dict[str, Any] = yaml.safe_load(
            self._resolve(contracts_dir, "tier0_registry.yaml", "tier0_registry.v2.2.yaml").read_text(encoding="utf-8")
        )
        self.verdict_schema: Dict[str, Any] = json.loads(
            self._resolve(contracts_dir, "verdict_schema.json", "verdict_schema.v2.1.json").read_text(encoding="utf-8")
        )
        self.summarizer_schema: Dict[str, Any] = json.loads(
            self._resolve(contracts_dir, "summarizer_schema.json", "summarizer_schema.v2.1.json").read_text(encoding="utf-8")
        )
        self.system_prompt: str = self._resolve(
            contracts_dir, "system_prompt.v8.0.0.txt", "system_prompt.txt"
        ).read_text(encoding="utf-8")

        self.esr_by_kind: Dict[str, Dict[str, Any]] = {
            e["kind"]: e for e in self.esr["edges"]
        }
        self.collectors_by_id: Dict[str, Dict[str, Any]] = {
            c["collector_id"]: c for c in self.collectors["collectors"]
        }
        self.collectors_by_source: Dict[str, Dict[str, Any]] = {
            c["source"]: c for c in self.collectors["collectors"]
        }
        self.tier0_classes = set(self.tier0["tier0_asset_classes"])

    def is_control_edge(self, kind: str) -> bool:
        base = kind.split(":")[0]
        spec = self.esr_by_kind.get(base)
        return bool(spec and spec.get("is_control_edge", False))

    def lineage_class(self, kind: str) -> str:
        base = kind.split(":")[0]
        spec = self.esr_by_kind.get(base)
        return spec["lineage_class"] if spec else "SHARED_HUB"

    def freshness_bound(self, source: str) -> int:
        return int(
            self.freshness["sources"]
            .get(source, {})
            .get("freshness_bound_seconds", 600)
        )

    def is_tier0_node(self, kinds: List[str]) -> bool:
        return any(k in self.tier0_classes for k in kinds)

    @staticmethod
    def default_contracts_dir() -> Path:
        return Path(__file__).resolve().parents[2] / "contracts"
