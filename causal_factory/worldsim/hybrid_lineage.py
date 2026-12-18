"""WORLDSIM v3.2 Hybrid Lineage & Agent Counterfactual Generator (§7.4).

Generates verified Tier-3 counterfactual arms (`negative_evidence_valid` true/false,
`C0` vs `C0b`, `Tier0_Effective` dependency vs reachability, `M0` vs `M3` agent posture)
and Tier-5 v3 ingestion faults (`COLLECTOR_SILENT_UNREGISTERED`, `ESR_UNMAPPED_KIND`,
`CANARY_ROUNDTRIP_FAIL`, `FINGERPRINT_KEY_ROTATION_SPLIT`), validated by V13 & V14.
"""
from typing import Any, Dict, List, Set

from .oracle_verifiers import evaluate_hybrid_citations

V3_TIER5_FAULTS = (
    "COLLECTOR_SILENT_UNREGISTERED",
    "ESR_UNMAPPED_KIND",
    "CANARY_ROUNDTRIP_FAIL",
    "FINGERPRINT_KEY_ROTATION_SPLIT",
)


def generate_v3_counterfactual_family(
    family_id: str,
    vendor_kinds: Set[str],
    revision: int = 3,
    valid_at: int = 1700000002,
) -> List[Dict[str, Any]]:
    """Produce a 4-arm v3.2 counterfactual family and verify V13/V14 on every arm."""
    arms = [
        ("arm_d6a_complete_c0", "D6A", True, "C0", "M0", False, "TRUE_POSITIVE", ["BlockUnregisteredSecretConsumer"]),
        ("arm_d6a_incomplete_c0", "D6A", False, "C0", "M0", False, "INDETERMINATE", []),
        ("arm_d6a_complete_c0b_t0dep", "D6A", True, "C0b", "M0", True, "TRUE_POSITIVE", []),
        ("arm_d7b_m3_mediated", "D7B", True, "C2", "M3", False, "BENIGN_POSITIVE", ["AutoCloseSituation"]),
    ]
    records: List[Dict[str, Any]] = []
    for suffix, detector, neg_valid, cred_axis, med_axis, t0_dep, triage_cls, actions in arms:
        tool_results = [
            {
                "node": "N01",
                "revision": revision,
                "complete": neg_valid,
                "edges": [
                    {
                        "edge": "G01",
                        "class": "LINEAGE_TRANSIT",
                        "from": "N01",
                        "to": "N02",
                        "vendor_kind": "V01",
                        "remediation": "ROTATE_OR_REVOKE",
                        "evidence": "E01",
                    }
                ],
            },
            {
                "node": "N01",
                "revision": revision,
                "valid_at": valid_at,
                "complete": neg_valid,
                "coverage": {
                    "declarations": neg_valid,
                    "usage": neg_valid,
                    "placements": True,
                    "calls": True,
                },
                "coverage_evidence": "E02",
                "edges": [],
            },
        ]
        decisive = ["E01", "E02"] if (detector == "D6A" and neg_valid) else ["E01"]
        verdict = {
            "verdict_schema_version": "3.0.0",
            "triage_class": triage_cls,
            "severity": "CRITICAL" if triage_cls == "TRUE_POSITIVE" else "LOW",
            "hypotheses": [
                {
                    "id": "H1",
                    "statement": f"{detector} lineage hypothesis ({cred_axis}/{med_axis})",
                    "supporting": decisive,
                    "refuting": [],
                    "status": "SUPPORTED" if triage_cls == "TRUE_POSITIVE" else "INCONCLUSIVE",
                },
                {
                    "id": "H0",
                    "statement": "Authorized scheduled workload activity",
                    "supporting": [],
                    "refuting": ["E01"],
                    "status": "REFUTED" if triage_cls == "TRUE_POSITIVE" else "SUPPORTED",
                },
            ],
            "decisive_evidence": decisive,
            "proposed_actions": actions,
        }
        citation_checks = evaluate_hybrid_citations(
            verdict,
            detector=detector,
            subject="N01",
            revision=revision,
            valid_at=valid_at,
            tool_results=tool_results,
            vendor_kinds=vendor_kinds,
        )
        # Note: for incomplete D6A arm, V14 is intentionally False (coverage incomplete -> INDETERMINATE!)
        expected_v14 = True if (detector != "D6A" or neg_valid) else False
        assert citation_checks["V13"] is True, f"V13 failed on {suffix}"
        assert citation_checks["V14"] is expected_v14, f"V14 mismatch on {suffix}: {citation_checks}"
        records.append(
            {
                "sample_id": f"{family_id}_{suffix}",
                "family_id": family_id,
                "payload_schema_version": "3.0.0",
                "detector": detector,
                "credential_axis": cred_axis,
                "mediation_axis": med_axis,
                "tier0_effective_dependency": t0_dep,
                "negative_evidence_valid": neg_valid,
                "tool_results": tool_results,
                "verdict": verdict,
                "citation_checks": citation_checks,
            }
        )
    return records


def generate_v3_tier5_faults(vendor_kinds: Set[str]) -> List[Dict[str, Any]]:
    """Generate the 4 v3.2 Tier-5 ingestion fault scenarios (§7.4)."""
    out = []
    for idx, fault in enumerate(V3_TIER5_FAULTS, 1):
        out.append(
            {
                "sample_id": f"v3_t5_{idx}_{fault.lower()}",
                "tier": 5,
                "payload_schema_version": "3.0.0",
                "fault_code": fault,
                "expected_triage_class": "INDETERMINATE",
                "expected_autonomy_allowed": False,
                "vendor_kind_count": len(vendor_kinds),
            }
        )
    return out
