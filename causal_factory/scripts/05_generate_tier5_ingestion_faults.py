#!/usr/bin/env python3
"""05_generate_tier5_ingestion_faults.py — Tier-5 Ingestion Fault & Graph-Audit Corpus (§11.5).

Generates both Integrity Triage and Fault-Aware Security Triage trajectories across all 16
WORLDSIM fault codes (`DROP`, `DELAY`, `REORDER`, `DUPLICATE`, `SCHEMA_DRIFT`, `PARSER_BUG`,
`ER_MERGE`, `ER_SPLIT`, `ATTRIBUTE_SPOOF`, `COLLECTOR_OUTAGE`, `PARTIAL_PAGINATION`,
`PERMISSION_DRIFT`, `CROSS_COLLECTOR_SKEW`, `CLOCK_SKEW`, `TIER0_MISCLASS`, `CACHE_HORIZON`)
with exact `G_true - G_obs` `decision_impact` labels and V11 ingestion-audit verification.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from worldsim import (
    ALL_FAULT_CODES,
    BUILTIN_ARCHETYPES,
    CAMPAIGN_LIBRARY,
    EnterpriseStructuralProfile,
    FaultRecord,
    SharedContracts,
    evaluate_verifiers_v1_to_v12,
    generate_history_and_activity,
    generate_reference_ooda_trajectory,
    generate_topology,
    render_and_build_g_obs,
)
from worldsim.oracle_verifiers import compute_oracle_hidden_labels


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate Tier-5 Ingestion Fault & Audit Corpus")
    ap.add_argument("--profile", type=Path, default=None, help="Path to enterprise_structural_profile.json")
    ap.add_argument("--samples-per-fault", type=int, default=2, help="Samples per fault code (x16 fault codes)")
    ap.add_argument("--out-file", type=Path, required=True)
    ap.add_argument("--contracts-dir", type=Path, default=SharedContracts.default_contracts_dir())
    args = ap.parse_args()

    contracts = SharedContracts(args.contracts_dir)
    profile = (
        EnterpriseStructuralProfile.from_json(args.profile)
        if args.profile and args.profile.exists()
        else BUILTIN_ARCHETYPES["arch_ai_frontier_m"]
    )
    args.out_file.parent.mkdir(parents=True, exist_ok=True)

    campaigns = [c for c in CAMPAIGN_LIBRARY.keys() if c != "benign-operational-storm"]
    sources = ["google_workspace", "okta", "aws_iam", "github_enterprise", "mcp_gateway"]
    records = []
    idx = 0

    for f_idx, fault_code in enumerate(ALL_FAULT_CODES):
        for rep in range(args.samples_per_fault):
            idx += 1
            seed = 50_000 + idx
            camp = campaigns[idx % len(campaigns)]
            motif = "M-LONG-CHAIN" if fault_code == "CACHE_HORIZON" else CAMPAIGN_LIBRARY[camp]["motif"]
            src = sources[idx % len(sources)]
            task_mode = "integrity_triage" if rep % 2 == 0 else "fault_aware_security_triage"

            g_true = generate_topology(seed, profile, contracts, motif_focus=motif)
            trace = generate_history_and_activity(
                g_true, profile, contracts, camp, is_malicious=(task_mode == "fault_aware_security_triage")
            )
            fault = FaultRecord(fault_code=fault_code, source=src, params={"extra_lag_s": 1800})
            obs = render_and_build_g_obs(
                g_true, trace, contracts, faults=[fault], situation_uid_suffix=f"t5_{fault_code}_{idx}"
            )
            causal = [trace.activities[0].event_uid] + trace.true_path_edges[:1]
            hidden = compute_oracle_hidden_labels(obs, contracts, causal, rule_decidable=False)
            transcript, reasoning, verdict = generate_reference_ooda_trajectory(obs, hidden, contracts)
            verifiers = evaluate_verifiers_v1_to_v12(obs, hidden, transcript, reasoning, verdict, contracts)
            if not verifiers["all_passed"]:
                continue

            split = "test" if f_idx >= 14 else ("val" if f_idx >= 12 else "train")
            records.append(
                {
                    "sample_id": f"t5_{fault_code.lower()}_{idx:04d}",
                    "tier": 5,
                    "family_id": f"t5_fault_{fault_code.lower()}",
                    "arm": task_mode,
                    "split": split,
                    "split_keys": {
                        "family": f"t5_fault_{fault_code.lower()}",
                        "campaign_family": trace.campaign_family,
                        "archetype": profile.archetype_id,
                        "time_bucket": "2026Q4",
                    },
                    "versions": {
                        "world_seed": seed,
                        "interventions": [f"do_fault(fault_code={fault_code}, source={src})"],
                        "registry_version": contracts.esr["registry_version"],
                        "manifest_version": contracts.manifest["manifest_version"],
                    },
                    "model_input": {
                        "enrichment_payload": obs.enrichment_payload,
                        "system_prompt_ref": f"prompt-v{contracts.manifest['semantic_contracts']['prompt']}",
                    },
                    "tool_transcript": transcript,
                    "trajectory": {"reasoning": reasoning, "verdict_json": verdict},
                    "verifier_results": verifiers,
                    "hidden_labels": hidden,
                }
            )

    args.out_file.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "tier": 5,
                "fault_codes_covered": len(ALL_FAULT_CODES),
                "generated": len(records),
                "out_file": str(args.out_file),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
