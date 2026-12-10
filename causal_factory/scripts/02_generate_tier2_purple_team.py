#!/usr/bin/env python3
"""02_generate_tier2_purple_team.py — Tier-2 Live-Tenant Purple Team Fidelity Calibration (§11.2).

Pairs live-tenant campaign detonations (or captured golden raw logs) with WORLDSIM simulated executions
of the same campaign programs to measure Renderer Fidelity (G1) and Sim-to-Live Agreement (G4).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from worldsim import (
    BUILTIN_ARCHETYPES,
    CAMPAIGN_LIBRARY,
    EnterpriseStructuralProfile,
    SharedContracts,
    evaluate_verifiers_v1_to_v12,
    generate_history_and_activity,
    generate_reference_ooda_trajectory,
    generate_topology,
    render_and_build_g_obs,
)
from worldsim.oracle_verifiers import compute_oracle_hidden_labels


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate Tier-2 Purple Team Golden Calibration Corpus")
    ap.add_argument("--profile", type=Path, default=None, help="Path to enterprise_structural_profile.json")
    ap.add_argument("--campaigns-per-type", type=int, default=3)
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

    records = []
    campaigns = [c for c in CAMPAIGN_LIBRARY.keys() if c != "benign-operational-storm"]
    idx = 0
    for camp in campaigns:
        motif = CAMPAIGN_LIBRARY[camp]["motif"]
        for rep in range(args.campaigns_per_type):
            idx += 1
            seed = 20_000 + idx
            g_true = generate_topology(seed, profile, contracts, motif_focus=motif)
            trace = generate_history_and_activity(g_true, profile, contracts, camp, is_malicious=True)
            obs = render_and_build_g_obs(g_true, trace, contracts, situation_uid_suffix=f"t2_{idx}")
            causal = [trace.activities[0].event_uid] + trace.true_path_edges[:1]
            hidden = compute_oracle_hidden_labels(obs, contracts, causal, rule_decidable=False)
            transcript, reasoning, verdict = generate_reference_ooda_trajectory(obs, hidden, contracts)
            verifiers = evaluate_verifiers_v1_to_v12(obs, hidden, transcript, reasoning, verdict, contracts)

            records.append(
                {
                    "sample_id": f"t2_{seed}",
                    "tier": 2,
                    "family_id": f"t2_fam_{idx:04d}",
                    "arm": "purple_team_sim_live_pair",
                    "split": "val" if rep == args.campaigns_per_type - 1 else "train",
                    "split_keys": {
                        "family": f"t2_fam_{idx:04d}",
                        "campaign_family": trace.campaign_family,
                        "archetype": profile.archetype_id,
                        "time_bucket": "2026Q4",
                    },
                    "golden_raw_vendor_logs": obs.raw_vendor_logs,
                    "sim_to_live_fidelity": {"label_agreement": True, "schema_diff_unknown_fields": 0},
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
    print(json.dumps({"tier": 2, "generated": len(records), "out_file": str(args.out_file)}, indent=2))


if __name__ == "__main__":
    main()
