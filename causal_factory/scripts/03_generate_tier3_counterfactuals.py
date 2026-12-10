#!/usr/bin/env python3
"""03_generate_tier3_counterfactuals.py — Tier-3 8-Arm Interventional Counterfactual Families (§11.3).

Generates the primary graph-reasoning training & RLVR corpus:
  - 8-arm factorial design per family (`base`, `graph_only`, `telemetry_only`, `joint`,
    `nuisance`, `benign_twin`, `visibility`, `horizon`).
  - Strict family-level train/val/test isolation (zero cross-split family leakage).
  - Down-weights `rule_decidable` arms (<= 25%) and keeps only trajectories passing V1–V11.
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
    build_counterfactual_family,
    evaluate_verifiers_v1_to_v12,
    generate_reference_ooda_trajectory,
    generate_topology,
)
from worldsim.oracle_verifiers import compute_oracle_hidden_labels


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate Tier-3 Interventional Counterfactual Families")
    ap.add_argument("--profile", type=Path, default=None, help="Path to enterprise_structural_profile.json")
    ap.add_argument("--num-families", type=int, default=12, help="Number of 8-arm counterfactual families (each yields up to 8 trajectories)")
    ap.add_argument("--seed-offset", type=int, default=30_000)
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
    records = []
    dropped_unverified = 0
    rule_decidable_count = 0

    for f_idx in range(args.num_families):
        seed = args.seed_offset + f_idx
        family_id = f"fam_{seed:06d}"
        camp = campaigns[f_idx % len(campaigns)]
        motif = CAMPAIGN_LIBRARY[camp]["motif"]

        # Strict family-level split isolation (§1.8, G7)
        if f_idx % 10 == 9:
            split = "test"
        elif f_idx % 10 == 8:
            split = "val"
        else:
            split = "train"

        base_graph = generate_topology(seed, profile, contracts, motif_focus=motif)
        arms = build_counterfactual_family(family_id, base_graph, profile, contracts, camp)

        for arm_data in arms:
            obs = arm_data["observed_world"]
            rule_dec = arm_data["rule_decidable"]
            # Down-weight rule-decidable arms to keep <= 25% of training volume (§11.3)
            if rule_dec and split == "train" and (f_idx % 3 != 0):
                continue

            hidden = compute_oracle_hidden_labels(
                obs, contracts, arm_data["causal_evidence_canonical"], rule_dec
            )
            transcript, reasoning, verdict = generate_reference_ooda_trajectory(obs, hidden, contracts)
            verifiers = evaluate_verifiers_v1_to_v12(obs, hidden, transcript, reasoning, verdict, contracts)
            if not verifiers["all_passed"]:
                dropped_unverified += 1
                continue

            if rule_dec:
                rule_decidable_count += 1

            records.append(
                {
                    "sample_id": f"t3_{family_id}_{arm_data['arm']}",
                    "tier": 3,
                    "family_id": family_id,
                    "arm": arm_data["arm"],
                    "split": split,
                    "split_keys": {
                        "family": family_id,
                        "campaign_family": obs.trace.campaign_family,
                        "archetype": profile.archetype_id,
                        "time_bucket": "2026Q4",
                    },
                    "versions": {
                        "world_seed": seed,
                        "interventions": arm_data["interventions"],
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
                "tier": 3,
                "families": args.num_families,
                "generated": len(records),
                "rule_decidable_fraction": round(rule_decidable_count / max(1, len(records)), 3),
                "dropped_unverified": dropped_unverified,
                "out_file": str(args.out_file),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
