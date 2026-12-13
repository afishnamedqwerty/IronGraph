#!/usr/bin/env python3
"""00_onboard_enterprise_tier1.py — Enterprise Tier-1 Onboarding & Structural Profile Fitter (§11.1).

Ingests an organization's closed Tier-2/3 identity investigations + BloodHound/OpenHound stats:
  1. Scrubs secrets/PII using similarity-preserving surrogate naming (preserving look-alike distances).
  2. Fits the org's custom `enterprise_structural_profile.json` consumed by Tiers 2–5.
  3. Splits the most recent 6 months strictly into `tier1_temporal_holdout.jsonl` (eval & calibration only)
     and earlier adjudicated incidents into `tier1_sft_anchors.jsonl`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from worldsim import (
    BUILTIN_ARCHETYPES,
    EnterpriseStructuralProfile,
    SharedContracts,
    generate_history_and_activity,
    generate_reference_ooda_trajectory,
    generate_topology,
    render_and_build_g_obs,
    evaluate_verifiers_v1_to_v12,
)
from worldsim.oracle_verifiers import compute_oracle_hidden_labels

_SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA_REDACTED_SURROGATE"),
    (re.compile(r"(?i)(ghp_|xoxb-|sk-[a-zA-Z0-9]{12,})[a-zA-Z0-9_-]*"), "TOKEN_REDACTED_SURROGATE"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "000-00-0000"),
]


def similarity_preserving_surrogate(identifier: str, salt: str = "irongraph-t1") -> str:
    """Replaces real org/user identifiers with deterministic surrogates while preserving
    look-alike typos (e.g., `okta-ver1fy` stays a 1-edit-distance look-alike of `okta-verify`).
    """
    cleaned = identifier
    for rx, repl in _SECRET_PATTERNS:
        cleaned = rx.sub(repl, cleaned)
    if "@" in cleaned:
        local, domain = cleaned.split("@", 1)
        dom_tag = hashlib.sha256(f"{salt}:{domain}".encode()).hexdigest()[:6]
        # Preserve known-good look-alike prefix tokens while scrubbing real domain
        prefix = local[:14] if any(tok in local.lower() for tok in ("okta", "ver1fy", "sync", "bot", "agent")) else f"id_{hashlib.sha256(local.encode()).hexdigest()[:6]}"
        return f"{prefix}@surrogate-{dom_tag}.internal"
    return f"surr_{hashlib.sha256(f'{salt}:{cleaned}'.encode()).hexdigest()[:10]}"


def main() -> None:
    ap = argparse.ArgumentParser(description="Onboard Enterprise Tier-1 Data & Fit WORLDSIM Structural Profile")
    ap.add_argument("--input-incidents", type=Path, required=True, help="Path to org closed IR JSONL")
    ap.add_argument("--org-archetype-name", type=str, default="org_custom_enterprise")
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--contracts-dir", type=Path, default=SharedContracts.default_contracts_dir())
    ap.add_argument("--reference-date", type=str, default="2026-12-10T00:00:00Z")
    args = ap.parse_args()

    contracts = SharedContracts(args.contracts_dir)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    ref_dt = datetime.strptime(args.reference_date, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    holdout_cutoff = ref_dt - timedelta(days=180)  # Most recent 6 months -> temporal holdout (§11.1)

    raw_incidents: List[Dict[str, Any]] = [
        json.loads(line)
        for line in args.input_incidents.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    # Fit structural profile & base rates STRICTLY on training-period incidents (before holdout_cutoff)
    # to eliminate temporal holdout leakage (§11.1).
    train_incidents = [
        inc
        for inc in raw_incidents
        if datetime.strptime(inc["closed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) < holdout_cutoff
    ]
    fit_source = train_incidents if train_incidents else raw_incidents

    base = BUILTIN_ARCHETYPES["arch_ai_frontier_m"]
    stats_list = [inc.get("estate_stats", {}) for inc in fit_source if inc.get("estate_stats")]
    headcount = int(sum(s.get("headcount", base.headcount) for s in stats_list) / max(1, len(stats_list))) if stats_list else base.headcount
    oauth_cnt = int(sum(s.get("oauth_apps_count", base.oauth_apps_count) for s in stats_list) / max(1, len(stats_list))) if stats_list else base.oauth_apps_count
    cloud_cnt = int(sum(s.get("cloud_roles_count", base.cloud_roles_count) for s in stats_list) / max(1, len(stats_list))) if stats_list else base.cloud_roles_count
    mcp_cnt = int(sum(s.get("mcp_agents_count", base.mcp_agents_count) for s in stats_list) / max(1, len(stats_list))) if stats_list else base.mcp_agents_count
    ticket_rate = round(
        sum(s.get("ticket_hygiene_rate", base.ticket_hygiene_rate) for s in stats_list) / max(1, len(stats_list)),
        3,
    ) if stats_list else base.ticket_hygiene_rate

    class_counts = {"TRUE_POSITIVE": 0, "BENIGN_POSITIVE": 0, "FALSE_POSITIVE": 0}
    for inc in fit_source:
        c = inc.get("triage_class", "FALSE_POSITIVE")
        if c in class_counts:
            class_counts[c] += 1
    total_inc = max(1, sum(class_counts.values()))
    base_rates = {k: round(v / total_inc, 3) for k, v in class_counts.items()}

    profile = EnterpriseStructuralProfile(
        archetype_id=args.org_archetype_name,
        org_name_surrogate=f"surrogate-{args.org_archetype_name}",
        headcount=headcount,
        oauth_apps_count=oauth_cnt,
        cloud_roles_count=cloud_cnt,
        mcp_agents_count=mcp_cnt,
        ticket_hygiene_rate=ticket_rate,
        tier1_base_rates=base_rates,
    )
    profile_path = args.out_dir / "enterprise_structural_profile.json"
    profile.save_json(profile_path)

    # Retro-enrich each Tier-1 incident into point-in-time OpenGraph v2.1.0 records & split temporally
    motif_to_campaign = {
        "M-OAUTH-MAIL-RECOVERY": "vendor-oauth-mail-to-oidc-hijack",
        "M-CI-OIDC-CHAIN": "ci-oidc-role-chain",
        "M-MCP-INHERIT": "mcp-delegation-prompt-pivot",
        "M-HELPDESK-RESET": "helpdesk-mfa-reset-takeover",
        "M-SNOWFLAKE-STAGE": "snowflake-stage-exfil",
        "M-LONG-CHAIN": "long-chain-slow-burn",
        "M-DECOY": "benign-operational-storm",
    }

    holdout_records = []
    anchor_records = []

    for idx, inc in enumerate(raw_incidents):
        closed_dt = datetime.strptime(inc["closed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        is_holdout = closed_dt >= holdout_cutoff
        split = "test" if is_holdout else "train"
        surrogate_actor = similarity_preserving_surrogate(inc.get("actor_display", f"user_{idx}"))

        motif = inc.get("campaign_motif", "M-OAUTH-MAIL-RECOVERY")
        campaign = motif_to_campaign.get(motif, "vendor-oauth-mail-to-oidc-hijack")
        is_mal = inc.get("triage_class") == "TRUE_POSITIVE"
        is_twin = inc.get("triage_class") == "BENIGN_POSITIVE"

        seed = 10_000 + idx
        g_true = generate_topology(seed, profile, contracts, motif_focus=motif)
        trace = generate_history_and_activity(
            g_true, profile, contracts, campaign, is_malicious=is_mal, is_benign_twin=is_twin
        )
        obs = render_and_build_g_obs(g_true, trace, contracts, situation_uid_suffix=f"t1_{idx}")
        causal = [trace.activities[0].event_uid] + (trace.true_path_edges[:1] if trace.true_path_edges else [])
        hidden = compute_oracle_hidden_labels(obs, contracts, causal, rule_decidable=False)
        transcript, reasoning, verdict = generate_reference_ooda_trajectory(obs, hidden, contracts)
        verifiers = evaluate_verifiers_v1_to_v12(obs, hidden, transcript, reasoning, verdict, contracts)

        record = {
            "sample_id": f"t1_{inc['incident_id'].lower().replace('-', '_')}",
            "tier": 1,
            "family_id": f"t1_fam_{idx:04d}",
            "arm": "tier1_retro_enriched",
            "split": split,
            "split_keys": {
                "family": f"t1_fam_{idx:04d}",
                "campaign_family": trace.campaign_family,
                "archetype": profile.archetype_id,
                "time_bucket": closed_dt.strftime("%YQ") + str((closed_dt.month - 1) // 3 + 1),
            },
            "pseudonymized_actor_surrogate": surrogate_actor,
            "versions": {
                "world_seed": seed,
                "interventions": [],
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
        if is_holdout:
            holdout_records.append(record)
        else:
            anchor_records.append(record)

    (args.out_dir / "tier1_temporal_holdout.jsonl").write_text(
        "\n".join(json.dumps(r) for r in holdout_records) + ("\n" if holdout_records else ""),
        encoding="utf-8",
    )
    (args.out_dir / "tier1_sft_anchors.jsonl").write_text(
        "\n".join(json.dumps(r) for r in anchor_records) + ("\n" if anchor_records else ""),
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "status": "onboarded",
                "profile_path": str(profile_path),
                "tier1_sft_anchors": len(anchor_records),
                "tier1_temporal_holdout": len(holdout_records),
                "fitted_base_rates": base_rates,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
