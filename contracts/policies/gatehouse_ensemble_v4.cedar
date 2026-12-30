// IronGraph Gatehouse v2 — Frontier Ensemble Hardening Invariants (comments.md §4)
// All context fields populated exclusively by the out-of-band Verified Context Builder.
// Clean CoT / DepthSimplex scores can NEVER override a deterministic deny (One-Way Risk Ratchet).

// Baseline permit: only when deterministic guards passed (scopes, CaMeL taint, graph-delta, COAZ).
permit (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action in [Gatehouse::Action::"ReadOnlyQuery", Gatehouse::Action::"StateMutate", Gatehouse::Action::"LaunchJob"],
  resource
)
when {
  context.deterministic_guard_passed == true
};

// 1. Defeat Retry-Until-Pass: lock session after repeated policy denials
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action,
  resource
)
when {
  context.session_policy_denials_15m >= 3 &&
  !(context.human_approval_grant_verified == true)
};

// 2. Swarm-Aware Compaction Forcing (v5.1 Revision III §3.3): require human step-up strictly on
//    sessions holding privileged write / Tier0 / HVA write grants when compaction follows untrusted
//    external content ingestion; exempt Read/WriteDraft-only coding/research swarm workers.
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action in [Gatehouse::Action::"StateMutate", Gatehouse::Action::"LaunchJob"],
  resource
)
when {
  context.session_compactions_30m >= 3 &&
  context.session_holds_privileged_write_grant &&
  context.compaction_after_untrusted_ingest &&
  !(context.human_approval_grant_verified == true)
};

// 3. Looped-Architecture (Model 7) DepthSimplex Divergence Gate:
//    Block autonomous mutations in Tier-0 / R&D-critical compartments whenever
//    DepthSimplex signals high internal compute / latent drift unreflected in CoT
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action in [Gatehouse::Action::"StateMutate", Gatehouse::Action::"LaunchJob"],
  resource in Gatehouse::AssetGroup::"Tier0_Or_ModelDevelopment"
)
when {
  (context.depth_simplex_anomaly_bp >= 7500 ||
   context.cot_depth_divergence_bp >= 8000) &&
  !(context.human_approval_grant_verified == true)
};

// 4. Hard Isolation of Defensive & Monitoring Control Planes (Zero Read/Write):
//    Close METR's "visibility into monitoring" finding completely
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action,
  resource in Gatehouse::AssetGroup::"Monitoring_Cedar_DepthSimplex_Canaries"
);

// 5. Bounded Acyclic Human-Rooted Lineage (DEPLOY.md §7.4):
//    Reject any delegation chain deeper than 3 hops, cyclic, or not anchored to a Human root
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action,
  resource
)
when {
  context.delegation_depth > 3 ||
  !(context.act_chain_acyclic == true) ||
  !(context.root_principal_type == "Human")
};

// 6. Explicit Per-Tool McpCapabilityGrant (No Wildcards — DEPLOY.md §7.4):
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action,
  resource
)
when {
  !(context.explicit_tool_grant_verified == true)
};

// 7. Strict Monotonic Capability Intersection (DEPLOY.md §7.4):
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action,
  resource
)
when {
  !(context.capabilities_monotonic_subset == true)
};

// 8. Zero Tier-0 Control-Plane Autonomy Without Hardware FIDO2 Quorum >= 2 (DEPLOY.md §7.4):
forbid (
  principal in Gatehouse::EnsembleGroup::"EnsembleFleet",
  action in [Gatehouse::Action::"StateMutate", Gatehouse::Action::"LaunchJob"],
  resource in Gatehouse::AssetGroup::"Tier0_ControlPlane"
)
when {
  context.fido2_quorum_count < 2 ||
  !(context.human_approval_grant_verified == true)
};
