use irongraph_contracts::{
    ApmContext, PreTriagePolicy, ReachabilityStatus, RoutingTier, SourceFreshnessEntry,
    TriggerType, UntrustedContentFeatureEntry,
};

const INSTRUCTION_LIKENESS_ELEVATION_THRESHOLD: f64 = 0.65;

/// Deterministic Graph-Adaptive Routing Engine (§3.2).
/// Assigns `T3` / `T2` / `T1` / `TA`, `reasoning_effort`, `max_reasoning_tokens`, `max_tool_calls`,
/// fail-closed `auto_close_permitted`, and the Prompt-Injection Anti-DoS rule.
pub struct GraphAdaptiveRouter;

impl GraphAdaptiveRouter {
    #[allow(clippy::too_many_arguments)]
    pub fn assign_policy(
        reach_status: ReachabilityStatus,
        hops: Option<usize>,
        on_min_cut: bool,
        clean_source_violation: bool,
        trust_edge_age_hours: f64,
        trigger_types: &[TriggerType],
        source_freshness: &[SourceFreshnessEntry],
        open_d4_aliases: &[String],
        apm: &ApmContext,
        untrusted_features: &[UntrustedContentFeatureEntry],
        canary_touched: bool,
        actor_probationary: bool,
    ) -> PreTriagePolicy {
        let all_fresh = source_freshness.iter().all(|s| s.status == "FRESH");
        let has_d4 = trigger_types.contains(&TriggerType::D4IngestionIntegrity)
            || !open_d4_aliases.is_empty();
        let has_d1_or_d2 = trigger_types.contains(&TriggerType::D1PathCreation)
            || trigger_types.contains(&TriggerType::D2PathTraversal);
        let has_d3 = trigger_types.contains(&TriggerType::D3PathPrecondition);
        let instruction_hit = untrusted_features
            .iter()
            .any(|u| u.features.instruction_likeness >= INSTRUCTION_LIKENESS_ELEVATION_THRESHOLD);

        // Fail-closed auto_close_permitted invariant (§1.1, §3.5)
        let auto_close_permitted = reach_status == ReachabilityStatus::Unreachable
            && all_fresh
            && !has_d4
            && trust_edge_age_hours >= 72.0
            && !actor_probationary
            && !canary_touched;

        // TA — Graph Audit (highest precedence on staleness or D4 fault)
        if reach_status == ReachabilityStatus::UnknownStale || has_d4 || !all_fresh {
            return PreTriagePolicy {
                auto_close_permitted: false,
                routing_tier: RoutingTier::TaGraphAudit,
                reasoning_effort: 0.70,
                max_reasoning_tokens: 2200,
                max_tool_calls: 5,
                anti_dos_suppressed_page: false,
            };
        }

        // T1 — Tier-0 Adjacent
        let within_2_hops = hops.map(|h| h <= 2).unwrap_or(false)
            && reach_status == ReachabilityStatus::ReachableWithinHorizon;
        if within_2_hops || clean_source_violation || on_min_cut || has_d1_or_d2 || canary_touched {
            return PreTriagePolicy {
                auto_close_permitted: false,
                routing_tier: RoutingTier::T1Tier0Adjacent,
                reasoning_effort: 0.70,
                max_reasoning_tokens: 2200,
                max_tool_calls: 5,
                anti_dos_suppressed_page: false,
            };
        }

        // T2 — Elevated
        let hops_3_to_5 = hops.map(|h| (3..=5).contains(&h)).unwrap_or(false)
            && reach_status == ReachabilityStatus::ReachableWithinHorizon;
        let elevated_by_graph_or_apm = matches!(
            reach_status,
            ReachabilityStatus::BeyondHorizon | ReachabilityStatus::Pending
        ) || hops_3_to_5
            || trust_edge_age_hours < 72.0
            || apm.max_z() >= 3.0
            || has_d3;

        if elevated_by_graph_or_apm || instruction_hit {
            // Prompt-Injection Escalation Anti-DoS Rule (§3.2):
            // High instruction_likeness elevates routing to T2 but does NOT autonomously page human queues on its own.
            let anti_dos_suppressed_page = instruction_hit && !elevated_by_graph_or_apm;
            return PreTriagePolicy {
                auto_close_permitted: false,
                routing_tier: RoutingTier::T2Elevated,
                reasoning_effort: 0.55,
                max_reasoning_tokens: 1400,
                max_tool_calls: 3,
                anti_dos_suppressed_page,
            };
        }

        // T3 — Routine Leaf
        PreTriagePolicy {
            auto_close_permitted,
            routing_tier: RoutingTier::T3RoutineLeaf,
            reasoning_effort: 0.30,
            max_reasoning_tokens: 600,
            max_tool_calls: 1,
            anti_dos_suppressed_page: false,
        }
    }
}
