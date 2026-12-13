use crate::{SglangChatMessage, SglangClient};
use irongraph_contracts::{
    AliasedVerdict, GraphTrust, Hypothesis, HypothesisStatus, IngestionAssessment, PathAssessment,
    RehydratedVerdict, RoutingTier, Severity, TriageClass,
};
use irongraph_enricher::EnrichedSituationBundle;
use irongraph_mcp::{mcp_tool_definitions_openai, McpBackingStores, McpSessionRuntime};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Instant;

/// Structured diagnostics from a completed SGLang OODA loop, consumed by `secgraph-calibrator` (§3.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OodaTraceDiagnostics {
    pub situation_uid: String,
    pub routing_tier: RoutingTier,
    pub tool_calls_made: usize,
    pub max_tool_calls: usize,
    pub audit_tool_invoked: bool,
    pub invoked_tools: Vec<String>,
    pub total_prompt_tokens: u32,
    pub total_cached_prompt_tokens: u32,
    pub total_completion_tokens: u32,
    pub reasoning_token_ratio: f64,
    pub latency_ms: u64,
    pub static_fsm_enforced: bool,
    pub fallback_triggered: bool,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageOutcome {
    pub verdict: RehydratedVerdict,
    pub diagnostics: OodaTraceDiagnostics,
}

/// Production Triage Orchestrator driving `Inkling-2-Mini-SecGraph` over self-hosted SGLang (§1.6, §3.1-3.3).
/// - Locks immutable ~6.5k-token RadixAttention system prefix (`prompt_version: "8.0.0"`)
/// - Runs bounded multi-turn OODA tool-calling via the 9 read-only MCP tools + monotonic alias proxy
/// - Enforces static pre-compiled XGrammar JSON Schema on Act-Proposal (100% cache hit rate)
/// - Performs deterministic post-decode alias bounds checking & canonical re-hydration
/// - Fails closed to deterministic human-queue triage on timeout, transport error, or bounds violation
pub struct SglangTriageOrchestrator {
    client: SglangClient,
    system_prompt: String,
    verdict_schema: Value,
    tool_definitions: Vec<Value>,
}

impl SglangTriageOrchestrator {
    pub fn new(client: SglangClient, system_prompt: String, verdict_schema: Value) -> Self {
        Self {
            client,
            system_prompt,
            verdict_schema,
            tool_definitions: mcp_tool_definitions_openai(),
        }
    }

    pub async fn run_ooda_triage(
        &self,
        bundle: &mut EnrichedSituationBundle,
        stores: &McpBackingStores<'_>,
    ) -> TriageOutcome {
        let start = Instant::now();
        let policy = bundle.payload.pre_triage_policy.clone();
        let mut mcp_runtime = McpSessionRuntime::new(policy.max_tool_calls);

        let situation_json =
            serde_json::to_string(&bundle.payload).unwrap_or_else(|_| "{}".to_string());
        let user_prompt = if policy.routing_tier == RoutingTier::TaGraphAudit {
            format!(
                "ROUTING_TIER=TA_GRAPH_AUDIT. Prioritize graph-audit MCP tools (pipeline.get_source_health, graph.get_edge_provenance, graph.diff_since) before deciding. Evaluate Situation v2.1.0:\n{situation_json}"
            )
        } else {
            format!("Evaluate Situation v2.1.0:\n{situation_json}")
        };

        // Message index 0 is ALWAYS the immutable versioned system prompt for SGLang RadixAttention prefix caching.
        let mut messages = vec![
            SglangChatMessage {
                role: "system".to_string(),
                content: Some(self.system_prompt.clone()),
                reasoning_content: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
            },
            SglangChatMessage {
                role: "user".to_string(),
                content: Some(user_prompt),
                reasoning_content: None,
                tool_calls: None,
                tool_call_id: None,
                name: None,
            },
        ];

        let mut total_prompt_tokens = 0u32;
        let mut total_cached_tokens = 0u32;
        let mut total_completion_tokens = 0u32;
        let mut reasoning_chars = 0usize;
        let mut content_chars = 0usize;
        let mut last_reasoning_narrative: Option<String> = None;

        // Orient phase: up to `max_tool_calls` bounded read-only MCP tool turns within one total deadline
        let max_turns = policy.max_tool_calls + 1;
        let total_deadline_ms = self.client.config().request_timeout_ms.max(4800);
        let mut candidate_json: Option<String> = None;
        let mut static_fsm_enforced = false;

        for turn in 0..max_turns {
            if start.elapsed().as_millis() as u64 >= total_deadline_ms {
                return self.fail_closed(
                    bundle,
                    &mcp_runtime,
                    start.elapsed().as_millis() as u64,
                    total_prompt_tokens,
                    total_cached_tokens,
                    total_completion_tokens,
                    format!("ooda_total_deadline_exceeded_{total_deadline_ms}ms"),
                );
            }
            let remaining_tools = policy.max_tool_calls.saturating_sub(mcp_runtime.calls_made);
            let is_final_act_turn = remaining_tools == 0 || turn == max_turns - 1;

            let (tools_arg, schema_arg) = if is_final_act_turn {
                static_fsm_enforced = true;
                (None, Some(&self.verdict_schema))
            } else {
                (Some(self.tool_definitions.as_slice()), None)
            };

            let max_tokens = policy.max_reasoning_tokens + 1024;
            let resp = match self
                .client
                .chat_completion(
                    &messages,
                    tools_arg,
                    schema_arg,
                    policy.reasoning_effort,
                    max_tokens,
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!(
                        situation_uid = %bundle.payload.situation_uid,
                        error = %e,
                        "SGLang inference failure; failing closed to human triage"
                    );
                    return self.fail_closed(
                        bundle,
                        &mcp_runtime,
                        start.elapsed().as_millis() as u64,
                        total_prompt_tokens,
                        total_cached_tokens,
                        total_completion_tokens,
                        format!("sglang_transport_or_http_error: {e}"),
                    );
                }
            };

            total_prompt_tokens += resp.usage.prompt_tokens;
            total_completion_tokens += resp.usage.completion_tokens;
            if let Some(det) = &resp.usage.prompt_tokens_details {
                total_cached_tokens += det.cached_tokens;
            }
            if let Some(rc) = &resp.message.reasoning_content {
                reasoning_chars += rc.len();
                last_reasoning_narrative = Some(rc.clone());
            }
            if let Some(c) = &resp.message.content {
                content_chars += c.len();
            }

            // If SGLang returned MCP tool_calls and budget remains, execute via bidirectional alias proxy
            if let Some(calls) = &resp.message.tool_calls {
                if !calls.is_empty() && !is_final_act_turn {
                    messages.push(resp.message.clone());
                    for tc in calls {
                        let parsed_args: Value = serde_json::from_str(&tc.function.arguments)
                            .unwrap_or_else(|_| Value::Object(Default::default()));
                        let tool_output = match mcp_runtime.invoke(
                            &tc.function.name,
                            &parsed_args,
                            &mut bundle.alias_map,
                            stores,
                        ) {
                            Ok(val) => {
                                serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string())
                            }
                            Err(err) => serde_json::to_string(&serde_json::json!({
                                "error": err.to_string(),
                                "tool": tc.function.name
                            }))
                            .unwrap(),
                        };
                        messages.push(SglangChatMessage {
                            role: "tool".to_string(),
                            content: Some(tool_output),
                            reasoning_content: None,
                            tool_calls: None,
                            tool_call_id: Some(tc.id.clone()),
                            name: Some(tc.function.name.clone()),
                        });
                    }
                    // Keep alias_bounds synced after monotonic extension
                    bundle.payload.alias_bounds = bundle.alias_map.bounds();
                    continue;
                }
            }

            // Otherwise, model attempted to emit final verdict
            if let Some(content) = resp.message.content.clone() {
                if is_final_act_turn {
                    candidate_json = Some(content);
                    break;
                } else {
                    // Check if model already emitted valid JSON matching schema; if not, run one grammar-locked finalization turn
                    if serde_json::from_str::<AliasedVerdict>(&content).is_ok() {
                        candidate_json = Some(content);
                        break;
                    }
                    messages.push(resp.message);
                    messages.push(SglangChatMessage {
                        role: "user".to_string(),
                        content: Some(
                            "Proceed to Act-Proposal: emit strictly the verdict_schema v2.1.0 JSON now."
                                .to_string(),
                        ),
                        reasoning_content: None,
                        tool_calls: None,
                        tool_call_id: None,
                        name: None,
                    });
                }
            } else {
                break;
            }
        }

        let raw_json = match candidate_json {
            Some(j) => j,
            None => {
                return self.fail_closed(
                    bundle,
                    &mcp_runtime,
                    start.elapsed().as_millis() as u64,
                    total_prompt_tokens,
                    total_cached_tokens,
                    total_completion_tokens,
                    "empty_verdict_content_from_sglang".to_string(),
                );
            }
        };

        // Run deterministic Raw JSON Static Schema Validation + Positional Alias Bounds Check + Canonical Re-Hydration (§3.1)
        let rehydrated = match AliasedVerdict::parse_validate_and_rehydrate(
            &raw_json,
            &bundle.payload.situation_uid,
            &self.verdict_schema,
            &bundle.alias_map,
            last_reasoning_narrative,
        ) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!(
                    situation_uid = %bundle.payload.situation_uid,
                    error = %e,
                    "Post-decode raw schema or alias bounds gate rejected model verdict; failing closed"
                );
                return self.fail_closed(
                    bundle,
                    &mcp_runtime,
                    start.elapsed().as_millis() as u64,
                    total_prompt_tokens,
                    total_cached_tokens,
                    total_completion_tokens,
                    format!("post_decode_validation_failed: {e}"),
                );
            }
        };

        let reasoning_ratio = if reasoning_chars + content_chars == 0 {
            0.0
        } else {
            reasoning_chars as f64 / (reasoning_chars + content_chars) as f64
        };

        TriageOutcome {
            verdict: rehydrated,
            diagnostics: OodaTraceDiagnostics {
                situation_uid: bundle.payload.situation_uid.clone(),
                routing_tier: policy.routing_tier,
                tool_calls_made: mcp_runtime.calls_made,
                max_tool_calls: policy.max_tool_calls,
                audit_tool_invoked: mcp_runtime.audit_tool_invoked,
                invoked_tools: mcp_runtime.invoked_tools,
                total_prompt_tokens,
                total_cached_prompt_tokens: total_cached_tokens,
                total_completion_tokens,
                reasoning_token_ratio: reasoning_ratio,
                latency_ms: start.elapsed().as_millis() as u64,
                static_fsm_enforced,
                fallback_triggered: false,
                fallback_reason: None,
            },
        }
    }

    /// Deterministic fail-closed fallback: routes directly to human queue as INDETERMINATE and NEVER auto-closes (§1.1, §3.1).
    #[allow(clippy::too_many_arguments)]
    fn fail_closed(
        &self,
        bundle: &EnrichedSituationBundle,
        mcp_runtime: &McpSessionRuntime,
        latency_ms: u64,
        total_prompt_tokens: u32,
        total_cached_tokens: u32,
        total_completion_tokens: u32,
        reason: String,
    ) -> TriageOutcome {
        let primary_canonical = bundle
            .alias_map
            .resolve(&bundle.payload.primary_event.alias)
            .unwrap_or("unknown_event")
            .to_string();

        let verdict = RehydratedVerdict {
            verdict_schema_version: "2.1.0".to_string(),
            situation_uid: bundle.payload.situation_uid.clone(),
            triage_class: TriageClass::Indeterminate,
            severity: Severity::High,
            hypotheses: vec![
                Hypothesis {
                    id: "H1".to_string(),
                    statement: "Unverified potential adversarial identity activity requiring human analyst triage".to_string(),
                    supporting: vec![primary_canonical.clone()],
                    refuting: vec![],
                    absent_expected_evidence: vec![format!("fail_closed_fallback: {reason}")],
                    status: HypothesisStatus::Inconclusive,
                },
                Hypothesis {
                    id: "H0".to_string(),
                    statement: "Benign operational activity unconfirmed due to triage engine fail-closed fallback".to_string(),
                    supporting: vec![],
                    refuting: vec![],
                    absent_expected_evidence: vec!["automated model adjudication unavailable".to_string()],
                    status: HypothesisStatus::Inconclusive,
                },
            ],
            decisive_evidence_canonical: vec![primary_canonical],
            ingestion_assessment: IngestionAssessment {
                graph_trust: if bundle.all_sources_fresh && bundle.open_d4_count == 0 {
                    GraphTrust::Degraded
                } else {
                    GraphTrust::Untrusted
                },
                suspected_faults: vec![],
                affected_sources: vec![],
            },
            path_assessment: PathAssessment {
                path_change_authorized: "UNKNOWN".to_string(),
                remediation_candidates_ranked: vec![],
                remediation_rationale_code: Some("FAIL_CLOSED_HUMAN_QUEUE".to_string()),
            },
            proposed_action_ladder: vec!["ESCALATE_HUMAN_TIER0_IC".to_string()],
            open_questions: vec![format!("Automated SGLang triage failed closed: {reason}")],
            reasoning_narrative: None,
        };

        TriageOutcome {
            verdict,
            diagnostics: OodaTraceDiagnostics {
                situation_uid: bundle.payload.situation_uid.clone(),
                routing_tier: bundle.payload.pre_triage_policy.routing_tier,
                tool_calls_made: mcp_runtime.calls_made,
                max_tool_calls: bundle.payload.pre_triage_policy.max_tool_calls,
                audit_tool_invoked: mcp_runtime.audit_tool_invoked,
                invoked_tools: mcp_runtime.invoked_tools.clone(),
                total_prompt_tokens,
                total_cached_prompt_tokens: total_cached_tokens,
                total_completion_tokens,
                reasoning_token_ratio: 0.0,
                latency_ms,
                static_fsm_enforced: false,
                fallback_triggered: true,
                fallback_reason: Some(reason),
            },
        }
    }
}
