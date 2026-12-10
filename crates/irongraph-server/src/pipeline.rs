use crate::{DualAdjudicationFlywheel, WormForensicLedger};
use chrono::Utc;
use irongraph_calibrator::{CalibrationResult, HierarchicalBayesianCalibrator};
use irongraph_cedar::{
    AutonomyRolloutMode, CedarDecision, CedarEffect, CedarPolicyEngine, CedarTcbContext,
    CedarTcbContextBuilder, Fido2QuorumAttestation, PathManagementLoop, PathRemediationRecord,
    PresignedTier0Playbook, SoarAction, VelocityBudgetStore,
};
use irongraph_contracts::{
    ApmContext, ContractBundle, EnrichedSituationPayload, OcsfEvent, RehydratedVerdict,
    TreGatePhase,
};
use irongraph_detectors::{
    D1PathCreationDetector, D2PathTraversalDetector, D3PreconditionDetector, D4IntegrityDetector,
    D5ExposureDriftDetector, DetectorFinding, PostureFinding, RawSituation, ReconciliationReport,
    SituationCepAggregator,
};
use irongraph_enricher::{EnrichedSituationBundle, QuarantinedSummarizerClient, SituationEnricher};
use irongraph_graph::{
    OpenGraphEdge, OpenGraphEngine, OpenGraphNode, ReachabilityDeltaEvent, SpeculativeGateResult,
    SpeculativeGraphGatekeeper, SpeculativePlanDiff,
};
use irongraph_mcp::{EntityApmBaseline, McpBackingStores, OAuthGrantMetadata};
use irongraph_sglang::{OodaTraceDiagnostics, SglangClient, SglangTriageOrchestrator};
use irongraph_telemetry::{EntityResolver, OcsfNormalizer, RawVendorEvent, WorldsimDriftTap};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::sync::RwLock;

/// Complete end-to-end Soar Execution Record persisted to `soar.decisions.v1` (WORM ledger).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndToEndTriageRecord {
    pub situation_uid: String,
    pub enriched_payload: EnrichedSituationPayload,
    pub verdict: RehydratedVerdict,
    pub diagnostics: OodaTraceDiagnostics,
    pub calibration: CalibrationResult,
    pub tcb_context: CedarTcbContext,
    pub cedar_decisions: Vec<CedarDecision>,
    pub executed_actions: Vec<String>,
    pub opened_remediations: Vec<PathRemediationRecord>,
}

/// Unified IronGraph Live Identity Attack Graph + SGLang Reasoning SOC + Cedar SOAR Runtime.
pub struct IronGraphPipeline {
    pub contracts: ContractBundle,
    pub normalizer: OcsfNormalizer,
    pub resolver: EntityResolver,
    pub drift_tap: WorldsimDriftTap,
    pub graph: RwLock<OpenGraphEngine>,
    pub d2_detector: RwLock<D2PathTraversalDetector>,
    pub cep: RwLock<SituationCepAggregator>,
    pub enricher: SituationEnricher,
    pub orchestrator: SglangTriageOrchestrator,
    pub calibrator: RwLock<HierarchicalBayesianCalibrator>,
    pub cedar_pdp: CedarPolicyEngine,
    pub velocity: VelocityBudgetStore,
    pub path_manager: PathManagementLoop,
    pub flywheel: RwLock<DualAdjudicationFlywheel>,

    // Operational state & stores
    pub rollout_mode: RwLock<AutonomyRolloutMode>,
    pub current_tre_phase: RwLock<TreGatePhase>,
    pub ocsf_store: RwLock<Vec<OcsfEvent>>,
    pub oauth_grants: RwLock<HashMap<String, OAuthGrantMetadata>>,
    pub apm_baselines: RwLock<HashMap<String, EntityApmBaseline>>,
    pub triage_ledger: RwLock<Vec<EndToEndTriageRecord>>,
    pub worm_ledger: RwLock<WormForensicLedger>,
    pub posture_history: RwLock<Vec<PostureFinding>>,
}

impl IronGraphPipeline {
    pub fn new(
        contracts: ContractBundle,
        sglang_client: SglangClient,
        summarizer: Option<QuarantinedSummarizerClient>,
        initial_rollout_mode: AutonomyRolloutMode,
    ) -> anyhow::Result<Self> {
        let normalizer = OcsfNormalizer::new(
            contracts.manifest.semantic_contracts.ocsf_schema.clone(),
            contracts.awf.clone(),
        );
        let resolver = EntityResolver::new(contracts.awf.clone());
        let drift_tap = WorldsimDriftTap::new(b"irongraph-v2.1-drift-hmac-key".to_vec(), 1000);
        let graph = OpenGraphEngine::new(
            contracts.esr.clone(),
            contracts.collectors.clone(),
            contracts.freshness.clone(),
            contracts.tier0.clone(),
        );
        let enricher = SituationEnricher::new(contracts.awf.clone(), summarizer);
        let orchestrator = SglangTriageOrchestrator::new(
            sglang_client,
            contracts.system_prompt.clone(),
            contracts.verdict_schema.clone(),
        );
        let cedar_pdp = CedarPolicyEngine::from_policy_source(
            contracts.manifest.semantic_contracts.cedar_bundle.clone(),
            contracts.cedar_policy_src.clone(),
        )?;

        Ok(Self {
            contracts,
            normalizer,
            resolver,
            drift_tap,
            graph: RwLock::new(graph),
            d2_detector: RwLock::new(D2PathTraversalDetector::new()),
            cep: RwLock::new(SituationCepAggregator::new()),
            enricher,
            orchestrator,
            calibrator: RwLock::new(HierarchicalBayesianCalibrator::default()),
            cedar_pdp,
            velocity: VelocityBudgetStore::new(10, 50),
            path_manager: PathManagementLoop::new(),
            flywheel: RwLock::new(DualAdjudicationFlywheel::new()),
            rollout_mode: RwLock::new(initial_rollout_mode),
            current_tre_phase: RwLock::new(TreGatePhase::Phase2Expanded),
            ocsf_store: RwLock::new(Vec::new()),
            oauth_grants: RwLock::new(HashMap::new()),
            apm_baselines: RwLock::new(HashMap::new()),
            triage_ledger: RwLock::new(Vec::new()),
            worm_ledger: RwLock::new(WormForensicLedger::new()),
            posture_history: RwLock::new(Vec::new()),
        })
    }

    /// Stage 1+2: Ingests a raw vendor event -> OCSF v1.10.0 normalization -> Cryptographic Entity Resolution
    /// -> D2 traversal + D3 precondition detection -> CEP Situation Aggregation.
    pub async fn ingest_raw_event(
        &self,
        raw: RawVendorEvent,
        apm: ApmContext,
    ) -> Result<(OcsfEvent, Vec<RawSituation>), serde_json::Value> {
        let mut ocsf = self
            .normalizer
            .normalize_raw(raw)
            .map_err(|dlq| serde_json::to_value(dlq).unwrap())?;
        self.ingest_ocsf_event(&mut ocsf, apm).await
    }

    pub async fn ingest_ocsf_event(
        &self,
        event: &mut OcsfEvent,
        apm: ApmContext,
    ) -> Result<(OcsfEvent, Vec<RawSituation>), serde_json::Value> {
        let mut validated = self
            .normalizer
            .validate_event(event.clone())
            .map_err(|dlq| serde_json::to_value(dlq).unwrap())?;
        let _res = self.resolver.resolve_event(&mut validated);
        let _drift_sample = self.drift_tap.maybe_sample(&validated);

        self.ocsf_store.write().await.push(validated.clone());

        let tre_phase = *self.current_tre_phase.read().await;
        let graph_guard = self.graph.read().await;

        let mut raw_findings: Vec<DetectorFinding> = Vec::new();

        // D2 Path Traversal (lineage-partitioned)
        let (d2_hits, _hub_warn) = self
            .d2_detector
            .write()
            .await
            .process_event(&graph_guard, &validated);
        let has_d2 = !d2_hits.is_empty();
        raw_findings.extend(d2_hits);

        // D3 Path Precondition (TRE-gated)
        if let Some(d3_hit) = D3PreconditionDetector::evaluate_event(
            &graph_guard,
            &validated,
            tre_phase,
            has_d2,
            apm.geo_velocity_anomaly,
        ) {
            raw_findings.push(d3_hit);
        }
        drop(graph_guard);

        let mut situations = Vec::new();
        let mut cep = self.cep.write().await;
        for f in raw_findings {
            situations.push(cep.ingest_finding(f, tre_phase));
        }

        *event = validated.clone();
        Ok((validated, situations))
    }

    /// Commits a BloodHound OpenGraph CDC node upsert.
    pub async fn cdc_upsert_node(&self, node: OpenGraphNode) {
        self.graph.write().await.upsert_node(node);
    }

    /// Commits a BloodHound OpenGraph CDC edge upsert -> Incremental Reverse BFS -> D1 Path Creation.
    pub async fn cdc_upsert_edge(
        &self,
        edge: OpenGraphEdge,
        creating_event: Option<&OcsfEvent>,
    ) -> (Vec<ReachabilityDeltaEvent>, Vec<RawSituation>) {
        let deltas = self.graph.write().await.upsert_edge(edge);
        let tre_phase = *self.current_tre_phase.read().await;
        let graph_guard = self.graph.read().await;
        let d1_findings =
            D1PathCreationDetector::evaluate_deltas(&graph_guard, &deltas, creating_event, tre_phase);
        drop(graph_guard);

        let mut situations = Vec::new();
        let mut cep = self.cep.write().await;
        for f in d1_findings {
            situations.push(cep.ingest_finding(f, tre_phase));
        }
        (deltas, situations)
    }

    /// Commits a BloodHound OpenGraph CDC edge deletion -> Unbounded recompute -> §1.7 CDC-Confirmed Closure!
    pub async fn cdc_delete_edge(
        &self,
        edge_id: &str,
    ) -> (Vec<ReachabilityDeltaEvent>, Vec<PathRemediationRecord>) {
        let deltas = self.graph.write().await.delete_edge(edge_id);
        let closed = self.path_manager.process_reachability_deltas(&deltas);
        (deltas, closed)
    }

    /// Runs §1.3.6 Speculative Pre-Merge CI/CD Graph Gating against a Read-Replica snapshot.
    pub async fn evaluate_speculative_pr(&self, diff: &SpeculativePlanDiff) -> SpeculativeGateResult {
        let graph_guard = self.graph.read().await;
        SpeculativeGraphGatekeeper::evaluate(&graph_guard, diff)
    }

    /// Runs D4 Ingestion Integrity audit across live pipeline stats, canaries, reconciliations, and entity repairs.
    pub async fn run_d4_integrity_audit(
        &self,
        reconciliations: &[ReconciliationReport],
    ) -> Vec<RawSituation> {
        let stats = self.normalizer.all_stats();
        let repairs = self.resolver.recent_repairs();
        let d4_findings = {
            let mut g = self.graph.write().await;
            D4IntegrityDetector::audit_pipeline_health(&mut g, &stats, reconciliations, &repairs)
        };
        let tre_phase = *self.current_tre_phase.read().await;
        let mut cep = self.cep.write().await;
        d4_findings
            .into_iter()
            .map(|f| cep.ingest_finding(f, tre_phase))
            .collect()
    }

    /// Runs D5 Exposure Drift Posture Snapshot and updates the authoritative D3 TRE Gate Phase!
    pub async fn run_d5_posture_snapshot(&self) -> PostureFinding {
        let posture = {
            let mut g = self.graph.write().await;
            D5ExposureDriftDetector::compute_posture_snapshot(&mut g)
        };
        *self.current_tre_phase.write().await = posture.tre_gate_phase;
        self.posture_history.write().await.push(posture.clone());
        posture
    }

    /// Full End-to-End Stage B/C/D Enrichment -> Self-Hosted SGLang OODA Triage -> External Bayesian Calibration
    /// -> TCB Cedar Context Builder -> Cedar Track A v2.1 PDP -> Action Execution & Path Management Loop!
    #[allow(clippy::too_many_arguments)]
    pub async fn triage_and_act_on_situation(
        &self,
        raw_sit: &RawSituation,
        apm: ApmContext,
        quorum: Option<&Fido2QuorumAttestation>,
        presigned_playbook: Option<&PresignedTier0Playbook>,
    ) -> anyhow::Result<EndToEndTriageRecord> {
        // 1. Enrich, isolate untrusted strings (AWF), build bijective positional alias map, assign routing tier
        let mut bundle: EnrichedSituationBundle = {
            let g = self.graph.read().await;
            self.enricher.enrich(raw_sit, &g, apm).await?
        };

        // 2. Execute bounded OODA reasoning loop against self-hosted SGLang server + 9 read-only MCP tools
        let triage = {
            let g = self.graph.read().await;
            let events = self.ocsf_store.read().await;
            let grants = self.oauth_grants.read().await;
            let baselines = self.apm_baselines.read().await;
            let stats_map: HashMap<_, _> = self
                .normalizer
                .all_stats()
                .into_iter()
                .map(|s| (s.source.clone(), s))
                .collect();

            let stores = McpBackingStores {
                graph: &g,
                ocsf_events: &events,
                oauth_grants: &grants,
                apm_baselines: &baselines,
                pipeline_stats: &stats_map,
            };
            self.orchestrator.run_ooda_triage(&mut bundle, &stores).await
        };

        // 3. External Hierarchical Bayesian Calibration (sub-5ms CPU; replaces self-reported LLM confidence)
        let calibration = self.calibrator.read().await.score(
            &bundle.payload,
            &triage.verdict,
            &triage.diagnostics,
        );

        // 4. TCB Context Builder (discards all LLM risk/authorization assertions; independently queries authoritative stores)
        let causing_edge = raw_sit.causing_edge_ids.first().map(|s| s.as_str());
        let partition_key = bundle.payload.primary_event.actor_kind.clone();
        let rollout_mode = *self.rollout_mode.read().await;

        let tcb_context = {
            let g = self.graph.read().await;
            CedarTcbContextBuilder::build(
                &g,
                &bundle.canonical_actor_id,
                &bundle.canonical_resource_id,
                causing_edge,
                &partition_key,
                &bundle.payload,
                &triage.verdict,
                &calibration,
                &self.velocity,
                quorum,
                presigned_playbook,
            )
        };

        // 5. Evaluate every proposed action in the model's action ladder against Cedar Track A v2.1 PDP
        let mut cedar_decisions = Vec::new();
        let mut executed_actions = Vec::new();
        let mut opened_remediations = Vec::new();
        let now = Utc::now();

        for proposal in &triage.verdict.proposed_action_ladder {
            if let Some(action) = SoarAction::from_ladder_proposal(proposal) {
                let target_resource = match action {
                    SoarAction::RevertEdgeCreation => causing_edge
                        .unwrap_or(&bundle.canonical_resource_id)
                        .to_string(),
                    SoarAction::RevokeOAuthClient
                    | SoarAction::ThrottleIntegrationEgress
                    | SoarAction::EmitCaepSessionRevoked => bundle.canonical_actor_id.clone(),
                    _ => bundle.canonical_resource_id.clone(),
                };

                // Re-check Tier-0 membership strictly for the exact target resource of this action!
                let mut action_ctx = tcb_context.clone();
                {
                    let g = self.graph.read().await;
                    action_ctx.resource_is_tier0_control_plane = g.is_tier0(&target_resource);
                }

                let decision = self.cedar_pdp.evaluate(
                    "SOAR::ReasoningEngine::\"ProductionTriageFleet\"",
                    action,
                    &target_resource,
                    &action_ctx,
                    rollout_mode,
                );

                let should_execute =
                    decision.effect == CedarEffect::Permit && !decision.shadow_mode_simulated;
                if should_execute {
                    match action {
                        SoarAction::OpenPathRemediationPR => {
                            let cuts = if !triage
                                .verdict
                                .path_assessment
                                .remediation_candidates_ranked
                                .is_empty()
                            {
                                triage
                                    .verdict
                                    .path_assessment
                                    .remediation_candidates_ranked
                                    .clone()
                            } else {
                                raw_sit.causing_edge_ids.clone()
                            };
                            let g = self.graph.read().await;
                            let rem = self.path_manager.open_remediation_pr(
                                &g,
                                &raw_sit.situation_uid,
                                &bundle.canonical_actor_id,
                                cuts,
                            );
                            opened_remediations.push(rem);
                            executed_actions.push(format!("OPENED_PR:{target_resource}"));
                        }
                        SoarAction::AutoCloseSituation => {
                            executed_actions.push(format!("AUTO_CLOSED:{}", raw_sit.situation_uid));
                        }
                        _ => {
                            self.velocity.record_execution(&partition_key, now);
                            executed_actions.push(format!("{action:?}:{target_resource}"));
                        }
                    }
                }
                cedar_decisions.push(decision);
            }
        }

        let record = EndToEndTriageRecord {
            situation_uid: raw_sit.situation_uid.clone(),
            enriched_payload: bundle.payload,
            verdict: triage.verdict,
            diagnostics: triage.diagnostics,
            calibration,
            tcb_context,
            cedar_decisions,
            executed_actions,
            opened_remediations,
        };
        self.triage_ledger.write().await.push(record.clone());
        self.worm_ledger.write().await.append(record.clone());
        Ok(record)
    }
}
