use crate::{DualAdjudicationFlywheel, DurableRuntimeState, StatePersistence, WormForensicLedger};
use chrono::Utc;
use irongraph_calibrator::{CalibrationResult, HierarchicalBayesianCalibrator};
use irongraph_cedar::{
    AutonomyRolloutMode, CedarDecision, CedarEffect, CedarPolicyEngine, CedarTcbContext,
    CedarTcbContextBuilder, Fido2QuorumAttestation, PathManagementLoop, PathRemediationRecord,
    PathRemediationState, PresignedTier0Playbook, SoarAction, VelocityBudgetStore,
};
use irongraph_contracts::{
    ApmContext, ChangeProvenanceState, ContractBundle, EnrichedSituationPayload, OcsfEvent,
    RehydratedVerdict, TreGatePhase,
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
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;
use tokio::sync::RwLock;

const MAX_OCSF_STORE_EVENTS: usize = 50_000;

/// Complete end-to-end Soar Execution Record persisted to `soar.decisions.v1` (WORM ledger).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndToEndTriageRecord {
    pub situation_uid: String,
    pub affected_principal_canonical_id: String,
    pub initiating_actor_canonical_id: String,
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

    // Continuous processing & durable persistence controls
    pub auto_triage_enabled: bool,
    persistence: Option<StatePersistence>,

    // Operational state & bounded stores
    pub rollout_mode: RwLock<AutonomyRolloutMode>,
    pub current_tre_phase: RwLock<TreGatePhase>,
    pub ocsf_store: RwLock<VecDeque<OcsfEvent>>,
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
        Self::with_options(
            contracts,
            sglang_client,
            summarizer,
            initial_rollout_mode,
            false,
            None,
        )
    }

    pub fn with_options(
        contracts: ContractBundle,
        sglang_client: SglangClient,
        summarizer: Option<QuarantinedSummarizerClient>,
        initial_rollout_mode: AutonomyRolloutMode,
        auto_triage_enabled: bool,
        state_dir: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let normalizer = OcsfNormalizer::new(
            contracts.manifest.semantic_contracts.ocsf_schema.clone(),
            contracts.awf.clone(),
        );
        let resolver = EntityResolver::new(contracts.awf.clone());
        let drift_key = std::env::var("IRONGRAPH_DRIFT_HMAC_KEY")
            .unwrap_or_else(|_| "irongraph-v2.1-dev-drift-hmac-key".to_string());
        let drift_tap = WorldsimDriftTap::new(drift_key.into_bytes(), 1000);
        let mut graph = OpenGraphEngine::new(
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

        let path_manager = PathManagementLoop::new();
        let mut worm_ledger = WormForensicLedger::new();
        let mut triage_ledger = Vec::new();
        let persistence = match state_dir {
            Some(dir) => {
                let p = StatePersistence::new(dir)?;
                if let Some(saved) = p.load()? {
                    for node in saved.nodes {
                        graph.upsert_node(node);
                    }
                    for edge in saved.edges {
                        graph.upsert_edge(edge);
                    }
                    for (eid, ver) in saved.deleted_tombstones {
                        graph.restore_tombstone(eid, ver);
                    }
                    graph.run_unbounded_sweep();
                    for rem in saved.remediations {
                        path_manager.restore_record(rem);
                    }
                    for entry in &saved.worm_entries {
                        triage_ledger.push(entry.record.clone());
                    }
                    worm_ledger.restore_entries(saved.worm_entries)?;
                }
                Some(p)
            }
            None => None,
        };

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
            path_manager,
            flywheel: RwLock::new(DualAdjudicationFlywheel::new()),
            auto_triage_enabled,
            persistence,
            rollout_mode: RwLock::new(initial_rollout_mode),
            current_tre_phase: RwLock::new(TreGatePhase::Phase2Expanded),
            ocsf_store: RwLock::new(VecDeque::new()),
            oauth_grants: RwLock::new(HashMap::new()),
            apm_baselines: RwLock::new(HashMap::new()),
            triage_ledger: RwLock::new(triage_ledger),
            worm_ledger: RwLock::new(worm_ledger),
            posture_history: RwLock::new(Vec::new()),
        })
    }

    pub async fn persist_state_snapshot(&self) {
        let Some(ref p) = self.persistence else {
            return;
        };
        let state = {
            let g = self.graph.read().await;
            let worm = self.worm_ledger.read().await;
            DurableRuntimeState {
                nodes: g.all_nodes().cloned().collect(),
                edges: g.all_edges().cloned().collect(),
                deleted_tombstones: g.deleted_tombstones().clone(),
                remediations: self.path_manager.list_all(),
                worm_entries: worm.entries().to_vec(),
            }
        };
        if let Err(e) = p.save(&state) {
            tracing::error!(error = %e, "Failed to persist IronGraph durable state snapshot");
        }
    }

    /// Stage 1+2: Ingests a raw vendor event (single validation pass — no double counting!) ->
    /// Cryptographic Entity Resolution -> Live Source Lag Update -> Automatic ESR CDC Edge Materialization ->
    /// D1/D2/D3 Detection -> CEP Situation Aggregation -> optional automatic triage.
    pub async fn ingest_raw_event(
        &self,
        raw: RawVendorEvent,
        apm: ApmContext,
    ) -> Result<(OcsfEvent, Vec<RawSituation>), serde_json::Value> {
        let validated = self
            .normalizer
            .normalize_raw(raw)
            .map_err(|dlq| serde_json::to_value(dlq).unwrap())?;
        self.process_validated_ocsf_event(validated, apm).await
    }

    pub async fn ingest_ocsf_event(
        &self,
        event: &mut OcsfEvent,
        apm: ApmContext,
    ) -> Result<(OcsfEvent, Vec<RawSituation>), serde_json::Value> {
        let validated = self
            .normalizer
            .validate_event(event.clone())
            .map_err(|dlq| serde_json::to_value(dlq).unwrap())?;
        let (out, sits) = self.process_validated_ocsf_event(validated, apm).await?;
        *event = out.clone();
        Ok((out, sits))
    }

    async fn process_validated_ocsf_event(
        &self,
        mut validated: OcsfEvent,
        apm: ApmContext,
    ) -> Result<(OcsfEvent, Vec<RawSituation>), serde_json::Value> {
        let _res = self.resolver.resolve_event(&mut validated);
        let _drift_sample = self.drift_tap.maybe_sample(&validated);

        // Record bounded event history
        {
            let mut store = self.ocsf_store.write().await;
            if store.len() >= MAX_OCSF_STORE_EVENTS {
                store.pop_front();
            }
            store.push_back(validated.clone());
        }

        // Propagate observed source delivery lag immediately into OpenGraph freshness tracker
        let lag_s = validated.source_lag_seconds() as u64;
        {
            let mut g = self.graph.write().await;
            g.record_observed_source_lag(&validated.metadata.source, lag_s);
        }

        let tre_phase = *self.current_tre_phase.read().await;
        let mut raw_findings: Vec<DetectorFinding> = Vec::new();

        // Automatic ESR CDC mutation materialization from raw mutating identity events
        if validated.is_mutating {
            if let Some(esr_spec) = self.contracts.esr.edges.iter().find(|s| {
                s.creating_events
                    .iter()
                    .any(|ce| ce == &validated.activity_name)
            }) {
                if let Some(target_native) = validated.target_native_id.as_deref() {
                    let src_node = validated
                        .canonical_actor_uuid
                        .clone()
                        .unwrap_or_else(|| validated.actor_native_id.clone());
                    let dst_node = {
                        let g = self.graph.read().await;
                        g.resolve_existing_node_id(
                            validated.target_canonical_id.as_deref(),
                            &validated.metadata.source,
                            target_native,
                        )
                        .or_else(|| validated.target_canonical_id.clone())
                        .unwrap_or_else(|| target_native.to_string())
                    };
                    let collector_id = self
                        .contracts
                        .collectors
                        .by_source(&validated.metadata.source)
                        .map(|c| c.collector_id.clone())
                        .unwrap_or_else(|| validated.metadata.source.clone());

                    let derived_edge = OpenGraphEdge {
                        edge_id: format!("cdc_{}", validated.metadata.uid),
                        start: src_node,
                        end: dst_node,
                        kind: esr_spec.kind.clone(),
                        producing_collector: collector_id,
                        created_event_uid: validated.metadata.uid.clone(),
                        first_observed_at: validated.time,
                        last_confirmed_at: Utc::now(),
                        source_lag_at_commit_s: lag_s,
                        is_control_edge: esr_spec.is_control_edge,
                        lineage_class: esr_spec.lineage_class,
                        change_provenance_state: ChangeProvenanceState::ClickopsUnprovenanced,
                        registry_version: self.contracts.esr.registry_version.clone(),
                        owner_team: "unassigned".to_string(),
                        usage_30d: 0,
                        linked_ticket: None,
                        linked_pr: None,
                        speculative_gate_result: Some("NOT_EVALUATED_CLICKOPS".to_string()),
                        risk_acceptance_expires_at: None,
                        risk_acceptance_signers: vec![],
                        is_canary: false,
                        vendor_held_grant: false,
                        properties: BTreeMap::new(),
                        event_version: 1,
                    };
                    let deltas = self.graph.write().await.upsert_edge(derived_edge);
                    let g = self.graph.read().await;
                    raw_findings.extend(D1PathCreationDetector::evaluate_deltas(
                        &g,
                        &deltas,
                        Some(&validated),
                        tre_phase,
                    ));
                }
            }
        }

        // D2 Path Traversal (lineage-partitioned) & D3 Precondition (delegated-subject & TRE-gated)
        let graph_guard = self.graph.read().await;
        let (d2_hits, _hub_warn) = self
            .d2_detector
            .write()
            .await
            .process_event(&graph_guard, &validated);
        let target_key = validated
            .target_canonical_id
            .as_deref()
            .or(validated.canonical_actor_uuid.as_deref())
            .unwrap_or(&validated.actor_native_id);
        let has_active_chain =
            !d2_hits.is_empty() || self.d2_detector.read().await.has_active_chain(target_key);
        raw_findings.extend(d2_hits);

        if let Some(d3_hit) = D3PreconditionDetector::evaluate_event(
            &graph_guard,
            &validated,
            tre_phase,
            has_active_chain,
            apm.geo_velocity_anomaly,
        ) {
            raw_findings.push(d3_hit);
        }
        drop(graph_guard);

        let mut situations = Vec::new();
        {
            let mut cep = self.cep.write().await;
            for f in raw_findings {
                situations.push(cep.ingest_finding(f, tre_phase));
            }
        }

        if self.auto_triage_enabled {
            for sit in &situations {
                let _ = self
                    .triage_and_act_on_situation(sit, apm.clone(), None, None)
                    .await;
            }
        }
        self.persist_state_snapshot().await;
        Ok((validated, situations))
    }

    /// Commits a BloodHound OpenGraph CDC node upsert (recomputes reachability & runs D1 if Tier-0 class changed).
    pub async fn cdc_upsert_node(&self, node: OpenGraphNode) -> Vec<RawSituation> {
        let deltas = self.graph.write().await.upsert_node(node);
        let mut situations = Vec::new();
        if !deltas.is_empty() {
            let tre_phase = *self.current_tre_phase.read().await;
            let g = self.graph.read().await;
            let d1_findings = D1PathCreationDetector::evaluate_deltas(&g, &deltas, None, tre_phase);
            drop(g);
            let mut cep = self.cep.write().await;
            for f in d1_findings {
                situations.push(cep.ingest_finding(f, tre_phase));
            }
        }
        if self.auto_triage_enabled {
            for sit in &situations {
                let _ = self
                    .triage_and_act_on_situation(sit, ApmContext::default(), None, None)
                    .await;
            }
        }
        self.persist_state_snapshot().await;
        situations
    }

    /// Commits a BloodHound OpenGraph CDC edge upsert -> Exact Reverse BFS -> D1 Path Creation -> optional auto-triage.
    pub async fn cdc_upsert_edge(
        &self,
        edge: OpenGraphEdge,
        creating_event: Option<&OcsfEvent>,
    ) -> (Vec<ReachabilityDeltaEvent>, Vec<RawSituation>) {
        let deltas = self.graph.write().await.upsert_edge(edge);
        let tre_phase = *self.current_tre_phase.read().await;
        let graph_guard = self.graph.read().await;
        let d1_findings = D1PathCreationDetector::evaluate_deltas(
            &graph_guard,
            &deltas,
            creating_event,
            tre_phase,
        );
        drop(graph_guard);

        let mut situations = Vec::new();
        {
            let mut cep = self.cep.write().await;
            for f in d1_findings {
                situations.push(cep.ingest_finding(f, tre_phase));
            }
        }
        if self.auto_triage_enabled {
            for sit in &situations {
                let _ = self
                    .triage_and_act_on_situation(sit, ApmContext::default(), None, None)
                    .await;
            }
        }
        self.persist_state_snapshot().await;
        (deltas, situations)
    }

    /// Commits a BloodHound OpenGraph CDC edge deletion -> Unbounded recompute -> §1.7 CDC-Confirmed Closure!
    pub async fn cdc_delete_edge(
        &self,
        edge_id: &str,
    ) -> (Vec<ReachabilityDeltaEvent>, Vec<PathRemediationRecord>) {
        let deltas = self.graph.write().await.delete_edge(edge_id);
        let closed = self.path_manager.process_reachability_deltas(&deltas);
        self.persist_state_snapshot().await;
        (deltas, closed)
    }

    /// Runs §1.3.6 Speculative Pre-Merge CI/CD Graph Gating against a Read-Replica snapshot.
    pub async fn evaluate_speculative_pr(
        &self,
        diff: &SpeculativePlanDiff,
    ) -> SpeculativeGateResult {
        let graph_guard = self.graph.read().await;
        SpeculativeGraphGatekeeper::evaluate(&graph_guard, diff)
    }

    /// Runs D4 Ingestion Integrity audit across all configured sources, live lag, DLQ/null rates, canaries,
    /// reconciliations, and entity repairs.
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
        let mut situations = Vec::new();
        {
            let mut cep = self.cep.write().await;
            for f in d4_findings {
                situations.push(cep.ingest_finding(f, tre_phase));
            }
        }
        if self.auto_triage_enabled {
            for sit in &situations {
                let _ = self
                    .triage_and_act_on_situation(sit, ApmContext::default(), None, None)
                    .await;
            }
        }
        self.persist_state_snapshot().await;
        situations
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

    /// Full End-to-End Stage B/C/D Enrichment -> Lock-Free Self-Hosted SGLang OODA Triage ->
    /// External Bayesian Calibration -> TCB Cedar Context Builder -> Parsed Cedar AST PDP ->
    /// Atomic Velocity Reservation & Path Management Loop -> SHA-256 WORM Forensic Ledger!
    #[allow(clippy::too_many_arguments)]
    pub async fn triage_and_act_on_situation(
        &self,
        raw_sit: &RawSituation,
        apm: ApmContext,
        quorum: Option<&Fido2QuorumAttestation>,
        presigned_playbook: Option<&PresignedTier0Playbook>,
    ) -> anyhow::Result<EndToEndTriageRecord> {
        // 1. Snapshot bounded graph + event state briefly and DROP locks BEFORE any network/LLM call!
        let (graph_snapshot, events_snapshot, grants_snapshot, baselines_snapshot, stats_map) = {
            let g = self.graph.read().await.clone();
            let ev_guard = self.ocsf_store.read().await;
            let start_idx = ev_guard.len().saturating_sub(500);
            let evs: Vec<OcsfEvent> = ev_guard.iter().skip(start_idx).cloned().collect();
            let grants = self.oauth_grants.read().await.clone();
            let baselines = self.apm_baselines.read().await.clone();
            let stats: HashMap<_, _> = self
                .normalizer
                .all_stats()
                .into_iter()
                .map(|s| (s.source.clone(), s))
                .collect();
            (g, evs, grants, baselines, stats)
        };

        // 2. Enrich without holding graph locks across optional quarantined summarizer HTTP calls
        let mut bundle: EnrichedSituationBundle =
            self.enricher.enrich(raw_sit, &graph_snapshot, apm).await?;

        // 3. Execute bounded OODA reasoning loop against self-hosted SGLang server (ZERO locks held!)
        let stores = McpBackingStores {
            graph: &graph_snapshot,
            ocsf_events: &events_snapshot,
            oauth_grants: &grants_snapshot,
            apm_baselines: &baselines_snapshot,
            pipeline_stats: &stats_map,
        };
        let triage = self
            .orchestrator
            .run_ooda_triage(&mut bundle, &stores)
            .await;

        // 4. External Hierarchical Bayesian Calibration
        let calibration = self.calibrator.read().await.score(
            &bundle.payload,
            &triage.verdict,
            &triage.diagnostics,
        );

        // 5. Re-read fresh authoritative graph state for TCB Context Builder & Cedar PDP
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

        // 6. Evaluate every proposed action against parsed Cedar Track A v2.1 AST PDP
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

                let mut action_ctx = tcb_context.clone();
                // Refresh live velocity counts & exact target Tier-0 membership per action
                let (p_cnt, g_cnt) = self.velocity.counts(&partition_key, now);
                action_ctx.partition_actions_5m = p_cnt;
                action_ctx.global_actions_5m = g_cnt;
                {
                    let g = self.graph.read().await;
                    action_ctx.resource_is_tier0_control_plane =
                        if action == SoarAction::RevertEdgeCreation {
                            g.get_edge(&target_resource)
                                .map(|e| g.is_tier0(&e.start) || g.is_tier0(&e.end))
                                .unwrap_or(false)
                        } else {
                            g.is_tier0(&target_resource)
                        };
                }

                // Verify FIDO2 quorum attestation matches this specific action when present
                if let Some(q) = quorum {
                    if !q.action.is_empty() && q.action != action.as_cedar_name() {
                        action_ctx.quorum_service_verified = false;
                        action_ctx.quorum_distinct_signers = 0;
                    }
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
                            if rem.state == PathRemediationState::PrOpenedSpeculativeVerified {
                                executed_actions.push(format!("OPENED_PR:{target_resource}"));
                            }
                            opened_remediations.push(rem);
                        }
                        SoarAction::AutoCloseSituation => {
                            executed_actions.push(format!("AUTO_CLOSED:{}", raw_sit.situation_uid));
                        }
                        SoarAction::EscalateHumanTier0Ic | SoarAction::EscalateIngestionOncall => {
                            executed_actions.push(format!("{action:?}:{}", raw_sit.situation_uid));
                        }
                        _ => {
                            // Atomic partition & global velocity reservation
                            if self.velocity.try_reserve_execution(&partition_key, now) {
                                executed_actions.push(format!("{action:?}:{target_resource}"));
                            }
                        }
                    }
                }
                cedar_decisions.push(decision);
            }
        }

        let record = EndToEndTriageRecord {
            situation_uid: raw_sit.situation_uid.clone(),
            affected_principal_canonical_id: bundle.canonical_actor_id.clone(),
            initiating_actor_canonical_id: bundle.initiating_actor_id.clone(),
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
        self.persist_state_snapshot().await;
        Ok(record)
    }
}
