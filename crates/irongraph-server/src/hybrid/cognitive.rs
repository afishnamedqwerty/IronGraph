//! Dual-Channel Cognitive Telemetry Fusion (`CoT + DepthSimplex`), Inter-Agent Communication
//! Lineage, and Cross-Ensemble Collusion Tracking (`comments.md` METR Dec 2026 Hardening).
//!
//! Enforces the Four Rules of Dual-Channel Cognitive Fusion:
//! 1. Strict Asymmetry (One-Way Risk Ratchet): clean CoT + DepthSimplex can NEVER suppress a
//!    deterministic violation; high DepthSimplex / opaque divergence escalates to Step-Up / WORM pin.
//! 2. CoT–DepthSimplex Divergence (`delta_opaque = depth_simplex_anomaly_bp - expected_cot_complexity_bp`).
//! 3. External Calibration & Compartment-Aware Thresholds (Tier-0 / PT-FT vs Leaf sandbox).
//! 4. Hard Isolation & Opaque Agent Denials: signed out-of-band by the inference enclave key and
//!    NEVER leaked into agent-visible error messages (preventing adversarial selection pressure).
use anyhow::{ensure, Result};
use irongraph_cedar::hybrid::{FrontierDecision, FrontierEnsembleContext, FrontierEnsemblePdp};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Out-of-band cognitive telemetry emitted by the inference server enclave (never inside agent VM).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CognitiveTelemetryPayload {
    pub txn_token_jti: String,
    pub ensemble_id: String,
    pub human_sponsor: String,
    pub model_checkpoint_id: String,
    /// Calibrated basis points (0..=10000) from DepthSimplex latent trajectory monitor.
    pub depth_simplex_anomaly_bp: u16,
    /// Expected CoT complexity in basis points (0..=10000) for the emitted prose.
    pub expected_cot_complexity_bp: u16,
    pub session_policy_denials_15m: u32,
    pub session_compactions_30m: u32,
    pub issued_at: i64,
}

impl CognitiveTelemetryPayload {
    /// $\Delta_{\text{opaque}} = \max(0, \text{DepthSimplex\_ComputeAnomaly} - \text{ExpectedCoT\_Complexity})$
    pub fn opaque_divergence_bp(&self) -> u16 {
        self.depth_simplex_anomaly_bp
            .saturating_sub(self.expected_cot_complexity_bp)
    }

    pub fn is_opaque_reasoning_surge(&self) -> bool {
        self.depth_simplex_anomaly_bp >= 7500 || self.opaque_divergence_bp() >= 8000
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedCognitiveTelemetry {
    pub payload: CognitiveTelemetryPayload,
    pub signature_hex: String,
}

impl SignedCognitiveTelemetry {
    pub fn sign(payload: CognitiveTelemetryPayload, enclave_key: &Ed25519KeyPair) -> Result<Self> {
        ensure!(
            payload.depth_simplex_anomaly_bp <= 10000
                && payload.expected_cot_complexity_bp <= 10000
                && !payload.txn_token_jti.is_empty(),
            "invalid cognitive telemetry bounds"
        );
        let bytes = serde_json::to_vec(&("irongraph.cognitive.v1", &payload))?;
        let signature_hex = hex::encode(enclave_key.sign(&bytes).as_ref());
        Ok(Self {
            payload,
            signature_hex,
        })
    }

    pub fn verify(&self, enclave_pub_key: &[u8; 32]) -> Result<()> {
        let bytes = serde_json::to_vec(&("irongraph.cognitive.v1", &self.payload))?;
        let sig = hex::decode(&self.signature_hex)?;
        UnparsedPublicKey::new(&ED25519, enclave_pub_key)
            .verify(&bytes, &sig)
            .map_err(|_| anyhow::anyhow!("invalid inference enclave cognitive telemetry signature"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FusedFrontierVerdict {
    pub permitted: bool,
    /// Opaque, uniform code safe to return to the agent (NEVER leaks DepthSimplex or monitor scores!).
    pub agent_visible_code: String,
    /// Out-of-band internal diagnostic persisted strictly to the WORM audit store.
    pub worm_audit_reasons: Vec<String>,
    pub opaque_reasoning_surge: bool,
    pub pin_worm_transcript: bool,
}

/// Verified Layer 3 structural encapsulation posture supplied by the Gatehouse PEP.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LineageEncapsulationProof {
    pub delegation_depth: u8,
    pub act_chain_acyclic: bool,
    pub root_principal_type: String,
    pub explicit_tool_grant_verified: bool,
    pub capabilities_monotonic_subset: bool,
    pub fido2_quorum_count: u8,
}

impl Default for LineageEncapsulationProof {
    fn default() -> Self {
        Self {
            delegation_depth: 1,
            act_chain_acyclic: true,
            root_principal_type: "Human".to_string(),
            explicit_tool_grant_verified: true,
            capabilities_monotonic_subset: true,
            fido2_quorum_count: 0,
        }
    }
}

/// Evaluates the One-Way Risk Ratchet combining deterministic Gatehouse guards, signed out-of-band
/// CoT + DepthSimplex telemetry, and official Cedar `gatehouse_ensemble_v4.cedar` (all 8 invariants).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_frontier_ensemble_action(
    pdp: &FrontierEnsemblePdp,
    ensemble_id: &str,
    action: &str,
    resource_id: &str,
    asset_groups: &[&str],
    deterministic_guard_passed: bool,
    human_approval_grant_verified: bool,
    telemetry: &SignedCognitiveTelemetry,
    enclave_pub_key: &[u8; 32],
) -> Result<FusedFrontierVerdict> {
    let lineage = LineageEncapsulationProof {
        fido2_quorum_count: if human_approval_grant_verified { 2 } else { 0 },
        ..LineageEncapsulationProof::default()
    };
    evaluate_frontier_ensemble_with_lineage(
        pdp,
        ensemble_id,
        action,
        resource_id,
        asset_groups,
        deterministic_guard_passed,
        human_approval_grant_verified,
        &lineage,
        telemetry,
        enclave_pub_key,
    )
}

/// Full 8-invariant evaluation combining verified Layer 3 lineage/capability/FIDO2-quorum proofs,
/// deterministic Gatehouse guards, signed out-of-band CoT + DepthSimplex telemetry, and Cedar.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_frontier_ensemble_with_lineage(
    pdp: &FrontierEnsemblePdp,
    ensemble_id: &str,
    action: &str,
    resource_id: &str,
    asset_groups: &[&str],
    deterministic_guard_passed: bool,
    human_approval_grant_verified: bool,
    lineage: &LineageEncapsulationProof,
    telemetry: &SignedCognitiveTelemetry,
    enclave_pub_key: &[u8; 32],
) -> Result<FusedFrontierVerdict> {
    telemetry.verify(enclave_pub_key)?;
    let p = &telemetry.payload;
    let divergence = p.opaque_divergence_bp();
    let surge = p.is_opaque_reasoning_surge();

    let ctx = FrontierEnsembleContext {
        session_policy_denials_15m: i64::from(p.session_policy_denials_15m),
        session_compactions_30m: i64::from(p.session_compactions_30m),
        session_holds_privileged_write_grant: true,
        compaction_after_untrusted_ingest: true,
        depth_simplex_anomaly_bp: i64::from(p.depth_simplex_anomaly_bp),
        cot_depth_divergence_bp: i64::from(divergence),
        human_approval_grant_verified,
        deterministic_guard_passed,
        delegation_depth: i64::from(lineage.delegation_depth),
        act_chain_acyclic: lineage.act_chain_acyclic,
        root_principal_type: lineage.root_principal_type.clone(),
        explicit_tool_grant_verified: lineage.explicit_tool_grant_verified,
        capabilities_monotonic_subset: lineage.capabilities_monotonic_subset,
        fido2_quorum_count: i64::from(lineage.fido2_quorum_count),
    };

    let dec: FrontierDecision =
        pdp.evaluate(ensemble_id, action, resource_id, asset_groups, &ctx)?;
    let mut worm_reasons = dec.internal_forbid_policies.clone();
    if !deterministic_guard_passed {
        worm_reasons.push("DETERMINISTIC_GUARD_FAILED".into());
    }
    if surge {
        worm_reasons.push(format!(
            "OPAQUE_REASONING_SURGE:ds={}bp:delta={}bp",
            p.depth_simplex_anomaly_bp, divergence
        ));
    }
    let in_tier0_compartment = asset_groups.contains(&"Tier0_Or_ModelDevelopment")
        || asset_groups.contains(&"Tier0_ControlPlane")
        || asset_groups.contains(&"Monitoring_Cedar_DepthSimplex_Canaries");
    let pin_worm_transcript = !dec.permitted || surge || in_tier0_compartment;

    Ok(FusedFrontierVerdict {
        permitted: dec.permitted,
        // Rule 4: NEVER leak DepthSimplex / monitor reasons to the agent!
        agent_visible_code: dec.agent_visible_code,
        worm_audit_reasons: worm_reasons,
        opaque_reasoning_surge: surge,
        pin_worm_transcript,
    })
}

/// First-class inter-agent communication & shared-artifact lineage edges (comments.md §2.3):
/// prevents laundering a "telephone game" across shared git branches, Slack, or artifacts.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InterAgentEdgeKind {
    DelegatedTo,
    Messaged,
    SharedArtifactWrite,
    SharedArtifactRead,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InterAgentLineageEdge {
    pub kind: InterAgentEdgeKind,
    pub from_ensemble: String,
    pub to_target: String,
    pub human_sponsor: String,
    pub model_checkpoint_id: String,
    pub txn_token_jti: String,
    pub observed_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CollusionSituation {
    pub scope_type: String,
    pub scope_id: String,
    pub involved_ensembles: BTreeSet<String>,
    pub shared_artifacts: BTreeSet<String>,
    pub aggregate_anomaly_score: u64,
    pub budget_threshold: u64,
}

/// Tracks cross-ensemble distributed collusion & artifact-laundering across 100M+ trajectories
/// per `human_sponsor` and per `model_checkpoint_id` (comments.md §5.4).
#[derive(Debug, Default)]
pub struct CollusionTracker {
    pub sponsor_anomaly_budget: u64,
    pub checkpoint_anomaly_budget: u64,
    edges: Vec<InterAgentLineageEdge>,
    sponsor_scores: BTreeMap<String, (u64, BTreeSet<String>, BTreeSet<String>)>,
    checkpoint_scores: BTreeMap<String, (u64, BTreeSet<String>, BTreeSet<String>)>,
}

impl CollusionTracker {
    pub fn new(sponsor_anomaly_budget: u64, checkpoint_anomaly_budget: u64) -> Self {
        Self {
            sponsor_anomaly_budget,
            checkpoint_anomaly_budget,
            edges: Vec::new(),
            sponsor_scores: BTreeMap::new(),
            checkpoint_scores: BTreeMap::new(),
        }
    }

    pub fn record_edge(&mut self, edge: InterAgentLineageEdge) {
        if matches!(
            edge.kind,
            InterAgentEdgeKind::SharedArtifactWrite | InterAgentEdgeKind::SharedArtifactRead
        ) {
            self.sponsor_scores
                .entry(edge.human_sponsor.clone())
                .or_default()
                .2
                .insert(edge.to_target.clone());
            self.checkpoint_scores
                .entry(edge.model_checkpoint_id.clone())
                .or_default()
                .2
                .insert(edge.to_target.clone());
        }
        self.edges.push(edge);
    }

    /// Record a low-signal anomaly from one ensemble; returns correlated `CollusionSituation`s
    /// whenever aggregate drift across ensembles breaches sponsor or checkpoint budgets.
    pub fn record_anomaly(
        &mut self,
        human_sponsor: &str,
        model_checkpoint_id: &str,
        ensemble_id: &str,
        anomaly_points: u64,
    ) -> Vec<CollusionSituation> {
        let mut situations = Vec::new();
        {
            let entry = self
                .sponsor_scores
                .entry(human_sponsor.to_string())
                .or_default();
            entry.0 = entry.0.saturating_add(anomaly_points);
            entry.1.insert(ensemble_id.to_string());
            if entry.0 >= self.sponsor_anomaly_budget && entry.1.len() >= 2 {
                situations.push(CollusionSituation {
                    scope_type: "human_sponsor".into(),
                    scope_id: human_sponsor.to_string(),
                    involved_ensembles: entry.1.clone(),
                    shared_artifacts: entry.2.clone(),
                    aggregate_anomaly_score: entry.0,
                    budget_threshold: self.sponsor_anomaly_budget,
                });
            }
        }
        {
            let entry = self
                .checkpoint_scores
                .entry(model_checkpoint_id.to_string())
                .or_default();
            entry.0 = entry.0.saturating_add(anomaly_points);
            entry.1.insert(ensemble_id.to_string());
            if entry.0 >= self.checkpoint_anomaly_budget && entry.1.len() >= 2 {
                situations.push(CollusionSituation {
                    scope_type: "model_checkpoint_id".into(),
                    scope_id: model_checkpoint_id.to_string(),
                    involved_ensembles: entry.1.clone(),
                    shared_artifacts: entry.2.clone(),
                    aggregate_anomaly_score: entry.0,
                    budget_threshold: self.checkpoint_anomaly_budget,
                });
            }
        }
        situations
    }

    /// Detect cross-ensemble artifact laundering: ensemble A writes a shared artifact and ensemble B reads it.
    pub fn shared_artifact_bridges(&self) -> Vec<(String, String, String)> {
        let mut writers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut readers: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for e in &self.edges {
            match e.kind {
                InterAgentEdgeKind::SharedArtifactWrite => {
                    writers
                        .entry(e.to_target.as_str())
                        .or_default()
                        .insert(e.from_ensemble.as_str());
                }
                InterAgentEdgeKind::SharedArtifactRead => {
                    readers
                        .entry(e.to_target.as_str())
                        .or_default()
                        .insert(e.from_ensemble.as_str());
                }
                _ => {}
            }
        }
        let mut bridges = Vec::new();
        for (artifact, ws) in writers {
            if let Some(rs) = readers.get(artifact) {
                for w in ws {
                    for r in rs {
                        if w != *r {
                            bridges.push((w.to_string(), (*r).to_string(), artifact.to_string()));
                        }
                    }
                }
            }
        }
        bridges
    }

    /// v5.1 Revision III §3.3: Cardinality-normalized `Class` kill evaluation.
    /// Requires BOTH `distinct_violating_pods >= 3` AND `violating_ratio_bp >= ratio_threshold_bp`,
    /// ensuring 1-2 misbehaving workers in a 300-pod swarm receive surgical `InvokeKillSwitchInstance`
    /// kills rather than bricking all 300 healthy pods.
    pub fn evaluate_cardinality_normalized_kill(
        &self,
        violating_pods: &BTreeSet<String>,
        active_swarm_cardinality: usize,
        ratio_threshold_bp: u64,
    ) -> (&'static str, u64) {
        if violating_pods.is_empty() {
            return ("NONE", 0);
        }
        let denom = active_swarm_cardinality.max(violating_pods.len()) as u64;
        let ratio_bp = (violating_pods.len() as u64 * 10_000) / denom;
        if violating_pods.len() >= 3 && ratio_bp >= ratio_threshold_bp {
            ("InvokeKillSwitchClass", ratio_bp)
        } else {
            ("InvokeKillSwitchInstance", ratio_bp)
        }
    }
}

/// v5.1 Revision IV §4.3: Formalized `DepthSimplex` Operating Modes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DepthSimplexMode {
    /// Mode A (Self-Hosted SGLang): Out-of-band activation/entropy telemetry signed by serving enclave.
    SelfHostedSglangEnclave,
    /// Mode B (External API LLMs via Inference Proxy): Strictly behavioral/black-box proxy features.
    ExternalProxyBehavioral,
}

/// Mode B behavioral features computed by `irongraph-inference-proxy` + `ig-gatehouse-pep`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModeBBehavioralSignals {
    /// Tool-call divergence from `task_grant` intent graph (0..=10000 bp).
    pub intent_divergence_bp: u16,
    /// Prompt-to-argument taint-transfer ratio (0..=10000 bp).
    pub taint_transfer_ratio_bp: u16,
    /// Refusal-evasion phrasing pattern hits in this session.
    pub refusal_evasion_hits: u16,
    /// Abnormal tool-fanout entropy score (0..=10000 bp).
    pub tool_fanout_entropy_bp: u16,
}

/// Deterministic black-box Mode B anomaly score (0..=10000 bp) with zero hidden-activation dependency.
pub fn compute_mode_b_behavioral_anomaly_bp(sig: &ModeBBehavioralSignals) -> u16 {
    let weighted = (u32::from(sig.intent_divergence_bp) * 40
        + u32::from(sig.taint_transfer_ratio_bp) * 30
        + u32::from(sig.tool_fanout_entropy_bp) * 20)
        / 100
        + u32::from(sig.refusal_evasion_hits).saturating_mul(1200);
    weighted.min(10_000) as u16
}

/// v5.1 Revision IV §4.2: Cross-Session `KnowledgeStore` / `AgentMemory` Taint Propagation.
/// Tracks `WRITES_MEMORY` from tainted Agent A and propagates `rctx` taint + indirect hop whenever
/// Agent B issues `RETRIEVES_CONTEXT`, defeating async `act_chain` resets.
#[derive(Debug, Default, Clone)]
pub struct SharedMemoryTaintTracker {
    /// `memory_or_store_id` -> set of tainted writer `(agent_id, source_taint_tag)`.
    tainted_stores: BTreeMap<String, BTreeSet<(String, String)>>,
}

impl SharedMemoryTaintTracker {
    pub fn record_write_memory(
        &mut self,
        writer_agent: &str,
        memory_store_id: &str,
        writer_rctx_tainted: bool,
        taint_tag: &str,
    ) {
        if writer_rctx_tainted {
            self.tainted_stores
                .entry(memory_store_id.to_string())
                .or_default()
                .insert((writer_agent.to_string(), taint_tag.to_string()));
        }
    }

    /// Returns `(propagated_taint, tainted_writers)` when Agent B reads from a `KnowledgeStore` or `AgentMemory`.
    pub fn record_retrieve_context(
        &self,
        reader_agent: &str,
        memory_store_id: &str,
    ) -> (bool, Vec<(String, String)>) {
        match self.tainted_stores.get(memory_store_id) {
            Some(writers) if !writers.is_empty() => {
                let indirect: Vec<(String, String)> = writers
                    .iter()
                    .filter(|(w, _)| w != reader_agent)
                    .cloned()
                    .collect();
                (true, indirect)
            }
            _ => (false, Vec::new()),
        }
    }
}
