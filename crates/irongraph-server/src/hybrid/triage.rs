//! Connected v3.2 Reasoning SOC plane over the signed SQLite hybrid journal.
//! Enriches lineage into strictly aliased §3.4 payloads (zero raw vendor kinds),
//! runs bounded SGLang OODA over the 4 read-only v3 MCP tools, calibrates externally,
//! evaluates proposed actions against official Cedar v4.1 (`HybridPdp`), appends to a
//! SHA-256 hash-chained SQLite `triage_ledger`, and formats payloads for all 9 SOC/SOAR platforms.
use super::*;
use crate::connectors::SocSoarConnectorKind;
use irongraph_esr::Role;
use irongraph_mcp::hybrid::{hybrid_tool_definitions_openai, Reader, Session};
use irongraph_sglang::{SglangChatMessage, SglangClient, SglangClientConfig};
use serde::Deserialize;
use sha2::{Digest, Sha256};

const V3_SYSTEM_PROMPT: &str = r#"[IRONGRAPH_PROMPT_VERSION=9.0.0]
You are IronGraph Hybrid v3.2 SecGraph Triage Reasoner.
All entity IDs (N01..N99), edges (G01..G99), evidence pointers (E01..E99), and vendor kinds (V01..V32) are positional aliases.
RULES:
1. NEVER emit raw vendor edge kind strings or unaliased identifiers in citations.
2. For D6A (consumer drift), you MUST invoke `lineage.get_collector_coverage` and cite its coverage evidence alias `E##` in `decisive_evidence`.
3. Separate operational Tier-0 dependency from attacker reachability; never assume missing logs equal absence of access without verified coverage.
4. Emit strictly valid JSON matching verdict_schema v3.0.0 without self-reported probabilities."#;

pub fn v3_verdict_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "verdict_schema_version",
            "triage_class",
            "severity",
            "hypotheses",
            "decisive_evidence",
            "proposed_actions"
        ],
        "properties": {
            "verdict_schema_version": { "type": "string", "const": "3.0.0" },
            "triage_class": { "type": "string", "enum": ["TRUE_POSITIVE", "BENIGN_POSITIVE", "FALSE_POSITIVE", "INDETERMINATE"] },
            "severity": { "type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] },
            "hypotheses": {
                "type": "array",
                "minItems": 2,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "statement", "supporting", "refuting", "status"],
                    "properties": {
                        "id": { "type": "string" },
                        "statement": { "type": "string" },
                        "supporting": { "type": "array", "items": { "type": "string" } },
                        "refuting": { "type": "array", "items": { "type": "string" } },
                        "status": { "type": "string", "enum": ["SUPPORTED", "REFUTED", "INCONCLUSIVE"] }
                    }
                }
            },
            "decisive_evidence": { "type": "array", "minItems": 1, "items": { "type": "string" } },
            "proposed_actions": {
                "type": "array",
                "items": {
                    "type": "string",
                    "enum": [
                        "AutoCloseSituation",
                        "BlockUnregisteredSecretConsumer",
                        "QuarantineSecretArtifact",
                        "RevokePubliclyExposedCredential",
                        "InvokeKillSwitchInstance",
                        "InvokeKillSwitchClass",
                        "InvokeKillSwitchFleet",
                        "ThrottleIntegrationEgress",
                        "EmitCaepSessionRevoked",
                        "RevokeOAuthClient",
                        "ExecuteTier0Playbook"
                    ]
                }
            }
        }
    })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageRequest {
    pub subject: String,
    pub detector: String,
    pub at: Option<i64>,
    pub revision: Option<i64>,
    pub context: Option<String>,
    pub case_id: Option<String>,
    /// True when D8 behavioral/posture correlation flagged a hard anomaly
    /// (non-corporate ASN, unattested device, impossible travel, or data-plane object burst).
    #[serde(default)]
    pub hard_behavioral_posture_anomaly: bool,
    /// True when backed by cryptographic `device_attested == false && corporate_asn == false` telemetry.
    #[serde(default)]
    pub cryptographic_unattested_external_posture: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V3TriageRecord {
    pub case_id: String,
    pub tenant: String,
    pub subject: String,
    pub detector: String,
    pub revision: i64,
    pub valid_at: i64,
    pub mapping_digest: String,
    pub lineage_payload: Value,
    pub tool_calls_made: usize,
    pub invoked_tools: Vec<String>,
    pub fallback_triggered: bool,
    pub fallback_reason: Option<String>,
    pub triage_class: String,
    pub severity: String,
    pub decisive_evidence_canonical: Vec<String>,
    pub v13_passed: bool,
    pub v14_passed: bool,
    pub calibrator_score_bp: u64,
    pub calibrator_ci_width_bp: u64,
    #[serde(default)]
    pub raw_pooled_log_odds: f64,
    #[serde(default)]
    pub calibration_regime: String,
    pub cedar_decisions: Vec<Value>,
    pub shadow_only: bool,
    pub dispatched: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V3LedgerEntry {
    pub sequence: i64,
    pub case_id: String,
    pub revision: i64,
    pub recorded_at: i64,
    pub prev_sha256: String,
    pub entry_sha256: String,
    pub record: V3TriageRecord,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasedV3Verdict {
    verdict_schema_version: String,
    triage_class: String,
    severity: String,
    hypotheses: Vec<AliasedHypothesis>,
    decisive_evidence: Vec<String>,
    proposed_actions: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AliasedHypothesis {
    #[allow(dead_code)]
    id: String,
    #[allow(dead_code)]
    statement: String,
    supporting: Vec<String>,
    refuting: Vec<String>,
    #[allow(dead_code)]
    status: String,
}

/// v5.1 Revision IV §4.3: Tag every field emitted by Pool 2 (`secgraph-summarizer`, `:30001`)
/// with an immutable `epistemic_trust: "UNTRUSTED_TEXT"` marker so attacker-writable claims
/// (e.g., fake CAB approvals in Jira/PR text) can never refute hard posture/graph contradictions.
pub fn tag_untrusted_summarizer_output(summary_text: &str, source_field: &str) -> Value {
    json!({
        "epistemic_trust": "UNTRUSTED_TEXT",
        "source_field": source_field,
        "cannot_refute_hard_posture": true,
        "sanitized_summary": summary_text,
    })
}

/// v5.1 Revision IV §4.3: Anti-sponge tiered context token cap in front of SGLang Pool 1
/// (`<= 32_768` tokens for routine triage; `262_144` reserved strictly for P1 Tier-0/HVA incidents).
pub fn select_sglang_context_cap(is_p1_tier0_or_hva: bool) -> usize {
    if is_p1_tier0_or_hva {
        262_144
    } else {
        32_768
    }
}

/// Build the §3.4 strictly aliased `lineage_context` payload pinned to one `Session`.
pub fn build_lineage_context(
    session: &mut Session<'_>,
    trust: &Trust,
    registry: &Registry,
    view: &View,
    graph: &Assessment,
    subject: &str,
    detector: &str,
) -> Result<Value> {
    let subject_alias = session.register_node_alias(subject)?;
    let node = trust.nodes.get(subject).context("unknown subject")?;
    let facts: Vec<_> = view
        .verified()
        .filter(|f| f.change.context.is_none() || f.change.context == graph.context)
        .collect();

    let mut semantic_path = vec![];
    if let Some(sinks) = graph.witnesses.get(subject) {
        if let Some((_, witness)) = sinks.iter().next() {
            for edge_id in &witness.edges {
                if let Some(f) = facts.iter().find(|f| f.id == *edge_id) {
                    let rule = registry.rule(&f.change.kind).context("unknown rule")?;
                    semantic_path.push(json!({
                        "edge": session.register_edge_alias(&f.id)?,
                        "class": rule.class,
                        "vendor_kind": session.vendor_kind_alias(&f.change.kind)?,
                        "remediation": rule.remedy,
                    }));
                }
            }
        }
    }

    let mut storage = vec![];
    for f in facts
        .iter()
        .filter(|f| f.change.kind == "CONTAINS_SECRET" && f.change.to == subject)
    {
        let vaulted = trust.nodes.get(&f.change.from).is_some_and(|n| n.vault);
        storage.push(json!({
            "store": session.register_node_alias(&f.change.from)?,
            "store_class": if vaulted { "VAULT" } else { "NON_VAULT" },
            "vaulted": vaulted,
            "public": f.change.public,
            "first_observed_days": view.at.saturating_sub(f.change.valid_from).max(0) / 86400,
        }));
    }

    let mut authorized_consumers = vec![];
    let mut authorized_set = BTreeSet::new();
    for f in facts
        .iter()
        .filter(|f| f.change.kind == "AUTHORIZED_CONSUMER" && f.change.from == subject)
    {
        authorized_set.insert(f.change.to.clone());
        authorized_consumers.push(session.register_node_alias(&f.change.to)?);
    }

    let mut observed_consumer = Value::Null;
    if let Some(f) = facts
        .iter()
        .rev()
        .find(|f| f.change.kind == "CONSUMED_BY" && f.change.from == subject)
    {
        observed_consumer = json!({
            "node": session.register_node_alias(&f.change.to)?,
            "evidence": session.register_event_alias(&f.change.evidence)?,
            "matched_authorization": authorized_set.contains(&f.change.to),
        });
    }

    let negative_evidence_valid = ["AUTHORIZED_CONSUMER", "CONSUMED_BY"]
        .iter()
        .all(|k| view.complete(trust, subject, k, view.at, view.at))
        && graph.faults.is_empty();

    let mut sponsor = Value::Null;
    if let Some(f) = facts
        .iter()
        .find(|f| f.change.kind == "SPONSORED_BY" && f.change.from == subject)
    {
        let terminated = trust.nodes.get(&f.change.to).is_some_and(|n| n.terminated);
        sponsor = json!({
            "node": session.register_node_alias(&f.change.to)?,
            "employment_status": if terminated { "TERMINATED" } else { "ACTIVE" },
        });
    }

    let mut ephemeral_delegation_chain = vec![];
    for f in facts
        .iter()
        .filter(|f| f.change.kind == "INVOKED_BY" && f.change.from == subject)
    {
        ephemeral_delegation_chain.push(session.register_node_alias(&f.change.to)?);
        ephemeral_delegation_chain.push(session.register_node_alias(&f.change.from)?);
    }

    let tainted_args_present = facts
        .iter()
        .any(|f| f.change.kind == "CALLED_TOOL" && f.change.from == subject && f.change.tainted);

    let marginal_tre_reduction_bp = if node.role.eligible() || node.role == Role::Runtime {
        let proj = Projection::new(registry, trust, view, graph.context.as_deref());
        proj.cut(&BTreeSet::from([subject.to_owned()]))
            .ok()
            .and_then(|c| {
                if c.actions.is_empty() {
                    return None;
                }
                let after = proj
                    .without(&c.actions.keys().cloned().collect())
                    .ok()?
                    .assess();
                graph
                    .exposure
                    .lower_bp
                    .zip(after.exposure.lower_bp)
                    .map(|(b, a)| b as i64 - a as i64)
            })
            .unwrap_or(0)
    } else {
        0
    };

    Ok(json!({
        "payload_schema_version": "3.0.0",
        "detector": detector,
        "revision": view.revision,
        "valid_at": view.at,
        "mapping_digest": registry.digest,
        "lineage_context": {
            "subject": subject_alias,
            "credential_axis": node.credential.map(|c| format!("{c:?}")).unwrap_or_else(|| "UNKNOWN".into()),
            "mediation_axis": node.mediation.map(|m| format!("{m:?}")).unwrap_or_else(|| "UNKNOWN".into()),
            "semantic_path": semantic_path,
            "storage": storage,
            "authorized_consumers": authorized_consumers,
            "observed_consumer": observed_consumer,
            "negative_evidence_valid": negative_evidence_valid,
            "sponsor": sponsor,
            "marginal_tre_reduction_bp": marginal_tre_reduction_bp,
            "ephemeral_delegation_chain": ephemeral_delegation_chain,
            "camel_taint_summary": {
                "tainted_args_present": tainted_args_present,
                "label_signature_valid": !tainted_args_present
            }
        }
    }))
}

impl Journal {
    pub fn triage_ledger(&self) -> Result<(Vec<V3LedgerEntry>, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT sequence,case_id,revision,recorded_at,prev_sha256,entry_sha256,payload FROM triage_ledger ORDER BY sequence",
        )?;
        let mut cursor = stmt.query([])?;
        let mut entries = Vec::new();
        let mut expected_prev = "0".repeat(64);
        let mut chain_ok = true;
        while let Some(row) = cursor.next()? {
            let sequence: i64 = row.get(0)?;
            let case_id: String = row.get(1)?;
            let revision: i64 = row.get(2)?;
            let recorded_at: i64 = row.get(3)?;
            let prev_sha256: String = row.get(4)?;
            let entry_sha256: String = row.get(5)?;
            let payload: Vec<u8> = row.get(6)?;
            if prev_sha256 != expected_prev {
                chain_ok = false;
            }
            let mut hasher = Sha256::new();
            hasher.update(sequence.to_be_bytes());
            hasher.update(recorded_at.to_be_bytes());
            hasher.update(prev_sha256.as_bytes());
            hasher.update(&payload);
            if hex::encode(hasher.finalize()) != entry_sha256 {
                chain_ok = false;
            }
            expected_prev = entry_sha256.clone();
            let record: V3TriageRecord = serde_json::from_slice(&payload)?;
            entries.push(V3LedgerEntry {
                sequence,
                case_id,
                revision,
                recorded_at,
                prev_sha256,
                entry_sha256,
                record,
            });
        }
        Ok((entries, chain_ok))
    }

    pub fn append_triage_ledger(
        &mut self,
        record: &V3TriageRecord,
        now: i64,
    ) -> Result<V3LedgerEntry> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (seq, prev): (i64, String) = tx
            .query_row(
                "SELECT sequence,entry_sha256 FROM triage_ledger ORDER BY sequence DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or((0, "0".repeat(64)));
        let next_seq = seq + 1;
        let payload = serde_json::to_vec(record)?;
        let mut hasher = Sha256::new();
        hasher.update(next_seq.to_be_bytes());
        hasher.update(now.to_be_bytes());
        hasher.update(prev.as_bytes());
        hasher.update(&payload);
        let entry_sha256 = hex::encode(hasher.finalize());
        tx.execute(
            "INSERT INTO triage_ledger(sequence,case_id,revision,recorded_at,prev_sha256,entry_sha256,payload) VALUES(?,?,?,?,?,?,?)",
            params![next_seq, record.case_id, record.revision, now, prev, entry_sha256, payload],
        )?;
        tx.commit()?;
        Ok(V3LedgerEntry {
            sequence: next_seq,
            case_id: record.case_id.clone(),
            revision: record.revision,
            recorded_at: now,
            prev_sha256: prev,
            entry_sha256,
            record: record.clone(),
        })
    }

    /// Format any v3 triage ledger record (or outbox case) for all 9 enterprise SOC/SOAR connectors.
    pub fn format_connector(
        &self,
        connector: SocSoarConnectorKind,
        case_id: &str,
    ) -> Result<Value> {
        if let Some(payload) = self
            .conn
            .query_row(
                "SELECT payload FROM triage_ledger WHERE case_id=? ORDER BY sequence DESC LIMIT 1",
                [case_id],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
        {
            let rec: V3TriageRecord = serde_json::from_slice(&payload)?;
            return Ok(format_v3_triage_connector(connector, &rec));
        }
        let raw: Vec<u8> = self
            .conn
            .query_row("SELECT payload FROM cases WHERE id=?", [case_id], |r| {
                r.get(0)
            })
            .context("unknown v3 case_id")?;
        let case: Value = serde_json::from_slice(&raw)?;
        Ok(format_v3_case_connector(connector, &case))
    }

    /// Prepare a pinned snapshot for async SGLang OODA triage without holding the journal mutex
    /// across network I/O.
    pub fn prepare_triage_snapshot(&self, req: &TriageRequest, now: i64) -> Result<TriageSnapshot> {
        let at = req.at.unwrap_or(now);
        ensure!(at >= 0, "invalid time");
        let rows = self.rows(req.revision.unwrap_or(i64::MAX))?;
        let view = View::replay(&self.registry, &self.trust, &rows, at);
        ensure!(
            req.revision.is_none_or(|r| r > 0 && view.revision == r),
            "unknown revision"
        );
        ensure!(
            self.trust.nodes.contains_key(&req.subject),
            "unknown triage subject"
        );
        ensure!(
            req.context.is_none() || view.verified().any(|f| f.change.context == req.context),
            "unobserved context"
        );
        let stream_faults_present = !stream_faults(&self.conn)?.is_empty();
        let calibrator = self.load_v3_calibrator()?;
        let partition = req.context.as_deref().unwrap_or("default");
        let (partition_actions_5m, global_actions_5m) = self.count_v3_velocity_5m(partition, at)?;
        Ok(TriageSnapshot {
            trust: self.trust.clone(),
            registry: self.registry.clone(),
            rows,
            at,
            context: req.context.clone(),
            stream_faults_present,
            calibrator,
            partition_actions_5m,
            global_actions_5m,
        })
    }
}

/// Pinned snapshot of hybrid journal state for async SGLang OODA triage outside SQLite locks.
#[derive(Debug, Clone)]
pub struct TriageSnapshot {
    pub trust: Trust,
    pub registry: Registry,
    pub rows: Vec<(i64, Page)>,
    pub at: i64,
    pub context: Option<String>,
    pub stream_faults_present: bool,
    pub calibrator: irongraph_calibrator::HierarchicalBayesianCalibrator,
    pub partition_actions_5m: i64,
    pub global_actions_5m: i64,
}

/// Run the full v3.2 SGLang OODA loop + 4 Hybrid MCP Tools + External Calibration +
/// Official Cedar v4.1 evaluation outside any SQLite lock.
pub async fn execute_v3_ooda(
    snap: &TriageSnapshot,
    req: &TriageRequest,
    sglang_config: Option<&SglangClientConfig>,
) -> Result<V3TriageRecord> {
    let trust = &snap.trust;
    let registry = &snap.registry;
    let rows = &snap.rows;
    let at = snap.at;
    let context = snap.context.as_deref();
    let stream_faults_present = snap.stream_faults_present;
    let mut view = View::replay(registry, trust, rows, at);
    if stream_faults_present {
        view.faults.insert("STREAM_FAULT".into());
    }
    let graph = Projection::new(registry, trust, &view, context).assess();
    let mut session = Session::for_subject(
        Reader {
            trust,
            view: &view,
            registry,
            graph: &graph,
        },
        &req.subject,
    )?;
    let lineage_payload = build_lineage_context(
        &mut session,
        trust,
        registry,
        &view,
        &graph,
        &req.subject,
        &req.detector,
    )?;

    let case_id = req.case_id.clone().unwrap_or_else(|| {
        digest(&(
            "v3.triage.v1",
            &trust.tenant,
            &req.subject,
            &req.detector,
            view.revision,
            at,
        ))
    });

    let mut invoked_tools = Vec::new();
    let mut coverage_aliases = BTreeSet::new();
    let mut fallback_reason: Option<String> = None;
    let mut candidate_json: Option<String> = None;

    if let Some(cfg) = sglang_config {
        match SglangClient::new(cfg.clone()) {
            Ok(client) => {
                let tools = hybrid_tool_definitions_openai();
                let schema = v3_verdict_schema();
                let mut messages = vec![
                    SglangChatMessage {
                        role: "system".into(),
                        content: Some(V3_SYSTEM_PROMPT.into()),
                        reasoning_content: None,
                        tool_calls: None,
                        tool_call_id: None,
                        name: None,
                    },
                    SglangChatMessage {
                        role: "user".into(),
                        content: Some(format!(
                            "Evaluate Hybrid v3.0.0 lineage situation:\n{}",
                            serde_json::to_string(&lineage_payload)?
                        )),
                        reasoning_content: None,
                        tool_calls: None,
                        tool_call_id: None,
                        name: None,
                    },
                ];
                let max_turns = 9usize; // up to 8 tool calls + 1 final grammar-locked turn
                for turn in 0..max_turns {
                    let is_final = session.calls_made() >= 8 || turn == max_turns - 1;
                    let (t_arg, s_arg) = if is_final {
                        (None, Some(&schema))
                    } else {
                        (Some(tools.as_slice()), None)
                    };
                    match client
                        .chat_completion(&messages, t_arg, s_arg, 0.7, 2048)
                        .await
                    {
                        Ok(resp) => {
                            if let Some(calls) = &resp.message.tool_calls {
                                if !calls.is_empty() && !is_final {
                                    messages.push(resp.message.clone());
                                    for tc in calls {
                                        let args: Value =
                                            serde_json::from_str(&tc.function.arguments)
                                                .unwrap_or_else(|_| json!({}));
                                        let alias = args["alias"].as_str().unwrap_or("N01");
                                        invoked_tools.push(tc.function.name.clone());
                                        let out = match session.invoke(&tc.function.name, alias) {
                                            Ok(val) => {
                                                if tc.function.name
                                                    == "lineage.get_collector_coverage"
                                                    && val["complete"] == true
                                                    && val["coverage"]["declarations"] == true
                                                    && val["coverage"]["usage"] == true
                                                {
                                                    if let Some(ev) =
                                                        val["coverage_evidence"].as_str()
                                                    {
                                                        coverage_aliases.insert(ev.to_owned());
                                                    }
                                                }
                                                val.to_string()
                                            }
                                            Err(e) => json!({"error": e.to_string()}).to_string(),
                                        };
                                        messages.push(SglangChatMessage {
                                            role: "tool".into(),
                                            content: Some(out),
                                            reasoning_content: None,
                                            tool_calls: None,
                                            tool_call_id: Some(tc.id.clone()),
                                            name: Some(tc.function.name.clone()),
                                        });
                                    }
                                    continue;
                                }
                            }
                            if let Some(content) = resp.message.content {
                                candidate_json = Some(content);
                            }
                            break;
                        }
                        Err(e) => {
                            fallback_reason = Some(format!("sglang_error: {e}"));
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                fallback_reason = Some(format!("sglang_client_init: {e}"));
            }
        }
    } else {
        fallback_reason = Some("sglang_unconfigured_deterministic_shadow".into());
    }

    // Validate V13 (positional aliases only, zero raw vendor kinds) and V14 (D6A coverage citation).
    let vendor_kinds: BTreeSet<String> = registry.kinds().cloned().collect();
    let (
        triage_class,
        severity,
        decisive_canonical,
        proposed_actions,
        v13_passed,
        v14_passed,
        fallback_triggered,
    ) = match candidate_json
        .as_deref()
        .and_then(|raw| serde_json::from_str::<AliasedV3Verdict>(raw).ok())
    {
        Some(v) if v.verdict_schema_version == "3.0.0" && !v.decisive_evidence.is_empty() => {
            let mut all_cited = v.decisive_evidence.clone();
            for h in &v.hypotheses {
                all_cited.extend(h.supporting.iter().cloned());
                all_cited.extend(h.refuting.iter().cloned());
            }
            let mut resolved = Vec::new();
            let mut v13_ok = true;
            for alias in &all_cited {
                if vendor_kinds.contains(alias) || session.resolve_alias(alias).is_err() {
                    v13_ok = false;
                }
            }
            for alias in &v.decisive_evidence {
                if let Ok(canon) = session.resolve_alias(alias) {
                    resolved.push(canon);
                }
            }
            let v14_ok = req.detector.to_uppercase() != "D6A"
                || v.decisive_evidence
                    .iter()
                    .any(|a| coverage_aliases.contains(a));
            if v13_ok && v14_ok {
                (
                    v.triage_class,
                    v.severity,
                    resolved,
                    v.proposed_actions,
                    true,
                    true,
                    false,
                )
            } else {
                fallback_reason = Some(format!(
                    "post_decode_citation_gate_failed(v13={v13_ok},v14={v14_ok})"
                ));
                (
                    "INDETERMINATE".into(),
                    "HIGH".into(),
                    vec![req.subject.clone()],
                    vec![],
                    v13_ok,
                    v14_ok,
                    true,
                )
            }
        }
        _ => {
            if fallback_reason.is_none() {
                fallback_reason = Some("malformed_or_empty_v3_verdict".into());
            }
            (
                "INDETERMINATE".into(),
                "HIGH".into(),
                vec![req.subject.clone()],
                vec![],
                false,
                req.detector.to_uppercase() != "D6A",
                true,
            )
        }
    };

    // Live External Hierarchical Bayesian / Isotonic Calibrator (`irongraph-calibrator`, never LLM self-confidence!)
    let det_key = match req.detector.to_uppercase().as_str() {
        d if d.starts_with("D1") => "D1_PATH_CREATION",
        d if d.starts_with("D2") => "D2_PATH_TRAVERSAL",
        d if d.starts_with("D3") => "D3_PATH_PRECONDITION",
        d if d.starts_with("D4") => "D4_INGESTION_INTEGRITY",
        _ => "ROUTINE_LEAF",
    };
    let raw_log_odds: f64 = if fallback_triggered || triage_class == "INDETERMINATE" {
        -2.5
    } else {
        let mut s = 1.6_f64;
        if v13_passed {
            s += 0.9;
        } else {
            s -= 2.2;
        }
        if v14_passed {
            s += 0.7;
        } else {
            s -= 2.0;
        }
        if !invoked_tools.is_empty() {
            s += 0.55;
        }
        if graph.faults.is_empty() {
            s += 0.65;
        } else {
            s -= 2.5;
        }
        s += (decisive_canonical.len().min(4) as f64) * 0.25;
        s.clamp(-6.0, 6.0)
    };
    let cal_res = snap.calibrator.score_log_odds(det_key, raw_log_odds);
    let calibrator_score_bp = cal_res.calibrator_score_bp;
    let calibrator_ci_width_bp = cal_res.calibrator_ci_width_bp;
    let calibration_regime = format!("{:?}", cal_res.regime);

    // Authoritative Cedar v4.1 shadow evaluation (dispatched is ALWAYS false)
    let pdp = HybridPdp::load()?;
    let current =
        graph.faults.is_empty() && (trust.expected.is_empty() || graph.covered_through == Some(at));
    // Tier0_Effective populated strictly from `Tier0ControlPlane` + `protected_dependencies` (NEVER HVA).
    let protected = !current
        || trust
            .nodes
            .get(&req.subject)
            .is_some_and(irongraph_lineage::Node::is_tier0_control_plane)
        || graph.standing.protected_dependencies.contains(&req.subject);
    let reach_status = if !current {
        "UNKNOWN_STALE"
    } else if graph.witnesses.contains_key(&req.subject)
        || graph.hva_witnesses.contains_key(&req.subject)
    {
        "REACHABLE_WITHIN_HORIZON"
    } else if graph.possible.contains(&req.subject) {
        "UNKNOWN_STALE"
    } else {
        "UNREACHABLE"
    };
    let axis = view
        .node_for(trust, &req.subject)
        .and_then(|n| n.credential)
        .map(|c| format!("{c:?}"))
        .unwrap_or_else(|| "UNKNOWN".into());
    let collector_age = trust
        .expected
        .values()
        .map(|e| at.saturating_sub(e.verified_since).max(0) / 86400)
        .min()
        .unwrap_or(0);
    let det = req.detector.to_uppercase();
    let neg_valid = lineage_payload["lineage_context"]["negative_evidence_valid"]
        .as_bool()
        .unwrap_or(false);

    let mut cedar_decisions = Vec::new();
    for action in &proposed_actions {
        let kill_scope = match action.as_str() {
            "InvokeKillSwitchInstance" => "INSTANCE",
            "InvokeKillSwitchClass" => "CLASS",
            "InvokeKillSwitchFleet" => "FLEET",
            _ => "UNKNOWN",
        };
        let mut tcb = json!({
            "reach_status": reach_status,
            "all_relevant_sources_fresh": current,
            "open_d4_in_region": !graph.faults.is_empty(),
            "trust_edge_age_hours": 0,
            "actor_probationary": false,
            "canary_touched": false,
            "model_triage_class_benign": matches!(triage_class.as_str(), "BENIGN_POSITIVE" | "FALSE_POSITIVE"),
            "model_triage_class_tp": triage_class == "TRUE_POSITIVE",
            "calibrator_score_bp": calibrator_score_bp,
            "calibrator_ci_width_bp": calibrator_ci_width_bp,
            "partition_actions_5m": snap.partition_actions_5m,
            "partition_action_budget_5m": trust.review.as_ref().map(|r| r.per_partition).unwrap_or(0),
            "global_actions_5m": snap.global_actions_5m,
            "global_action_ceiling_5m": trust.review.as_ref().map(|r| r.global).unwrap_or(0),
            "trigger_d1": det.starts_with("D1"),
            "trigger_d6a": det == "D6A",
            "trigger_d6b": det == "D6B",
            "trigger_d6d_public": det == "D6D_PUBLIC",
            "trigger_d7": det.starts_with("D7"),
            "negative_evidence_valid": neg_valid,
            "min_evidence_collector_age_days": collector_age,
            "credential_axis": axis,
            "prior_consumer_block_applied": false,
            "active_authorized_consumers_7d": lineage_payload["lineage_context"]["authorized_consumers"].as_array().map(|a| a.len()).unwrap_or(0),
            "kill_scope": kill_scope,
            "action_target_verified": trust.nodes.contains_key(&req.subject),
            "effect_scope_verified": false,
            "autonomy_evidence_passed": false,
            "coverage_complete": current,
            "consumer_isolatable": false,
            "dependency_safety_verified": !protected,
            "sustained_misuse_verified": false,
            "public_exposure_verified": det == "D6D_PUBLIC" && current,
            "playbook_presigned_by_quorum": false,
            "playbook_trigger_conditions_met": false,
            "playbook_action_reversible": false,
            "quorum_service_verified": false,
            "quorum_distinct_signers": 0,
            "quorum_all_signers_tier0_ic": false
        });
        if let Some(obj) = tcb.as_object_mut() {
            obj.insert("trigger_d2".into(), json!(det.contains("D2")));
            obj.insert("trigger_d8".into(), json!(det.contains("D8")));
            obj.insert(
                "hard_behavioral_posture_anomaly".into(),
                json!(req.hard_behavioral_posture_anomaly),
            );
            obj.insert(
                "cryptographic_unattested_external_posture".into(),
                json!(req.cryptographic_unattested_external_posture),
            );
            obj.insert("caep_cooldown_active_15m".into(), json!(false));
            obj.insert(
                "target_standard_employee_session".into(),
                json!(
                    !protected
                        && trust
                            .nodes
                            .get(&req.subject)
                            .is_some_and(|n| n.role == irongraph_esr::Role::Human)
                ),
            );
        }
        let would_allow = pdp.shadow(action, &req.subject, Some(protected), tcb)?;
        cedar_decisions.push(json!({
            "action": action,
            "target": req.subject,
            "protected_tier0_effective": protected,
            "would_allow": would_allow,
            "shadow_only": true,
            "dispatched": false
        }));
    }

    Ok(V3TriageRecord {
        case_id,
        tenant: trust.tenant.clone(),
        subject: req.subject.clone(),
        detector: det,
        revision: view.revision,
        valid_at: at,
        mapping_digest: registry.digest.clone(),
        lineage_payload,
        tool_calls_made: session.calls_made(),
        invoked_tools,
        fallback_triggered,
        fallback_reason,
        triage_class,
        severity,
        decisive_evidence_canonical: decisive_canonical,
        v13_passed,
        v14_passed,
        calibrator_score_bp,
        calibrator_ci_width_bp,
        raw_pooled_log_odds: cal_res.raw_pooled_log_odds,
        calibration_regime,
        cedar_decisions,
        shadow_only: true,
        dispatched: false,
    })
}

fn format_v3_triage_connector(connector: SocSoarConnectorKind, rec: &V3TriageRecord) -> Value {
    match connector {
        SocSoarConnectorKind::SplunkEsHec => json!({
            "sourcetype": "irongraph:soar:decision:v3_0",
            "source": "irongraph-hybrid",
            "index": "notable_identity_graph",
            "event": rec
        }),
        SocSoarConnectorKind::MicrosoftSentinel => json!({
            "SchemaVersion": "3.0.0",
            "AlertName": format!("IronGraph Hybrid {} {} ({})", rec.detector, rec.triage_class, rec.case_id),
            "Severity": rec.severity,
            "Entities": rec.decisive_evidence_canonical,
            "ExtendedProperties": {
                "CaseId": rec.case_id,
                "Revision": rec.revision,
                "MappingDigest": rec.mapping_digest,
                "CalibratorScoreBp": rec.calibrator_score_bp,
                "CedarV41Decisions": rec.cedar_decisions,
                "ShadowOnly": true
            }
        }),
        SocSoarConnectorKind::GoogleSecOpsChronicle => json!({
            "metadata": {
                "event_type": "SECURITY_DETECTION_OCSF_2004",
                "product_name": "IronGraph Hybrid",
                "product_version": "3.2.0",
                "product_event_type": rec.triage_class,
            },
            "security_result": [{
                "severity": rec.severity,
                "confidence_details": format!("calibrator_bp={} ci_width_bp={}", rec.calibrator_score_bp, rec.calibrator_ci_width_bp),
                "rule_labels": [
                    {"key": "case_id", "value": rec.case_id},
                    {"key": "detector", "value": rec.detector},
                    {"key": "revision", "value": rec.revision.to_string()}
                ]
            }]
        }),
        SocSoarConnectorKind::CrowdStrikeNextGenSiem => json!({
            "ocsf_class_uid": 2004,
            "ocsf_version": irongraph_contracts::PINNED_OCSF_VERSION,
            "finding_info": {
                "uid": rec.case_id,
                "title": format!("IronGraph Hybrid {} ({})", rec.detector, rec.triage_class),
                "types": [rec.detector],
            },
            "severity": rec.severity,
            "evidences": rec.decisive_evidence_canonical,
            "cedar_decisions": rec.cedar_decisions
        }),
        SocSoarConnectorKind::PaloAltoCortexXsoar => json!({
            "name": format!("[IronGraph v3] {} - {}", rec.severity, rec.case_id),
            "type": "Identity Attack Path",
            "severity": match rec.severity.as_str() { "CRITICAL" => 4, "HIGH" => 3, "MEDIUM" => 2, _ => 1 },
            "CustomFields": {
                "irongraphcaseid": rec.case_id,
                "irongraphcalibratorbp": rec.calibrator_score_bp,
                "irongraphcedardecisions": rec.cedar_decisions
            }
        }),
        SocSoarConnectorKind::TinesWebhook | SocSoarConnectorKind::TorqWebhook => json!({
            "source": "irongraph_hybrid_v3_2",
            "record": rec
        }),
        SocSoarConnectorKind::ServiceNowSecOps => json!({
            "short_description": format!("IronGraph Hybrid [{}] {}: {}", rec.severity, rec.detector, rec.case_id),
            "category": "Identity Attack Path",
            "priority": match rec.severity.as_str() { "CRITICAL" => "1", "HIGH" => "2", "MEDIUM" => "3", _ => "4" },
            "u_irongraph_case_id": rec.case_id,
            "u_cdc_closure_required": true,
            "u_shadow_only": true
        }),
        SocSoarConnectorKind::CaepSharedSignals => json!({
            "iss": "https://irongraph.enterprise.internal",
            "iat": rec.valid_at,
            "jti": format!("caep_v3_{}", rec.case_id),
            "events": {
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
                    "subject": { "format": "opaque", "id": rec.subject },
                    "event_timestamp": rec.valid_at,
                    "initiating_entity": "policy",
                    "reason_admin": { "en": format!("IronGraph Hybrid v3.2 {} ({})", rec.detector, rec.case_id) }
                }
            }
        }),
    }
}

fn format_v3_case_connector(connector: SocSoarConnectorKind, case: &Value) -> Value {
    let cid = case["case_id"].as_str().unwrap_or("unknown").to_owned();
    let det = case["evidence"]["code"].as_str().unwrap_or("D4").to_owned();
    let subj = case["evidence"]["subject"]
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    let sev = if case["evidence"]["incident"] == true {
        "HIGH"
    } else {
        "MEDIUM"
    };
    let rec = V3TriageRecord {
        case_id: cid,
        tenant: case["tenant"].as_str().unwrap_or("unknown").to_owned(),
        subject: subj.clone(),
        detector: det,
        revision: case["revision"].as_i64().unwrap_or(0),
        valid_at: chrono::Utc::now().timestamp(),
        mapping_digest: case["mapping_digest"].as_str().unwrap_or("").to_owned(),
        lineage_payload: case.clone(),
        tool_calls_made: 0,
        invoked_tools: vec![],
        fallback_triggered: false,
        fallback_reason: None,
        triage_class: "INDETERMINATE".into(),
        severity: sev.into(),
        decisive_evidence_canonical: vec![subj],
        v13_passed: true,
        v14_passed: true,
        calibrator_score_bp: 0,
        calibrator_ci_width_bp: 10000,
        raw_pooled_log_odds: 0.0,
        calibration_regime: "Regime1HierarchicalBayesian".into(),
        cedar_decisions: vec![],
        shadow_only: true,
        dispatched: false,
    };
    format_v3_triage_connector(connector, &rec)
}
