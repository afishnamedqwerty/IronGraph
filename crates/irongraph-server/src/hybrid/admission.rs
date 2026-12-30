//! Read-only evaluation of normalized prospective changes. A candidate cannot
//! advance any health watermark or serve as proof of an actual provider effect.
use super::*;
use irongraph_esr::Role;

impl Journal {
    pub(super) fn coverage(&self, view: &View, graph: &Assessment, findings: &Findings) -> Value {
        let at = view.at;
        let expected = self.trust.expected.len();
        let complete = expected > 0 && graph.faults.is_empty() && graph.covered_through == Some(at);
        let reachable: BTreeSet<_> = self
            .trust
            .nodes
            .iter()
            .filter(|(id, n)| n.role == Role::SecretArtifact && graph.witnesses.contains_key(*id))
            .map(|(id, _)| id)
            .collect();
        let vaulted = reachable
            .iter()
            .filter(|id| findings.placements.get(**id) == Some(&"VAULTED_ONLY"))
            .count();
        let standing: BTreeSet<_> = graph
            .standing
            .static_bindings
            .iter()
            .map(|(s, _)| s)
            .filter(|s| reachable.contains(*s))
            .collect();
        let monitored = standing
            .iter()
            .filter(|id| {
                ["AUTHORIZED_CONSUMER", "CONSUMED_BY", "AUTHENTICATES_AS"]
                    .iter()
                    .all(|k| view.complete(&self.trust, id, k, at, at))
            })
            .count();
        let ratio = |x: usize, n: usize| {
            if complete && n > 0 {
                Some(x * 10000 / n)
            } else {
                None
            }
        };
        json!({"expected_sources":expected,"registered_sources":self.trust.producers.len(),
            "inventory_current":complete,"reachable_secrets":reachable.len(),"vaulted_only":vaulted,
            "vaulted_bp":ratio(vaulted,reachable.len()),"reachable_static":standing.len(),
            "current_consumption_checkpoints":monitored,"checkpoint_coverage_bp":ratio(monitored,standing.len())})
    }

    pub fn preflight(&self, mut candidate: Page, revision: i64, now: i64) -> Result<Value> {
        self.trust.validate_page(&candidate, now)?;
        let mut rows = self.rows(i64::MAX)?;
        let previous = rows
            .iter()
            .rev()
            .find(|(_, p)| p.producer == candidate.producer)
            .context("missing baseline producer")?;
        ensure!(
            candidate.tenant == self.trust.tenant
                && candidate.scope == previous.1.scope
                && candidate.observed_at == now
                && candidate.sequence.checked_sub(1) == Some(previous.1.sequence)
                && candidate.coverage.is_empty()
                && !candidate.changes.is_empty()
                && candidate.changes.iter().all(|c| c.valid_from == now
                    && matches!(c.decision, Decision::Verified | Decision::Delete)),
            "expected current, scoped changes without replacement checkpoints"
        );
        let baseline = View::replay(&self.registry, &self.trust, &rows, now);
        // v4 Defect 8: Scope prevention-gate baseline fault checks strictly to faults whose scope
        // intersects the candidate change's affected subgraph & producer (e.g., a stale Snowflake
        // producer does not block a GitHub repo A change!).
        let mut affected_nodes: BTreeSet<String> = BTreeSet::new();
        for c in &candidate.changes {
            affected_nodes.insert(c.from.clone());
            affected_nodes.insert(c.to.clone());
        }
        let affected_producers: BTreeSet<String> = [candidate.producer.clone()].into();
        let baseline_relevant_faults =
            baseline.faults_intersecting(&self.trust, &affected_nodes, &affected_producers);
        let producer_covered = previous.1.coverage.iter().any(|c| {
            c.reconciled && c.permissions_ok && c.all_pages && c.through >= now && c.since <= now
        });
        ensure!(
            baseline.revision == revision
                && stream_faults(&self.conn)?.is_empty()
                && baseline_relevant_faults.is_empty()
                && (baseline.covered_through(&self.trust) == Some(now) || producer_covered),
            "stale or incomplete baseline"
        );
        for c in &candidate.changes {
            if c.decision == Decision::Delete {
                ensure!(
                    baseline
                        .verified()
                        .any(|f| f.producer == candidate.producer && f.id == c.relation()),
                    "withdrawal has no support"
                );
            }
        }
        let proposal = digest(&candidate);
        candidate.coverage = previous.1.coverage.clone();
        rows.push((
            revision.checked_add(1).context("revision overflow")?,
            candidate,
        ));
        let future = View::replay(&self.registry, &self.trust, &rows, now);
        let future_relevant_faults =
            future.faults_intersecting(&self.trust, &affected_nodes, &affected_producers);
        let mut contexts: BTreeSet<_> = baseline
            .verified()
            .chain(future.verified())
            .map(|f| f.change.context.as_deref())
            .collect();
        if contexts.iter().any(Option::is_some) {
            contexts.remove(&None);
        }
        if contexts.is_empty() {
            contexts.insert(None);
        }
        let mut impacts = vec![];
        let mut admissible = future_relevant_faults.is_empty();
        for ctx in contexts {
            let old = Projection::new(&self.registry, &self.trust, &baseline, ctx);
            let new = Projection::new(&self.registry, &self.trust, &future, ctx);
            let before = old.assess();
            let after = new.assess();
            let mut delta = ChangeImpact::compare_scoped(
                &before,
                &after,
                &baseline_relevant_faults,
                &future_relevant_faults,
            );
            // v5.1 Revision I Split Preflight Policy:
            // - `Tier0ControlPlane`: hard-reject ANY new principal-to-sink pair or min-cut reduction.
            // - `HighValueAsset`: permit new readers iff beneficiary holds attested `C2`/`C3` + `M3`
            //   posture AND the target HVA environment passes `enforced_perimeter_verified() == true`;
            //   hard-reject any `C0`/`C0b`, unattested, or off-perimeter grant.
            let mut rejected_hva_grants = Vec::new();
            let mut approved_hva_grants = Vec::new();
            for (reader, sinks_map) in &after.hva_witnesses {
                for sink in sinks_map.keys() {
                    let existed = before
                        .hva_witnesses
                        .get(reader)
                        .is_some_and(|m| m.contains_key(sink));
                    if existed {
                        continue;
                    }
                    let reader_posture_ok = future.node_for(&self.trust, reader).is_some_and(|n| {
                        matches!(
                            n.credential,
                            Some(
                                irongraph_lineage::Credential::C2
                                    | irongraph_lineage::Credential::C3
                            )
                        ) && n.mediation == Some(irongraph_lineage::Mediation::M3)
                    });
                    let perimeter_ok = self
                        .trust
                        .nodes
                        .get(sink)
                        .is_some_and(irongraph_lineage::Node::enforced_perimeter_verified);
                    if reader_posture_ok && perimeter_ok {
                        approved_hva_grants.push((reader.clone(), sink.clone()));
                    } else {
                        rejected_hva_grants.push(json!({
                            "reader": reader,
                            "hva_sink": sink,
                            "reader_posture_c2_c3_m3": reader_posture_ok,
                            "enforced_perimeter_verified": perimeter_ok,
                        }));
                    }
                }
            }
            // If every `new_data_access` impact was strictly an approved HVA reader grant and no
            // Tier-0 or standing-trust regression occurred, do not falsely block the PR!
            if !approved_hva_grants.is_empty() && rejected_hva_grants.is_empty() {
                let approved_set: BTreeSet<(&str, &str)> = approved_hva_grants
                    .iter()
                    .map(|(r, s)| (r.as_str(), s.as_str()))
                    .collect();
                let non_approved_data_access = delta
                    .new_data_access
                    .iter()
                    .any(|(src, dst, _)| !approved_set.contains(&(src.as_str(), dst.as_str())));
                if !non_approved_data_access
                    && delta.new_pairs.is_empty()
                    && delta.new_downstream.is_empty()
                    && delta.new_sessions.is_empty()
                    && delta.new_unclassified.is_empty()
                    && delta.new_agent_routes.is_empty()
                    && delta.new_static_bindings.is_empty()
                    && delta.new_issuers.is_empty()
                    && delta.new_ambient_agents.is_empty()
                    && baseline_relevant_faults.is_empty()
                    && future_relevant_faults.is_empty()
                    && before.context == after.context
                {
                    delta.blocked = false;
                }
            }
            let mut reduced = vec![];
            for entry in before.witnesses.keys().filter(|k| {
                after.witnesses.contains_key(*k)
                    && baseline
                        .node_for(&self.trust, k)
                        .is_some_and(|n| n.role.eligible())
            }) {
                let entries = [entry.clone()].into();
                let a = old.cut(&entries)?.cost;
                let b = new.cut(&entries)?.cost;
                if b < a {
                    reduced.push((entry.clone(), a, b));
                }
            }
            admissible &= !delta.blocked && reduced.is_empty() && rejected_hva_grants.is_empty();
            impacts.push(json!({
                "context": ctx,
                "impact": delta,
                "reduced_cuts": reduced,
                "approved_hva_grants": approved_hva_grants,
                "rejected_hva_grants": rejected_hva_grants,
                "faults": future_relevant_faults,
            }));
        }
        ensure!(
            self.conn
                .query_row("SELECT max(revision) FROM journal", [], |r| r
                    .get::<_, i64>(0))?
                == revision
                && stream_faults(&self.conn)?.is_empty(),
            "baseline changed during preflight"
        );
        Ok(
            json!({"admissible":admissible,"revision":revision,"candidate_digest":proposal,
            "contexts":impacts,"applied":false}),
        )
    }
}

/// v5.1 Revision II §2.2: OpenSSF Model Signing (OMS) v1.0 + `safetensors`-only supply-chain
/// verification bundle required by `gate0-check` before SGLang Pools 1 or 2 mount any checkpoint
/// or Tinker LoRA adapter.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OmsModelSupplyChainBundle {
    pub oms_spec_version: String,
    pub model_id: String,
    pub signer_identity: String,
    /// Relative artifact paths -> lowercase 64-hex SHA-256 digests.
    pub file_digests: BTreeMap<String, String>,
    pub lora_adapter_digest: Option<String>,
    /// Immutable OCI serving container digest (`...@sha256:<64 hex>`).
    pub oci_image_digest: String,
    pub tinker_quarantine_passed: bool,
    pub modelscan_clean: bool,
    pub signature_hex: String,
}

impl OmsModelSupplyChainBundle {
    pub fn canonical_manifest_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "irongraph.oms.v1",
            &self.oms_spec_version,
            &self.model_id,
            &self.signer_identity,
            &self.file_digests,
            &self.lora_adapter_digest,
            &self.oci_image_digest,
            self.tinker_quarantine_passed,
            self.modelscan_clean,
        ))?)
    }

    pub fn sign(mut self, publisher_key: &ring::signature::Ed25519KeyPair) -> Result<Self> {
        let msg = self.canonical_manifest_bytes()?;
        self.signature_hex = hex::encode(publisher_key.sign(&msg).as_ref());
        Ok(self)
    }
}

/// Enforce all 4 mandatory SAIF 2.0 / OMS v1.0 supply-chain gates:
/// 1. Detached OMS v1.0 cryptographic signature over file manifest & LoRA digest
/// 2. Zero-Pickle Execution Ban (rejects `.bin`, `.pt`, `.pth`, `.pkl`; requires `.safetensors`)
/// 3. Immutable OCI `@sha256:<64 hex>` image digest pinning
/// 4. External Tinker output quarantine (`tinker_quarantine_passed && modelscan_clean`)
pub fn verify_oms_model_supply_chain(
    bundle: &OmsModelSupplyChainBundle,
    publisher_pub_key: &[u8; 32],
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    ensure!(
        bundle.oms_spec_version == "1.0"
            && !bundle.model_id.trim().is_empty()
            && !bundle.signer_identity.trim().is_empty()
            && !bundle.file_digests.is_empty(),
        "OMS_VIOLATION: invalid OMS v1.0 metadata or empty file manifest"
    );
    // 1. Detached OMS signature
    let msg = bundle.canonical_manifest_bytes()?;
    let sig = hex::decode(&bundle.signature_hex).context("invalid OMS signature hex")?;
    UnparsedPublicKey::new(&ED25519, publisher_pub_key)
        .verify(&msg, &sig)
        .map_err(|_| anyhow::anyhow!("OMS_VIOLATION: detached OMS v1.0 signature mismatch"))?;
    // 2. Zero-Pickle Execution Ban (`safetensors`-only weights)
    let mut has_safetensors = false;
    for (file, digest_hex) in &bundle.file_digests {
        let lower = file.to_ascii_lowercase();
        ensure!(
            !(lower.ends_with(".bin")
                || lower.ends_with(".pt")
                || lower.ends_with(".pth")
                || lower.ends_with(".pkl")),
            "OMS_VIOLATION: forbidden pickle/arbitrary-deserialization weight artifact '{}'",
            file
        );
        ensure!(
            digest_hex.len() == 64 && digest_hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "OMS_VIOLATION: malformed SHA-256 digest for '{}'",
            file
        );
        if lower.ends_with(".safetensors") {
            has_safetensors = true;
        }
    }
    ensure!(
        has_safetensors,
        "OMS_VIOLATION: checkpoint must contain verified .safetensors weight artifacts"
    );
    // 3. Immutable OCI runtime digest pinning
    let sha_part = bundle
        .oci_image_digest
        .split_once("@sha256:")
        .map(|(_, h)| h)
        .unwrap_or("");
    ensure!(
        sha_part.len() == 64 && sha_part.bytes().all(|b| b.is_ascii_hexdigit()),
        "OMS_VIOLATION: SGLang OCI image must be pinned by immutable @sha256 digest"
    );
    // 4. Tinker output quarantine verification
    ensure!(
        bundle.tinker_quarantine_passed && bundle.modelscan_clean,
        "OMS_VIOLATION: Tinker LoRA output failed air-gapped modelscan or quarantine checks"
    );
    Ok(())
}
