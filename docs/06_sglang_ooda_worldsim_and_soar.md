# 06. Deploying WORLDSIM Factory, OMS v1.0 Gate 0, Self-Hosted SGLang OODA Pools, Calibrator & SOAR Integration

> **Component:** 5-Tier WORLDSIM Dataset Factory & Tinker Fine-Tuning · Gate 0 + OpenSSF Model Signing (OMS) v1.0 (`safetensors`-Only) · Dual Physically Isolated SGLang GPU Pools (`:30000`/`:30001`) · Unified v3 Two-Person Adjudication & Calibration-Decay Guard · 9 SOC/SOAR Connectors · Scheduled Live Red-Team Canaries · 30-Day `igctl.py qualify`.
>
> **Back to Index:** [deploy.md](../deploy.md)

---

## 1. Enterprise Model Fine-Tuning (`causal_factory/` + Tinker)

Train an enterprise-private `inkling-2-mini-secgraph` checkpoint tuned to your own Tier-1 topology and base rates without exposing raw secrets or PII:

```bash
# 1. Dry-run verification on sample Tier-1 closed IR JSONL (runs all 5 tiers + G1-G9 + Tinker dry-run)
bash causal_factory/run_enterprise_factory.sh \
  causal_factory/examples/sample_enterprise_tier1_incidents.jsonl \
  ./out/enterprise_run

# 2. Production Tinker fine-tuning run against your sanitized Tier-1 incident history
TINKER_MODE="" bash causal_factory/run_enterprise_factory.sh \
  /secure/ir_history/org_tier1_closed.jsonl \
  /secure/out/enterprise_run
```

The factory automatically executes:
- **Tiers 1–5:** Org profile fit, purple-team calibration campaigns, 8-arm interventional counterfactuals (including the v5.1 `HVA_DATA_EXFIL` family teaching D2+D8 `EmitCaepSessionRevoked`), Tier-4 adversarial summarizer hardening, and all 16 Tier-5 ingestion fault codes.
- **Quality Gates G1–G9:** Strict Rust deserialization, KS structural fidelity, adversarial validation (`AUC <= 0.60`), 100% sim-to-live agreement, leakage probe (`AUC <= 0.55`), zero cross-split duplicates/family overlap, zero PII/secret hits, and collector parity.
- **3-Stage Tinker Pipeline:** SFT (`LoRA rank = 32`), RLVR/GRPO, and Quarantined Summarizer training.

---

## 2. Mandatory Gate 0 Contract Parity + OpenSSF Model Signing (OMS) v1.0 Check

Before promoting any base model or externally trained Tinker LoRA adapter into `irongraph-t0`, run air-gapped `modelscan`, sign an OMS v1.0 manifest bundle, and verify with **`irongraph-server gate0-check`**:

```bash
target/release/irongraph-server gate0-check \
  --training-manifest /secure/out/enterprise_run/tinker_model/training_manifest.yaml \
  --production-manifest contracts/manifest.yaml \
  --oms-bundle /secure/out/enterprise_run/tinker_model/oms_bundle.json \
  --oms-pub-key-hex "$OMS_PUBLISHER_ED25519_PUB_HEX"
# Must output: "ExactMatch" (exits non-zero on ANY contract mismatch, invalid OMS signature,
# .bin/.pt/.pth/.pkl pickle artifact, unpinned OCI image tag, or failed Tinker quarantine check!)
```

### Required `oms_bundle.json` Structure

```json
{
  "oms_spec_version": "1.0",
  "model_id": "inkling-2-mini-secgraph-v5.1",
  "signer_identity": "oidc://sec-release@enterprise.internal",
  "file_digests": {
    "model-00001.safetensors": "<64-hex SHA-256>",
    "tokenizer.json": "<64-hex SHA-256>"
  },
  "lora_adapter_digest": "<64-hex SHA-256>",
  "oci_image_digest": "registry.internal/sglang/serving@sha256:<64-hex SHA-256>",
  "tinker_quarantine_passed": true,
  "modelscan_clean": true,
  "signature_hex": "<128-hex detached Ed25519 signature over canonical manifest>"
}
```

---

## 3. Deploying Dual Physically Isolated Self-Hosted SGLang GPU Pools

Deploy both GPU pools inside the isolated `irongraph-t0` namespace (`secgraph-inference-zero-egress`: `egress: []`, ingress permitted **only** from `irongraph-server`). Both launcher scripts enforce **`--load-format safetensors`** and `--grammar-backend xgrammar`:

### Pool 1 — Privileged Verdict Reasoner (`:30000`, taint `gpu-pool=secgraph-verdict`)

```bash
MODEL_PATH=/models/inkling-2-mini-secgraph-v5.1 \
SERVED_MODEL_NAME=inkling-2-mini-secgraph-v5.1 \
SPIFFE_CERT_FILE=/run/spire/certs/svid.pem \
SPIFFE_KEY_FILE=/run/spire/certs/key.pem \
bash deploy/sglang/launch_verdict.sh
```

- Receives **strictly positional aliases** (`N01..N99`, `G01..G99`, `E01..E99`, `V01..V32`) and calls only the 4 read-only Hybrid MCP tools (`lineage.get_secret_blast_radius`, `lineage.get_sponsor_chain`, `agent.get_runtime_profile`, `lineage.get_collector_coverage`).
- Protected by anti-sponge tiered context caps (`<= 32k` routine / `262k` reserved for P1 `Tier0ControlPlane` & `HighValueAsset` incidents).

### Pool 2 — Quarantined Summarizer (`:30001`, taint `gpu-pool=secgraph-summarizer-quarantine`)

```bash
MODEL_PATH=/models/secgraph-summarizer-v5.1 \
SERVED_MODEL_NAME=secgraph-summarizer-v5.1 \
bash deploy/sglang/launch_summarizer.sh
```

- **Zero tools, zero verdict authority, zero Cedar/API egress.** Every emitted field carries immutable `epistemic_trust: "UNTRUSTED_TEXT"` so attacker-writable PR/Jira claims can never refute hard posture/graph contradictions.

### Wire `irongraph-server` to Self-Hosted SGLang

```bash
SGLANG_VERDICT_URL=https://secgraph-verdict-sglang.irongraph-t0.svc.cluster.local:30000 \
SGLANG_VERDICT_MODEL=inkling-2-mini-secgraph-v5.1 \
/srv/irongraph/release/irongraph-server --contracts-dir /srv/irongraph/release/contracts \
  hybrid --trust /srv/irongraph/config/trust.json --db /srv/irongraph/state/journal.sqlite \
  listen --access /srv/irongraph/config/access.json --integrations /srv/irongraph/config/integrations.json
```

---

## 4. Unified v3 Two-Person Adjudication, Live Calibrator Refit & WORM Ledger

SOC analysts adjudicate shadow verdicts using **two distinct transport-authenticated principals in distinct role-groups**:

```bash
# 1. Analyst A submits adjudicated ground truth for a shadow triage case
curl -X POST --cert analyst-a.crt --key analyst-a.key --cacert ca.crt \
  -H "Authorization: Bearer $ANALYST_A_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  -H "Content-Type: application/json" \
  -d '{"case_id":"case-42","trigger_key":"D2_PATH_TRAVERSAL","pooled_log_odds":2.8,"verdict_correct":true}' \
  https://irongraph.corp.internal/v3/feedback/submit

# 2. Admin B (distinct authenticated principal & role-group) confirms the label
curl -X POST --cert admin-b.crt --key admin-b.key --cacert ca.crt \
  -H "Authorization: Bearer $ADMIN_B_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  -H "Content-Type: application/json" \
  -d '{"feedback_id":"<returned-feedback-id>"}' \
  https://irongraph.corp.internal/v3/feedback/confirm

# 3. Refit and persist live SQLite HierarchicalBayesianCalibrator (zero downtime)
curl -X POST --cert admin-b.crt --key admin-b.key --cacert ca.crt \
  -H "Authorization: Bearer $ADMIN_B_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  https://irongraph.corp.internal/v3/calibrator/refit

# 4. Verify SHA-256 hash-chained WORM forensic ledger integrity (chain_verified: true)
curl --cert analyst-a.crt --key analyst-a.key --cacert ca.crt \
  -H "Authorization: Bearer $ANALYST_A_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  https://irongraph.corp.internal/v3/ledger
```

> **Automatic Drift Circuit Breaker:** If rolling 14-day ECE (`> 0.04`), Brier (`> 0.15`), Wilson CI width (`> 2000 bp`), or Jensen-Shannon base-rate drift (`> 0.10`) breaches bounds, IronGraph automatically demotes to `OBSERVE_ONLY_SHADOW` (`P1 CALIBRATOR_DRIFT_DEMOTION`) until recalibrated.

---

## 5. Connecting All 9 Native SOC/SOAR Platforms

Format or stream cases with signed delivery receipts (`splunk_soar`, `sentinel`, `xsoar`, `tines`, `torq`, `slack`, `pagerduty`, `jira`, `servicenow`) via `POST /v3/connectors/format` or `integrations.json → sink`:

```bash
curl -X POST --cert analyst-a.crt --key analyst-a.key --cacert ca.crt \
  -H "Authorization: Bearer $ANALYST_A_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  -H "Content-Type: application/json" \
  -d '{"connector":"pagerduty","case_id":"case-42"}' \
  https://irongraph.corp.internal/v3/connectors/format
```

> **Delivery != Remediation:** Confirming a SOAR delivery receipt (`hybrid ack`) records ticket delivery only; closing an attack path strictly requires independent provider read-back (`hybrid readback` / `cutover`).

---

## 6. Continuous Live Red-Teaming & 30-Day Rollout Qualification

### 6.1 Scheduled Non-Destructive Red-Team Canary (`tests/live_redteam_canary.py`)

Run daily via cron/CronJob to verify format-agnostic `fingerprint.v2`, Pool 2 `UNTRUSTED_TEXT` epistemic tagging, and D2+D8 HVA canary readiness:

```bash
python3 tests/live_redteam_canary.py
```

### 6.2 Live 30-Day Rollout Qualification (`igctl.py qualify`)

To evaluate readiness for bounded reversible non-Tier-0 autonomy (APM L5), submit a **genuine `>= 30`-day live customer cohort** (synthetic `WORLDSIM` cohorts are rejected) signed by two independent reviewers from `trust.json → review.approvers`:

```bash
python3 deploy/production/igctl.py qualify \
  --prefix /srv/irongraph \
  --evidence /secure/qualification/30d-live-cohort/
```

Qualification enforces:
- `critical_misses == 0` and `expired_unconfirmed_invocations == 0`
- All 9 operational signoffs (`collector_conformance`, `model_holdout`, `graph_parity`, `policy_assurance`, `mandatory_mediation`, `provider_readback`, `recovery`, `lifecycle`, `data_boundary`)
- Measured P99 latency SLOs across `>= 100` live samples (`local_authorization_us <= 9999`, `receiver_kill_ms <= 5000`, `caep_ms <= 14999`, `d6a_push_ms <= 30000`)

---

**Back to Master Index:** [deploy.md](../deploy.md)
