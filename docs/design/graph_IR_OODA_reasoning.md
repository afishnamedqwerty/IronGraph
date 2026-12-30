# IronGraph v4 Graph-Conditioned Incident Response OODA Reasoning: WORLDSIM Fine-Tuning, Self-Hosted SGLang, External Calibration & Deterministic Cedar SOAR

> **How IronGraph fuses a live, cryptographically signed Identity Attack Graph with an enterprise-tuned `inkling-2-mini-secgraph` reasoning model on self-hosted SGLang — delivering causal, evidence-cited OODA alert reasoning gated by external Bayesian calibration, official Cedar v4.1 / Frontier Ensemble policies, a hash-chained WORM forensic ledger, and 9 SOC/SOAR connectors.**

---

## Table of Contents

1. [Why Graph-Conditioned Reasoning Beats General-Purpose SOC LLMs](#1-why-graph-conditioned-reasoning-beats-general-purpose-soc-llms)
2. [WORLDSIM Dataset Factory & Tinker Fine-Tuning (`causal_factory/`)](#2-worldsim-dataset-factory--tinker-fine-tuning-causal_factory)
3. [Gate 0 Contract Parity & Physically Isolated Self-Hosted SGLang Pools](#3-gate-0-contract-parity--physically-isolated-self-hosted-sglang-pools)
4. [The Bounded Graph-Conditioned OODA Loop & 4 Read-Only Hybrid MCP Tools](#4-the-bounded-graph-conditioned-ooda-loop--4-read-only-hybrid-mcp-tools)
5. [External Calibration, Authenticated Two-Person Adjudication & V13/V14 Verifiers](#5-external-calibration-authenticated-two-person-adjudication--v13v14-verifiers)
6. [Deterministic Cedar v4.1 (11 Actions), Frontier Ensemble (8 Invariants) & Symbolic Theorems](#6-deterministic-cedar-v41-11-actions-frontier-ensemble-8-invariants--symbolic-theorems)
7. [WORM Forensic Ledger, 9 SOC/SOAR Connectors & APM L3 → L5 Rollout Qualification](#7-worm-forensic-ledger-9-socsoar-connectors--apm-l3--l5-rollout-qualification)
8. [Reference Map](#8-reference-map)

---

## 1. Why Graph-Conditioned Reasoning Beats General-Purpose SOC LLMs

In modern enterprise breaches, the exact same cloud or SaaS API call is benign CI/CD automation on one identity and a catastrophic Tier-0 compromise on another. General-purpose SOC copilots fail in three ways:
1. **Context blindness**: Evaluating isolated SIEM logs without live multi-hop Tier-0 reachability, conjunctive IAM permissions, or collector coverage freshness.
2. **Prompt injection & uncalibrated self-confidence**: Reading raw attacker-writable fields (`User-Agent`, PR titles, commit messages, ticket bodies) inside the same context window as privileged SOAR tools, then trusting self-reported LLM confidence numbers (`"confidence": 0.99`).
3. **Unverifiable autonomy**: Letting a probabilistic model mutate production IAM or close Tier-0 alerts without deterministic policy boundaries or independent read-back.

IronGraph v4 separates **probabilistic forensic reasoning** from **deterministic authority**:

```mermaid
flowchart TB
    subgraph Train["1. Offline Enterprise Model Factory (WORLDSIM + Tinker)"]
        T1["Org Tier-1 Closed IR\n(Structural Profile Fit)"] --> Factory["WORLDSIM Tiers 2-5\n(Purple Team, 8-Arm Counterfactuals,\nAdversarial Content, 16-Fault Integrity)"]
        Factory --> QA["Quality Gates G1-G9\n(KS Fidelity, Leakage Probe,\nZero Split Overlap, Privacy Scan)"]
        QA --> Tinker["Tinker Fine-Tuning\n(SFT + RLVR/GRPO on\nInkling-2-Mini-SecGraph)"]
        Tinker --> Gate0["Gate 0 ExactMatch\n(contracts/manifest.yaml)"]
    end

    subgraph Runtime["2. Live Graph-Conditioned OODA (irongraph-t0 Compartment)"]
        Graph["Signed SQLite Lineage Journal\n+ Two-Stage Graph Engine\n+ D1-D8 Detectors"] --> Enrich["Strict Positional Aliasing\n(N01..N99, G01..G99, E01..E99, V01..V32)\n+ Quarantined Summarizer (:30001)"]
        Enrich --> Verdict["Privileged Verdict Pool\n(Self-Hosted SGLang :30000,\nxgrammar JSON Schema v3.0.0)"]
        Verdict <-->|"Bounded Read-Only Tool Calls"| MCP["4 Hybrid MCP Tools\n(Secret Blast Radius, Sponsor Chain,\nRuntime Profile, Collector Coverage)"]
    end

    subgraph Assurance["3. Non-Probabilistic Assurance & SOAR Delivery"]
        Verdict --> V1314["V13/V14 Citation & Coverage Checks\n+ External Bayesian/Isotonic Calibrator\n(Never Self-Reported Probabilities)"]
        V1314 --> Cedar["Official Cedar v4.1 PDP (11 Actions)\n+ Frontier Ensemble PDP (8 Invariants)\n+ 4 Symbolic Theorems"]
        Cedar --> WORM["SHA-256 Hash-Chained WORM\nSQLite Triage Ledger (/v3/ledger)"]
        Cedar --> SOAR["9 SOC/SOAR Connectors\n+ Signed Delivery Receipts\n(Shadow-Only Until 30d Qualification)"]
    end

    Gate0 --> Verdict
```

---

## 2. WORLDSIM Dataset Factory & Tinker Fine-Tuning (`causal_factory/`)

Rather than shipping a generic cloud-hosted prompt wrapper, IronGraph includes a reproducible **5-tier causal dataset factory** ([causal_factory/run_enterprise_factory.sh](../causal_factory/run_enterprise_factory.sh)) so each organization tunes its own private **`inkling-2-mini-secgraph`** checkpoint on its own structural topology and base rates without exposing raw secrets or production PII:

### The 5-Tier Causal Training & Evaluation Curriculum

| Tier | Generator Script | Purpose & Causal Invariants Taught |
|---|---|---|
| **Tier 1** | `00_onboard_enterprise_tier1.py` | Onboards the org's own closed incident history (JSONL), fits `enterprise_structural_profile.json` (graph topology statistics & empirical `TP`/`BP`/`FP` base rates), and holds out temporal validation anchors |
| **Tier 2** | `02_generate_tier2_purple_team.py` | Generates golden purple-team calibration campaigns spanning multi-hop IAM, OAuth consent, CI/CD secret sprawl, and agentic MCP escalation chains |
| **Tier 3** | `03_generate_tier3_counterfactuals.py` | Generates **8-arm interventional counterfactual families** — including the mandatory **`HVA_DATA_EXFIL`** 8-arm family flipping `device_attested`, `corporate_asn`, `sink_tier`, and `enforced_perimeter` at fixed surface text so the model learns to propose `EmitCaepSessionRevoked` under `D2 + D8` without `D1` (`dropped_unverified == 0`) |
| **Tier 4** | `04_generate_tier4_adversarial_content.py` | Generates adversarial prompt-injection payloads embedded in attacker-writable fields (commit messages, PR descriptions, Slack/Jira text, user agents) to harden the **Quarantined Summarizer** (`secgraph-summarizer`) |
| **Tier 5** | `05_generate_tier5_ingestion_faults.py` | Covers all **16 ingestion integrity fault codes** (`STREAM_GAP`, `CONFLICTING_DELIVERY`, `COLLECTOR_KIND_MISMATCH`, `ADVISORY` downgrade, stale checkpoints, etc.) so the reasoner learns to emit `INDETERMINATE` and never falsely clear an alert when collector coverage is broken |

### Automated Quality Gates G1–G9 (`06_run_qa_gates_and_package.py`)

Before Tinker touches a single gradient step, the packager enforces **nine deterministic quality gates**:

| Gate | What It Proves |
|---|---|
| **G1 — Schema Fidelity** | 100% of generated records strictly deserialize under production Rust contract schemas |
| **G2 — Structural Fidelity** | Two-sample KS test (`ks_p_value`) confirms synthetic graph structure matches the enterprise Tier-1 profile |
| **G3 — Adversarial Validation** | Centroid classifier AUC (`<= 0.60`) verifies synthetic rows are statistically indistinguishable from real Tier-1 distributions |
| **G4 — Sim-to-Live Fidelity** | 100% agreement between WORLDSIM verifiers and Tier-2 golden purple-team reference labels |
| **G5 — Leakage Probe** | Metadata-only classifier AUC (`<= 0.55`) confirms no label leakage in IDs, timestamps, or formatting |
| **G6 — Deduplication** | `0` cross-split duplicate examples across `sft_train`, `sft_val`, `sft_test`, and counterfactual eval sets |
| **G7 — Split Integrity** | `0` family or random-seed overlap between training splits and held-out counterfactual evaluation families |
| **G8 — Privacy Scan** | `0` PII or raw secret material hits across the entire packaged release |
| **G9 — Collector Parity** | Exact alignment with `contracts/collector_models.yaml` and `contracts/manifest.yaml` (OCSF `1.10.0`, ESR, Tool API, Verdict Schema, Cedar Bundle) |

### Running Enterprise Fine-Tuning with Tinker (`07_finetune_tinker.py`)

1. **Stage 1 (SFT)**: Supervised fine-tuning on verified positional-aliased OODA trajectories (`LoRA rank = 32`, `thinkingmachines/Inkling-2-Mini`).
2. **Stage 2 (RLVR / GRPO)**: Group Relative Policy Optimization over verifiable multi-step environments (`rlvr_grpo_envs`) rewarding exact causal classification, mandatory `lineage.get_collector_coverage` invocation on `D6A`, valid alias citations, and zero schema/hallucination violations — while penalizing ungrounded actions or bypassed coverage checks.
3. **Stage 3 (Quarantined Summarizer)**: Separate fine-tuning on Tier-4 adversarial samples to extract sanitized, bounded summaries with zero instruction following.

```bash
# Dry-run verification on sample Tier-1 incidents (runs G1-G9 + Tinker dry-run + outputs training_manifest.yaml)
bash causal_factory/run_enterprise_factory.sh \
  causal_factory/examples/sample_enterprise_tier1_incidents.jsonl \
  ./out/enterprise_run

# Live Tinker run against your org's Tier-1 closed IR JSONL
TINKER_MODE="" bash causal_factory/run_enterprise_factory.sh \
  /secure/ir_history/org_tier1_closed.jsonl \
  /secure/out/enterprise_run
```

---

## 3. Gate 0 Contract Parity & Physically Isolated Self-Hosted SGLang Pools

### Mandatory Gate 0 Contract Parity & OpenSSF Model Signing (OMS) v1.0 Supply-Chain Check

No newly fine-tuned checkpoint or Tinker LoRA adapter may enter production until **`gate0-check`** verifies:
1. Exact manifest match (`ExactMatch`) between `training_manifest.yaml` and live [contracts/manifest.yaml](../contracts/manifest.yaml).
2. **OMS v1.0 Detached Cryptographic Signature & `safetensors`-Only Zero-Pickle Ban (`verify_oms_model_supply_chain`, `--oms-bundle`, `--oms-pub-key-hex`)**: Verifies the detached OMS v1.0 signature over the file manifest & LoRA digest, bans all `.bin`/`.pt`/`.pth`/`.pkl` artifacts (`--load-format safetensors` pinned in both `launch_verdict.sh` and `launch_summarizer.sh`), enforces immutable OCI `@sha256:` image digests, and confirms Tinker air-gapped `modelscan` + quarantine passage:

```bash
target/release/irongraph-server gate0-check \
  --training-manifest ./out/enterprise_run/tinker_model/training_manifest.yaml \
  --production-manifest contracts/manifest.yaml
# Must output: "ExactMatch"
```

### Dual Physically Isolated SGLang Pools (`deploy/sglang/` & `deploy/k8s/irongraph-t0-isolation.yaml`)

IronGraph enforces **CaMeL-style structural model separation** across two dedicated GPU pools inside the isolated `irongraph-t0` Kubernetes compartment (both locked down by `secgraph-inference-zero-egress` with `egress: []`, zero cloud IAM write credentials, and ingress permitted **exclusively** from `irongraph-server`):

| Pool | Launcher Script | Port & GPU Taint | Responsibilities & Hard Constraints |
|---|---|---|---|
| **Pool 1 — Privileged Verdict Reasoner** | [deploy/sglang/launch_verdict.sh](../deploy/sglang/launch_verdict.sh) | `:30000` (`gpu-pool=secgraph-verdict`) | Serves `inkling-2-mini-secgraph` (`--load-format safetensors`, tiered anti-sponge token caps: `<= 32k` routine / `262k` reserved for P1 `Tier0ControlPlane`/`HighValueAsset` via `select_sglang_context_cap`, `--grammar-backend xgrammar`, SPIFFE mTLS). Sees **strictly positional aliases** (`N01..N99`, `G01..G99`, `E01..E99`, `V01..V32`) and `UNTRUSTED_TEXT`-tagged summaries. |
| **Pool 2 — Quarantined Summarizer** | [deploy/sglang/launch_summarizer.sh](../deploy/sglang/launch_summarizer.sh) | `:30001` (`gpu-pool=secgraph-summarizer-quarantine`) | Serves `secgraph-summarizer` (`--load-format safetensors`, `16384` context, `xgrammar`). **ZERO tool definitions, ZERO verdict authority, ZERO Cedar/API egress.** Tags every emitted field with immutable `epistemic_trust: "UNTRUSTED_TEXT"` (`tag_untrusted_summarizer_output`) so attacker text can never refute hard posture/graph contradictions. |

---

## 4. The Bounded Graph-Conditioned OODA Loop & 4 Read-Only Hybrid MCP Tools

When a detector (D1–D8) or analyst triggers `POST /v3/triage` (or CLI `irongraph-server hybrid triage`), [crates/irongraph-server/src/hybrid/triage.rs](../crates/irongraph-server/src/hybrid/triage.rs) executes a deterministic **Observe → Orient → Decide → Act-Proposal** loop anchored to a single pinned SQLite journal revision:

1. **Observe & Snapshot Pinning (`prepare_triage_snapshot`)**:
   - Pins one immutable `(revision, valid_at, context)` snapshot from the signed lineage journal and Stage A+B graph projection.
   - Maps **every** entity ID (`N01..N99`), graph edge (`G01..G99`), evidence pointer (`E01..E99`), and vendor kind (`V01..V32`) through `PositionalAliasMap` — ensuring zero raw vendor strings or prompt-injectable identifiers leak into the verdict model.
2. **Orient via Bounded Read-Only Hybrid MCP Tools (`irongraph-mcp/src/hybrid.rs`)**:
   - The verdict model may invoke **only** 4 pinned, read-only investigation tools (Tool API `3.0.0`) against that exact pinned revision — zero arbitrary Cypher, zero writes, zero live network calls:
     - **`lineage.get_secret_blast_radius`**: Returns secret stores, read principals, authenticated principal, Tier-0 reachability, and aliased edges for a secret artifact (`N01..N99`).
     - **`lineage.get_sponsor_chain`**: Returns sponsor, team ownership, deployer, and creator provenance edges for a governed node alias.
     - **`agent.get_runtime_profile`**: Returns registered mediation level (`M0–M3`), credential class (`C0–C3`), tool manifest pin, and untrusted-origin exposure for an agent runtime alias.
     - **`lineage.get_collector_coverage`**: Returns scoped collector freshness, `permissions_ok`, `all_pages`, `ADVISORY` status, and coverage evidence alias `E##`. *(Mandatory on `D6A` consumer-drift investigations!)*
3. **Decide (`xgrammar`-Constrained `verdict_schema` v3.0.0)**:
   - Forces structured JSON output requiring:
     - `triage_class`: `TRUE_POSITIVE | BENIGN_POSITIVE | FALSE_POSITIVE | INDETERMINATE`
     - `severity`: `CRITICAL | HIGH | MEDIUM | LOW | INFO`
     - `hypotheses`: **at least 2 competing hypotheses** (malicious + benign alternative), each with explicit `supporting` and `refuting` evidence aliases (`E##`/`G##`) and `status` (`SUPPORTED | REFUTED | INCONCLUSIVE`)
     - `decisive_evidence`: non-empty list of cited evidence aliases resolved back to canonical journal UIDs
     - `proposed_actions`: subset of the 11 typed Cedar v4.1 SOAR actions — **strictly without self-reported probabilities**!
4. **Fail-Closed Fallback**:
   - If the self-hosted SGLang endpoint times out, fails schema validation, emits ungrounded aliases, or omits required coverage tool calls on `D6A`, `execute_v3_ooda` records `fallback_triggered: true` with an explicit `fallback_reason` and fails safely to deterministic analyst escalation (never auto-closing or executing).

---

## 5. External Calibration, Authenticated Two-Person Adjudication & V13/V14 Verifiers

IronGraph **never** lets an LLM declare its own confidence score:

1. **V13 & V14 Hard Citation Verifiers**:
   - **V13 (Evidence Grounding)**: Every alias cited in `decisive_evidence` and hypothesis `supporting`/`refuting` arrays must exist in the pinned snapshot or tool outputs returned during that exact OODA run (zero hallucinated citations).
   - **V14 (Coverage & Attribution Soundness)**: On negative-evidence/consumer-drift detectors (`D6A`), verifies `lineage.get_collector_coverage` was actually invoked and its verified coverage alias `E##` is cited in `decisive_evidence`; verifies Tier-0 operational dependency is separated from attacker reachability.
2. **Live SQLite-Persisted Hierarchical Bayesian + Isotonic Calibrator (`crates/irongraph-calibrator/`)**:
   - Wired directly into the v3 triage hot path ([triage.rs](../crates/irongraph-server/src/hybrid/triage.rs) + `Journal::load_v3_calibrator` in [governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs)), IronGraph loads the persisted `HierarchicalBayesianCalibrator` (`v3_calibrator_state`) and computes `score_log_odds` strictly **outside** the LLM from the model's `triage_class`, graph/coverage signals, and historical adjudicated outcomes.
   - Automatically selects **Regime 1** (Hierarchical Bayesian Beta-Binomial shrinkage when verified sample count is low) or **Regime 2** (PAVA Isotonic Regression with Wilson lower/upper credible bounds once sufficient live labels accrue), recording `raw_pooled_log_odds`, `calibration_regime`, `calibrator_score_bp` (`0..=10000`), and `calibrator_ci_width_bp` directly onto every `V3TriageRecord` in the WORM ledger.
   - **Automated Post-Deployment Calibration-Decay Circuit Breaker (`evaluate_calibration_decay`)**: Tracks rolling 14-day ECE, Brier score, Wilson CI width, and Jensen-Shannon base-rate divergence against Tier-1 priors; any breach automatically flags `demote_to_shadow = true` (`OBSERVE_ONLY_SHADOW` / `P1 CALIBRATOR_DRIFT_DEMOTION`) until `POST /v3/calibrator/refit` passes verification.
3. **Unified v3 Authenticated Two-Person Adjudication (`POST /v3/feedback/submit` → `POST /v3/feedback/confirm` → `POST /v3/calibrator/refit`)**:
   - Human SOC analysts submit adjudicated labels for shadow verdicts via **`POST /v3/feedback/submit`** (persisted in SQLite `v3_feedback`), confirm them via **`POST /v3/feedback/confirm`**, and trigger live recalibration via **`POST /v3/calibrator/refit`** (updating `v3_calibrator_state` atomically with zero server restart; NGINX mTLS ingress configured in [nginx.conf.example](../deploy/production/nginx.conf.example)).
   - `confirm` enforces an **authenticated two-person rule** bound to transport-derived credentials (`AuthenticatedPrincipal`): the confirming caller must hold both a **distinct authenticated principal AND a distinct role-group** from the submitting analyst — preventing self-confirmation or spoofed `analyst_id` headers.
4. **Durable Tier-Reserved Action Velocity & 15-Min CAEP Cooldown (`v3_action_velocity`)**:
   - `Journal::count_v3_velocity_5m` populates `partition_actions_5m` and `global_actions_5m`; `check_tier_reserved_velocity` isolates `p1_tier0_hva_reserve_5m` from `standard_sandbox_budget_5m` so low-privilege bursts cannot exhaust P1 containment ceilings; `is_caep_cooldown_active_15m` prevents holiday-travel revocation loops.

---

## 6. Deterministic Cedar v4.1 (11 Actions), Frontier Ensemble (8 Invariants) & Symbolic Theorems

A model verdict **never executes an action directly**. Every `proposed_action` is evaluated by the **Trusted Computing Base (TCB)** — official `cedar-policy` strict authorizers whose context fields are populated exclusively from verified journal facts, Stage B graph reachability, and the external calibrator:

### 1. Track A Cedar v4.1 SOAR Policy Bundle (`contracts/policies/track_a_v4.1.cedar` — 11 Actions)

Evaluated by `HybridPdp` ([crates/irongraph-cedar/src/hybrid.rs](../crates/irongraph-cedar/src/hybrid.rs)):

| Action | Authorized Principal | Calibrator Floor & CI Ceiling | Key Deterministic Guardrails |
|---|---|---|---|
| `BlockUnregisteredSecretConsumer` | `ProductionTriageFleet` | `>= 9400 bp`, CI `<= 800 bp` | `trigger_d6a`, `negative_evidence_valid`, `consumer_isolatable`, non-Tier-0 target |
| `QuarantineSecretArtifact` | `ProductionTriageFleet` | `>= 9600 bp`, CI `<= 600 bp` | `trigger_d6a`, `negative_evidence_valid`, non-Tier-0 target |
| `RevokePubliclyExposedCredential` | `ProductionTriageFleet` | Deterministic (`trigger_d6d_public` / leak) | `action_target_verified`, `effect_scope_verified`, non-Tier-0 target |
| `InvokeKillSwitchInstance` | `ProductionTriageFleet` | `>= 9500 bp`, CI `<= 600 bp` | `kill_scope == "INSTANCE"`, `trigger_d7`, non-Tier-0 target |
| `InvokeKillSwitchClass` | `ProductionTriageFleet` | `>= 9500 bp`, CI `<= 600 bp` | `kill_scope == "CLASS"`, `trigger_d7`, non-Tier-0 target |
| `ThrottleIntegrationEgress`, `EmitCaepSessionRevoked`, `RevokeOAuthClient` | `ProductionTriageFleet` | `>= 9400 bp`, CI `<= 1000 bp` | `trigger_d1` / `d6a` / `d7`, fresh coverage, non-Tier-0 target |
| **`EmitCaepSessionRevoked` (Rule 5b — D2+D8 Holiday Containment)** | `ProductionTriageFleet` | `>= 8500 bp`, CI `<= 1800 bp` *(or deterministic cryptographic `unattested && external` bypass)* | `trigger_d2 && trigger_d8 && hard_behavioral_posture_anomaly && target_standard_employee_session && !caep_cooldown_active_15m && REACHABLE_WITHIN_HORIZON`, non-break-glass target (`< 5 s` FIDO2+MDM re-auth) |
| `AutoCloseSituation` | `ProductionTriageFleet` | `>= 9500 bp`, CI `<= 800 bp` | `model_triage_class_benign`, `reach_status == "UNREACHABLE"`, `trust_edge_age_hours >= 72`, zero D2/D6/D7/D8/posture/canary/probationary triggers |
| **`ExecuteTier0Playbook`**, **`InvokeKillSwitchFleet`** | **`Tier0BreakGlassQuorum` ONLY** | Human Quorum Only | Unconditionally **FORBIDDEN** to `ProductionTriageFleet`; requires `quorum_service_verified`, `quorum_distinct_signers >= 2`, `quorum_all_signers_tier0_ic`, and presigned reversible playbook |

Every autonomous permit additionally requires: `coverage_complete`, `all_relevant_sources_fresh`, `!open_d4_in_region`, `min_evidence_collector_age_days >= 30`, `autonomy_evidence_passed`, and active partition + global 5-minute action velocity budgets (`partition_actions_5m < partition_action_budget_5m`, `global_actions_5m < global_action_ceiling_5m`).

### 2. Frontier Ensemble Cedar Bundle (`contracts/policies/gatehouse_ensemble_v4.cedar` — 8 Invariants)

Evaluated by `FrontierEnsemblePdp` alongside out-of-band signed cognitive telemetry (`SignedCognitiveTelemetry`, formalized `DepthSimplexMode` Mode A self-hosted enclave vs. Mode B external proxy behavioral scoring `compute_mode_b_behavioral_anomaly_bp`, `DepthSimplexSessionRatchet`, cardinality-normalized `CollusionTracker`, and cross-session `SharedMemoryTaintTracker` in [cognitive.rs](../crates/irongraph-server/src/hybrid/cognitive.rs)):
- Blocks Retry-Until-Pass (`>= 3` policy denials/15m — excluding downstream compiler/app errors), Swarm-Aware Compaction Forcing (`>= 3` compactions/30m strictly on privileged write sessions after untrusted ingestion), Model 7 `DepthSimplex` divergence (`>= 7500 bp` / `>= 8000 bp`), any access to `Monitoring_Cedar_DepthSimplex_Canaries`, cyclic/`> 3` depth/non-human `act` chains, wildcard tools, non-monotonic capabilities, and `Tier0_ControlPlane` mutations without `fido2_quorum_count >= 2`.
- Emits uniform opaque `GATEHOUSE_POLICY_DENIED` to agents while pinning full diagnostics to WORM; continuously validated via the scheduled non-destructive red-team canary harness ([tests/live_redteam_canary.py](../tests/live_redteam_canary.py)).

### 3. Startup & CI Formal Policy Assurance (`verify-hybrid` + `verify-cedar`)

Before any server starts (`build.sh`, `igctl.py doctor`, systemd `ExecStartPre`), IronGraph runs:
- **`verify-hybrid`**: Strict Cedar schema compilation, zero dead schema fields across both Cedar v4.1 (11 actions) and Frontier Ensemble (8 invariants), and removed-guard counterexample checks.
- **`verify-cedar`**: Bounded symbolic verification of 4 Track A safety theorems (`Tier0_ControlPlane_Immunity`, `FailClosed_AutoClosure_Guardrail`, `Partition_And_Global_Velocity_Bounds`, `Reversible_Unauthorized_ClickOps_Revert_Only`).

---

## 7. WORM Forensic Ledger, 9 SOC/SOAR Connectors & APM L3 → L5 Rollout Qualification

### Immutable Hash-Chained WORM Forensic Ledger (`GET /v3/ledger`)

Every `V3TriageRecord` — including pinned `revision`, `mapping_digest`, `invoked_tools`, V13/V14 results, `raw_pooled_log_odds`, `calibration_regime`, `calibrator_score_bp`, `calibrator_ci_width_bp`, `cedar_decisions`, and canonical `decisive_evidence_canonical` — is appended inside SQLite `triage_ledger` as a **SHA-256 hash chain** (`prev_sha256` → `entry_sha256`). `GET /v3/ledger` recomputes the entire chain and returns `chain_verified: true|false` for legal, compliance, and incident-command review. Ship periodic signed checkpoints to external immutable storage (S3 Object Lock Compliance mode) to prevent host-root rollback.

### 9 Native SOC/SOAR Connectors with Signed Delivery Receipts

Format any hybrid case or WORM verdict via `POST /v3/connectors/format` ([crates/irongraph-server/src/connectors.rs](../crates/irongraph-server/src/connectors.rs)) or automate delivery via `integrations.json → sink`:

| Connector ID | Platform | Delivery Guarantee |
|---|---|---|
| `splunk_soar` | Splunk SOAR (Phantom) | Signed `Delivery` receipt (SHA-256 body + `remote_id`) |
| `sentinel` | Microsoft Sentinel | Signed `Delivery` receipt |
| `xsoar` | Palo Alto Cortex XSOAR | Signed `Delivery` receipt |
| `tines` | Tines SOAR | Signed `Delivery` receipt |
| `torq` | Torq Hyperautomation | Signed `Delivery` receipt |
| `slack` | Slack Incident Channels (Block Kit) | Signed `Delivery` receipt |
| `pagerduty` | PagerDuty Events v2 (P1 Tier-0 paging) | Signed `Delivery` receipt |
| `jira` | Atlassian Jira Service Management | Signed `Delivery` receipt |
| `servicenow` | ServiceNow SecOps SIR | Signed `Delivery` receipt |

> **Delivery != Remediation**: Acknowledging a SOAR ticket receipt (`hybrid ack` or `confirm_delivery`) confirms case delivery only — it **never** closes an attack path. Path closure strictly requires independent provider read-back (`hybrid readback` / `cutover` / 24-hour zero-auth ZK dual-proof closure).

### Shadow-First Default & Live 30-Day Rollout Qualification (`igctl.py qualify`)

IronGraph boots in **`shadow_only = true` / `autonomy_enabled = false`** (`OBSERVE_ONLY_SHADOW`). Advancing toward bounded reversible non-Tier-0 autonomy (APM L5) requires passing `python3 deploy/production/igctl.py qualify --prefix /srv/irongraph --evidence <30d_cohort_dir>`, which cryptographically verifies:
- Two independent reviewer Ed25519 signatures from `trust.json → review.approvers` over a `>= 30`-day **live** customer cohort (rejecting `WORLDSIM` synthetic cohorts).
- Zero critical misses (`critical_misses == 0`), zero unresolved execution receipts (`expired_unconfirmed_invocations == 0`), and all 9 operational signoffs (`collector_conformance`, `model_holdout`, `graph_parity`, `policy_assurance`, `mandatory_mediation`, `provider_readback`, `recovery`, `lifecycle`, `data_boundary`).
- Measured P99 latency SLOs across `>= 100` live samples (`local_authorization_us <= 9999`, `receiver_kill_ms <= 5000`, `caep_ms <= 14999`, `d6a_push_ms <= 30000`).

---

## 8. Reference Map

| Component | Location |
|---|---|
| **WORLDSIM Dataset Factory & Tinker Pipeline** | [causal_factory/run_enterprise_factory.sh](../causal_factory/run_enterprise_factory.sh), [causal_factory/scripts/](../causal_factory/scripts/), [causal_factory/worldsim/](../causal_factory/worldsim/) |
| **Semantic Contracts & Gate 0 Manifest** | [contracts/manifest.yaml](../contracts/manifest.yaml), [contracts/collector_models.yaml](../contracts/collector_models.yaml) |
| **Self-Hosted SGLang Launchers & K8s Isolation** | [deploy/sglang/launch_verdict.sh](../deploy/sglang/launch_verdict.sh), [deploy/sglang/launch_summarizer.sh](../deploy/sglang/launch_summarizer.sh), [deploy/k8s/irongraph-t0-isolation.yaml](../deploy/k8s/irongraph-t0-isolation.yaml) |
| **v3.2 Graph-Conditioned OODA Triage & WORM Ledger** | [crates/irongraph-server/src/hybrid/triage.rs](../crates/irongraph-server/src/hybrid/triage.rs), [crates/irongraph-mcp/src/hybrid.rs](../crates/irongraph-mcp/src/hybrid.rs), [crates/irongraph-sglang/src/lib.rs](../crates/irongraph-sglang/src/lib.rs) |
| **Live External Calibrator, v3 Two-Person Feedback & Durable Velocity** | [crates/irongraph-calibrator/src/bayesian.rs](../crates/irongraph-calibrator/src/bayesian.rs), [crates/irongraph-server/src/hybrid/governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs), [crates/irongraph-server/src/hybrid/cognitive.rs](../crates/irongraph-server/src/hybrid/cognitive.rs) |
| **Cedar v4.1 (11 Actions) & Frontier Ensemble (8 Invariants)** | [contracts/policies/track_a_v4.1.cedar](../contracts/policies/track_a_v4.1.cedar), [contracts/policies/gatehouse_ensemble_v4.cedar](../contracts/policies/gatehouse_ensemble_v4.cedar), [crates/irongraph-cedar/src/hybrid.rs](../crates/irongraph-cedar/src/hybrid.rs) |
| **9 SOC/SOAR Connectors & Rollout Qualification** | [crates/irongraph-server/src/connectors.rs](../crates/irongraph-server/src/connectors.rs), [deploy/production/igctl.py](../deploy/production/igctl.py) |
| **Companion Enterprise Guides** | [brownfield.md](brownfield.md), [identity_graph.md](identity_graph.md), [auto_identity_federation.md](auto_identity_federation.md), [deploy_guide.md](deploy_guide.md) |
