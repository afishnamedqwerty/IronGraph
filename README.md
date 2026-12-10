# IronGraph — Real-Time Identity Attack Graph Fusion & Deterministic Cedar SOAR

**IronGraph** eliminates the silo between offline Identity Attack Path Management (APM) and streaming SOC triage. In modern 2026–2027 breach campaigns, the exact same SaaS, cloud, CI/CD, or MCP API call is routine automation on one identity and a catastrophic Tier-0 compromise on another. IronGraph maintains a live, provenance-tracked cross-domain identity attack graph ($G_{\text{obs}}$), promotes topological reachability mutations and ingestion integrity faults to first-class detections (`D1–D5`), routes enriched, prompt-injection-isolated Situations to a specialized compact reasoning model (**`Inkling-2-Mini-SecGraph`**) running on **self-hosted SGLang inference servers**, calibrates decisions externally via a **Hierarchical Bayesian Calibrator**, and enforces deterministic, formally verified **Amazon Cedar** containment and **CDC-confirmed path closure**.

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ PART I: CANONICAL TELEMETRY PLANE, LIVE ATTACK GRAPH & DYNAMIC PATH DETECTION                   │
│                                                                                                 │
│  Multi-Domain Collectors ──▶ Vector/OCSF v1.10.0 (+ai_operation) ──▶ Crypto Entity Resolution   │
│  (IdP, Cloud, CI, DW, MCP)         │ (ocsf.dlq.v1 zero-drop)              (<50ms, no AWF joins) │
│                                    ▼                                               │            │
│  OpenGraph CDC Primary ◀─────── Identity CDC & Usage Streams ◀─────────────────────┘            │
│   • 9 mandatory edge provenance props      • Incremental Reverse BFS (H=5) + 15m Unbounded      │
│   • Brandes Tier-0 betweenness centrality  • Exact Dinic Min-Cut & Speculative CI/CD PR Gate    │
│   • Per-source UNKNOWN_STALE override      • Dynamic Path Detectors D1–D5 + 15m CEP Aggregator  │
└──────────────────────────────────────────────┬──────────────────────────────────────────────────┘
                                               ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ PART III: PRODUCTION REASONING SOC & NEURO-SYMBOLIC CEDAR SOAR (SELF-HOSTED SGLANG)             │
│                                                                                                 │
│  Enricher & Stage B Isolation ──▶ Positional Local Aliasing (E/G/N/C/U/D) + Routing (T3/T2/T1/TA)│
│   • Deterministic AWF Extractor   • Zero raw attacker strings in verdict prompt                 │
│   • Isolated secgraph-summarizer  • 100% static XGrammar FSM cache + >95% RadixAttention prefix │
│                                               │                                                 │
│  Self-Hosted SGLang (Inkling-2-Mini-SecGraph) ◀──▶ Envoy PEP + 9 Read-Only MCP Tools            │
│                                               │ (post-decode alias bounds check & re-hydration) │
│                                               ▼                                                 │
│  External Hierarchical Bayesian Calibrator ──▶ TCB Context Builder ──▶ Cedar Track A v2.1 PDP   │
│   (Regime 1 Platt/Beta -> Regime 2 PAVA)       (discards LLM claims)   (4 verified theorems)    │
│                                                                              │                  │
│  WORM Hash-Chained Forensic Ledger ◀── SOC/SOAR Connectors & CAEP ◀──────────┘                  │
│  & §1.7 CDC-Confirmed Path Closure     (Splunk, Sentinel, Chronicle, Falcon, XSOAR, Tines...)   │
└──────────────────────────────────────────────▲──────────────────────────────────────────────────┘
                                               │ Gate 0 Semantic Contract Lock (contracts/)
┌──────────────────────────────────────────────┴──────────────────────────────────────────────────┐
│ PART II: WORLDSIM CAUSAL DATASET FACTORY & TINKER FINE-TUNING (causal_factory/)                  │
│                                                                                                 │
│  Org Tier-1 Closed IR Data ──▶ Structural Profile Fit & Surrogate PII Scrubbing                 │
│    ──▶ Dual-Graph Simulator (G_true vs G_obs) for Tiers 2–5 (8-arm counterfactuals, 16 faults)  │
│    ──▶ V1–V12 Verifiers + Quality Gates G1–G9 ──▶ Tinker SFT + Multi-Objective GRPO Fine-Tuning │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## Core Frontier Engineering Commitments

1. **Reachability & Min-Cuts Govern Decisions; Hops Govern Display:** Uses an explicit 5-state reachability enum (`REACHABLE_WITHIN_HORIZON`, `BEYOND_HORIZON`, `UNREACHABLE`, `PENDING`, `UNKNOWN_STALE`), exact Dinic minimum edge cuts, and Brandes shortest-path betweenness centrality—never conflating 6+ hop paths with unreachable principals or gating PRs on raw path counts.
2. **Per-Source Freshness & Active Graph Auditing:** Any decision-relevant collector exceeding its freshness bound or active `D4` fault deterministically flips affected reachability to `UNKNOWN_STALE`, routes triage to `TA_GRAPH_AUDIT`, and hard-blocks Cedar auto-closure.
3. **Zero Raw Attacker Strings in Verdict Prompts:** Every field in the Attacker-Writable Field Registry (`contracts/awf_registry.yaml`) is strictly excluded from entity-resolution joins and replaced with deterministic scalar features (`shannon_entropy`, `script_mix`, encoding flags, IOC matches, Levenshtein lookalike distance, `instruction_likeness`) plus optional tool-less `secgraph-summarizer` summaries tagged `tainted: true`.
4. **Static 100%-Cached Positional-Alias XGrammar FSM:** Bijective per-Situation positional aliases (`E01..E99`, `G01..G99`, `N01..N99`, `C01..C32`, `U01..U99`, `D01..D19`) eliminate per-request UUID grammar compilation while making fabricated evidence IDs mathematically impossible via post-decode bounds checking.
5. **External Hierarchical Bayesian Calibration Replaces LLM Self-Confidence:** Verdict outputs contain zero self-reported probability fields. An external CPU calibrator outputs conservative lower-10th-percentile integer basis points (`calibrator_score_bp`) and 90% credible interval width (`calibrator_ci_width_bp`) for Cedar.
6. **Hub-Node Lineage Protection & TRE-Gated Anti-Storm Activation:** `D2` isolates 7-day `LINEAGE_SPECIFIC` chains from high-fanout `SHARED_HUB` nodes (requiring cryptographic session/JTI/`act`/`SourceIdentity` or 10-min resource-SHA continuity), while `D3` scales dynamically with daily `D5` estate TRE (`PHASE_1_TIGHT` → `PHASE_2_EXPANDED` → `PHASE_3_FULL_HORIZON`).
7. **Neuro-Symbolic Cedar TCB & CDC-Confirmed Closure:** Cedar's TCB Context Builder discards all LLM risk/authorization claims, independently queries authoritative state, enforces 4 formally verified Track A safety theorems, and closes `D1`/`D5` findings strictly upon CDC observation of an `UNREACHABLE` delta—never when a ticket is marked "Done."
8. **Decoupled Semantic Contracts vs. Container Digests:** Breaking semantic contract versions enforce Gate 0 retraining, while OS/CVE container patches clear a fast **5,000-World Deterministic Behavioral Equivalence CI** gate with zero retrain freeze.

---

## Part I — Dynamic Identity Path Management

### 1.1 Canonical Telemetry Plane & Entity Resolution (`crates/irongraph-telemetry`)
* **Lossless OCSF v1.10.0 Fabric:** Normalizes IdP, cloud control plane, CI/CD, data warehouse, endpoint/network, and AI/MCP logs into pinned OCSF v1.10.0 classes (`1001`, `1007`, `2004`, `3001–3006`, `4001`, `4003`, `6001`, `6003`) with mandatory `ai_operation` profile validation on LLM/MCP gateways, non-repudiation metadata (`raw_sha256`, `source_event_time`, `source_received_at`), and zero silent drops (`ocsf.dlq.v1`).
* **Cryptographically Bound Entity Resolution (<50 ms):** Links identities strictly on authoritative cryptographic keys (`idp.object_id`, `oidc.iss_sub`, `saml.name_id`, `hris.employee_id`, `aws.role_source_identity`, `gcp.sa_unique_id`, `github.actor_id`, `spiffe.svid_uri`, `oauth.client_iss`, `tpm.ak_fingerprint`). Attacker-writable keys (e.g., `aws.sts.RoleSessionName`, git author names, display names, HTTP `User-Agent`) are rejected and quarantined. Shared/break-glass accounts are preserved via explicit `SHARED_BY`/`ALIAS_OF` edges; repairs touching reachable nodes emit `D4`.
* **WORLDSIM Sim-to-Real Drift Tap:** Privacy-preserving 0.1% HMAC structural sampling (`worldsim.drift_calibration.v1`) continuously calibrates simulator activity and collector models without exporting PII.

### 1.2 Live Cross-Domain Attack Graph & Speculative PR Gating (`crates/irongraph-graph`)
* **BloodHound OpenGraph CDC Engine:** Materializes flat-property nodes and directed edges carrying all **9 mandatory provenance/lineage properties** (`producing_collector`, `created_event_uid`, `first_observed_at`, `last_confirmed_at`, `source_lag_at_commit_s`, `is_control_edge`, `lineage_class`, `change_provenance_state`, `registry_version`).
* **Continuous Topological Risk Computation:** Every CDC commit triggers incremental horizon-bounded reverse BFS ($H=5$), Brandes Tier-0 shortest-path **betweenness centrality** (choke-point scoring), and exact **Dinic Max-Flow / Min-Cut** recomputation; a 15-minute unbounded sweep resolves `PENDING` nodes cleanly into `BEYOND_HORIZON` vs `UNREACHABLE`.
* **Automated Clean Source Enforcement & Pre-Merge CI/CD Speculative Gating:** Forks an isolated copy-on-write snapshot of the live OpenGraph read replica for every Terraform, Pulumi, Crossplane, Kubernetes RBAC, or IAM PR and hard-blocks merges that create new Tier-0 reachability, shrink Tier-0 min-cut cardinality, or introduce cross-trust-boundary NHI/MCP escalations (supporting dual-signed ≤30-day time-boxed risk acceptances).

### 1.3 Continuous Dynamic Path Detectors (`crates/irongraph-detectors`)
| Detector | Trigger Condition | Downstream Output |
| :--- | :--- | :--- |
| **`D1` — Path Creation** | Non-Tier-0 principal becomes reachable to Tier-0, decreases hop distance, or enters Tier-0 min-cut | `situations.v2` (Triage + Path Remediation PR / ClickOps Revert) |
| **`D2` — Path Traversal** | Lineage-verified progression toward Tier-0 (7-day `LINEAGE_SPECIFIC` TTL; strict cryptographic continuity + 10k LRU cap on `SHARED_HUB`) | `situations.v2` (Triage + Reversible Containment) |
| **`D3` — Path Precondition** | MFA/recovery reset, OAuth consent, unmanaged device, PIM/JIT, or new ASN on reachable principals — **dynamically TRE-gated** (`Phase 1/2/3`) | `situations.v2` (Triage + Identity Step-Up) |
| **`D4` — Ingestion Integrity** | Source freshness violation, missed synthetic canary, reconciliation drift, permission drift (0 edge count), Tier-0 ER repair, or DLQ/null spike | `situations.v2` (`TA_GRAPH_AUDIT` + `UNKNOWN_STALE` lock) |
| **`D5` — Exposure Drift** | Daily signed snapshot computing estate TRE, global min-cut cardinality, overdue risk acceptances, and authoritative `D3` TRE Gate Phase | `posture.findings.v1` (Path Management Loop) |

### 1.4 Multi-Domain Collector Matrix
| Control Plane | Collector & CDC Mechanism | Core OpenGraph Node `kinds` | Critical Control Edge `kinds` (`lineage_class`) |
| :--- | :--- | :--- | :--- |
| **Okta** | OpenHound Okta + Event Hooks CDC | `IDPUser`, `IDPGroup`, `OAuthApp`, `OAuthGrant`, `RecoveryChannel` | `HAS_OAUTH_SCOPE` (`LINEAGE_SPECIFIC`), `CAN_SSO_RECOVER` (`LINEAGE_SPECIFIC`), `MEMBER_OF` (`SHARED_HUB`), `CAN_CONSENT_APP` |
| **Entra ID / M365** | AzureHound + Graph Delta / Unified Audit CDC | `IDPUser`, `IDPGroup`, `AzureServicePrincipal`, `OAuthGrant` | `HAS_OAUTH_SCOPE`, `OWNS_OAUTH_APP`, `CAN_SSO_RECOVER`, `MEMBER_OF` (`SHARED_HUB`) |
| **Google Workspace** | Admin SDK Directory + OAuth Audit + Reports CDC | `IDPUser`, `OAuthApp`, `OAuthGrant`, `DelegatedMailbox` | `HAS_OAUTH_SCOPE` (`LINEAGE_SPECIFIC`), `CAN_SSO_RECOVER` (`LINEAGE_SPECIFIC`) |
| **Cloud IAM (AWS/GCP/Azure)** | Auth-Details / Asset Inventory + CloudTrail/EventBridge/PubSub CDC | `AWSRole`, `AWSPolicy`, `GCPServiceAccount`, `KMSKey`, `IaCStateBucket` | `CAN_ASSUME_ROLE`, `CAN_PASS_ROLE`, `CAN_WRITE_IAC_STATE`, `CAN_DECRYPT_SECRET`, `FEDERATES_FROM_OIDC` |
| **GitHub / GitLab / Buildkite** | OpenHound GitHub + Org Webhooks; custom GitLab/Buildkite ESR | `GHOrg`, `GHRepo`, `GHWorkflow`, `GHOrgSecret`, `DeployKey`, `BuildRunner` | `CAN_APPROVE_PR`, `CAN_MODIFY_WORKFLOW`, `WRITES_SECRETS`, `RUNS_AS_CLOUD_ROLE` (`SHARED_HUB`) |
| **Data Warehouses** | Snowflake Info Schema / Databricks Unity Catalog / BigQuery IAM | `SnowflakeRole`, `SnowflakeUser`, `ExternalStage`, `PIITable` | `GRANTED_ROLE`, `CAN_EXPORT_STAGE` (`LINEAGE_SPECIFIC`), `READS_PII_TABLE` |
| **AI & MCP Control Planes** | MCP Gateway Registry CDC + Envoy PEP Policy Sync | `LLMAgent`, `MCPServer`, `MCPTool`, `ModelEndpoint`, `VectorStore` | `INVOKES_MCP_TOOL`, `INHERITS_DELEGATED_SCOPE` (`LINEAGE_SPECIFIC`), `WRITES_RAG_CORPUS`, `CAN_MODIFY_SYSTEM_PROMPT` |
| **Help Desk & Vendors** | ITSM Reset-Authority + Vendor Token Inventory Collectors | `HelpDeskProvider`, `VendorIntegration`, `VendorTokenStore` | `CAN_SSO_RECOVER` (`SHARED_HUB`), `HAS_OAUTH_SCOPE` |
| **Cross-Domain Bridges** | Deterministic Entity Stitcher (inherits slowest input freshness) | `CanonicalIdentity` | `MAPS_TO_CANONICAL_ID`, `MAILBOX_RESETS_SSO`, `OIDC_TRUSTS_REPO` |

Every domain runs **Scheduled Synthetic Canary Edges** (15–60 min cadence) measuring end-to-end Shadow Trust Discovery Latency (STDL) and triggering `D4` on silent collector failure.

### 1.5 Enterprise SOC & SOAR Compatibility Matrix (`crates/irongraph-server/src/connectors.rs`)
IronGraph drops cleanly alongside existing SIEM/SOC/SOAR investments via native OCSF v1.10.0 ingestion (`deploy/vector/ocsf-normalizer.toml`) and structured decision/remediation dispatch (`/v1/connectors/format`):

| Platform | Integration Role | Wire Format / Protocol |
| :--- | :--- | :--- |
| **Splunk Enterprise Security** | Notable Event / Situation & SOAR Ledger Sink | Splunk HEC JSON (`sourcetype: irongraph:soar:decision:v2_1`) |
| **Microsoft Sentinel** | Alert Enrichment, Graph Reachability & Remediation PR Sync | Log Analytics / Sentinel Schema v2.1.0 ExtendedProperties |
| **Google SecOps (Chronicle)** | Telemetry Source & OCSF `2004` Detection Export | Chronicle UDM / OCSF Detection Finding |
| **CrowdStrike Falcon Next-Gen SIEM** | Endpoint/Identity Ingestion & OCSF Finding Sync | Native OCSF v1.10.0 (`class_uid: 2004`) |
| **Palo Alto Cortex XSOAR** | Incident Creation, Playbook Handoff & IC Escalation | XSOAR Custom Incident JSON + Competing Hypotheses |
| **Tines / Torq** | Low-Code Playbook Orchestration & Human Quorum Workflows | Structured IronGraph Webhook JSON |
| **ServiceNow SecOps** | Path-Remediation Ticket Tracking (`u_cdc_closure_required: true`) | ServiceNow Security Incident API (closed strictly via CDC) |
| **Okta / Entra / ZTNA (CAEP/SSF)** | Sub-15s Reversible Session & Token Containment | OpenID Shared Signals Framework (SSF) CAEP `session-revoked` |

---

## Part II — WORLDSIM Causal Dataset Factory & Custom Tinker Fine-Tuning (`causal_factory/`)

Organizations can either deploy a pre-trained `Inkling-2-Mini-SecGraph` checkpoint directly (Part III) **or** use **WORLDSIM** + **Thinking Machines Tinker** to train a bespoke OODA reasoning model tailored to their own identity estate, collector topology, and historical IR base rates—without ever leaking real PII or secrets into model weights.

### How WORLDSIM Works (`causal_factory/worldsim/`)
* **Dual-Graph Causal Simulation (`G_true` vs. `G_obs`):** Layers A–C generate realistic enterprise topologies (planting all 8 attack motifs including `M-LONG-CHAIN` 6–8 hop paths and `M-DECOY`), event-sourced mutation histories, benign operational storms, and attack campaigns on `G_true`. Layers D–E render native vendor logs (fingerprint-scrubbed), emulate collector blind spots/lags, inject any of **16 Tier-5 pipeline faults**, and materialize `G_obs` using the exact Part IV contracts (`contracts/`). The model sees only `G_obs` and positional-aliased v2.1 payloads; hidden labels are computed on `G_true` and `G_true − G_obs` (`decision_impact`).
* **Layer F (`TriageEnv`) & Layer G (`V1–V12` Verifiers + `G1–G9` Quality Gates):** Every trajectory runs live against the 9 read-only MCP tools, passes **12 deterministic verifiers (`V1–V12`)**, and clears **9 dataset quality gates (`G1–G9`)** enforcing zero cross-split family leakage, zero PII/secret leakage, and metadata leakage AUC bounds.

### Step-by-Step Enterprise Onboarding & Tier Generation
1. **Onboard Your Organization's Tier-1 Data** (`00_onboard_enterprise_tier1.py`):
   Export closed Tier-2/3 identity investigations and estate counts (see [sample_enterprise_tier1_incidents.jsonl](irongraph/causal_factory/examples/sample_enterprise_tier1_incidents.jsonl)). The onboarding script scrubs secrets/PII via **similarity-preserving surrogate naming** (preserving look-alike typos), fits your custom `enterprise_structural_profile.json`, and locks the most recent 6 months strictly into `tier1_temporal_holdout.jsonl` (evaluation & real-distribution calibration only).
2. **Generate Tiers 2–5 Fitted to Your Estate Profile**:
   * `02_generate_tier2_purple_team.py` — Live-tenant purple-team golden captures & sim-to-live fidelity calibration pairs (`G1`, `G4`).
   * `03_generate_tier3_counterfactuals.py` — Main graph-reasoning volume: 8-arm factorial counterfactual families (`base`, `graph_only`, `telemetry_only`, `joint`, `nuisance`, `benign_twin`, `visibility`, `horizon`) with `rule_decidable` down-weighting (≤25%) and strict family-level split isolation.
   * `04_generate_tier4_adversarial_content.py` — Adversarial prompt-injection & forged-ticket corpus + benign look-alikes strictly for the AWF feature extractor and tool-less `secgraph-summarizer` (`V12` verified).
   * `05_generate_tier5_ingestion_faults.py` — Integrity triage & fault-aware security triage covering all **16 fault codes** (`DROP`, `DELAY`, `REORDER`, `DUPLICATE`, `SCHEMA_DRIFT`, `PARSER_BUG`, `ER_MERGE`, `ER_SPLIT`, `ATTRIBUTE_SPOOF`, `COLLECTOR_OUTAGE`, `PARTIAL_PAGINATION`, `PERMISSION_DRIFT`, `CROSS_COLLECTOR_SKEW`, `CLOCK_SKEW`, `TIER0_MISCLASS`, `CACHE_HORIZON`).
3. **Run QA Gates `G1–G9` & Package Datasets** (`06_run_qa_gates_and_package.py`):
   Produces `sft_{train,val,test}.jsonl`, `rlvr_grpo_envs.jsonl`, `summarizer_tier4_sft.jsonl`, and a signed `dataset_release_manifest.json`.
4. **Fine-Tune `Inkling-2-Mini-SecGraph` with Tinker** (`07_finetune_tinker.py`):
   * **Phase A (SFT Warm-Start):** Tinker `TrainingClient` LoRA `cross_entropy` over verified multi-turn OODA tool trajectories with immutable RadixAttention system prompt.
   * **Phase B (Multi-Objective GRPO / RLVR):** Tinker `SamplingClient` group rollouts scored by `V1–V11` verifiers, an **asymmetric Tier-0 critical false-negative cost matrix**, ingestion-audit rewards, and anti-punt decidable `INDETERMINATE` shaping, updated via `importance_sampling`.
   * **Phase C (Gate 0 Manifest Export):** Emits `training_manifest.yaml` pinned to Part IV semantic contracts for immediate Gate 0 verification prior to self-hosted SGLang deployment.

```bash
# Run the complete 7-stage Part II factory locally (dry-run Tinker verification):
bash causal_factory/run_enterprise_factory.sh \
  causal_factory/examples/sample_enterprise_tier1_incidents.jsonl \
  ./out/enterprise_run

# Run live fine-tuning on Thinking Machines Tinker (requires `pip install tinker` + TINKER_API_KEY):
export TINKER_API_KEY="tk-..."
TINKER_MODE="" bash causal_factory/run_enterprise_factory.sh \
  /path/to/your_org_closed_ir.jsonl \
  ./out/prod_tinker_run
```

---

## Part III — End-to-End Self-Hosted SGLang Production Integration

Organizations host their verified `Inkling-2-Mini-SecGraph` checkpoint (and companion tool-less `secgraph-summarizer`) on their own GPU infrastructure via **SGLang** (`TP=1` on H200/B200, ~20 GB VRAM footprint in NVFP4/MXFP8 leaving 120–160 GB for RadixAttention KV cache).

### 3.1 Launch Self-Hosted SGLang Servers (`deploy/sglang/`)
```bash
# 1. Verdict reasoning server (RadixAttention prefix cache + XGrammar static FSM + SPIFFE TLS)
MODEL_PATH=/models/inkling-2-mini-secgraph-v2.1 \
  SERVED_MODEL_NAME=inkling-2-mini-secgraph-v2.1 \
  bash deploy/sglang/launch_verdict.sh

# 2. Isolated quarantined summarizer (separate GPU pool, zero tool/Cedar egress)
MODEL_PATH=/models/secgraph-summarizer-v2.1 \
  SERVED_MODEL_NAME=secgraph-summarizer-v2.1.1 \
  bash deploy/sglang/launch_summarizer.sh
```

### 3.2 Run Pre-Deployment Safety Gates & Launch IronGraph Server
```bash
# 1. Gate 0: Verify semantic contract compatibility between model training manifest and production manifest
cargo run --bin irongraph-server -- gate0-check \
  --training-manifest ./out/enterprise_run/tinker_model/training_manifest.yaml \
  --production-manifest contracts/manifest.yaml

# 2. Symbolic Cedar Verification: Formally verify all 4 Track A v2.1 safety theorems
cargo run --bin irongraph-server -- verify-cedar

# 3. Implementation Parity CI: Run 5,000-world deterministic Behavioral Equivalence check
cargo run --bin irongraph-server -- equivalence-ci --worlds 5000

# 4. Launch IronGraph Production Runtime connected to your self-hosted SGLang endpoints
#    Starts in Gate 2 Shadow Mode (`--shadow-mode true`) by default for 30-day calibration
cargo run --release --bin irongraph-server -- serve \
  --bind 0.0.0.0:8080 \
  --sglang-verdict-url https://secgraph-verdict-sglang.irongraph-t0.svc:30000 \
  --sglang-verdict-model inkling-2-mini-secgraph-v2.1 \
  --sglang-summarizer-url http://secgraph-summarizer-sglang.irongraph-t0.svc:30001 \
  --spiffe-identity-pem /run/spire/certs/svid_and_key.pem \
  --spiffe-ca-bundle /run/spire/certs/bundle.pem \
  --shadow-mode
```

### 3.3 Core Production HTTP API Endpoints (`crates/irongraph-server/src/api.rs`)
* `GET  /health` — Live node/edge counts, TRE ratio, global Dinic min-cut cardinality, manifest version, Cedar policy SHA-256.
* `POST /v1/telemetry/raw` — Ingest raw vendor telemetry → OCSF v1.10.0 normalizer (`ocsf.dlq.v1` on violation) → Cryptographic Entity Resolution → `D2`/`D3` + CEP.
* `POST /v1/graph/node` | `/v1/graph/edge` | `/v1/graph/edge/delete` — BloodHound OpenGraph CDC commits, `D1` Path Creation firing, and §1.7 CDC-confirmed path closure.
* `POST /v1/graph/speculative-gate` — Pre-merge CI/CD Speculative Graph Gating for Terraform/Pulumi/Crossplane/IAM PRs.
* `POST /v1/detectors/d4/audit` | `/v1/detectors/d5/snapshot` — Trigger `D4` ingestion-integrity audit (`UNKNOWN_STALE` propagation) and `D5` estate TRE posture snapshot.
* `POST /v1/triage/situation` — Full End-to-End Enricher → AWF Feature Isolation → Self-Hosted SGLang Multi-Turn OODA Loop (9 MCP tools + static XGrammar FSM) → Post-Decode Bounds Re-Hydration → Hierarchical Bayesian Calibrator → Cedar TCB & Track A v2.1 PDP → WORM Forensic Ledger.
* `GET  /v1/ledger/worm` — Inspect tamper-evident SHA-256 hash-chained WORM forensic reasoning ledger and verify chain integrity.
* `POST /v1/connectors/format` — Format any ledger decision into native Splunk ES, Sentinel, Chronicle, Falcon, XSOAR, Tines, Torq, ServiceNow, or CAEP payloads.
* `GET  /v1/cedar/verify` | `POST /v1/cedar/rollout-mode` — Run live Cedar theorem verification and manage Gate 2 Shadow → Gate 3A/3B/3C TRE-gated rollout transitions.
* `POST /v1/feedback/submit` | `/v1/feedback/confirm` | `/v1/calibrator/refit` — Gate 4 Dual-Analyst Adjudication flywheel (rejects single-analyst self-approval) and real-distribution calibrator refitting.

---

## Repository Structure

```text
irongraph/
├── Cargo.toml                           # 10-crate Rust workspace
├── contracts/                           # Part IV Shared Semantic Contracts (Rust + WORLDSIM)
│   ├── manifest.yaml                    # Production Deployment Contract Manifest (Gate 0)
│   ├── esr.yaml                         # Edge Semantics Registry v2.1.0 (LINEAGE_SPECIFIC vs SHARED_HUB)
│   ├── collector_models.yaml            # Per-domain collector bounds, scopes, canary SLAs
│   ├── freshness_registry.yaml          # Authoritative source freshness & DLQ thresholds
│   ├── awf_registry.yaml                # Attacker-Writable Field Registry (excluded from joins & prompts)
│   ├── tier0_registry.yaml              # Expanded immutable Tier-0 Asset Registry
│   ├── verdict_schema.json              # Static 100%-cached XGrammar positional-alias FSM schema
│   ├── summarizer_schema.json           # Strict 3-field tainted JSON schema for secgraph-summarizer
│   ├── system_prompt.v8.0.0.txt         # Immutable RadixAttention prefix prompt
│   └── policies/track_a_v2.1.cedar      # Track A v2.1 Cedar Policy Bundle (4 verified theorems)
├── crates/
│   ├── irongraph-contracts/             # Part IV types, OCSF v1.10.0, PositionalAliasMap, Gate 0
│   ├── irongraph-telemetry/             # OCSF normalizer/DLQ, Crypto Entity Resolution, Drift Tap
│   ├── irongraph-graph/                 # OpenGraph CDC, Reverse-BFS, Brandes centrality, Dinic Min-Cut, Speculative PR Gate
│   ├── irongraph-detectors/             # D1–D5 dynamic path detectors & 15m CEP Situation Aggregator
│   ├── irongraph-enricher/              # AWF Feature Extractor, Quarantined Summarizer client, Aliaser, Router
│   ├── irongraph-mcp/                   # 9 Read-Only MCP Tools + Bidirectional Positional Alias Proxy
│   ├── irongraph-sglang/                # Self-hosted SGLang mTLS client, RadixAttention OODA loop, XGrammar FSM gate
│   ├── irongraph-calibrator/            # External Hierarchical Bayesian (Regime 1) + PAVA Isotonic (Regime 2)
│   ├── irongraph-cedar/                 # TCB Context Builder, Track A v2.1 PDP, Symbolic Verifier, CDC Path Manager
│   └── irongraph-server/                # Production Axum server, WORM ledger, SOC/SOAR connectors, Equivalence CI CLI
├── causal_factory/                       # Part II WORLDSIM Causal Dataset Factory & Tinker Fine-Tuning
│   ├── worldsim/                        # Layers A–G, 10 do() interventions, TriageEnv, V1–V12, Gates G1–G9
│   ├── scripts/                         # 00_onboard_enterprise_tier1.py .. 07_finetune_tinker.py
│   ├── examples/                        # Sample enterprise Tier-1 onboarding JSONL
│   └── run_enterprise_factory.sh        # One-command Tier 1–5 generation + QA + Tinker pipeline
└── deploy/                              # Production Deployment Blueprints
    ├── sglang/                          # Self-hosted SGLang verdict & summarizer launch scripts
    ├── k8s/                             # Physically isolated GPU pools, SPIFFE CSI, zero-egress NetworkPolicies
    ├── envoy/                           # Envoy PEP mTLS + per-session rate-limit config for MCP tools
    ├── vector/                          # Vector OCSF v1.10.0 edge normalizer + Redpanda routing
    ├── cypher/                          # Neo4j/Memgraph constraints, indexes, §1.3.5 path explanation query
    ├── Dockerfile                       # Multi-stage Rust production image
    └── docker-compose.yml               # Local/staging stack (Redpanda, Redis, Memgraph, Vector, IronGraph)
```

---

## Development & Verification

```bash
# Run all Rust unit & end-to-end integration tests (includes live mock SGLang OODA test):
cargo test --workspace

# Run full Part II WORLDSIM dataset factory + QA Gates G1–G9 + Tinker dry-run:
bash causal_factory/run_enterprise_factory.sh
```
