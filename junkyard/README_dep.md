# IronGraph — Live Identity Attack Graph, Reasoning SOC & Deterministic Cedar SOAR

**IronGraph** is an end-to-end **Dynamic Identity Path Management & Detection** platform for modern enterprises. Rather than treating alerts as isolated log rows, IronGraph maintains a live, provenance-tracked cross-domain identity attack graph ($G_{\text{obs}}$), promotes **Tier-0 reachability mutations, lineage-verified multi-day control-edge traversals, TRE-gated precondition changes, and pipeline ingestion integrity faults** to first-class continuous detections (`D1–D5`), reasons over them with a self-hosted **SGLang** reasoning engine (`Inkling-2-Mini-SecGraph`), calibrates risk externally with a **Hierarchical Bayesian Calibrator**, and executes reversible-first containment and permanent path remediation through a formally verified **Amazon Cedar** SOAR plane.

---

## Architecture Overview

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ PART I — CANONICAL TELEMETRY PLANE, LIVE ATTACK GRAPH & DYNAMIC PATH DETECTION         │
│                                                                                        │
│  Multi-Domain Collectors (Okta, Entra, GWS, AWS/GCP, GitHub, Snowflake, MCP, ITSM)     │
│        │                                                                               │
│        ▼                                                                               │
│  OCSF v1.10.0 Normalizer (Vector/Rust) ──▶ ocsf.dlq.v1 (zero silent drops)             │
│        │  (+ ai_operation profile, raw_sha256, source lag, 0.1% WORLDSIM drift tap)    │
│        ▼                                                                               │
│  Cryptographic-Only Entity Resolution (rejects AWF join keys; SHARED_BY/ALIAS_OF)      │
│        │                                                                               │
│        ▼                                                                               │
│  BloodHound OpenGraph CDC Primary (G_obs) + 9 Mandatory Provenance/Lineage Properties  │
│        ├── Incremental Reverse-BFS (H=5) + 15-min Unbounded Sweep + Dinic Min-Cut      │
│        ├── Per-Source Freshness Override (UNKNOWN_STALE fail-closed lock)              │
│        └── Pre-Merge CI/CD Speculative Graph Gatekeeper (Terraform/Pulumi/IAM PRs)     │
│        │                                                                               │
│        ▼                                                                               │
│  Dynamic Path Detectors (D1-D5) + 15-min CEP Situation Aggregator                      │
│        │  (D1 Path Creation, D2 Hub-Protected Traversal, D3 TRE-Gated Precondition,    │
│        │   D4 Ingestion Integrity, D5 Exposure Drift)                                  │
│        ▼                                                                               │
│  Enricher: AWF Deterministic Feature Extractor + Tool-Less Quarantined Summarizer      │
│            + Bijective Positional Aliasing (E/G/N/C/U/D) + Routing (T3/T2/T1/TA)       │
└──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                           ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ PART III — SELF-HOSTED SGLANG INFERENCE, BAYESIAN CALIBRATION & CEDAR SOAR             │
│                                                                                        │
│  Self-Hosted SGLang (`secgraph-verdict`, SPIFFE mTLS, RadixAttention Prefix Cache)     │
│        │  ◄── Bounded OODA Loop (1-5 calls) via 9 Read-Only MCP Tools + Envoy PEP      │
│        │  ──▶ Act-Proposal: 100%-Cached Static XGrammar FSM (Positional Aliases Only)  │
│        ▼                                                                               │
│  Post-Decode Alias Bounds Gate & Canonical Re-Hydration (Fail-Closed to Human Queue)   │
│        ▼                                                                               │
│  External Hierarchical Bayesian Calibrator (Regime 1 Platt/Beta -> Regime 2 PAVA)      │
│        │  ──▶ integer basis points: calibrator_score_bp (lower 10th pct) & ci_width    │
│        ▼                                                                               │
│  TCB Context Builder (discards ALL LLM claims; queries Graph, Freshness, Velocity,     │
│                       ITSM/PR Ledger, & IdP-Independent 2-of-N FIDO2 Quorum)           │
│        ▼                                                                               │
│  SMT-Verified Amazon Cedar Track A v2.1 PDP ──▶ Reversible Containment / IaC Cut PRs   │
│        └── CDC-Confirmed Path Closure (closes ONLY on UNREACHABLE reachability delta)  │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                           ▲
┌──────────────────────────────────────────┴─────────────────────────────────────────────┐
│ PART II — WORLDSIM CAUSAL DATASET FACTORY & ENTERPRISE TINKER FINE-TUNING              │
│  Org Data Onboarding (OpenGraph + Tier-1 IR + Live Drift) -> Dual-Graph G_true/G_obs   │
│  Tier 3 Counterfactual Families + Tier 4 Summarizer + Tier 5 16-Fault Corpus -> Tinker │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### Eight Hard Engineering Commitments
1. **Reachability & Min-Cuts Govern Decisions; Hops Govern Display**: 5-state enum (`REACHABLE_WITHIN_HORIZON`, `BEYOND_HORIZON`, `UNREACHABLE`, `PENDING`, `UNKNOWN_STALE`) plus exact Dinic max-flow minimum edge cuts. Never conflates `BEYOND_HORIZON` (6+ hops) with `UNREACHABLE`.
2. **Per-Source Freshness Gates Every Decision**: Any decision-relevant collector exceeding its freshness bound or raising a `D4` fault flips affected reachability to `UNKNOWN_STALE` and hard-blocks Cedar auto-closure.
3. **The Reasoning Model Audits the Graph**: `Inkling-2-Mini-SecGraph` inspects edge provenance, collector lag, and canary health via read-only audit tools and emits an explicit `ingestion_assessment`.
4. **Zero Raw Attacker-Controlled Strings Enter Verdict Prompts**: All fields in [awf_registry.v1.1.yaml](contracts/awf_registry.v1.1.yaml) are isolated through a deterministic scalar feature extractor and an isolated, tool-less `secgraph-summarizer` (`tainted: true`).
5. **100%-Cached Static Positional-Alias FSM Grammar**: Bijective positional aliasing (`E01..E99`, `G01..G99`, `N01..N99`, `C01..C32`, `U01..U99`, `D01..D19`) compiles one static XGrammar FSM at startup with zero per-request CPU spikes and mathematically impossible fabricated IDs.
6. **External Hierarchical Bayesian Calibration**: Self-reported LLM confidence is never emitted or consumed by Cedar; an external real-distribution calibrator outputs conservative lower-10th-percentile integer basis points (`calibrator_score_bp`, `calibrator_ci_width_bp`).
7. **Structural Protection Against Hub Fanout & Day-1 Alert Storms**: `D2` separates 7-day `LINEAGE_SPECIFIC` edges from `SHARED_HUB` edges (requiring cryptographic session/JTI/`act`/`SourceIdentity` or 10-min resource-SHA continuity), and `D3` gates activation on `D5` estate TRE (`>=15%`, `5–15%`, `<5%`).
8. **Decoupled Semantic Contracts vs. Implementation Digests**: Breaking Part IV semantic bumps block Gate 0 pending retraining; routine OS/CVE container patches ship via a fast **5,000-World Deterministic Behavioral Equivalence CI** check.

---

## Repository Layout

| Path | Responsibility |
| --- | --- |
| [contracts/](contracts/manifest.v2.1.yaml) | Part IV Versioned Shared Contracts (Manifest, ESR v2.1, Collector Models, Freshness, AWF, Tier-0, Static XGrammar Schemas, System Prompt v8.0.0, Cedar Track A v2.1) |
| [crates/irongraph-contracts](crates/irongraph-contracts/src/lib.rs) | Typed Part IV registries, OCSF v1.10.0 models, `PositionalAliasMap`, Verdict validator/re-hydrator, Gate 0 compatibility checker |
| [crates/irongraph-telemetry](crates/irongraph-telemetry/src/lib.rs) | OCSF v1.10.0 normalizer + DLQ, cryptographic-only Entity Resolution (`SHARED_BY`/`ALIAS_OF`, repair auditing), 0.1% HMAC WORLDSIM drift tap |
| [crates/irongraph-graph](crates/irongraph-graph/src/lib.rs) | BloodHound OpenGraph CDC engine, Reverse-BFS ($H=5$) + Unbounded sweep, Dinic exact Min-Cut, `UNKNOWN_STALE` override, Synthetic Canaries, Speculative Pre-Merge PR Gatekeeper |
| [crates/irongraph-detectors](crates/irongraph-detectors/src/lib.rs) | Stateful `D1–D5` dynamic path detectors + 15-minute CEP Situation Aggregator |
| [crates/irongraph-enricher](crates/irongraph-enricher/src/lib.rs) | Deterministic AWF feature extractor, isolated `secgraph-summarizer` client, positional alias builder, `T3`/`T2`/`T1`/`TA` router + anti-DoS suppression |
| [crates/irongraph-mcp](crates/irongraph-mcp/src/lib.rs) | All 9 parameterized read-only MCP tools + bidirectional positional alias proxy + per-session rate limiter |
| [crates/irongraph-sglang](crates/irongraph-sglang/src/lib.rs) | Self-hosted SGLang OpenAI-compatible mTLS client, RadixAttention prefix manager, bounded multi-turn OODA orchestrator, static XGrammar FSM & fail-closed fallback |
| [crates/irongraph-calibrator](crates/irongraph-calibrator/src/lib.rs) | External Hierarchical Bayesian Platt/Beta calibrator (Regime 1) + PAVA Monotonic Isotonic graduation (Regime 2) + ECE monitor |
| [crates/irongraph-cedar](crates/irongraph-cedar/src/lib.rs) | Cedar TCB Context Builder, Track A v2.1 PDP, CI Symbolic Property Verifier (4 formal theorems), Gate 2/3 rollout envelopes, §1.7 CDC-confirmed Path Management Loop |
| [crates/irongraph-server](crates/irongraph-server/src/main.rs) | Unified production HTTP/JSON server (`serve`), Gate 4 dual-adjudicated flywheel, and CI subcommands (`verify-cedar`, `gate0-check`, `equivalence-ci`) |
| [causal_generator/](causal_generator/worldsim_factory.py) | Part II WORLDSIM Causal Dataset Factory (`worldsim_factory.py`), Thinking Machines Tinker SFT+GRPO fine-tuning script (`tinker_finetune.py`), and sample enterprise onboarding files |
| [deploy/](deploy/docker-compose.yml) | Production blueprints: SGLang launch scripts, Kubernetes isolation + zero-egress NetworkPolicies + SPIFFE CSI, Envoy MCP PEP, Vector OCSF VRL, Neo4j/Memgraph Cypher, Docker Compose |

---

## Part I — Dynamic Identity Path Management & Multi-Domain Collector Matrix

### Five Continuous Detection Classes (`D1–D5`)
- **`D1` — Path Creation**: Fires when a CDC edge commit makes a non-Tier-0 principal newly reachable to Tier-0, decreases its hop count, or places it on the Tier-0 minimum edge cut. Joins ITSM/CI provenance and `speculative_gate_result` (`PASSED`, `EXCEPTION_SIGNED`, or `NOT_EVALUATED_CLICKOPS`).
- **`D2` — Path Traversal (Hub-Node Protected)**: Correlates ESR `usage_events` stepping closer to Tier-0. Maintains a **7-day TTL** for `LINEAGE_SPECIFIC` edges (1:1 user/token/mailbox) while enforcing **zero blind fanout joins** across `SHARED_HUB` nodes (requiring shared `session_uid`, OIDC `parent_token_jti`, RFC 8693 `act` claim, AWS `sts:SourceIdentity`, verified ITSM ticket, or 10-minute exact resource-SHA causality) with automatic fanout promotion and 10k-key LRU eviction.
- **`D3` — Path Precondition Change (TRE-Gated)**: Monitors MFA resets, recovery edits, third-party OAuth consent, device registrations, new-ASN logins, and PIM/JIT elevations. Dynamically reads `D5` estate TRE (`PHASE_1_TIGHT` at TRE ≥ 15% → `PHASE_2_EXPANDED` at 5–15% → `PHASE_3_FULL_HORIZON` at < 5%) to prevent Day-1 self-DDoS on uncleaned legacy estates.
- **`D4` — Ingestion Integrity**: Monitors per-source lag breaches, missed synthetic canary edges, reconciliation diff tolerances, collector permission drift (edge kind dropping to 0), entity-resolution merges/splits touching reachable principals, and DLQ/null-rate spikes. Automatically locks affected subgraphs to `UNKNOWN_STALE` and routes triage to `TA_GRAPH_AUDIT`.
- **`D5` — Exposure Drift (Posture)**: Computes daily signed estate TRE, global Tier-0 minimum edge-cut cardinality, reachable principals stratified by kind (human, NHI, OAuth, MCP), overdue risk acceptances, and the authoritative `D3` TRE Gate Phase.

### Multi-Domain Collector Matrix Compatibility

Every collector defined in [collector_modelsyaml](contracts/collector_models.yaml) and [esryaml](contracts/esr.yaml) operates alongside scheduled **synthetic canary edges** (randomized 15–60 min cadence) measuring Shadow Trust Discovery Latency (STDL) and detecting silent collector failures:

| Control Plane Domain | Collector & CDC Mechanism | Core OpenGraph Node `kinds` | Critical Control Edge `kinds` (`lineage_class`) | Freshness Bound / Canary SLA |
| --- | --- | --- | --- | --- |
| **Okta** (`okta_openhound`) | SpecterOps OpenHound Okta + Event Hooks CDC | `IDPUser`, `IDPGroup`, `OAuthApp`, `OAuthGrant`, `RecoveryChannel` | `HAS_OAUTH_SCOPE` (`LINEAGE_SPECIFIC`), `CAN_SSO_RECOVER` (`LINEAGE_SPECIFIC`), `CAN_CONSENT_APP` (`LINEAGE_SPECIFIC`), `MEMBER_OF` (`SHARED_HUB`) | `300s` / `420s` |
| **Entra ID / M365** (`azurehound_entra`) | AzureHound + MS Graph Delta Queries + Unified Audit CDC | `IDPUser`, `IDPGroup`, `AzureServicePrincipal`, `OAuthGrant` | `HAS_OAUTH_SCOPE`, `OWNS_OAUTH_APP`, `CAN_SSO_RECOVER`, `MEMBER_OF` (`SHARED_HUB`) | `600s` / `720s` |
| **Google Workspace** (`google_workspace_custom`) | Admin SDK Directory + OAuth Token Audit + Reports API CDC | `IDPUser`, `OAuthApp`, `OAuthGrant`, `DelegatedMailbox`, `WorkspaceGroup` | `HAS_OAUTH_SCOPE` (`LINEAGE_SPECIFIC`), `CAN_SSO_RECOVER` (`LINEAGE_SPECIFIC`), `MEMBER_OF` (`SHARED_HUB`) | `5400s` / `5700s` |
| **Cloud IAM — AWS / GCP / Azure** (`aws_iam_esr`, `gcp_iam_esr`) | Auth-Details / Cloud Asset Inventory + CloudTrail/EventBridge, Pub/Sub, Activity CDC | `AWSRole`, `AWSPolicy`, `GCPServiceAccount`, `KMSKey`, `IaCStateBucket` | `CAN_ASSUME_ROLE` (`SHARED_HUB`), `CAN_PASS_ROLE`, `CAN_WRITE_IAC_STATE`, `CAN_DECRYPT_SECRET` (`LINEAGE_SPECIFIC`), `FEDERATES_FROM_OIDC` (`LINEAGE_SPECIFIC`) | `600s` / `720s` |
| **GitHub / GitLab / Buildkite** (`github_openhound`) | OpenHound GitHub + Org Webhooks; custom ESR collectors for GitLab/Buildkite | `GHOrg`, `GHRepo`, `GHWorkflow`, `GHOrgSecret`, `DeployKey`, `BuildRunner` | `CAN_APPROVE_PR`, `CAN_MODIFY_WORKFLOW`, `WRITES_SECRETS`, `RUNS_AS_CLOUD_ROLE` (`SHARED_HUB`) | `600s` / `720s` |
| **Data Warehouses** (`snowflake_esr`) | Snowflake Information Schema / Databricks Unity Catalog / BigQuery IAM + Access History | `SnowflakeRole`, `SnowflakeUser`, `ExternalStage`, `PIITable` | `GRANTED_ROLE` (`SHARED_HUB`), `CAN_EXPORT_STAGE` (`LINEAGE_SPECIFIC`), `READS_PII_TABLE` (non-control) | `1200s` / `1500s` |
| **AI & MCP Control Planes** (`mcp_gateway_cdc`) | MCP Gateway Registry CDC + Envoy PEP policy sync (OCSF `ai_operation` profile) | `LLMAgent`, `MCPServer`, `MCPTool`, `ModelEndpoint`, `VectorStore` | `INVOKES_MCP_TOOL` (`LINEAGE_SPECIFIC`), `INHERITS_DELEGATED_SCOPE` (`LINEAGE_SPECIFIC`), `CAN_MODIFY_SYSTEM_PROMPT` (`LINEAGE_SPECIFIC`), `WRITES_RAG_CORPUS` (`SHARED_HUB`) | `180s` / `240s` |
| **Help Desk & SaaS Vendors** (`helpdesk_itsm_esr`) | ITSM Reset Authority + Vendor Token Inventory | `HelpDeskProvider`, `VendorIntegration`, `VendorTokenStore`, `IDPUser` | `CAN_SSO_RECOVER` (`SHARED_HUB` / ticket-verified), `HAS_OAUTH_SCOPE` | `600s` / `720s` |
| **Cross-Domain Bridges** (`entity_stitcher`) | Deterministic Entity Stitcher (inherits slowest input freshness) | `CanonicalIdentity` | `MAPS_TO_CANONICAL_ID`, `MAILBOX_RESETS_SSO` (`LINEAGE_SPECIFIC`), `OIDC_TRUSTS_REPO` (`LINEAGE_SPECIFIC`) | Slowest input bound |

---

## Part III — End-to-End Production Integration with Self-Hosted SGLang

Organizations can deploy a pre-trained or custom-finetuned **`Inkling-2-Mini-SecGraph`** checkpoint (plus optional companion **`secgraph-summarizer`**) on their own self-hosted **SGLang** inference servers with zero external data egress.

### 1. Launch Self-Hosted SGLang Inference Servers
Deploy physically isolated Tier-0 GPU pools (1x H200/B200 per replica, TP=1, ~20 GB VRAM footprint leaving 120–160 GB for RadixAttention KV cache):

```bash
# 1. Verdict model pool (RadixAttention prefix caching + XGrammar static FSM + SPIFFE TLS)
MODEL_PATH=/models/inkling-2-mini-secgraph-v2.1 \
SERVED_MODEL_NAME=inkling-2-mini-secgraph-v2.1 \
PORT=30000 \
  ./deploy/sglang/launch_verdict.sh

# 2. Isolated Quarantined Summarizer pool (separate node taint, zero tools, zero Cedar egress)
MODEL_PATH=/models/secgraph-summarizer-v2.1 \
SERVED_MODEL_NAME=secgraph-summarizer-v2.1.1 \
PORT=30001 \
  ./deploy/sglang/launch_summarizer.sh
```

> **Model-Card Pre-Flight**: Confirm `--reasoning-parser` and `--tool-call-parser` in [deploy/sglang/launch_verdict.sh](deploy/sglang/launch_verdict.sh) against your published `Inkling-2-Mini-SecGraph` checkpoint card before freezing containers.

### 2. Verify Safety Gates (CI / Pre-Deployment)
Before starting production traffic or shipping any container/contract update:

```bash
# 1. Run full workspace test suite (end-to-end SGLang OODA + MCP + Calibrator + Cedar + CDC closure)
cargo test --workspace

# 2. Prove all 4 Cedar Track A v2.1 formal safety theorems (Tier-0 Immunity, Fail-Closed Auto-Close, Velocity Bounds, ClickOps Safety)
cargo run --release --bin irongraph-server -- verify-cedar

# 3. Verify Gate 0 Semantic Contract Parity (blocks on breaking semantic mismatch; allows patch fast-path)
cargo run --release --bin irongraph-server -- gate0-check \
  --training-manifest causal_data/release_v2.1/training_manifest.yaml \
  --production-manifest contracts/manifest.v2.1.yaml

# 4. Run 5,000-World Deterministic Behavioral Equivalence CI for routine OS/CVE container patches
cargo run --release --bin irongraph-server -- equivalence-ci --worlds 5000
```

### 3. Start `irongraph-server` Integrated with Your SGLang Fleet
```bash
# Local / Bare-Metal Launch (starts in Gate 2 Shadow Mode by default; set IRONGRAPH_SHADOW_MODE=false for Gate 3)
IRONGRAPH_BIND=0.0.0.0:8080 \
IRONGRAPH_CONTRACTS_DIR=./contracts \
SGLANG_VERDICT_URL=https://secgraph-verdict.irongraph-t0.svc:30000 \
SGLANG_VERDICT_MODEL=inkling-2-mini-secgraph-v2.1 \
SGLANG_SUMMARIZER_URL=http://secgraph-summarizer.irongraph-t0.svc:30001 \
SPIFFE_IDENTITY_PEM=/run/spire/certs/svid_and_key.pem \
SPIFFE_CA_BUNDLE=/run/spire/certs/bundle.pem \
IRONGRAPH_SHADOW_MODE=true \
  cargo run --release --bin irongraph-server -- serve
```

For full-stack orchestration:
- **Docker Compose** (Redpanda + Redis + Memgraph + Vector OCSF Normalizer + IronGraph Server):
  ```bash
  SGLANG_VERDICT_URL=http://host.docker.internal:30000 \
  SGLANG_SUMMARIZER_URL=http://host.docker.internal:30001 \
    docker compose -f deploy/docker-compose.yml up --build
  ```
- **Kubernetes Tier-0 Isolated Deployment**: apply [deploy/k8s/irongraph-t0-isolation.yaml](deploy/k8s/irongraph-t0-isolation.yaml) (GPU node taints, SPIFFE CSI mounts, strict zero-egress `NetworkPolicy` on inference pods) and [deploy/envoy/mcp-pep.yaml](deploy/envoy/mcp-pep.yaml) (Envoy mTLS + per-session rate-limit PEP for the 9 read-only MCP tools).

### 4. Production HTTP API Endpoints
| Endpoint | Purpose |
| --- | --- |
| `GET /health` | Live node/edge counts, estate TRE, Tier-0 min-cut cardinality, Cedar bundle SHA-256 |
| `POST /v1/telemetry/raw` | OCSF v1.10.0 normalization + DLQ + Cryptographic ER + `D2`/`D3` detection + CEP |
| `POST /v1/graph/node` / `POST /v1/graph/edge` | Idempotent BloodHound OpenGraph CDC commits + incremental reverse-BFS + `D1` Path Creation |
| `POST /v1/graph/edge/delete` | CDC edge deletion + unbounded sweep + **§1.7 CDC-Confirmed Path Closure (`CLOSED_VERIFIED`)** |
| `POST /v1/graph/speculative-gate` | §1.3.6 Pre-Merge CI/CD Speculative Graph Gating (`PASSED` / `HARD_BLOCKED` / `EXCEPTION_SIGNED`) |
| `POST /v1/detectors/d4/audit` | `D4` Ingestion Integrity audit (freshness, canaries, reconciliations, ER repairs, DLQ/null spikes) |
| `POST /v1/detectors/d5/snapshot` | `D5` Exposure Drift snapshot + automatic `D3` TRE Gate Phase update |
| `POST /v1/triage/situation` | End-to-end Enricher → SGLang OODA + MCP Tools → Bayesian Calibrator → Cedar TCB PDP → Execution |
| `GET /v1/cedar/verify` | On-demand Cedar Track A v2.1 symbolic property verification |
| `POST /v1/cedar/rollout-mode` | Switch Gate 2/3 rollout envelope (`OBSERVE_ONLY_SHADOW` → `PHASE_3A_STABILIZATION` → `PHASE_3B_CONVERGENCE` → `PHASE_3C_STEADY_STATE`) |
| `POST /v1/feedback/submit` & `/v1/feedback/confirm` & `/v1/calibrator/refit` | Gate 4 Dual-Analyst Adjudication Flywheel (rejects self-approval) + real-distribution calibrator refit |

---

## Part II — Custom Org Fine-Tuning: WORLDSIM Dataset Factory + Thinking Machines Tinker

Every enterprise has distinct identity topologies, OAuth/MCP density, collector lag distributions, and change-ticket hygiene. **WORLDSIM** ([causal_generator/worldsim_factory.py](causal_generator/worldsim_factory.py)) and the **Tinker Fine-Tuning Pipeline** ([causal_generator/tinker_finetune.py](causal_generator/tinker_finetune.py)) let an organization supply its own pseudonymized estate statistics to generate a contract-locked dataset and fine-tune a private, org-specialized `Inkling-2-Mini-SecGraph` checkpoint on **Tinker**.

### Why Dual-Graph Causal Simulation (`G_true` vs. `G_obs`)?
Rather than editing JSON payloads by hand, WORLDSIM generates each world from a seeded causal program holding the ground-truth graph **`G_true`**, renders events through collector models and fault injection into the observed graph **`G_obs`**, and computes oracle labels strictly on **`G_true`** and the campaign trace. The delta `G_true − G_obs` trains the model to actively audit collector freshness, blind spots, and ingestion faults (`Tier 5`) while 8-arm `do()` counterfactual families (`Tier 3`) prevent shortcut learning.

### Step 1 — Onboard Your Organization's Own Data (`worldsim_factory.py onboard`)
Supply any combination of:
- `--org-graph-json`: Pseudonymized OpenHound / AzureHound / OpenGraph snapshot export (see [sample_org_graph.json](causal_generator/examples/sample_org_graph.json))
- `--org-ir-jsonl`: Historical closed Tier-1 IR adjudications for empirical TP/BP/FP priors & ticket hygiene (see [sample_org_ir.jsonl](causal_generator/examples/sample_org_ir.jsonl))
- `--drift-jsonl`: Live privacy-preserving `worldsim.drift_calibration.v1` stream from Part I for empirical per-source P50/P95 lag distributions (see [sample_drift.jsonl](causal_generator/examples/sample_drift.jsonl))

All inputs pass through automatic PII/secret scanning and similarity-preserving surrogate naming (`Gate G8`):

```bash
python3 causal_generator/worldsim_factory.py onboard \
  --org-name acme_enterprise \
  --base-archetype frontier_tech_enterprise \
  --org-graph-json causal_generator/examples/sample_org_graph.json \
  --org-ir-jsonl causal_generator/examples/sample_org_ir.jsonl \
  --drift-jsonl causal_generator/examples/sample_drift.jsonl \
  --output causal_data/acme_profile.yaml
```

*(Three built-in enterprise archetypes are also available out of the box: `frontier_tech_enterprise`, `finserv_regulated`, and `cloud_native_ai`.)*

### Step 2 — Generate Your Contract-Locked Dataset Release (`worldsim_factory.py generate`)
Generates family-isolated `train`/`val`/`test` splits directly pinned to `contracts/manifest.v2.1.yaml`:
- **Tier 3 Counterfactual Families**: 8-arm factorial `do()` interventions (`base`, `graph_only`, `telemetry_only`, `joint`, `nuisance_invariance`, `benign_twin`, `visibility`, `horizon`) across all 8 attack/decoy motifs (`M-OAUTH-MAIL-RECOVERY` through `M-LONG-CHAIN` & `M-DECOY`), with rule-decidable down-weighting and minimal causal evidence sets.
- **Tier 4 Adversarial Content Corpus**: Prompt injection & look-alike dataset (`V12` non-compliance verified) targeting the isolated `secgraph-summarizer`.
- **Tier 5 Ingestion Fault Corpus**: All 16 fault codes (`DROP`, `DELAY`, `REORDER`, `DUPLICATE`, `SCHEMA_DRIFT`, `PARSER_BUG`, `ER_MERGE`, `ER_SPLIT`, `ATTRIBUTE_SPOOF`, `COLLECTOR_OUTAGE`, `PARTIAL_PAGINATION`, `PERMISSION_DRIFT`, `CROSS_COLLECTOR_SKEW`, `CLOCK_SKEW`, `TIER0_MISCLASS`, `CACHE_HORIZON`) with `decision_impact` labels.
- **Automated Verifiers (`V1–V12`) & Quality Gates (`G1–G9`)**: Writes `gate_report.json` and a Gate 0 compatible `training_manifest.yaml`.

```bash
# Example production-scale generation (adjust --families/--tier5/--tier4 to target volume, e.g. 5000/15000/15000)
python3 causal_generator/worldsim_factory.py generate \
  --profile causal_data/acme_profile.yaml \
  --output-dir causal_data/acme_release_v2.1 \
  --families 1000 \
  --tier5 2000 \
  --tier4 2000 \
  --seed 20261210
```

Outputs in `causal_data/acme_release_v2.1/`:
- `sft_verdict_train.jsonl` & `sft_verdict_val.jsonl` — Multi-turn OODA positional-alias SFT trajectories
- `rlvr_triage_tasks.jsonl` — `TriageEnv` RLVR task pool for GRPO
- `summarizer_tier4.jsonl` — Tier-4 quarantined summarizer training corpus
- `eval_suites/counterfactual_sensitivity.jsonl` & `eval_suites/ingestion_audit.jsonl` — Family-disjoint held-out evals
- `gate_report.json` & `training_manifest.yaml` — Quality gate proof & Part IV Gate 0 contract lock

### Step 3 — Fine-Tune Your Private Model on Thinking Machines Tinker (`tinker_finetune.py`)
1. **Local Dry-Run Pre-Flight** (validates Part IV semantic contract lock, dataset schemas, positional alias bounds, and GRPO reward shaping without spending GPU credits):
   ```bash
   python3 causal_generator/tinker_finetune.py \
     --dataset-dir causal_data/acme_release_v2.1 \
     --base-model thinkingmachines/Inkling-2-Mini \
     --target-artifact-name inkling-2-mini-secgraph-acme-v2.1 \
     --dry-run
   ```
2. **Submit SFT + Multi-Objective GRPO Training to Tinker**:
   ```bash
   pip install tinker
   export TINKER_API_KEY="your-tinker-api-key"

   python3 causal_generator/tinker_finetune.py \
     --dataset-dir causal_data/acme_release_v2.1 \
     --base-model thinkingmachines/Inkling-2-Mini \
     --target-artifact-name inkling-2-mini-secgraph-acme-v2.1 \
     --lora-rank 32 \
     --sft-epochs 2 \
     --grpo-steps 100 \
     --grpo-group-size 8 \
     --train-summarizer \
     --output-manifest causal_data/acme_release_v2.1/trained_manifest.yaml
   ```
   Stage 1 runs LoRA cross-entropy SFT over verified OODA tool-calling trajectories; Stage 2 runs multi-objective GRPO over `rlvr_triage_tasks.jsonl` using the exact asymmetric Tier-0 cost matrix (`-6.0` critical FN penalty), citation coverage (`V4`), ingestion-audit awareness (`V11`), and anti-punt shaping (`<= 5%` `INDETERMINATE` on decidable slices); optional Stage 3 fine-tunes the companion `secgraph-summarizer`.

### Step 4 — Promote & Self-Host Your Custom Model on SGLang
1. Verify Gate 0 parity between your newly trained manifest and production contracts:
   ```bash
   cargo run --release --bin irongraph-server -- gate0-check \
     --training-manifest causal_data/acme_release_v2.1/trained_manifest.yaml \
     --production-manifest contracts/manifest.v2.1.yaml
   ```
2. Export/merge the Tinker checkpoint to `/models/inkling-2-mini-secgraph-acme-v2.1` (NVFP4/MXFP8), update `SERVED_MODEL_NAME`, launch `./deploy/sglang/launch_verdict.sh`, run Gate 2 shadow mode to fit your real-distribution **Hierarchical Bayesian Calibrator** (`/v1/calibrator/refit`), and step smoothly through Gate 3 (`PHASE_3A` → `PHASE_3B` → `PHASE_3C`) as your estate TRE converges toward 0%.
