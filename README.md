# IronGraph v5.1 — Cryptographic Identity Attack Graph, Brownfield Discovery, 3-Layer LPE Agent Encapsulation & Graph-Conditioned Cedar SOAR

> **Unifying continuous brownfield identity discovery, a mathematically verifiable bitemporal two-stage identity attack graph, non-probabilistic 3-layer Local Privilege Escalation (LPE) agent encapsulation, automated standing-trust eradication, and WORLDSIM-tuned graph-conditioned IR OODA reasoning into a single cryptographically anchored control plane (`irongraph-t0`).**

In modern enterprise breaches, the exact same cloud, SaaS, or Model Context Protocol (MCP) API call is benign automation on one identity and a catastrophic Tier-0 or AI model-IP exfiltration on another. IronGraph eliminates the silos between offline Attack Path Management (APM), inventory-first NHI discovery, agent runtimes holding ambient static secrets, and uncalibrated SOC copilots — anchoring every projection, inline enforcement decision, reasoning verdict, and Cedar SOAR response to **one append-only NIST FIPS 204 ML-DSA-87 (CNSA 2.0) signed SQLite WAL lineage journal** (migrated off Ed25519 per NSA ECC replacement guidance).

[What Runs Today](#what-runs-today) · [Quick Start](#quick-start--local-production-rehearsal) · [Unified Architecture](#unified-v51-architecture) · [Identity Graph & HVA](#1-integrity-bound-data-plane--two-stage-incremental-graph-engine) · [Brownfield Discovery](#2-brownfield-discovery-plane-zk-boundary--standing-trust-eradication) · [3-Layer LPE & Swarm-M3](#3-3-layer-lpe-agent-encapsulation-automated-federation--swarm-safe-m3) · [OODA, OMS & Cedar SOAR](#4-worldsim-factory-oms-v10-sglang-ooda--deterministic-cedar-soar) · [HTTP APIs](#5-production-http-api-surfaces) · [Modular Deployment Guides](#6-modular-enterprise-deployment-guides) · [Verification](#7-verification--repository-map)

---

## Release Status & Operating Boundary

- **Verified Local Production Baseline:** Passes `cargo fmt`, strict `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), **61/61 Rust tests** (55 workspace including FIPS 204 ML-DSA-87 verification + 6 Gatehouse), **57 ESR v3 kinds**, **Cedar v4.1 (11 actions + Rule 5b)** and **Swarm-Aware Frontier Ensemble (8 invariants)** zero-dead-field assurance, **4 bounded symbolic safety theorems**, WORLDSIM Quality Gates **G1–G9** + Gate 0 `ExactMatch`, scheduled red-team canary probes (`tests/live_redteam_canary.py`), and the complete `tests/verify_production.sh` ML-DSA-87 signed install/tamper/receiver/restore rehearsal.
- **Shadow-First Guarantee:** IronGraph unconditionally boots in **`shadow_only = true` / `autonomy_enabled = false`** (`OBSERVE_ONLY_SHADOW`). Bounded reversible non-Tier-0 autonomy requires a live `>= 30`-day customer cohort passing `deploy/production/igctl.py qualify` signed by two independent reviewers (synthetic WORLDSIM cohorts are rejected).

---

## What Runs Today

| Component / Binary | What It Does | Entry Point |
|---|---|---|
| **Control Plane & Two-Stage Graph Engine** | Single fuzzed cryptographic admission gate (`POST /v3/pages`, zero HTTP graph mutations), ML-DSA-87 signed SQLite WAL lineage journal, Stage A conjunctive policy materializer, Stage B hot-path `IncrementalGraphEngine` + async single-flight WAL oracle, stratified `Tier0ControlPlane` & `HighValueAsset` sinks, D1–D8 detectors, split CI/CD `preflight`, Tiered Class A/B `TRUST_EPOCH`, live Bayesian/Isotonic calibrator, WORM ledger, 9 SOC/SOAR connectors, and built-in FIPS 204 `pqc` CLI | [`irongraph-server`](crates/irongraph-server/src/main.rs) (`hybrid`, `pqc`, `verify-hybrid`, `verify-cedar`, `gate0-check`) |
| **Standalone Gatehouse v2 Inline PEP & M1 Broker** | Live Axum HTTP network daemon wired to Envoy `ext_authz` (`deploy/envoy/mcp-pep.yaml`), serving `/ext_authz`, `/ext_authz/human-hva`, `/authzen/v1/evaluation`, `/oauth2/id-jag/exchange`, `/m1/egress`, `/ssf/caep/revoke`, `/health`, target-resource lineage `gatehouse/delta`, inline authorized-channel egress DLP, distributed linearizable CAS `NonceLedger`, and `AsyncUsageRingBuffer` | [`ig_gatehouse_pep`](crates/irongraph-server/src/bin/ig_gatehouse_pep.rs) · [`pep.rs`](crates/irongraph-server/src/pep.rs) · [`gatehouse`](gatehouse/src/gateway.rs) |
| **Resource-Side Single-Use Verifier** | Verifies offline-signed `Authority` + `Task` proofs, revision windows (`W = 50` / `120 s`), single-use transactional nonces, and emits independent `Signed<Usage>` receipts | [`ig-receiver`](gatehouse/src/bin/ig-receiver.rs) |
| **8 Brownfield Collectors & ZK Fingerprinter** | Signed read-only adapters (`aws_iam`, `aws_org_iam`, `idp_oauth`, `github_cicd`, `vault_audit`, `agent_export`, `device_posture`, `egress_dns_witness`), format-agnostic cross-account KMS `irongraph.fingerprint.v2`, AWS C0b/OIDC federation drafts, and 7-day traffic dry-runs | [`deploy/production/providers.py`](deploy/production/providers.py) |
| **3-Layer Agent & Swarm-M3 Onboarding Toolkit** | Unified onboarding CLI for K8s SPIRE CSI (`*-planner`/`*-executor` isolation), high-fanout **Swarm-Safe M3** (100–300 PARL/Gemini CLI/A2A workers over Cilium + Istio Ambient), and on-device MDM + TPM 2.0 / Apple Secure Enclave `ML-DSA-87` / `ES256` DPoP + VPC-SC | [`onboard_agent.sh`](deploy/encapsulation/onboard_agent.sh) · [`render_k8s_spire.py`](deploy/encapsulation/render_k8s_spire.py) · [`render_k8s_swarm_m3.py`](deploy/encapsulation/render_k8s_swarm_m3.py) · [`enroll_device_tpm.py`](deploy/encapsulation/enroll_device_tpm.py) |
| **WORLDSIM 5-Tier Factory & OMS v1.0 Gate 0** | Generates enterprise-calibrated SFT/RLVR/counterfactual datasets (including Tier-3 `HVA_DATA_EXFIL`), enforces G1–G9 quality gates, runs 3-stage Tinker fine-tuning, and verifies ML-DSA-87 OMS v1.0 `safetensors`-only supply-chain bundles | [`causal_factory/`](causal_factory/) · [`tests/live_redteam_canary.py`](tests/live_redteam_canary.py) |
| **Production Packaging & Lifecycle Tooling** | Toolchain setup, locked release builds, **ML-DSA-87 (FIPS 204)** signed release packaging/tamper rejection, unprivileged systemd units, NGINX mTLS ingress, backup/restore, and 30-day qualification | [`deploy/production/`](deploy/production/) · [`docs/deploy.md`](docs/deploy.md) |

---

## Quick Start & Local Production Rehearsal

Run the complete local release build, formal policy verification, WORLDSIM dry-run + Gate 0 check, signed installation, tamper rejection, receiver proof, and journal restore rehearsal (requires Rust, OpenSSL, Python 3, and loopback access — zero live cloud accounts or GPUs required):

```bash
# 1. Verify toolchain & install Python virtual environment (.venv)
bash deploy/production/setup.sh
source .venv/bin/activate

# 2. Build locked release binaries (irongraph-server, ig_gatehouse_pep, ig-receiver)
#    and run verify-hybrid (57 ESR kinds + Cedar v4.1 + 8 Frontier invariants) & verify-cedar (4 theorems)
bash deploy/production/build.sh

# 3. Execute the complete local production rehearsal + scheduled red-team canary suite
bash tests/verify_production.sh
python3 tests/live_redteam_canary.py
```

To inspect the signed bitemporal lineage trace directly in a temporary directory:

```bash
umask 077
work=$(mktemp -d)
fixtures=tests/fixtures/hybrid
ig=(target/release/irongraph-server --contracts-dir contracts hybrid --trust "$fixtures/trust.json" --db "$work/pilot.sqlite")

"${ig[@]}" import "$fixtures/pages.json" --replay
"${ig[@]}" explain --revision 3 --at 1700000002 --context task1 --entry P
"${ig[@]}" compare 3 4 --baseline-at 1700000002 --at 1700000003 --context task1 --entry P
"${ig[@]}" tool lineage.get_secret_blast_radius K1 --revision 3 --at 1700000002 --context task1
```

---

## Unified v5.1 Architecture

```mermaid
flowchart TB
    subgraph Discovery["1. Brownfield Discovery Plane (Customer Edge / ZK Boundary)"]
        Collectors["8 Shipped Collectors (providers.py)\naws_iam | aws_org_iam | idp_oauth | github_cicd\nvault_audit | agent_export | device_posture | egress_dns_witness\n+ Format-Agnostic KMS irongraph.fingerprint.v2"]
        WFQ["Live WFQ Frontier Scheduler\n(Journal::wfq_poll_interval_s)"]
        WFQ -.->|"Steered Poll Budget"| Collectors
    end

    subgraph DataPlane["2. Integrity-Bound Data Plane (irongraph-t0)"]
        Gate["Single Fuzzed Admission Gate\nPOST /v3/pages (Zero HTTP Graph Mutations)\n+ Tiered Class A/B POST /v3/governance/trust-epoch"]
        Journal[("Signed Bitemporal SQLite WAL Journal\n57 ESR v3 Kinds | 17 Classes\n(Including KnowledgeStore & AgentMemory)")]
        Dark["Discovery by Contradiction\n7-State Durable Dark Lifecycle\nIdP + Passive DNS Shadow-Sandbox Catch"]
        Gate --> Journal --> Dark
    end

    subgraph GraphEngine["3. Two-Stage Incremental Graph Engine"]
        StageA["Stage A: Intra-Principal Conjunctive Materializer\n(Allow ∩ ¬Deny ∩ Boundary ∩ SCP)"]
        StageB["Stage B: Hot-Path IncrementalGraphEngine\nStratified Sinks: Tier0ControlPlane (TRE) vs\nHighValueAsset (TRE_HVA, DATA_ACCESS hop=1)"]
        Oracle["Async Single-Flight WAL Rebuild Oracle\nStartup + max(25 batches, 600s) -> P0 Freeze"]
        Cuts["Governed-Only Anti-Gaming Dinic Cuts\n+ D1-D8 (incl. D8 Object-Access Baselines)\n+ Split CI/CD POST /v3/preflight"]
        Journal --> StageA --> StageB --> Cuts
        StageB <--> Oracle
        StageB --> WFQ
    end

    subgraph AgentPlane["4. 3-Layer LPE Encapsulation, Federation & Swarm-M3"]
        L1["Layer 1 Identity-Only Hosts (Zero Secrets)\nTrack A: K8s SPIRE CSI + Swarm-M3 (Cilium + Istio Ambient)\nTrack B: MDM + Hardware ML-DSA-87 / ES256 TPM/SE + RFC 9449 DPoP"]
        L2["Layer 2 Isolated *-planner Enclave\nCaMeL SignedProvenance + Deterministic Declassifiers"]
        PEP["Envoy ext_authz -> ig_gatehouse_pep\n/ext_authz | /ext_authz/human-hva | /authzen/v1/evaluation\n/oauth2/id-jag/exchange | /m1/egress | /ssf/caep/revoke\n+ Lineage DLP + Distributed CAS NonceLedger + 8-Invariant Cedar"]
        L1 --> L2 --> PEP
        StageB <-->|"POST /v3/gatehouse/delta & /v3/usage"| PEP
    end

    subgraph ReasoningPlane["5. WORLDSIM, OMS v1.0, SGLang OODA & Cedar SOAR"]
        OMS["WORLDSIM 5-Tier + G1-G9 + Tinker\n-> Gate 0 ExactMatch + OMS v1.0 (safetensors-only)"]
        Pools["Dual Isolated SGLang Pools (zero-egress)\nPool 1 (:30000) Verdict + 4 Read-Only MCP Tools\nPool 2 (:30001) Quarantined UNTRUSTED_TEXT Summarizer"]
        Assure["V13/V14 + Live SQLite Bayesian/Isotonic Calibrator\n+ ECE/Brier/JS Decay Breaker + v3 Two-Person Feedback\n+ Cedar v4.1 (11 Actions + Rule 5b) + 4 Symbolic Theorems"]
        SOAR["SHA-256 WORM Ledger (GET /v3/ledger)\n+ 9 Native SOC/SOAR Connectors (Signed Receipts)\n+ 7-State ZK-Safe Migration Controller"]
        Cuts --> Pools --> Assure --> SOAR
        OMS --> Pools
    end

    Collectors -->|"ML-DSA-87 Signed Page + ApiTranscript"| Gate
```

---

## 1. Integrity-Bound Data Plane & Two-Stage Incremental Graph Engine

> Deep dive: [docs/design/identity_graph.md](docs/design/identity_graph.md) · [docs/design/Irongraph_v5_spec.md](docs/design/Irongraph_v5_spec.md)

- **Zero HTTP Graph Mutation Routes:** All legacy `/v1/graph/*` mutation endpoints are physically removed. Every assertion enters exclusively through `POST /v3/pages` (`Journal::import`), enforcing **NIST FIPS 204 ML-DSA-87** (CNSA 2.0 Category 5, 2,592-byte public keys / 4,627-byte signatures) domain-separated signatures (`["irongraph.page.v1", page]`), strict `(producer, scope, kinds)` binding (`COLLECTOR_KIND_MISMATCH`), monotonic sequence continuity, transcript-measured replacement checkpoints, versioned producer-scoped withdrawals, `WITNESS_CONTRADICTION` uncertainty tracking, static producer-family dependencies, and **Tiered `TRUST_EPOCH` Governance** (`POST /v3/governance/trust-epoch`: **Class A** dual-admin ML-DSA-87 quorum for governance/`Tier0ControlPlane`/key rotations; **Class B** automated SPIRE/MDM `C2`/`C3` workload admission).
- **ESR v3 Semantic Registry (`57` Edge Kinds / `17` Classes):** Strictly typed bitemporal edges (`revision`, `[valid_from, valid_until)`), explicit `confirmed` vs. `possible` uncertainty intervals (`[lower_bp, upper_bp]`, `null` on broken coverage — never misleading `0.0`), plus first-class **`KnowledgeStore`** and **`AgentMemory`** roles (`WRITES_MEMORY`, `RETRIEVES_CONTEXT`) defeating cross-session RAG/memory taint laundering.
- **Stage A + Stage B Engine & Async Single-Flight WAL Oracle:**
  - **Stage A (`IntraPrincipalConjunctiveMaterializer`):** Evaluates `Allow ∩ ¬ExplicitDeny ∩ PermBoundary ∩ SCP` strictly per principal/session before collapsing conjunctive escalations (`iam:PassRole` + `lambda:CreateFunction`) into sound OR-graph edges.
  - **Stage B (`IncrementalGraphEngine`):** Runs per-sink reverse 0–1 SSSP parent-pointer forests directly on the `Journal::import` hot path (`<= 250 ms` micro-batches, SQLite `WAL` + `synchronous=NORMAL`), verified on startup and asynchronously on a single-flight background worker every `max(25 micro-batches, 600 s)` (`ORACLE_DIVERGENCE` P0 freeze on any discrepancy).
- **Generalized `HIGH_VALUE_ASSET` (`HVA`) Stratification:**
  - Separates **`SinkTier::Tier0ControlPlane`** (infrastructure roots of trust → drives `TRE`, Dinic control-plane cuts, and Cedar `Tier0_Effective`) from **`SinkTier::HighValueAsset(HvaClass::{AiModelIp, RegulatedPii, SourceCode, Financial, Custom})`** (prod **and** standalone `test_sandbox` model/IP stores → elevates `DATA_ACCESS` / `CAN_ACCESS_RESOURCE` to `hop_cost = 1`, drives `TRE_HVA` `irongraph_hybrid_tre_hva_unprotected_bp`, and never dilutes `TRE` or deadlocks Rule 5b).
  - Any `HighValueAsset(_)` lacking an `Authoritative` `"ENFORCED"` cloud perimeter raises **`P1 HVA_PERIMETER_EXPOSED`**.
- **Governed-Only Anti-Gaming Dinic Cuts & Split CI/CD `POST /v3/preflight`:**
  - Operational edge weight counts strictly `ATTRIBUTED && GOVERNED` consumers (dark/adversarial traffic contributes `0`), computing Cheapest Edge Cut, Cheapest Node Cut, Zero-Legitimate-Disruption Cut, and Iterative Choke Points.
  - `POST /v3/preflight` hard-rejects any new `Tier0ControlPlane` pair or min-cut reduction while permitting new `HighValueAsset` readers iff beneficiary holds `C2`/`C3` + `M3` and the target passes `enforced_perimeter_verified()`.
- **Continuous Detectors D1–D8:** Full multi-hop D1 path creation, D2 traversal (including single-hop `D2_HVA_DATA_ACCESS` catching stolen pre-minted tokens), beneficiary-attributed D3 preconditions, D4 integrity faults, D5 drift snapshots, D6 static/copied-out secret sprawl, D7 `TRE-A` untrusted-origin routes, and D8 **data-plane object-access & hard posture baselines** (`storage.objects.get`, `git-upload-pack`, `artifactregistry.download`, `s3:GetObject`, `unattested_device`, `non_corporate_asn`, `impossible_travel`).

---

## 2. Brownfield Discovery Plane, ZK Boundary & Standing-Trust Eradication

> Deep dive: [docs/design/brownfield.md](docs/design/brownfield.md)

- **Discovery by Contradiction & 7-State Durable Dark Lifecycle:** Uninventoried identities seen in authoritative logs become `DarkIdentityCase`s (`Role::Unclassified`) scored immediately at `OBSERVED` (**P1** if reaching a protected sink), with durable transitions (`POST /v3/dark-identities/transition` → SQLite `dark_transitions`) through `CORRELATED → ATTRIBUTED → CLASSIFIED → GOVERNED → RETIRED / ACCEPTED` and live `TRUST_EPOCH` promotion.
- **Shadow-Sandbox Discovery (IdP + Passive DNS/ZTNA):** Anchors brownfield discovery to both corporate IdP SSO/OAuth federation (`reconcile_idp_org_sandboxes` + `idp_oauth` `federated_projects`) and passive corporate ZTNA/proxy/DNS logs (`reconcile_egress_dns_witness` + `egress_dns_witness` adapter for `*.googleapis.com`, `*.amazonaws.com`, `*.azure.com`), raising **`DARK_SANDBOX_UNMONITORED`** on standalone test sandboxes absent from `trust.expected`.
- **8 Shipped Production Collector Adapters (`deploy/production/providers.py`):** `aws_iam`, `aws_org_iam`, `idp_oauth`, `github_cicd`, `vault_audit`, `agent_export`, `device_posture`, and `egress_dns_witness` — each producing `ApiTranscript`-measured coverage (`Authoritative` vs. `Advisory`) and paced live by the starvation-proof WFQ frontier scheduler (`Journal::wfq_poll_interval_s`).
- **Zero-Knowledge Boundary & Format-Agnostic `irongraph.fingerprint.v2`:** Raw secrets never leave the customer edge. Per-format canonicalizers (`API_KEY`, `PAT`, `OAUTH_REFRESH`, `JSON_SA_KEY`, `16..=65536` bytes) run locally before computing Tenant AWS KMS `HMAC_SHA_256` over `("irongraph.fingerprint.v2", tenant, canonical)` — omitting `format`, `provider`, `account`, and `version` so a Vault `API_KEY` copied into a standalone sandbox `.env` (`PAT`) matches identically (`COPIED_OUT`), with mixed-version `v1`/`v2` fleet joins guarded as `Advisory`.
- **Standing-Trust Eradication (`C0–C3` / `M0–M3`) & 7-State ZK-Safe Migration Controller:** Moves credentials safely up both ladders (`Observe → Propose → Approve → DualRun → Cut → Verify → Retired`) with 7-day traffic dry-runs, 3 automatic rollback paths (`<= 5 min`), OpenID SSF/CAEP 1.0 revocation, and **24-hour zero-auth ZK dual-proof closure**, tracked by **Standing-Trust Half-Life** on `GET /v3/maturity`.

---

## 3. 3-Layer LPE Agent Encapsulation, Automated Federation & Swarm-Safe M3

> Deep dive: [docs/design/auto_identity_federation.md](docs/design/auto_identity_federation.md)

| Layer / Track | Production Enforcement Mechanism | Key Files |
|---|---|---|
| **Layer 1 — Track A (K8s SPIRE CSI → `C2`/`M3`)** | SPIRE Server + CSI DaemonSet projecting `<= 15 m` X.509-SVID / `<= 5 m` JWT-SVID tmpfs; `automountServiceAccountToken: false`; zero ambient secret env vars; mandatory `NetworkPolicy` blocking IMDS (`169.254.169.254/32`) & direct egress | [`render_k8s_spire.py`](deploy/encapsulation/render_k8s_spire.py) · [`gateway.rs`](gatehouse/src/gateway.rs) |
| **Layer 1 — Track B (On-Device MDM/TPM `ML-DSA-87` / `ES256` + Human HVA → `C3`/`M3`)** | Post-quantum **ML-DSA-87 (FIPS 204)** and native hardware **ECDSA P-256 (`ES256`)** across Linux TPM 2.0, macOS Apple Secure Enclave, and Windows TPM CNG (Ed25519 retired) + per-request `RFC 9449` DPoP + linearizable CAS replay lock. Extended to **human access** on prod & non-prod `HighValueAsset` sandboxes via `POST /ext_authz/human-hva` + cloud-transcript `"ENFORCED"` VPC-SC perimeters (dry-run rejected) | [`enroll_device_tpm.py`](deploy/encapsulation/enroll_device_tpm.py) · [`gateway.rs`](gatehouse/src/gateway.rs) · [`pep.rs`](crates/irongraph-server/src/pep.rs) |
| **Layer 2 — Physically Isolated Planner Enclave (`CaMeL`)** | Splits every M3 deployment into non-overlapping **`*-planner`** (`PR_SET_DUMPABLE=0`, holds ML-DSA-87 `SignedProvenance` key, zero `/workspace`) and **`*-executor`** (zero provenance keys) SPIFFE compartments; `verify_planner_isolation` rejects compromised executor forgeries; hardened `StrictUuid` / `ClosedEnum` / `AllowlistedDomain` declassifiers | [`gateway.rs`](gatehouse/src/gateway.rs) · [`render_k8s_spire.py`](deploy/encapsulation/render_k8s_spire.py) |
| **Layer 3 — `ig_gatehouse_pep` + Envoy + 4 Protocol Paths** | Standalone HTTP daemon wired to Envoy fail-closed `ext_authz` (`mcp-pep.yaml`) enforcing Path A (`Txn-Token draft-11` 4-way intersection, `act_chain <= 3`), Path B (`RFC 8693` → `ID-JAG draft-06` → `RFC 7523`), Path C (MCP `2026-07-28` + pinned COAZ-MCP + `AuthZEN 1.0` + target-resource lineage `gatehouse/delta` on `.github/workflows/*`/`*.tf` + inline authorized-channel egress DLP), and Path D (`/m1/egress` HSM broker) + distributed CAS `NonceLedger` + `< 5 s` OpenID SSF/CAEP 1.0 fan-out | [`ig_gatehouse_pep.rs`](crates/irongraph-server/src/bin/ig_gatehouse_pep.rs) · [`pep.rs`](crates/irongraph-server/src/pep.rs) · [`mcp-pep.yaml`](deploy/envoy/mcp-pep.yaml) · [`gatehouse/lib.rs`](gatehouse/src/lib.rs) |
| **Swarm-Safe M3 Profile (`encapsulation_profile: "swarm-m3"`)** | Supports 100–300 dynamically spawned PARL / Gemini CLI / A2A workers over **Cilium eBPF 1.20+** (`cni.exclusive=false`, `socketLB.hostNamespaceOnly=true`, zero Cilium L7) + **Istio Ambient** (`STRICT` mTLS, Waypoint-attached source-SPIFFE `AuthorizationPolicy`), pre-registered role-scoped `AgentClass` SAs (`swarm-worker-ro/draft/verify`), zero-secret `irongraph-inference-proxy` (`> 64 KiB` streaming), `StrictUuid` artifact bus, Swarm-Aware Compaction Forcing, cardinality-normalized `Class` kills (`distinct_pods >= 3` & ratio), and `AsyncUsageRingBuffer` | [`render_k8s_swarm_m3.py`](deploy/encapsulation/render_k8s_swarm_m3.py) · [`gatehouse_ensemble_v4.cedar`](contracts/policies/gatehouse_ensemble_v4.cedar) · [`cognitive.rs`](crates/irongraph-server/src/hybrid/cognitive.rs) |

---

## 4. WORLDSIM Factory, OMS v1.0, SGLang OODA & Deterministic Cedar SOAR

> Deep dive: [docs/design/graph_IR_OODA_reasoning.md](docs/design/graph_IR_OODA_reasoning.md)

- **5-Tier WORLDSIM Dataset Factory & 3-Stage Tinker Fine-Tuning (`causal_factory/`):** Fits Tier-1 org topology/base rates, generates Tier-2 purple-team campaigns, Tier-3 **8-arm interventional counterfactuals** (including the `HVA_DATA_EXFIL` family teaching D2+D8 `EmitCaepSessionRevoked`), Tier-4 adversarial summarizer probes, and all 16 Tier-5 ingestion fault codes — gated by **9 automated QA gates (G1–G9)** before SFT (`LoRA rank=32`), RLVR/GRPO, and Summarizer training.
- **Gate 0 Contract Parity + OpenSSF Model Signing (OMS) v1.0 (`safetensors`-Only):** `irongraph-server gate0-check --oms-bundle ... --oms-pub-key-hex ...` verifies manifest `ExactMatch`, detached **ML-DSA-87 (FIPS 204)** OMS v1.0 signatures, bans `.bin`/`.pt`/`.pth`/`.pkl` artifacts (`--load-format safetensors` pinned in both SGLang launchers), requires immutable `@sha256:` OCI digests, and checks Tinker air-gapped `modelscan` quarantine.
- **Dual Isolated SGLang GPU Pools (`irongraph-t0`, `secgraph-inference-zero-egress`):**
  - **Pool 1 (`:30000`, `inkling-2-mini-secgraph`):** `xgrammar`-constrained JSON verdicts over strictly aliased snapshots (`N01..N99`/`G01..G99`/`E01..E99`/`V01..V32`), 4 bounded read-only Hybrid MCP tools, and anti-sponge tiered context caps (`<= 32k` routine / `262k` P1 Tier-0 & HVA).
  - **Pool 2 (`:30001`, `secgraph-summarizer`):** Zero tools, zero verdict authority, immutable `epistemic_trust: "UNTRUSTED_TEXT"` tagging so attacker text can never refute hard posture/graph contradictions.
- **Non-Probabilistic Assurance & Cedar SOAR:**
  - **V13/V14 Verifiers** + **Live SQLite `HierarchicalBayesianCalibrator`** (Regime 1 Bayesian shrinkage / Regime 2 PAVA Isotonic Wilson bounds) + **Post-Deployment Calibration-Decay Circuit Breaker** (rolling 14-day ECE/Brier/Wilson/JS divergence automatically demoting to `OBSERVE_ONLY_SHADOW`).
  - **Unified v3 Two-Person Adjudication** (`POST /v3/feedback/submit` → `POST /v3/feedback/confirm` requiring distinct transport-authenticated principal & role-group → `POST /v3/calibrator/refit`) + **Tier-Reserved Velocity Quotas** (`p1_tier0_hva_reserve_5m` vs. `standard_sandbox_budget_5m`) + **15-min per-principal CAEP cooldown**.
  - **Track A Cedar v4.1 (11 Actions + Rule 5b):** Reversible **`EmitCaepSessionRevoked`** on `trigger_d2 && trigger_d8 && hard_behavioral_posture_anomaly && target_standard_employee_session && !caep_cooldown_active_15m` at dedicated reversible floor (`>= 8500 bp`, CI `<= 1800 bp`) OR deterministic cryptographic `unattested && external` bypass; `ExecuteTier0Playbook` & `InvokeKillSwitchFleet` strictly restricted to `Tier0BreakGlassQuorum` (`>= 2` Tier-0 ICs).
  - **Swarm-Aware Frontier Ensemble Cedar (8 Invariants):** Formalized **Mode A** (self-hosted SGLang enclave) & **Mode B** (external inference proxy black-box behavioral) `DepthSimplex`, monotonic `DepthSimplexSessionRatchet`, cross-session `SharedMemoryTaintTracker`, uniform opaque `GATEHOUSE_POLICY_DENIED`, and scheduled `tests/live_redteam_canary.py`.
  - **SHA-256 Hash-Chained WORM Ledger (`GET /v3/ledger`) & 9 Native SOC/SOAR Connectors (`POST /v3/connectors/format`):** `splunk_soar`, `sentinel`, `xsoar`, `tines`, `torq`, `slack`, `pagerduty`, `jira`, `servicenow` with signed delivery receipts (**Delivery != Remediation**).

---

## 5. Production HTTP API Surfaces

### Control Plane (`irongraph-server hybrid listen`, `127.0.0.1:8081` behind NGINX mTLS)

| Route | Role | Purpose |
|---|---|---|
| `POST /v3/pages` | `ingest` | Single cryptographic admission gate (8 atomic invariants, hot-path incremental update) |
| `POST /v3/usage` | `ingest` | Reconcile signed `ig-receiver` / M1 HSM `Signed<Usage>` execution receipts |
| `POST /v3/explain` | `analyst` | Bitemporal lineage query (`revision`, `at`, `context`, governed costed cuts) |
| `POST /v3/preflight` | `analyst` | Read-only split CI/CD gate (`Tier0ControlPlane` strict; `HighValueAsset` posture + perimeter gated) |
| `POST /v3/gatehouse/delta` | `analyst` | Read-only decision-time `graph.delta.v1` step-up & dark-identity oracle (`signed_by_http: false`) |
| `GET /v3/cases` · `GET /v3/dark-identities` | `analyst` | Live D1–D8 cases, Discovery by Contradiction P1s & `CompletenessMetrics` |
| `POST /v3/dark-identities/transition` | `admin` | Durable 7-state dark-identity transition (SQLite `dark_transitions`) |
| `POST /v3/governance/trust-epoch` | `admin` | Live Class A (dual-admin) / Class B (automated SPIRE/MDM) `TRUST_EPOCH` update |
| `POST /v3/triage` · `GET /v3/ledger` | `admin` / `analyst` | SGLang OODA triage + live Bayesian calibrator + SHA-256 hash-chained WORM ledger |
| `POST /v3/feedback/{submit,confirm}` · `/v3/calibrator/refit` | `analyst` / `admin` | Transport-bound two-person adjudication & zero-downtime calibrator refit |
| `POST /v3/connectors/format` · `GET /v3/maturity` | `analyst` | 9 SOC/SOAR payload formatters & live APM L3–L5 maturity / Standing-Trust Half-Life |
| `GET /v3/live` · `/v3/ready` · `/v3/metrics` | `analyst` | Watermark readiness & Prometheus `irongraph_hybrid_*` gauges (`tre_bp`, `tre_hva_unprotected_bp`, `oracle_divergences`, `trust_epoch`) |

### Inline PEP & M1 Egress Broker (`ig_gatehouse_pep`, `127.0.0.1:9001` behind Envoy `:8443`)

| Route | Purpose |
|---|---|
| `POST /ext_authz` · `POST /authzen/v1/evaluation` | Fail-closed L1 + L2 (`*-planner`) + L3 (COAZ-MCP, lineage delta, inline egress DLP) + Swarm-Aware 8-Invariant Frontier Cedar + CAS `NonceLedger` |
| `POST /ext_authz/human-hva` *(alias: `/ext_authz/human-ai-env`)* | Track B `C3` `ES256` DPoP + `"ENFORCED"` VPC-SC perimeter verification for human access to prod & non-prod `HighValueAsset` sandboxes |
| `POST /oauth2/id-jag/exchange` · `POST /m1/egress` | Path B SaaS `ID-JAG` → `RFC 7523` exchange & Path D M1 HSM Egress Broker with `Signed<Usage>` receipts |
| `POST /ssf/caep/revoke` · `GET /health` | Dual-admin OpenID SSF/CAEP 1.0 `< 5 s` revocation fan-out & readiness probe |

---

## 6. Modular Enterprise Deployment Guides

Start with the master index **[docs/deploy.md](docs/deploy.md)** or jump straight to any component guide:

1. **[01. Identity Graph Control Plane](docs/01_identity_graph_control_plane.md)** — `setup.sh`, `build.sh`, `onboard.sh`, `igctl.py`, `trust.json` (`Tier0ControlPlane` + `HighValueAsset`), systemd, NGINX mTLS, `irongraph-t0`, `TRUST_EPOCH`, `preflight`, backup/restore.
2. **[02. Brownfield Collectors & OCSF Fabric](docs/02_brownfield_collectors_and_ocsf.md)** — All 8 `providers.py` adapters, format-agnostic KMS `irongraph.fingerprint.v2`, Vector OCSF normalizer, systemd timers vs. live WFQ scheduling, dark-identity transitions & migration dry-runs.
3. **[03. Kubernetes SPIRE CSI & Swarm-Safe M3](docs/03_spire_k8s_and_swarm_m3.md)** — SPIRE Server/Agent CSI DaemonSet, isolated `*-planner`/`*-executor` M3 deployments (`render_k8s_spire.py`), and 100–300 pod **Swarm-Safe M3** (`render_k8s_swarm_m3.py`) over Cilium eBPF 1.20+ & Istio Ambient.
4. **[04. On-Device TPM/SE Enrollment & Human HVA Perimeters](docs/04_tpm_device_enrollment_and_hva_perimeter.md)** — `audit-env`, Linux TPM 2.0 / macOS Apple Secure Enclave / Windows TPM CNG `ES256` + `RFC 9449` DPoP (`enroll_device_tpm.py`), `device_posture` ingestion, and human `HighValueAsset` VPC-SC enforcement.
5. **[05. Gatehouse v2 Inline PEP, Envoy & `ig-receiver`](docs/05_gatehouse_pep_envoy_and_receiver.md)** — `ig_gatehouse_pep` (`PepConfig` & all 7 endpoints), Envoy `mcp-pep.yaml`, distributed CAS `NonceLedger`, `AsyncUsageRingBuffer`, and `ig-receiver`.
6. **[06. SGLang OODA, WORLDSIM, Calibrator & SOAR](docs/06_sglang_ooda_worldsim_and_soar.md)** — WORLDSIM 5-tier factory + Tinker, OMS v1.0 Gate 0 (`safetensors`-only), dual SGLang GPU pools, v3 two-person adjudication & calibration-decay guard, WORM ledger, 9 SOAR connectors, `live_redteam_canary.py`, and 30-day `igctl.py qualify`.

---

## 7. Verification & Repository Map

```bash
# Full developer verification suite (formatting, strict Clippy, all 61 Rust tests, red-team canary, full ML-DSA-87 release rehearsal)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo test --locked --manifest-path gatehouse/Cargo.toml
python3 tests/live_redteam_canary.py
bash tests/verify_production.sh
```

| Area | Authoritative Locations |
|---|---|
| **Specifications & Architecture Guides** | [docs/design/Irongraph_v5_spec.md](docs/design/Irongraph_v5_spec.md) · [docs/design/identity_graph.md](docs/design/identity_graph.md) · [docs/design/brownfield.md](docs/design/brownfield.md) · [docs/design/auto_identity_federation.md](docs/design/auto_identity_federation.md) · [docs/design/graph_IR_OODA_reasoning.md](docs/design/graph_IR_OODA_reasoning.md) |
| **Modular Deployment Runbooks** | [docs/deploy.md](docs/deploy.md) · [docs/](docs/) · [deploy/production/](deploy/production/) · [deploy/encapsulation/](deploy/encapsulation/) · [deploy/envoy/](deploy/envoy/) · [deploy/k8s/](deploy/k8s/) · [deploy/sglang/](deploy/sglang/) |
| **Contracts, ESR v3 & Cedar Bundles** | [contracts/manifest.yaml](contracts/manifest.yaml) · [contracts/tier1/esr_semantic.v3.yaml](contracts/tier1/esr_semantic.v3.yaml) · [contracts/policies/track_a_v4.1.cedar](contracts/policies/track_a_v4.1.cedar) · [contracts/policies/gatehouse_ensemble_v4.cedar](contracts/policies/gatehouse_ensemble_v4.cedar) |
| **Core Rust Crates & Gatehouse** | [crates/irongraph-lineage/](crates/irongraph-lineage/) · [crates/irongraph-esr/](crates/irongraph-esr/) · [crates/irongraph-graph/](crates/irongraph-graph/) · [crates/irongraph-detectors/](crates/irongraph-detectors/) · [crates/irongraph-calibrator/](crates/irongraph-calibrator/) · [crates/irongraph-cedar/](crates/irongraph-cedar/) · [crates/irongraph-mcp/](crates/irongraph-mcp/) · [crates/irongraph-sglang/](crates/irongraph-sglang/) · [crates/irongraph-server/](crates/irongraph-server/) · [gatehouse/](gatehouse/) |
| **WORLDSIM Factory & Verification Suites** | [causal_factory/](causal_factory/) · [tests/verify_production.sh](tests/verify_production.sh) · [tests/live_redteam_canary.py](tests/live_redteam_canary.py) · [crates/irongraph-server/tests/v4_revisions.rs](crates/irongraph-server/tests/v4_revisions.rs) |
