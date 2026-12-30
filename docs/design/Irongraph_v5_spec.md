# IronGraph v5 Technical Specification: Unified Cryptographic Identity Attack Graph, Brownfield Discovery, 3-Layer LPE Agent Federation & Graph-Conditioned OODA Reasoning

> **Normative Engineering Specification — IronGraph v5**
>
> **Status:** Production Architecture Baseline (Supersedes [IronGraph_v4_spec.md](IronGraph_v4_spec.md))
>
> **Scope:** Unifies continuous brownfield identity discovery, a mathematically verifiable bitemporal two-stage identity attack graph, non-probabilistic 3-layer Local Privilege Escalation (LPE) agent encapsulation with automated container/hardware federation, standing-trust eradication, and WORLDSIM-tuned graph-conditioned Incident Response (IR) OODA reasoning into a single cryptographically anchored control plane (`irongraph-t0`).

---

## Table of Contents

1. [Executive Summary, Architectural Delta (`v4 → v5`) & Standards Baseline](#1-executive-summary-architectural-delta-v4--v5--standards-baseline)
2. [Pillar I — Integrity-Bound Data Plane, ESR v3 & Dual-Admin `TRUST_EPOCH` Governance](#2-pillar-i--integrity-bound-data-plane-esr-v3--dual-admin-trust_epoch-governance)
3. [Pillar II — Two-Stage Incremental Graph Engine, Costed Cuts, Detectors (D1–D8) & Pre-Merge Gating](#3-pillar-ii--two-stage-incremental-graph-engine-costed-cuts-detectors-d1d8--pre-merge-gating)
4. [Pillar III — Brownfield Discovery Plane: Contradiction, ZK Boundary, 7 Adapters & Live WFQ Scheduler](#4-pillar-iii--brownfield-discovery-plane-contradiction-zk-boundary-7-adapters--live-wfq-scheduler)
5. [Pillar IV — Standing-Trust Eradication & 7-State ZK-Safe Migration Controller](#5-pillar-iv--standing-trust-eradication--7-state-zk-safe-migration-controller)
6. [Pillar V — 3-Layer LPE Agent Encapsulation, Automated Federation & `ig-gatehouse-pep`](#6-pillar-v--3-layer-lpe-agent-encapsulation-automated-federation--ig-gatehouse-pep)
7. [Pillar VI — Graph-Conditioned IR OODA Reasoning, WORLDSIM Factory, External Calibrator & Cedar SOAR](#7-pillar-vi--graph-conditioned-ir-ooda-reasoning-worldsim-factory-external-calibrator--cedar-soar)
8. [Authoritative HTTP API Surface, SQLite Persistence Schema & Prometheus Telemetry](#8-authoritative-http-api-surface-sqlite-persistence-schema--prometheus-telemetry)
9. [Security Compartment Isolation, Key Separation & Enterprise Deployment Topology](#9-security-compartment-isolation-key-separation--enterprise-deployment-topology)
10. [Engineering Performance Budgets, APM L3–L5 Exit Criteria & 30-Day Qualification](#10-engineering-performance-budgets-apm-l3l5-exit-criteria--30-day-qualification)
11. [Normative Verification Matrix & Repository Reference Map](#11-normative-verification-matrix--repository-reference-map)

---

## 1. Executive Summary, Architectural Delta (`v4 → v5`) & Standards Baseline

### 1.1 Architectural Thesis

In modern enterprise breach campaigns, the exact same cloud, SaaS, or Model Context Protocol (MCP) API call is benign automation on one identity and a catastrophic Tier-0 compromise on another. Traditional security stacks split this problem across five disconnected silos — weekly batch Attack Path Management (APM) scanners, inventory-first CMDB/NHI tools, agent runtimes carrying ambient static keys, opaque LLM SOC copilots trusting self-reported confidence scores, and static SOAR playbooks lacking cryptographic read-back.

**IronGraph v5** collapses all five silos into **one cryptographically anchored control plane** built around five non-negotiable architectural invariants:

1. **Zero HTTP Graph Mutations & Single Cryptographic Admission**: Every identity, permission, secret placement, and device posture assertion enters exclusively as an Ed25519-signed producer page (`POST /v3/pages`) into a single append-only bitemporal SQLite lineage journal.
2. **Mathematical Graph Soundness & Continuous Oracle Parity**: Conjunctive IAM prerequisites are resolved per-principal in **Stage A** before pure OR-graph incremental reverse 0–1 shortest-path reachability executes in **Stage B** on the live hot path, continuously verified against a full-rebuild oracle with zero tolerated divergence.
3. **Brownfield Discovery by Contradiction under a Zero-Knowledge Boundary**: Uninventoried identities observed in authoritative logs become first-class `DarkIdentityCase`s (`Role::Unclassified`) scored for Tier-0 reach immediately at `OBSERVED`, while raw secret values never cross the customer edge boundary (Tenant KMS `HMAC_SHA_256` fingerprints only).
4. **Non-Probabilistic 3-Layer LPE Agent Encapsulation**: Containers (`SPIRE SVID`, `C2`/`M3`) and on-device OS hosts (`MDM + TPM 2.0 / Apple Secure Enclave ES256 + RFC 9449 DPoP`, `C3`/`M3`) hold **zero ambient secrets**, enforce `CaMeL` signed data provenance, and route every tool/SaaS call through Envoy and the standalone **`ig-gatehouse-pep`** daemon backed by a distributed linearizable CAS nonce ledger and 8-invariant Frontier Cedar.
5. **Graph-Conditioned Reasoning Separated from Deterministic Authority**: A WORLDSIM-trained, self-hosted SGLang reasoning pool (`inkling-2-mini-secgraph`) operates strictly over positionally aliased graph snapshots and 4 bounded read-only MCP tools; every verdict is gated externally by V13/V14 citation verifiers, a live SQLite-persisted Hierarchical Bayesian / Isotonic Calibrator, durable 5-minute action velocity ceilings, and official Cedar v4.1 policies before writing to a SHA-256 hash-chained WORM ledger.

### 1.2 Unified v5 System Architecture

```mermaid
flowchart TB
    subgraph Discovery["1. Brownfield Discovery Plane (Customer Edge / ZK Boundary)"]
        Adapters["7 Shipped Collectors (providers.py)\naws_iam, aws_org_iam, idp_oauth, github_cicd,\nvault_audit, agent_export, device_posture\n+ Tenant KMS HMAC Fingerprinter"]
        WFQ["Live WFQ Frontier Scheduler\n(Journal::wfq_poll_interval_s\ninside hybrid listen)"]
        WFQ -.->|"Steered Poll Budget"| Adapters
    end

    subgraph DataPlane["2. Integrity-Bound Data Plane (irongraph-t0)"]
        Gate["Single Fuzzed Admission Gate\nPOST /v3/pages (8 Atomic Invariants)\n+ Dual-Admin POST /v3/governance/trust-epoch"]
        Journal[("Signed Bitemporal SQLite Lineage Journal\npages | trust_epochs | dark_transitions |\ntriage_ledger | v3_feedback | v3_calibrator_state |\nv3_action_velocity | usage_receipts")]
        Dark["Discovery by Contradiction\n7-State Durable Dark Lifecycle\nPOST /v3/dark-identities/transition"]
        Gate --> Journal
        Journal --> Dark
    end

    subgraph GraphEngine["3. Two-Stage Incremental Graph Engine"]
        StageA["Stage A: Intra-Principal Conjunctive Materializer\n(Allow ∩ ¬Deny ∩ Boundary ∩ SCP)"]
        StageB["Stage B: Hot-Path IncrementalGraphEngine\n(Per-Sink Reverse 0-1 SSSP Forest,\n<=250ms Micro-Batches, Interval --at Index)"]
        Oracle["Restart + 25-Batch Full-Rebuild Oracle\n(Divergence -> P0 ORACLE_DIVERGENCE Freeze)"]
        Cuts["Governed-Only Costed Dinic Cuts\n(Edge / Node / Zero-Disruption)\n+ Iterative Choke Points + D1-D8 + Preflight"]
        Journal --> StageA --> StageB --> Cuts
        StageB <--> Oracle
        StageB --> WFQ
    end

    subgraph AgentPlane["4. 3-Layer LPE Federation & Enforcement (ig-gatehouse-pep)"]
        L1["Layer 1 Identity-Only Hosts (Zero Secrets)\nTrack A: K8s SPIRE SVID (C2/M3)\nTrack B: MDM + TPM/SE ES256 + DPoP (C3/M3)"]
        L2["Layer 2 CaMeL SignedProvenance\n+ Deterministic Declassifiers"]
        PEP["Envoy HTTP ext_authz -> ig-gatehouse-pep\n/ext_authz | /authzen/v1/evaluation |\n/oauth2/id-jag/exchange | /m1/egress | /ssf/caep/revoke\n+ Distributed Linearizable CAS NonceLedger\n+ 8-Invariant Frontier Cedar PDP"]
        L1 --> L2 --> PEP
        StageB <-->|"POST /v3/gatehouse/delta (Read-Only)\nPOST /v3/usage (Signed Receipts)"| PEP
    end

    subgraph ReasoningPlane["5. Graph-Conditioned OODA Reasoning & Cedar SOAR"]
        Alias["Positional Aliasing (N/G/E/V)\n+ Quarantined Summarizer (SGLang :30001)"]
        Verdict["Privileged Verdict Pool (SGLang :30000)\ninkling-2-mini-secgraph (WORLDSIM + Tinker,\nGate 0 ExactMatch) + 4 Read-Only Hybrid MCP Tools"]
        Assure["V13/V14 Verifiers + Live SQLite Bayesian/Isotonic Calibrator\n+ Unified v3 Two-Person Feedback + Durable 5m Velocity\n+ Official Cedar v4.1 PDP (11 Actions) + 4 Symbolic Theorems"]
        SOAR["Hash-Chained WORM Ledger (GET /v3/ledger)\n+ 9 Native SOC/SOAR Connectors (Signed Receipts)\n+ 7-State ZK-Safe Migration Controller"]
        Cuts --> Alias --> Verdict --> Assure --> SOAR
    end

    Adapters -->|"Ed25519 Signed Page\n+ ApiTranscript"| Gate
```

### 1.3 Normative Delta: What IronGraph v5 Closes Over v4

IronGraph v5 promotes every critical Fortune-500 architectural remediation from roadmap items into verified, compiled production behavior:

| Domain | IronGraph v4 Baseline | IronGraph v5 Normative Upgrade |
|---|---|---|
| **Graph Hot Path & Oracle** | Incremental engine existed as a library alongside full-replay projection | `IncrementalGraphEngine::apply_micro_batch` wired directly into `Journal::import` hot path; restart + every-25-batch `verify_against_full_rebuild()` oracle emitting `ORACLE_DIVERGENCE` (`irongraph_hybrid_incremental_revision`, `irongraph_hybrid_oracle_divergences`) |
| **Inventory & Tier-0 Governance** | Static `trust.json` required offline edits/journal replay | Dynamic dual-admin Ed25519-signed **`TRUST_EPOCH`** (`POST /v3/governance/trust-epoch`, SQLite `trust_epochs`, zero offline replay, zero downtime, `irongraph_hybrid_trust_epoch`) |
| **On-Device Hardware Silicon** | `Ed25519` software/device proofs only | Native hardware **ECDSA P-256 (`ES256`)** default across Linux TPM 2.0, Apple Secure Enclave, and Windows TPM CNG (`HardwarePublicKey::Es256P256`, `SignedDpopProof::sign_es256`, `enroll_device_tpm.py --key-alg ES256`) with `EdDSA` retained |
| **Distributed Anti-Replay** | Single-process SQLite/in-memory nonce store | Pluggable **Linearizable CAS `NonceLedger`** (`LinearizableCasStore`, `ExternalCasNonceLedger<S>`, `SharedAtomicCasStore`) supporting multi-replica etcd/Redis/FoundationDB `put_if_absent` |
| **Inline Agent PEP Binary** | Gatehouse v2 verifier existed as a Rust library only | Standalone executable **`ig-gatehouse-pep`** HTTP network daemon wired to Envoy HTTP `ext_authz` serving `/ext_authz`, `/authzen/v1/evaluation`, `/oauth2/id-jag/exchange`, `/m1/egress`, `/ssf/caep/revoke`, `/health` |
| **Brownfield Operations** | In-memory dark transitions; 3 base adapters; static poll timers; account-scoped `v1` HMAC | Durable SQLite dark transitions (`POST /v3/dark-identities/transition`), **7 shipped collector adapters** + IdP/Org-anchored unmonitored sandbox discovery (`reconcile_idp_org_sandboxes` → `DARK_SANDBOX_UNMONITORED`), cross-account **`irongraph.fingerprint.v2`** (omitting destination account/version), and live closed-loop WFQ scheduling inside `hybrid listen` |
| **Protected Sinks & Human AI Access** | Infrastructure `Tier-0` sinks only; Track B `C3` scoped to AI agents | Expanded sink taxonomy adding **`AI_IP_CROWN_JEWEL`** (`Node::ai_ip_crown_jewel`, elevating `DATA_ACCESS` edges into Stage B reachability regardless of `prod` vs. `test_sandbox`), plus **Track B `C3` `ES256` + Cloud VPC-SC Perimeter** enforcement for human access to non-prod AI sandboxes (`verify_human_ai_env_access`, `POST /ext_authz/human-ai-env`) |
| **OODA Calibration, D8 & Velocity** | Heuristic/offline calibration; volumetric-only baselines; CAEP revocation on `D1`/`D6A`/`D7` only | Live SQLite-persisted **`HierarchicalBayesianCalibrator`**, unified v3 two-person feedback, durable 5-min velocity (`v3_action_velocity`), **D8 data-plane object-access & posture baselines** (`storage.objects.get`, `git-upload-pack`, `artifactregistry.download`, `non_corporate_asn`, `unattested_device`, `impossible_travel`), and **Cedar v4.1 Rule 5b** permitting `< 5 s` reversible `EmitCaepSessionRevoked` on `trigger_d2 && trigger_d8` |

### 1.4 Standards & Cryptographic Baseline

- **Telemetry & Semantic Representation**: OCSF `v1.9.0` / `v1.10.0` (pinned via [contracts/manifest.yaml](../contracts/manifest.yaml)), ESR v3 (`57` typed edge kinds across `17` classes in [contracts/tier1/esr_semantic.v3.yaml](../contracts/tier1/esr_semantic.v3.yaml), including `KnowledgeStore`, `AgentMemory`, `WRITES_MEMORY`, and `RETRIEVES_CONTEXT`), Google SAIF 2.0 & OpenSSF Model Signing (OMS) v1.0 (`safetensors`-only).
- **Normative v5.1 Delta Reference**: See [revisions.md](../revisions.md) for the full v5.1 SAIF 2.0, generalized `SinkTier::HighValueAsset` stratification, format-agnostic `irongraph.fingerprint.v2`, isolated `*-planner` enclave, async single-flight WAL oracle, Swarm-Safe M3 profile (`render_k8s_swarm_m3.py`), and calibration-decay circuit breaker specification — all implemented and verified across the workspace.
- **Cryptographic Primitives**: Ed25519 (producer page signatures, dual-admin `TRUST_EPOCH`, `SignedProvenance`, `SignedTxnToken`, `ID-JAG`, `Signed<Usage>`, `SignedCognitiveTelemetry`, WORM checkpoints), **ECDSA P-256 (`ES256`)** (native TPM 2.0 & Apple Secure Enclave hardware DPoP & device attestation), SHA-256 (canonical arg digests, WORM hash chain, transcript digests), Tenant AWS KMS `HMAC_SHA_256` (`irongraph.fingerprint.v1`).
- **Identity, Federation & Authorization Standards**: SPIFFE/SPIRE X.509-SVID & JWT-SVID, RFC 9449 (OAuth 2.0 DPoP), RFC 8693 (OAuth 2.0 Token Exchange), RFC 7523 (JWT Bearer Grant), RFC 8707 (Resource Indicators), IETF Transaction Tokens `draft-11`, IETF ID-JAG `draft-06`, IETF WIMSE Architecture `draft-08`, MCP Authorization `2026-07-28`, OpenID AuthZEN 1.0 Final + COAZ-MCP, OpenID SSF/CAEP 1.0 Final, Cedar Policy Language (`cedar-policy` v4.1 + Frontier Ensemble).

---

## 2. Pillar I — Integrity-Bound Data Plane, ESR v3 & Dual-Admin `TRUST_EPOCH` Governance

### 2.1 Physical Removal of HTTP Graph Mutations

All legacy HTTP graph mutation routes (`/v1/graph/node`, `/v1/graph/edge`, `/v1/graph/edge/delete`) are **physically absent** from the compiled server binary. No transport credential, analyst session, or LLM agent can mutate graph vertices or edges over HTTP. Every state transition enters exclusively through one audited, fuzzed admission gate (`POST /v3/pages` → `Journal::import` in [crates/irongraph-server/src/hybrid.rs](../crates/irongraph-server/src/hybrid.rs#L510)) or dual-admin governance (`POST /v3/governance/trust-epoch`).

### 2.2 Eight Atomic Admission Invariants

Every `POST /v3/pages` call executes inside a single SQLite `IMMEDIATE` transaction enforcing eight invariants:

1. **Ed25519 Signature & Domain Separation**: Verifies the producer's pinned Ed25519 public key over canonical domain-separated bytes `["irongraph.page.v1", page]` (`Trust::verify_for_registry`). HTTP bearer/mTLS credentials authenticate transport only — **never** producer identity.
2. **Strict `(producer, scope, kinds)` Binding (`COLLECTOR_KIND_MISMATCH`)**: Every producer key registered in `trust.json` is bound to an immutable `(scope, allowed_kinds)` tuple. A compromised IdP collector attempting to sign an AWS `CAN_ASSUME_ROLE` assertion is immediately rejected with `COLLECTOR_KIND_MISMATCH` without degrading unrelated estate coverage.
3. **Monotonic Sequence & Idempotent Replay**: Enforces strict per-producer sequence continuity (`prev_seq + 1 == sequence`). Re-delivering identical canonical bytes for an already-committed `(producer, sequence)` is idempotent; conflicting bytes or missing sequence numbers open scoped `CONFLICTING_DELIVERY` / `STREAM_GAP` D4 cases.
4. **Transcript-Measured Replacement Checkpoints**: Coverage checkpoints MUST satisfy `through <= observed_at` and carry API-transcript-measured booleans (`permissions_ok`, `all_pages`, `reconciled`) plus `canary_at` and `transcript_digest` (`irongraph.transcript.v1`). Missing, truncated, or stale checkpoints open scoped coverage faults.
5. **Versioned Producer-Scoped Withdrawals & `WITNESS_CONTRADICTION`**:
   - A `Decision::Delete` tombstone withdraws **only** prior assertions previously emitted by that exact `(producer, scope)` at a strictly lower `source_revision`. No collector can forge withdrawal of another collector's witness.
   - Conflicting active assertions across independent producers emit a **`WITNESS_CONTRADICTION`** (`possible`/uncertain edge state) rather than silently clobbering truth.
   - Re-observing a fact at a strictly higher `source_revision` cleanly restores support.
6. **Scoped Fault Isolation & Automatic Recovery**: Integrity faults are keyed strictly to `(producer, kind, subject_scope)`. They degrade exposure certainty only for nodes reachable by that producer's subgraph and clear automatically upon admission of the producer's next clean, reconciled checkpoint.
7. **Static Producer-Family Dependency Matrix (`Family::dependent_families()`)**:
   - `Scm` / `Cicd` depend on `{CloudIam, Idp}` (independent of `Saas`).
   - `AiPlatform` / `Endpoint` depend on `{Idp, CloudIam, Vault}`.
   - `CloudIam` depends on `{Idp}`; `Vault` depends on `{CloudIam, Idp}`.
   - Guarantees fail-closed coverage across upstream trust dependencies while preventing unrelated outages (e.g., stale Snowflake collector) from stalling GitHub IAM `preflight`.
8. **Dynamic Dual-Admin Signed `TRUST_EPOCH` Governance (`POST /v3/governance/trust-epoch`)**:
   - Implemented in [crates/irongraph-server/src/hybrid/governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs), live enterprise inventory promotions (newly enrolled containers/devices, governed dark identities, Tier-0 asset updates, producer registrations) are submitted as monotonically sequenced `SignedTrustEpoch` deltas signed by **two distinct Ed25519 keys** from `trust.json → review.approvers` (`SignedTrustEpoch::sign_dual` / `verify`).
   - Epochs commit atomically into SQLite `trust_epochs`, hot-patch the live in-memory `Trust` state and `IncrementalGraphEngine` with **zero offline journal replay and zero downtime**, replay deterministically on server restart, and export the active epoch via `irongraph_hybrid_trust_epoch`.

### 2.3 ESR v3 Semantic Registry, Bitemporal Validity & Uncertainty Bounds

Every graph edge conforms to the compiled **Enterprise Security Representation (ESR v3)** ([contracts/tier1/esr_semantic.v3.yaml](../contracts/tier1/esr_semantic.v3.yaml), [crates/irongraph-esr/src/lib.rs](../crates/irongraph-esr/src/lib.rs)):

- **55 Strongly-Typed Edge Kinds across 17 Classes**: Enforces strict `(from_role, to_role, predicate)` typing (e.g., `CAN_ASSUME_ROLE` requires `joint_policy_allows`; `AUTHENTICATES_AS` requires `active_binding`; `INVOKES_MCP_TOOL` pins exact tool `manifest` SHA-256; `CAN_MINT_AS` carries measured renewal rate).
- **Entity Taxonomy (`Role`)**: `Human`, `Group`, `Role`, `Workload`, `OAuthApp`, `Grant`, `Workflow`, `SecretStore`, `SecretArtifact`, `Runtime`, `Agent`, `AgentClass`, `Tool`, `Resource`, `UntrustedContentSource`, `Host`, `Issuer`, and **`Unclassified`** (synthesized instantaneously for Brownfield Dark Identities).
- **Bitemporal Coordinates (`revision`, `[valid_from, valid_until)`)**: Every fact tracks both transaction time (monotonic journal `revision`) and valid time (`valid_from`..`valid_until`). Historical `explain --revision R --at T` reconstructs exact attack paths as known at `R` and valid at `T` — **a later IAM grant never retroactively excuses earlier unauthorized access**.
- **Sound Uncertainty Intervals (`confirmed` vs. `possible`)**: Edges carrying `GuardVerdict::Unevaluable`, `WITNESS_CONTRADICTION`, or `ConnectorAssurance::Advisory` coverage populate the `possible` edge set rather than being silently discarded or promoted to `confirmed`. Exposure metrics report mathematically sound `[lower_bp, upper_bp]` intervals — and explicit `null` with a fault reason whenever coverage is broken (never a misleading `0.0`).

---

## 3. Pillar II — Two-Stage Incremental Graph Engine, Costed Cuts, Detectors (D1–D8) & Pre-Merge Gating

Implemented in [crates/irongraph-graph/src/incremental.rs](../crates/irongraph-graph/src/incremental.rs), [crates/irongraph-graph/src/hybrid.rs](../crates/irongraph-graph/src/hybrid.rs), and wired directly into the live `Journal` hot path in [crates/irongraph-server/src/hybrid.rs](../crates/irongraph-server/src/hybrid.rs), IronGraph v5 separates **conjunctive intra-principal policy evaluation** from **disjunctive cross-principal reachability**.

### 3.1 Stage A — Intra-Principal Effective Policy & Conjunctive Materializer

Evaluating multi-permission escalations (such as AWS `iam:PassRole` **AND** `lambda:CreateFunction`) directly on an OR-graph produces unsound false positives whenever two separate principals hold one permission each in disjoint sessions.

`IntraPrincipalConjunctiveMaterializer` resolves effective policy strictly within a **single principal / single session** before Stage B runs:

$$\text{EffectiveAllow}(P, p) \iff p \in \text{Allow}(P) \land p \notin \text{ExplicitDeny}(P) \land p \in \text{PermBoundary}(P) \land p \in \text{SCP}(P)$$

- Every satisfied `ConjunctiveRule` materializes into a single sound OR-graph edge (`stage_a:<principal>:<rule_id>`).
- Any prerequisite gated by an unevaluable IAM/CA condition (`unevaluable_conditions`) stamps the materialized edge with `GuardVerdict::Unevaluable` (`possible`, never `confirmed`).

### 3.2 Stage B — Hot-Path Incremental Reverse 0–1 SSSP Forest & Verification Oracle

On the Stage A materialized OR-graph, `IncrementalGraphEngine` maintains one **reverse 0–1 shortest-path forest per Tier-0 sink**:

- **Parent-Pointer Witnesses**: Stores shortest paths strictly as reverse parent pointers (`parent[sink][node] -> edge_id`), eliminating the $O(V \cdot T \cdot L)$ memory blowup of materialized path arrays.
- **0–1 Edge Weights**: Structural containment / group-membership edges carry `hop_cost = 0`; trust-boundary crossings and privilege escalations carry `hop_cost = 1`, solved in linear time via 0–1 deque BFS.
- **Protected Sink Taxonomy (`TIER0_INFRA` + `AI_IP_CROWN_JEWEL`)**: Stage B treats both infrastructure Tier-0 control planes (`Node::tier0`) and **`AI_IP_CROWN_JEWEL`** assets (`Node::ai_ip_crown_jewel` — model codebases, weights, training/eval buckets, inference checkpoints) as protected sinks regardless of whether `environment` is `prod`, `staging`, or a standalone `test_sandbox`. `DATA_ACCESS` edges (`CAN_ACCESS_RESOURCE`) targeting an `AI_IP_CROWN_JEWEL` sink carry `hop_cost = 1` in Stage B so read access to model IP is first-class in `witnesses`, `TRE`, cuts, and D2+D8 policies.
- **Hot-Path Micro-Batched Repair (`Journal::import`)**:
  - Every admitted page updates the resident `IncrementalGraphEngine` via `apply_micro_batch` (committing bursts in `<= 250 ms` micro-batches with revision ranges), avoiding $O(E)$ full-journal scans on every ingest.
  - **Insert**: Relaxes distances locally starting strictly from the inserted edge's head.
  - **Withdrawal**: Invalidates only the downstream subtree hanging off the withdrawn edge in each affected sink forest and repairs those vertices locally from surviving out-edges.
  - **Interval-Indexed `--at` Queries**: Supports sub-200 ms bitemporal `explain` lookups at any historical `(revision, at)`.
- **Restart & Periodic (25-Batch) Full-Rebuild Verification Oracle**:
  - Executes `IncrementalGraphEngine::verify_against_full_rebuild()` on **every server startup** and automatically every **25 committed micro-batches**, comparing incremental reachability fact-by-fact against a clean full rebuild from the signed SQLite journal.
  - Any non-zero divergence triggers a **P0 `ORACLE_DIVERGENCE` fault** (`ready = false`, freezing all autonomous actions), increments `irongraph_hybrid_oracle_divergences`, reverts state cleanly to the rebuild, and reports parity live via `irongraph_hybrid_incremental_revision`.

### 3.3 Exposure Metrics (`TRE` / `TRE-A`) & Governed-Only Costed Minimum Cuts

#### Exposure Metrics (`Assessment`)
- **`TRE` (Tier-0 Reachability Exposure)**: Basis-point fraction (`[lower_bp, upper_bp]`) of eligible principals able to reach any Tier-0 sink.
- **`TRE-A` (Agentic / Untrusted-Origin Tier-0 Reachability Exposure)**: Quantifies untrusted content origins (`UntrustedContentSource → Runtime → Tool → Downstream → Tier-0`), tracking `reachable_unmediated` (`M0`/`M1` — MUST be **`0`** for APM L4) separately from `reachable_mediated` (`M2`/`M3`).
- **Protected Dependency Separation**: Explicitly separates attacker reachability from operational Tier-0 availability dependencies (`standing.protected_dependencies`).

#### Anti-Gaming Governed-Only Costed Cuts (Dinic Max-Flow / Min-Cut)

To prevent both production outages (cutting a heavily used `Role → KMS` edge instead of unused `User → Role` grants) and adversarial traffic inflation (replaying dark traffic over a backdoor edge to inflate its cut cost), edge capacity is defined strictly as:

$$\text{Capacity}(e) = \text{RegistryBaseEffort}(\text{kind}(e)) + \text{OperationalImpact}\bigl(\text{ObservedLegitConsumers}_{\text{ATTRIBUTED}\land\text{GOVERNED}}(e)\bigr)$$

- **Zero Producer Cost Injection**: Base effort is immutable in the signed ESR registry.
- **Anti-Gaming Traffic Filter**: `IncrementalEdge::record_consumer_traffic(count, attributed_and_governed)` increments operational weight **only** when the consumer is both `ATTRIBUTED` and `GOVERNED`; dark/ungoverned traffic adds **`0`**.
- **Three Actionable Cuts Computed**: (1) **Cheapest Edge Cut**, (2) **Cheapest Node Cut** (choke-point group/role removal), and (3) **Zero-Legitimate-Disruption Cut** (restricted strictly to edges with `observed_legit_consumers == 0`).
- **Iterative Choke Points**: Ranks intermediate nodes by marginal `TRE` reduction per unit cost, recomputing dynamically after every accepted remediation.

### 3.4 Continuous Detectors (D1–D8) & Pre-Merge Speculative Gating (`POST /v3/preflight`)

All eight continuous detectors run directly on the signed projection ([crates/irongraph-detectors/src/hybrid.rs](../crates/irongraph-detectors/src/hybrid.rs)):

| Detector | Trigger Condition | Graph & Evidence Output |
|---|---|---|
| **D1** | New transitive path (any hop depth, including 6+ hops) to Tier-0; Clean Source violation (`D1_NEW_PAIR`, `D1_DATA_IMPACT`) | Shortest witness, `TRE` delta, governed cut proposal |
| **D2** | Live OCSF `3002`/`6003` traversal stepping along an active path with typed-lineage shared-hub fanout correlation | Multi-hop correlated Situation + OCSF UIDs |
| **D3** | Delegated identity change — evaluated strictly on the **exposed beneficiary principal** (never conflated with the admin actor) | Beneficiary reachability + verified remediation cut |
| **D4** | Collector lag, `STREAM_GAP`, `CONFLICTING_DELIVERY`, `COLLECTOR_KIND_MISMATCH`, `WITNESS_CONTRADICTION`, `ADVISORY` downgrade, `ORACLE_DIVERGENCE` | Scoped integrity fault + freshness deadline |
| **D5** | Scheduled `TRE` / `TRE-A` / minimum-cut / standing-trust exposure drift snapshots | Drift case + choke-point shift |
| **D6** | Static `C0/C0b` keys reaching Tier-0; `D6A` unregistered consumer drift; `COPIED_OUT` secret sprawl across CI/repos/endpoints | Cedar v4.1 shadow verdict + `placements` (`VAULTED_ONLY` vs `COPIED_OUT`) |
| **D7** | Untrusted origin (`U → Runtime → Tool → S → T`) reaching Tier-0 via unmediated (`M0`/`M1`) or over-scoped service `S` | `TRE-A` origin count + `RequestLink` correlation |
| **D8** | Graph-weighted behavioral & **data-plane object-access baselines** (`IdentityBehaviorBaseline`: `storage.objects.get`, `git-upload-pack`, `artifactregistry.download`, `s3:GetObject`, `gcs.objects.get`, plus `unattested_device`, `non_corporate_asn`, `impossible_travel`) + temporal CEP | Priority-weighted Situation with `hard_posture_anomaly` feeding Cedar v4.1 Rule 5b & SGLang OODA |

**Pre-Merge CI/CD Speculative Gating (`POST /v3/preflight` in [admission.rs](../crates/irongraph-server/src/hybrid/admission.rs#L50-L168))**:
- Forks the live projection in memory at pinned `revision` (strictly read-only, `applied: false`), applies candidate Terraform/Pulumi/Crossplane/GitHub IAM diffs, and evaluates `before` vs. `after`.
- Scopes baseline fault blocking strictly to `baseline.faults_intersecting(trust, affected_nodes, affected_producers)`.
- Rejects (`admissible: false`) any PR that introduces a new Tier-0 principal–sink pair, expands sensitive data access, or **reduces minimum-cut cost** protecting an already-reachable principal.

---

## 4. Pillar III — Brownfield Discovery Plane: Contradiction, ZK Boundary, 7 Adapters & Live WFQ Scheduler

IronGraph v5 never trusts static CMDBs as ground truth. Every authoritative audit log is treated as an independent witness against curated inventory inside an **8-stage closed-loop discovery plane** steered by Tier-0 graph proximity.

### 4.1 Discovery by Contradiction & 7-State Durable Dark Identity Lifecycle

Implemented in [crates/irongraph-lineage/src/dark.rs](../crates/irongraph-lineage/src/dark.rs) and persisted durably via [crates/irongraph-server/src/hybrid/governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs):

```mermaid
stateDiagram-v2
    [*] --> OBSERVED: Authoritative log/API witness absent from inventory\n(Synthetic Role::Unclassified; ZERO global coverage fault)
    OBSERVED --> CORRELATED: Joined to provider object\n(AccessKeyId, OAuth client, SPIFFE ID, DPoP jkt, ZK MAC)
    CORRELATED --> ATTRIBUTED: Creator / deployer / sponsor resolved\n(confidence_bp >= 8000; below threshold -> needs_attestation)
    ATTRIBUTED --> CLASSIFIED: C0-C3 & M0-M3 derived strictly from provider facts\n(OperatorOverride stored separately with expiry)
    CLASSIFIED --> GOVERNED: Owner attested, review interval & migration target set\n(Promoted live via dual-admin POST /v3/governance/trust-epoch)
    GOVERNED --> RETIRED: Independent provider read-back proves DISABLED / DELETED
    GOVERNED --> ACCEPTED: Signed risk exception (<= 30 days, 2 distinct approvers)
    ACCEPTED --> CLASSIFIED: Exception expired or graph delta

    note right of OBSERVED
        IMMEDIATE P1 CASE (DARK_IDENTITY_TIER0_REACH)
        the instant Stage B confirms Tier-0 reach.
        Never waits for attribution or owner lookup.
    end note
```

**Normative Dark Identity Rules**:
1. **Immediate P1 at `OBSERVED`**: During `Journal::import`, any dark identity whose synthetic `Role::Unclassified` node appears in `graph.witnesses` immediately emits `DARK_IDENTITY_TIER0_REACH` (`priority: "P1"`, `incident: true`), and `POST /v3/gatehouse/delta` flags `dark_identities_involved` + `protected_step_up_required: true` / `required_mediation: "M3"`.
2. **Confidence-Gated Attribution**: `DarkIdentityCase::attribute` advances to `ATTRIBUTED` only when `confidence_bp >= min_confidence_bp` (default `8000` bp); lower confidence leaves `creator_or_sponsor = None` and sets `needs_attestation = true`.
3. **Durable Lifecycle Transitions & Live Promotion**: Every state transition is committed via **`POST /v3/dark-identities/transition`** into SQLite `dark_transitions` and replayed automatically across restarts. Once `GOVERNED`, two admins promote the identity into live `Trust` inventory via **`POST /v3/governance/trust-epoch`** with zero downtime.
4. **Strict Exit Criteria**: `RETIRED` requires non-empty independent provider read-back; `ACCEPTED` requires **two distinct authenticated approvers** and expiry `<= 30 days`.
5. **IdP / Cloud Org-Anchored Sandbox Discovery (`reconcile_idp_org_sandboxes`)**: Anchors brownfield discovery to corporate IdP SSO/OAuth federation (`idp_oauth` `federated_projects`) and cloud org billing roots (`aws_org_iam`). Any standalone testing sandbox authenticated via corporate IdP that is absent from `trust.expected` / `trust.producers` immediately emits **`DARK_SANDBOX_UNMONITORED`** (`P1` when hosting `AI_IP_CROWN_JEWEL` assets).

### 4.2 Multi-Domain Discovery Matrix & 7 Shipped Production Adapters

Seven read-only collector adapters ship directly in [deploy/production/providers.py](../deploy/production/providers.py), each emitting transcript-measured `ApiTranscript` checkpoints and Ed25519-signed `POST /v3/pages` envelopes:

| Source Family (`Family`) | Shipped Adapter(s) (`providers.py`) | Inventory Enumeration | Independent Log Witness | Primary ESR v3 Edges |
|---|---|---|---|---|
| **Cloud IAM** (`cloud_iam`) | `aws_iam`, **`aws_org_iam`** | Multi-account AWS Org / IAM users, roles, keys, SCPs, OIDC | CloudTrail `accessKeyId` & `userIdentity`, Entra/GCP audit | `AUTHENTICATES_AS`, `CAN_ASSUME_ROLE`, `CAN_ACCESS_RESOURCE`, `CONSUMED_BY` |
| **Enterprise IdP** (`idp`) | **`idp_oauth`** | Okta / Entra / Google OAuth apps, service principals, tokens, grants | IdP system logs, consent grants, `ID-JAG` assertions | `MEMBER_OF`, `GRANT_ACTS_AS`, `HAS_LIVE_SESSION`, `SPONSORED_BY` |
| **CI/CD & SCM** (`cicd`, `scm`) | **`github_cicd`** | GitHub org/repo secrets, deploy keys, runners, Actions OIDC trust | Workflow runs, secret reads, OIDC minting, pushes | `CONTAINS_SECRET`, `CONSUMED_BY`, `CAN_MINT_AS`, `CREATED_BY` |
| **Vaults & Secret Stores** (`vault`) | **`vault_audit`** | Vault mounts, secret paths, versions (metadata only) | Vault audit-device reads/writes (`VAULTED_ONLY` vs `COPIED_OUT`) | `CONTAINS_SECRET`, `CAN_READ_STORE`, `CONSUMED_BY` |
| **Enterprise SaaS** (`saas`) | Custom signed collector / `idp_oauth` | Connected apps, PATs, integration users, network policies | SaaS login & API execution history | `AUTHENTICATES_AS`, `CAN_ACCESS_RESOURCE`, `GRANT_ACTS_AS` |
| **MCP & AI Platforms** (`ai_platform`) | `agent_export`, `ig-gatehouse-pep` | Registered MCP servers, pinned tool manifests, DCR clients | Envoy/`ig-gatehouse-pep` logs & `Signed<Usage>` receipts | `INSTANTIATES_CLASS`, `INVOKED_BY`, `INVOKES_MCP_TOOL`, `TOOL_ACTS_AS`, `CALLED_TOOL` |
| **Endpoints / OS Hosts** (`endpoint`) | `device_posture`, `agent_export` | MDM/TPM device certs (`ES256`/`EdDSA`), EDR MCP & `.env` exports | Process lineage for `stdio` MCP children & local runtimes | `INSTANTIATES_CLASS`, `AUTHENTICATES_AS` (`dpop_jkt_sha256`) |
| **Code Repositories** (`scm`) | `github_cicd` + ZK `fingerprint` | Edge secret candidates fingerprinted via Tenant KMS HMAC | Commit, PR, and push audit metadata | `CONTAINS_SECRET` (origin & leak timestamp, zero raw bytes) |

### 4.3 Zero-Knowledge (ZK) Collection Boundary & Dormant Placement Exposure

Raw credential values **never** enter the IronGraph server, SQLite journal, alert cases, SGLang prompts, or WORLDSIM training datasets (enforced by `contains_raw_credential_material` contract tests in [crates/irongraph-lineage/src/lib.rs](../crates/irongraph-lineage/src/lib.rs)):

1. **Per-Format Canonicalization**: Supports strictly high-entropy machine formats (`API_KEY`, `PAT`, `OAUTH_REFRESH`, `JSON_SA_KEY`) with a `16..=65536` byte length floor (stripping BOM/whitespace/`Bearer ` prefixes and sorting JSON keys).
2. **Cross-Account Domain-Separated KMS HMAC (`irongraph.fingerprint.v2`, default)**: Edge collectors compute `SHA-256("irongraph.fingerprint.v2" || len||tenant || len||format || len||canonical)` — deliberately omitting destination cloud account, provider, and key version — and invoke Tenant AWS KMS `GenerateMac` (`HMAC_SHA_256`). Identical credentials copied from corp/prod into standalone test sandboxes produce the **exact same opaque 32-byte MAC** while preserving strict tenant isolation (`v1` retained for legacy version-scoped callers).
3. **`COPIED_OUT` vs. `DUPLICATED`**: Identical MAC observed across a Vault read followed by a CI/Git/endpoint write classifies as **`COPIED_OUT`**; distinct MACs authenticating as the same principal classify as **`DUPLICATED`**.
4. **Dormant Placement Exposure**: `compute_completeness_metrics` explicitly tracks static `C0/C0b` placements with zero 30-day log activity (`dormant_placement_exposure_count`, `dormant_placement_exposure_bp`) so idle leaked keys cannot hide behind low log-activity dark rates.

### 4.4 Transcript-Measured Conformance Packs, Live WFQ Scheduler & Completeness Metrics

- **`ApiTranscript` Conformance (`ConnectorAssurance::Authoritative` vs. `Advisory`)** ([conformance.rs](../crates/irongraph-lineage/src/conformance.rs#L17-L76)): Every poll computes `permissions_ok`, `all_pages`, and `canary_observed_id == canary_expected_id` from the real API transcript hashed into `irongraph.transcript.v1`. Missing scopes or truncated pagination automatically downgrade the producer scope to **`Advisory`** — positive sightings remain alertable, while negative claims ("no path to Tier-0") fail closed across `preflight`, `ig-gatehouse-pep`, and `cutover`.
- **Live Closed-Loop WFQ Frontier Scheduler**: `schedule_discovery_budget` is wired directly into the background collector runner inside `irongraph-server hybrid listen` via `Journal::wfq_poll_interval_s` ([service.rs](../crates/irongraph-server/src/hybrid/service.rs), [governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs)). It boosts poll frequency and pagination depth near Tier-0 (`0` hops → `100`, `1` hop → `80`, `2` hops → `55`, `3` hops → `35`) and dark-identity clusters while guaranteeing starvation-freedom via hard per-family poll ceilings (`Idp`/`CloudIam <= 300 s`, `Cicd`/`Vault`/`AiPlatform`/`Scm <= 600 s`, `Saas`/`Endpoint`/leaf `<= 1800 s`).
- **Empirical Completeness Metrics** (exported live on `GET /v3/dark-identities` and `GET /v3/metrics`):

| Metric (`CompletenessMetrics`) | Definition | APM L4 Exit Target |
|---|---|---|
| `dark_identity_rate` | Distinct uninventoried 30d log IDs ÷ all distinct 30d IDs | `< 2%` (`< 200 bp`) |
| `dark_tier0_reach_open` | Open dark identities with confirmed Stage B Tier-0 path | `0` open `> 24 h` |
| `median_time_to_correlate_s` | Median `OBSERVED → CORRELATED` duration | `< 900 s` (`15 min`) |
| `median_time_to_attribute_s` | Median `CORRELATED → ATTRIBUTED` duration | `< 7 days` |
| `source_coverage_bp` | Expected sources with current conformant checkpoint ÷ expected | `10000 bp` (`100%`) |
| `unattested_reachers` | Tier-0 reachers without an attested owner | `0` older than `7 days` |
| `classification_by_evidence_bp` | Credentials whose `C`-class came from provider facts | `> 9500 bp` (`> 95%`) |
| `dormant_placement_exposure_bp` | Static `C0/C0b` placements with zero 30d API activity | Trending to `0` on Tier-0 paths |

---

## 5. Pillar IV — Standing-Trust Eradication & 7-State ZK-Safe Migration Controller

Standing trust is any authority that outlives the specific task requiring it. IronGraph v5 measures standing trust along two evidence-derived axes and automates credential retirement via a **7-state ZK-safe migration controller** ([crates/irongraph-server/src/hybrid/migration.rs](../crates/irongraph-server/src/hybrid/migration.rs)).

### 5.1 Evidence-Derived Credential (`C0–C3`) & Mediation (`M0–M3`) Ladders

| Credential Class | Meaning | Evidence / Mechanism |
|---|---|---|
| **`C0`** | Static bearer secret | Long-lived IAM key, PAT, client secret, API token |
| **`C0b`** | Static, provider-constrained | Static key with verified IP/VPC/network/CA/time conditions (`providers.py` AWS policy synthesis) |
| **`C1`** | Short-lived federated bearer | OIDC federation (GitHub/GitLab OIDC, AWS outbound federation, IAM Roles Anywhere); zero stored secret |
| **`C2`** | Short-lived, sender-constrained | SPIRE X.509/JWT-SVID mTLS (`<= 15 m` / `<= 5 m`), WIMSE proof, or software DPoP |
| **`C3`** | Hardware-bound / per-transaction call-chain scoped | MDM + TPM 2.0 / Apple Secure Enclave `ES256` + `RFC 9449` DPoP, IETF `Txn-Token draft-11`, or `ID-JAG draft-06` |

| Mediation Class | Meaning | Mechanism |
|---|---|---|
| **`M0`** | Direct unmediated resource call | Ambient secret / direct egress (disallowed on Tier-0 paths) |
| **`M1`** | Brokered credential injection | Central M1 HSM Egress Broker (`ig-gatehouse-pep /m1/egress`); agent holds zero secrets |
| **`M2`** | Per-call policy point authorization | MCP `2026-07-28` RS + `RFC 8707` audience + `AuthZEN 1.0` / COAZ-MCP → Cedar |
| **`M3`** | `M2` + provenance, 4-way intersection & step-up | Envoy + `ig-gatehouse-pep` + `CaMeL` `SignedProvenance` + `Txn-Token` + live `POST /v3/gatehouse/delta` + FIDO2 quorum step-up |

**Five Non-Negotiable Standing-Trust Rules**:
1. Effective credential class = **minimum across all live placements and sessions** (one leaked CI fallback copy caps a federated role at `C0`).
2. Unbounded renewal is standing trust: any `CAN_MINT_AS` edge without a mint-rate budget and owner caps the credential at `C1`.
3. Agent identities never inherit human browser/IdP sessions wholesale (`ID-JAG` or M1 HSM broker required).
4. Revocation emits signed OpenID SSF/CAEP 1.0 `session-revoked` / `credential-change` events and waits for PEP replica acknowledgment.
5. Closure requires **ZK dual-proof**: independent provider read-back proving `DISABLED`/`DELETED` **plus** 24-hour zero-auth observation confirming zero live authentication (zero raw-secret replay).

### 5.2 7-State ZK-Safe Migration Protocol

```mermaid
stateDiagram-v2
    [*] --> Observe: 7+ days (35d monthly) traffic replay;\nunknown consumers block progress
    Observe --> Propose: Provider-native diff + rollback plan;\npreflight proves 0 new Tier-0 pairs
    Propose --> Approve: Dual-signed digest (Owner + Security;\n7-day expiry)
    Approve --> DualRun: New credential live; old still valid;\nobserve every consumer migrate in logs
    DualRun --> Cut: All consumers moved -> disable old\n(30-day soft hold, not deleted)
    Cut --> Verify: Provider read-back DISABLED +\n24h zero-auth ZK proof + CAEP emit
    Verify --> Retired: Delete after 30d hold -> next rung
    DualRun --> Rollback: Consumer auth failure
    Cut --> Rollback: Consumer error spike
    Verify --> Rollback: Old credential still active
    Rollback --> Observe: Restore service <= 5 min;\nre-enter Observe with failure evidence
```

Only actions explicitly listed as reversible and non-Tier-0 in a signed action catalogue may progress unattended; all others pause at `Approve`. Operator CLI verification primitives (`plan`, `reserve`, `readback`, `cutover`) anchor each phase directly in the signed journal.

---

## 6. Pillar V — 3-Layer LPE Agent Encapsulation, Automated Federation & `ig-gatehouse-pep`

IronGraph v5 defeats prompt injection and container/host Local Privilege Escalation (LPE) by stripping **all** ambient secrets from agent execution environments and enforcing non-probabilistic policy strictly outside the agent trust boundary.

### 6.1 Four Non-Overlapping Trust Planes

| Plane | Resident Material | Cryptographic Proof Emitted | Holds Downstream Secrets? |
|---|---|---|---|
| **Agent Container (K8s / MicroVM)** | SPIRE CSI tmpfs SVID only (`/run/spire/certs`, `/run/spire/sockets`) | Auto-rotated X.509-SVID (`<= 15 m`) + JWT-SVID (`<= 5 m`) (`C2`/`M3`) | **No** (`automountServiceAccountToken: false`, IMDS blocked) |
| **On-Device OS Host (Laptop / Workstation)** | MDM Device Cert + TPM 2.0 / Apple Secure Enclave Hardware Key only | Client mTLS cert (`urn:irongraph:device:<uuid>`) + per-request `RFC 9449` DPoP (`ES256` default or `EdDSA`, `C3`/`M3`) | **No** (hardware key is non-exportable) |
| **Central IdP / STS & Envoy + `ig-gatehouse-pep`** | Enterprise IdP (`Okta`/`Entra`/`Ping`) + Central STS + Envoy MCP PEP + standalone `ig-gatehouse-pep` HTTP daemon + 8-Invariant Frontier Cedar + Distributed CAS `NonceLedger` | `Txn-Token draft-11`, `ID-JAG draft-06`, `RFC 7523`, `Signed<Usage>` | Only Path D M1 HSM Egress Broker (`/m1/egress`) |
| **IronGraph Control Plane (`irongraph-t0`)** | Signed SQLite Lineage Journal + Two-Stage Engine + D1–D8 + Dark Identity Engine + Migration Controller | Read-only `POST /v3/gatehouse/delta`, offline `Journal::attest`, `POST /v3/usage` | **No** (§5.1 strict key separation) |

### 6.2 Layer 1 — Automated Identity Federation (Track A Containers & Track B On-Device Hardware)

- **Track A — Kubernetes SPIRE Server + CSI Driver (`C2` / `M3`)**:
  - Rendered and verified by [render_k8s_spire.py](../deploy/encapsulation/render_k8s_spire.py) and `verify_layer1_encapsulation` in [gatehouse/src/gateway.rs](../gatehouse/src/gateway.rs).
  - Binds deterministic SPIFFE identity `spiffe://<trust_domain>/ns/<namespace>/sa/<service_account>` via `ClusterSPIFFEID` (`ttl <= 15 m`, `jwtTVIDTTL <= 5 m`).
  - Enforces `automountServiceAccountToken: false`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, zero forbidden ambient secret env vars (`AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, etc.), and a mandatory `NetworkPolicy` permitting egress exclusively to CoreDNS (`53`) and `irongraph-gatehouse-pep` (`8443/TCP`), blocking `169.254.169.254/32` IMDS and direct internet egress.
- **Track B — On-Device OS Federation: MDM + TPM 2.0 / Apple Secure Enclave + `RFC 9449` DPoP (`C3` / `M3`)**:
  - Enrolled via [enroll_device_tpm.py](../deploy/encapsulation/enroll_device_tpm.py) (`--key-alg ES256` default) and verified by `HardwarePublicKey` (`Es256P256` / `Ed25519`), `SignedDpopProof::sign_es256` / `verify_with_key`, and `DeviceTpmAttestation::es256_public_key` in [gatehouse/src/gateway.rs](../gatehouse/src/gateway.rs).
  - Supports native hardware **`ES256` (ECDSA P-256)** across 100% of Fortune 500 endpoint silicon: Linux TPM 2.0 (`/dev/tpmrm0`, `tpm2-pkcs11`), macOS Apple Secure Enclave (`kSecAttrTokenIDSecureEnclave`), and Windows TPM 2.0 CNG (Intune/Jamf/Kandji SCEP/ACME).
  - Enforces `hardware_key_non_exportable == true`, `mdm_compliant == true`, mTLS SAN `URI:urn:irongraph:device:<uuid>`, and per-request `dpop+jwt` proofs binding `htm`, `htu`, `ath`, `jkt`, `iat` (`|now - iat| <= 60 s`), and single-use `jti`.
  - **Human Access to Prod & Non-Prod `AI_IP_CROWN_JEWEL` Sandboxes (`verify_human_ai_env_access` & `POST /ext_authz/human-ai-env`)**: Extends Track B `C3` hardware-bound `ES256` DPoP **plus** Cloud VPC Service Controls perimeter attestation (`VpcScPerimeterAttestation`: `source_ip_within_perimeter == true`, `egress_cross_org_blocked == true`, non-empty `perimeter_id`) to **human developers** accessing any environment hosting model code, weights, or evals — explicitly including standalone `test_sandbox` projects (`enroll_device_tpm.py --vpc-sc-perimeter`). External attacker IPs or stolen bearer tokens without the physical TPM/SE chip fail closed before a single API read succeeds.

### 6.3 Layer 2 — Cognitive / Data-Flow Separation (`CaMeL`)

- The planner enclave signs a `SignedProvenance` envelope over `canonical_args_sha256` (`<= 64 KiB` canonical tool arguments) and explicit `tainted_fields`.
- Missing, expired, or tampered provenance fails closed by marking **all parameters `TAINTED`**.
- Untrusted data may transition to privileged parameters strictly through hardened deterministic declassifiers: `StrictUuid`, `ClosedEnum`, or `AllowlistedDomain` (zero regex-bypass or LLM-evaluated declassification).

### 6.4 Layer 3 — All 4 Protocol Paths, Standalone `ig-gatehouse-pep` & Distributed CAS `NonceLedger`

1. **Path A — Internal Services & MCP (`Txn-Token draft-11`)**: Central STS queries `POST /v3/gatehouse/delta` and mints a `<= 60 s` `SignedTxnToken` in the dedicated **`Txn-Token` header** (never `Authorization`) enforcing the 4-way monotonic capability intersection:
   $$\text{Caps}_{\text{eff}} = \text{Caps}(U) \cap \text{Caps}(A_1) \cap \dots \cap \text{Caps}(A_k) \cap \text{Caps}(\text{Task})$$
   with `act_chain` depth `<= 3`, strict acyclicity, `"Human"` root anchor, and monotonic `rctx` taint propagation.
2. **Path B — Enterprise SaaS (`RFC 8693` → `ID-JAG draft-06` → `RFC 7523`)**: Enterprise IdP verifies FIDO2 MFA + workload/device attestation + Conditional Access and issues a signed `ID-JAG` (`typ: "oauth-id-jag+jwt"`, `<= 300 s`); `ig-gatehouse-pep` (`POST /oauth2/id-jag/exchange`) verifies signature, audience, MFA/CA, and live Graph-Delta (`creates_new_tier0_pair == false`) before exchanging via `urn:ietf:params:oauth:grant-type:jwt-bearer` for a single-audience token.
3. **Path C — MCP `2026-07-28` Resource Servers (`RFC 8707` + Pinned COAZ-MCP + `AuthZEN 1.0` → 8-Invariant Frontier Cedar)**: Envoy ([deploy/envoy/mcp-pep.yaml](../deploy/envoy/mcp-pep.yaml)) sends peer SVID/TPM certs and canonical request bytes via fail-closed HTTP `ext_authz` to the standalone executable **`ig-gatehouse-pep`** daemon ([ig_gatehouse_pep.rs](../crates/irongraph-server/src/bin/ig_gatehouse_pep.rs), [pep.rs](../crates/irongraph-server/src/pep.rs)), which verifies L1 + L2 + pinned tool manifest + pinned COAZ-MCP `_meta` CEL digest + hard ban on `subject.id` overrides + deterministic effect parser (`run_bash`/`graphql_mutate`/`shell` fail closed; `aws.iam.*`/`k8s.rbac.*` unconditionally run live `POST /v3/gatehouse/delta`) + official `FrontierEnsemblePdp` (8 invariants) + `DepthSimplexSessionRatchet`, returning uniform opaque `GATEHOUSE_POLICY_DENIED` on any deny.
4. **Path D — Legacy Non-Federated External APIs (`POST /m1/egress`)**: Agent sends zero credentials (`agent_sent_static_secret == false`); after Permit, `ig-gatehouse-pep` injects a wrapped upstream credential using an isolated broker HSM key (`execute_m1_egress_broker`) and emits an independent `Signed<Usage>` receipt to `POST /v3/usage`.

**Distributed Operational Hardening ([gatehouse/src/lib.rs](../gatehouse/src/lib.rs))**:
- **Linearizable Distributed CAS `NonceLedger`**: `LinearizableCasStore` trait (`put_if_absent(key, ttl)`), `ExternalCasNonceLedger<S>`, and `SharedAtomicCasStore` guarantee cross-replica single-use consumption of DPoP `jti` and execution nonces across horizontal PEP fleets.
- **Revision Window (No Ratchet False Rejects)**: Accepts `graph_revision` within `W = 50` revisions or `120 s` of the high watermark while unconditionally rejecting any post-revision revocation.
- **Split Human Approval Grants**: Approvers sign an argument-digest-bound approval grant (`<= 15 min`), against which `<= 60 s` execution tasks are minted.
- **`< 5 s` OpenID SSF/CAEP 1.0 Revocation Fan-Out**: Dual-admin signed Instance/Class/Fleet kills broadcast to `POST /ssf/caep/revoke` across all PEP replicas; any unconfirmed replica fails closed strictly for Tier-0 tools.
- **Unified Onboarding CLI**: [deploy/encapsulation/onboard_agent.sh](../deploy/encapsulation/onboard_agent.sh) exposes `audit-env`, `k8s-spire`, and `device-tpm` (`--key-alg ES256`), emitting ready-to-ingest `graph-registration.json` and `device-posture-export.json` feeds.

---

## 7. Pillar VI — Graph-Conditioned IR OODA Reasoning, WORLDSIM Factory, External Calibrator & Cedar SOAR

IronGraph v5 pairs its deterministic graph engine with an enterprise-tuned compact reasoning model while keeping **all authority strictly non-probabilistic**.

### 7.1 WORLDSIM 5-Tier Causal Dataset Factory & Tinker Fine-Tuning (`causal_factory/`)

Executed end-to-end via [causal_factory/run_enterprise_factory.sh](../causal_factory/run_enterprise_factory.sh):

| Tier | Generator Script | Causal Invariants & Enterprise Calibration |
|---|---|---|
| **Tier 1** | `00_onboard_enterprise_tier1.py` | Ingests org closed IR JSONL, fits `enterprise_structural_profile.json` (topology + empirical `TP`/`BP`/`FP` base rates), holds out temporal anchors |
| **Tier 2** | `02_generate_tier2_purple_team.py` | Golden purple-team calibration campaigns spanning IAM, OAuth, CI/CD secret sprawl, and agentic MCP chains |
| **Tier 3** | `03_generate_tier3_counterfactuals.py` | **8-arm interventional counterfactual families** flipping single graph edges, coverage flags, or mediation rungs (`M0 → M3`) at fixed surface text (`dropped_unverified == 0`) |
| **Tier 4** | `04_generate_tier4_adversarial_content.py` | Prompt-injection payloads embedded in attacker-writable fields (commits, PRs, tickets, `User-Agent`) to train the **Quarantined Summarizer** |
| **Tier 5** | `05_generate_tier5_ingestion_faults.py` | All **16 ingestion integrity fault codes** teaching `INDETERMINATE` verdicts whenever coverage is broken |

- **9 Automated Quality Gates (`06_run_qa_gates_and_package.py`)**: G1 Schema Fidelity (100% Rust deserialization), G2 Structural KS Fidelity, G3 Adversarial Validation (`AUC <= 0.60`), G4 Sim-to-Live Fidelity (`100%` Tier-2 agreement), G5 Leakage Probe (`AUC <= 0.55`), G6 Cross-Split Deduplication (`0`), G7 Split/Seed Integrity (`0` overlap), G8 Privacy/Secret Scan (`0` hits), G9 Collector & Manifest Parity.
- **3-Stage Tinker Pipeline (`07_finetune_tinker.py`)**: Stage 1 SFT (`LoRA rank=32`, `thinkingmachines/Inkling-2-Mini`), Stage 2 RLVR/GRPO (`rlvr_grpo_envs` rewarding exact causal classification, mandatory `D6A` coverage calls, and grounded alias citations), Stage 3 Quarantined Summarizer fine-tuning.
- **Mandatory Gate 0 Contract Parity**: `irongraph-server gate0-check` MUST output `ExactMatch` between `training_manifest.yaml` and production [contracts/manifest.yaml](../contracts/manifest.yaml) before any checkpoint serves traffic.

### 7.2 Physically Isolated Self-Hosted SGLang Pools & Bounded Graph-Conditioned OODA

Both GPU pools run inside `irongraph-t0` under `secgraph-inference-zero-egress` (`egress: []`, zero cloud IAM write credentials, ingress solely from `irongraph-server`):

- **Pool 1 — Privileged Verdict Reasoner (`:30000`, [launch_verdict.sh](../deploy/sglang/launch_verdict.sh))**: Serves `inkling-2-mini-secgraph` (`262144` context, `--grammar-backend xgrammar` `verdict_schema` v3.0.0, SPIFFE mTLS). Sees **strictly positional aliases** (`N01..N99`, `G01..G99`, `E01..E99`, `V01..V32`) and sanitized summaries.
- **Pool 2 — Quarantined Summarizer (`:30001`, [launch_summarizer.sh](../deploy/sglang/launch_summarizer.sh))**: Serves `secgraph-summarizer` (`16384` context, `xgrammar`). Zero tool definitions, zero verdict authority, zero API egress.

On `POST /v3/triage` ([crates/irongraph-server/src/hybrid/triage.rs](../crates/irongraph-server/src/hybrid/triage.rs)):
1. **Observe & Pin**: Pins immutable `(revision, valid_at, context)` snapshot and constructs `PositionalAliasMap`.
2. **Orient (4 Read-Only Hybrid MCP Tools, Tool API `3.0.0` in [irongraph-mcp/src/hybrid.rs](../crates/irongraph-mcp/src/hybrid.rs))**:
   - `lineage.get_secret_blast_radius`
   - `lineage.get_sponsor_chain`
   - `agent.get_runtime_profile`
   - `lineage.get_collector_coverage` *(mandatory on `D6A` consumer-drift cases)*
3. **Decide (`xgrammar` v3.0.0)**: Emits `triage_class`, `severity`, `>= 2` competing `hypotheses` (malicious + benign alternative with `supporting`/`refuting` aliases), `decisive_evidence`, and typed `proposed_actions` — **strictly without self-reported probabilities**.
4. **Fail-Closed Fallback**: Timeout, schema breach, ungrounded alias, or missing `D6A` coverage call triggers deterministic analyst escalation (`fallback_triggered: true`), never auto-closure or execution.

### 7.3 Non-Probabilistic Assurance: V13/V14, Live External Calibrator, Two-Person Feedback & Durable Velocity

1. **V13 / V14 Hard Citation Verifiers**: V13 verifies every cited alias belongs to the exact pinned snapshot or tool output of that run (zero hallucinations); V14 enforces `D6A` `lineage.get_collector_coverage` execution/citation and Tier-0 dependency separation.
2. **Live SQLite-Persisted `HierarchicalBayesianCalibrator` ([bayesian.rs](../crates/irongraph-calibrator/src/bayesian.rs))**:
   - Loaded on every triage via `Journal::load_v3_calibrator` (`v3_calibrator_state`) and evaluated via `score_log_odds` strictly outside the LLM.
   - Automatically selects **Regime 1** (Hierarchical Bayesian Beta-Binomial shrinkage at low sample count) or **Regime 2** (PAVA Isotonic Regression with Wilson lower/upper credible bounds once sufficient live labels accrue).
   - Persists `raw_pooled_log_odds`, `calibration_regime`, `calibrator_score_bp` (`0..=10000`), and `calibrator_ci_width_bp` directly onto `V3TriageRecord`.
3. **Unified v3 Authenticated Two-Person Adjudication**:
   - `POST /v3/feedback/submit` → SQLite `v3_feedback`; `POST /v3/feedback/confirm` enforces transport-bound `AuthenticatedPrincipal` requiring a **distinct authenticated principal AND distinct role-group** from the submitter; `POST /v3/calibrator/refit` refits and atomically persists `v3_calibrator_state` with zero server restart.
4. **Durable 5-Minute Action Velocity (`v3_action_velocity`)**:
   - `Journal::count_v3_velocity_5m` populates `partition_actions_5m` and `global_actions_5m` prior to Cedar evaluation, and `Journal::record_v3_action_velocity` durably persists every permitted execution across process restarts.

### 7.4 Official Cedar Policies, Symbolic Theorems, WORM Ledger & 9 SOC/SOAR Connectors

- **Track A Cedar v4.1 ([track_a_v4.1.cedar](../contracts/policies/track_a_v4.1.cedar) — 11 Actions + Rule 5b D2+D8 Holiday Containment)**:
  - `ProductionTriageFleet` (gated by calibrator floors `9400–9600 bp`, CI ceilings `600–1000 bp`, `coverage_complete`, `all_relevant_sources_fresh`, `!open_d4_in_region`, `min_evidence_collector_age_days >= 30`, `autonomy_evidence_passed`, durable velocity ceilings, and non-Tier-0 targets): `BlockUnregisteredSecretConsumer`, `QuarantineSecretArtifact`, `RevokePubliclyExposedCredential`, `InvokeKillSwitchInstance`, `InvokeKillSwitchClass`, `ThrottleIntegrationEgress`, `EmitCaepSessionRevoked`, `RevokeOAuthClient`, `AutoCloseSituation` (`UNREACHABLE` + `trust_edge_age_hours >= 72`; explicitly **forbidden** when `trigger_d2`, `trigger_d8`, or `hard_behavioral_posture_anomaly` is active).
  - **Rule 5b (D2 + D8 Reversible CAEP Session Revocation)**: Permits `ProductionTriageFleet` to execute 100% reversible **`EmitCaepSessionRevoked`** (forcing immediate FIDO2 + MDM re-auth in `< 5 s` via OpenID SSF/CAEP 1.0, never permanent account deletion) when `trigger_d2 && trigger_d8 && hard_behavioral_posture_anomaly && target_standard_employee_session && reach_status == "REACHABLE_WITHIN_HORIZON"`, calibrator score `>= 9400 bp`, CI `<= 1000 bp`, and target is non-break-glass (`!(resource in Tier0_Effective)`).
  - `Tier0BreakGlassQuorum` **ONLY** (unconditionally forbidden to `ProductionTriageFleet`; requires `quorum_service_verified`, `quorum_distinct_signers >= 2`, `quorum_all_signers_tier0_ic`, presigned reversible playbook): **`ExecuteTier0Playbook`**, **`InvokeKillSwitchFleet`**.
- **Frontier Ensemble Cedar ([gatehouse_ensemble_v4.cedar](../contracts/policies/gatehouse_ensemble_v4.cedar) — 8 Invariants)**: Enforces Retry-Until-Pass (`>= 3` denials/15m), Compaction Forcing (`>= 3` compactions/30m), Model 7 `DepthSimplex` (`>= 7500/8000 bp` + monotonic `DepthSimplexSessionRatchet`), Hard Monitoring Isolation (`Monitoring_Cedar_DepthSimplex_Canaries`), Bounded Acyclic Human-Rooted Lineage (`<= 3`), Explicit Per-Tool `McpCapabilityGrant`, Strict Capability Monotonicity, and Tier-0 FIDO2 Quorum (`>= 2`) alongside out-of-band `SignedCognitiveTelemetry` and `CollusionTracker` ([cognitive.rs](../crates/irongraph-server/src/hybrid/cognitive.rs)).
- **Startup Formal Assurance (`verify-hybrid` & `verify-cedar`)**: Strict schema compilation, zero dead schema fields across both bundles, removed-guard counterexamples, and bounded symbolic proof of 4 Track A safety theorems (`Tier0_ControlPlane_Immunity`, `FailClosed_AutoClosure_Guardrail`, `Partition_And_Global_Velocity_Bounds`, `Reversible_Unauthorized_ClickOps_Revert_Only`).
- **Hash-Chained WORM Forensic Ledger (`GET /v3/ledger`)**: Appends every `V3TriageRecord` into SQLite `triage_ledger` with `prev_sha256 → entry_sha256` verification (`chain_verified: true|false`), paired with periodic signed checkpoints to external immutable WORM storage (e.g., S3 Object Lock Compliance mode).
- **9 Native SOC/SOAR Connectors ([connectors.rs](../crates/irongraph-server/src/connectors.rs))**: `splunk_soar`, `sentinel`, `xsoar`, `tines`, `torq`, `slack`, `pagerduty`, `jira`, `servicenow` — each returning a signed `Delivery` receipt (SHA-256 body + `remote_id`). **Delivery never closes an attack path**; closure strictly requires independent provider read-back.

---

## 8. Authoritative HTTP API Surface, SQLite Persistence Schema & Prometheus Telemetry

### 8.1 Control Plane HTTP API (`irongraph-server hybrid listen`)

| Endpoint | Role | Normative Function |
|---|---|---|
| `POST /v3/pages` | `ingest` | Single cryptographic admission gate (8 atomic invariants, hot-path incremental update) |
| `POST /v3/usage` | `ingest` | Reconcile independently signed `ig-receiver` / M1 HSM `Signed<Usage>` execution receipts |
| `POST /v3/explain` | `analyst` | Bitemporal lineage query (`revision`, `at`, `context`, `entry` governed costed cut proposals) |
| `POST /v3/preflight` | `analyst` | Read-only speculative IaC / RBAC CI/CD gate with scoped fault intersection |
| `POST /v3/gatehouse/delta` | `analyst` | Read-only decision-time `graph.delta.v1` step-up, `M3` & dark-identity oracle (`signed_by_http: false`) |
| `GET /v3/cases` | `analyst` | Live continuous detector D1–D8 cases |
| `GET /v3/dark-identities` | `analyst` | Live Discovery by Contradiction P1 cases & `CompletenessMetrics` |
| `POST /v3/dark-identities/transition` | `admin` | Durable 7-state dark-identity lifecycle transition persisted in SQLite `dark_transitions` |
| `POST /v3/governance/trust-epoch` | `admin` | Dual-admin Ed25519-signed live `TRUST_EPOCH` inventory/Tier-0 update (zero offline replay) |
| `POST /v3/triage` | `admin` | Graph-conditioned SGLang OODA triage + live Bayesian/Isotonic calibrator + durable 5m velocity + WORM append |
| `GET /v3/ledger` | `analyst` | SHA-256 hash-chained WORM forensic ledger with full `chain_verified` proof |
| `POST /v3/feedback/submit` | `analyst` | Submit shadow verdict adjudication label into SQLite `v3_feedback` |
| `POST /v3/feedback/confirm` | `admin` | Transport-bound two-person confirmation (distinct principal + distinct role-group) |
| `POST /v3/calibrator/refit` | `admin` | Refit & persist live `HierarchicalBayesianCalibrator` (`v3_calibrator_state`) |
| `POST /v3/connectors/format` | `analyst` | Format hybrid cases/verdicts across all 9 SOC/SOAR connectors |
| `GET /v3/maturity` | `analyst` | Live tenant APM L3–L5 maturity assessment & Standing-Trust Half-Life |
| `GET /v3/live`, `/v3/ready`, `/v3/metrics` | `analyst` | Liveness, watermark readiness, integrity faults & Prometheus `irongraph_hybrid_*` gauges |

### 8.2 Inline PEP & M1 Egress Broker HTTP API (`ig-gatehouse-pep`)

| Endpoint | Consumer | Normative Function |
|---|---|---|
| `POST /ext_authz` | Envoy MCP PEP | Fail-closed L1 + L2 + L3 + Graph-Delta + 8-Invariant Frontier Cedar + CAS `NonceLedger` check |
| `POST /ext_authz/human-ai-env` | Envoy / IAP / ZTNA PEP | Fail-closed Track B `C3` `ES256` DPoP + Cloud VPC-SC perimeter check for human access to prod & non-prod `AI_IP_CROWN_JEWEL` sandboxes |
| `POST /authzen/v1/evaluation` | OpenID AuthZEN 1.0 PEP | Standards-compliant AuthZEN 1.0 / COAZ-MCP authorization evaluation |
| `POST /oauth2/id-jag/exchange` | Path B SaaS Clients | `ID-JAG draft-06` → `RFC 7523` single-audience exchange gated by live Graph-Delta |
| `POST /m1/egress` | Path D Legacy APIs | Zero-agent-secret M1 HSM egress credential injection + `Signed<Usage>` receipt emission |
| `POST /ssf/caep/revoke` | SSF Transmitter | Dual-admin signed OpenID SSF/CAEP 1.0 Instance/Class/Fleet kill reception (`< 5 s`) |
| `GET /health` | K8s / Envoy Probes | Loaded policy digest, active revocation count, and nonce-ledger readiness |

### 8.3 Authoritative SQLite Persistence Tables & Key Prometheus Gauges

- **Durable SQLite Tables** (single tenant per journal; projections remain disposable and reconstructible): `pages` (signed fact/checkpoint envelopes), `trust_epochs` (dual-admin `SignedTrustEpoch` history), `dark_transitions` (durable 7-state dark lifecycle transitions), `triage_ledger` (SHA-256 hash-chained `V3TriageRecord` WORM rows), `v3_feedback` (two-person adjudicated labels), `v3_calibrator_state` (persisted `HierarchicalBayesianCalibrator`), `v3_action_velocity` (sliding 5-min partition & global action counters), `usage_receipts` / `authorities` (execution reconciliation), and `cases` / `deliveries`.
- **Prometheus Gauges (`GET /v3/metrics`)**: `irongraph_hybrid_ready`, `irongraph_hybrid_revision`, `irongraph_hybrid_incremental_revision`, `irongraph_hybrid_oracle_divergences`, `irongraph_hybrid_trust_epoch`, `irongraph_hybrid_coverage_lag_seconds`, `irongraph_hybrid_expected_sources`, `irongraph_hybrid_registered_sources`, `irongraph_hybrid_pending_cases`, `irongraph_hybrid_unconfirmed_invocations`, `irongraph_hybrid_expired_unconfirmed_invocations`, `irongraph_hybrid_dark_identities_open`, `irongraph_hybrid_dark_tier0_reach_open`, `irongraph_hybrid_dark_identity_rate_bp`, `irongraph_hybrid_dormant_placement_exposure_count`, `irongraph_hybrid_dormant_placement_exposure_bp`, `irongraph_hybrid_integrity_faults`.

---

## 9. Security Compartment Isolation, Key Separation & Enterprise Deployment Topology

1. **Compartmentalized `irongraph-t0` Runtime ([irongraph-t0-isolation.yaml](../deploy/k8s/irongraph-t0-isolation.yaml))**: One tenant per process, one SQLite lineage journal, dedicated Tier-0 namespace with strict NetworkPolicies (`secgraph-inference-zero-egress` for both SGLang pools), mutual TLS ingress ([nginx.conf.example](../deploy/production/nginx.conf.example)), and hardened systemd units.
2. **Strict Cryptographic Key Separation (§5.1)**:
   - HTTP server workers hold **zero** attestation signing keys, **zero** producer signing keys, and **zero** downstream cloud/SaaS secrets (`POST /v3/gatehouse/delta` asserts `signed_by_http: false`).
   - Producer keys are bound 1:1 to `(producer, scope, kinds)`.
   - Quorum approver keys (`review.approvers` for `TRUST_EPOCH`, `ACCEPTED` dark exceptions, `Tier0BreakGlassQuorum`, and `igctl.py qualify`) are cryptographically distinct from issuer, graph, and sender keys.
   - M1 HSM Egress Broker keys live exclusively inside the isolated PEP egress enclave — never reachable from agent pods or workstations.
3. **Production Deployment & Lifecycle Toolkit**:
   - Build & Host Bootstrap: [setup.sh](../deploy/production/setup.sh), [build.sh](../deploy/production/build.sh) (compiles `irongraph-server`, `ig-gatehouse-pep`, `ig-receiver`, and runs `verify-hybrid` + `verify-cedar`), [igctl.py](../deploy/production/igctl.py) (signed release packaging, tamper rejection, backup/restore, `doctor`, `qualify`), [service.sh](../deploy/production/service.sh).
   - Multi-Domain Discovery & Eradication: [providers.py](../deploy/production/providers.py) (`collect` across 7 adapters, `fingerprint`, `federation`, 7-day `dry-run`).
   - 3-Layer Agent Onboarding: [onboard_agent.sh](../deploy/encapsulation/onboard_agent.sh) (`audit-env`, `k8s-spire`, `device-tpm`).

---

## 10. Engineering Performance Budgets, APM L3–L5 Exit Criteria & 30-Day Qualification

### 10.1 Engineering Performance & Reliability Budgets

| Metric | Target Acceptance Budget |
|---|---|
| Micro-batch commit cadence | `<= 250 ms` |
| Mutation-to-delta P99 (1M edges, 10 Tier-0 sinks, 8 cores) | `< 2 s` |
| Interval-indexed `--at` `explain` at 1M facts | `< 200 ms` |
| Full-rebuild verification oracle | Startup + every 25 batches (`0` tolerated divergence; `< 10 min`) |
| Local Gatehouse authorization P99 | `<= 9999 us` (`< 10 ms`) |
| Receiver instance/class kill latency P99 | `<= 5000 ms` |
| OpenID SSF/CAEP 1.0 fleet revocation P99 | `<= 14999 ms` (`< 5 s` target across healthy PEP replicas) |
| `D6A` consumer-drift push latency P99 | `<= 30000 ms` |

### 10.2 APM L3 → L5 Maturity Exit Criteria (Tenant Live Evidence Only)

| Maturity Level | Normative Exit Criteria (Technology) | Proving KPIs |
|---|---|---|
| **L3 — Defined** | Signed intake across IdP, cloud IAM, CI/CD, vault, and MCP gateway with transcript-measured conformance packs; dark identity cases live; governed costed cuts; per-scope coverage | Tier-0 pair count, `dark_identity_rate`, `source_coverage_bp`, cut cost trend |
| **L4 — Quantitatively Managed** | Single signed journal is sole source of exposure metrics; `TRE-A reachable_unmediated == 0`; `dark_identity_rate < 2%`; `dark_tier0_reach_open == 0 > 24h`; SOAR delivery with signed receipts; closure strictly by provider read-back; CI/CD `preflight` active | Choke-point density, MTTR for Tier-0 pairs, `%` closures with read-back, `%` PRs evaluated, adjudicated detector precision |
| **L5 — Optimizing** | Mandatory `preflight` & agent registration graph-delta gate; privilege zones enforced inline by `ig-gatehouse-pep` + Frontier Cedar; 7-state migration controller running unattended for catalogued reversible non-Tier-0 steps | Paths prevented/month, `%` credentials at `C2+`, `%` agent calls at `M2+`/`M3`, **Standing-Trust Half-Life** (median days a `C0` credential survives after discovery) |

### 10.3 Shadow-First Default & 30-Day Rollout Qualification (`igctl.py qualify`)

IronGraph v5 unconditionally boots in **`shadow_only = true` / `autonomy_enabled = false`** (`OBSERVE_ONLY_SHADOW`). Enabling bounded reversible non-Tier-0 autonomy requires passing `python3 deploy/production/igctl.py qualify --prefix /srv/irongraph --evidence <30d_cohort_dir>`, which cryptographically enforces:
- Two independent Ed25519 reviewer signatures from `trust.json → review.approvers` over a `>= 30`-day **live production customer cohort** (rejecting `WORLDSIM` synthetic cohorts).
- `critical_misses == 0`, `expired_unconfirmed_invocations == 0`, and all 9 operational signoffs (`collector_conformance`, `model_holdout`, `graph_parity`, `policy_assurance`, `mandatory_mediation`, `provider_readback`, `recovery`, `lifecycle`, `data_boundary`).
- Measured P99 latency SLOs verified across `>= 100` live production samples.

---

## 11. Normative Verification Matrix & Repository Reference Map

| Architecture Pillar | Authoritative Implementation & Contracts | Companion Deep-Dive Guide |
|---|---|---|
| **Integrity-Bound Journal, Hot-Path Oracle & Dual-Admin `TRUST_EPOCH`** | [hybrid.rs](../crates/irongraph-server/src/hybrid.rs), [governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs), [admission.rs](../crates/irongraph-server/src/hybrid/admission.rs), [service.rs](../crates/irongraph-server/src/hybrid/service.rs), [health.rs](../crates/irongraph-server/src/hybrid/health.rs) | [identity_graph.md](identity_graph.md) |
| **Two-Stage Incremental Graph Engine, Costed Cuts & ESR v3** | [incremental.rs](../crates/irongraph-graph/src/incremental.rs), [graph/hybrid.rs](../crates/irongraph-graph/src/hybrid.rs), [esr_semantic.v3.yaml](../contracts/tier1/esr_semantic.v3.yaml), [irongraph-esr/src/lib.rs](../crates/irongraph-esr/src/lib.rs), [detectors/hybrid.rs](../crates/irongraph-detectors/src/hybrid.rs) | [identity_graph.md](identity_graph.md) |
| **Brownfield Discovery, Dark Lifecycle, ZK Boundary & 7 Adapters** | [dark.rs](../crates/irongraph-lineage/src/dark.rs), [conformance.rs](../crates/irongraph-lineage/src/conformance.rs), [lineage/lib.rs](../crates/irongraph-lineage/src/lib.rs), [providers.py](../deploy/production/providers.py), [migration.rs](../crates/irongraph-server/src/hybrid/migration.rs) | [brownfield.md](brownfield.md) |
| **3-Layer LPE Federation, `ES256` TPM DPoP, CAS Ledger & `ig-gatehouse-pep`** | [gateway.rs](../gatehouse/src/gateway.rs), [gatehouse/lib.rs](../gatehouse/src/lib.rs), [ig_gatehouse_pep.rs](../crates/irongraph-server/src/bin/ig_gatehouse_pep.rs), [pep.rs](../crates/irongraph-server/src/pep.rs), [mcp-pep.yaml](../deploy/envoy/mcp-pep.yaml), [onboard_agent.sh](../deploy/encapsulation/onboard_agent.sh), [render_k8s_spire.py](../deploy/encapsulation/render_k8s_spire.py), [enroll_device_tpm.py](../deploy/encapsulation/enroll_device_tpm.py) | [auto_identity_federation.md](auto_identity_federation.md) |
| **WORLDSIM Factory, SGLang OODA, Live Calibrator, Cedar v4.1 & SOAR** | [run_enterprise_factory.sh](../causal_factory/run_enterprise_factory.sh), [manifest.yaml](../contracts/manifest.yaml), [triage.rs](../crates/irongraph-server/src/hybrid/triage.rs), [mcp/hybrid.rs](../crates/irongraph-mcp/src/hybrid.rs), [bayesian.rs](../crates/irongraph-calibrator/src/bayesian.rs), [cognitive.rs](../crates/irongraph-server/src/hybrid/cognitive.rs), [track_a_v4.1.cedar](../contracts/policies/track_a_v4.1.cedar), [gatehouse_ensemble_v4.cedar](../contracts/policies/gatehouse_ensemble_v4.cedar), [cedar/hybrid.rs](../crates/irongraph-cedar/src/hybrid.rs), [connectors.rs](../crates/irongraph-server/src/connectors.rs) | [graph_IR_OODA_reasoning.md](graph_IR_OODA_reasoning.md) |
| **End-to-End Enterprise Deployment & Production Verification** | [setup.sh](../deploy/production/setup.sh), [build.sh](../deploy/production/build.sh), [igctl.py](../deploy/production/igctl.py), [verify_production.sh](../tests/verify_production.sh), [irongraph-t0-isolation.yaml](../deploy/k8s/irongraph-t0-isolation.yaml) | [deploy_guide.md](deploy_guide.md) |
