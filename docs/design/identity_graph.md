# IronGraph v4 Identity Attack Graph: Integrity-Bound Data Plane, Two-Stage Incremental Graph Engine, Costed Cuts & Continuous Enforcement

> **A mathematically verifiable, cryptographically signed, bitemporal identity attack graph that replaces weekly batch scans and mutable HTTP graph databases with a single integrity-bound lineage journal, a sound two-stage incremental graph engine, governed-only costed minimum cuts, and real-time CI/CD & Gatehouse enforcement.**

---

## Table of Contents

1. [Architecture Overview: One Integrity-Bound Journal, One Two-Stage Engine](#1-architecture-overview-one-integrity-bound-journal-one-two-stage-engine)
2. [Integrity-Bound Data Plane & Zero HTTP Graph Mutations](#2-integrity-bound-data-plane--zero-http-graph-mutations)
3. [ESR v3 Semantic Registry, Bitemporal Evidence & Uncertainty Bounds](#3-esr-v3-semantic-registry-bitemporal-evidence--uncertainty-bounds)
4. [The Two-Stage Incremental Graph Engine (Stage A + Stage B + Oracle)](#4-the-two-stage-incremental-graph-engine-stage-a--stage-b--oracle)
5. [Exposure Metrics (`TRE` / `TRE-A`), Governed-Only Costed Cuts & Iterative Choke Points](#5-exposure-metrics-tre--tre-a-governed-only-costed-cuts--iterative-choke-points)
6. [Continuous Detectors (D1–D8), Pre-Merge `preflight` & Inline Gatehouse Integration](#6-continuous-detectors-d1d8-pre-merge-preflight--inline-gatehouse-integration)
7. [Enterprise Query Interface, Performance Budgets & Reference Map](#7-enterprise-query-interface-performance-budgets--reference-map)

---

## 1. Architecture Overview: One Integrity-Bound Journal, One Two-Stage Engine

Conventional Attack Path Management (APM) tools suffer from four structural flaws in enterprise environments:
1. **Stale batch snapshots** (daily/weekly scans miss transient IAM escalations and short-lived agent paths).
2. **Mutable, forgeable graph state** (any service with an ingest token can delete edges to forge remediation closure or overwrite another collector's truth).
3. **False positives in conjunctive IAM escalations** (naive OR-graph reachability merges permissions across disjoint sessions/roles, flagging impossible escalations while missing true ones).
4. **Action-blind unit cuts** (treating a production KMS grant used by 50 services identically to an unused developer role binding).

IronGraph v4 eliminates all four flaws by anchoring every projection, detector, cut, pre-merge check, and inline agent decision to **one append-only cryptographically signed SQLite lineage journal** and **one two-stage incremental graph engine**:

```mermaid
flowchart TB
    subgraph Ingest["1. Cryptographic Admission (Zero HTTP Graph Mutation Routes)"]
        Collectors["Signed Multi-Domain Collectors\n& Vector OCSF v1.10.0 CDC"] -->|"Ed25519 Signed Page\nPOST /v3/pages"| Gate["Single Fuzzed Admission Gate\n(Signature, Scope/Kind Binding,\nSequence, Replacement Checkpoints,\nVersioned Withdrawals)"]
    end

    subgraph Storage["2. Authoritative Bitemporal Ledger"]
        Journal[("Signed SQLite Lineage Journal\n(One Tenant / One Process / One Trust Pin;\nProjections Are Always Disposable)")]
    end

    subgraph Engine["3. Two-Stage Incremental Graph Engine"]
        StageA["Stage A: Intra-Principal Effective Policy\n& Conjunctive Materializer\n(Allow ∩ ¬Deny ∩ SCP ∩ Boundary;\nSession-Identity Soundness)"]
        StageB["Stage B: Pure OR-Graph Reverse 0-1 SSSP Forest\n(Per-Tier-0 Sink Parent Pointers,\n<=250ms Micro-Batches, Interval --at Index)"]
        Oracle["Full-Rebuild Verification Oracle\n(Periodic + Restart Parity Check;\nDivergence -> P0 Engine Fault & Freeze)"]
        StageA --> StageB
        StageB <--> Oracle
    end

    subgraph Outputs["4. Deterministic Security Decisions"]
        Cuts["Governed-Only Costed Cuts\n(Edge Cut, Node Cut, Zero-Disruption Cut)\n& Iterative Choke Points"]
        Det["Continuous Detectors D1-D8\n+ TRE / TRE-A Uncertainty Bounds"]
        Pre["Pre-Merge CI/CD Gate\nPOST /v3/preflight (Scoped Faults)"]
        PEP["Inline Agent Enforcement\nPOST /v3/gatehouse/delta + hybrid attest\n+ POST /v3/usage Reconciliation"]
    end

    Gate --> Journal --> StageA
    StageB --> Cuts
    StageB --> Det
    StageB --> Pre
    StageB --> PEP
```

---

## 2. Integrity-Bound Data Plane & Zero HTTP Graph Mutations

All direct HTTP graph mutation endpoints (`/v1/graph/node`, `/v1/graph/edge`, `/v1/graph/edge/delete`) are **physically removed** in IronGraph v4. Every fact enters strictly through one audited admission gate (`POST /v3/pages` → `Journal::import` in [crates/irongraph-server/src/hybrid.rs](../crates/irongraph-server/src/hybrid.rs#L510)), enforcing **eight atomic invariants** inside a single SQLite `IMMEDIATE` transaction:

1. **Ed25519 Signature & Domain Separation**: Verifies the producer's pinned Ed25519 key over canonical `["irongraph.page.v1", page]` bytes (`Trust::verify_for_registry`). HTTP bearer tokens authenticate transport only — **never** producer identity.
2. **Strict Scope & Kind Binding (`COLLECTOR_KIND_MISMATCH`)**: Each producer key in `trust.json` is bound to one `(scope, kinds)` contract. If a compromised Okta collector signs an AWS `CAN_ASSUME_ROLE` assertion, admission immediately rejects the page with `COLLECTOR_KIND_MISMATCH` without degrading unrelated estate coverage.
3. **Monotonic Sequence & Idempotent Replay**: Enforces strict per-producer sequence continuity (`prev + 1 == sequence`). Re-delivering an identical signed page is idempotent; conflicting bytes for the same `(producer, event)` or out-of-order sequences raise scoped `CONFLICTING_DELIVERY` / `STREAM_GAP` D4 cases.
4. **Complete Replacement Checkpoints**: Coverage checkpoints must satisfy `through <= observed_at` and carry transcript-measured `permissions_ok`, `all_pages`, `reconciled`, and `canary_at`. Missing or stale checkpoints generate scoped faults.
5. **Versioned Producer-Scoped Withdrawals & `WITNESS_CONTRADICTION`**:
   - A `Decision::Delete` tombstone withdraws **only** prior support asserted by that exact `(producer, scope)` at a lower `source_revision` — one collector can never forge deletion of another collector's witness.
   - Conflicting active assertions across independent producers record a **`WITNESS_CONTRADICTION`** (`possible`/uncertain state) instead of silently clobbering truth.
   - Re-observing a fact at a strictly higher `source_revision` cleanly restores the edge.
6. **Scoped Fault Isolation & Automatic Recovery**: Faults are keyed to `(producer, kind, subject_scope)`, degrading exposure bounds strictly for nodes reachable by that producer (never globally blinding the estate) and clearing automatically once the next clean, reconciled checkpoint arrives.
7. **Static Producer-Family Dependency Matrix (`Family::dependent_families()`)**:
   - `Scm` / `Cicd` depend on `CloudIam` + `Idp` (NOT `Saas` Snowflake)
   - `AiPlatform` / `Endpoint` depend on `Idp` + `CloudIam` + `Vault`
   - `CloudIam` depends on `Idp`; `Vault` depends on `CloudIam` + `Idp`
   - Prevents unrelated collector outages from stalling CI/CD `preflight` while guaranteeing fail-closed coverage across every upstream trust dependency.
8. **Tiered Dynamic `TRUST_EPOCH` Governance (`POST /v3/governance/trust-epoch`)**:
   - Implemented in [governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs), live inventory updates split into two authorization lanes:
     - **Class A (`TrustEpochClass::ClassA` — Governance / Policy / `Tier0ControlPlane` / Producer & Approver Rotation)**: Requires strict dual-admin Ed25519 signatures from two distinct `trust.json → review.approvers` keys (`SignedTrustEpoch::sign_dual`).
     - **Class B (`TrustEpochClass::ClassB` — Automated Workload / Device Enrollment)**: Permits automated single-epoch admission of non-sink `C2`/`C3` SPIRE/MDM workloads backed by a verified enterprise SPIRE/MDM hardware attestation root (`SignedTrustEpoch::sign_class_b_automated`), forbidding any `Tier0ControlPlane`/HVA/producer changes.
   - Both lanes persist atomically in SQLite `trust_epochs`, update live state with **zero offline journal replay and zero server downtime**, replay deterministically on restart, and expose `irongraph_hybrid_trust_epoch`.

---

## 3. ESR v3 Semantic Registry, Bitemporal Evidence & Uncertainty Bounds

Every edge in the Identity Graph conforms to the compiled **Enterprise Security Representation (ESR v3)** registry ([contracts/tier1/esr_semantic.v3.yaml](../contracts/tier1/esr_semantic.v3.yaml), [crates/irongraph-esr/src/lib.rs](../crates/irongraph-esr/src/lib.rs)):

- **57 strongly-typed edge kinds** across **17 classes** with strict `(from_role, to_role, predicate)` validation (e.g., `CAN_ASSUME_ROLE` requires predicate `joint_policy_allows`; `AUTHENTICATES_AS` requires `active_binding`; `INVOKES_MCP_TOOL` binds exact tool `manifest` SHA-256; plus **`WRITES_MEMORY`** and **`RETRIEVES_CONTEXT`** modeling cross-session RAG/persistent-memory propagation).
- **Rich Entity Taxonomy (`Role`)**: `Human`, `Group`, `Role`, `Workload`, `OAuthApp`, `Grant`, `Workflow`, `SecretStore`, `SecretArtifact`, `Runtime`, `Agent`, `AgentClass`, `Tool`, `Resource`, `UntrustedContentSource`, `Host`, `Issuer`, **`KnowledgeStore`** (vector DBs, enterprise RAG corpora, wikis), **`AgentMemory`** (persistent thread checkpoints, `MEMORY.md`), and **`Unclassified`** (synthesized immediately for Brownfield Dark Identities).
- **Bitemporal Validity (`valid_from`, `valid_until`, `revision`)**:
  - Every fact records both *transaction time* (monotone journal `revision`) and *valid time* (`[valid_from, valid_until)`).
  - Historical queries (`hybrid explain --revision R --at T`) reconstruct exact graph reachability as known at revision `R` and valid at Unix time `T`. **A later grant never excuses earlier unauthorized activity.**
- **Explicit Uncertainty Bounds (`confirmed` vs. `possible`)**:
  - Edges with unevaluable IAM/CA conditions (`GuardVerdict::Unevaluable`), `WITNESS_CONTRADICTION`, or `ADVISORY` producer coverage enter the **`possible`** set rather than being silently dropped or treated as confirmed.
  - Exposure metrics (`TRE` / `TRE-A`) report mathematically sound `[lower_bp, upper_bp]` intervals (and `null` with an explicit fault reason when coverage is broken — never a misleading `0.0`).

---

## 4. The Two-Stage Incremental Graph Engine (Stage A + Stage B + Oracle)

Implemented in [crates/irongraph-graph/src/incremental.rs](../crates/irongraph-graph/src/incremental.rs), [crates/irongraph-graph/src/hybrid.rs](../crates/irongraph-graph/src/hybrid.rs), and wired directly into the live `Journal` hot path in [crates/irongraph-server/src/hybrid.rs](../crates/irongraph-server/src/hybrid.rs), IronGraph deliberately splits **conjunctive IAM policy evaluation** from **disjunctive attack-path reachability**:

### Stage A — Intra-Principal Effective Policy & Conjunctive Materializer

Evaluating conjunctive escalations (such as AWS `iam:PassRole` **AND** `lambda:CreateFunction`) on a raw multi-principal OR-graph causes unsound false positives when Role A holds `PassRole` and Role B holds `CreateFunction` in disjoint sessions.

`IntraPrincipalConjunctiveMaterializer` resolves this soundly **before** reachability search:
- Evaluates each `PrincipalPolicyState` strictly within a **single principal / single session**:
  $$\text{EffectiveAllow}(P, p) \iff p \in \text{Allow}(P) \land p \notin \text{ExplicitDeny}(P) \land p \in \text{PermBoundary}(P) \land p \in \text{SCP}(P)$$
- Collapses every satisfied `ConjunctiveRule` into a single sound OR-graph edge (`stage_a:<principal>:<rule_id>`).
- If any required permission is gated by an unevaluable condition (`unevaluable_conditions`), the materialized edge is tagged `GuardVerdict::Unevaluable` (`possible`, never confirmed).

### Stage B — Pure OR-Graph Incremental Reverse 0–1 SSSP Forest

On the materialized OR-graph, `IncrementalGraphEngine` maintains one **reverse 0–1 shortest-path forest per Tier-0 sink**:
- **Parent-Pointer Representation**: Stores shortest-path witnesses strictly as reverse parent pointers (`parent[sink][node] -> edge_id`), eliminating the `O(V · T · L)` memory blowup of copied path vectors.
- **0–1 Edge Weights**: Structural containment / group-membership edges (`hop_cost = 0`) vs. trust-boundary crossing / escalation edges (`hop_cost = 1`) solved via 0–1 deque BFS.
- **Incremental Insert & Subtree-Bounded Withdrawal Repair**:
  - **Insert**: Relaxes shortest-path distances starting strictly from the inserted edge's head.
  - **Withdrawal**: Invalidates only the downstream subtree hanging off the removed edge in each affected sink forest, then repairs those invalidated vertices locally from surviving out-edges.
- **Stratified Sink Taxonomy (`SinkTier::Tier0ControlPlane` vs. `SinkTier::HighValueAsset(HvaClass)`)**: Stage B runs one unified reverse 0–1 SSSP forest for performance, elevating `DATA_ACCESS` (`CAN_ACCESS_RESOURCE`, `hop_cost = 1`) **exclusively** on edges terminating at `SinkTier::HighValueAsset(_)` (`AiModelIp`, `RegulatedPii`, `SourceCode`, `Financial`, `Custom`) regardless of `prod` vs. `test_sandbox`. All outputs stratify cleanly:
  - **`TRE` (`irongraph_hybrid_tre_bp`)** & **`Tier0_Effective`**: Computed **strictly** over `SinkTier::Tier0ControlPlane` sinks (zero dilution from HVA readers; guarantees Cedar Rule 5b can unconditionally issue reversible CAEP revocations on compromised HVA readers).
  - **`TRE_HVA` (`irongraph_hybrid_tre_hva_unprotected_bp`)**: Quantifies HVA readers lacking full `(C3 hardware-bound + M3 mediation + cloud-enforced ENFORCED perimeter)` posture; any `HighValueAsset(_)` lacking an `Authoritative` `"ENFORCED"` perimeter emits **`P1 HVA_PERIMETER_EXPOSED`**.
  - **Stratified Dinic Cuts**: Control-plane escalation cuts operate strictly over `Tier0ControlPlane` sinks, never conflating IAM admin removal with revoking legitimate ML-engineer HVA read access.
- **Hot-Path `IncrementalGraphEngine` Execution & Async Single-Flight WAL Oracle**: SQLite runs in `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`. Every admitted page updates `IncrementalGraphEngine` via `apply_micro_batch` (`<= 250 ms` micro-batches), while `verify_against_full_rebuild()` executes on **startup** and on an **asynchronous single-flight background worker** (`max(25 micro-batches, 600 s wall-clock)`) over an immutable snapshot — eliminating write-lock stalls on `POST /v3/pages` while still immediately raising **`P0 ORACLE_DIVERGENCE`** (`irongraph_hybrid_oracle_divergences`) on any drift.

---

## 5. Exposure Metrics (`TRE` / `TRE-A`), Governed-Only Costed Cuts & Iterative Choke Points

### Exposure Metrics (`Assessment`)

- **`TRE` (Tier-0 Reachability Exposure)**: Basis-point fraction of eligible principals capable of reaching any Tier-0 sink (`[lower_bp, upper_bp]` accounting for `possible`/uncertain edges).
- **`TRE-A` (Agentic / Untrusted-Origin Tier-0 Reachability Exposure)**: Measures untrusted content origins (`UntrustedContentSource → Runtime → Tool → Downstream → Tier-0`) separately tracking:
  - `reachable_unmediated`: paths traversing `M0`/`M1` unmediated runtimes (must be **`0`** for APM L4).
  - `reachable_mediated`: paths protected by `M2`/`M3` inline Gatehouse enforcement.
- **Effective Tier-0 Dependency Separation**: Distinguishes principals that *reach* a Tier-0 control plane from infrastructure dependencies (`standing.protected_dependencies`) whose disruption would break Tier-0 availability.

### Governed-Only Costed Cuts (Anti-Gaming Remediation)

Naive unit-capacity minimum cuts recommend severing 400 production `Role → KMS` grants instead of 4,000 unused `User → Role` grants — causing catastrophic outages. Worse, counting raw unattributed traffic allows an adversary to replay noise across a backdoor edge to inflate its remediation cost.

IronGraph computes **governed-only edge capacity**:

$$\text{Capacity}(e) = \text{RegistryBaseEffort}(\text{kind}(e)) + \text{OperationalImpact}\bigl(\text{ObservedLegitConsumers}_{\text{ATTRIBUTED}\land\text{GOVERNED}}(e)\bigr)$$

- **Producers never supply cost**: Base effort comes strictly from the signed ESR registry.
- **Anti-Gaming Traffic Filter**: `IncrementalEdge::record_consumer_traffic(count, attributed_and_governed)` adds weight **only** when the consumer is both `ATTRIBUTED` and `GOVERNED` — ungoverned/dark/adversarial traffic contributes **`0`**.
- **Three Actionable Cuts Computed** (via Dinic max-flow / min-cut):
  1. **Cheapest Edge Cut**: Minimum-cost set of edges disconnecting target entries from Tier-0.
  2. **Cheapest Node Cut**: Minimum-cost intermediate group/role removal (choke-point removal).
  3. **Zero-Legitimate-Disruption Cut**: Cheapest cut touching strictly edges with `observed_legit_consumers == 0`.
- **Iterative Choke Points**: Ranks intermediate nodes by **marginal `TRE` reduction per unit cost** and recomputes dynamically after each accepted remediation action.

---

## 6. Continuous Detectors (D1–D8), Pre-Merge `preflight` & Inline Gatehouse Integration

### Continuous Detectors Re-Hosted on the Signed Projection

Implemented in [crates/irongraph-detectors/src/hybrid.rs](../crates/irongraph-detectors/src/hybrid.rs):

| Detector | Trigger Condition | Graph & Evidence Output |
|---|---|---|
| **D1** | New transitive path (any hop depth, including 6+ hops) to Tier-0; Clean Source violation (`D1_NEW_PAIR`, `D1_DATA_IMPACT`) | Shortest witness, `TRE` delta, governed cut proposal |
| **D2** | Live OCSF `3002`/`6003` traversal stepping along an active path with shared-hub fanout correlation | Multi-hop correlated Situation + OCSF UIDs |
| **D3** | Delegated identity change — evaluated strictly on the **exposed beneficiary principal** (never just the admin actor) | Beneficiary reachability + verified remediation cut |
| **D4** | Collector lag, `STREAM_GAP`, `CONFLICTING_DELIVERY`, `COLLECTOR_KIND_MISMATCH`, `WITNESS_CONTRADICTION`, `ADVISORY` downgrade | Scoped integrity fault + freshness deadline |
| **D5** | Scheduled `TRE` / `TRE-A` / minimum-cut / standing-trust exposure drift snapshots | Drift case + choke-point shift |
| **D6** | Static `C0/C0b` keys reaching Tier-0, `COPIED_OUT` secret sprawl across CI/repos/workstations | Cedar v4.1 shadow verdict + `placements` map (`VAULTED_ONLY` vs `COPIED_OUT`) |
| **D7** | Untrusted origin (`U → Runtime → Tool → S → T`) reaching Tier-0 via unmediated (`M0`/`M1`) or over-scoped service `S` | `TRE-A` origin count + `RequestLink` correlation |
| **D8** | Graph-weighted behavioral drift baselines + temporal multi-stage kill-chain CEP | Priority-weighted Situation for SGLang OODA triage |

### Pre-Merge CI/CD Speculative Gating (`POST /v3/preflight`)

Implemented in [crates/irongraph-server/src/hybrid/admission.rs](../crates/irongraph-server/src/hybrid/admission.rs#L50-L168):
- Forks the live projection in memory at a pinned `revision` (strictly **read-only**, never mutates the journal, `applied: false`).
- Applies the proposed Terraform/Pulumi/Crossplane/GitHub IAM diff (`candidate` page) and compares `before` vs. `after` across every active context.
- Scopes baseline fault checks strictly to `baseline.faults_intersecting(trust, affected_nodes, affected_producers)` (e.g., a stale Snowflake collector never blocks a GitHub IAM PR).
- **Split Pre-Merge Gating Policy**:
  - **`Tier0ControlPlane`**: Hard-rejects (`admissible: false`) any PR that introduces a new principal–sink pair, expands standing trust, or **reduces the minimum-cut cost** protecting an already-reachable principal.
  - **`HighValueAsset(_)`**: Permits new human/service HVA readers **if and only if** the beneficiary holds attested `C2`/`C3` + `M3` posture AND the target HVA environment passes `enforced_perimeter_verified() == true` (`enforcement_mode == "ENFORCED"`, `external_public_api_blocked`, `egress_cross_org_blocked`, `authoritative`). Hard-rejects any `C0`/`C0b`, unattested, or dry-run/off-perimeter grant.

### Live Inline Agent Enforcement (`POST /v3/gatehouse/delta` & `Journal::attest`)

- **`POST /v3/gatehouse/delta`** ([service.rs](../crates/irongraph-server/src/hybrid/service.rs)): Read-only `graph.delta.v1` check invoked by the Central STS and the standalone `ig-gatehouse-pep` inline PEP daemon on `(subject, runtime, tool, downstream, target)`. Returns `protected_step_up_required`, `required_mediation` (`"M3"` vs. `"M2"`), `dark_identities_involved`, active `faults`, and `signed_by_http: false` (§5.1 key separation).
- **`Journal::attest`** ([authority.rs](../crates/irongraph-server/src/hybrid/authority.rs)): Offline/isolated signer verifying `C2`/`C3` sender binding, `M2`/`M3` mediation (`M3` mandatory for protected routes), zero standing/ambient fallbacks, exact tool manifest & intent binding, and bounded TTL (`<= 60 s` protected / `<= 180 s` standard).
- **`POST /v3/usage`**: Reconciles independently signed resource/M1-broker `Signed<Usage>` receipts against attested `Authority` nonces inside SQLite.

---

## 7. Enterprise Query Interface, Performance Budgets & Reference Map

### Core Operator CLI & HTTP Endpoints

```bash
# Reconstruct exact bitemporal lineage at revision R and Unix time T, with cut proposals for entry P
irongraph-server hybrid --trust /srv/irongraph/config/trust.json --db /srv/irongraph/state/journal.sqlite \
  explain --revision 42 --at 1767225600 --context task1 --entry P

# Compare two revisions and verify positive same-source withdrawal evidence for disconnect
irongraph-server hybrid --trust /srv/irongraph/config/trust.json --db /srv/irongraph/state/journal.sqlite \
  compare 41 42 --at 1767225600 --context task1 --entry P

# Pre-merge CI/CD speculative graph check (read-only)
irongraph-server hybrid --trust /srv/irongraph/config/trust.json --db /srv/irongraph/state/journal.sqlite \
  preflight pr_candidate_page.json --revision 42

# Scoped single-edge removal plan -> dual-approved reserve -> independent readback -> C2/C3 cutover
irongraph-server hybrid ... plan P edge-ci-k1 --context task1 > plan.json
irongraph-server hybrid ... reserve signed_approval.json
irongraph-server hybrid ... readback readback_proof.json
irongraph-server hybrid ... cutover cutover_proof.json
```

| HTTP Endpoint | Role | Purpose |
|---|---|---|
| `POST /v3/pages` | `ingest` | Single cryptographic admission gate for signed producer pages |
| `POST /v3/usage` | `ingest` | Reconcile independently signed Gatehouse/M1 `Usage` execution receipts |
| `POST /v3/explain` | `analyst` | Bitemporal lineage query (`at`, `revision`, `context`, `entry` cut proposals) |
| `POST /v3/preflight` | `analyst` | Read-only pre-merge IaC / RBAC speculative graph gate |
| `POST /v3/gatehouse/delta` | `analyst` | Read-only decision-time `graph.delta.v1` step-up & dark-identity oracle |
| `GET /v3/dark-identities` | `analyst` | Live Discovery by Contradiction P1 cases & `CompletenessMetrics` |
| `POST /v3/dark-identities/transition` | `admin` | Durable 7-state dark-identity lifecycle transitions (`CORRELATED → RETIRED / ACCEPTED`), persisted in SQLite `dark_transitions` |
| `POST /v3/governance/trust-epoch` | `admin` | Dual-admin Ed25519-signed live `TRUST_EPOCH` inventory/Tier-0 updates (zero offline journal replay) |
| `POST /v3/feedback/submit` & `/confirm` | `analyst` / `admin` | Unified v3 authenticated two-person SOC verdict adjudication (persisted in SQLite `v3_feedback`) |
| `POST /v3/calibrator/refit` | `admin` | Refits and persists the live SQLite `HierarchicalBayesianCalibrator` (`v3_calibrator_state`) |
| `GET /v3/maturity` | `analyst` | Live tenant APM L3–L5 maturity assessment & Standing-Trust Half-Life |
| `GET /v3/ready` & `GET /v3/metrics` | `analyst` | Watermark readiness, `incremental_revision`, `oracle_divergences`, `trust_epoch`, integrity faults, dark-identity & dormant-exposure Prometheus gauges |
| `POST /v3/triage` | `admin` | Lineage-enriched self-hosted SGLang OODA triage + live Bayesian calibrator + durable 5m velocity + WORM ledger append |

### Engineering Performance Budgets ([IronGraph_v4_spec.md](IronGraph_v4_spec.md))

| Metric | Target Acceptance Budget |
|---|---|
| Micro-batch commit cadence | `<= 250 ms` |
| Mutation-to-delta P99 (1M edges, 10 Tier-0 sinks, 8 cores) | `< 2 s` |
| Interval-indexed `--at` `explain` at 1M facts | `< 200 ms` |
| Full-rebuild verification oracle | Every 25 batches + startup (`0` tolerated divergence; `< 10 min`) |

### Reference Map

- **Two-Stage Incremental Graph Engine & Costed Cuts**: [crates/irongraph-graph/src/incremental.rs](../crates/irongraph-graph/src/incremental.rs), [crates/irongraph-graph/src/hybrid.rs](../crates/irongraph-graph/src/hybrid.rs)
- **Signed Journal, Hot-Path Incremental Oracle & Dual-Admin `TRUST_EPOCH`**: [crates/irongraph-server/src/hybrid.rs](../crates/irongraph-server/src/hybrid.rs), [crates/irongraph-server/src/hybrid/governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs), [crates/irongraph-server/src/hybrid/admission.rs](../crates/irongraph-server/src/hybrid/admission.rs), [crates/irongraph-server/src/hybrid/service.rs](../crates/irongraph-server/src/hybrid/service.rs)
- **ESR v3 Semantic Registry**: [contracts/tier1/esr_semantic.v3.yaml](../contracts/tier1/esr_semantic.v3.yaml), [crates/irongraph-esr/src/lib.rs](../crates/irongraph-esr/src/lib.rs)
- **Continuous Detectors (D1–D8)**: [crates/irongraph-detectors/src/hybrid.rs](../crates/irongraph-detectors/src/hybrid.rs)
- **Companion Guides**: [brownfield.md](brownfield.md), [auto_identity_federation.md](auto_identity_federation.md), [graph_IR_OODA_reasoning.md](graph_IR_OODA_reasoning.md), [deploy_guide.md](deploy_guide.md)
