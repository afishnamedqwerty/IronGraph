# TECHNICAL PROJECT SPECIFICATION (v2.1) — PART I: CANONICAL TELEMETRY PLANE, LIVE ATTACK GRAPH, DYNAMIC PATH DETECTION, AND REASONING SOC/SOAR FUSION

**Document Revision:** v2.1 (2026-12-10) — Supersedes v2 Part I.

**Scope:** Production telemetry ingestion, cross-plane entity resolution, BloodHound OpenGraph CDC engine, dynamic path detectors (`D1–D5`), positional-alias situation enrichment, bounded OODA reasoning triage integration, and closed-loop path management.

**Companion Specifications:** Part II (`Inkling-2-Mini-SecGraph` Fine-Tuning & WORLDSIM Hybrid Calibration), Part III (Production Inference, Hierarchical Calibration & Cedar SOAR), Part IV (Decoupled Semantic Contract Manifest & Implementation Parity Gate).

---

## 1.1 Architectural Overview, Design Invariants & System SLOs

Part I operationalizes **Dynamic Identity Path Management and Detection**: the platform continuously maintains a live, cross-domain identity attack graph ($G_{\text{obs}}$) and treats Tier-0 reachability mutations (`D1`), multi-day traversal along control edges (`D2`), security precondition changes on reachable principals (`D3`), graph ingestion integrity faults (`D4`), and aggregate exposure drift (`D5`) as first-class detection generators alongside conventional OCSF alerts.

### Core v2.1 Architectural Invariants

1. **Reachability Over Hop Counts:** Decisions gate on a 5-state reachability enum (`REACHABLE_WITHIN_HORIZON`, `BEYOND_HORIZON`, `UNREACHABLE`, `PENDING`, `UNKNOWN_STALE`) and Tier-0 minimum edge cuts—never nullable shortest-hop integers or combinatorial path counts.
2. **Per-Source Freshness & Active Graph Auditing:** Every edge carries collector provenance and commit lag; per-source freshness bounds gate every downstream policy decision, and the reasoning model explicitly audits whether $G_{\text{obs}}$ can be trusted.
3. **Lineage-Partitioned Traversal Detection:** `D2` distinguishes high-specificity 1:1 edges (7-day stateful TTL) from high-fanout shared hub nodes (requiring cryptographic session/token lineage or tight temporal correlation) to prevent combinatorial false-join storms.
4. **TRE-Gated Detector Activation:** `D3` precondition detection scales its active horizon dynamically as `D5` path management drives baseline Tier-0 Reachability Exposure (TRE) down, preventing Day-1 inference self-DDoS on uncleaned legacy estates.
5. **Structural Prompt Isolation & Positional Local Aliasing:** Raw attacker-writable strings never enter the verdict prompt (replaced by typed deterministic features and tool-less quarantined summaries). All prompt and tool-returned IDs are bijectively aliased to compact positional tokens (`E01..E99`, `G01..G99`, `N01..N99`), guaranteeing **100% static FSM grammar cache hits** with mathematically impossible ID fabrication.
6. **Decoupled Semantic Contracts vs. Implementation Digests:** Breaking schema/semantic changes trigger WORLDSIM regeneration and retraining (Part IV), while routine container CVE patches clear a fast 5,000-world deterministic golden-corpus equivalence gate in CI without freezing platform security patching.

### Closed-Loop Execution Flow

1. **Ingest & Stitch:** Edge collectors normalize multi-vendor logs to OCSF v1.10.0 and resolve identities via cryptographically bound join keys.
2. **Mutate & Materialize:** Incremental CDC commits provenance-tagged edges to $G_{\text{obs}}$ and updates horizon-bounded reverse-BFS reachability and Tier-0 min-cut indices.
3. **Detect (`D1–D5`):** Flink stream processors emit Situations (`D1–D4`) and Posture Findings (`D5`), governed by per-source freshness and TRE-gated activation envelopes.
4. **Enrich & Alias:** The Enricher merges correlated OCSF windows, strips raw untrusted strings through the feature extractor/quarantined summarizer, attaches per-source freshness and APM z-scores, and assigns positional local aliases.
5. **Reason & Calibrate:** `Inkling-2-Mini-SecGraph` runs a bounded OODA loop with parameterized read-only MCP tools (including graph-audit tools); an external hierarchical calibrator scores the trace on real-distribution priors.
6. **Act & Close:** The Amazon Cedar PDP independently re-verifies graph state and executes reversible containment (`CAEP`, OAuth revocation, trust freeze) or opens CI-gated path-remediation PRs; CDC confirms permanent edge removal and updates TRE/KPIs.

### Pipeline Stage SLOs & Failure Contracts

| Pipeline Stage | Core Technology Stack | Latency / Throughput SLO | Failure & Backpressure Contract |
| --- | --- | --- | --- |
| **Canonical Telemetry Plane** | Redpanda/Kafka, Rust Vector Edge Collectors, OCSF Schema Registry | P99 normalization under 250 ms; 250k+ events/s sustained | Strict schema violations route to `ocsf.dlq.v1`; zero silent field drops; per-source DLQ & null rates stream to `pipeline.health.v1` |
| **Cross-Plane Entity Resolution** | Apache Flink (RocksDB state) + Redis Cluster Entity Cache | Under 50 ms canonical UUID lookup per event | Fallback to composite key `provider:native_id` with async stitch repair; joins restricted strictly to cryptographically bound keys (§1.2.4) |
| **Live Attack Graph (CDC)** | BloodHound OpenGraph model, CDC + Reconciliation, Neo4j Enterprise / Memgraph | P95 mutation commit under 45 s post-event receipt | Idempotent event-versioned upserts; hourly per-collector reconciliation sweeps; diffs published to `pipeline.health.v1` |
| **Reachability & Min-Cut Engine** | Incremental Reverse BFS (`H = 5`) + 15-min Unbounded Sweep + Min-Cut Worker | Horizon update under 30 s post-commit; unbounded sweep every 15 min | Emits `graph.reachability.delta.v1`; newly created nodes carry `PENDING` until unbounded pass completes |
| **Dynamic Path Detectors (`D1–D5`)** | Stateful Flink Jobs over deltas, `graph.edge_usage.v1`, preconditions, and health | `D1`/`D3` under 60 s post-commit; `D2` per-event under 1 s; `D4` under 5 min | Outputs land on `situations.v2` (`D1–D4`) and `posture.findings.v1` (`D5`); detector checkpoint/heartbeat loss triggers `D4` |
| **Situation Enricher & Aliaser** | Rust/Go Service, OpenGraph Read Replicas, OTel APM Store, Feature Extractor | Under 300 ms full enrichment + deterministic alias table generation | Fail-closed: any decision-relevant source past freshness bound forces `UNKNOWN_STALE` and hard-blocks auto-closure |
| **Reasoning Triage & Calibrator** | `Inkling-2-Mini-SecGraph` (SGLang/vLLM) + Quarantined Summarizer + External Calibrator | P95 verdict under 4.5 s (Tier-0-adjacent under 5.0 s); 100% static grammar cache hit | Timeout, tool failure, or schema fault routes to deterministic triage + human queue; never auto-closes |
| **Deterministic SOAR & Remediation** | Amazon Cedar PDP (SMT-verified) + Playbook Executors + Speculative PR Gate | Reversible identity containment under 15 s P99 at CAEP receivers | Partitioned action budgets + global ceiling; Tier-0 FIDO2 quorum lock; PDP unreachable halts all autonomous actuation |

---

## 1.2 Canonical Telemetry Plane

### 1.2.1 OCSF Version Pinning & Profile Governance

All collectors normalize raw telemetry at the edge into **Open Cybersecurity Schema Framework (OCSF)** JSON validated against the enterprise Schema Registry.

* **Pinned Target:** OCSF `v1.10.0` (exact release version and field paths locked in the Part IV Semantic Contract Manifest prior to parser builds).
* **AI & MCP Profile (`ai_operation`):** Mandatory on all LLM agent gateway and MCP Policy Enforcement Point (PEP) logs, capturing `ai_model`, `message_context`, `ai_capability` (primitive kind—tool, resource, prompt—serving system, transport, schema digest), `ai_status` (`permission_result_id`, `stop_reason_id`), and delegation-chain metadata where supported by the pinned release.
* **Zero Schema Invention:** Any vendor-specific attribute absent from the pinned OCSF release MUST map into `unmapped` with an explicit versioned registry entry—never into ad-hoc top-level keys.

### 1.2.2 Mandatory OCSF Event Classes

* **Identity & Access Control:** `Account Change [3001]`, `Authentication [3002]`, `Authorize Session [3003]`, `Entity Management [3004]`, `User Access Management [3005]`, `Group Management [3006]`.
* **Cloud, SaaS & API Control Planes:** `API Activity [6003]` (AWS CloudTrail, GCP Cloud Audit, Azure Activity, GitHub/GitLab Audit, Snowflake Access/Query History, Google Workspace Reports/Admin SDK, M365 Unified Audit/Graph), `Web Resources Activity [6001]`.
* **Endpoint, Network & Legacy Detections:** `Process Activity [1007]`, `File System Activity [1001]`, `Network Activity [4001]`, `DNS Activity [4003]`, `Detection Finding [2004]`.

### 1.2.3 Kafka / Redpanda Topic Topology & Calibration Sampling

| Topic | Payload Content | Partition Key | Retention |
| --- | --- | --- | --- |
| `telemetry.raw.<source>.v1` | Raw vendor event envelopes | `source_account_id` | 24 h hot (+ 180 d cold archive for Tier 1 reconstruction) |
| `telemetry.ocsf.normalized.v1` | Schema-validated OCSF v1.10.0 records | `canonical_actor_uuid` | 30 d hot |
| `telemetry.ocsf.identity_cdc.v1` | Identity/IAM/OAuth/MCP mutations (`3001`, `3004–3006`, mutating `6003`) | `target_canonical_id` | 30 d hot |
| `graph.edge_usage.v1` | OCSF events projected to ESR `usage_events` with cryptographic lineage tokens | `to_node_id` | 14 d hot |
| `graph.reachability.delta.v1` | Per-node reachability state, hop, and min-cut transitions | `node_id` | 30 d hot |
| `pipeline.health.v1` | Per-source lag, DLQ rate, parser null-rate, poll status, reconciliation diffs, canary timings | `source` | 30 d hot |
| `telemetry.apm.anomalies.v1` | OpenTelemetry rolling z-scores (bandwidth, unique object reads, query latency, error bursts) | `canonical_id` | 14 d hot |
| `situations.v2` | Correlated `D1–D4` Situations (enriched + aliased) | `situation_uid` | 1 y |
| `posture.findings.v1` | `D5` exposure drift findings, TRE gate signals, and min-cut remediation queues | `path_cluster_id` | 1 y |
| `soar.proposals.v1` / `soar.decisions.v1` | Re-hydrated model proposals, calibrator scores, and Cedar PDP decisions | `situation_uid` | 7 y (WORM mirror) |
| `analyst.feedback.v1` | Dual-adjudicated overrides, missed evidence, and random auto-close audit labels | `situation_uid` | 7 y |
| `worldsim.drift_calibration.v1` | **v2.1 Addition:** Topology-preserving anonymized production log-drift & collector-fault telemetry | `source` | 90 d |

* **Mandatory Lag & Integrity Metadata:** Every normalized record MUST populate `metadata.extensions.raw_sha256`, `metadata.extensions.source_event_time`, and `metadata.extensions.source_received_at` so per-source lag is deterministically computable for every event.
* **Closing the WORLDSIM Sim-to-Real Gap (`worldsim.drift_calibration.v1`):** A dedicated privacy-preserving tap samples 0.1% of benign production background activity distributions (rate histograms, real vendor pagination/out-of-order bursts, actual `D4` collector failure signatures) stripped of PII via HMAC structural hashing, feeding continuous empirical calibration back into WORLDSIM's Collector Models and Activity Models (Part II).

### 1.2.4 Cross-Plane Entity Resolution (Cryptographic-Only Join Invariant)

A stateful Apache Flink job (RocksDB backend + Redis read-through cache, under 50 ms P99) maintains the authoritative **Principal Resolution Table** mapping heterogeneous native identifiers to immutable `canonical_actor_uuid` values:

* **Permitted Join Keys (Cryptographically or Authoritatively Bound Only):** IdP immutable Object IDs; SAML `NameID` / OIDC `(iss, sub)` pairs; HRIS-authoritative corporate employee ID; AWS Role ARN paired with IdP-asserted `sts:SourceIdentity`; GCP Service Account `uniqueId`; GitHub Enterprise numeric `actor_id`; SPIFFE SVID URI; OAuth 2.1 `client_id` + issuer; Hardware TPM 2.0 Attestation Key (AK) fingerprint.
* **Strictly Prohibited Join Keys (Stored as Unindexed Attributes Only):** AWS `RoleSessionName`, user display names, raw email display headers, Git commit `author.name`/`author.email`, HTTP `User-Agent`, Kubernetes pod annotations from unprivileged namespaces, and every field listed in the Part IV **Attacker-Writable Field Registry**.
* **Explicit Non-Collapsing Ambiguity Modeling:** Shared service accounts, federated break-glass roles, and multi-identity contractors are never silently merged; they are materialized as explicit `SHARED_BY` and `ALIAS_OF` graph edges carrying `resolution_confidence`.
* **Repair Auditing:** Every retroactive merge or split emits a repair record to `pipeline.health.v1`; any merge/split touching a node whose status is not `UNREACHABLE` immediately raises a **`D4` Ingestion Integrity** Situation.

---

## 1.3 Live Cross-Domain Attack Graph (BloodHound OpenGraph Engine)

### 1.3.1 Data Model & Mandatory Edge Provenance + Lineage Schema

$G_{\text{obs}}$ implements the **BloodHound OpenGraph** schema: nodes carry a unique `id`, 1–3 semantic `kinds`, and flat primitive `properties` (no nested maps); directed edges carry `edge_id`, `start`, `end`, `kind`, and flat primitive `properties`. Every edge in $G_{\text{obs}}$ MUST carry nine mandatory metadata properties:

| Edge Property | Type | Semantic Meaning & Operational Role |
| --- | --- | --- |
| `producing_collector` | `string` | Collector ID from the Part IV Collector Models contract |
| `created_event_uid` | `string` | OCSF UID of the creating mutation event (if observed within retention; else empty string) |
| `first_observed_at` | `timestamp` | UTC timestamp when CDC first committed the edge |
| `last_confirmed_at` | `timestamp` | UTC timestamp of most recent full reconciliation sweep confirming edge existence |
| `source_lag_at_commit_s` | `int64` | Measured per-source ingestion lag (seconds) at edge commit time |
| `is_control_edge` | `bool` | Authoritative traversal/privilege-control flag from the Edge Semantics Registry (ESR) |
| `lineage_class` | `enum` | **v2.1 Addition:** `LINEAGE_SPECIFIC` (1:1 identity/token edge; 7-day `D2` TTL) or `SHARED_HUB` (high-fanout role/runner/group; strict session-lineage required) |
| `change_provenance_state` | `enum` | `TICKETED_SPECULATIVE_PASS` | `TICKETED_UNVERIFIED` | `CLICKOPS_UNPROVENANCED` | `LEGACY_BASELINE` |
| `registry_version` | `string` | Semantic version of the ESR under which control and lineage semantics were assigned |

### 1.3.2 Edge Semantics Registry (ESR) & Collector Models

Node kinds, edge kinds, native source API objects, creating/removing events, `usage_events` mappings, `is_control_edge` flags, `lineage_class` assignments, hub-fanout thresholds, and attacker-writable field mappings are defined centrally in the **Edge Semantics Registry (ESR)**. Collector poll intervals, delivery mechanics, required read scopes, known API blind spots, retention ceilings, freshness bounds, and failure modes are defined in **Collector Models**. Both contracts are version-pinned in Part IV and consumed identically by production services and WORLDSIM.

### 1.3.3 Multi-Domain Collector, CDC & Canary-Edge Architecture

| Domain | Collector & CDC Mechanism | Core OpenGraph Node `kinds` | Critical Control Edge `kinds` (`lineage_class`) |
| --- | --- | --- | --- |
| **Okta** | OpenHound Okta Collector + Event Hooks CDC | `IDPUser`, `IDPGroup`, `OAuthApp`, `OAuthGrant`, `RecoveryChannel` | `HAS_OAUTH_SCOPE` (`LINEAGE_SPECIFIC`), `CAN_SSO_RECOVER` (`LINEAGE_SPECIFIC`), `MEMBER_OF` (`SHARED_HUB`), `CAN_CONSENT_APP` (`LINEAGE_SPECIFIC`) |
| **Entra ID / M365** | AzureHound + Graph Delta Queries / Unified Audit CDC | `IDPUser`, `IDPGroup`, `AzureServicePrincipal`, `OAuthGrant` | `HAS_OAUTH_SCOPE`, `OWNS_OAUTH_APP`, `CAN_SSO_RECOVER`, `MEMBER_OF` (`SHARED_HUB`) |
| **Google Workspace** | Custom Collector (Admin SDK Directory + Reports API CDC) | `IDPUser`, `OAuthApp`, `OAuthGrant`, `DelegatedMailbox` | `HAS_OAUTH_SCOPE` (`LINEAGE_SPECIFIC`), `CAN_SSO_RECOVER` (`LINEAGE_SPECIFIC`) |
| **Cloud IAM (AWS/GCP/Azure)** | Custom Auth-Details Collectors + CloudTrail/EventBridge, Pub/Sub, Activity CDC | `AWSRole`, `AWSPolicy`, `GCPServiceAccount`, `KMSKey`, `IaCStateBucket` | `CAN_ASSUME_ROLE` (`SHARED_HUB` if multi-principal), `CAN_PASS_ROLE`, `CAN_WRITE_IAC_STATE`, `CAN_DECRYPT_SECRET`, `FEDERATES_FROM_OIDC` |
| **GitHub / GitLab / Buildkite** | OpenHound GitHub + Org Webhooks; custom ESR collectors for GitLab/Buildkite | `GHOrg`, `GHRepo`, `GHWorkflow`, `GHOrgSecret`, `DeployKey`, `BuildRunner` | `CAN_APPROVE_PR`, `CAN_MODIFY_WORKFLOW`, `WRITES_SECRETS`, `RUNS_AS_CLOUD_ROLE` (`SHARED_HUB`) |
| **Data Platforms** | Snowflake / Databricks / BigQuery Information Schema + Access History CDC | `SnowflakeRole`, `SnowflakeUser`, `ExternalStage`, `PIITable` | `GRANTED_ROLE`, `CAN_EXPORT_STAGE`, `READS_PII_TABLE` |
| **AI & MCP Control Planes** | Custom MCP Gateway Registry & Envoy PEP CDC | `LLMAgent`, `MCPServer`, `MCPTool`, `ModelEndpoint`, `VectorStore` | `INVOKES_MCP_TOOL`, `INHERITS_DELEGATED_SCOPE` (`LINEAGE_SPECIFIC`), `WRITES_RAG_CORPUS`, `CAN_MODIFY_SYSTEM_PROMPT` |
| **Help Desk & Vendors** | Custom ITSM Reset Authority + Vendor Integration Inventory Collectors | `HelpDeskProvider`, `VendorIntegration`, `VendorTokenStore` | `CAN_SSO_RECOVER` (`SHARED_HUB` — requires ticket/session proof), `HAS_OAUTH_SCOPE` |
| **Cross-Domain Bridges** | Deterministic Entity Stitcher (derived edges recording input edge IDs & slowest input freshness) | `CanonicalIdentity` | `MAPS_TO_CANONICAL_ID`, `MAILBOX_RESETS_SSO` (`LINEAGE_SPECIFIC`), `OIDC_TRUSTS_REPO` |

* **Scheduled Synthetic Canary Edges:** Each collector domain executes an automated canary lifecycle (creating and revoking a benign, isolated canary OAuth grant, role trust, or repository collaborator on a randomized 15–60 minute cadence). End-to-end observation latency from canary creation to $G_{\text{obs}}$ commit directly drives measured Shadow Trust Discovery Latency (STDL) and **`D4` freshness alerting**.

### 1.3.4 Graph Storage, Tier-0 Registry & Incremental Reachability Engine

* **Cluster Topology:** High-availability **Neo4j Enterprise** (or **Memgraph** for sub-millisecond in-memory traversal) configured as one dedicated **CDC Writer Primary** plus horizontally scaled **Read Replicas** serving the Enricher, Speculative PR Gatekeeper, and read-only MCP tool server.
* **Expanded Immutable Tier-0 Registry:** Owned by an independent Security Architecture & Risk function (dual cryptographic sign-off required for mutations; versioned in Part IV). Encompasses: IdP admin planes & sync engines, AD DCs & AD CS, KMS/HSM roots, CI/CD signing infrastructure, IaC state backends, production Tier-0 databases, hypervisor/control-plane consoles, backup infrastructure, EDR/MDM management planes, PAM vaults, authoritative DNS/registrars, help-desk reset tooling, ZTNA brokers, Kubernetes API control planes, SOC reasoning (`Inkling-2-Mini-SecGraph`) & Cedar PDP pipelines, and production AI agent orchestrators.
* **Two-Tier Reachability & Min-Cut Computation:**
1. **Incremental Horizon-Bounded Reverse BFS (`H = 5`):** Triggered synchronously on every CDC batch commit (target under 30 s). Control-edge insertion $u \to v$ relaxes $u$ to $d(v) + 1$ and propagates backward if $d(v) \lt 5$; edge deletion marks ancestors within horizon dirty and recomputes local reverse BFS.
2. **Unbounded Reachability & Minimum Edge-Cut Sweep (Every 15 min + On-Demand):** Executes full reverse reachability from `Tier0Asset` nodes to separate `BEYOND_HORIZON` (distance 6 or greater) from truly `UNREACHABLE` principals, and computes the **global and per-cluster Tier-0 minimum edge cut** (`on_min_cut` flag) via unit-capacity / business-weighted max-flow min-cut.


* **Materialized Node Reachability Object:**

```json
"tier0_reachability": {
  "status": "REACHABLE_WITHIN_HORIZON | BEYOND_HORIZON | UNREACHABLE | PENDING | UNKNOWN_STALE",
  "hops": 2,
  "horizon": 5,
  "nearest_tier0_id": "github_org:corp-prod-deploy-keys",
  "on_min_cut": true,
  "computed_at": "2026-12-10T03:18:20Z",
  "inputs_max_source_lag_s": 412,
  "stale_blocking_sources": []
}

```

* `UNKNOWN_STALE` is forced deterministically whenever *any* edge on a node's active path—or *any* collector capable of emitting an inbound control edge to that node class—exceeds its per-source freshness bound or has an open domain-wide `D4` fault.
* Every state, hop, or min-cut transition publishes an immutable delta event to `graph.reachability.delta.v1`.

### 1.3.5 Read-Replica Path Explanation Query

Executed by the Enricher and the `opengraph.check_tier0_chokepoints` MCP tool:

```cypher
// Best control-edge paths from principal to any Tier-0 asset within horizon H=5
MATCH (n {id: $node_id})
MATCH (t:Tier0Asset)
MATCH p = shortestPath((n)-[*1..5]->(t))
WHERE ALL(r IN relationships(p) WHERE r.is_control_edge = true)
RETURN
  t.id AS tier0_target,
  length(p) AS hops,
  [x IN nodes(p) | {id: x.id, kinds: labels(x)}] AS node_chain,
  [r IN relationships(p) | {
    edge_id: r.edge_id,
    kind: type(r),
    lineage_class: r.lineage_class,
    producing_collector: r.producing_collector,
    first_observed_at: r.first_observed_at,
    last_confirmed_at: r.last_confirmed_at,
    source_lag_at_commit_s: r.source_lag_at_commit_s,
    change_provenance_state: r.change_provenance_state
  }] AS edge_chain
ORDER BY hops ASC
LIMIT $k

```

### 1.3.6 Speculative Graph Gating (Pre-Merge CI/CD)

1. Every Terraform (`terraform plan -json`), Pulumi preview, Crossplane manifest, Kubernetes RBAC diff, or IAM/OAuth policy Pull Request invokes the **Speculative Graph Gatekeeper**.
2. The Gatekeeper translates proposed resource diffs through the pinned ESR into node/edge mutations and applies them against an isolated copy-on-write snapshot of an OpenGraph Read Replica.
3. It recomputes both horizon-bounded and unbounded reachability plus the local Tier-0 minimum edge cut across the affected subgraph.
4. **Hard Merge Block Criteria** (path counts are explicitly never used):
* **(a) Reachability Creation:** Any non-Tier-0 principal transitions from `UNREACHABLE` to `REACHABLE_WITHIN_HORIZON` or `BEYOND_HORIZON`;
* **(b) Min-Cut Erosion:** The Tier-0 minimum edge-cut cardinality decreases; OR
* **(c) Cross-Trust NHI Escalation:** A Non-Human Identity or MCP agent acquires a new transitive control edge across trust boundaries.


5. Failing PRs render the exact proposed control chain inline. Break-glass overrides require a dual-signed, time-boxed Risk Acceptance (maximum 30 days) persisted directly as an edge property and continuously tracked by `D5`.

---

## 1.4 Dynamic Path Detectors (`D1–D5`)

All five detectors read the pinned ESR and Collector Models contracts. `D1–D4` emit structured Situations onto `situations.v2`; `D5` emits posture and remediation findings onto `posture.findings.v1`.

### `D1` — Path Creation

* **Input Stream:** `graph.reachability.delta.v1` joined with `telemetry.ocsf.identity_cdc.v1` and CI/ITSM provenance metadata.
* **Trigger Conditions:** Fires when any non-Tier-0 principal transitions from `UNREACHABLE` to `REACHABLE_WITHIN_HORIZON` or `BEYOND_HORIZON`, reduces its shortest hop distance to Tier-0, or newly enters the Tier-0 minimum edge cut.
* **Context Assembled:** Causing edge IDs with full collector provenance, creating actor/channel, linked ITSM ticket and CI PR metadata, whether the mutation passed §1.3.6 speculative gating (flagging out-of-band ClickOps immediately), and deterministic min-cut remediation candidates.
* **Triage Objective:** Distinguish legitimate, authorized infrastructure/vendor changes (`BENIGN_POSITIVE`) from unauthorized shadow integrations or active attacker privilege planting (`TRUE_POSITIVE`).

### `D2` — Path Traversal (v2.1 Hub-Node Fanout & Lineage-Constrained Engine)

* **Input Stream:** `graph.edge_usage.v1` (OCSF activity mapped via ESR `usage_events`, enriched with cryptographic session/delegation lineage attributes).
* **Stateful Multi-Day Chaining with Hub-Node Protection:** A Flink keyed process function tracks progressive movement along control edges toward Tier-0 while enforcing **strict lineage-class partitioning** to eliminate combinatorial false-join storms at high-fanout hub nodes (e.g., shared CI runners, broad IdP admin groups, enterprise help-desk portals):

| Edge `lineage_class` (from ESR) | Example Control Edges | Stateful Chain TTL | Required Continuity Proof to Extend Chain $(a \to b) \implies (b \to c)$ |
| --- | --- | --- | --- |
| **`LINEAGE_SPECIFIC`** | `HAS_OAUTH_SCOPE` (single mailbox), `MAILBOX_RESETS_SSO` (same user), `INHERITS_DELEGATED_SCOPE` (specific agent task) | **7 days** (captures slow-burn multi-day dwell) | Target principal identity match ($b = b'$) + causal timestamp ordering ($t_2 \ge t_1$) |
| **`SHARED_HUB`** | `RUNS_AS_CLOUD_ROLE` (shared CI runner), `MEMBER_OF` (broad admin group), `CAN_SSO_RECOVER` (shared help-desk portal) | **15 minutes** (unless cryptographically linked, then up to **24 hours**) | MUST match at least one cryptographic/authoritative continuity invariant: (1) shared `session_uid` or OIDC `jti` parent-child chain, (2) RFC 8693 `act` delegation claim containing actor $a$, (3) AWS `sts:SourceIdentity` propagation, or (4) verified ITSM reset-ticket linkage referencing principal $a$ |

* **RocksDB State Guardrails:** Enforce a hard per-hub active-chain cap (e.g., 10,000 open lineage keys per `SHARED_HUB` node with LRU eviction of unlinked entries) and emit a `D4` telemetry warning if any node's runtime fanout exceeds its ESR `hub_fanout_threshold` (auto-promoting misclassified `LINEAGE_SPECIFIC` edges to `SHARED_HUB` protection until ESR review).
* **Trigger Conditions:** Fires when a verified traversal chain advances at least one step closer to Tier-0 AND satisfies any of: (a) traverses an edge with `first_observed_at` under 72 hours old, (b) reaches `hops` of 2 or fewer, (c) crosses a `clean_source_violation` boundary, or (d) touches a synthetic canary principal/edge.

### `D3` — Path Precondition Change (v2.1 TRE-Gated Phased Activation)

* **Input Stream:** `telemetry.ocsf.identity_cdc.v1` and `Authentication [3002]` joined to materialized `tier0_reachability` attributes.
* **Precondition Triggers (ESR-Defined):** MFA factor reset/enrollment, recovery-channel modification, help-desk password reset, new device registration, new OAuth app consent, login from anomalous/new ASN, or PIM/JIT privilege elevation.
* **TRE-Gated Rollout Envelope (Eliminating Day-1 Self-DDoS):** Rather than blindly firing `D3` across all horizon-5 principals on Day 1—when legacy enterprises commonly exhibit 30–70% baseline TRE—the `D3` Flink operator reads the daily signed **`D5` TRE Gate Phase** dynamically:

| `D5` Measured Estate TRE | Active `D3` Phase | Active Principal Scope | Noise-Suppression Gate on Routine Triggers (PIM/JIT, New ASN) |
| --- | --- | --- | --- |
| **TRE at or above 15%** (Day-1 / Legacy) | `PHASE_1_TIGHT` | `hops` of 2 or fewer OR `on_min_cut == true` | Routine PIM/JIT and New-ASN fire ONLY if co-occurring with unmanaged device, `trust_edge_age_hours` under 72 h, or active `D1`/`D2` chain |
| **TRE 5% to under 15%** (Remediation) | `PHASE_2_EXPANDED` | `hops` of 3 or fewer OR `on_min_cut == true` OR privileged NHI | New-ASN gated on geo-velocity or unmanaged device; all MFA/recovery/OAuth triggers unconditional |
| **TRE under 5%** (Steady-State Clean) | `PHASE_3_FULL_HORIZON` | Full `REACHABLE_WITHIN_HORIZON` (`hops` of 5 or fewer) | All ESR precondition triggers active across full horizon |

### `D4` — Ingestion Integrity (Self-Auditing Telemetry Plane)

* **Input Stream:** `pipeline.health.v1`, scheduled canary-edge timings, hourly reconciliation diffs, entity-resolution repair logs, and Flink detector heartbeats.
* **Trigger Conditions:** Fires within 5 minutes when: (1) any source exceeds its Collector Model freshness bound; (2) a synthetic canary edge is missed beyond bound; (3) hourly reconciliation adds or removes edges missed by real-time CDC beyond tolerance; (4) an entire edge kind drops to zero domain-wide (collector OAuth/IAM permission drift); (5) an entity-resolution merge/split touches a non-`UNREACHABLE` node; (6) DLQ rate or parser null-rate spikes above 3-sigma; or (7) cross-collector derived bridges disagree.
* **Fail-Closed Effect:** Immediately propagates `UNKNOWN_STALE` across affected graph regions, attaches the active `D4` `situation_uid` to all overlapping `D1–D3` Situations, routes triage to tier `TA` (Graph Audit), and hard-blocks Cedar `AutoCloseSituation`.

### `D5` — Exposure Drift (Posture & Path-Management Driver)

* **Input:** Daily signed $G_{\text{obs}}$ snapshot + unbounded reachability & min-cut engine.
* **Computations:** Estate-wide **Tier-0 Reachability Exposure (TRE)**, global Tier-0 minimum edge-cut cardinality, reachable principals segmented by type (human, NHI, OAuth, MCP agent), overdue signed risk acceptances, and the authoritative `D3` TRE Gate Phase (`PHASE_1_TIGHT` / `PHASE_2_EXPANDED` / `PHASE_3_FULL_HORIZON`).
* **Output:** Publishes prioritized path clusters to `posture.findings.v1` driving §1.7 permanent closure; never pages SOC triage unless correlated with an active `D1–D3` Situation.

---

## 1.5 Situation Assembly, Structural Prompt Isolation & Positional Local Aliasing

### Stage A — Stateful Situation Aggregation (Flink CEP)

A Flink Complex Event Processing (CEP) engine aggregates correlated OCSF anomalies across a sliding 15-minute burst window keyed by `canonical_actor_uuid` and `shared_resource_uid`, merging co-occurring `D1–D4` detector emissions touching shared principals or path IDs into a single deduplicated **Situation** (preserving multi-day `D2` traversal chains intact). A Situation carries an array of `trigger_types`.

### Stage B — Attacker-Writable Field Isolation & Quarantined Summarization

Fields listed in the Part IV **Attacker-Writable Field Registry** (HTTP headers, User-Agents, DNS labels, filenames, CLI strings, Git commit text, OAuth app descriptions, email subjects/bodies) **never enter the verdict model prompt as raw strings**:

1. **Deterministic Feature Extractor:** Computes typed, non-textual security features per field: `length`, `shannon_entropy`, `unicode_script_mix`, `encoded_payload_flags` (base64/hex/URL depth), `ioc_match_ids`, `lookalike_distance_to_known_good`, `instruction_likeness_score` (trained classifier), and assigns a reference ID.
2. **Quarantined Summarizer (On-Demand Only):** When semantic interpretation of free text is required (e.g., an unusual PR description or ITSM ticket note), the Enricher calls an isolated, tool-less, verdict-less summarizer model (`secgraph-summarizer`) over a constrained JSON schema, tagging the resulting summary explicitly as `tainted: true`.

### Stage C — Deterministic Positional Local Aliasing (v2.1 Static Grammar Enabler)

To guarantee mathematically impossible evidence fabrication **without** destroying inference latency via per-request UUID grammar recompilation:

1. **Bijective Alias Map Generation:** Before prompt serialization, the Enricher assigns deterministic, contiguous positional aliases to every identifier present in the Situation payload:
* `E01..E99` — Correlated OCSF event UIDs
* `G01..G99` — OpenGraph `edge_id` values
* `N01..N99` — OpenGraph `node_id` / canonical principal IDs
* `U01..U99` — Untrusted content feature references
* `D01..D19` — Open `D4` integrity situation references


2. **Monotonic Extension Across OODA Tool Calls:** Whenever `Inkling-2-Mini-SecGraph` invokes a read-only MCP tool during the **Orient** phase, the Orchestrator intercepts the tool return, appends any newly discovered UIDs monotonically to the Situation's `alias_map` (e.g., `E04`, `G04`, `G05`), and exposes only the compact aliases alongside structured metadata to the model.
3. **100% Static FSM Cache + Deterministic Re-Hydration:** The inference engine enforces **one single pre-compiled static JSON grammar** accepting regex-bounded alias tokens (`^E[0-9]{2}$`, `^G[0-9]{2}$`, etc.)—achieving a **100% grammar cache hit rate** across all requests. Immediately post-decode, the Orchestrator verifies every emitted alias exists in the active `alias_map` (bounds check rejecting out-of-range indices as schema faults) and deterministically re-hydrates all aliases back into full canonical UIDs before Cedar PDP handoff and WORM ledger archival.

### Stage D — Enriched Situation Payload Schema (`v2.1.0`)

```json
{
  "payload_schema_version": "2.1.0",
  "situation_uid": "sit_20261210_99482a10",
  "trigger_types": ["D2_PATH_TRAVERSAL", "D1_PATH_CREATION"],
  "tre_gate_phase": "PHASE_2_EXPANDED",
  "window_start_utc": "2026-12-10T03:12:00Z",
  "window_end_utc": "2026-12-10T03:18:42Z",
  "primary_event": {
    "alias": "E01",
    "ocsf_class_uid": 6003,
    "actor_alias": "N01",
    "actor_kind": "OAuthApp",
    "observed_action": "google_workspace.gmail.messages.list_bulk"
  },
  "correlated_ocsf_events": [
    { "alias": "E02", "class_uid": 3001, "source": "okta", "action": "recovery_challenge.email_sent", "target_alias": "N02" },
    { "alias": "E03", "class_uid": 6003, "source": "github_enterprise", "action": "actions.org_secrets.list", "actor_alias": "N02" }
  ],
  "path_context": {
    "tier0_reachability": {
      "status": "REACHABLE_WITHIN_HORIZON",
      "hops": 2,
      "horizon": 5,
      "nearest_tier0_alias": "N04",
      "on_min_cut": true
    },
    "best_path": [
      {
        "alias": "G01",
        "edge_kind": "HAS_OAUTH_SCOPE:mail.read",
        "from_alias": "N01",
        "to_alias": "N02",
        "lineage_class": "LINEAGE_SPECIFIC",
        "producing_collector": "google_workspace_custom",
        "first_observed_at": "2026-12-09T13:02:11Z",
        "created_event_alias": "E04",
        "source_lag_at_commit_s": 640
      },
      {
        "alias": "G02",
        "edge_kind": "CAN_SSO_RECOVER",
        "from_alias": "N02",
        "to_alias": "N03",
        "lineage_class": "LINEAGE_SPECIFIC",
        "producing_collector": "okta_openhound",
        "first_observed_at": "2025-03-02T09:11:40Z",
        "created_event_alias": null,
        "source_lag_at_commit_s": 52
      },
      {
        "alias": "G03",
        "edge_kind": "WRITES_SECRETS",
        "from_alias": "N03",
        "to_alias": "N04",
        "lineage_class": "SHARED_HUB",
        "producing_collector": "github_openhound",
        "first_observed_at": "2024-11-20T16:40:03Z",
        "created_event_alias": null,
        "source_lag_at_commit_s": 31
      }
    ],
    "traversal_chain": [
      { "step": 1, "edge_alias": "G01", "usage_event_alias": "E01", "lineage_proof": "DIRECT_IDENTITY_MATCH", "t": "2026-12-10T03:12:07Z" },
      { "step": 2, "edge_alias": "G02", "usage_event_alias": "E02", "lineage_proof": "DIRECT_IDENTITY_MATCH", "t": "2026-12-10T03:14:51Z" }
    ],
    "trust_edge_age_hours": 14.3,
    "clean_source_violation": true,
    "change_provenance": { "linked_ticket": null, "linked_pr": null, "speculative_gate_result": "NOT_EVALUATED_CLICKOPS" }
  },
  "source_freshness": [
    { "source": "google_workspace", "lag_seconds": 640, "freshness_bound_seconds": 5400, "status": "FRESH" },
    { "source": "okta", "lag_seconds": 40, "freshness_bound_seconds": 300, "status": "FRESH" },
    { "source": "github_enterprise", "lag_seconds": 55, "freshness_bound_seconds": 600, "status": "FRESH" }
  ],
  "ingestion_health": { "open_d4_aliases": [], "canary_status": "OK" },
  "apm_context": { "api_bandwidth_z": 0.35, "unique_object_read_z": 16.2, "geo_velocity_anomaly": true },
  "untrusted_content_features": [
    {
      "alias": "U01",
      "field": "user_agent",
      "source_event_alias": "E01",
      "features": { "length": 118, "entropy": 4.1, "instruction_likeness": 0.02, "lookalike_of": null }
    }
  ],
  "actor_flags": { "probationary": false, "canary_touched": false, "vendor_held_grant": true },
  "pre_triage_policy": {
    "auto_close_permitted": false,
    "routing_tier": "T1_TIER0_ADJACENT",
    "reasoning_effort": 0.70,
    "max_tool_calls": 5
  }
}

```

---

## 1.6 Reasoning Triage Loop (OODA), Output Contract & Calibration Interface

`Inkling-2-Mini-SecGraph` executes a strictly bounded four-phase **OODA** cycle over the aliased Situation payload:

1. **Observe:** Inspect normalized OCSF events, OpenGraph paths, per-source freshness, APM z-scores, and untrusted-content feature vectors.
2. **Orient (Bounded Read-Only Tooling):** Within the deterministic routing tier's budget (1–5 calls), invoke parameterized read-only MCP tools (neighborhood expansion, Tier-0 choke points, 24h OCSF timeline, OAuth grant metadata, APM baseline, edge provenance, collector health, graph diff, and min-cut remediation candidates). Returned identifiers are monotonically aliased by the Orchestrator.
3. **Decide (Competing Hypotheses & Graph Trust Audit):** Formulate at least two explicit hypotheses ($H_1$ adversarial vs. $H_0$ benign/operational) citing exact supporting, refuting, and absent-expected evidence aliases, alongside a mandatory `ingestion_assessment` auditing whether $G_{\text{obs}}$ is `TRUSTED`, `DEGRADED`, or `UNTRUSTED`.
4. **Act-Proposal (Zero Direct Actuation):** Emit a static-grammar-constrained verdict JSON proposal. The model holds zero write credentials and emits no downstream-consumed confidence score.

### Verdict Output Schema (`v2.1.0` — Pre-Rehydration Aliased Wire Format)

```json
{
  "verdict_schema_version": "2.1.0",
  "situation_uid": "sit_20261210_99482a10",
  "triage_class": "TRUE_POSITIVE",
  "severity": "CRITICAL",
  "hypotheses": [
    {
      "id": "H1",
      "statement": "Vendor-held OAuth token used to traverse mail-recovery path toward CI/CD signing",
      "supporting": ["E01", "E02", "G01", "G02"],
      "refuting": [],
      "status": "SUPPORTED"
    },
    {
      "id": "H0",
      "statement": "Scheduled vendor mailbox sync with coincidental user-initiated recovery",
      "supporting": [],
      "refuting": ["E02", "G01"],
      "absent_expected_evidence": ["no linked change ticket", "no prior recovery events in 90d"],
      "status": "REFUTED"
    }
  ],
  "decisive_evidence": ["G01", "E02"],
  "ingestion_assessment": { "graph_trust": "TRUSTED", "suspected_faults": [], "affected_sources": [] },
  "path_assessment": {
    "path_change_authorized": "NO",
    "remediation_candidates_ranked": ["G01", "G02"],
    "remediation_rationale_code": "MIN_CUT_CLICKOPS_VENDOR_EDGE"
  },
  "proposed_action_ladder": [
    "THROTTLE_INTEGRATION_EGRESS",
    "REVOKE_OAUTH_CLIENT",
    "EMIT_CAEP_SESSION_REVOKED",
    "FREEZE_GITHUB_OIDC_TRUST_MUTATIONS"
  ],
  "open_questions": []
}

```

### Orchestrator Re-Hydration, Calibration & Cedar Handoff Contract

* **Deterministic Re-Hydration & Audit Record:** The Orchestrator validates every emitted alias against the active `alias_map` bounds, re-hydrates aliases into full canonical UIDs (`evt_99482a10`, `edge:e_88211`, etc.), and persists the re-hydrated structured evidence pointers to `soar.proposals.v1` as the immutable legal audit record (treating raw chain-of-thought solely as analyst narrative due to looped-model monitorability caveats).
* **Hierarchical External Calibration Interface:** The re-hydrated verdict, trace structure features (hypothesis balance, tool calls, evidence coverage, graph-trust state), and verified payload features feed the external **`secgraph-calibrator`** (Part II §2.6 / Part III). To prevent overfitting on rare `D1`/`D2` real-world True Positives, the calibrator uses **pooled hierarchical Bayesian / Beta-calibrated Platt scaling** across trigger classes during low-sample regimes—graduating any individual trigger class to per-trigger isotonic regression only once it exceeds $n_{\text{TP}} \ge 100$ real adjudicated cases—and outputs `calibrator_score_bp` (`0–10000`) to Cedar.
* **Independent Cedar Verification:** Cedar's trusted context builder discards all unverified model assertions and independently queries OpenGraph read replicas, freshness registries, and partitioned action budgets before permitting execution.

---

## 1.7 Path Management Loop (Closing Paths Permanently)

Alert containment stops an active session; the Path Management Loop eliminates the underlying attack graph geometry permanently:

1. **Deterministic Candidate Generation:** For every `D1` Situation and `D5` exposure cluster, `graph.get_path_remediation_candidates` computes minimum edge cuts separating the exposed principals from `Tier0Asset` nodes, annotated with edge owner, 30-day usage frequency, and linked tickets.
2. **Advisory Business-Impact Ranking:** `Inkling-2-Mini-SecGraph` ranks candidate cut edges by operational safety and authorization provenance (advisory only).
3. **Cedar-Gated Proposal & Execution:**
* `OpenPathRemediationPR` is permitted without human quorum: generates an automated Terraform/Pulumi/IdP IaC pull request or ITSM change ticket requiring human merge approval.
* `RevertEdgeCreation` is permitted autonomously *only* for non-Tier-0 resources when Cedar independently confirms `trigger_d1 == true`, `change_authorized == false` (no valid ticket/PR provenance), and `revert_is_reversible == true`.


4. **Speculative Gate Verification:** Every remediation PR passes §1.3.6 Speculative Graph Gating, proving the cut severs Tier-0 reachability for the target principals without introducing secondary paths.
5. **CDC-Confirmed Closure:** A `D1`/`D5` finding transitions to `CLOSED` **only** when production CDC observes the edge deletion in $G_{\text{obs}}$ and the reachability engine emits the corresponding `graph.reachability.delta.v1` transition to `UNREACHABLE`.
6. **TRE Feedback to `D3`:** As permanent closures push daily `D5` TRE below the 15% and 5% thresholds, `D3` automatically promotes across `PHASE_1_TIGHT` → `PHASE_2_EXPANDED` → `PHASE_3_FULL_HORIZON`.

---

## 1.8 Detection, Path-Management & Implementation-Parity KPIs (v2.1)

| KPI | Formal Definition | Target SLO / Operational Bound |
| --- | --- | --- |
| **Tier-0 Reachability Exposure (TRE)** | Fraction of non-Tier-0 principals with any reachable path (`REACHABLE_WITHIN_HORIZON` or `BEYOND_HORIZON`) to `Tier0Asset` | Monotonic sprint reduction toward 0 (Clean Source); drives `D3` phase gates + min-cut trend |
| **`D1` Path Creation Latency** | Synthetic canary edge creation → `D1` Situation emitted | P50 under 2 min; P99 under `source_freshness_bound + 2 min` |
| **`D2` Traversal Latency & Hub False-Join Rate** | Usage event receipt → chain extension; fraction of `SHARED_HUB` joins failing lineage adjudication | P99 latency under 5 s; `SHARED_HUB` false-join rate under 1.0% |
| **`D4` Ingestion Integrity Latency** | Fault onset (canary miss / reconciliation drift / permission loss) → `D4` Situation + `UNKNOWN_STALE` propagation | P99 under 10 min |
| **Path Remediation Lead Time** | `D1`/`D5` path opened → CDC-confirmed `UNREACHABLE` closure | Tier-0 1-hop paths under 24 h; multi-hop paths per risk tier SLA |
| **Auto-Close Precision** | Fraction of randomly sampled auto-closed Situations verified benign on dual-analyst audit | At least 99.5% on unbiased random audit sample |
| **Critical Miss Bound** | 95% Clopper-Pearson upper bound on Tier-0 critical false-negative rate (shadow + Gate 1) | Declared upper bound of 0.1% or lower ($n \ge 3,000$ critical slice) |
| **Decidable-Arm `INDETERMINATE` Rate** | Fraction of non-stale, decidable Situations routed as `INDETERMINATE` (anti-punt-collapse guard) | Under 5.0% on decidable arms (tracked per checkpoint in Gate 1 & shadow mode) |
| **Static Alias Grammar Cache Hit Rate** | Fraction of verdict inferences hitting pre-compiled static alias FSM without CPU recompilation | **100.0%** across all production inference turns |
| **Implementation Parity CI Gate** | Behavioral equivalence of enriched payloads across 5,000 golden WORLDSIM worlds on container image updates | **100% invariant parity** enables zero-retrain OS/CVE container patching; semantic diffs trigger Part IV regeneration |