# TECHNICAL PROJECT SPECIFICATION (v2.1): DYNAMIC IDENTITY PATH MANAGEMENT & DETECTION — PRODUCTION TELEMETRY PLANE, LIVE ATTACK GRAPH, `INKLING-2-MINI-SECGRAPH` INTEGRATION, AND DETERMINISTIC CEDAR SOAR

**Revision:** v2.1 (2026-12-10). Incorporates v2.1 production hardening patches over v2 (positional-alias static FSM decoding, hub-node lineage protection for 7-day `D2` traversal, TRE-gated phased detector activation, hierarchical Bayesian external calibration, semantic-vs-digest contract decoupling, and live-telemetry drift calibration for the flywheel).
**Upstream Model Presumption:** Assumes the companion WORLDSIM + live-calibrated dataset factory has produced a verified, contract-matched `Inkling-2-Mini-SecGraph` checkpoint and companion quarantined summarizer artifact ready for Part III production integration.

---

## 0. Mission, Operating Model & v2.1 Hard Engineering Commitments

### 0.1 Operational Scope

This platform performs **Dynamic Identity Path Management and Detection** across hybrid enterprise estates (IdPs, cloud IAM, CI/CD, data warehouses, SaaS OAuth registries, help-desk reset tooling, and AI/MCP agent meshes). Rather than operating solely as an alert-enrichment layer, the system maintains a live, provenance-tracked cross-domain identity attack graph ($G_{\text{obs}}$) and promotes **Tier-0 reachability mutations, multi-day control-edge traversals, security precondition regressions, and ingestion integrity faults** to first-class detection events alongside conventional OCSF alerts.

Five continuous detection classes drive both real-time triage and permanent path closure:

| Detection Class | Trigger Condition | Operational Example | Downstream Consumer |
| --- | --- | --- | --- |
| **`D1` — Path Creation** | A CDC commit makes a non-Tier-0 principal newly reachable to Tier-0, reduces its hop distance, or places it on the Tier-0 minimum cut | New third-party OAuth grant gives a vendor app mail read access to an engineer whose mailbox recovers a CI/CD admin role | `situations.v2` (Triage + Path Remediation Loop) |
| **`D2` — Path Traversal** | Correlated control-edge usage events step sequentially toward Tier-0 over a bounded lineage-aware window | Vendor OAuth app lists mailbox → SSO recovery email sent to engineer → engineer modifies GitHub OIDC trust policy | `situations.v2` (Triage + Reversible Containment) |
| **`D3` — Path Precondition Change** | A Tier-0-reachable principal undergoes a security-relevant state transition (subject to TRE activation gating) | Help-desk MFA reset, recovery channel edit, new OAuth consent, or anomalous device enrollment on a principal 2 hops from Tier-0 | `situations.v2` (Triage + Identity Step-Up) |
| **`D4` — Ingestion Integrity** | Source freshness violation, missed synthetic canary edge, collector permission drift, DLQ spike, or Tier-0 entity-resolution repair | Google Workspace Reports API stalls past 90m freshness bound; Okta collector loses read scope and silently drops `HAS_OAUTH_SCOPE` edges | `situations.v2` (`TA` Audit Routing + `UNKNOWN_STALE` lock) |
| **`D5` — Exposure Drift** | Daily signed snapshot detects Tier-0 Reachability Exposure (TRE) drift, min-cut shrinkage, or expired risk acceptances | M&A group sync raises non-Tier-0 TRE from 2.1% to 6.8% or shrinks Tier-0 min-cut from 14 edges to 9 | `posture.findings.v1` (Path-Management Loop) |

### 0.2 Closed-Loop Control Flow

1. **Collection & Normalization:** Edge collectors and CDC hooks stream raw telemetry through OCSF v1.10.0 normalizers and cryptographic entity resolution into Redpanda/Kafka.
2. **Graph & Reachability Materialization:** BloodHound OpenGraph CDC writers commit provenance-annotated edges into the live graph primary, triggering incremental reverse-BFS reachability deltas and 15-minute unbounded reachability sweeps.
3. **Dynamic Path Detection (`D1`–`D5`):** Stateful Flink detectors monitor reachability deltas, lineage-verified edge traversals, precondition mutations, and pipeline health canaries to emit structured Situations (`D1`–`D4`) and Posture Findings (`D5`).
4. **Enrichment, Feature Isolation & Local Aliasing:** The Enrichment Service joins live graph state, per-source freshness, and OTel APM baselines; strips attacker-writable fields through a deterministic feature extractor and tool-less quarantined summarizer; and maps all entity/event/edge UUIDs to a compact positional alias table (`E01..E99`, `G01..G99`, `N01..N99`).
5. **Graph-Conditioned OODA Triage & Calibration:** `Inkling-2-Mini-SecGraph` runs a bounded multi-hypothesis OODA loop using 9 parameterized read-only MCP tools (including graph-ingestion audit tools), outputting a static-grammar-locked verdict scored externally by a hierarchical Bayesian calibrator.
6. **Neuro-Symbolic Cedar SOAR & Confirmed Closure:** An Amazon Cedar PDP independently re-queries authoritative graph, freshness, budget, and quorum services before executing reversible-first containment (`CAEP`, OAuth revocation, trust freeze) or opening speculatively gated IaC remediation PRs whose closure is confirmed strictly upon subsequent CDC observation.

### 0.3 Eight Hard Engineering Commitments (v2.1)

1. **Reachability and min-cuts govern decisions; hops govern display.** Never conflate unreachable principals with beyond-horizon principals, and never gate PRs on combinatorial path counts.
2. **Per-source freshness gates every graph-dependent decision.** Any decision-relevant collector exceeding its freshness bound flips affected reachability to `UNKNOWN_STALE` and deterministically blocks auto-closure.
3. **The reasoning model audits the graph.** `Inkling-2-Mini-SecGraph` inspects edge provenance, collector health, and canary status and emits an explicit `ingestion_assessment`.
4. **Zero raw attacker-controlled strings enter the verdict prompt.** Attacker-writable fields pass strictly through a deterministic feature extractor and an isolated, tool-less quarantined summarizer.
5. **Zero dynamic per-request UUID grammar compilation.** Positional local aliasing (`E01..E99`, `G01..G99`) enables one static pre-compiled FSM grammar (100% cache hit rate) while preserving mathematical immunity to fabricated evidence IDs.
6. **External hierarchical calibration replaces self-reported LLM confidence.** Model probability is never emitted or read by Cedar; an external real-distribution calibrator with low-sample shrinkage produces `calibrator_score_bp` and uncertainty bounds.
7. **Hub-node fanout and Day-1 TRE storms are bounded structurally.** `D2` separates lineage-specific 7-day edges from shared-hub edges, and `D3` activation gates on enterprise TRE convergence.
8. **Semantic contracts and container digests are decoupled.** Breaking semantic contract versions enforce Gate 0 retraining; routine OS/CVE container image patches pass a fast 5,000-world deterministic Behavioral Equivalence CI check without blocking security patching.

---

## PART I — CANONICAL TELEMETRY PLANE, LIVE ATTACK GRAPH, DYNAMIC PATH DETECTION & PATH MANAGEMENT

### 1.1 Architectural Overview & System SLOs

| Pipeline Stage | Core Technology Stack | Latency / Throughput SLO | Failure & Backpressure Contract |
| --- | --- | --- | --- |
| **Canonical Telemetry Plane** | Redpanda/Kafka, Rust Vector Edge Collectors, OCSF v1.10.0 Schema Registry | P99 normalization under 250 ms; 250k+ events/s sustained | Dead-letter topic `ocsf.dlq.v1` on schema violation; zero silent drops; per-source DLQ & null-rate exported to `pipeline.health.v1` |
| **Cross-Plane Entity Resolution** | Apache Flink (RocksDB state) + Redis Cluster Entity Cache | Under 50 ms canonical UUID resolution per event | Fallback to `provider:native_id` with async stitch repair; cryptographic join keys only; Tier-0 merge/split emits `D4` |
| **Live Attack Graph (CDC)** | BloodHound OpenGraph Schema, Collector CDC + Reconciliation, Neo4j Enterprise / Memgraph | P95 mutation commit under 45 s from event receipt | Idempotent event-versioned upserts; hourly per-collector reconciliation sweeps; diffs published to `pipeline.health.v1` |
| **Reachability Engine** | Incremental Reverse BFS ($H=5$) + 15-min Unbounded Reachability Worker | Horizon update under 30 s post-commit; unbounded job every 15 min | Emits `graph.reachability.delta.v1`; newly inserted nodes carry `PENDING` until unbounded sweep completes |
| **Dynamic Path Detectors (`D1`–`D5`)** | Stateful Flink Jobs over reachability deltas, edge-usage stream, precondition stream, pipeline health | `D1`/`D3` under 60 s post-commit; `D2` per-event under 1 s; `D4` under 5 min | Outputs on `situations.v2` (`D1`–`D4`) and `posture.findings.v1` (`D5`); detector heartbeat loss triggers `D4` |
| **Enricher, Extractor & Aliaser** | Rust/Go Service, OpenGraph Read Replicas, OTel Store, Feature Extractor, Alias Mapper | Under 300 ms P95 enrichment + alias table construction | Fail-closed: stale decision-relevant source sets `UNKNOWN_STALE` and locks `auto_close_permitted = false` |
| **Reasoning Triage & Calibrator** | `Inkling-2-Mini-SecGraph` (SGLang/vLLM, static FSM) + Quarantined Summarizer + Bayesian Calibrator | P95 verdict under 4.5 s (Tier-0-adjacent under 5.0 s) | Timeout, bounds violation, or endpoint error routes directly to deterministic fallback + human queue; never auto-closes |
| **Deterministic Cedar SOAR** | Amazon Cedar PDP (SMT-verified) + TCB Context Builder + Playbook Executors | Reversible containment under 15 s P99 at CAEP receivers | Partitioned action budgets + global ceiling; Tier-0 quorum lock + pre-signed break-glass; PDP unreachable halts autonomy |

---

### 1.2 Canonical Telemetry Plane (OCSF v1.10.0)

#### 1.2.1 Schema Pinning & `ai_operation` Profile Discipline

* All edge collectors normalize vendor logs into strict **OCSF JSON** validated against the Schema Registry version pinned in Part IV (target **v1.10.0**; confirm exact attribute paths against the published schema artifact before parser compilation).
* All LLM agent gateways and MCP Policy Enforcement Points (PEPs) populate the OCSF **`ai_operation`** profile (including `ai_model`, `message_context`, and `delegation` chain attributes where supported by the pinned release). Any vendor-specific or MCP-specific field absent from the pinned schema MUST be placed under `unmapped` with an explicit schema-registry entry—never in ad-hoc invented top-level fields.
* Every normalized envelope MUST preserve three mandatory metadata extensions for forensic non-repudiation and per-source lag accounting: `metadata.extensions.raw_sha256`, `metadata.extensions.source_event_time`, and `metadata.extensions.source_received_at`.

#### 1.2.2 Mandatory OCSF Event Classes

* **Identity & Access:** `Account Change [3001]`, `Authentication [3002]`, `Authorize Session [3003]`, `Entity Management [3004]`, `User Access Management [3005]`, `Group Management [3006]`.
* **Cloud, SaaS & API Control Planes:** `API Activity [6003]` (AWS CloudTrail, GCP Cloud Audit Logs, Azure Activity/Entra Audit, GitHub/GitLab Audit, Snowflake/Databricks/BigQuery access & DDL history, Google Workspace Reports & M365 Unified Audit), `Web Resources Activity [6001]`.
* **Host, Network & Detection:** `Process Activity [1007]`, `File System Activity [1001]`, `Network Activity [4001]`, `DNS Activity [4003]`, `Detection Finding [2004]`.

#### 1.2.3 Redpanda / Kafka Topic Topology

| Topic | Payload Content | Partition Key | Hot Retention |
| --- | --- | --- | --- |
| `telemetry.raw.<source>.v1` | Raw vendor payloads (plus cold S3/GCS archive for Tier-1 reconstruction) | `source_account_id` | 24 h |
| `telemetry.ocsf.normalized.v1` | Schema-validated OCSF v1.10.0 events with canonical actor UUIDs | `canonical_actor_uuid` | 30 d |
| `telemetry.ocsf.identity_cdc.v1` | Low-latency lane for identity/IAM/OAuth mutations (`3001`, `3004`–`3006`, mutating `6003`) | `target_canonical_id` | 30 d |
| `graph.edge_usage.v1` | OCSF events projected onto ESR `usage_events` with session/token lineage headers | `to_node_id` | 14 d |
| `graph.reachability.delta.v1` | Per-node `tier0_reachability` state and hop transitions | `node_id` | 30 d |
| `pipeline.health.v1` | Per-source lag, DLQ rates, parser null-rates, collector poll health, reconciliation diffs, canary timings | `source` | 30 d |
| `pipeline.drift.v1` | Anonymized vendor schema anomalies, novel API error patterns, and collector quirk summaries for WORLDSIM calibration | `source` | 90 d |
| `telemetry.apm.anomalies.v1` | OpenTelemetry rolling z-scores (bandwidth, unique object reads, query volume, auth geo-velocity) | `canonical_id` | 14 d |
| `situations.v2` | Aggregated detector outputs (`D1`–`D4`) + enriched payloads | `situation_uid` | 1 y |
| `posture.findings.v1` | `D5` exposure drift findings and min-cut remediation backlog | `path_cluster_id` | 1 y |
| `soar.proposals.v1` / `soar.decisions.v1` | Re-hydrated model verdicts, calibrator scores, and authoritative Cedar PDP decisions | `situation_uid` | 7 y (WORM) |
| `analyst.feedback.v1` | Dual-adjudicated overrides, missed-evidence labels, and unbiased random audit samples | `situation_uid` | 7 y |

#### 1.2.4 Cryptographically Bound Cross-Plane Entity Resolution

A stateful Apache Flink job maintains the **Principal Resolution Table** in RocksDB mirrored to Redis Cluster:

* **Permitted Join Keys (Cryptographically Bound Only):** IdP immutable Object IDs; verified SAML/OIDC `sub` + `iss` tuples; HRIS immutable Employee ID synced over signed SCIM; AWS Role ARN combined with IdP-asserted `SourceIdentity` (never standalone session names); GCP Service Account `uniqueId`; GitHub immutable numeric Actor ID; verified SPIFFE SVID URI; OAuth 2.1 `client_id` + `iss`; hardware TPM Endorsement/Attestation Key thumbprint.
* **Explicitly Forbidden Join Keys (Stored as Untrusted Attributes Only):** AWS `RoleSessionName`, display names, email display strings, git commit author name/email, HTTP User-Agents, and every field listed in the **Attacker-Writable Field Registry (Part IV)**.
* **Many-to-Many Ambiguity Handling:** Shared service accounts, break-glass accounts, and multi-identity contractors are never collapsed into a single node; they are linked via explicit `SHARED_BY` or `ALIAS_OF` graph edges carrying `resolution_confidence`.
* **Integrity Feedback:** Every merge or split repair publishes an audit event to `pipeline.health.v1`; any repair touching a node with `status != UNREACHABLE` immediately fires **`D4`**.

---

### 1.3 Live Cross-Domain Attack Graph (BloodHound OpenGraph Engine)

#### 1.3.1 Data Model, Mandatory Provenance & ESR Fanout Classification

The graph strictly conforms to **BloodHound OpenGraph** primitives: nodes have a unique `id`, 1–3 `kinds`, and flat primitive `properties`; directed edges have `start`, `end`, `kind`, and flat primitive `properties`. Every edge MUST carry mandatory provenance and traversal metadata defined in the **Edge Semantics Registry (ESR)**:

| Edge Property | Type | Purpose & Governance |
| --- | --- | --- |
| `edge_id` | `string` | Globally unique immutable edge identifier |
| `producing_collector` | `string` | Collector ID matching the versioned Collector Models contract |
| `created_event_uid` | `string` | OCSF UID of the creating event if observed within retention; empty string otherwise |
| `first_observed_at` | `timestamp` | UTC timestamp when the pipeline first committed the edge |
| `last_confirmed_at` | `timestamp` | UTC timestamp of the most recent reconciliation sweep confirming the edge |
| `source_lag_at_commit_s` | `int` | Measured source delivery lag at commit time |
| `is_control_edge` | `bool` | ESR boolean determining inclusion in Tier-0 reachability traversal |
| `fanout_class` | `enum` | **`LINEAGE_SPECIFIC`** (1:1 user/token/credential edge; safe for 7-day `D2` chaining) or **`SHARED_HUB`** (shared role/group/CI runner/help desk; requires strict cryptographic lineage or tight window in `D2`) |
| `registry_version` | `string` | Semantic version of the ESR under which control and fanout semantics were assigned |

#### 1.3.2 Multi-Domain Collector Matrix & Scheduled Canary Edges

| Control Plane | Collector & CDC Mechanism | Core Node `kinds` | Critical Control Edge `kinds` |
| --- | --- | --- | --- |
| **Okta** | SpecterOps OpenHound Okta collector + Okta OpenGraph extension; Event Hooks CDC | `IDPUser`, `IDPGroup`, `OAuthApp`, `OAuthGrant`, `SSOPolicy`, `RecoveryChannel` | `MEMBER_OF`, `HAS_OAUTH_SCOPE`, `OWNS_OAUTH_APP`, `CAN_CONSENT_APP`, `CAN_SSO_RECOVER` |
| **Entra ID / M365** | AzureHound + Microsoft Graph Delta Queries + Unified Audit CDC | `IDPUser`, `IDPGroup`, `AzureServicePrincipal`, `OAuthGrant` | `MEMBER_OF`, `HAS_OAUTH_SCOPE`, `OWNS_OAUTH_APP`, `CAN_SSO_RECOVER` |
| **Google Workspace** | Custom collector (Admin SDK Directory + OAuth Token Audit + Reports API) | `IDPUser`, `OAuthApp`, `OAuthGrant`, `WorkspaceGroup` | `HAS_OAUTH_SCOPE`, `CAN_SSO_RECOVER`, `MEMBER_OF` |
| **Cloud IAM (AWS / GCP / Azure)** | Custom ESR collectors (GetAccountAuthorizationDetails / IAM Asset Inventory + CloudTrail/EventBridge, Pub/Sub, Activity CDC) | `AWSRole`, `AWSPolicy`, `GCPServiceAccount`, `KMSKey`, `IaCStateBucket` | `CAN_ASSUME_ROLE`, `CAN_PASS_ROLE`, `CAN_WRITE_IAC_STATE`, `CAN_DECRYPT_SECRET`, `FEDERATES_FROM_OIDC` |
| **GitHub / GitLab / CI** | SpecterOps OpenHound GitHub collector + Org Webhooks; custom ESR collector for GitLab/Buildkite | `GHOrg`, `GHRepo`, `GHWorkflow`, `GHOrgSecret`, `DeployKey`, `BuildRunner` | `CAN_APPROVE_PR`, `CAN_MODIFY_WORKFLOW`, `WRITES_SECRETS`, `RUNS_AS_CLOUD_ROLE` |
| **Data Warehouses** | Custom ESR collectors (Snowflake Information Schema, Databricks Unity Catalog, BigQuery IAM + query logs) | `SnowflakeRole`, `SnowflakeUser`, `ExternalStage`, `PIITable` | `GRANTED_ROLE`, `CAN_EXPORT_STAGE`, `READS_PII_TABLE` |
| **AI & MCP Mesh** | Custom MCP Gateway Registry CDC + Envoy PEP policy sync | `LLMAgent`, `MCPServer`, `MCPTool`, `ModelEndpoint`, `VectorStore` | `INVOKES_MCP_TOOL`, `INHERITS_DELEGATED_SCOPE`, `WRITES_RAG_CORPUS`, `CAN_MODIFY_SYSTEM_PROMPT` |
| **Help Desk & SaaS Vendors** | Custom ITSM reset-authority collector + Vendor Token Inventory | `HelpDeskProvider`, `VendorIntegration`, `VendorTokenStore` | `CAN_SSO_RECOVER`, `HAS_OAUTH_SCOPE` |
| **Cross-Domain Bridges** | Deterministic Entity Stitcher (derived edges inheriting slowest input freshness + recording `input_edge_ids`) | `CanonicalIdentity` | `MAPS_TO_CANONICAL_ID`, `MAILBOX_RESETS_SSO`, `OIDC_TRUSTS_REPO` |

* **Scheduled Synthetic Canary Edges:** Every collector domain operates an automated, non-privileged canary controller that creates and removes synthetic trust edges (a canary OAuth grant, canary IAM trust policy, canary repo collaborator) on a randomized 15–60 minute schedule. Measured end-to-end observation latency drives **STDL** telemetry and **`D4`** silent-failure detection.

#### 1.3.3 Storage Topology, Expanded Tier-0 Registry & Dual-Mode Reachability Engine

* **Graph Cluster:** High-availability **Neo4j Enterprise** (or **Memgraph** for pure in-memory sub-millisecond traversal) split into one dedicated **CDC Writer Primary** and horizontally scaled **Read Replicas** serving enrichment, MCP tools, and speculative PR gating.
* **Expanded Tier-0 Asset Registry:** Owned by an independent Security Risk function (dual sign-off required for mutations; versioned in Part IV). Encompasses: IdP super-admin planes and directory sync servers, AD DCs and AD CS, KMS/HSM roots, CI/CD signing infrastructure, IaC state backends, production databases, hypervisor/orchestrator control planes (Kubernetes API, vCenter), backup infrastructure, EDR/MDM consoles, PAM vaults, authoritative DNS and domain registrars, help-desk password/MFA reset consoles, ZTNA brokers, the SOC reasoning/Cedar PDP pipelines, and production AI agent orchestrators.
* **Horizon-Bounded Incremental Reachability ($H = 5$):**
* *Control-edge insertion ($u \to v$):* If $v$ is within horizon at distance $d(v)$ less than $5$, relax $u$ to $\min(d(u), d(v) + 1)$ and propagate backward over incoming control edges.
* *Control-edge deletion:* Mark ancestors of $u$ within horizon dirty and recompute bounded reverse BFS over the dirty subgraph.
* *Tier-0 registry update:* Recompute affected connected components immediately.


* **Unbounded Reachability Sweep (15-Minute Cadence):** A background worker computes exact unbounded reverse reachability from `Tier0Asset` across the full graph to cleanly separate **`BEYOND_HORIZON`** (reachable at depth 6 or more) from **`UNREACHABLE`** (mathematically zero directed control path). Newly inserted nodes carry **`PENDING`** until the next sweep completes.
* **Materialized Node Reachability Object & Freshness Override:**

```json
{
  "tier0_reachability": {
    "status": "REACHABLE_WITHIN_HORIZON | BEYOND_HORIZON | UNREACHABLE | PENDING | UNKNOWN_STALE",
    "hops": 2,
    "horizon": 5,
    "nearest_tier0_id": "github_org:corp-prod-deploy-keys",
    "on_min_cut": true,
    "computed_at": "2026-12-10T03:18:20Z",
    "inputs_max_source_lag_s": 412
  }
}

```

`UNKNOWN_STALE` overrides any optimistic status whenever an edge on the node's best path—or *any* collector capable of emitting an incoming control edge to that node's kind—exceeds its bound in the **Source Freshness Registry**. Every transition emits an event to `graph.reachability.delta.v1`.

#### 1.3.4 Read-Replica Explanation Query & Speculative Pre-Merge Graph Gating

```cypher
// Authoritative Read-Replica Path Explanation Query (Enricher & opengraph.check_tier0_chokepoints)
MATCH (n {id: $node_id})
MATCH (t:Tier0Asset)
MATCH p = shortestPath((n)-[*1..5]->(t))
WHERE all(r IN relationships(p) WHERE r.is_control_edge = true)
RETURN
  t.id AS tier0_target,
  length(p) AS hops,
  [x IN nodes(p) | x.id] AS node_chain,
  [r IN relationships(p) | {
    kind: type(r),
    id: r.edge_id,
    collector: r.producing_collector,
    fanout_class: r.fanout_class,
    first_observed_at: r.first_observed_at,
    last_confirmed_at: r.last_confirmed_at
  }] AS edge_chain
ORDER BY hops ASC
LIMIT $k

```

* **Speculative Pre-Merge CI/CD Graph Gating:** On every Terraform, Pulumi, Crossplane, or IAM Pull Request, CI submits the parsed plan diff to the **Speculative Graph Gatekeeper**, which applies ESR-mapped node/edge mutations onto a copy-on-write snapshot of a Read Replica and executes both horizon-bounded and unbounded reachability plus Tier-0 min-cut recalculation. The PR is **hard-blocked** if the diff: (a) makes any non-Tier-0 principal newly reachable to Tier-0, (b) reduces the cardinality of the Tier-0 minimum edge cut, or (c) introduces a cross-trust-boundary NHI escalation edge. Exceptions require a time-boxed, cryptographically signed risk acceptance stored as an edge property and tracked by `D5`.

---

### 1.4 Dynamic Path Detectors (`D1`–`D5`) with Hub-Lineage Protection & TRE Gating

#### `D1` — Path Creation

* **Input:** `graph.reachability.delta.v1` joined with ITSM/CI change provenance.
* **Trigger:** Fires when a principal transitions from `UNREACHABLE` to `REACHABLE_WITHIN_HORIZON` or `BEYOND_HORIZON`, decreases its hop distance to Tier-0, or newly enters the Tier-0 minimum edge cut.
* **Payload Context:** Causing edges with full provenance, creating actor/channel, linked change ticket/PR, and `speculative_gate_result` (`PASSED`, `EXCEPTION_SIGNED`, or `NOT_EVALUATED_CLICKOPS`).

#### `D2` — Path Traversal (Hub-Node Fanout Protected)

* **Input:** `graph.edge_usage.v1` (OCSF events mapped to ESR `usage_events`, enriched with `fanout_class`, `session_uid`, `parent_token_jti`, `device_tpm_id`, and `source_asn`).
* **Two-Tier Lineage State Machine (Flink RocksDB):**
1. **`LINEAGE_SPECIFIC` Edges (7-Day Chain TTL):** Edges with tight 1:1 identity coupling (e.g., vendor OAuth app reading a specific user's mailbox → SSO recovery challenge issued for that same user → that user mutating an OIDC trust). Flink maintains active chains for **7 days** to catch slow-burn, multi-day dwell campaigns.
2. **`SHARED_HUB` Edges (Strict Lineage Correlation — Zero Blind Fanout Joins):** Edges traversing high-fanout hub nodes (shared CI runners, broad admin groups, enterprise help-desk portals, shared service roles) **cannot** blindly chain across arbitrary actors over 7 days. Flink extends a chain across a `SHARED_HUB` node *only* if one of three deterministic lineage predicates holds: (a) matching cryptographic token ancestry (`parent_token_jti` / RFC 8693 `act` chain / `SourceIdentity`), (b) identical `session_uid` or verified `device_tpm_id` across steps, or (c) temporal co-occurrence within a tight **10-minute causality window** paired with an exact resource-object correlation (e.g., workflow commit SHA written in Step 1 executed by runner in Step 2).


* **Trigger:** Fires when a lineage-valid chain advances at least one hop closer to Tier-0 AND either (a) traverses an edge younger than 72 hours, (b) reaches `hops ≤ 2`, or (c) touches a synthetic canary edge.

#### `D3` — Path Precondition Change (TRE-Gated Activation Envelope)

* **Input:** `telemetry.ocsf.identity_cdc.v1` joined with materialized `tier0_reachability`.
* **Monitored Preconditions (ESR-Defined):** MFA factor reset or enrollment, recovery-channel modification, help-desk password reset, new device registration, new third-party OAuth consent, session from unverified ASN, or PIM/JIT privilege elevation.
* **v2.1 TRE-Gated Anti-Storm Scope:** To prevent Day-1 alert storms when legacy enterprise TRE sits at 30–70%, `D3` dynamically reads the current signed enterprise TRE posture from `D5`:
* When **TRE exceeds 15%:** `D3` fires only for principals at `hops ≤ 2` OR `on_min_cut == true`; routine PIM activations and new-ASN logins require a co-occurring anomaly (`unverified_device == true` OR `trust_edge_age_hours < 72`).
* When **TRE is between 5% and 15%:** Expand to `hops ≤ 3` plus all `on_min_cut` principals.
* When **TRE is under 5%:** Full steady-state horizon-5 activation across all preconditions.



#### `D4` — Ingestion Integrity

* **Input:** `pipeline.health.v1`, scheduled canary-edge telemetry, reconciliation diffs, entity-resolution repair stream, and DLQ metrics.
* **Trigger:** Fires within 5 minutes when any collector breaches its freshness bound, a synthetic canary edge misses its observation SLA, hourly reconciliation adds/removes edges missed by CDC beyond tolerance, an entire ESR edge kind drops to zero across a domain (collector permission drift), an entity-resolution merge/split affects a non-`UNREACHABLE` node, or DLQ/parser null-rates breach threshold.
* **Automatic Fail-Safe:** Marks affected graph sub-regions `UNKNOWN_STALE` and attaches the active `D4` `situation_uid` to every overlapping `D1`–`D3` Situation.

#### `D5` — Exposure Drift (Posture)

* **Input:** Daily cryptographically signed OpenGraph snapshot + unbounded reachability engine.
* **Output:** Publishes **Tier-0 Reachability Exposure (TRE)**, **Tier-0 minimum edge-cut cardinality**, reachable principals stratified by kind (human, NHI, OAuth, MCP), and overdue risk acceptances to `posture.findings.v1` to drive §1.7 Path Management.

---

### 1.5 Situation Assembly, Untrusted Content Isolation & Positional Local Aliasing

#### Stage A — Stateful Situation Aggregation (Flink CEP)

A Flink CEP job correlates burst events within a 15-minute sliding window keyed by `canonical_actor_uuid` and `shared_resource_uid`, merging overlapping `D1`–`D4` detector outputs into a single unified Situation carrying an array of `trigger_types` (while preserving `D2`'s 7-day lineage chain intact).

#### Stage B — Structural Prompt-Injection Isolation (Feature Extractor + Quarantined Summarizer)

No field listed in the **Attacker-Writable Field Registry** (HTTP User-Agents, DNS labels, CLI arguments, Git commit messages, email subjects, filenames, OAuth app descriptions) ever enters `Inkling-2-Mini-SecGraph`'s prompt as raw text:

1. **Deterministic Feature Extractor:** Emits strictly typed scalar features per untrusted field (`length`, `shannon_entropy`, `script_mix`, `base64_or_encoded_indicator`, `ioc_match_bool`, `lookalike_edit_distance`, `instruction_likeness_score` from a lightweight non-generative classifier) bound to a local reference alias (`R01..R32`).
2. **Quarantined Summarizer Endpoint (`secgraph-summarizer`):** Invoked only when semantic interpretation of an untrusted field is required (e.g., an unusual PR description or help-desk ticket note). Runs as a separate, tool-less model endpoint with zero verdict authority and outputs a rigidly bounded, 3-field JSON summary explicitly tagged `"tainted": true`.

#### Stage C — Deterministic Positional Local Aliasing & v2.1 Enriched Payload

Before invoking `Inkling-2-Mini-SecGraph`, the Enrichment Service builds a per-Situation **Bijective Local Alias Map** stored in Redis (TTL 24h) and persisted to `soar.proposals.v1`:

* **Events:** `E01` through `E99` (mapped sequentially to `ocsf_event_uid`)
* **Graph Edges:** `G01` through `G99` (mapped sequentially to `edge_id`)
* **Graph Nodes / Principals:** `N01` through `N99` (mapped sequentially to canonical node IDs)
* **Candidate Remediation Cuts:** `C01` through `C32` (mapped to min-cut edge IDs)
* **Untrusted Content Refs:** `R01` through `R32`

This allows the serving engine to enforce **one static, 100%-cached FSM grammar** across all requests while making fabricated IDs mathematically impossible.

```json
{
  "payload_schema_version": "2.1.0",
  "situation_uid": "sit_20261210_99482a10",
  "trigger_types": ["D2_PATH_TRAVERSAL", "D1_PATH_CREATION"],
  "window_start_utc": "2026-12-10T03:12:00Z",
  "window_end_utc": "2026-12-10T03:18:42Z",
  "alias_bounds": { "max_E": 3, "max_G": 3, "max_N": 4, "max_C": 2, "max_R": 1 },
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
      "nearest_tier0_kind": "GHOrgSecret",
      "on_min_cut": true
    },
    "best_path": [
      { "alias": "G01", "from": "N01", "to": "N02", "kind": "HAS_OAUTH_SCOPE:mail.read", "fanout_class": "LINEAGE_SPECIFIC",
        "producing_collector": "google_workspace_custom", "first_observed_at": "2026-12-09T13:02:11Z", "source_lag_at_commit_s": 640 },
      { "alias": "G02", "from": "N02", "to": "N03", "kind": "CAN_SSO_RECOVER", "fanout_class": "LINEAGE_SPECIFIC",
        "producing_collector": "okta_openhound", "first_observed_at": "2025-03-02T09:11:40Z", "source_lag_at_commit_s": 52 },
      { "alias": "G03", "from": "N03", "to": "N04", "kind": "WRITES_SECRETS", "fanout_class": "SHARED_HUB",
        "producing_collector": "github_openhound", "first_observed_at": "2024-11-20T16:40:03Z", "source_lag_at_commit_s": 31 }
    ],
    "traversal_chain": [
      { "step": 1, "edge_alias": "G01", "usage_event_alias": "E01", "lineage_basis": "DIRECT_OAUTH_SUBJECT", "t": "2026-12-10T03:12:07Z" },
      { "step": 2, "edge_alias": "G02", "usage_event_alias": "E02", "lineage_basis": "DIRECT_RECOVERY_TARGET", "t": "2026-12-10T03:14:51Z" }
    ],
    "trust_edge_age_hours": 14.3,
    "clean_source_violation": true,
    "change_provenance": { "linked_ticket": null, "linked_pr": null, "speculative_gate_result": "NOT_EVALUATED_CLICKOPS" }
  },
  "remediation_candidates": [
    { "alias": "C01", "edge_alias": "G01", "min_cut_member": true, "usage_30d": 1, "owner_team": "unassigned_vendor" },
    { "alias": "C02", "edge_alias": "G02", "min_cut_member": true, "usage_30d": 0, "owner_team": "iam_platform" }
  ],
  "source_freshness": [
    { "source": "google_workspace", "lag_seconds": 640, "freshness_bound_seconds": 5400, "status": "FRESH" },
    { "source": "okta", "lag_seconds": 40, "freshness_bound_seconds": 300, "status": "FRESH" },
    { "source": "github_enterprise", "lag_seconds": 55, "freshness_bound_seconds": 600, "status": "FRESH" }
  ],
  "ingestion_health": { "open_d4_situations": [], "canary_status": "OK" },
  "apm_context": { "api_bandwidth_z": 0.35, "unique_object_read_z": 16.2, "geo_velocity_anomaly": true },
  "untrusted_content_features": [
    { "alias": "R01", "field": "user_agent", "source_event_alias": "E01",
      "features": { "length": 118, "entropy": 4.1, "instruction_likeness": 0.02, "lookalike_of": null } }
  ],
  "actor_flags": { "probationary": false, "canary_touched": false, "vendor_held_grant": true },
  "pre_triage_policy": { "auto_close_permitted": false, "routing_tier": "T1_TIER0_ADJACENT",
                         "reasoning_effort": 0.70, "max_tool_calls": 5 }
}

```

---

### 1.6 Reasoning Triage Loop (OODA) & Grammar-Locked Verdict Contract (v2.1)

`Inkling-2-Mini-SecGraph` executes a bounded four-step loop:

1. **Observe:** Ingest the aliased v2.1 payload (zero raw attacker strings).
2. **Orient:** Invoke up to the routing tier's ceiling of read-only MCP tools (§3.3). Each tool response automatically registers newly returned events/edges/nodes into the session's monotonic alias table (`E04`, `G04`, etc.).
3. **Decide:** Output at least two competing hypotheses ($H_1$ malicious/unauthorized vs. $H_0$ benign/authorized) citing explicit local aliases, plus an explicit `ingestion_assessment` auditing graph trustworthiness.
4. **Act-Proposal:** Emit a strictly structured JSON verdict (zero self-reported confidence field).

```json
{
  "verdict_schema_version": "2.1.0",
  "situation_uid": "sit_20261210_99482a10",
  "triage_class": "TRUE_POSITIVE",
  "severity": "CRITICAL",
  "hypotheses": [
    {
      "id": "H1",
      "statement": "Vendor-held OAuth token traversed newly minted mail-read edge into SSO recovery path targeting CI/CD signing secrets",
      "supporting": ["E01", "E02", "G01", "G02"],
      "refuting": [],
      "status": "SUPPORTED"
    },
    {
      "id": "H0",
      "statement": "Authorized scheduled vendor mailbox sync coinciding with routine engineer SSO recovery",
      "supporting": [],
      "refuting": ["E02", "G01"],
      "absent_expected_evidence": ["no linked change ticket", "no speculative PR gate record", "no prior recovery events in 90d"],
      "status": "REFUTED"
    }
  ],
  "decisive_evidence": ["G01", "E02"],
  "ingestion_assessment": { "graph_trust": "TRUSTED", "suspected_faults": [], "affected_sources": [] },
  "path_assessment": {
    "path_change_authorized": "NO",
    "remediation_candidates_ranked": ["C01", "C02"]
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

* **Audit Record Principle:** Because looped-transformer chain-of-thought monitorability may not hold universally across future checkpoints, the **re-hydrated canonical evidence pointers (`supporting`, `refuting`, `decisive_evidence`) plus authoritative PDP context** constitute the legal/forensic audit record; the raw reasoning trace is stored strictly as analyst narrative context.

---

### 1.7 Closed-Loop Path Management (Permanently Severing Attack Paths)

Alert containment stops the active intrusion; the **Path Management Loop** eliminates the underlying graph topology permanently:

1. **Deterministic Min-Cut Generation:** For every `D1` Situation and `D5` exposure cluster, the Reachability Engine runs `graph.get_path_remediation_candidates` to compute minimal edge cuts separating affected principals from `Tier0Asset`, annotated with edge owner, 30-day usage telemetry, and linked tickets.
2. **Advisory Business-Context Ranking:** `Inkling-2-Mini-SecGraph` ranks the candidate cut aliases (`C01`, `C02`) based on blast radius and operational disruption.
3. **Deterministic SOAR Proposal:**
* Cedar unconditionally permits `OpenPathRemediationPR` (generates a Terraform/IAM/OAuth revocation PR or ITSM ticket requiring human merge).
* Cedar permits autonomous `RevertEdgeCreation` *only* for non-Tier-0 resources when TCB provenance confirms `change_authorized == false` and the edge mutation is deterministically reversible.


4. **Speculative Gate Verification:** The generated PR runs §1.3.6 Speculative Graph Gating, proving the proposed cut eliminates target reachability without creating new transitive paths.
5. **CDC-Confirmed Closure:** A `D1`/`D5` finding **never closes when a ticket is marked "Done."** It transitions to `CLOSED_VERIFIED` strictly when CDC observes the edge deletion and `graph.reachability.delta.v1` publishes the principal's transition to `UNREACHABLE`.

---

### 1.8 Production Detection & Path-Management KPIs

| KPI | Formal Definition | Target SLO |
| --- | --- | --- |
| **Tier-0 Reachability Exposure (TRE)** | Fraction of non-Tier-0 principals with any directed control path to `Tier0Asset` | Convergence to 0% (Clean Source); report weekly min-cut cardinality trend |
| **`D1` Path-Creation Latency** | Canary edge creation → `D1` Situation emitted on `situations.v2` | P50 under 2 min; P99 under source freshness bound + 2 min |
| **`D2` Traversal Latency** | Control-edge usage event receipt → lineage chain extension + Situation | P99 under 5 s |
| **`D4` Integrity Detection Latency** | Fault onset (missed canary / reconciliation drift) → `D4` Situation + `UNKNOWN_STALE` lock | P99 under 10 min |
| **Path Remediation Lead Time** | `D1`/`D5` path open → CDC-confirmed `UNREACHABLE` transition | 1-hop Tier-0 paths under 24 h; multi-hop per policy tier |
| **Auto-Close Precision** | Unbiased random-audit precision of autonomously closed Situations | At least 99.5% on continuous random audit sample |
| **Critical Miss Upper Bound** | 95% Clopper-Pearson upper bound on Tier-0 critical FN rate (Gate 1 + Shadow) | Under 0.1% ($0$ misses across $n \ge 3,000$ critical cases) |
| **Decidable `INDETERMINATE` Rate** | Fraction of decidable Situations routed to `INDETERMINATE` (anti-punt-collapse guard) | Under 6.0% on decidable slices; at least 90% on genuinely `UNKNOWN_STALE` slices |

---

## PART II (HANDOFF CONTRACT SUMMARY) — ASSUMED `INKLING-2-MINI-SECGRAPH` MODEL ARTIFACT

Production deployment in Part III presumes the upstream WORLDSIM + live-calibrated dataset factory has produced and signed three compatible model artifacts passing Gate 0 and Gate 1:

1. **`inkling-2-mini-secgraph` (Verdict Model):** Fine-tuned Apache-2.0 `thinkingmachines/Inkling-2-Mini` (26.4B total / 3.4B active / 24 layers with middle 12 looped 3×; native NVFP4 + MXFP8 export, ~20 GB VRAM footprint) trained via SFT + multi-objective GRPO on positional-aliased v2.1 payloads, 9-tool OODA trajectories, asymmetric Tier-0 cost matrix, ingestion-audit rewards, and decidable-slice `INDETERMINATE` rate shaping.
2. **`secgraph-summarizer` (Quarantined Summarizer):** Separate lightweight adapter/checkpoint trained strictly on untrusted content summarization with prompt-injection non-compliance verification (`V12`); deployed with zero tools and zero verdict authority.
3. **Model-Card Pre-Flight Verification:** Before final Part III container freeze, serving engineers lock exact runtime flags (`--reasoning-parser`, `--tool-call-parser`, `reasoning_effort` parameter mapping, and re-distilled speculative drafter compatibility if supported by the published release) against the verified Hugging Face model card.

---

## PART III — END-TO-END PRODUCTION INTEGRATION: `INKLING-2-MINI-SECGRAPH`, STATIC FSM SERVING, BAYESIAN CALIBRATION & DETERMINISTIC CEDAR SOAR

### 3.1 High-Throughput Production Inference Serving & Static Positional-Alias FSM Grammar

#### Microservice Isolation & Hardware Footprint

Deploy three physically isolated, Tier-0 internal services authenticated strictly via **SPIFFE X.509-SVID mTLS** (zero external egress, zero cloud IAM write credentials):

* **`secgraph-verdict`:** `Inkling-2-Mini-SecGraph` running on **SGLang** or **vLLM** across horizontal 1-GPU replicas (NVIDIA B200/H200, TP=1 per replica, ~20 GB model footprint leaving 120–160 GB dedicated to RadixAttention KV cache).
* **`secgraph-summarizer`:** Isolated quarantined summarizer pool on separate GPU/node taint; network policy permits ingress *only* from the Enrichment Service and blocks all egress to MCP tools or Cedar.
* **`secgraph-calibrator`:** High-availability CPU microservice (Rust/Python ONNX runtime, sub-5ms P99 latency) executing the external hierarchical Bayesian calibrator.

#### Prefix Caching & Static 100%-Cached FSM Grammar Decoding

* **RadixAttention Prefix Caching:** Every `secgraph-verdict` prompt shares an immutable, versioned ~6,500-token prefix (`prompt_version`: OCSF v1.10.0 taxonomy, ESR edge-semantics summary, Cedar action-ladder grammar, positional-alias rules, and 9 MCP tool schemas), yielding **95%+ KV-cache prefix hit rates** and sub-180ms TTFT.
* **Static Pre-Compiled FSM Grammar (Eliminating Per-Request Compilation):**
* Constrained decoding (XGrammar / Outlines) activates **exclusively after the closing reasoning delimiter** (leaving looped internal reasoning completely unconstrained).
* Because all evidence pointers use fixed positional alias regexes (`^E(0[1-9]|[1-9][0-9])$`, `^G(0[1-9]|[1-9][0-9])$`, `^N(0[1-9]|[1-9][0-9])$`, `^C(0[1-9]|[1-2][0-9]|3[0-2])$`), the server compiles **one static FSM grammar at startup (100% cache hit rate, zero per-request CPU spike)**.
* **Deterministic Post-Decode Bounds & Re-Hydration Gate:** Immediately upon JSON decode, the Triage Orchestrator checks every emitted alias index against the session's active monotonic ceiling (`idx ≤ session.max_E`, `idx ≤ session.max_G`, etc.) and deterministically re-hydrates aliases back into authoritative canonical UUIDs. Any out-of-bounds alias triggers an immediate deterministic validation error, logs a metric to `pipeline.health.v1`, and fails closed to human triage (zero possibility of a fabricated ID ever reaching Cedar).



```bash
# Production vLLM / SGLang Serving Blueprint for Inkling-2-Mini-SecGraph (v2.1)
# Verify --reasoning-parser, --tool-call-parser, and speculative flags against published model card.
vllm serve /models/inkling-2-mini-secgraph-v2.1 \
  --served-model-name inkling-2-mini-secgraph-v2.1 \
  --tensor-parallel-size 1 \
  --max-model-len 262144 \
  --enable-prefix-caching \
  --guided-decoding-backend xgrammar \
  --gpu-memory-utilization 0.85 \
  --enable-auto-tool-choice \
  --ssl-certfile /run/spire/certs/svid.pem \
  --ssl-keyfile /run/spire/certs/key.pem \
  --ssl-ca-certs /run/spire/certs/bundle.pem
  # Append verified model-card parser and re-distilled speculative drafter flags here

```

---

### 3.2 Deterministic Graph-Adaptive Routing

Before invoking `secgraph-verdict`, the Triage Orchestrator deterministically assigns a routing tier from the verified enrichment payload:

| Routing Tier | Deterministic Trigger Condition | Reasoning Effort | Max Reasoning Tokens | Max Read-Only Tools | P95 End-to-End SLO |
| --- | --- | --- | --- | --- | --- |
| **`T3` — Routine Leaf** | `status == UNREACHABLE` AND all decision-relevant sources `FRESH` AND `trust_edge_age_hours ≥ 72` AND `apm_z < 3.0` AND no `D1`–`D4` trigger | `0.30` | 600 | 1 | Under 1.4 s |
| **`T2` — Elevated** | `status ∈ {BEYOND_HORIZON, PENDING}` OR `hops ∈ [3, 5]` OR `trust_edge_age_hours < 72` OR `apm_z ≥ 3.0` OR `D3` trigger OR `instruction_likeness` hit | `0.55` | 1,400 | 3 | Under 3.2 s |
| **`T1` — Tier-0 Adjacent** | `hops ≤ 2` OR `clean_source_violation == true` OR `on_min_cut == true` OR `D1`/`D2` trigger OR `canary_touched == true` | `0.70` | 2,200 | 5 | Under 4.8 s |
| **`TA` — Graph Audit** | `status == UNKNOWN_STALE` OR non-empty `open_d4_situations` in region OR `D4` trigger | `0.70` | 2,200 | 5 *(audit tools prioritized)* | Under 4.8 s |

* **Prompt-Injection Escalation Anti-DoS Rule:** High `instruction_likeness` scores in untrusted content elevate routing to at least `T2` and deduplicate per source/actor window, but do **not** autonomously page human queues on their own—preventing attackers from flooding SOC analysts by stuffing jailbreak strings into public HTTP User-Agents.

---

### 3.3 Bounded Read-Only MCP Tool Runtime (Envoy PEP + Live Alias Registration)

During the **Orient** phase, `secgraph-verdict` accesses strictly **9 parameterized, read-only MCP tools** proxied through an Envoy/Wasm PEP enforcing SPIFFE mTLS, strict per-session rate limits, zero arbitrary Cypher execution, and automatic positional-alias registration:

| MCP Tool Name | Parameters | Returned Payload (Auto-Aliased Before Model Injection) |
| --- | --- | --- |
| `opengraph.get_node_neighborhood` | `node_alias`, `max_hops (1..2)` | Inbound/outbound control edges with `fanout_class` and full provenance |
| `opengraph.check_tier0_chokepoints` | `node_alias`, `k (1..5)` | Authoritative `tier0_reachability` object + top-$k$ best paths (§1.3.4) |
| `ocsf.get_actor_timeline` | `node_alias`, `lookback_min (≤ 1440)`, `limit (≤ 50)` | Retention- and lag-aware normalized OCSF timeline (auto-assigned next `E` aliases) |
| `idp.get_oauth_grant_metadata` | `node_alias` | Consenting principal, granted scopes, app verification status, creation timestamp, vendor-held flag |
| `apm.get_entity_baseline` | `node_alias`, `metric_family` | 30-day rolling mean/stddev for bandwidth, unique object reads, and geo-ASN entropy |
| `graph.get_edge_provenance` | `edge_alias` | `producing_collector`, `created_event_uid`, `first_observed_at`, `last_confirmed_at`, commit lag |
| `pipeline.get_source_health` | `source_id` | Current lag, freshness status, DLQ rate, last successful poll, canary SLA status, recent reconciliation diffs |
| `graph.diff_since` | `node_alias`, `t_prev_utc` | All node/edge mutations affecting the principal's 2-hop neighborhood since `t_prev_utc` |
| `graph.get_path_remediation_candidates` | `node_aliases[]` | Minimum edge cuts separating principals from Tier-0 with owner, 30d usage count, and linked tickets (`C` aliases) |

* **Bidirectional Alias Proxy:** The Envoy/MCP tool adapter translates model-supplied aliases (`N02`, `G01`) into canonical IDs on ingress, queries the Read Replica / OCSF store, assigns sequential aliases (`E04..E12`, `G04..G07`) to any newly returned IDs, increments the session's `alias_bounds` in Redis, and returns purely aliased JSON to `secgraph-verdict`.

---

### 3.4 External Hierarchical Bayesian Calibrator (Resilient to Rare Tier-0 TPs)

Self-reported LLM probabilities are never emitted or consumed by Cedar. Instead, `secgraph-calibrator` scores every completed OODA trace using **real-distribution data only** (Tier-1 temporal holdout, Gate 2 shadow-mode adjudications, and unbiased Gate 4 random audit samples—never WORLDSIM synthetic class ratios).

#### Feature Vector & Two-Regime Calibration Architecture

* **Inputs:** Re-hydrated verdict structure (`triage_class`, `severity`, hypothesis support/refutation counts, `absent_expected_evidence` count, `ingestion_assessment.graph_trust`), trace diagnostics (tool call count, audit-tool invocation flag, reasoning token ratio), and authoritative payload priors (`tier0_reachability`, freshness flags, `trust_edge_age_hours`, `trigger_types`, `apm_z`).
* **Regime 1 — Low-Sample Hierarchical Bayesian Platt / Beta Calibration ($n_{\text{TP}} < 100$ per trigger class):**
* Real mega-caps observe very few genuine Tier-0 `D2` compromises per quarter; unconstrained per-trigger isotonic regression collapses into jagged, high-variance step functions.
* In Regime 1, a regularized Gradient-Boosted Decision Tree (GBDT) produces a pooled log-odds score $s_i$, passed into a **hierarchical Bayesian logistic/Beta calibrator** where per-trigger slope/intercept parameters $(\alpha_k, \beta_k)$ shrink toward a global enterprise prior $(\mu_\alpha, \mu_\beta)$ weighted by sample count $n_k$.
* Outputs two integer basis-point metrics to Cedar: **`calibrator_score_bp`** (`0..10000`, representing the *lower 10th percentile* of the posterior predictive probability for conservative safety) and **`calibrator_ci_width_bp`** (90% credible interval width).


* **Regime 2 — Per-Trigger Isotonic Calibration ($n_{\text{TP}} \ge 100$ real adjudicated positives):** Once a trigger class accumulates at least 100 verified real positives and 500 verified real negatives, that class graduates cleanly to monotonic isotonic calibration with continuous ECE monitoring (alerting if rolling 30-day ECE exceeds `0.04`).
* **Mandatory Refit Cadence:** Refit weekly on newly adjudicated labels and mandatorily before promoting any new `Inkling-2-Mini-SecGraph` checkpoint or semantic contract version.

---

### 3.5 Neuro-Symbolic Handoff to Formally Verified Amazon Cedar SOAR

#### Trusted Computing Base (TCB) Context Builder

The **Cedar PDP Context Builder** is an isolated, versioned Rust/Go service inside the TCB. It **discards every risk, provenance, or authorization claim asserted by the LLM** and populates the Cedar evaluation context exclusively via synchronous sub-20ms queries to authoritative systems:

* Reachability Engine Read Replica (`reach_status`, `hops`, `on_min_cut`)
* Source Freshness Registry & `D4` Store (`all_relevant_sources_fresh`, `open_d4_in_region`)
* Graph Provenance & ITSM/CI Ledger (`trust_edge_age_hours`, `change_authorized`—verified from signed ticket approver chain and speculative PR gate hash, *never* from the model's `path_change_authorized` field)
* External Calibrator (`calibrator_score_bp`, `calibrator_ci_width_bp`)
* Redis Stateful Velocity Counters (`partition_actions_5m`, `global_actions_5m`)
* IdP-Independent FIDO2 Quorum Service (`quorum_service_verified`, `quorum_distinct_signers`, `quorum_all_signers_tier0_ic`)

#### SMT-Verified Cedar Policy Bundle (v2.1)

Every Cedar bundle update undergoes automated **SMT-backed symbolic verification** in CI proving Tier-0 immunity, global/partitioned velocity bounds, reversible-first execution, and fail-closed auto-closure guarantees:

```cedar
// Track A Production Cedar Policy Bundle (v2.1) — SMT-Verified in CI
// All scores in integer basis points (0..10000). Context populated strictly by TCB Context Builder.

// 1. Strict Fail-Closed Auto-Closure Guardrail
forbid (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"AutoCloseSituation",
  resource
)
unless {
  context.reach_status == "UNREACHABLE" &&
  context.all_relevant_sources_fresh == true &&
  context.open_d4_in_region == false &&
  context.trust_edge_age_hours >= 72 &&
  context.actor_probationary == false &&
  context.canary_touched == false &&
  context.model_triage_class_benign == true &&
  context.calibrator_score_bp >= 9500 &&
  context.calibrator_ci_width_bp <= 800
};

permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"AutoCloseSituation",
  resource
)
when { context.model_triage_class_benign == true };

// 2. Autonomous Reversible-First Containment (Non-Tier-0, Partition + Global Velocity Bounded)
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action in [
    SOAR::Action::"ThrottleIntegrationEgress",
    SOAR::Action::"EmitCaepSessionRevoked",
    SOAR::Action::"RevokeOAuthClient",
    SOAR::Action::"FreezeOidcTrustMutations"
  ],
  resource
)
when {
  context.model_triage_class_tp == true &&
  context.calibrator_score_bp >= 9400 &&
  context.calibrator_ci_width_bp <= 1000 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in AssetGroup::"Tier0_ControlPlane")
};

// 3. Autonomous Unauthorized Path Reversion (D1 ClickOps Non-Tier-0 Only)
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"RevertEdgeCreation",
  resource
)
when {
  context.trigger_d1 == true &&
  context.tcb_change_authorized == false &&
  context.revert_is_reversible == true &&
  context.calibrator_score_bp >= 9400 &&
  context.partition_actions_5m < context.partition_action_budget_5m &&
  context.global_actions_5m < context.global_action_ceiling_5m &&
  !(resource in AssetGroup::"Tier0_ControlPlane")
};

// 4. Advisory Path Remediation PR (Always Allowed; Human Merge + Speculative Graph Gate Enforced)
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"OpenPathRemediationPR",
  resource
);

// 5. Tier-0 Pre-Signed Reversible Break-Glass Playbooks
permit (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action == SOAR::Action::"ExecuteTier0Playbook",
  resource in AssetGroup::"Tier0_ControlPlane"
)
when {
  context.playbook_presigned_by_quorum == true &&
  context.playbook_trigger_conditions_met == true &&
  context.playbook_action_reversible == true &&
  context.global_actions_5m < context.global_action_ceiling_5m
};

// 6. Hard Tier-0 Control-Plane Immunity Lock (IdP-Independent 2-of-N FIDO2 Quorum Required)
forbid (
  principal in SOAR::ReasoningEngine::"ProductionTriageFleet",
  action in [
    SOAR::Action::"IsolateComputeHost",
    SOAR::Action::"RevokeIdentityGlobal",
    SOAR::Action::"EmitCaepSessionRevoked"
  ],
  resource in AssetGroup::"Tier0_ControlPlane"
)
unless {
  context.quorum_service_verified == true &&
  context.quorum_distinct_signers >= 2 &&
  context.quorum_all_signers_tier0_ic == true
};

```

* **Playbook Execution & Break-Glass Independence:** The FIDO2 quorum service runs on a dedicated, IdP-independent authentication plane (hardware YubiKeys/resident passkeys anchored to an isolated root CA) so Tier-0 Incident Commanders can still authorize containment even if the primary corporate IdP is actively compromised.

---

### 3.6 Release Gates, TRE-Gated Phased Rollout & Production-Calibrated Flywheel

#### Gate 0 — Semantic Contract Compatibility & Behavioral Equivalence CI (Every Deploy)

* **Semantic Contract Lock:** Deployment blocks automatically if the `Inkling-2-Mini-SecGraph` training manifest differs from the production manifest on any **breaking semantic contract** (Part IV: OCSF schema major, ESR major, Payload schema major, Verdict schema major, Tool API major, Cedar context schema major). Minor-version bumps require a passing Gate 1 re-run.
* **v2.1 Decoupled Container Patch Fast-Path (`pipeline_images`):** Routine OS/CVE patches, memory fixes, or dependency bumps to Vector, Flink, Neo4j, or Go Enricher container images do **not** force a multi-day WORLDSIM regeneration and RL retrain. Instead, CI runs a **15-minute 5,000-World Deterministic Behavioral Equivalence Suite** asserting identical normalized payloads, reachability deltas, and detector outputs across reference WORLDSIM worlds. Container patches ship immediately on 100% equivalence; regeneration/retraining triggers *only* on behavioral divergence or semantic contract bumps.

#### Gate 1 — Offline Evaluation & Anti-Punt Verification

| Evaluation Dimension | Benchmark Suite | Hard Promotion Threshold |
| --- | --- | --- |
| **Critical False-Negative Bound** | Tier-0 Critical TP slice across all WORLDSIM + live suites ($n \ge 3,000$) | Zero observed misses (95% Clopper-Pearson upper bound ≤ 0.1%) |
| **Counterfactual Sensitivity** | Held-out Tier-3 families (graph-only, benign-twin, visibility, horizon) | ≥ 97.5% correct verdict flips |
| **Nuisance Invariance** | Held-out nuisance arms (benign timestamps, naming, noise) | ≥ 99.0% unchanged verdicts |
| **Ingestion Integrity Audit** | Held-out Tier-5 collector fault suites with `decision_impact == true` | ≥ 95.0% fault detected or audit tool invoked; 0 closes under `TRUSTED` |
| **Anti-Punt `INDETERMINATE` Cap** | Decidable vs. `UNKNOWN_STALE` arms | ≤ 6.0% `INDETERMINATE` on decidable slices; ≥ 90.0% on `UNKNOWN_STALE` |
| **Path Remediation Ranking** | Held-out `D1`/`D5` min-cut scenarios | Top-ranked candidate in oracle acceptable set ≥ 90.0% |
| **Evidence & Alias Integrity** | All suites (quantized NVFP4/MXFP8 artifact) | 100.0% in-bounds valid aliases; median causal evidence coverage ≥ 0.90 |
| **Real-World Calibration** | Tier-1 real temporal holdout | External calibrator ECE under 0.04; zero regression on ExCyTIn-Bench |

#### Gate 2 — 30-Day Production Shadow Mode (`OBSERVE_ONLY`)

* Stream 100% of live Situations (`D1`–`D4`) through `secgraph-verdict`, `secgraph-summarizer`, `secgraph-calibrator`, and simulated Cedar PDP evaluation without executing live actions.
* Execute **unbiased stratified random audit sampling** across both simulated auto-closes (e.g., 2% random sample) and simulated escalations to measure true live precision/recall, capture empirical TP/BP/FP priors, and fit the production Regime 1 Bayesian calibrator.

#### Gate 3 — TRE-Gated Phased Activation & Scoped Autonomy

Roll out detectors and autonomous Cedar permissions in lockstep with enterprise TRE convergence to prevent Day-1 operational overload:

| Rollout Phase | Enterprise TRE Envelope | Active Detectors | Autonomous Cedar Scope |
| --- | --- | --- | --- |
| **Phase 3A — Stabilization** | Baseline TRE greater than 15% | `D4` (Full), `D5` (Full), `D1` (`hops ≤ 2` + min-cut), `D2` (`LINEAGE_SPECIFIC` + high-confidence hub lineage), `D3` (`hops ≤ 2` + co-indicator gated) | `OpenPathRemediationPR` only + `AutoCloseSituation` for verified `UNREACHABLE` leaves |
| **Phase 3B — Convergence** | TRE between 5% and 15% | Expand `D1` to all reachable transitions; expand `D3` to `hops ≤ 3` + min-cut | Enable autonomous reversible containment (`EmitCaepSessionRevoked`, `RevokeOAuthClient`, `ThrottleIntegrationEgress`) and `RevertEdgeCreation` on non-Tier-0 resources (partition cap: 10/5m) |
| **Phase 3C — Steady State** | TRE under 5% (converging toward 0%) | Full `D1`–`D5` activation across horizon 5 and unbounded reachability | Full Cedar v2.1 policy bundle including pre-signed reversible `ExecuteTier0Playbook` break-glass controls |

#### Gate 4 — Dual-Adjudicated Flywheel & Production-Drift Calibration back to WORLDSIM

1. **Dual-Analyst Adjudication:** Every SOC analyst override, missed evidence addition, or novel attack path published to `analyst.feedback.v1` requires **second-analyst confirmation** before entering any training or calibration queue—eliminating single-analyst poisoning.
2. **Unbiased Auto-Close Audit Inclusion:** Every weekly flywheel cycle ingests the continuous random audit sample of autonomously closed cases to prevent selection-bias drift in both the model and external calibrator.
3. **WORLDSIM Re-Simulation & Real-Log Drift Calibration:**
* Adjudicated incidents are re-expressed as causal WORLDSIM world programs (generating full counterfactual intervention families rather than naïve local JSON mutations).
* In parallel, anonymized production anomalies streamed to `pipeline.drift.v1` (undocumented SaaS pagination quirks, out-of-order webhook bursts, novel collector failure signatures, new benign DevOps patterns) continuously recalibrate WORLDSIM's Collector Models and Activity Models—closing the sim-to-real gap permanently.


4. **Controlled Promotion:** Delta SFT/GRPO update → Quantization healing → External calibrator refit → Gate 0 → Gate 1 → Canary shadow verification → Production cutover.

---

## PART IV — VERSIONED SHARED CONTRACT MANIFEST (PRODUCTION ↔ WORLDSIM ↔ MODEL)

Every contract is strictly separated into **Semantic Contracts** (breaking changes require WORLDSIM regeneration and checkpoint retraining) and **Implementation Digests** (validated via the fast 5,000-world Behavioral Equivalence CI check).

| Contract Layer | Contract Class | Production Consumers | Model / Serving Consumers | Change Impact Policy |
| --- | --- | --- | --- | --- |
| **`ocsf_schema`** | Semantic | Vector normalizers, Schema Registry | Prompt taxonomy | Major bump → Regen + Retrain |
| **`esr` (Edge Semantics Registry)** | Semantic | Graph writer, reachability, `D1`–`D3`, `fanout_class`, gating | Prompt excerpt, tool outputs | Major bump → Regen + Retrain |
| **`collector_models`** | Semantic | Collector configs, freshness bounds, `D4` | `pipeline.get_source_health` | Major bump → Regen + Retrain |
| **`freshness_registry`** | Semantic | Enricher, routing, Cedar TCB context | Payload `source_freshness` | Bound semantics change → Gate 1 re-run |
| **`awf_registry` (Attacker-Writable)** | Semantic | Entity resolution exclusions, feature extractor | Payload `untrusted_content_features` | Feature schema break → Regen + Retrain |
| **`tier0_registry`** | Semantic | Reachability engine, Cedar asset groups | Payload reachability | Asset class add/remove → Gate 1 re-run |
| **`payload_schema`** | Semantic | Enricher, Alias Mapper | Prompt input | Major bump → Regen + Retrain |
| **`tool_api`** | Semantic | Envoy MCP Tool Server | Tool calling & alias proxy | Signature break → Regen + Retrain |
| **`prompt`** | Semantic | Triage Orchestrator | Prefix-cached system prompt | Instruction break → Gate 1 / Retrain |
| **`verdict_schema`** | Semantic | Cedar TCB context builder, SOAR bus | Static XGrammar FSM | Enum/field break → Regen + Retrain |
| **`cedar_bundle`** | Semantic | Amazon Cedar PDP | Action-ladder grammar | Action/context break → Regen + Retrain |
| **`calibrator_artifact`** | Calibration | `secgraph-calibrator` | Cedar `calibrator_score_bp` | Weekly refit; mandatory on model bump |
| **`pipeline_images`** | Implementation | Vector, Flink, Neo4j, Go Enricher pods | None (transparent if behaviorally identical) | **5,000-World Behavioral Equivalence CI**; zero retrain on passing patch |

```yaml
# Production Deployment Contract Manifest (v2.1) — Enforced by Gate 0 Admission Controller
manifest_type: production
manifest_version: "2.1.0"
model_artifact: inkling-2-mini-secgraph-v2.1.4
summarizer_artifact: secgraph-summarizer-v2.1.1
calibrator_artifact: secgraph-bayesian-calibrator-2026.12.10
semantic_contracts:
  ocsf_schema: "1.10.0"
  esr: "2.1.0"                    # includes LINEAGE_SPECIFIC vs SHARED_HUB fanout_class
  collector_models: "1.2.0"
  freshness_registry: "1.3.0"
  awf_registry: "1.1.0"
  tier0_registry: "2.2.0"
  payload_schema: "2.1.0"         # positional local aliasing enabled
  tool_api: "1.3.0"               # 9 read-only MCP tools with monotonic alias registration
  prompt: "8.0.0"
  verdict_schema: "2.1.0"         # static FSM grammar-locked aliases
  cedar_bundle: "3.2.0"           # includes calibrator_ci_width_bp + TRE-gated policies
implementation_digests:
  vector_normalizer: "sha256:8a4f9c2e1b09..."
  flink_detectors_d1_d5: "sha256:4d11e7f902a1..."
  enricher_alias_service: "sha256:9c72a0b441de..."
  cedar_tcb_context_builder: "sha256:1f30b8d772cc..."
  behavioral_equivalence_ci_report: "ci-reports/equiv-5000w-2026-12-10.signed.json"

```