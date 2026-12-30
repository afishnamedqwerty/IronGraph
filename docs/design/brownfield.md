# IronGraph v4 Brownfield Discovery Plane: Discovery by Contradiction, Zero-Knowledge Fingerprinting & Reach-Steered Collection

> **How IronGraph discovers shadow NHIs, unmanaged AI agents, copied-out secrets, and uninventoried cloud/SaaS principals in messy brownfield enterprises — without trusting CMDBs, without exfiltrating raw secrets, and without letting a single unknown identity blind the estate.**

---

## Table of Contents

1. [Why Brownfield Enterprises Break Inventory-First Security](#1-why-brownfield-enterprises-break-inventory-first-security)
2. [Adopting Modern NHI Discovery Strengths — and Making Them Provable](#2-adopting-modern-nhi-discovery-strengths--and-making-them-provable)
3. [The 8-Stage Closed-Loop Brownfield Discovery Plane](#3-the-8-stage-closed-loop-brownfield-discovery-plane)
4. [Discovery by Contradiction & The 7-State Dark Identity Lifecycle](#4-discovery-by-contradiction--the-7-state-dark-identity-lifecycle)
5. [Multi-Domain Discovery Matrix Across 8 Source Families](#5-multi-domain-discovery-matrix-across-8-source-families)
6. [Zero-Knowledge (ZK) Collection Boundary & Per-Format Secret Canonicalization](#6-zero-knowledge-zk-collection-boundary--per-format-secret-canonicalization)
7. [Transcript-Measured Conformance Packs, `ADVISORY` Downgrade & WFQ Frontier Scheduler](#7-transcript-measured-conformance-packs-advisory-downgrade--wfq-frontier-scheduler)
8. [Completeness Metrics, Live Enterprise APIs & Standing-Trust Eradication Handoff](#8-completeness-metrics-live-enterprise-apis--standing-trust-eradication-handoff)

---

## 1. Why Brownfield Enterprises Break Inventory-First Security

Real enterprises never start from a clean greenfield CMDB. Years of acquisitions, shadow SaaS integrations, copied `.env` files, personal GitHub PATs, developer-installed MCP servers, and unowned IAM service accounts guarantee two realities:

1. **Inventories always lag execution reality.** If your security platform only tracks identities registered in Okta, Entra, or ServiceNow, every shadow workload and local coding agent is invisible by definition.
2. **Alert volume without graph position paralyzes SOC teams.** Listing 40,000 non-human identities (NHIs) ordered by count or last-seen date buries the 12 uninventoried credentials that sit one hop from production KMS, IdP admin planes, or CI/CD signing pipelines.

IronGraph v4 solves both simultaneously by fusing **Discovery by Contradiction** directly into its **live Two-Stage Identity Attack Graph**: every log line is treated as an independent witness against curated inventory, every uninventoried actor is immediately scored for Tier-0 reachability, and the graph steers future discovery effort straight toward the Tier-0 frontier.

---

## 2. Adopting Modern NHI Discovery Strengths — and Making Them Provable

IronGraph v4 adopts the strongest brownfield product capabilities popularized by modern NHI platforms (such as Clutch Security) and hardens each with **cryptographic verifiability**, **provable completeness bounds**, and **attack-path mathematics**:

| Brownfield Capability | Adopted in IronGraph v4 | How IronGraph Goes Further (Provable vs. Claimed) |
|---|---|---|
| **Agentless, API-first connectors** | Read-only scoped adapters ranked by Tier-0 proximity (`IdP`, `CloudIam`, `Cicd`, `Vault`, `AiPlatform`, `Saas`, `Endpoint`, `Scm`) | Every connector ships a **Conformance Pack** verified from the live **API Transcript** (`ApiTranscript::measure_coverage`); missing permissions or truncated pagination automatically downgrade the scope to **`ADVISORY`** (cannot claim absence) |
| **Full Identity Lineage** | Models origin, owner, storage, consumers, tools, and downstream resources in ESR v3 (`55` kinds) | Every lineage edge is **Ed25519-signed and bitemporal** (`valid_from` / `valid_until`), replayable as of any historical incident timestamp (`--at`) |
| **Shadow AI & MCP Discovery** | Discovers endpoint MCP/agent configs (`agent_export`), MDM/TPM devices (`device_posture`), SaaS OAuth grants, and cloud agent runtimes | Every discovered agent is scored immediately by **`TRE-A`** (Agentic Tier-0 Reachability Exposure) and ordered by Tier-0 reach, never raw count |
| **Vault Augmentation & Secret Sprawl** | Correlates identical secret material across Vault, CI/CD, Git repos, and endpoints without reading raw values into the server | Uses length-delimited per-format canonicalization + Tenant KMS `HMAC_SHA_256` (`irongraph.fingerprint.v1`); distinguishes **`COPIED_OUT`** (observed vault read + later write of identical MAC) from **`DUPLICATED`** |
| **Workforce Attribution** | Joins HR, IdP, SCM, and CI/CD logs to resolve creator, deployer, and business sponsor | Stores explicit `attribution_confidence_bp` (`0..=10000`); scores below threshold route to human attestation instead of silently guessing |
| **Behavioral Baselines** | Per-identity consumer, region, ASN, user-agent, and API-set baselines (`IdentityBehaviorBaseline`) | Joins behavioral drift directly to **graph distance from Tier-0** — drift 1 hop from Tier-0 always outranks drift on an isolated leaf |
| **Zero-Knowledge Collection** | Edge collectors execute inside the customer boundary; only opaque HMAC digests and metadata leave | Enforced by a tested data-flow contract (`contains_raw_credential_material` guard): zero raw secrets in the SQLite journal, cases, SGLang prompts, or training data |
| **Zero-Trust Migration & Eradication** | Automated credential & mediation upgrade ladders (`C0 → C3`, `M0 → M3`) | Driven by a **7-state ZK-safe migration controller** with 7-day traffic dry-runs, 3 rollback paths, CAEP 1.0 revocation, and **24-hour zero-auth dual-proof closure** (zero raw-secret replay) |

---

## 3. The 8-Stage Closed-Loop Brownfield Discovery Plane

Unlike static connector sweeps that poll every integration on a flat timer, IronGraph operates brownfield discovery as a **closed feedback loop** steered by the live Identity Graph:

```mermaid
flowchart TB
    Sources["1. Multi-Domain Sources\n(Cloud IAM, IdP, CI/CD, Vaults, SaaS,\nMCP Gateways, Endpoints/EDR, Code)"]
    Pages["2. Signed Producer Pages\n(1 Ed25519 Key per Producer/Scope/Kinds;\nApiTranscript Measured Coverage)"]
    Corr["3. Correlate Against Inventory\n(Key IDs, Client IDs, SPIFFE IDs, DPoP jkt,\nZK KMS HMAC Fingerprints)"]
    Known["4a. Known Identity\n(In trust.json Inventory ->\nSigned SQLite Journal + Incremental Update)"]
    Dark["4b. Unknown Identity: OBSERVED\n(DarkIdentityCase + Synthetic Role::Unclassified;\nZERO Global Coverage Fault!)"]
    Reach["5. Stage A + Stage B Reach Scoring\n(Reverse 0-1 SSSP to Tier-0,\nTRE / TRE-A, Governed-Only Costed Cut)"]
    Triage["6. Reach-Ordered Triage Queue\n(IMMEDIATE P1 at OBSERVED if Tier-0 Reachable;\nGET /v3/dark-identities & /v3/metrics)"]
    WFQ["7. Starvation-Proof WFQ Frontier Scheduler\n(schedule_discovery_budget:\nRaise Rate & Depth Near Tier-0 & Dark Clusters)"]

    Sources --> Pages --> Corr
    Corr -->|"Matched"| Known --> Reach
    Corr -->|"Contradiction"| Dark --> Reach
    Reach --> Triage
    Reach --> WFQ
    WFQ -.->|"8. Steered Next Poll Budget\n(Bounded by Family::max_poll_ceiling_s)"| Sources
```

**Why the dashed feedback loop (`7 → 1`) matters in brownfield estates**:
- When a single AWS CloudTrail or Okta audit event reveals a dark identity 1 hop from Tier-0, `schedule_discovery_budget` immediately boosts poll frequency and API pagination depth for that producer and its adjacent `Family::dependent_families()` (e.g., `CloudIam`, `Idp`, `Vault`, `Cicd`), while hard WFQ ceilings guarantee leaf connectors (`Saas`, `Helpdesk`) never starve.

---

## 4. Discovery by Contradiction & The 7-State Dark Identity Lifecycle

In legacy inventory-first engines, encountering an unknown endpoint triggered a fatal `INVALID_ASSERTION` fault that blinded the whole estate. In IronGraph v4 ([crates/irongraph-lineage/src/dark.rs](../crates/irongraph-lineage/src/dark.rs)), an uninventoried identifier observed in an authoritative log or API listing becomes a first-class **`DarkIdentityCase`** and receives a synthetic **`Role::Unclassified`** graph node so Stage B computes its Tier-0 reachability **immediately**.

```mermaid
stateDiagram-v2
    [*] --> OBSERVED: Authoritative log/API witness\nabsent from inventory\n(Synthetic Role::Unclassified)
    OBSERVED --> CORRELATED: Joined to provider object\n(AccessKeyId, OAuth client,\nSPIFFE ID, DPoP jkt, ZK MAC)
    CORRELATED --> ATTRIBUTED: Creator / deployer / sponsor resolved\n(confidence_bp >= threshold;\nlow confidence routes to attestation)
    ATTRIBUTED --> CLASSIFIED: C0-C3 & M0-M3 derived strictly\nfrom provider facts\n(OperatorOverride tracked with expiry)
    CLASSIFIED --> GOVERNED: Owner attested, review interval set,\nmigration target rung assigned
    GOVERNED --> RETIRED: Independent provider read-back\nproves DISABLED or DELETED
    GOVERNED --> ACCEPTED: Signed risk exception\n(<= 30 days, 2 distinct approvers)
    ACCEPTED --> CLASSIFIED: Exception expired or graph delta

    note right of OBSERVED
        IMMEDIATE P1 CASE (DARK_IDENTITY_TIER0_REACH)
        the instant Stage B confirms a path to Tier-0.
        Never waits for attribution or owner lookup!
    end note
```

### Non-Negotiable Lifecycle Rules

1. **Immediate P1 on Tier-0 Reach at `OBSERVED`**:
   - During `Journal::import` ([crates/irongraph-server/src/hybrid.rs](../crates/irongraph-server/src/hybrid.rs)), every dark identity whose synthetic `Role::Unclassified` node appears in `graph.witnesses` immediately emits `DARK_IDENTITY_TIER0_REACH` (`incident: true`, `priority: "P1"`).
   - `POST /v3/gatehouse/delta` automatically flags any dark identity in `dark_identities_involved` and elevates `protected_step_up_required: true` / `required_mediation: "M3"`.
2. **Confidence-Gated Attribution (No Guessing)**:
   - `DarkIdentityCase::attribute(actor, confidence_bp, min_confidence_bp, at)` advances to `ATTRIBUTED` only when `confidence_bp >= min_confidence_bp` (default `8000` bp = 80%). Below threshold, it leaves `creator_or_sponsor = None` and sets `needs_attestation = true` so human teams attest ownership rather than inheriting stale heuristic guesses.
3. **Evidence-Derived Posture (`classified_by_evidence`)**:
   - Credential (`C0–C3`) and mediation (`M0–M3`) classes are derived strictly from provider facts (`derive_credential_class`, `derive_mediation_class`). Any manual operator label is stored separately as an expiring `OperatorOverride` (`classified_by_evidence = false`) so manual overrides cannot hide gaps in evidence coverage.
4. **Durable Lifecycle Transitions & Zero-Downtime `TRUST_EPOCH` Promotion**:
   - Every dark-identity state transition (`CORRELATED`, `ATTRIBUTED`, `CLASSIFIED`, `GOVERNED`, `RETIRED`, `ACCEPTED`) is submitted via **`POST /v3/dark-identities/transition`** (`Journal::record_dark_transition` in [governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs)), persisted atomically in SQLite `dark_transitions`, and automatically replayed on `GET /v3/dark-identities`, `GET /v3/metrics`, and process restart.
   - Once a dark identity reaches `GOVERNED`, two authorized admins promote it cleanly into authoritative inventory via **`POST /v3/governance/trust-epoch`** (`SignedTrustEpoch` dual-signed by `review.approvers`) with **zero offline journal replay and zero server downtime**.
5. **Strict Exit Criteria**:
   - `RETIRED` requires non-empty independent provider read-back evidence (`retire`).
   - `ACCEPTED` requires **two distinct authenticated approvers** and a strict expiry `<= 30 days` (`accept_exception`).
6. **IdP / Cloud Org-Anchored & Passive DNS/ZTNA Shadow-Sandbox Discovery**:
   - **IdP & Billing-Root Anchor (`reconcile_idp_org_sandboxes`)**: Anchors brownfield discovery to corporate IdP SSO/OAuth federation (`idp_oauth` `federated_projects`) and cloud org billing roots (`aws_org_iam`). Any standalone testing sandbox authenticated via corporate IdP missing from `trust.expected` / `trust.producers` immediately raises **`DARK_SANDBOX_UNMONITORED`** (`P1` when hosting `HighValueAsset` / `AiModelIp` assets).
   - **Passive Egress DNS/ZTNA Witness (`reconcile_egress_dns_witness` & `egress_dns_witness` adapter)**: Closes the ~20% gap of unfederated credit-card / local-IAM standalone cloud accounts by inspecting corporate ZTNA/proxy/DNS logs (`*.googleapis.com`, `*.amazonaws.com`, `*.azure.com`) and opening a `DARK_SANDBOX_UNMONITORED` (`Role::Unclassified`) case immediately at `OBSERVED` whenever an endpoint or CI runner authenticates to an unmonitored cloud account/project ID.

---

## 5. Multi-Domain Discovery Matrix Across 8 Source Families

Every discovery source operates read-only (agentless wherever possible; signed local export only for endpoint configs/EDR/MDM). Eight production collector adapters ship directly in [deploy/production/providers.py](../deploy/production/providers.py) (`aws_iam`, `aws_org_iam`, `idp_oauth`, `github_cicd`, `vault_audit`, `agent_export`, `device_posture`, **`egress_dns_witness`**), each generating transcript-measured `ApiTranscript` conformance metadata and Ed25519-signed `POST /v3/pages` payloads:

| Source Family (`Family`) | Shipped Adapter(s) (`providers.py`) | Inventory Enumeration Call | Independent Log Witness Exposing Dark Identities | Lineage Edges Emitted (`ESR v3`) |
|---|---|---|---|---|
| **Cloud IAM** (`cloud_iam`) | `aws_iam`, **`aws_org_iam`** | Multi-account AWS Organizations / IAM users, roles, access keys, SCPs, OIDC providers | CloudTrail `accessKeyId` & `userIdentity`, Entra sign-in/audit, GCP Audit Logs | `AUTHENTICATES_AS`, `CAN_ASSUME_ROLE`, `CAN_ACCESS_RESOURCE`, `CONSUMED_BY` |
| **Enterprise IdP** (`idp`) | **`idp_oauth`** | Okta / Entra ID / Google OAuth apps, service principals, API tokens, consent grants | System log token/client IDs, consent grants, `ID-JAG` cross-app assertions | `MEMBER_OF`, `GRANT_ACTS_AS`, `HAS_LIVE_SESSION`, `SPONSORED_BY` |
| **CI/CD & SCM** (`cicd`, `scm`) | **`github_cicd`** | GitHub org/repo secrets, deploy keys, runners, Actions OIDC trust policies | Workflow runs, secret reads, OIDC token minting, repo pushes | `CONTAINS_SECRET`, `CONSUMED_BY`, `CAN_MINT_AS`, `CREATED_BY` |
| **Vaults & Secret Stores** (`vault`) | **`vault_audit`** | Vault mounts, secret paths, versions (metadata only — zero secret values) | Vault audit-device read/write events (`COPIED_OUT` vs `VAULTED_ONLY`) | `CONTAINS_SECRET`, `CAN_READ_STORE`, `CONSUMED_BY` |
| **Enterprise SaaS** (`saas`) | Custom signed collector / `idp_oauth` | Snowflake/Salesforce/Slack/Databricks connected apps, integration users, PATs, network policies | SaaS login & API execution history | `AUTHENTICATES_AS`, `CAN_ACCESS_RESOURCE`, `GRANT_ACTS_AS` |
| **MCP Gateway & AI Platforms** (`ai_platform`) | `agent_export`, `ig-gatehouse-pep` | Registered MCP servers, pinned tool manifests, DCR / Client ID Metadata Documents | Per-call Envoy/`ig-gatehouse-pep` logs & `Signed<Usage>` receipts | `INSTANTIATES_CLASS`, `INVOKED_BY`, `INVOKES_MCP_TOOL`, `TOOL_ACTS_AS`, `CALLED_TOOL` |
| **Endpoints / OS Hosts** (`endpoint`) | `device_posture`, `agent_export` | MDM/TPM device certs (`ES256`/`EdDSA`), EDR MCP/agent config & `.env` path/digest exports | Process lineage for `stdio` MCP children & local model runtimes | `INSTANTIATES_CLASS`, `AUTHENTICATES_AS` (`dpop_jkt_sha256` binding) |
| **Code Repositories** (`scm`) | `github_cicd` + ZK `fingerprint` | Edge secret-scanner candidates fingerprinted via Tenant KMS HMAC | Commit, PR, and push audit metadata | `CONTAINS_SECRET` (leak origin & time without storing secret bytes) |

---

## 6. Zero-Knowledge (ZK) Collection Boundary & Per-Format Secret Canonicalization

Brownfield discovery frequently inspects `.env` files, CI variables, Git history, and Vault placements — places where **raw secrets live**. IronGraph enforces a strict **Zero-Knowledge (ZK) Collection Boundary** so raw secret values **never enter the IronGraph server, SQLite journal, alert cases, SGLang prompts, or training datasets**:

```mermaid
flowchart LR
    Raw["Raw Secret Candidate\n(Inside Customer Edge Host Only)"] --> Canon["1. Per-Format Canonicalizer\n(API_KEY / PAT / OAUTH_REFRESH / JSON_SA_KEY;\nStrip BOM/Whitespace/Bearer; Sort JSON Keys;\nEnforce 16..65536 Byte Entropy Floor)"]
    Canon --> Preimage["2. Domain-Separated Preimage\nSHA-256('irongraph.fingerprint.v1' ||\nlen||tenant || len||provider || len||account ||\nlen||version || len||format || len||canonical)"]
    Preimage --> KMS["3. Tenant KMS GenerateMac\n(HMAC_SHA_256 — Key Never Exported)"]
    KMS --> Journal["4. Opaque 32-Byte MAC Only\n-> Signed POST /v3/pages\n-> IronGraph Identity Graph"]
```

### Exact Guarantees Implemented

1. **Per-Format Canonicalization** ([crates/irongraph-lineage/src/lib.rs](../crates/irongraph-lineage/src/lib.rs) & [deploy/production/providers.py](../deploy/production/providers.py#L40-L80)):
   - Supports strictly high-entropy machine secret formats (`API_KEY`, `PAT`, `OAUTH_REFRESH`, `JSON_SA_KEY`) with a `16..=65536` byte floor (excluding low-entropy passwords that could be dictionary-attacked).
   - Strips leading/trailing whitespace and `"Bearer "` prefixes; parses and canonically sorts keys for `JSON_SA_KEY` so formatting differences never break cross-placement matching.
2. **Format-Agnostic Cross-Account Scoped KMS HMAC Equality (`irongraph.fingerprint.v2`, default)**:
   - Per-format canonicalizers (`API_KEY`, `PAT`, `OAUTH_REFRESH`, `JSON_SA_KEY`) run *prior* to hashing, while **`format`, `provider`, `account`, and `version` are omitted from the HMAC preimage**:
     $$\text{Preimage}_{v2} = \text{SHA-256}\bigl(\text{"irongraph.fingerprint.v2"} \parallel \text{len}(\text{tenant}) \parallel \text{tenant} \parallel \text{len}(\text{canonical}) \parallel \text{canonical}\bigr)$$
   - A secret scanned from Vault KV as `API_KEY` and from a standalone sandbox `.env` as `PAT` (`Bearer ...`) produces the **exact same opaque 32-byte MAC** under Tenant AWS KMS `GenerateMac`, while `provider`, `account`, `version`, `detected_format`, and `fingerprint_version` travel as plaintext metadata on the signed edge.
   - **Mixed-Version Fleet Guard (`fingerprint_join_assurance`)**: During rolling `v1 → v2` upgrades, cross-version `COPIED_OUT` joins automatically downgrade to `ConnectorAssurance::Advisory` rather than silently reporting zero sprawl.
3. **`COPIED_OUT` vs. `DUPLICATED` Classification**:
   - **`COPIED_OUT`**: Identical KMS HMAC fingerprint observed after a Vault read and a subsequent write to a CI runner, Git repo, or laptop.
   - **`DUPLICATED`**: Distinct KMS HMAC fingerprints authenticating as the same target principal.
4. **Dormant Placement Exposure (Closing the Log-Only Blind Spot)**:
   - Log-only dark identity rates miss **dormant static `C0/C0b` keys** sitting idle in repos, CI, or vaults with zero 30-day API activity.
   - `compute_completeness_metrics` ([crates/irongraph-lineage/src/dark.rs](../crates/irongraph-lineage/src/dark.rs#L371-L398)) explicitly computes `dormant_placement_exposure_count` and `dormant_placement_exposure_bp` and exports them live on `GET /v3/metrics` (`irongraph_hybrid_dormant_placement_exposure_count`, `irongraph_hybrid_dormant_placement_exposure_bp`).

---

## 7. Transcript-Measured Conformance Packs, `ADVISORY` Downgrade & WFQ Frontier Scheduler

### 1. Transcript-Measured Coverage (`ConnectorAssurance::Authoritative` vs. `Advisory`)

A collector is **never** trusted to hardcode `permissions_ok: true` or `all_pages: true`. In [crates/irongraph-lineage/src/conformance.rs](../crates/irongraph-lineage/src/conformance.rs#L17-L76) and [deploy/production/providers.py](../deploy/production/providers.py#L89-L168):

- Every poll builds an **`ApiTranscript`** capturing `required_scopes`, `granted_scopes`, `page_tokens_consumed`, `final_next_token`, and an independent `canary_observed_id == canary_expected_id`, hashed into `transcript_digest` (`irongraph.transcript.v1`).
- If a cloud admin strips even a single read permission (triggering `AccessDenied`), `permissions_ok` drops to `false` and the connector's scope automatically downgrades to **`ConnectorAssurance::Advisory`**:
  - **Positive sightings** (e.g., an observed key or dark identity) remain alertable.
  - **Negative claims** ("no path exists to Tier-0") **fail closed** for `preflight`, `Gatehouse`, and `cutover` on any subgraph depending on that producer family!

### 2. Live Starvation-Proof WFQ Frontier Scheduler

`schedule_discovery_budget` ([crates/irongraph-lineage/src/conformance.rs](../crates/irongraph-lineage/src/conformance.rs#L103-L165)) is wired live into the background collector runner inside `irongraph-server hybrid listen` ([crates/irongraph-server/src/hybrid/service.rs](../crates/irongraph-server/src/hybrid/service.rs) via `Journal::wfq_poll_interval_s` in [governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs)). After every poll cycle, the runner recomputes each producer's dynamic next-sleep interval directly from live graph state:
- **Tier-0 graph proximity** (`0` hops → `100`, `1` hop → `80`, `2` hops → `55`, `3` hops → `35`)
- **Dark-identity clustering** (`dark_identity_count` + heavy weight on `dark_tier0_count`)
- **Hard per-family WFQ poll ceilings** (`Family::max_poll_ceiling_s()`):
  - `Idp`, `CloudIam`: `<= 300 s`
  - `Cicd`, `Vault`, `AiPlatform`, `Scm`: `<= 600 s`
  - `Saas`, `Endpoint`, `Collaboration`, `Hr`, `SelfHosted`, `Helpdesk`: `<= 1800 s`

This guarantees Tier-0-adjacent producers get maximum depth budget during active incidents while leaf sources remain bounded and starvation-free.

---

## 8. Completeness Metrics, Live Enterprise APIs & Standing-Trust Eradication Handoff

Inventory tools can only report how many identities they *found*; IronGraph measures an empirical lower bound on how many identities your inventory *missed*:

| Metric (`CompletenessMetrics`) | Formula / Meaning | APM L4 Exit Target | Exposed Live At |
|---|---|---|---|
| **`dark_identity_rate`** | Distinct uninventoried log identifiers (30 d) ÷ all distinct identifiers seen (30 d) | `< 2%` (`< 0.02`) | `GET /v3/dark-identities`, `GET /v3/metrics` (`irongraph_hybrid_dark_identity_rate_bp`) |
| **`dark_tier0_reach_open`** | Open dark identities with a confirmed Stage B path to Tier-0 | `0` open older than `24 h` | `GET /v3/dark-identities`, `GET /v3/metrics` (`irongraph_hybrid_dark_tier0_reach_open`) |
| **`median_time_to_correlate_s`** | Median `OBSERVED → CORRELATED` duration | `< 900 s` (`15 min`) | `GET /v3/dark-identities` |
| **`median_time_to_attribute_s`** | Median `CORRELATED → ATTRIBUTED` duration | `< 7 days` | `GET /v3/dark-identities` |
| **`source_coverage_bp`** | Expected sources with current conformant checkpoints ÷ expected sources | `10000 bp` (`100%`) | `GET /v3/dark-identities`, `GET /v3/maturity` |
| **`unattested_reachers`** | Tier-0 reachers without an attested owner | `0` older than `7 days` | `GET /v3/dark-identities` |
| **`classification_by_evidence_bp`** | Credentials whose `C`-class came from provider facts (not override) | `> 9500 bp` (`> 95%`) | `GET /v3/dark-identities` |
| **`dormant_placement_exposure_bp`** | Static `C0/C0b` placements with zero 30-day log activity | Trending to `0` on Tier-0 paths | `GET /v3/dark-identities`, `GET /v3/metrics` |

### Operational Flow: From Brownfield Sighting to Standing-Trust Eradication

1. **Discover**: Edge collectors (`providers.py collect`) stream signed pages across all 7 shipped adapters (`aws_iam`, `aws_org_iam`, `idp_oauth`, `github_cicd`, `vault_audit`, `agent_export`, `device_posture`, plus ZK `fingerprint`) into `POST /v3/pages`, paced dynamically by the live WFQ frontier scheduler.
2. **Score & Alert**: Uninventoried principals spawn `DarkIdentityCase`s (`Role::Unclassified`); any confirmed Tier-0 reach opens a P1 case immediately at `OBSERVED`.
3. **Contain Inline**: `POST /v3/gatehouse/delta` flags `dark_identities_involved` and enforces `M3` step-up; shadow agents cannot obtain `Journal::attest` authorization.
4. **Govern & Federate**: Analysts record durable transitions via `POST /v3/dark-identities/transition`, onboard workloads onto SPIRE (`C2`/`M3`) or MDM/TPM+DPoP (`C3`/`M3`) via [deploy/encapsulation/onboard_agent.sh](../deploy/encapsulation/onboard_agent.sh) (see [auto_identity_federation.md](auto_identity_federation.md)), and promote governed identities live via dual-admin signed `POST /v3/governance/trust-epoch`.
5. **Eradicate**: The **7-state ZK-safe migration controller** ([migration.rs](../crates/irongraph-server/src/hybrid/migration.rs)) retires legacy `C0/C0b` keys with 24-hour zero-auth ZK dual-proof closure, driving down **Standing-Trust Half-Life** on `GET /v3/maturity`.

---

## Reference Map

- **Dark Identity Lifecycle & Completeness Metrics**: [crates/irongraph-lineage/src/dark.rs](../crates/irongraph-lineage/src/dark.rs)
- **Durable Dark Transitions, Dual-Admin `TRUST_EPOCH` & Live WFQ Helper**: [crates/irongraph-server/src/hybrid/governance_epoch.rs](../crates/irongraph-server/src/hybrid/governance_epoch.rs)
- **Conformance Packs, API Transcripts, WFQ Scheduler & Behavioral Baselines**: [crates/irongraph-lineage/src/conformance.rs](../crates/irongraph-lineage/src/conformance.rs)
- **ZK Secret Canonicalizer, KMS HMAC Fingerprinting & 7 Multi-Domain Adapters**: [crates/irongraph-lineage/src/lib.rs](../crates/irongraph-lineage/src/lib.rs), [deploy/production/providers.py](../deploy/production/providers.py)
- **Live Discovery APIs, WFQ Loop & Prometheus Gauges**: [crates/irongraph-server/src/hybrid/health.rs](../crates/irongraph-server/src/hybrid/health.rs), [crates/irongraph-server/src/hybrid/service.rs](../crates/irongraph-server/src/hybrid/service.rs)
- **Companion Guides**: [identity_graph.md](identity_graph.md), [auto_identity_federation.md](auto_identity_federation.md), [graph_IR_OODA_reasoning.md](graph_IR_OODA_reasoning.md), [deploy_guide.md](deploy_guide.md)
