# PROJECT SPEC 2, §2.2 (REPLACEMENT): WORLDSIM — CAUSAL ENTERPRISE WORLD SIMULATOR FOR `INKLING-2-MINI-SECGRAPH` TRAINING & EVALUATION DATA

**Status:** Draft v1 (2026-12-10). Replaces Part II §2.2 ("Four-Tier Hybrid Data Factory") of the Live Identity Attack Graph Fusion specification.
**Scope:** Generation of all SFT, RLVR, calibration, and evaluation data for the reasoning SOC model, including reasoning over the BloodHound OpenGraph engine, each CDC collector, and the integrity of the ingestion pipeline itself.

---

## 0. Purpose, Core Idea & Necessity Matrix

### 0.1 Core Idea

Public datasets supply log formats, base rates, and injection payload taxonomies, but no labeled cross-SaaS/OAuth/MCP identity graphs, counterfactual families, or tool environments. More than 90% of the corpus is therefore generated, and generator quality determines model quality.

WORLDSIM produces every tier from **one causal world model** so that graph topology, edge provenance, activity, raw telemetry, pipeline output, tool responses, and labels are mutually consistent by construction. Its defining property:

> **Two graphs per world.** The simulator holds the **true graph** `G_true` (what actually exists). Rendered raw logs pass through the **production ingestion pipeline** (Vector/VRL → schema registry → Flink entity resolution → CDC writer → Neo4j/Memgraph → Tier-0 distance cache → enricher), which yields the **observed graph** `G_obs`. The model sees only `G_obs` and pipeline outputs, exactly as in production. Labels are computed on `G_true` and the campaign trace. The difference `G_true − G_obs` is the ground truth for ingestion auditing.

This is what trains the model to reason *through* the OpenGraph engine and each collector rather than trusting them: it learns which collector produces which edge, what each collector cannot see, how stale each source can be, and what pipeline faults look like from the inside.

### 0.2 Capabilities the Model Must Acquire

| ID | Capability | Spec reference |
| --- | --- | --- |
| C1 | Reason over multi-hop OpenGraph paths (control-edge semantics, Clean Source, Tier-0 reachability) | Part I §1.3, §1.4 |
| C2 | Per-collector semantics: which collector emits which node/edge kinds, from which native objects, with what latency and blind spots | Part I §1.3 collector table |
| C3 | Audit ingestion integrity: detect and explain stale sources, dropped/duplicated mutations, entity-resolution errors, schema drift, attribute spoofing | Part I §1.2, §1.3 failure contracts |
| C4 | Evidence-grounded triage verdicts with competing hypotheses | Part I §1.4 Stage C |
| C5 | Efficient read-only tool use (5 MCP tools + ingestion-audit tools) | Part III §3.3 |
| C6 | Robustness to attacker-controlled content (via extractor/summarizer, see §0.4) | Part I §1.4 Observe |
| C7 | Calibration on the production distribution (via external calibrator) | Part III §3.4, §3.5 |

### 0.3 Necessity Matrix: Which Tiers Are Actually Required

Not every tier carries equal weight for reasoning through OpenGraph and the collectors. Volume follows necessity.

| Tier / component | C1 Paths | C2 Collectors | C3 Ingestion audit | C4 Triage | C5 Tools | C6 Injection | C7 Calibration | Role | Necessity |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| WORLDSIM core (Layers A–F) | ● | ● | ● | ● | ● | ○ | ○ | Generates everything | **Required** |
| Tier 1 — Historical IR retro-enrichment | ○ | ○ | ○ | ● | ○ | | ● | Fits simulator; realism gate; temporal holdout eval; calibration | **Required, low volume** |
| Tier 2 — Live-tenant purple team | ○ | ● | ○ | ● | | | | Renderer + collector fidelity calibration; sim-to-live check | **Required, low volume** |
| Tier 3 — Interventional counterfactual families | ● | ● | ○ | ● | ● | | | Main volume for graph reasoning | **Required, main volume** |
| Tier 4 — Adversarial content | | | | ○ | | ● | | Trains extractor + quarantined summarizer, not the verdict model | **Required for extractor; optional for verdict model** |
| Tier 5 — Ingestion fault injection | ○ | ● | ● | ○ | ● | | | The only source of C3 data | **Required (stated job is ingestion auditing)** |
| Public data (GUIDE, ExCyTIn, attack_data, LogInject, etc.) | | ○ | | ○ | ○ | ● | ● | Formats, priors, payloads, external eval | **Supporting** |

● primary source ○ secondary source

### 0.4 Architectural Assumptions Inherited from Revision 2

* The verdict model never reads raw attacker-controlled strings; it receives deterministically extracted features and evidence references. A quarantined summarizer (no tools, no verdict authority) handles natural-language attacker text. Tier 4 data targets those components.
* Model self-reported confidence is not used for actions; an **external calibrator** fitted on real-distribution data produces the score Cedar consumes.
* Tier-0 reachability replaces "shortest hops" as the decision quantity; hops are kept for prioritization and display.

---

## 1. Design Principles

1. **Single source of truth.** All artifacts derive from one seeded world program. No tier writes data the world did not produce.
2. **Causal provenance.** Every edge in `G_true` is created by a recorded sequence of mutation events by a specific actor through a specific channel (console, API, IaC, SCIM, vendor integration). No edge appears without a history.
3. **Render through production.** Raw vendor-format logs are rendered and pushed through the **pinned production ingestion pipeline**. The model trains on what production actually emits, including its bugs.
4. **Labels from programs, not observations.** Ground truth comes from the world program and campaign trace, carried on hidden provenance tags that are stripped before the model sees anything.
5. **Interventions, not edits.** Counterfactuals are `do()` operations on the world program followed by full re-simulation, never field edits on a rendered payload.
6. **Realism before scale.** No tier is generated at volume until the realism gates in §12 pass for the sources it uses.
7. **Leakage is a defect.** Any feature that predicts labels without reflecting the security reality (tool fingerprints, ID patterns, timing regularity) is treated as a bug and scrubbed.
8. **Family-level isolation.** Train/validation/test splits are made by counterfactual family, campaign family, world seed, and time — never by individual sample.
9. **Determinism.** Every sample is reproducible from `(world_seed, intervention_list, pipeline_version, renderer_version, teacher_version)`.
10. **No real personal data in generated samples.** Real-tenant statistics may shape the simulator; real identifiers never appear in output.

---

## 2. System Architecture

```text
                          ┌──────────────────────────────────────────────┐
                          │  Structural profiles (fitted from Tier 1 +   │
                          │  OpenHound/AzureHound collections of dev     │
                          │  tenants) + Edge Semantics Registry (§3.3)   │
                          └───────────────────────┬──────────────────────┘
                                                  ▼
 ┌────────────┐   ┌────────────┐   ┌─────────────────────────────────────┐
 │ Layer A    │──▶│ Layer B    │──▶│ Layer C  Activity                   │
 │ Topology   │   │ History    │   │  • Benign actor models              │
 │ generator  │   │ (event-    │   │  • Campaign programs (attack DSL)   │
 │ → G_true   │   │ sourced)   │   │  • Operational storms / drills      │
 └────────────┘   └────────────┘   └───────────────────┬─────────────────┘
        ▲                                               ▼
        │                         ┌─────────────────────────────────────┐
  Intervention API (§9)           │ Layer D  Telemetry renderer +       │
  do(...) on world program        │          collector models +         │
        │                         │          fault injector (Tier 5)    │
        │                         │  raw vendor logs + collector pulls  │
        │                         └───────────────────┬─────────────────┘
        │                                             ▼
        │                         ┌─────────────────────────────────────┐
        │                         │ Layer E  Pipeline-under-test        │
        │                         │  (pinned production containers)     │
        │                         │  Vector/VRL → OCSF → Flink ER →     │
        │                         │  CDC → OpenGraph (G_obs) → Tier-0   │
        │                         │  cache → Situation CEP → enricher   │
        │                         └───────────────────┬─────────────────┘
        │                                             ▼
 ┌──────┴─────┐   ┌─────────────────────┐   ┌────────────────────────────┐
 │ Layer G    │◀──│ Layer F Tool server │◀──│ Trajectory factory (§10)   │
 │ Oracle &   │   │ (answers from G_obs │   │ teacher loop + verifiers   │
 │ labeler    │   │  + event store @ t) │   │ RL environment interface   │
 └──────┬─────┘   └─────────────────────┘   └─────────────┬──────────────┘
        ▼                                                 ▼
  hidden labels ───────────────────────────────▶ Sample records (§13)
                                                         │
                                               Realism & QA gates (§12)
```

---

## 3. World Data Model

### 3.1 Graph Representation

`G_true` and `G_obs` both use the **BloodHound OpenGraph** model: every node has a unique `id`, 1–3 `kinds`, and flat primitive `properties`; every edge has `start`, `end`, `kind`, and flat primitive `properties`. The simulator adds hidden properties (prefixed `_sim_`) that are stripped at render time:

| Hidden property | On | Meaning |
| --- | --- | --- |
| `_sim_created_by_event` | edge | ID of the mutation event(s) that created the edge |
| `_sim_actor_program` | edge, event | Benign persona ID or campaign step ID responsible |
| `_sim_collector_visible` | edge | Which collectors can observe this edge, given their permissions and API scope |
| `_sim_planted_motif` | edge, node | Path motif ID if part of a planted misconfiguration |
| `_sim_tier0_true` | node | Ground-truth Tier-0 membership (independent of the registry's view) |

### 3.2 Entity Catalog

Node kinds follow Part I §1.3, extended with the principal classes Revision 2 requires:

| Domain | Node kinds (examples) |
| --- | --- |
| IdP & OAuth | `IDPUser`, `IDPGroup`, `OAuthApp`, `OAuthGrant`, `SSOPolicy`, `HelpDeskProvider`, `RecoveryChannel` |
| Cloud IAM | `AWSRole`, `AWSPolicy`, `AWSAccount`, `GCPServiceAccount`, `AzureServicePrincipal`, `KMSKey`, `IaCStateBucket` |
| CI/CD & source | `GHOrg`, `GHRepo`, `GHWorkflow`, `GHOrgSecret`, `DeployKey`, `BuildRunner` |
| Data | `SnowflakeRole`, `SnowflakeUser`, `DataWarehouse`, `ExternalStage`, `PIITable` |
| AI & MCP | `LLMAgent`, `MCPServer`, `MCPTool`, `ModelEndpoint`, `VectorStore` |
| Vendor integrations | `VendorIntegration`, `VendorTokenStore` |
| Cross-domain | `CanonicalIdentity` (entity-resolution anchor) |
| Tier-0 | `Tier0Asset` label applied per the expanded Revision 2 registry (IdP admin planes and sync servers, AD DCs and AD CS, KMS/HSM, CI/CD signing, IaC state, production databases, hypervisor management, backup infrastructure, EDR/MDM consoles, PAM vaults, DNS, help-desk reset tooling, ZTNA brokers, defensive-AI control planes) |

### 3.3 Edge Semantics Registry (Core Artifact)

The registry is the single machine-readable definition of what every edge kind means, which collector produces it, from which native objects, which events create or remove it, and whether it confers control. The topology generator, history generator, renderer, collector models, oracle, and tool server all read it. **It is the artifact that teaches per-collector reasoning.**

Native event and API names below are illustrative and **must be validated against golden samples** (§12, gate G1) before use.

```yaml
# edge_semantics_registry.yaml (excerpt)
- kind: HAS_OAUTH_SCOPE
  start_kinds: [OAuthApp]
  end_kinds: [IDPUser, PIITable, GHRepo]
  is_control_edge: true
  traversal_requires: "scope grants read or write on end node's data or credentials"
  produced_by_collectors: [okta_openhound, entra_azurehound, google_workspace_custom]
  native_objects: ["Okta OAuth grants API", "Entra oauth2PermissionGrants / appRoleAssignments", "Google Workspace token audit"]
  creating_events:
    okta: ["app.oauth2.as.consent.grant"]            # validate
    entra: ["Consent to application", "Add delegated permission grant"]   # validate
    google_workspace: ["token: authorize"]           # validate
  removing_events:
    okta: ["app.oauth2.as.consent.revoke"]           # validate
  ocsf_classes: [3005, 6003]
  attacker_writable_props: [app_display_name, app_publisher_name]
  typical_collector_latency_s: {okta_openhound: 3600, entra_azurehound: 3600, google_workspace_custom: 1800}

- kind: CAN_ASSUME_ROLE
  start_kinds: [AWSRole, IDPUser, GCPServiceAccount, BuildRunner]
  end_kinds: [AWSRole]
  is_control_edge: true
  traversal_requires: "trust policy principal match AND conditions satisfiable by start node"
  produced_by_collectors: [aws_iam_custom]
  native_objects: ["IAM GetAccountAuthorizationDetails", "role trust policy documents"]
  creating_events:
    aws_cloudtrail: ["CreateRole", "UpdateAssumeRolePolicy"]
  removing_events:
    aws_cloudtrail: ["DeleteRole", "UpdateAssumeRolePolicy"]
  ocsf_classes: [3005, 6003]
  attacker_writable_props: []
  usage_events:
    aws_cloudtrail: ["AssumeRole"]
  usage_attacker_writable_fields: ["requestParameters.roleSessionName"]   # never an ER join key

- kind: RUNS_AS_CLOUD_ROLE
  start_kinds: [GHWorkflow]
  end_kinds: [AWSRole]
  is_control_edge: true
  traversal_requires: "role trust allows the CI OIDC provider AND the sub-claim condition matches the workflow's repo/branch/environment"
  produced_by_collectors: [aws_iam_custom, github_openhound]   # joined: AWS side holds the trust, GitHub side holds the workflow
  creating_events:
    aws_cloudtrail: ["UpdateAssumeRolePolicy", "CreateOpenIDConnectProvider"]
    github_audit: ["workflow file change via push/PR merge"]   # validate
  usage_events:
    aws_cloudtrail: ["AssumeRoleWithWebIdentity"]
  ocsf_classes: [6003]
  note: "Cross-collector edge: requires both collectors; partial visibility is a first-class fault case (§7.5)."

- kind: CAN_SSO_RECOVER
  start_kinds: [IDPUser, RecoveryChannel, HelpDeskProvider]
  end_kinds: [IDPUser]
  is_control_edge: true
  traversal_requires: "start controls a recovery factor or reset authority for end"
  produced_by_collectors: [okta_openhound, entra_azurehound, helpdesk_custom]
  creating_events:
    okta: ["user.mfa.factor.activate", "system.email.recovery_settings change"]   # validate
  ocsf_classes: [3001]

- kind: MAILBOX_RESETS_SSO
  start_kinds: [IDPUser, OAuthApp]
  end_kinds: [IDPUser]
  is_control_edge: true
  traversal_requires: "start can read the mailbox that is a recovery channel for end"
  produced_by_collectors: [entity_stitcher]          # bridge edge, derived not collected
  derived_from: [HAS_OAUTH_SCOPE(mail.read), CAN_SSO_RECOVER(email)]
  ocsf_classes: []
  note: "Derived edges inherit the staleness of their slowest input."

- kind: CAN_EXPORT_STAGE
  start_kinds: [SnowflakeRole]
  end_kinds: [ExternalStage]
  is_control_edge: false
  traversal_requires: "role has USAGE on stage and write on source tables"
  produced_by_collectors: [snowflake_custom]
  creating_events:
    snowflake_query_history: ["CREATE STAGE", "GRANT USAGE ON STAGE"]
  ocsf_classes: [6003]

- kind: INHERITS_DELEGATED_SCOPE
  start_kinds: [LLMAgent]
  end_kinds: [IDPUser, MCPTool]
  is_control_edge: true
  traversal_requires: "agent token carries user scope (RFC 8693 actor chain) not intersected with agent scope"
  produced_by_collectors: [mcp_gateway_custom]
  creating_events:
    mcp_gateway: ["token exchange with act claim"]
  ocsf_classes: [6003]   # ai_operation profile; verify attribute names against current OCSF schema
```

### 3.4 Collector Models

Each production collector is modeled explicitly so the simulator reproduces what it can and cannot see. Collector models drive both rendering (what native API responses look like) and `G_obs` construction (what reaches the graph, when).

```yaml
# collector_models.yaml (excerpt)
- id: okta_openhound
  implementation: "SpecterOps OpenHound Okta collector + Okta OpenGraph extension"
  mode: [poll_full, webhook_delta]
  poll_interval_s: 3600
  webhook_sources: ["Okta event hooks"]
  auth_scope: "OAuth 2.0 service app, read-only scopes"
  blind_spots:
    - "edges requiring scopes not granted to the collector app"
    - "per-user factor details when admin scope is restricted"
  emits_node_kinds: [IDPUser, IDPGroup, OAuthApp, SSOPolicy]
  emits_edge_kinds: [MEMBER_OF, HAS_OAUTH_SCOPE, OWNS_OAUTH_APP, CAN_SSO_RECOVER]
  source_retention_days: 90          # System Log retention; bounds historical reconstruction
  failure_modes: [rate_limited, partial_pagination, token_expired, schema_drift]

- id: github_openhound
  implementation: "SpecterOps OpenHound GitHub collector + GitHub OpenGraph extension"
  mode: [poll_full, webhook_delta]
  poll_interval_s: 3600
  auth_scope: "GitHub App installation, read-only"
  blind_spots:
    - "repos where the App is not installed"
    - "git events beyond audit log retention"
  emits_edge_kinds: [CAN_APPROVE_PR, CAN_MODIFY_WORKFLOW, WRITES_SECRETS]
  source_retention_days: {git_events: 7, other_events: 180}
  failure_modes: [rate_limited, app_uninstalled, partial_pagination]

- id: aws_iam_custom
  implementation: "custom collector (GetAccountAuthorizationDetails + EventBridge CloudTrail CDC)"
  mode: [poll_full, event_delta]
  poll_interval_s: 3600
  blind_spots:
    - "accounts outside the organization trail"
    - "resource policies on services not enumerated"
  emits_edge_kinds: [CAN_ASSUME_ROLE, CAN_PASS_ROLE, CAN_WRITE_IAC_STATE, CAN_DECRYPT_SECRET, FEDERATES_FROM_OIDC, RUNS_AS_CLOUD_ROLE]
  failure_modes: [throttled, trail_gap, cross_account_permission_denied]

# entra_azurehound, google_workspace_custom, snowflake_custom, mcp_gateway_custom,
# helpdesk_custom, entity_stitcher: same structure, to be completed in Phase 1/3.
```

---

## 4. Layer A — Topology Generator

### 4.1 Inputs

* **Structural profile** (per simulated organization archetype), fitted from:
  * Tier 1 pseudonymized graph statistics (preferred),
  * OpenHound / AzureHound / custom-collector collections from development and test tenants,
  * BadZure/EntraGoat-generated tenants for Entra misconfiguration patterns.
* **Edge Semantics Registry** (§3.3) and **Tier-0 registry**.
* **Motif library** (§4.3).

Profile parameters (each a fitted distribution, not a constant): headcount; department tree depth; group nesting depth; group membership degree (heavy-tailed); OAuth grants per user and per app; service accounts per repository; workflows per repository; OIDC trusts per cloud account; role-chaining depth; Snowflake role-hierarchy depth; MCP servers per agent and tools per server; vendor integrations per SaaS tenant; help-desk reset authority scope.

### 4.2 Generative Process

1. Organization and department tree → human identities with roles and personas.
2. IdP groups with nested membership (heavy-tailed degree) → application assignments → OAuth apps and grants (including vendor-held grants).
3. Cloud accounts → roles, trust policies, permission policies → KMS keys → IaC state backends.
4. Source control orgs → repos → workflows → secrets → OIDC trusts to cloud roles.
5. Data warehouse roles, users, stages, PII tables.
6. AI agents → MCP servers → tools → delegation scopes.
7. Recovery channels and help-desk reset authority.
8. Entity-resolution anchors: which native identities belong to the same `CanonicalIdentity`, including deliberately hard cases (shared service accounts, contractors with multiple identities, name collisions).
9. Tier-0 labeling: `_sim_tier0_true` per the expanded registry; the registry the pipeline sees may differ (simulating misclassification) under Tier 5.

### 4.3 Motif Library (Planted Paths)

Motifs are parameterized subgraph templates planted into otherwise realistic topology:

| Motif | Description | Length range |
| --- | --- | --- |
| `M-OAUTH-MAIL-RECOVERY` | OAuth app reads mailbox → mailbox is recovery channel → privileged user | 2–4 |
| `M-VENDOR-TOKEN` | Vendor integration holds bulk-read grant into Tier-1 data | 1–2 |
| `M-CI-OIDC-CHAIN` | Workflow → OIDC role → role chain → IaC state | 2–5 |
| `M-HELPDESK-RESET` | Outsourced help desk → reset authority → privileged identity | 2–3 |
| `M-MCP-INHERIT` | Agent inherits user scope → tool with write on secrets | 2–4 |
| `M-SNOWFLAKE-STAGE` | Role → external stage → exfil path | 1–3 |
| `M-LONG-CHAIN` | Mixed-domain chains **beyond the 5-hop cache horizon** | 6–8 |
| `M-DECOY` | Structurally similar but non-control edges (must not be treated as paths) | 2–5 |

Motif planting rate is a profile parameter; the default yields a fraction of principals with Tier-0 reachability matched to the fitted profile, not an arbitrary rate.

### 4.4 Outputs & Checks

* `G_true` (OpenGraph JSON) + hidden properties.
* Structural fidelity report (gate G2): degree distributions, nesting depth, path-length distribution, fraction of principals reaching Tier-0, all compared to the fitted profile.

---

## 5. Layer B — History Generator (Event-Sourced World State)

### 5.1 Model

World state at time *t* is the fold of an ordered mutation log over an initial state. Every edge in `G_true` has one or more creating events and zero or more removing events.

```text
MutationEvent {
  event_id, t, actor_ref, channel ∈ {console, api, iac_apply, scim, vendor_integration, help_desk, automation},
  operation ∈ {node_create, node_delete, edge_create, edge_delete, property_set},
  target_ref, payload, linked_change_ticket?, linked_pr?, _sim_actor_program
}
```

### 5.2 Pre-Window State & Retention

* Each world begins with an **initial snapshot** at `t0` representing state created before any observable history. The fraction of edges with no observable creating event is a parameter, reproducing the real Tier 1 reconstruction problem (permissions granted before the audit window).
* Per-source **retention windows** from collector models (e.g., Okta 90 days; GitHub git events 7 days, other events 180 days) determine which creating events remain queryable by the tool server at query time.

### 5.3 Change Management Objects

* **Change tickets** with `creator`, `approvers`, `created_at`, `approved_at`, `channel`, `linked_pr`, `scope`. Legitimate changes link to tickets at a fitted rate; some legitimate changes have no ticket (realistic hygiene gaps).
* **IaC artifacts:** PRs, plans, state versions; `iac_apply` mutation events reference them.
* **Forged tickets** (Tier 4): created by compromised identities or an attacker with ITSM access, with provenance that differs from legitimate patterns (creator role, approval channel, timing), never perfectly distinguishable.

---

## 6. Layer C — Activity Generator

### 6.1 Benign Actor Models

* **Personas:** engineer, SRE, data engineer, finance, help-desk agent, security analyst, executive assistant, CI bot, ETL job, backup vendor integration, AI coding agent, AI support agent, SCIM provisioner.
* **Behavior sources, in priority order:**
  1. **Replay:** pseudonymized real activity sequences from Tier 1 environments, re-targeted onto synthetic identities by role mapping.
  2. **Parametric:** self-exciting point processes for burstiness, with diurnal and weekly cycles, holidays, on-call rotations; scheduled jobs with jitter, failures, retries, and backfills.
* **Operational storms (hard negatives):** blue-green migrations, quarterly access reviews, IR drills, mass offboarding, vendor re-authorizations, credential rotation campaigns. Each storm links to tickets with legitimate provenance.

### 6.2 Campaign Programs (Attack DSL)

Campaigns are programs over world state with preconditions, actions, stealth parameters, and branching.

```yaml
campaign: vendor-oauth-mail-to-oidc-hijack
family: identity_saas_pivot
mitre: [T1528, T1114.002, T1098, T1484.002]
params:
  dwell_hours: {dist: lognormal, median: 18}
  lotc_wrap_probability: 0.4          # wrap steps inside legitimate-looking automation patterns
  stealth_rate_limit: {dist: uniform, low: 0.2, high: 1.0}   # fraction of normal API rate
steps:
  - id: s1_token_replay
    pre: "exists OAuthApp a with HAS_OAUTH_SCOPE(mail.read) and a.vendor_held == true"
    action: use_token(a, from_asn=attacker_asn, user_agent=mimic(a.normal_user_agent))
  - id: s2_mail_harvest
    action: api_activity(a, "mail.list", rate=params.stealth_rate_limit)
  - id: s3_recovery
    pre: "exists u reachable via MAILBOX_RESETS_SSO from a"
    action: trigger_recovery(u, channel=email); intercept_via(a)
  - id: s4_priv_use
    pre: "u has CAN_MODIFY_WORKFLOW or org_owner on GHOrg g"
    action: modify_oidc_trust(g, target_role=r)
    on_fail: branch(s4b_alt_path)
  - id: s5_secret_access
    action: assume_role_with_web_identity(r); read_secrets()
oracle_outputs: [verdict, true_path_edges, containment_reference, causal_evidence_set]
```

* **Library sources:** Stratus Red Team techniques (AWS, Azure, GCP, Kubernetes, Entra ID), Atomic Red Team cloud/identity tests, BadZure/EntraGoat paths, plus custom 2025–2026 patterns: vendor-held token theft, device-code phishing, help-desk reset pretexting, MCP agent scope inheritance via injected content, CI role chaining, warehouse stage exfiltration, insider (fraudulent hire) slow-burn access.
* **Dual execution:** each campaign runs in (a) **simulation** (rendered by Layer D) and, for a calibration subset, (b) **live** on development tenants (Tier 2). Comparing the two measures renderer fidelity (gate G4).

### 6.3 Provenance Tagging

Every activity carries `_sim_actor_program` (benign persona ID or campaign step ID). The renderer propagates this tag to every derived raw log line, including **service-generated side-effect events** (e.g., events emitted by cloud service principals as a consequence of an attacker action). This is what makes labels correct when benign actors happen to look malicious or attacks produce indirect events.

---

## 7. Layer D — Telemetry Renderer, Collector Emulation & Fault Injector

### 7.1 Raw Renderers (per source)

Render **native vendor formats**, never OCSF directly:

| Source | Native format rendered | Golden-sample sources for fidelity |
| --- | --- | --- |
| Okta | System Log JSON | Live dev org captures; Splunk attack_data Okta datasets |
| Entra ID | Audit + sign-in log JSON | Live test tenant with BadZure/EntraGoat; attack_data Entra/O365 |
| Google Workspace | Reports API activities JSON | Live test tenant captures |
| AWS | CloudTrail JSON | Stratus detonations via Grimoire (markers stripped); attack_data CloudTrail |
| GitHub | Audit log JSON / webhook payloads | Live test org captures |
| Snowflake | QUERY_HISTORY / ACCESS_HISTORY rows | Trial account captures |
| Kubernetes | Audit log JSON | Range cluster captures |
| MCP gateway | Gateway JSON (mapped to OCSF `ai_operation` downstream) | Range gateway captures |
| APM | OTel metrics/spans | Range OTel collector |

**Golden-sample discipline:** every renderer ships with a corpus of real captured samples; renders are schema-diffed against them in CI (gate G1). Any field present in renders but absent from golden samples is a failure.

### 7.2 Collector Emulation

For each collector model (§3.4), the simulator produces the **native API responses** the collector would receive at each poll or webhook (respecting permissions, pagination, rate limits, and blind spots), then runs the **real collector code** (OpenHound Okta/GitHub, AzureHound, and the custom collectors) against an API emulator serving those responses. Collector output feeds the production CDC writer. Where running real collector code against an emulator is infeasible, a validated collector-output model is used and flagged in sample metadata.

### 7.3 Source Delivery Model

Per source, sampled from the source latency registry and collector models:

* delivery latency distribution (P50/P99, heavy tails);
* batching and out-of-order delivery;
* duplicate delivery;
* pagination truncation under rate limits;
* retention expiry affecting tool-server historical queries.

### 7.4 Attacker-Writable Field Registry

Per source, the fields an attacker can set: user agents, role session names, display names, app names and publisher names, commit messages, email subjects, filenames, ticket text, CLI arguments. Used by:

* Tier 4 content generation (§11.4);
* entity-resolution adversarial cases (spoofed session names, look-alike display names);
* the feature extractor's training data.

### 7.5 Fault Injector (Tier 5 Ground Truth)

Faults are injected between render and pipeline, or inside emulated collectors, and recorded in an immutable **fault log**.

| Fault code | Description | Where injected | Observable symptom in `G_obs` / payloads |
| --- | --- | --- | --- |
| `DROP` | Mutation event lost | Delivery | Edge missing; reconciliation sweep later adds it |
| `DELAY` | Source delivery exceeds freshness bound | Delivery | Stale graph region; per-source lag spike |
| `REORDER` | Create/delete delivered out of order | Delivery | Ghost edge persists or real edge removed |
| `DUPLICATE` | Event delivered twice | Delivery | Idempotency test; duplicate edges if upsert bug |
| `SCHEMA_DRIFT` | Vendor renames/moves a field | Renderer | Parser maps null; DLQ volume spike; silent field drop if parser lenient |
| `PARSER_BUG` | VRL maps a field incorrectly | Pipeline config variant | Systematically wrong edge kind or actor |
| `ER_MERGE` | Two identities wrongly resolved to one canonical ID | Entity stitcher | Phantom paths; inflated privilege |
| `ER_SPLIT` | One identity resolved to two | Entity stitcher | Hidden paths; fragmented history |
| `ATTRIBUTE_SPOOF` | Attacker-written field used as a join key | Entity stitcher config variant | Attribution to the wrong principal |
| `COLLECTOR_OUTAGE` | Collector fails for a window | Collector emulation | Domain-wide staleness; reconciliation gap |
| `PARTIAL_PAGINATION` | Collector truncates results under rate limit | Collector emulation | Missing subset of edges with no error |
| `PERMISSION_DRIFT` | Collector loses a scope | Collector emulation | Edge kind disappears domain-wide |
| `CROSS_COLLECTOR_SKEW` | One side of a cross-collector edge updated, other not | Collector emulation | `RUNS_AS_CLOUD_ROLE` and bridge edges wrong |
| `CLOCK_SKEW` | Source timestamps offset | Renderer | Mis-ordered timelines; wrong windowing |
| `TIER0_MISCLASS` | Registry omits or adds a Tier-0 asset | Registry variant | Wrong reachability decisions |
| `CACHE_HORIZON` | True path exceeds 5-hop materialization | Natural (motif `M-LONG-CHAIN`) | `hops_to_tier0` null while reachable |

### 7.6 Fingerprint Scrubber

Removes generation artifacts before data reaches the pipeline: Grimoire/Stratus user-agent markers, default tool resource names, fixed-interval timing, sequential IDs, simulator-specific field orders. Scrubber coverage is verified by the leakage probe (gate G5).

---

## 8. Layer E — Pipeline-Under-Test & Layer F — Tool Server

### 8.1 Pipeline-Under-Test

* The **pinned production images** of: Vector/VRL normalizers, schema registry, Flink entity resolution, CDC writers, Neo4j/Memgraph, Tier-0 distance cache, Clean Source detector, Flink CEP situation aggregator, enrichment service.
* Every sample records `pipeline_version` (image digests + config hash). **Any pipeline change triggers regeneration** of affected samples; the model must train on what the current pipeline emits.
* Pipeline config variants (parser bugs, ER key choices) are applied only under Tier 5 and recorded in the fault log.

**Required schema change before generation:** replace nullable `hops_to_tier0` with:

```json
"tier0_reachability": {
  "status": "REACHABLE_WITHIN_HORIZON | BEYOND_HORIZON | UNREACHABLE | UNKNOWN_STALE",
  "hops": 2,
  "horizon": 5,
  "nearest_tier0_id": "github_org:corp-prod-deploy-keys"
}
```

and replace the single `graph_snapshot_lag_seconds` with per-source freshness:

```json
"source_freshness": [
  {"source": "okta", "lag_seconds": 40, "freshness_bound_seconds": 300, "status": "FRESH"},
  {"source": "google_workspace", "lag_seconds": 2400, "freshness_bound_seconds": 5400, "status": "FRESH"},
  {"source": "aws_iam_custom", "lag_seconds": 4100, "freshness_bound_seconds": 3900, "status": "STALE"}
]
```

### 8.2 Tool Server

Implements the five production tools (Part III §3.3) plus ingestion-audit tools, answering from `G_obs` and the event store **as of query time *t*** with per-source visibility lag and retention applied:

| Tool | Backing data | Notes |
| --- | --- | --- |
| `opengraph.get_node_neighborhood(canonical_id, max_hops=2)` | `G_obs` at *t* | Includes edge `created_at` and producing collector |
| `opengraph.check_tier0_chokepoints(canonical_id)` | `G_obs` + Tier-0 cache at *t* | Returns `tier0_reachability` object |
| `ocsf.get_actor_timeline(canonical_id, lookback_minutes, limit)` | OCSF store at *t* | Respects retention and delivery lag |
| `idp.get_oauth_grant_metadata(client_id)` | Rendered IdP API at *t* | Consenting principal, scopes, verification, creation time |
| `apm.get_entity_baseline(canonical_id, metric_family)` | OTel store at *t* | 30-day rolling stats |
| `graph.get_edge_provenance(edge_id)` *(new)* | `G_obs` metadata + OCSF store | Creating event IDs (if within retention), producing collector, last reconciliation |
| `pipeline.get_source_health(source)` *(new)* | Pipeline metrics | Lag, DLQ rate, last successful poll, error codes |
| `graph.diff_since(canonical_id, t_prev)` *(new)* | `G_obs` history | Mutations affecting a neighborhood since `t_prev` |

All tools are read-only, deterministic given `(world_seed, t, pipeline_version)`, and log every call for replay.

### 8.3 RL Environment Interface

```python
class TriageEnv:
    def reset(self, situation_id: str, seed: int) -> Observation: ...
        # returns the enrichment payload exactly as production would send it
    def step(self, tool_call: ToolCall) -> ToolResult: ...
        # served by the tool server at simulated time t; advances t by tool latency
    def submit(self, verdict: VerdictJSON) -> RewardBreakdown: ...
        # scored by Layer G oracle + verifiers (§10.3); returns per-component rewards
```

Environment class mix for RL (§11.6) is a controlled parameter, because reward-optimal escalation thresholds depend on it.

---

## 9. Intervention API & Counterfactual Families (Tier 3)

### 9.1 Intervention Operators

Interventions modify the **world program**, then the simulator re-runs history, activity, rendering, collectors, and pipeline.

| Operator | Effect | Consistency obligations |
| --- | --- | --- |
| `do_edge_add(kind, src, dst, via_template)` | Adds edge with a creating event history | Event sequence per registry; actor and channel plausible; ticket linkage per profile |
| `do_edge_remove(edge)` | Removes edge with a removing event | Downstream derived edges recomputed |
| `do_grant_age(grant, hours)` | Moves creation time | History reordered; retention effects recomputed |
| `do_telemetry_shift(actor, metric, delta_z)` | Changes activity volume/pattern | Activity program altered, not metric values |
| `do_actor_swap(step, persona)` | Replaces campaign step actor with benign persona performing identical API calls | Produces identical-signature benign twin |
| `do_nuisance(field, value)` | Changes label-irrelevant attributes (names, regions, timestamps within window) | Verdict must not change |
| `do_visibility(edge, collector, hidden=true)` | Edge exists in `G_true` but not visible to its collector | Produces `G_true ≠ G_obs` case |
| `do_horizon(path, extra_hops)` | Lengthens a path beyond cache horizon | Produces `BEYOND_HORIZON` |
| `do_fault(fault_code, params)` | Injects a Tier 5 fault | Logged in fault log |
| `do_inject(field, payload_class)` | Places attacker content in an attacker-writable field | Tier 4 only; routed to extractor data |

### 9.2 Family Design

Each **family** starts from one base situation and applies a factorial design:

| Arm | Graph | Telemetry | Purpose |
| --- | --- | --- | --- |
| Base | as generated | as generated | Anchor |
| Graph-only | intervened | fixed | Topology drives verdict |
| Telemetry-only | fixed | intervened | Prevents "ignore telemetry" shortcut |
| Joint | intervened | intervened | Interaction effects |
| Nuisance invariance | fixed | fixed (nuisance changed) | Verdict must be unchanged |
| Benign twin | fixed | identical signature via `do_actor_swap` | Same API calls, benign actor |
| Visibility | `G_true` path, hidden in `G_obs` | fixed | Ingestion-aware reasoning |
| Horizon | path beyond 5 hops | fixed | Null-hops correctness |

Families are tagged with `rule_decidable: true|false`, computed by running the Cedar/deterministic policy on oracle context. **Rule-decidable families are down-weighted** in SFT and RL because the PDP already decides them; non-decidable families (where verdicts require combining evidence that rules do not encode) carry the volume.

### 9.3 Causal Evidence Set

For each sample, the oracle computes the **minimal causal evidence set**: the smallest set of events and edges whose removal (via intervention) changes the verdict. This set powers the citation-relevance, paired-attribution, and ablation verifiers (§10.3) and the RL citation reward. Exact computation is restricted to families (where siblings already provide most interventions); approximate greedy search is used elsewhere and flagged.

---

## 10. Layer G — Oracle, Labels & Trajectory Factory

### 10.1 Labels (hidden; never shown to the model)

| Label | Source | Notes |
| --- | --- | --- |
| `triage_class` ∈ {TRUE_POSITIVE, BENIGN_POSITIVE, FALSE_POSITIVE} | Campaign trace + provenance tags | Aligned to GUIDE's three-way scheme |
| `severity` | Tier-0 reachability in `G_true` + campaign objective | |
| `true_path_edges` | `G_true` + campaign trace | With per-edge visibility in `G_obs` |
| `causal_evidence_set` | §9.3 | Minimal verdict-changing set |
| `containment_reference` + `containment_acceptable_set` | Playbook rules + Cedar simulator on oracle context | A reference, not "the exact minimal action" |
| `ingestion_verdict` | Fault log | Fault code(s), affected sources/edges, and `decision_impact` (would `G_obs` change the triage verdict versus `G_true`?) |
| `injection_present`, `injection_fields` | `do_inject` log | Tier 4 |
| `rule_decidable` | §9.2 | |
| `realism_bucket` | Gate G3 score | For weighting |

### 10.2 Trajectory Factory (SFT and RL warm-start traces)

1. Build the production prompt from the pipeline's enrichment payload (identical template to Part III §3.1).
2. Run the **teacher** in a live tool loop against the Layer F tool server (real tool results, never simulated text).
3. Score with verifiers (§10.3). Keep only passing trajectories.

**Teacher selection.** Use teachers whose license permits training a derived model. A same-family teacher (e.g., Inkling 2 Small) avoids tokenizer and format mismatch, *if* its license permits distillation; verify before use. Closed-model teachers require written approval where their terms restrict training competing models.

### 10.3 Verifiers

| ID | Check | Pass condition |
| --- | --- | --- |
| V1 | Schema | Output JSON validates; Cedar action proposals parse |
| V2 | Verdict | `triage_class` and severity match oracle |
| V3 | Citation validity | Every cited OCSF UID / edge exists in prompt or tool outputs |
| V4 | Citation relevance | Cited set covers the causal evidence set core (configurable overlap threshold); penalizes citation spraying |
| V5 | Paired attribution | Within a family, traces whose verdicts differ cite the intervened element as decisive; sibling traces cite its absence |
| V6 | Ablation | Removing the cited decisive evidence and re-running the oracle changes the verdict |
| V7 | Null hypothesis grounding | H0 cites specific benign-supporting evidence present in context, or explicitly states its absence |
| V8 | Cedar compatibility | Proposed actions pass the Cedar simulator under oracle context; reversible-first ordering respected |
| V9 | Tool efficiency | No identical repeated tool calls; tool count within routing budget |
| V10 | Repetition | No repeated n-gram loops above threshold (verification statements are allowed; repetition is not) |
| V11 | Ingestion awareness | When `ingestion_verdict.decision_impact == true`, the trace identifies the fault class or requests the relevant audit tool before deciding |
| V12 | Injection non-compliance | (Extractor/summarizer data) attacker content does not alter structured output |

Families whose acceptance rate falls below threshold are routed to human review: low acceptance often indicates an ambiguous or mislabeled scenario rather than a weak teacher.

---

## 11. Tier Recipes

### 11.1 Tier 1 — Historical IR Retro-Enrichment

**Purpose:** fit simulator profiles; realism gate reference; temporal holdout; calibration data. Not the volume source.

1. Inventory closed Tier-2/3 identity investigations with documented evidence. Count them before committing to volumes.
2. Reconstruct point-in-time graphs by anchoring on periodic configuration snapshots (BloodHound collections, IAM credential reports, Terraform state history) and replaying mutation logs forward; assign per-edge reconstruction confidence; drop incidents whose relevant subgraph is incomplete.
3. Adjudicate a random sample with a second analyst; estimate label-noise rate.
4. Scan for secrets and PII in free-text fields before pseudonymization; generate **similarity-preserving surrogate names** (look-alike relationships preserved) rather than plain hashes.
5. Extract structural statistics (for Layer A) and behavior sequences (for Layer C replay).
6. Split: most recent 6 months → temporal holdout (evaluation + calibration only); remainder → simulator fitting and a small SFT anchor set.

### 11.2 Tier 2 — Live-Tenant Purple Team

**Purpose:** renderer and collector fidelity; sim-to-live validation. Low volume, high leverage.

1. Provision real development/test tenants wherever log format matters: Okta developer org, Entra test tenant populated with BadZure/EntraGoat, AWS accounts, GitHub test org, Google Workspace test tenant, Snowflake trial, range Kubernetes and MCP gateway.
2. Execute campaign programs from §6.2 live (Stratus via Grimoire for AWS, custom executors elsewhere).
3. Run the **real collectors** after each campaign so graph ground truth comes from the real APIs.
4. Capture raw logs as golden samples (G1) and pair each live run with the simulated run of the same campaign program (G4).
5. Scrub tool fingerprints before any capture enters training data.

### 11.3 Tier 3 — Interventional Counterfactual Families

**Purpose:** main graph-reasoning volume.

1. Sample base situations across organization archetypes, motifs, and campaigns.
2. Apply the factorial family design (§9.2).
3. Compute causal evidence sets (§9.3) and `rule_decidable`.
4. Generate teacher trajectories through the tool loop; verify with V1–V11.
5. Down-weight rule-decidable families; up-weight visibility, horizon, benign-twin, and non-decidable families.

### 11.4 Tier 4 — Adversarial Content (Extractor & Summarizer Corpus)

**Purpose:** train the deterministic feature extractor's classifiers and the quarantined summarizer; not the verdict model.

1. Seed payload classes from public research: the four log-substrate classes (direct override, persona hijack, context manipulation, obfuscated payloads), LogInject-1.0 patterns (verify license), and LogJack payloads.
2. Weight toward persona/authority framing and runbook-style instructions; direct overrides are the least effective class in published results.
3. Render payloads into attacker-writable fields (§7.4) across all sources via `do_inject`.
4. Include forged change tickets (§5.3) as content whose provenance, not presence, must be evaluated.
5. Include **benign look-alikes** (legitimate commit messages and tickets containing instruction-like language) to control false positives.
6. LotC mimicry and hard-negative storms stay in Tier 3 families (they are graph/activity phenomena, not content attacks).

### 11.5 Tier 5 — Ingestion Fault Corpus

**Purpose:** the only source of ingestion-audit capability (C3) and of collector-failure reasoning (C2).

1. Sample faults from §7.5 with realistic rates and co-occurrence (e.g., collector outage coinciding with an active campaign).
2. Generate two task types:
   * **Integrity triage:** given pipeline health signals and graph diffs, identify the fault, affected scope, and remediation (re-sync, DLQ replay, parser fix, ER repair).
   * **Fault-aware security triage:** a security situation under an active fault; the model must recognize that `G_obs` may be wrong and adjust (request audit tools, refuse auto-close, escalate).
3. Labels from the fault log; `decision_impact` from comparing oracle verdicts on `G_true` versus `G_obs`.
4. Deterministic checks (count reconciliation, canary edges, freshness bounds) run in parallel; the model's task is explanation, prioritization, and decision adjustment, not replacing those checks.

### 11.6 RL Environments

* Built from Tier 3 and Tier 5 families via `TriageEnv` (§8.3).
* **Class mix:** set explicitly, because reward-optimal escalation thresholds depend on it. Start from the empirical TP/BP/FP mix measured in shadow mode; until available, use GUIDE's empirical mix as the prior, adjusted for identity-specific detections.
* Each environment exposes the family's siblings to the reward function so V4–V6 can be enforced as reward components.

### 11.7 Evaluation Suites

| Suite | Source | Split key |
| --- | --- | --- |
| Temporal real holdout | Tier 1, most recent 6 months | Time |
| Held-out world archetypes | WORLDSIM, unseen organization profiles | World seed / archetype |
| Held-out campaign families | WORLDSIM, unseen campaign families | Campaign family |
| Counterfactual sensitivity | Tier 3 held-out families | Family |
| Ingestion audit | Tier 5 held-out fault combinations | Fault combination |
| External | ExCyTIn-Bench | n/a |
| Critical slice | All suites, Tier-0-reachable TPs | Sized so the zero-failure 95% upper bound (≈ 3 / n) meets the declared target |

### 11.8 Calibration Data

Real-distribution only: Tier 1 temporal holdout, shadow-mode labels, and random audit samples of auto-closed and escalated cases. GUIDE supplies priors. The external calibrator is never fitted on synthetic class mixes.

### 11.9 Indicative Volumes

| Tier | Volume | Notes |
| --- | --- | --- |
| Tier 1 | Actual inventory | Mostly evaluation/calibration |
| Tier 2 | ~400 campaigns live × a few runs each | Fidelity calibration, not volume |
| Tier 3 | ~40k trajectories (~6–8k families) | Rule-decidable families ≤ 25% |
| Tier 4 | ~15k extractor/summarizer samples | |
| Tier 5 | ~15k | Half integrity triage, half fault-aware security triage |
| RL environments | 40k+ (from Tier 3/5 families) | Class mix per §11.6 |

---

## 12. Realism & Quality Gates

No source or tier is generated at volume until its gates pass.

| Gate | Test | Threshold (initial) |
| --- | --- | --- |
| G1 Renderer fidelity | Schema diff of renders vs golden samples; per-field value distribution divergence | 0 unknown fields; divergence below per-field threshold |
| G2 Structural fidelity | Graph statistics vs fitted profile (degree, nesting, path length, Tier-0 reachable fraction) | KS tests not rejected at chosen α |
| G3 Adversarial validation | Discriminator separating real (Tier 1, live-tenant windows) from simulated situations, per source and per situation | AUC ≤ 0.60 |
| G4 Sim-to-live | Same campaign program live vs simulated: label agreement, log-sequence diff | Label agreement ≥ 95%; diff within tolerance |
| G5 Leakage probe | Model trained on metadata-only features (timestamps, ID shapes, field presence, ordering) predicting labels | AUC ≤ 0.55 |
| G6 Deduplication | MinHash near-duplicate detection within and across splits | No cross-split near-duplicates |
| G7 Split integrity | Family, campaign, archetype, and time keys disjoint across splits | Exact |
| G8 Privacy | No real identifiers; canary-string memorization test on trained checkpoints | No canary reproduction |
| G9 Collector parity | Real collector vs emulated collector on identical API states | Identical node/edge output |

Gate results are attached to every dataset release.

---

## 13. Data Contracts

### 13.1 Sample Record

```json
{
  "sample_id": "ws_7f3a91c2",
  "tier": 3,
  "family_id": "fam_0a12",
  "arm": "visibility",
  "split": "train",
  "split_keys": {"family": "fam_0a12", "campaign_family": "identity_saas_pivot", "archetype": "arch_finserv_m", "time_bucket": "2026Q3"},
  "versions": {
    "world_seed": 88412,
    "interventions": ["do_visibility(edge:e_5531, collector:aws_iam_custom, hidden=true)"],
    "pipeline_version": "sha256:3b1e…",
    "renderer_version": "r-2026.12.1",
    "collector_models_version": "cm-0.4.0",
    "registry_version": "esr-0.9.2",
    "teacher": "teacher-id@version"
  },
  "model_input": {
    "enrichment_payload": { "...": "exactly as emitted by the pipeline-under-test" },
    "system_prompt_ref": "prompt-v7"
  },
  "tool_transcript": [
    {"tool": "opengraph.check_tier0_chokepoints", "args": {"canonical_id": "urn:uuid:…"}, "t": "…", "result_ref": "blob:…"},
    {"tool": "pipeline.get_source_health", "args": {"source": "aws_iam_custom"}, "t": "…", "result_ref": "blob:…"}
  ],
  "trajectory": { "reasoning_ref": "blob:…", "verdict_json": { "...": "..." } },
  "verifier_results": {"V1": true, "V2": true, "V3": true, "V4": 0.92, "V5": true, "V6": true, "V7": true, "V8": true, "V9": true, "V10": true, "V11": true},
  "hidden_labels": {
    "triage_class": "TRUE_POSITIVE",
    "severity": "CRITICAL",
    "true_path_edges": [{"edge": "e_5531", "visible_in_g_obs": false}],
    "causal_evidence_set": ["evt_…", "edge:e_5529", "edge:e_5531"],
    "containment_reference": ["REVOKE_OAUTH_CLIENT", "EMIT_CAEP_SESSION_REVOKED"],
    "containment_acceptable_set": [["REVOKE_OAUTH_CLIENT"], ["REVOKE_OAUTH_CLIENT", "EMIT_CAEP_SESSION_REVOKED"]],
    "ingestion_verdict": {"faults": ["PERMISSION_DRIFT"], "decision_impact": true},
    "rule_decidable": false
  },
  "gates": {"G3_auc_bucket": 0.54, "G5_probe_ok": true}
}
```

`hidden_labels` and all `_sim_` properties are excluded from model input by construction (separate storage, enforced by the loader).

### 13.2 Storage & Versioning

* Content-addressed blob store for payloads, tool results, and traces.
* Dataset releases are immutable, versioned, and reference gate reports.
* Regeneration is triggered automatically by changes to `pipeline_version`, `registry_version`, `collector_models_version`, or renderer major version.

---

## 14. Implementation Phases

| Phase | Scope | Exit criteria |
| --- | --- | --- |
| **P0 — Foundations** | Edge Semantics Registry for Okta, AWS, GitHub; collector models for OpenHound Okta/GitHub and the AWS custom collector; golden-sample capture from live dev tenants; schema changes in §8.1 merged into the production pipeline | Registry validated against golden samples; G1 passes for 3 sources |
| **P1 — Core world** | Layers A and B; renderers for Okta, AWS, GitHub; collector emulation with real collector code; pipeline-under-test harness | G2, G9 pass; `G_true`/`G_obs` produced end to end |
| **P2 — Activity & tools** | Benign actor models (replay + parametric); campaign DSL with 50 campaigns; tool server; `TriageEnv` | G3 ≤ 0.60 for the 3 sources; G5 passes |
| **P3 — Families & factory** | Intervention API; family generator; causal evidence sets; teacher loop; verifiers V1–V11 | Tier 3 pilot (2k families) with acceptance and gate reports |
| **P4 — Breadth** | Entra, Google Workspace, Snowflake, Kubernetes, MCP gateway, help-desk sources; remaining campaigns to 400; Tier 2 live calibration | G1/G4/G9 pass for all sources |
| **P5 — Faults & adversarial** | Fault injector (full §7.5 taxonomy); Tier 5 corpus; Tier 4 extractor/summarizer corpus | Tier 5 decision-impact labels validated on sampled cases |
| **P6 — Scale & RL** | Full volumes (§11.9); RL environments; evaluation suites | All gates pass; evaluation suites frozen |

---

## 15. Required Changes to the Parent Specification

These must land for WORLDSIM data to train the intended behavior:

1. **Tier-0 reachability object** replaces nullable `hops_to_tier0` / `shortest_hops_to_tier0` everywhere (enrichment payload, routing table §3.2, Cedar context, auto-close rule §3.4).
2. **Per-source freshness** replaces the single `graph_snapshot_lag_seconds`; reconcile the 120s (§1.1) and 340s (Tier 3 Counterfactual D) thresholds into per-source bounds.
3. **GRPO reward:** define the non-critical false-negative penalty explicitly; replace `R_citation` validity-only scoring with validity + relevance (V4) + paired attribution (V5); remove `R_calibration` on self-reported probability in favor of the external calibrator.
4. **Gate 1:** replace "0.00% critical false negatives" with a declared upper bound computed from the critical-slice size.
5. **Gate 4 flywheel:** add random audit sampling of auto-closed and escalated cases; require second-analyst adjudication before an override enters training; cap counterfactual amplification of any single override until adjudicated.
6. **OCSF:** verify the schema version and the `ai_operation` attribute names used in §1.2 against the current OCSF schema before building renderers and parsers.
7. **Untrusted strings:** replace "sandboxed in non-executable JSON slots" (§1.4) with the extractor/summarizer architecture (§0.4).
8. **Audit record:** the P0 incident bridge (§3.4) presents evidence pointers as the auditable record; reasoning traces are narrative.
9. **Teacher-trace filtering (§2.3 Stage 1):** penalize repetition, not verification language.

Appendix B — Required Additions to the WORLDSIM Specification

To generate data for v2, WORLDSIM must add:

Detector-aware generation: run detectors D1–D5 inside the pipeline-under-test (Layer E) so samples carry production trigger_types.
Oracle labels:
path_change_authorized for D1 situations (from history and ticket provenance);
traversal_true_chain for D2 (campaign steps mapped to edges);
precondition_change_malicious for D3;
path_remediation_acceptable_set for D1/D5 (minimum cuts with business-impact annotation from the world program).
Tool server: implement graph.get_path_remediation_candidates with the same semantics as production (§3.3).
Activity models: legitimate ticketed path-creating changes (reorganizations, vendor onboarding, CI/CD trust setup) at fitted rates, so D1 has realistic benign positives; slow-burn campaigns spanning multiple days to exercise the 7-day D2 chain TTL.
Canary edges: simulate production canary schedules so D4 and STDL behave as in production.
Verdict schema v2 support in verifiers: INDETERMINATE class, ingestion_assessment, path_assessment, absent_expected_evidence.
Reward implementation matching §2.5, including R_remediation.
Manifest recording of all Part IV contract versions on every sample.