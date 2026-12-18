# IronGraph — Real-Time Identity Attack Graph Fusion & Deterministic Cedar SOAR

IronGraph connects **who can reach a protected system**, **who actually used that access** and **which change would remove it**. It joins identity and permission changes with runtime events, explains paths to Tier-0 assets and evaluates proposed responses against Cedar policies. Security operations teams can trace a decision back to the evidence, graph state and policy that produced it.

Consider a service credential stored in both a CI variable and a vault. A developer can reveal the CI copy. A scheduled workload uses the vault copy. An agent later uses the same credential. IronGraph can distinguish the developer's potential access from the agent's observed use, check the authorization in effect at the time and show why removing one copy has a smaller operational impact than revoking the credential.

[Production deployment](#production-deployment) · [Quick start](#quick-start) · [Architecture](#architecture) · [Path management](#dynamic-identity-path-management) · [Detectors](#continuous-dynamic-path-detectors) · [Collectors](#multi-domain-collector-matrix) · [SOC/SOAR](#enterprise-soc-and-soar-compatibility-matrix) · [Hybrid](#hybrid-identity-lineage-and-standing-trust) · [Triage and Cedar](#self-hosted-triage-and-deterministic-cedar-soar) · [HTTP API](#http-api) · [WORLDSIM](#worldsim-and-model-development) · [Verification](#development-and-verification)

**Release status** — The single-tenant investigation service has passed a local release, installation and recovery rehearsal. The hybrid decision plane runs in shadow mode. Production authorization requires evidence from the target environment. No live cloud change, customer rollout or autonomous containment is claimed.

## What runs today

| Entry point | What it does | Operating boundary |
|---|---|---|
| [`irongraph-server serve`](crates/irongraph-server/src/main.rs) | Accepts telemetry and graph changes over HTTP, runs D1–D5, calls self-hosted SGLang for triage and evaluates the v2 Track A policy | ESR 2.1 and the existing nine-tool model contract. Starts in shadow mode by default. The server records decisions and remediation state locally. |
| [`prepare-evidence` and `hybrid`](crates/irongraph-server/src/hybrid.rs) | Joins scoped metadata, replays signed history, evaluates control and data exposure, produces analyst cases and simulates Cedar v4.1 decisions | Single-tenant v3 shadow service and CLI with a signed journal, four investigation tools and optional HTTPS case delivery. No inference service or Clutch feed required. |
| [Gatehouse](gatehouse/src/lib.rs) and [`ig-receiver`](gatehouse/src/bin/ig-receiver.rs) | Verify graph and task signatures, exact downstream entitlement, policy freshness and replay state before the protected operation | The executable covers one pinned local status read. Other resources must integrate the verifier and enforce exclusive mediation. |
| [Production tools](deploy/production/) | Package signed releases, install and check a tenant, rotate access tokens, back up and restore the journal, and evaluate rollout evidence | Linux single-host installation. Operators control trust roots, provider credentials, ingress and release approval. |
| [WORLDSIM](causal_factory/) | Builds synthetic investigations, counterfactuals, ingestion faults and training artifacts | Offline dataset factory. Live Tinker training is optional. |

The [operations guide](docs/operations.md) covers authenticated intake, independent agent exposure, downstream enforcement, workload cutover and release checks. The [v3.2 design](irongraph_hybrid.md) describes the wider rollout. The [hybrid operator guide](docs/hybrid.md) covers the current pilot and signing contract. [Appendix C — completion review](docs/hybrid-completion.md) records the earlier gap assessment, owners and acceptance targets.

## Production deployment

Use the [deployment runbook](docs/production.md) for the host prerequisites, trust inventory, service units, TLS, provider setup, recovery and acceptance evidence. For a fully local rehearsal with temporary keys and mocked AWS data, run the following from the checkout.

```bash
bash deploy/production/setup.sh
source .venv/bin/activate
bash tests/verify_production.sh
```

The first command creates a Python environment and fetches the locked Cargo dependencies. On a prepared host, use `bash deploy/production/setup.sh --check`. The verification script builds both release binaries, exercises the authenticated HTTP service, packages a signed release, tests tamper rejection, and restores a journal after a protected resource read. It requires loopback access. It does not start a persistent service or provision cloud resources.

For a controlled installation, the release authority runs the package command on the build host. The service account runs the install and validation commands with an independently pinned key and reviewed tenant inventory.

```bash
umask 077
ctl=deploy/production/igctl.py
python3 "$ctl" package --output out/release-001 --signing-key "$RELEASE_SIGNING_KEY"
python3 "$ctl" install --prefix "$HOME/irongraph" --release out/release-001 \
  --public-key "$PINNED_RELEASE_PUBLIC_KEY" --trust "$CONFIG/trust.json" \
  --conformance "$CONFIG/conformance" --integrations "$CONFIG/integrations.json"
python3 "$ctl" doctor --prefix "$HOME/irongraph"
bash deploy/production/service.sh check "$HOME/irongraph"
```

Omit `--integrations` for push-only intake. Installation creates private bearer files and a systemd user unit. Start the service explicitly with `bash deploy/production/service.sh enable "$HOME/irongraph"` after configuring the host. The default listener is `127.0.0.1:8081`. The [mTLS ingress example](deploy/production/nginx.conf.example) requires site certificates and validation before use.

| Operational question | Check |
|---|---|
| Is the listener responding? | Authenticated `GET /v3/live` |
| Is evidence sufficiently current for investigations? | `GET /v3/ready` or `igctl.py status --prefix PREFIX`. An empty journal returns unready. |
| Are deliveries or resource receipts outstanding? | `GET /v3/metrics` exposes queue depth, coverage lag, integrity faults and unconfirmed invocations. |
| Can operators recover state? | [Backup, restore and rotation](docs/production.md#back-up-rotate-and-recover) |
| Is a specific action eligible for release review? | [Signed cohort and rollout assessment](docs/production.md#assess-a-live-rollout) with measured latency, independent review, current source health and incident outcomes |

**Verified locally** — 28 workspace tests, one separate Gatehouse test, all 11 Cedar v4.1 action boundary checks, 5,000 matching v2 oracle worlds, V13/V14 citation examples, Gate 0 manifest compatibility and the installation rehearsal. The build has no measured live P99, autonomous error rate or production discovery coverage. The [stage ledger](docs/operations.md#delivery-status) identifies remaining engineering and acceptance work.

## Quick start

Run from the repository root with Rust and Cargo (the [build image](deploy/Dockerfile) uses Rust 1.89), Bash and Python 3. The signed example runs locally without a GPU, cloud account or provider credentials.

```bash
cargo build --locked -p irongraph-server
target/debug/irongraph-server verify-hybrid
bash tests/hybrid_cli.sh
```

To inspect the evidence directly, run the same trace in a private temporary directory. The fixture signing seed is public in test code. Keep this trust file and the replay clock confined to synthetic exercises.

```bash
umask 077
work=$(mktemp -d)
fixtures=tests/fixtures/hybrid
ig=(target/debug/irongraph-server hybrid --trust "$fixtures/trust.json" --db "$work/pilot.sqlite")

"${ig[@]}" import "$fixtures/pages.json" --replay
"${ig[@]}" explain --revision 3 --at 1700000002 --context task1 --entry P
"${ig[@]}" compare 3 4 --baseline-at 1700000002 --at 1700000003 --context task1 --entry P
"${ig[@]}" outbox
```

Follow the [five signed pages](tests/fixtures/hybrid/pages.json) through the journal.

| Revision | Evidence | Interpretation |
|---|---|---|
| 1 | A created K1. H sponsors it. CI and Vault both contain K1. | P can read CI, W can read Vault. Creation, sponsorship and access are distinct facts. |
| 2 | W uses K1 under an existing consumer declaration. | A successful use agrees with the declared workload. |
| 3 | Runtime R uses K1 outside W's declaration and makes a tainted tool call. | D6A and D7B identify different concerns. Three of five eligible principals reach T. P also has read access to dataset D. |
| 4 | Signed evidence withdraws the CI placement. | P's route disappears and W's vault route survives. The comparison reports `observed_disconnect: true` for P and `provider_closure_verified: false`. |
| 5 | K1's authentication binding is withdrawn. | Principal TRE falls to 1/5. TRE-A stays at 1/1 through U → R → Tool → S → T. W still needs a verified replacement. |

At revision 3 the cheapest modeled cut removes the authentication binding. It lowers Tier-0 reachability exposure by **4,000 basis points**, but also disrupts W. The narrower change at revision 4 illustrates why an operator should review the affected consumers alongside the cut cost.

## Architecture

```mermaid
flowchart TD
    A[Telemetry and graph changes] --> B[OCSF normalization and identity resolution]
    B --> C[ESR 2.1 control graph]
    C --> D[D1 through D5 and situation correlation]
    D --> E[Evidence enrichment and read-only tools]
    E --> F[SGLang verdict and external calibration]
    F --> G[Track A policy decision]
    C --> G
    G --> H[Decision ledger and remediation records]
    H --> I[SOC and SOAR payload formatters]

    J[Signed metadata pages] --> K[SQLite evidence journal]
    K --> L[ESR 3 control paths and data impact]
    L --> M[Lineage findings and analyst outbox]
    L --> N[Change comparison and Cedar 4.1 simulation]

    O[Signed task and actual invocation] --> P[Gatehouse receiver]
    P --> Q[Reject or consume single-use authority]
```

The v2 HTTP service, v3 journal and Gatehouse receiver have separate state and trust boundaries. The v3 CLI and HTTP listener both read the signed journal. The v2 graph remains separate. A simulated policy permit cannot issue a Gatehouse task. The [deployment blueprints](deploy/) include Vector, Envoy, Cypher, Kubernetes and Docker examples for integrating surrounding infrastructure.

## Dynamic identity path management

### From source event to graph fact

1. **Normalize telemetry.** [The normalizer](crates/irongraph-telemetry/src/normalizer.rs) converts the raw envelope to IronGraph's OCSF 1.10.0 event type. It records a raw JSON digest, source event time and receipt time. The [supported classes](crates/irongraph-contracts/src/ocsf.rs) include file, process, detection, identity, network, DNS, web and API events, with an `ai_operation` profile for AI activity. Invalid input can return a dead-letter record with HTTP 422.
2. **Resolve identity.** [Entity resolution](crates/irongraph-telemetry/src/entity_resolution.rs) scopes permitted join keys by source, account and actor kind. Conflicting anchors trigger quarantine and D4. The [attacker-writable field registry](contracts/awf_registry.yaml) separates display names, free text and similar untrusted values from identity evidence.
3. **Reconcile permissions.** [The grant bridge](crates/irongraph-server/src/grant.rs) uses the activity to select candidate rights. It requires the grantee, target, account, stable grant ID, revision and effective rights. A single repository update can change approval and workflow modification independently.
4. **Admit and trace changes.** [The graph engine](crates/irongraph-graph/src/engine.rs) checks the registered producer and permitted edge kind. Version checks and deletion tombstones suppress stale replay. Unknown kinds, unregistered collectors and unauthorized mappings can latch admission faults, degrade readiness and require a reconciled rebuild.

For a mapped mutating event, place the following object at `raw.raw_json.permission_change` in `POST /v1/telemetry/raw`. The normalizer carries it into `unmapped.permission_change`. Set `raw.source`, `raw.source_account_id` and `raw.received_at` on the envelope. Inside `raw_json`, set the event class, `target_native_id`, `activity_name` and `is_mutating`. Keep the administrator in `actor_native_id`.

```json
{
  "subject_native_id": "reviewer-7",
  "grant_id": "membership-41",
  "revision": 42,
  "effective": ["CAN_MODIFY_WORKFLOW"]
}
```

For a removal, send the same grant identity with a newer revision and an empty effective set. A delivery UID identifies an event. A grant ID identifies the permission across changes.

### Reachability, provenance and remediation

The [Edge Semantics Registry](contracts/esr.yaml) defines 26 v2 relationship kinds, control semantics, usage events and fan-out rules. The [Tier-0 registry](contracts/tier0_registry.yaml) identifies protected classes including identity administration, signing infrastructure, key roots, recovery systems and the SOC reasoning and policy infrastructure itself.

Every graph edge carries nine core provenance fields.

| Question | Fields |
|---|---|
| Which collector and event supplied this edge? | `producing_collector`, `created_event_uid` |
| When was it seen and how late was it? | `first_observed_at`, `last_confirmed_at`, `source_lag_at_commit_s` |
| How does the graph interpret it? | `is_control_edge`, `lineage_class`, `registry_version` |
| How was the change introduced? | `change_provenance_state` |

Control-edge mutations trigger reverse breadth-first search from protected sinks and recomputation of the global minimum edge cut. The default five-hop horizon bounds explanations. Longer confirmed paths remain exposed. An unbounded sweep also refreshes Brandes betweenness centrality to highlight choke points.

| Reachability state | Operational meaning |
|---|---|
| `REACHABLE_WITHIN_HORIZON` | A control path falls within the configured horizon. |
| `BEYOND_HORIZON` | A longer route is confirmed and contributes to exposure. |
| `UNREACHABLE` | The evaluated graph has no control route to a protected sink. Interpret within its source coverage. |
| `PENDING` | Computation remains incomplete. Defer any conclusion of safety. |
| `UNKNOWN_STALE` | Freshness or integrity faults prevent a reliable conclusion. Investigate the source. |

**Tier-0 reachability exposure (TRE)** is the number of eligible non-Tier-0 principals with confirmed reach divided by the eligible non-Tier-0 population. Stores, credential copies and canaries do not inflate the principal denominator. D5 reports stale and pending counts alongside TRE. The hybrid projection reports lower and upper bounds that account for uncertainty.

The [speculative gate](crates/irongraph-graph/src/speculative.rs) applies a proposed graph diff to an isolated replica. It checks newly reachable principals, minimum-cut erosion on changes that add edges and cross-boundary control granted to non-human identities (NHIs) or agents. CI must translate the infrastructure plan into a `SpeculativePlanDiff` and enforce the returned verdict. The v2 exception path checks distinct signer strings and an expiry within 30 days. A trusted approval service must authenticate the signers.

The [remediation manager](crates/irongraph-cedar/src/path_manager.rs) checks a proposed removal against a currently exposed principal. Closure requires a passed simulation and a change data capture (CDC) delta for the same principal, caused by a proposed cut edge, from confirmed reach to `UNREACHABLE`. A completed ticket alone leaves the record awaiting CDC.

## Continuous dynamic path detectors

The [HTTP pipeline](crates/irongraph-server/src/pipeline.rs) evaluates D1–D3 on changes and usage. Admission failures can raise D4 immediately. The [background worker](crates/irongraph-server/src/main.rs) runs the D4 audit and D5 posture snapshot every **five minutes**. Operators can trigger both independently over HTTP.

| Detector | Evidence and trigger | Result for the analyst |
|---|---|---|
| [D1 · Path creation](crates/irongraph-detectors/src/d1_path_creation.rs) | A non-Tier-0 node gains confirmed reach, moves closer to a sink or enters the minimum cut. The tight phase limits alerts to two hops or the cut. | Identify the change, affected principal, new distance and candidate edge to remove. |
| [D2 · Path traversal](crates/irongraph-detectors/src/d2_path_traversal.rs) | Usage events follow a sequence of compatible edges toward Tier-0. Shared infrastructure requires extra continuity evidence. | Inspect the ordered steps, linked events and any young or canary edge involved. |
| [D3 · Path precondition](crates/irongraph-detectors/src/d3_precondition.rs) | MFA, recovery, help desk, device registration, consent, new ASN or privilege activation events affect a principal in scope. Delegated changes use the affected target when available. | Review the principal whose security posture changed, alongside distance, device and recent path activity. |
| [D4 · Ingestion integrity](crates/irongraph-detectors/src/d4_integrity.rs) | Source lag, dead-letter or null rates, missed canaries, identity conflicts, invalid graph input or supplied reconciliation discrepancies undermine visibility. | Restore collection and reconcile evidence before treating path absence as reliable. |
| [D5 · Exposure drift](crates/irongraph-detectors/src/d5_exposure.rs) | A posture sweep recomputes exposure, reach by kind, uncertainty, cut size and overdue risk acceptances. | Track exposure over time and select the scope of D1 and D3 alerts. |

[Situation correlation](crates/irongraph-detectors/src/cep.rs) groups D1–D4 findings by actor and shared resource in a 15-minute window. D2 keeps longer traversal state. `LINEAGE_SPECIFIC` chains can span seven days. A `SHARED_HUB` can use linked session, token, device or delegation evidence, a verified ticket within 15 minutes or an exact resource digest within 10 minutes. Runtime fan-out can promote an edge to hub handling. Each hub retains at most 10,000 active chains.

| D5 exposure band | D3 scope |
|---|---|
| TRE ≥ 15% | Tight. Focus on two hops or the minimum cut. Routine signals require corroboration. |
| 5% ≤ TRE < 15% | Expanded. Include three hops, cut members and designated privileged NHIs. New-ASN alerts require supporting context. |
| TRE < 5% | Full configured horizon. |
| Empty population, pending or stale principals, or admission faults | Return to the tight phase. Investigate coverage before interpreting a lower exposure figure. |

### Hybrid signals

[The hybrid detectors](crates/irongraph-detectors/src/hybrid.rs) run on signed imports and as-of explanations. The [journal](crates/irongraph-server/src/hybrid.rs) also compares successive projections and persists cases. These signals live outside the v2 inference contract.

| Signal | Evidence and interpretation |
|---|---|
| `D1_NEW_PAIR` · `D1_DATA_IMPACT` | After the initial page, a principal gains a protected sink or resource action. A second sink matters even when overall TRE is unchanged. |
| `D4` | Coverage, trust, stream order or mapping problems limit what the projection can establish. Signed gaps and conflicting deliveries produce durable cases. |
| `D6A` | A static credential was used without a matching consumer declaration at event time. Missing declaration or usage coverage produces `D6A_COVERAGE_INSUFFICIENT`. Later approval cannot excuse earlier use. |
| `D6B` · `D6C` | Flag missing agent registration or mediation, and sponsorship by a departed person. Reachability, untrusted influence and active use affect escalation. |
| `D6D` · `D6D_PUBLIC` | Identify duplicate or unvaulted placements and explicitly public copies. A vault copy and a CI copy prove duplication. Copy direction requires separate evidence. |
| `D7A` · `D7B` · `D7C` | Check agent tool calls and resource actions against event-time grants and flag tainted tool calls. Denied attempts are recorded separately as `DENIED_ATTEMPT`. |
| `D8A`–`D8D` | Review unused data grants over 30 days, mixed production and development access, expired inventory and credentials with no observed use over 90 days. Inactivity checks require coverage. |

## Multi-domain collector matrix

The [hybrid adapters](deploy/production/providers.py) operate separately from the v2 registry. Their [configuration guide](docs/production.md#configure-the-adapters) specifies the credentials and evidence each needs.

| Adapter | Implemented scope | Remaining dependency |
|---|---|---|
| AWS IAM | Read a pinned user and known access key metadata, sign authentication changes, spool and retry exact pages | Live IAM access, independent canary and authoritative consumer evidence |
| Agent export | Validate configured runtime and deployment identities, including local-model or stdio parent evidence | Trusted endpoint or platform export, inventory onboarding and independent completeness checks |
| AWS KMS | Compute a tenant-scoped fingerprint for one candidate using GenerateMac | In-boundary scanner, deployed KMS key, key rotation and credential resolution |
| GitHub Actions and AWS IAM | Generate branch-specific OIDC trust and endpoint condition drafts, replay seven days of observed consumer requests | Provider validation, reviewed rollout, federation issuance and independent cutover controls |

### Registered v2 producers

The [collector registry](contracts/collector_models.yaml) defines **nine producer contracts**. Each row lists the exact source and collector identifiers, declared target kinds and permitted edge kinds. The three timing values are **poll interval / freshness bound / canary SLA**, in seconds. They are configuration values. Deploy and authenticate the source adapters, arrange collection and supply the resulting events or CDC updates.

| Domain and source | Collector ID | Target node kinds | Permitted edge kinds | Timing (s) |
|---|---|---|---|---|
| Okta · `okta` | `okta_openhound` | `IDPUser`, `IDPGroup`, `OAuthApp`, `OAuthGrant`, `RecoveryChannel` | `MEMBER_OF`, `HAS_OAUTH_SCOPE`, `OWNS_OAUTH_APP`, `CAN_CONSENT_APP`, `CAN_SSO_RECOVER` | 300 / 300 / 420 |
| Microsoft Entra ID · `entra_id` | `azurehound_entra` | `IDPUser`, `IDPGroup`, `AzureServicePrincipal`, `OAuthGrant` | `MEMBER_OF`, `HAS_OAUTH_SCOPE`, `OWNS_OAUTH_APP`, `CAN_SSO_RECOVER` | 300 / 600 / 720 |
| Google Workspace · `google_workspace` | `google_workspace_custom` | `IDPUser`, `OAuthApp`, `OAuthGrant`, `DelegatedMailbox`, `WorkspaceGroup` | `HAS_OAUTH_SCOPE`, `CAN_SSO_RECOVER`, `MEMBER_OF` | 900 / 5400 / 5700 |
| AWS IAM · `aws_iam` | `aws_iam_esr` | `AWSRole`, `AWSPolicy`, `KMSKey`, `IaCStateBucket` | `CAN_ASSUME_ROLE`, `CAN_PASS_ROLE`, `CAN_WRITE_IAC_STATE`, `CAN_DECRYPT_SECRET`, `FEDERATES_FROM_OIDC` | 300 / 600 / 720 |
| GCP IAM · `gcp_iam` | `gcp_iam_esr` | `GCPServiceAccount`, `KMSKey`, `IaCStateBucket` | `CAN_ASSUME_ROLE`, `CAN_WRITE_IAC_STATE`, `CAN_DECRYPT_SECRET`, `FEDERATES_FROM_OIDC` | 300 / 600 / 720 |
| GitHub Enterprise · `github_enterprise` | `github_openhound` | `GHOrg`, `GHRepo`, `GHWorkflow`, `GHOrgSecret`, `DeployKey`, `BuildRunner` | `CAN_APPROVE_PR`, `CAN_MODIFY_WORKFLOW`, `WRITES_SECRETS`, `RUNS_AS_CLOUD_ROLE` | 300 / 600 / 720 |
| Snowflake · `snowflake` | `snowflake_esr` | `SnowflakeRole`, `SnowflakeUser`, `ExternalStage`, `PIITable` | `GRANTED_ROLE`, `CAN_EXPORT_STAGE`, `READS_PII_TABLE` | 600 / 1200 / 1500 |
| AI agents and MCP gateway · `mcp_gateway` | `mcp_gateway_cdc` | `LLMAgent`, `MCPServer`, `MCPTool`, `ModelEndpoint`, `VectorStore` | `INVOKES_MCP_TOOL`, `INHERITS_DELEGATED_SCOPE`, `WRITES_RAG_CORPUS`, `CAN_MODIFY_SYSTEM_PROMPT` | 60 / 180 / 240 |
| Help desk and vendor access · `helpdesk_itsm` | `helpdesk_itsm_esr` | `HelpDeskProvider`, `VendorIntegration`, `VendorTokenStore`, `IDPUser` | `CAN_SSO_RECOVER`, `HAS_OAUTH_SCOPE` | 300 / 600 / 720 |

The registry also declares required scopes and reconciliation tolerances. [Freshness rules](contracts/freshness_registry.yaml) set per-source dead-letter and null-rate thresholds. The scheduled audit supplies an empty reconciliation list. Populate reconciliation reports through the pipeline integration to exercise those checks, and provision canaries before relying on missed-canary alerts.

**Coverage limits.** Entra ID covers the registered directory relationships. Azure resource IAM, GitLab, Buildkite, Databricks, BigQuery and endpoint inventory require additional producer mappings. Cross-domain relationships such as `MAILBOX_RESETS_SSO`, `OIDC_TRUSTS_REPO` and `MAPS_TO_CANONICAL_ID` have ESR definitions but no registered v2 emitter. The signed metadata adapter below provides a separate path for evidence from approved exports.

## Enterprise SOC and SOAR compatibility matrix

[The connector module](crates/irongraph-server/src/connectors.rs) implements nine **outbound JSON formatters**. `POST /v1/connectors/format` reads the newest triage record for a `situation_uid` and returns `connector` and `payload`. Your delivery service supplies destination credentials, field mapping, retries, deduplication and receipts. Validate each payload with the target deployment before enabling a playbook.

| Platform | Exact `connector` value | Fields produced by IronGraph | Integration work at the receiver |
|---|---|---|---|
| Splunk Enterprise Security | `splunk_es_hec` | HEC envelope with sourcetype `irongraph:soar:decision:v2_1`, index `notable_identity_graph`, reach, calibration, evidence, actions and remediations | Configure the index, HEC transport and notable-event rules. |
| Microsoft Sentinel | `microsoft_sentinel` | Alert name, severity, entities and `ExtendedProperties` for reach, score, Cedar decisions and remediation URLs | Map fields into the workspace ingestion and analytics rules. |
| Google Security Operations / Chronicle | `google_sec_ops_chronicle` | Detection metadata, `SECURITY_DETECTION_OCSF_2004` event label, `security_result`, confidence details and rule labels | Map the exported structure into the target parser and validate normalization. |
| CrowdStrike Falcon Next-Gen SIEM | `crowd_strike_next_gen_siem` | `ocsf_class_uid` 2004, OCSF version, finding UID, trigger types, evidence and remediation | Configure the ingestion endpoint and validate the finding schema. |
| Palo Alto Networks Cortex XSOAR | `palo_alto_cortex_xsoar` | Incident name, type, numeric severity and custom fields for situation, calibration, actions and hypotheses | Create the incident type and custom fields, then map the playbook. |
| Tines | `tines_webhook` | Webhook body with situation, triage, calibration, decisions, actions, remediations and evidence | Authenticate the webhook and route the story by action and review requirement. |
| Torq | `torq_webhook` | Same structured webhook body as Tines, with `source` set to `irongraph_v2_1` | Configure the trigger, approval workflow and idempotent delivery. |
| ServiceNow SecOps | `service_now_sec_ops` | Description, priority, work notes, situation UID and `u_cdc_closure_required: true` | Map custom fields and reconcile ticket status against verified graph changes. |
| CAEP / Shared Signals receivers, including identity and ZTNA integrations | `caep_shared_signals` | Session-revoked event claims with issuer, issue time, event ID, opaque subject and reason | Replace the example issuer, bind the target session, sign and deliver through a configured transmitter, then verify receiver action. |

For a situation already in the v2 ledger, request the body with

```bash
curl -sS http://127.0.0.1:8080/v1/connectors/format \
  -H 'Content-Type: application/json' \
  -d '{"connector":"splunk_es_hec","situation_uid":"REPLACE_WITH_LEDGER_UID"}'
```

An unknown UID returns HTTP 404. A successful response means the payload was formatted. In particular, a CAEP payload is unsigned and formatting it does not revoke a session. The hybrid outbox uses its own case schema and `case_id`. It requires a separate delivery mapping.

## Hybrid identity lineage and standing trust

The [v3 registry](contracts/tier1/esr_semantic.v3.yaml) groups **55 relationship kinds into 17 semantic classes**. The [compiler](crates/irongraph-esr/src/lib.rs) checks legacy coverage, roles, costs and remedies, then computes a mapping digest. The hybrid projection uses a locally approved inventory with explicit Tier-0 flags. It keeps the following questions separate.

| Question | Representative relationships | How to interpret the answer |
|---|---|---|
| Who created, deployed or sponsors the identity? | `CREATED_BY`, `DEPLOYED_BY`, `SPONSORED_BY`, `OWNED_BY_TEAM` | Attribution supports investigation and review. It confers no control. |
| Which object can reveal a credential? | `CAN_READ_STORE`, `CONTAINS_SECRET`, `AUTHENTICATES_AS` | Require evidence for the particular readable object and active credential version. A variable name alone cannot establish equality. |
| Who was allowed to use it, and who did? | `AUTHORIZED_CONSUMER`, `CONSUMED_BY` | Evaluate a declaration at the time of use. Preserve missing coverage as uncertainty. |
| Which identity carries an agent's authority? | `INSTANTIATES_CLASS`, `INVOKED_BY`, `AGENT_RUNS_AS`, `INVOKES_MCP_TOOL`, `TOOL_ACTS_AS` | Distinguish a class, one runtime, an invoker, an effective tool grant and the downstream principal. |
| What can be reached or renewed? | `CAN_ASSUME_ROLE`, `CAN_MINT_AS`, `CAN_ACCESS_RESOURCE`, `ACCESSED_RESOURCE` | Separate control, reissuance, potential data impact and successful activity. |

### Evidence intake and replay

[`prepare-evidence`](crates/irongraph-lineage/src/discovery.rs) accepts normalized issuer, creation, sponsorship, placement, consumer grant and provider-use records. It joins issuer, account, public credential ID and version. Actual use also needs a matching request, session and time-valid caller receipt. Unresolved joins fail preparation.

```bash
target/debug/irongraph-server prepare-evidence \
  --trust tests/fixtures/hybrid/trust.json tests/fixtures/hybrid/metadata.json
```

Authenticate source exports before preparation. The command emits an unsigned page and its signing bytes. An approved producer signs the decoded bytes with Ed25519 outside the CLI. Import verifies the signature, tenant, producer scope, sequence and evidence shape. Only send opaque references. Keep credential values, raw tokens and any keyed equality index inside the collection boundary.

- **History.** [The SQLite journal](crates/irongraph-server/src/hybrid.rs) commits each page and its cases together. `--revision` selects what had been accepted. `--at` selects when facts were effective. Exact retries return their original revision. Gaps block complete coverage until contiguous replay catches up. Signed conflicts require a reconciled journal.
- **Coverage.** A page supplies changes and a replacement coverage checkpoint. Omission cannot delete a relationship. Deletion withdraws only the producer's support. Negative claims need the relevant subject, relation, interval, permissions, pagination, reconciliation and canary evidence.
- **Paths.** [The projection](crates/irongraph-graph/src/hybrid.rs) uses 0–1 search. The four edges `P → CI → K1 → S → T` cost two because the placement and authentication transitions each cost zero. One observed task context can combine with unconditional grants. Different task contexts cannot be spliced together.
- **Change review.** A weighted cut considers only priced, remediable relationships. `compare` flags new principal–sink pairs, new data actions or missing coverage. A signed withdrawal plus loss of all possible routes can establish observed disconnection within the selected context. Check prior sessions, alternate contexts and replacement workload health separately.
- **Case delivery.** `outbox` exports pending episodes with supporting facts, witnesses, impacts and governance context. `ack CASE_ID RECEIPT` records delivery. A signal that disappears and later returns opens a new episode. Acknowledgment has no effect on reachability.

### What survives a credential change?

`graph.tre_a` reports exposed content origins separately from eligible principals. Inspect the actual origin, runtime, sink and ordered edges in `routes`. Several agents may share one origin. `graph.standing` lists static bindings, renewal rights, ambient runtimes, sessions, downstream identities and unclassified credentials. `coverage` leaves rates null when the independent source inventory or denominator is missing. The [signed trace](tests/hybrid_cli.sh) shows why a 4,000 basis point improvement in the simulated principal TRE can leave TRE-A unchanged.

`preflight` simulates a normalized proposed page across task contexts. `plan`, `reserve` and `readback` check a scoped change, two approvals, action budgets, signed withdrawals and workload outcomes. `cutover` additionally checks short-lived replacement use and independently attested negative controls. These commands never mutate a provider. See the [review workflow](docs/operations.md#review-a-change).

### Four read-only investigation tools

Use the Bash variables from the quick start to inspect K1 at the time of R's activity.

```bash
"${ig[@]}" tool lineage.get_secret_blast_radius K1 --revision 3 --at 1700000002 --context task1
```

[Tool sessions](crates/irongraph-mcp/src/hybrid.rs) pin one reader, begin with alias `N01` and allow eight calls. The other tools are `lineage.get_sponsor_chain`, `agent.get_runtime_profile` and `lineage.get_collector_coverage`. The operator-facing `explain` and `outbox` commands contain source identifiers. Restrict those exports accordingly.

### Pillar 4 · Workload and agent standing trust

[Governance reviews](crates/irongraph-server/src/governance.rs) compare sponsors, approved consumers, observed consumers and renewal authorities. Recommendations include requesting attestation, transferring sponsorship, restricting reissuance, reconciling usage and planning federation. Review intervals are 30, 90 or 180 days based on protection, reach and uncertainty.

The inventory tracks credential posture and agent mediation independently. A short-lived credential can still be used through an unmediated tool.

| Credential axis | Agent mediation axis |
|---|---|
| `C0` static bearer credential | `M0` direct, unmediated access |
| `C0b` bearer constrained by provider conditions | `M1` sandboxed endpoint with a task broker |
| `C1` short-lived federated bearer | `M2` per-invocation enforcement at a policy enforcement point |
| `C2` short-lived, sender-constrained authority | `M3` mediation with provenance, scope intersection and step-up approval |

These are independent inventory classifications. [Gatehouse](gatehouse/src/lib.rs) implements the receiver check for a single, non-renewable invocation. It verifies a separately signed [graph decision](crates/irongraph-server/src/hybrid/authority.rs) and binds the exact downstream principal, operation, task context, issuer and authenticated sender to the tenant, audience, subject, class, instance, tool, manifest, target, exact argument digest, policy epoch and graph revision. Tasks last at most 180 seconds, or 60 seconds when approval is required. Tier-0 tools require two distinct approved keys.

The receiver checks instance, class and fleet suspensions and consumes the nonce transactionally before invoking the resource callback. The resource signs the observed outcome for reconciliation with the [authority record](crates/irongraph-wire/src/lib.rs). Replicas need a shared ledger. The host must provide trusted time, authenticated transport and downstream idempotency. The [receiver test](gatehouse/tests/receiver.rs) covers changed arguments, replay across two handles and a suspended class returning under a new instance.

The [receiver rehearsal](tests/production.py) calls `hybrid attest`, consumes an exact signed proof through `ig-receiver read`, refuses replay and records the independent receipt with `hybrid usage`. Broader endpoint, SaaS and cloud discovery, provider-side policy evaluation, workload federation issuance, distributed revocation and live provider remediation remain [rollout work](irongraph_hybrid.md#92-migration-plan).

## Self-hosted triage and deterministic Cedar SOAR

The model proposes an explanation and actions. The policy evaluator decides which actions are permitted for the supplied context. The distinction matters when a detector has strong evidence of misuse but incomplete coverage or a protected target makes automatic containment unsafe.

| Step | Implementation |
|---|---|
| Prepare evidence | [Enrichment](crates/irongraph-enricher/src/) combines graph context, telemetry and baselines. It extracts features from attacker-writable fields and can call an isolated, tool-less summarizer. Treat its output as tainted. |
| Investigate | [The SGLang client](crates/irongraph-sglang/src/) uses the [versioned prompt](contracts/system_prompt.v8.0.0.txt), read-only tools and [structured verdict schema](contracts/verdict_schema.json). Positional aliases map evidence to a situation. Decoded references are checked before rehydration. |
| Calibrate | [The external calibrator](crates/irongraph-calibrator/src/) computes a conservative score and a 90% interval width in integer basis points. The implementation includes hierarchical Bayesian calibration and per-trigger isotonic fitting. |
| Build policy context | [The context builder](crates/irongraph-cedar/src/tcb.rs) rereads graph state and combines freshness, reachability, change provenance, reversibility, model classification, calibration, velocity counters and supplied approval evidence. |
| Evaluate and record | [The decision point](crates/irongraph-cedar/src/pdp.rs) evaluates proposed actions under the current rollout mode. [The decision ledger](crates/irongraph-server/src/worm_ledger.rs) chains records by hash. Protect durable copies and checkpoints independently for retention and rollback resistance. |
| Review outcomes | [Analyst feedback](crates/irongraph-server/src/feedback.rs) records primary adjudication and requires a different analyst ID for confirmation. Confirmed samples can feed calibrator refitting. |

The [nine v2 read-only tools](crates/irongraph-mcp/src/schemas.rs) cover graph neighborhoods, Tier-0 choke points, actor timelines, OAuth grant metadata, entity baselines, edge provenance, source health, graph changes and remediation candidates. The hybrid tool set is separate so the existing model's vocabulary stays stable.

### Which Cedar engine runs?

| Path | Evaluator and checks |
|---|---|
| HTTP `serve` and `verify-cedar` | The repository's [v2 parser](crates/irongraph-cedar/src/ast.rs) evaluates [Track A](contracts/policies/track_a_v2.1.cedar). [Four bounded checks](crates/irongraph-cedar/src/verifier.rs) exercise Tier-0 protection, fail-closed auto-closure, velocity limits and reversible unauthorized change rollback. |
| `verify-hybrid` and `hybrid shadow` | The [official Cedar engine integration](crates/irongraph-cedar/src/hybrid.rs) strictly validates the [v4.1 schema](contracts/tier1/irongraph.v4.1.cedarschema) and [policy bundle](contracts/policies/track_a_v4.1.cedar). The CLI evaluates offline vectors. Eligible D6 and D7 signals also carry graph-derived shadow decisions. Missing autonomy and effect evidence force denial. Neither path dispatches actions. |

V2 starts in `OBSERVE_ONLY_SHADOW`. Later rollout modes progressively admit advisory remediation, escalation and bounded containment proposals. The server's `executed_actions` entries and generated PR references are local records. Provider API calls, PR creation and proof of downstream effect require external integration. The v2 quorum fields are caller-supplied attestations. Verify hardware approvals and authenticated identities at a trusted boundary.

To exercise the hybrid policy using the quick-start journal, run

```bash
"${ig[@]}" shadow RevokePubliclyExposedCredential K1 "$fixtures/shadow.json" \
  --revision 3 --at 1700000002 --context task1
```

The hypothetical public-exposure vector returns `would_allow: false` and `dispatched: false` because K1 reaches T. The vector tests the guard and adds no evidence to the journal.

### Run the HTTP service

For model-backed triage, provision a compatible checkpoint and SGLang environment. The [verdict launcher](deploy/sglang/launch_verdict.sh) and optional [summarizer launcher](deploy/sglang/launch_summarizer.sh) are deployment examples. Match the served model name to the client, check the model-specific parser flags and keep the summarizer isolated from tool and action credentials.

```bash
# Run in a separate terminal on the inference host with a provisioned checkpoint.
HOST=127.0.0.1 MODEL_PATH=/models/inkling-2-mini-secgraph-v2.1 \
  SERVED_MODEL_NAME=inkling-2-mini-secgraph-v2.1 \
  bash deploy/sglang/launch_verdict.sh
```

```bash
# Run the HTTP service on the same host for a local evaluation.
state_dir=$(mktemp -d)
target/debug/irongraph-server serve --bind 127.0.0.1:8080 \
  --sglang-verdict-url http://127.0.0.1:30000 \
  --sglang-verdict-model inkling-2-mini-secgraph-v2.1 \
  --state-dir "$state_dir" --shadow-mode
```

**Keep the HTTP listener private.** The [Axum router](crates/irongraph-server/src/api.rs) exposes graph mutations, ledger data, feedback and rollout controls. The binary requires [tenant access configuration](docs/operations.md#configure-access) outside loopback shadow mode. Without an access file, loopback shadow permits graph changes and reads and rejects administrative routes. Use trusted TLS termination. Shadow mode still allows inference requests. Set `IRONGRAPH_AUTO_TRIAGE=false` for local graph inspection without automatic model calls. Optional state snapshots retain nodes, edges, tombstones, admission faults, remediation records and ledger entries.

## HTTP API

The [request structures and route handlers](crates/irongraph-server/src/api.rs) define the wire contract. For signed v3 ingestion, use [hybrid listen](docs/operations.md#receive-and-deliver-evidence) with `POST /v3/pages`, `POST /v3/explain` and `GET /v3/cases`.

| Method | Route | Purpose |
|---|---|---|
| GET | `/health` | Inspect graph size, TRE, cut size, model and policy identifiers, stale sources and ledger count. |
| GET | `/ready` | Check source freshness, admission faults and ledger integrity. |
| POST | `/v1/telemetry/raw` | Submit a `raw` envelope with source, account, receipt time and `raw_json`, plus optional `apm` context. |
| POST | `/v1/graph/node` | Upsert a graph node and return resulting D1 situations. |
| POST | `/v1/graph/edge` | Submit an edge and optional creating event. Inspect admission faults and reachability deltas. |
| POST | `/v1/graph/edge/delete` | Remove an edge by `edge_id` and inspect CDC-confirmed closures. |
| POST | `/v1/graph/speculative-gate` | Evaluate a proposed state change before merge. |
| POST | `/v1/detectors/d4/audit` | Trigger an ingestion integrity audit. |
| POST | `/v1/detectors/d5/snapshot` | Refresh exposure, cut and detector phase. |
| POST | `/v1/triage/situation` | Run enrichment, inference, calibration and policy evaluation for a supplied situation. |
| GET | `/v1/cedar/verify` | Inspect the four v2 policy checks and any counterexamples. |
| POST | `/v1/cedar/rollout-mode` | Change the in-process policy rollout mode. Restrict to authorized operators. |
| GET | `/v1/remediations` | List path remediation records and closure state. |
| GET | `/v1/ledger/worm` | Inspect the hash-chained decision history and integrity result. |
| POST | `/v1/connectors/format` | Render a ledger record using a connector identifier and situation UID. |
| POST | `/v1/feedback/submit` | Submit the first analyst's adjudication. |
| POST | `/v1/feedback/confirm` | Confirm with a second analyst ID. |
| POST | `/v1/calibrator/refit` | Refit the calibrator using confirmed samples. |

## WORLDSIM and model development

[WORLDSIM](causal_factory/worldsim/) separates simulated ground truth (`G_true`) from the graph available to the model (`G_obs`). This lets a training example distinguish a path that never existed from one hidden by delayed collection, missing permissions or faulty identity resolution.

| Tier | Purpose |
|---|---|
| 1 · Enterprise investigations | Fit a structural profile from closed investigations and reserve a temporal holdout. Review data handling before supplying real incidents. |
| 2 · Calibration scenarios | Generate reference campaigns for simulation and fidelity checks. |
| 3 · Counterfactual families | Vary graph state, telemetry, visibility and horizon across related examples. |
| 4 · Untrusted content | Exercise field isolation and the quarantined summarizer with adversarial content and benign look-alikes. |
| 5 · Ingestion faults | Exercise 16 failure types including partial pagination, permission drift, reordering, clock skew and stale caches. |

The [seven-stage runner](causal_factory/run_enterprise_factory.sh) invokes the [generation, QA and training scripts](causal_factory/scripts/). With Python dependencies from [requirements.txt](causal_factory/requirements.txt) installed, run the included sample in dry-run mode.

```bash
TINKER_MODE=--dry-run bash causal_factory/run_enterprise_factory.sh \
  causal_factory/examples/sample_enterprise_tier1_incidents.jsonl \
  ./out/enterprise_run

target/debug/irongraph-server gate0-check \
  --training-manifest ./out/enterprise_run/tinker_model/training_manifest.yaml \
  --production-manifest contracts/manifest.yaml
```

The run packages SFT splits, reinforcement-learning environments, summarizer examples, evaluation suites and a release manifest. Dry-run mode exercises packaging and training configuration without submitting a live Tinker job. Gate 0 compares the training manifest to the [deployment manifest](contracts/manifest.yaml). An exact match establishes contract compatibility. Model quality, data privacy and live provider behavior require separate evaluation.

## Development and verification

Use [the production rehearsal](tests/verify_production.sh) for the complete local release checks. Run `bash tests/verify_hybrid.sh` for the core sequence with cached Rust dependencies, the Python factory environment and loopback access. It includes Clippy, the V13/V14 citation checks and a temporary dry-run factory build. Individual Rust and CLI checks follow.

```bash
cargo fmt --all -- --check
cargo fmt --manifest-path gatehouse/Cargo.toml -- --check
cargo test --locked --workspace
cargo test --locked --manifest-path gatehouse/Cargo.toml
target/debug/irongraph-server verify-cedar
target/debug/irongraph-server verify-hybrid
target/debug/irongraph-server equivalence-ci --worlds 5000
bash tests/hybrid_cli.sh
```

- [HTTP integration tests](crates/irongraph-server/tests/end_to_end.rs) exercise the local mock inference server, traversal, integrity, policy and CDC closure. They require loopback socket access.
- [Hybrid integration tests](crates/irongraph-server/tests/hybrid.rs) cover signed replay, temporal and context isolation, independent support, missing coverage, read-back, recurrence and alias handling.
- [Graph tests](crates/irongraph-graph/src/hybrid.rs) compare 0–1 witnesses with exhaustive distances across 729 directed three-node graphs. The [5,000-world check](crates/irongraph-server/src/equivalence.rs) exercises a separate seeded v2 oracle.
- [Gatehouse tests](gatehouse/tests/receiver.rs) run separately because the receiver has its own package and lockfile.

### Repository map

The [Rust workspace](Cargo.toml) contains 13 crates. Gatehouse builds independently and shares [wire contracts](crates/irongraph-wire/src/lib.rs) with the server.

| Area | Where to start |
|---|---|
| Contracts and admission | [Shared schemas and policies](contracts/) · [Rust contract types](crates/irongraph-contracts/) · [ESR compiler](crates/irongraph-esr/) |
| Collection and analysis | [Telemetry](crates/irongraph-telemetry/) · [Signed lineage](crates/irongraph-lineage/) · [Graph algorithms](crates/irongraph-graph/) · [Detectors](crates/irongraph-detectors/) |
| Reasoning and response | [Enricher](crates/irongraph-enricher/) · [MCP](crates/irongraph-mcp/) · [SGLang](crates/irongraph-sglang/) · [Calibrator](crates/irongraph-calibrator/) · [Cedar](crates/irongraph-cedar/) · [Server](crates/irongraph-server/) |
| Receiver and verification | [Gatehouse](gatehouse/) · [Signed fixtures](tests/fixtures/hybrid/) · [Integration tests](crates/irongraph-server/tests/) |
| Models and infrastructure | [Dataset factory](causal_factory/) · [Deployment templates](deploy/) · [Hybrid operator guide](docs/hybrid.md) |
