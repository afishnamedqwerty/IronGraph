# Appendix C — IronGraph completion review

**17 December 2026 · Engineering assessment of the working tree based on `7e17de5`, including local hybrid changes.** This review maps the 22 capabilities and 11 KPIs in the supplied v3.1 Appendix C to the [v3.2 design](../irongraph_hybrid.md), [operator guide](hybrid.md) and executable evidence. It uses v3.2's stages 0–6. Original v3.1 thresholds retained below are proposed acceptance targets. No production measurements or customer deployments were supplied.

[Replay findings](#what-the-signed-exercise-proves) · [Graph and discovery](#c1-graph-lineage-and-discovery) · [Agents](#c2-ai-agents) · [Lifecycle](#c3-zero-standing-trust-and-lifecycle) · [Decision assurance](#c4-decision-assurance-and-operations) · [Delivery order](#c5-delivery-order-and-ownership) · [First milestone](#first-milestone-backlog) · [KPI ledger](#c6-kpi-acceptance-ledger)

> **Implementation update** · The tables below preserve the pre-implementation review. The [current operations guide](operations.md) supersedes its implementation status. The local build now exercises signed intake and generic case delivery, independent TRE-A, scoped graph authorization, downstream receipts, change review, cutover verification and cohort checks. The customer deployment gates remain open.

## Release decision

**Keep hybrid decisions in shadow and keep the first deployment read-only.** The next deliverable is one authenticated source-to-analyst investigation with an independently observed, human-approved change. The current project has three independently useful components.

| Component | Available evidence | Missing connection |
|---|---|---|
| [HTTP service](../crates/irongraph-server/src/pipeline.rs) | v2 telemetry, D1–D5, graph updates, model triage, local policy and remediation records | A tenant-scoped event history shared with v3, authenticated approval inputs and a durable case even when inference fails |
| [Hybrid CLI](../crates/irongraph-server/src/hybrid.rs) | Signed metadata replay, contextual projections, D6–D8 signals, cases, comparisons and offline Cedar | Continuous native collection, trusted decision context, case delivery, assignment and provider outcome reconciliation |
| [Gatehouse](../gatehouse/src/lib.rs) | Task and sender verification, exact operation checks, quorum keys, local suspension and nonce consumption | A trusted issuer, mandatory enforcement on real operations, distributed policy and revocation, signed resource outcomes |

The repository supports a synthetic demonstration. No complete v3.2 stage exit is established by this checkout alone. Count verified scopes and operations separately. A registered source, modeled edge, exported JSON body or receiver unit test each answers a different question.

## What the signed exercise proves

I replayed the [fixture](../tests/fixtures/hybrid/pages.json) against the [test inventory](../tests/fixtures/hybrid/trust.json) with `--replay`. The first three rows use `task1` and each revision's observation time. The remaining rows hold the committed history fixed.

| Revision and Unix time | Eligible principals reaching T | Result |
|---|---|---|
| 3 at 1700000002 | P, W, S · 3/5 | K1 is duplicated. D6A, D6B, D6D and D7B fire. The cheapest simulated cut would also affect W. |
| 4 at 1700000003 | W, S · 2/5 | Removing the CI placement disconnects P. W keeps the vault route. Comparing 3 to 4 returns `observed_disconnect=true` and `provider_closure_verified=false`. |
| 5 at 1700000004 | S · 1/5 | K1's authentication binding is withdrawn. `U → R → Tool → S → T` survives. The data view also retains potential read access to D through the tool. |
| 3 at 1700000003 | 3 confirmed, 2 unknown | One second past the last coverage watermark, the exposure interval widens from 60–60% to 60–100%. Eight coverage flags appear. |
| 3 at 1700000303 | 0 confirmed, 5 unknown, unscoped | The scoped query rejects `task1` as unobserved after source expiry. The unscoped interval is 0–100%. Preserve the last known witness and its age for investigators. |

Three consequences should drive implementation.

1. **Track residual authority separately.** R is a runtime and U is a content origin. Neither belongs in the ordinary principal denominator. The surviving agent route needs its own TRE-A witness, effective tool identity and remediation. W losing a route gives no evidence its replacement job works.
2. **Require causal evidence before fusion.** The fixture's K1-to-R use has no task context. R's tool call has `task1`. The outbox contains four signal cases across the trace. Preserve both leads, obtain a signed session or request join, and only then claim that this use powered that call.
3. **Publish an evaluation watermark.** The [coverage check](../crates/irongraph-lineage/src/lib.rs) requires coverage through the query instant. Report the last consistently covered view, later positive changes and incomplete intervals separately. Advance event time with explicit lateness and idle-source rules. Never manufacture fresh evidence by extending a heartbeat.

Run the [quick start](../README.md#quick-start), keep its Bash array and use the following read-only queries to reproduce the residual route and timing boundary.

```bash
"${ig[@]}" explain --revision 5 --at 1700000004 --context task1
"${ig[@]}" explain --revision 3 --at 1700000003 --context task1
"${ig[@]}" explain --revision 3 --at 1700000303
```

## C.1 Graph, lineage and discovery

| Capability | Current implementation | Remaining work and evidence for acceptance |
|---|---|---|
| Graph semantics and escalation math | [v2 engine](../crates/irongraph-graph/src/engine.rs) has five states, Dinic and centrality. [v3](../crates/irongraph-graph/src/hybrid.rs) computes 0–1 paths, possible routes, impacts and priced cuts. | Feed both projections from the same revision. Evaluate provider conditions, denials, joint prerequisites and per-invocation attenuation. Preserve independent support when costs or decisions conflict. Compare long paths, cycles, multi-sink pairs, impact and cuts against full recomputation. Reproduce the three-reader, three-store, cost-one probe separately from the current two-store example. |
| Secret lineage | [Metadata preparation](../crates/irongraph-lineage/src/discovery.rs) joins versioned issuance records and caller receipts to approved inventory. | Maintain live inventory through rename, rotation, alias collision, overlapping versions, sessions and renewals. Reconcile an independent issuer inventory. Demonstrate ≥80% exact provider-version resolution among reachable secrets, report unresolved candidates and measure false joins. |
| Discovery breadth | [Nine v2 collector definitions](../contracts/collector_models.yaml) and a local export adapter. | Deliver source authentication, least-privilege scope, paginated snapshots, CDC, cursor recovery, rate limits, deletion and drift reconciliation per family. Publish verified coverage per tenant, account, resource and operation. |
| Integrity and negative evidence | D4, signed pages, sequence checks, scoped checkpoints and canary fields. The projection iterates registered kinds. An absent expected integration cannot report its own failure. | Maintain an independent expected-source inventory. Separate `VERIFIED` from `ADVISORY` per capability. Check permissions, pagination, reconciliation, canary removal and historical interval continuity. Test missing scopes, late events, signed forks, partial pages and a healthy unrelated tenant. Block unsupported absence conclusions. |
| Secret discovery and handling | A local keyed equality helper and typed metadata references. | Ingest authorized source findings and privacy-approved content metadata inside the customer boundary. Isolate any value handling, key custody and equality index. Exercise nonfunctional canaries, key rotation, split detection, redaction and exact-version resolution. No credential material in journals, cases, model inputs or training artifacts. |
| Vault reconciliation | [Placement logic](../crates/irongraph-detectors/src/hybrid.rs) reports `DUPLICATED`, `VAULTED_ONLY`, `UNVAULTED` and `UNKNOWN`. | Correlate a verified retrieval and later write of the same version before reporting `COPIED_OUT`. Require complete schedule-aware inactivity evidence for `VAULT_STALE`. Confirm deletion against every independent placement and remaining session. |
| Workforce attribution | Creator, deployer and sponsor relationships are representable. Some assertions are supplied as signed facts. | Join authoritative directory, HR, deployment and attestation evidence. Keep operator, subject, invoker, sponsor and team separate. Measure precision, recall, ambiguity, false merges and splits on synthetic truth and a held-out customer sample. |

**Collector rollout.** Start with one cloud IAM account, IdP, CI repository, vault mount, issuer, workload and sponsor. Add HR, SCM content, collaboration content, SaaS NHIs, endpoint, AI platforms, self-hosted frameworks and help desk/vendor sources to cover the [12 proposed families](../irongraph_hybrid.md#22-collector-families). Count an integration only for demonstrated operations. A source may support inventory while lacking usage, revocation or independent read-back.

**Graph migration risk.** The [v3 registry](../contracts/tier1/esr_semantic.v3.yaml) changes `CAN_EXPORT_STAGE` from v2 control to data impact. Require an explanation for every disappearing high-impact witness. A reduced TRE caused by reclassification is a measurement change. Preserve the export exposure and rebaseline before giving remediation credit.

## C.2 AI agents

| Capability | Current implementation | Remaining work and evidence for acceptance |
|---|---|---|
| Discovery | Runtime, class, tool and mediation fields in approved inventory. | Independently inventory endpoint, embedded SaaS, self-hosted and cloud agents. Link runtime, signed deployment, invoker when present, endpoint, grant, tool and downstream identity. Test a local model with a stdio tool and no external traffic, a configured but idle assistant and an unattended job. |
| Exposure | Context-specific witnesses and D6B can identify an influenced runtime with reach. | Compute TRE-A by scoped content origin and distinct agent counts. Require a path through that same runtime. Intersect invoker, task, tool and receiver scopes per call. Test two invokers, expired mediation evidence and a surviving direct route. Preserve possible reach when proof lapses. |
| Runtime guardrails | [Gatehouse tests](../gatehouse/tests/receiver.rs) exercise task binding, duplicate approvals, replay on a shared database and class suspension. | Put verification before actual effects. Add an endpoint broker and sandbox, a remote tool enforcement point, signed provenance, manifest/schema pinning, step-up approval and graph-delta checks. Reject unknown tools and unmodelled high-risk effects. Prove independent resource denial, permitted controls, no ambient route, safe retries and disconnected operation. |
| Detection and response | [D7A](../crates/irongraph-detectors/src/hybrid.rs) checks tool grants, D7B checks a taint flag and D7C checks resource grants. | Prove task-bound credential and downstream principal misuse, time-linked steering evidence and abnormal volume, object count or destination against a baseline. An unmatched resource grant alone cannot establish exfiltration. Validate per-class false alarms, missed cases and verified receiver outcomes. |

## C.3 Zero standing trust and lifecycle

| Capability | Current implementation | Remaining work and evidence for acceptance |
|---|---|---|
| Workload migration | C0–C2 and M0–M3 inventory labels, [recommendations](../crates/irongraph-server/src/governance.rs) and a receiver library. | Compile provider-native restrictions from approved intent. Dry-run for ≥7 days and cover full scheduled cycles, with zero authorized-consumer denials. Migrate to task federation, then sender binding. Confirm required jobs work, wrong audiences fail, old versions and sessions expire, and unrestricted renewal or fallback paths are gone. |
| Prioritization | A priced cut and simulated marginal TRE for a chosen entry. | Model versioned actions with dependencies, outage cost, service owner and recovery. Recompute after each action, rank non-overlapping benefits by effort and apply P0–P3 deadlines. Compare predicted with observed fixed-cohort change. |
| Ownership and certification | Review intervals and sponsorship, departure and expiry signals. | Persist attestation, reassignment, escalation and exception workflows. Test seven-day ownership escalation, 30/90/180-day certification, 72-hour HR handoff, overlapping key rotation, scheduled single-key cutover and disablement with at least a 30-day hold before separately approved deletion. |
| Least privilege and segregation of duties | D8 covers a subset of data usage, prod/dev span, expiry and inactivity. | Add inherited rights, prohibited boundary pairs, workflow-write plus approval conflicts, provider last-used evidence, recovery exemptions and role-specific schedules. Generate reviewed right-sizing changes. Verify no new sink, data action, entitlement regression or job failure after apply. |
| Prevention before creation | [Speculative graph diff](../crates/irongraph-graph/src/speculative.rs) and retrospective v3 comparison. | Parse deployment plans and evaluate the proposed v3 state before merge and apply. Bind a passing decision to the exact plan, state, policy and graph digests. Require the check at protected provisioning paths. Add issuance, push protection, agent registration and audited exception expiry. Test denied unsafe proposals, allowed safe proposals and post-apply drift. |

A short TTL can coexist with indefinite reissuance. Track the authority to mint, delegate, refresh and bypass alongside credential lifetime. For OAuth deployments, assess audience enforcement and sender binding at the resource using [RFC 9700, sections 2.2–2.3](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.2). The local task format alone does not demonstrate OAuth interoperability.

## C.4 Decision assurance and operations

| Capability | Current implementation | Remaining work and evidence for acceptance |
|---|---|---|
| Containment and safety | [v2 local actions](../crates/irongraph-server/src/pipeline.rs), [v4.1 shadow evaluations](../crates/irongraph-cedar/src/hybrid.rs) and local Gatehouse suspensions. | Build an idempotent dispatcher with durable joint budget reservations, narrowly scoped provider identities and independent read-back. Block a consumer only when distinguishable. Verify dependency safety before quarantine. Test class, fleet, queued job, stream, descendant, restart, disconnected receiver and recovery behavior. |
| Policy assurance | The HTTP path uses a custom evaluator with four bounded checks. The official Cedar implementation validates [v4.1](../contracts/policies/track_a_v4.1.cedar) and runs selected tests. | Construct the context from trusted services. Sign bundles, check digests on load, run differential tests for common semantics and an independent oracle for new actions. Prove the [six obligations](../irongraph_hybrid.md#64-proof-obligations-and-runtime-tests) where supported. Keep explicit assumptions, allowed controls and counterexamples from removed guards. |
| SOC reasoning and delivery | v2 has nine tools, model triage, calibration and a hash chain. v3 has [four separate readers](../crates/irongraph-mcp/src/hybrid.rs) and a signal outbox. [Nine formatters](../crates/irongraph-server/src/connectors.rs) take v2 records. | Durably open evidence-backed cases before inference. Fuse signals using proven continuity. Append revisions, corrections, assignment and recurrence. Implement authenticated delivery, retries, dead letters, deduplication, analyst feedback and receipt reconciliation with a real SIEM test receiver. Release the v3 model contract and test aliases, redaction, calibration and missed incidents. |
| Collector onboarding | Registry compilation and [v2 manifest](../contracts/manifest.yaml) compatibility checks. | Gate 0A must release ESR 3, payload 3, tools 3 and prompt 9 together with versioned datasets, WORLDSIM V13/V14, offline evaluation and shadow agreement. Gate 0B must check mapping, conformance, impact diffs, scoped coverage and 500 smoke cases. Track PR-to-verification time. Evaluate autonomy separately. |
| Deployment and data boundary | [Local snapshots](../crates/irongraph-server/src/storage.rs), a SQLite journal, self-hosted clients and [deployment examples](../deploy/). | Authenticate and authorize ingress and admin actions. Derive tenant from verified identity. Isolate journal, tool, cache and audit access. Add key rotation, protected storage, retention, deletion, egress controls and independently anchored immutable audit records. Test tenant isolation, redaction, disaster recovery and rollback. Obtain an independent data-flow review before making privacy claims. |
| Operability and time to value | Repeatable fixture, CLI and local integration tests. | Ship onboarding, health dashboards, service ownership, support and recovery runbooks. Measure time to first verified path and first verified fix. Prove burst capacity, downtime recovery, upgrade and rollback under a named workload. No customer adoption or commercial maturity conclusion follows from code. |

### Five integration contracts still needed

Implement and test the [signed inter-plane messages](../irongraph_hybrid.md#912-inter-plane-contracts). Bind tenant, producer, audience, message version, event ID, expiry, correlation ID, content digest and relevant graph and policy revisions. Preserve separate administrative ownership for the enforcement plane.

| Message | Evidence it provides | Rule when missing |
|---|---|---|
| `authority.snapshot.v1` | Fresh receiver policy, approved manifest, capabilities and known bypass routes | Withhold mediation credit and preserve possible direct access. |
| `graph.edge_usage.v1` | Task, grant, invocation, provider request and actual resource outcome | Keep an approved request distinct from a successful operation. |
| `graph.delta.v1` | Exact proposed change, baseline revision and impacted services | Re-evaluate changed plans. Escalate unknown effects. |
| `containment.v1` | Approved action and target version, epoch, idempotency key, expiry and recovery plan | Deny stale, broader or replayed commands. |
| `effect.receipt.v1` | Per-target acceptance, failure, partial result or independently observed effect | Keep the case open and count missing required confirmations as failures. |

**Release blockers in the current implementation**

- [HTTP routing](../crates/irongraph-server/src/api.rs) includes rollout changes, telemetry, ledger and graph mutation endpoints without an application authentication layer. [v2 approvals](../crates/irongraph-cedar/src/tcb.rs) rely on supplied attestation fields. Verify identity, authority, action, exact target digest, signer eligibility, freshness and nonce outside caller control. Exercise denied cross-tenant operations and stale approvals.
- The [shadow command](../crates/irongraph-server/src/hybrid.rs) reads a vector from disk. A protected target check based on reach and uncertainty cannot determine the full impact of a class suspension. Build a common resolver for governance, policy and enforcement. Include protected consumers, shared issuers, class members, renewal paths and downstream tools. Treat unresolved impact as protected. Test a class with one signing job and many ordinary jobs.
- The [replay path](../crates/irongraph-lineage/src/lib.rs) trusts producer assertions after structural and signature checks. A signature establishes provenance, while effective authorization still requires independently tested provider semantics. The graph collapses matching relation IDs for projection. Test conflicting prices, explicit denials, authority precedence, late corrections and partial withdrawals before trusting action feasibility.
- Imports reread signed history, rebuild projections per context, and some detectors replay at each usage time. Measure burst cost and checkpoint lag. Add partitioned checkpoints, incremental updates and expiry timers with an independent rebuild oracle. Test a silent source, an expired sponsor and a revoked session without waiting for another page.
- The [SQLite case path](../crates/irongraph-server/src/hybrid.rs) records first evidence for an episode and advances a watermark on repeat. Add immutable case amendments and signed delivery callbacks. A provider timeout after dispatch must become an unknown outcome pending reconciliation. Never retry an irreversible effect solely because a receipt was lost.

[Cedar's validation documentation](https://docs.cedarpolicy.com/policies/validation.html) explains the scope of schema and type checks. Record policy proof, request authenticity, concurrent reservation, end-to-end enforcement and operational availability as separate evidence.

## C.5 Delivery order and ownership

Use the [v3.2 stages](../irongraph_hybrid.md#92-migration-plan) as release gates. Each gate requires a named scope, a versioned fixture, a positive and a negative control, the observed outcome and a tested rollback. Expansion is per provider, receiver and action cohort.

| Stage | Accountable team and next deliverable | Go/no-go evidence |
|---|---|---|
| 0 · Protect intake | Platform and security engineering. Authenticate ingress and admin routes, derive tenant and scope, journal verified changes and persist cases before inference. | Restart during ingestion, break inference, duplicate delivery, change tenant and expire source credentials. Preserve correct attribution, uncertainty and one durable case. |
| 1 · First native investigation | Discovery, IAM and SOC. One cloud account, CI object, vault mount, issuer, workload, HR-backed sponsor, agent runtime and SIEM test destination. | Resolve the version and caller. Correlate with an actual request. Remove a source permission and see explicit uncertainty. Restore coverage and verify deduplicated delivery with receipts. |
| 2 · Parallel graph | Graph engineering. Project v2 and v3 from the same journal at the same known and valid times. | Compare per subject, sink, resource action, context, evidence, detector, cut and uncertainty. Explain every lost high-impact witness, including classification changes. Demonstrate rebuild parity under load. |
| 3 · Trusted decisions | Policy, model and SOC engineering. Ship signed contracts, v3 reasoning, official Cedar shadow decisions and a human-approved test executor. | Pass release gates and fault tests. Show zero remote effects from shadow or denied proposals, one authorized isolated change, independent read-back and recovery from lost replies. |
| 4 · Lifecycle and prevention | IAM and service owners. Migrate one actual workload and require graph checks on its provisioning path. | A scheduled run succeeds under the new grant. The old version, surviving sessions and unrestricted renewal fail. A new unsafe change is blocked before deployment. A subsequent recurrence reopens the case. |
| 5 · Agent enforcement | Runtime and endpoint teams. Put Gatehouse on one mandatory tool route, then cover local and embedded agents. | Verify an allowed call, refused changed arguments, replay across replicas, issuer rollover, alternate-route control, termination propagation, disconnected recovery and measured receiver SLOs. |
| 6 · Controlled expansion | Security operations, reliability and risk owners. Admit a single reversible action in a verified cohort. | Meet the statistical, service and policy gates below. Reconcile every in-flight effect on rollback. Revert to human review on drift, missing coverage or policy change. |

**First acceptance exercise.** Replay the [reference scenario](../irongraph_hybrid.md#93-end-to-end-acceptance-scenarios) with independent source and receiver evidence in an isolated tenant. Have a human approve removal of the CI copy. Verify P loses the route, W's required job still succeeds, the agent's alternate tool path remains visible and the SIEM receives the updated case. Restart after delivery, resend the callback and introduce an authorized synthetic recurrence. Require one external effect per approved change, no duplicate case for retries and a new episode for recurrence. Preserve an evidence package with source IDs, scope and coverage, graph and policy digests, witnesses, approvals, delivery and effect receipts, before/after tests and unresolved residuals.

### First milestone backlog

Keep IronGraph read-only toward the provider in this exercise. An authorized operator performs the approved change through the provider's existing workflow. IronGraph verifies the effect through a separately authenticated read path. A later stage introduces a restricted executor.

| Order | Proposed change and code boundary | Acceptance test |
|---|---|---|
| 1 | [Server ingress](../crates/irongraph-server/src/api.rs) and [journal](../crates/irongraph-server/src/hybrid.rs) · Bind the authenticated producer to tenant, scope, generation and key version. Persist evidence before acknowledging ingestion. | Two tenants reuse native IDs without sharing any record. Retry after a crash between commit and acknowledgment. Observe one journal entry and one case episode. Reject a mismatched scope. |
| 2 | [Discovery](../crates/irongraph-lineage/src/discovery.rs) · Add read-only source adapters around the typed join. Keep an independently approved inventory of expected accounts, repositories, mounts and required permissions. | Record issuer version, two placements, effective readers, consumer declarations, sponsor and a workload receipt. Withhold the vault page or omit the expected source entirely. Both must prevent a vault-only conclusion. |
| 3 | [Lineage view](../crates/irongraph-lineage/src/lib.rs) and [projection](../crates/irongraph-graph/src/hybrid.rs) · Persist interval coverage and explicit unknown reasons. Bind grants to the exact object and invocation. | Demonstrate the watermark boundary above. Add a second independent reader route. Removing just the CI copy must leave that reader exposed. A different task cannot borrow the first task's grant. |
| 4 | [Detectors](../crates/irongraph-detectors/src/hybrid.rs) and [case pipeline](../crates/irongraph-server/src/pipeline.rs) · Preserve individual signal IDs, causality links and a versioned case before requesting model enrichment. | Test matching and missing request receipts with otherwise identical evidence. Only the matched sequence supports a causal finding. A model outage still yields an analyst case. A late correction appends a revision. |
| 5 | [Connectors](../crates/irongraph-server/src/connectors.rs) · Deliver one redacted case type to a test SIEM. Bind its remote ID and version to the internal case. | Retry a lost acknowledgment, reject an unrelated callback and restore the worker from its checkpoint. Confirm the receiver has one logical case. Marking a ticket done must leave the technical finding open. |
| 6 | [Change review](../crates/irongraph-server/src/governance.rs) and [remediation tracker](../crates/irongraph-cedar/src/path_manager.rs) · Bind the approved change, provider receipt, independent observation and residual witnesses. | Require loss of P's route, positive evidence of W's scheduled success, no new protected pairs or data actions, and a separately tracked residual U route. A missing receipt or stale observation returns an unresolved outcome. |

**Stop condition.** A demo that shows the expected paths but cannot independently observe the workload outcome is an investigation milestone only. Keep credential retirement, workload migration and agent containment as separate open obligations. Admit a new source family only after its coverage and failure behavior can be measured.

## C.6 KPI acceptance ledger

These are proposed release thresholds. No row below has a demonstrated production result in this review. Version the population and report numerator, denominator, exclusions, unknowns, source age, time window and responsible owner. Do not classify missing inventory as zero risk.

| KPI | Measurement still required | Target |
|---|---|---|
| Tier-0 standing trust | IAM counts effective principals with any C0 or C0b route and tracks unrestricted renewals and privileged grant-hours. Report cut membership separately. | Zero C0 within two quarters. C0b expires within 90 days per instance. |
| TRE-A | Graph team counts scoped content origins with a verified path through the same agent to Tier-0. Report exposed agents separately. | Zero such Tier-0 routes. Track other exposure separately. |
| Negative-evidence coverage | Discovery counts reachable C0/C0b versions meeting the complete declaration and usage test for the interval. | ≥95%. Each absence decision still requires complete evidence for its own scope. |
| Collector verification | Discovery records independent canary creation, observation and removal, reconciliation, permission scope and source age. | 100% of autonomy inputs verified within 24 hours and the stricter source SLA. |
| Context binding | IAM follows a fixed baseline of reachable C0 versions through verified restriction, federation or sender binding. | ≥90% in one quarter. Report unresolved and failed migrations. |
| Vault coverage | Secrets team counts resolved reachable versions verified vault-only and publishes unresolved inventory separately. | ≥95%. |
| Unmediated agents | Runtime team counts reachable M0 agents and separately measures execution routes below the required posture or unknown. | Zero M0 for Tier-0-adjacent users within 30 days of discovery. |
| D6A decision latency | SOC records successful unauthorized use to policy decision, including collection delay. | P99 ≤30 seconds for push, documented polling delay plus 30 seconds otherwise. |
| Orphaned NHIs | IAM measures HR termination to accepted new sponsor or verified disablement. Count overdue open cases. | ≤72 hours for every reachable orphan. |
| Burn-down velocity | APM owner compares observed before/after exposure on one fixed cohort, separating new exposure, reclassification and lost visibility. | Positive net reduction each sprint. Track prediction error and 30/90-day recurrence. |
| Autonomy evidence | Risk owner preregisters action × collector combination × risk tier, independently adjudicates above-threshold proposals and measures misses separately. | ≥30 days shadow plus one-sided 95% upper error bound ≤1%. With 300 independent zero-error trials the bound is about 0.994%. |

Preserve v2 TRE, global cut size, credential tail, canary discovery delay and exploitation-anchored time-to-value series. Add blast radius, choke-point density and a precisely defined path count. Track **prevented and escaped prohibited pairs per 1,000 changes**, independent safe-change controls, service disruption and bypass coverage. A smaller cut or a lower number of known paths alone is ambiguous.

**Measure the full response clock.** Timestamp source event, ingestion, decision, dispatch, acceptance, independently verified denial and final closure. Proposed P99 goals are under 10 ms for local authorization, at most 5 seconds to confirmed enforcement-point denial and under 15 seconds to participating session receivers. Report concurrency, cache state, request size, timeouts, uncovered receivers, human approval waits and residual sessions separately. A 30-second D6A decision says nothing about when access stopped.

Use the [statistical release rules](../irongraph_hybrid.md#73-gate-0b-tier-2-changes) for error-bearing samples, repeated looks and drift. For zero errors the one-sided 95% binomial upper bound is `1 − 0.05^(1/n)`. Replayed variants of one incident cannot establish independent trials. Keep rare or poorly sampled actions under human review.

## C.7 What can be claimed

The [SpecterOps Identity APM maturity model, page 8](https://specterops.io/wp-content/uploads/sites/3/2025/07/Identity-APM-Maturity-Model_1034-0.pdf) evaluates an organization's people, processes and technology. Demonstrate ongoing cross-team remediation for Level 3, common measures embedded in incident response and governance for Level 4, and enforced design-time prevention plus measured escapes for Level 5. A repository test result cannot assign an organization a maturity level.

Use [Clutch's platform description](https://www.clutch.security/platform) and [agent guardrails](https://www.clutch.security/agentic-ai/agent-guardrails) as descriptions of customer outcomes. Reimplement those outcomes with native evidence and controls. No vendor integration, private implementation knowledge, performance comparison or parity claim follows from this review.

**Verified locally for this review.** The locked offline build, [CLI smoke exercise](../tests/hybrid_cli.sh), nine [hybrid integration tests](../crates/irongraph-server/tests/hybrid.rs), the hybrid graph test, the hybrid Cedar test and the separate Gatehouse receiver test passed. These establish synthetic behavior. They leave live collection, provider effects, SIEM delivery, statistical eligibility and production load unmeasured.
