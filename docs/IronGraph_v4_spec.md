# IronGraph v4 spec: discovery, data-plane integrity and standing trust eradication

Dec 18, 2026 · @kenny loggins

## Summary

v4 turns IronGraph from a reasoning engine that waits for curated inventory into one that hunts for identities, proves what it has not seen, and changes credentials at the provider with read-back. It keeps every v3 strength (signed bitemporal evidence, uncertainty bounds, context isolation, Cedar decisions) and removes the v2 HTTP graph.

Three changes carry the release:

1. **Discovery by contradiction.** Every log line that names an identity is checked against inventory. Anything seen but not known becomes a *dark identity* case, scored by Tier-0 reach before anyone has labelled it. Discovery effort is steered toward the graph frontier closest to Tier-0, not spread evenly across connectors.
2. **One integrity-bound data plane.** Every write is a signed page from a producer whose key is bound to one scope. Deletes are versioned withdrawals. Faults are scoped to the producer and kind that raised them. Closure needs an independent provider read. These fix defects 1–3, 5, 6, 8 and 9 from the analysis.
3. **Eradication with an actuator.** A migration controller moves each credential up a ladder (static → federated → sender-bound → per-transaction) using provider-native mechanisms, observes before it cuts, keeps a rollback, and proves the old credential is dead. Gatehouse becomes a gateway that mints Transaction Tokens instead of a library that resources must link.

Standards baseline, checked 18 December 2026: MCP authorization 2026-07-28, OpenID SSF/CAEP 1.0 Final, OpenID AuthZEN Authorization API 1.0 Final, IETF Transaction Tokens draft -11, ID-JAG draft -06, WIMSE architecture draft -08, AWS IAM outbound identity federation. Drafts are tracked behind version-pinned adapters.

This spec supersedes the v3.2 design referenced as `irongraph_hybrid.md`, which is absent from the repository.

## What to take from Clutch, and where to go past it

Take Clutch’s product shape; reject its opacity. Each row is a Clutch idea, what v4 adopts, and the step that makes it provable rather than claimed.

| Clutch idea | Adopt in v4 | Go past it |
| --- | --- | --- |
| Agentless, API-first connectors with minutes to first value | Read-only connector SDK; first connectors ranked by Tier-0 proximity: IdP, cloud IAM, CI/CD, vault, MCP gateway | Every connector ships a conformance pack: required scopes, pagination proof, canary, and a coverage checkpoint. A connector without one is `ADVISORY` and cannot prove absence |
| Identity Lineage: origin, owner, storage, consumers, resources | Already modelled in ESR v3; v4 fills it from logs, not inventory | Lineage edges are bitemporal and signed, so lineage can be queried as of an incident time |
| Shadow AI discovery across endpoint, SaaS, self-hosted, cloud | Endpoint scanner for MCP and agent configs; SaaS OAuth grant enumeration; cloud agent services | Each discovered agent is scored by TRE-A before triage, so the queue is ordered by reach, not by count |
| Vault augmentation: secrets missing from or copied out of vaults | Keyed fingerprint equality across vault, CI, repo and endpoint placements | `COPIED_OUT` only when a vault read and a later write of the same fingerprint are both observed; otherwise `DUPLICATED` |
| Workforce attribution | HR and IdP joins for creator, deployer, sponsor | Attribution confidence is a field; ambiguous attribution routes to attestation instead of a guess |
| Behavioral baselines (“service account in a new region”) | Per-identity consumer, region, ASN, user agent and API-set baselines | Baseline drift is joined to graph position: drift on a principal one hop from Tier-0 outranks drift on a leaf |
| Zero trust: ACLs, then ephemeral credentials | Provider-native context conditions, then federation, then sender binding | Each step is gated by a replay of observed traffic and closed by proof that the old credential fails |
| Remediation workflows (rotation, certification) | Migration controller with approvals, budgets and rollback | Closure requires independent provider read-back; recurrence reopens the case |
| Zero Knowledge Architecture (no specifics published) | Collection plane runs in the customer boundary; only digests and opaque references leave | Publish the data-flow contract and test it: no credential value in journal, cases, model input or training data |

What not to copy: unpublished mechanisms, blast radius without paths, and “real-time prevention” without a named enforcement point.

## Discovery plane

Discovery runs as a closed loop: collect, correlate, score by reach, then spend the next collection budget where reach is highest. Clutch’s breadth comes from connectors; v4 adds the loop, which makes a smaller connector set find more of what matters.

*Diagram: Logs reveal what inventory misses; reach decides what to collect next (v4 discovery plane · 8 stages, one feedback loop)*

+ v4 discovery plane, one pass per micro-batch
+ Sources · IdP, cloud IAM, CI/CD, vaults, SaaS OAuth, MCP gateway, EDR agent and config exports
+ Signed producer pages · one key per producer, scope and kind set; coverage computed from the API transcript
+ Correlate against inventory · key IDs, client IDs, token families, keyed secret fingerprints
+ Known identity · facts applied to the single journal; incremental projection update
+ Unknown identity: OBSERVED · dark identity case; edges admitted as Unclassified so reach is computed now
+ Reach scoring · 0-1 paths to Tier-0, TRE and TRE-A, costed cut per finding
+ Triage queue · ordered by Tier-0 reach, not by count; P1 at OBSERVED when reach is confirmed
+ Frontier scheduler · poll sources nearest Tier-0 first; raise rate where dark identities cluster
+ Sources → Signed producer pages
+ Signed producer pages → Correlate against inventory
+ Correlate against inventory → Known identity: in inventory
+ Correlate against inventory → Unknown identity: OBSERVED: not in inventory
+ Known identity → Reach scoring
+ Unknown identity: OBSERVED → Reach scoring
+ Reach scoring → Triage queue
+ Reach scoring → Frontier scheduler
+ Frontier scheduler ⇢ Signed producer pages

The dashed return is the innovation: the scheduler raises poll rate and depth for producers whose subjects sit nearest Tier-0 or where dark identities cluster.

**Discovery techniques per source family** (all read-only, agentless unless noted)

| Family | Inventory call | Log witness that exposes dark identities | What it adds to lineage |
| --- | --- | --- | --- |
| Cloud IAM (AWS, Azure, GCP) | List users, roles, keys, service accounts, federation providers | CloudTrail `accessKeyId` and `userIdentity`, Entra sign-in and audit logs, GCP audit logs | Consumers (source IP, ASN, user agent), last use, cross-account assumption |
| IdP (Okta, Entra, Google) | Apps, service principals, API tokens, OAuth grants | System log token and client IDs, consent events | Sponsor (who consented), scopes, agent-to-app grants including ID-JAG |
| CI/CD and SCM | Org and repo secrets, deploy keys, runners, OIDC trust | Audit log secret reads, workflow runs, OIDC token issuance | Which workflow consumes which secret; federation coverage |
| Vaults and secret stores | Mounts, paths, versions (metadata only) | Audit device read events | Placement, readers, copy-out via fingerprint match |
| SaaS (Snowflake, Salesforce, Slack, Databricks) | Integration users, connected apps, PATs, network policies | Login and API history | SaaS-to-SaaS edges, unused grants |
| MCP gateway and agent platforms | Registered servers, tools, clients (DCR and Client ID Metadata Documents) | Per-call logs | Agent → tool → downstream identity chain |
| Endpoints (EDR export or scanner) | MCP and agent config files, local model runtimes, `.env` references by path and digest only | Process lineage for stdio tool children | Shadow agents and the human who runs them |
| Code (repo scanning) | Secret candidates fingerprinted with the tenant KMS key | Commit and push events | Origin and leak time of a credential |

Secret values never leave the collection boundary. Equality across placements uses the existing keyed fingerprint (`irongraph.fingerprint.v1`, KMS HMAC); only the MAC enters the journal.

## Unknown-identity lifecycle and completeness metrics

An identity not in inventory is a finding with a reach score, never a fault that blinds the estate. This replaces the v3 rule that turns an unknown endpoint into `INVALID_ASSERTION`.

**States** (each transition is a signed page, so the history is replayable)

1. `OBSERVED` — an identifier appears in an authoritative log or API listing but matches no inventory node. Created automatically with the evidence, producer and first-seen time.
2. `CORRELATED` — joined to a provider object (key ID, client ID, service principal, token family). Graph edges are admitted with role `Unclassified` and an explicit eligibility flag, so reach is computed immediately.
3. `ATTRIBUTED` — creator, deployer or sponsor resolved from audit logs and HR. Confidence below threshold routes to attestation.
4. `CLASSIFIED` — credential class (C0–C3) and mediation class (M0–M3) derived from provider facts, not typed by an operator. Operator labels become overrides with expiry.
5. `GOVERNED` — owner attested, review interval set, migration target assigned.
6. Exits: `RETIRED` (provider read proves disabled or deleted) or `ACCEPTED` (signed exception, ≤ 30 days, two approvers bound to authenticated principals).

A dark identity with confirmed Tier-0 reach opens a P1 case at `OBSERVED`. It does not wait for attribution.

**Completeness metrics** (reported per tenant, source family and account)

| Metric | Definition | Target before APM L4 claim |
| --- | --- | --- |
| Dark identity rate | Distinct identifiers seen in logs in 30 days that are not in inventory, divided by all distinct identifiers seen | < 2% |
| Dark Tier-0 reach | Dark identities with a confirmed path to any Tier-0 sink | 0 open older than 24 h |
| Time to correlate | Median time `OBSERVED` → `CORRELATED` | < 15 min |
| Time to attribute | Median time `CORRELATED` → `ATTRIBUTED` | < 7 days |
| Source coverage | Expected sources with a current conformance checkpoint, divided by expected sources | 100% for Tier-0-adjacent families |
| Unattested reachers | Principals with Tier-0 reach and no attested owner | 0 older than 7 days |
| Classification by evidence | Credentials whose C-class came from provider facts, not an override | > 95% |

The dark identity rate is the key innovation. Inventory tools report how many identities they found; they cannot say how many they missed. Logs are an independent witness, so the ratio is an empirical lower bound on discovery error.

## Data-plane integrity

Every defect from the analysis maps to one normative change and one test that fails today. The three reproduced defects already have failing probes in `crates/irongraph-cedar/tests/audit_probe.rs`; those probes become regression tests with inverted assertions.

| # | Defect | Normative change (v4) | Acceptance test |
| --- | --- | --- | --- |
| 1 | Ingest delete forges closure and hides paths | Remove `/v1/graph/edge/delete`. A removal is a signed withdrawal from the producer that asserted the fact, carrying a source revision greater than the fact’s. Tombstones withdraw that producer’s support only | Probe B inverted: an unsigned or foreign-producer withdrawal is rejected; the remediation stays open; re-observation at a higher source revision restores the edge |
| 2 | Collector impersonation | Producer key = identity. Each Ed25519 key is bound to one producer, scope and kind set in `trust.json`; HTTP bearer tokens authenticate transport only | A page signed by the Okta key asserting `CAN_ASSUME_ROLE` is rejected with `COLLECTOR_KIND_MISMATCH`; nothing else in the estate degrades |
| 3 | One bad edge latches global blindness | Faults are keyed `(producer, kind, subject_scope)`, degrade only nodes that producer can reach, and clear on the next reconciled checkpoint. Exposure becomes `null` with a reason, never 0.0 | Probe A inverted: after a bad page from producer X, nodes outside X’s scope keep their status; TRE reports bounds; the fault clears after X’s next clean checkpoint |
| 4 | Full recompute per mutation | Incremental engine (next section) | 1M edges: P99 mutation-to-delta < 2 s, rebuild oracle agrees on 10,000 random mutations |
| 5 | Two-person rule bound to strings | Analyst identity = authenticated principal. Confirmation requires a different principal and, for calibration, a different role group | One Admin token cannot confirm its own submission under any `analyst_id` |
| 6 | Unknown endpoint becomes a global fault | Unknown-identity lifecycle (previous section) | A page naming 50 new identities raises 50 `OBSERVED` cases and zero coverage faults |
| 7 | Degenerate unit-capacity cut | Costed cuts only (next section); the global unit cut is removed | On the probe topology the cut prefers the 4,000 user→role grants with no legitimate use over the 400 role→KMS grants that serve production |
| 8 | Prevention gate blocks on any fault | `blocked` considers only faults whose scope intersects the change’s affected subgraph | A change to GitHub repo A is not blocked by a stale Snowflake producer |
| 9 | Coverage flags asserted, not measured | Coverage fields are computed by the SDK from the API transcript: page tokens consumed, permission probe result, canary read. Hardcoded values fail conformance | Strip one IAM permission: the next checkpoint shows `permissions_ok: false` and the scope is `ADVISORY` |
| 10 | Full journal replay per query | Materialised projection per revision with incremental apply; `--at` queries use interval indexes | Explain at any revision < 200 ms at 1M facts |
| 11 | Gatehouse revision ratchet | See Gatehouse v2 | 100 concurrent tasks across 20 revisions: zero false rejections, zero replays |
| 12 | Hygiene: OCSF “1.10.0”, fake PR URL, missing design doc | Pin OCSF 1.9.0 and test against its schema; PR URL only from a real SCM response; this spec replaces the missing doc | CI fails on unknown OCSF version or synthetic URL |

One more rule closes the class of bugs rather than the instances: **no HTTP route may mutate graph state.** All state enters as signed pages through one admission function, which is fuzzed.

## Graph engine

One journal, one projection, incremental by default, full rebuild as the oracle. The v2 `OpenGraphEngine` and its HTTP mutation routes are retired; its detectors D1–D5 are re-hosted on the v3 projection.

**Incremental reachability.** Maintain, per Tier-0 sink, a reverse 0–1 shortest-path forest. On an edge insert, relax only from the edge’s head; on a withdrawal, invalidate the subtree hanging off that edge and repair it from surviving in-edges (a dynamic SSSP repair, bounded by the affected subtree). Sinks are few; witnesses are stored as parent pointers, not copied edge vectors, which removes the O(V·T·L) memory term.

**Batching.** Pages commit in micro-batches of up to 250 ms. Deltas are emitted per batch with the source revision range, so a burst of 10,000 CDC events costs one repair pass per sink.

**Oracle.** Every N batches and on every restart, a full rebuild runs on a snapshot and is compared fact by fact. Divergence is a P0 engine fault that freezes autonomous action and reverts to the rebuild.

**Edge semantics that v3 lacks.** Three additions make reach credible on real IAM:

- *Conjunctive prerequisites.* Some escalations need two grants together (`iam:PassRole` plus `lambda:CreateFunction`). Model them as an AND-node; a path through it exists only when every input is reached. Search becomes reachability on an AND/OR graph, still linear-time with counters.
- *Conditions and denies.* SCPs, permission boundaries, session policies, conditional access and explicit denies are evaluated by provider-specific evaluators (AWS policy evaluation, Entra CA) and stored as edge guards with the evaluator version. Unevaluable conditions mark the edge `possible`, never confirmed.
- *Renewal.* `CAN_MINT_AS` edges carry a measured mint rate, so short-TTL-but-unbounded reissuance shows up as standing trust.

**Cuts that mean something.** Edge capacity = remediation effort + operational impact, where impact is computed from observed legitimate use of that edge (`CONSUMED_BY` traffic, scheduled jobs) and registry-defined base costs. Producers may not set cost. Report three cuts: cheapest edge cut, cheapest node cut (remove a group or role), and cheapest cut that breaks no observed legitimate consumer. Choke points are nodes whose removal drops TRE by the largest marginal amount per unit cost, recomputed after each accepted action.

**Performance budget.** P99 mutation-to-delta < 2 s at 1M edges and 10 Tier-0 sinks on 8 cores; explain < 200 ms; rebuild < 10 min. These are acceptance targets, not measured values.

## Standing trust eradication

Standing trust is any authority that survives the task that needed it. v4 measures it on two axes, derives both from provider evidence, and moves each identity up both ladders with a controller that can act.

**Credential ladder** (derived, not typed)

| Class | Meaning | Evidence that assigns it | Mechanism to reach it |
| --- | --- | --- | --- |
| C0 | Static bearer secret | Provider lists a long-lived key, PAT, client secret or API token | Starting point |
| C0b | Static, provider-constrained | Same, plus IP, VPC, network or time conditions evaluated as present | Provider conditions compiled from observed consumers (AWS policy conditions, Entra CA, Okta network zones, Snowflake network policies) |
| C1 | Short-lived federated bearer | Credential minted per run from a trusted issuer; no stored secret | GitHub/GitLab OIDC to clouds; AWS `GetWebIdentityToken` outbound federation to external services; SPIFFE/SPIRE SVIDs; IAM Roles Anywhere |
| C2 | Short-lived and sender-constrained | Token bound to a key the holder proves (DPoP, mTLS-bound tokens, WIMSE workload proof) | DPoP or mTLS at the authorization server; WIMSE service-to-service proof inside trust domains |
| C3 | Per-transaction, call-chain scoped | Downstream calls carry a signed transaction context naming purpose, subject and requesting workload | IETF Transaction Tokens inside a trust domain; ID-JAG for cross-app agent access |

**Mediation ladder**

| Class | Meaning | Mechanism |
| --- | --- | --- |
| M0 | Agent or workload calls the resource directly | Starting point |
| M1 | Calls pass a broker that holds the credential | Credential broker / sidecar; agent never sees the secret |
| M2 | Each call is authorised by a policy point | MCP servers as OAuth resource servers with RFC 8707 audience binding; AuthZEN 1.0 PEP→PDP calls (Cedar behind it); COAZ-MCP binding for parameter-level checks |
| M3 | M2 plus provenance, scope intersection and step-up | Gatehouse v2 mints a Transaction Token that intersects invoker, task and tool scope; step-up via AuthZEN access-request profile or a human approver |

**Rules the controller enforces**

1. A credential’s *effective* class is the minimum over all its live placements and sessions. One CI copy of a federated role’s fallback key keeps it at C0.
2. Renewal is standing trust. Any `CAN_MINT_AS` edge without a mint-rate budget and an owner caps the class at C1.
3. Agent identities never inherit a human session wholesale. Agent-to-SaaS access uses ID-JAG (Cross App Access) where the target supports it, so the enterprise IdP decides and logs each grant; otherwise an M1 broker.
4. Revocation is a signal, not a hope. Every eradication step that ends a session emits a signed CAEP 1.0 `session-revoked` or `credential-change` event through an SSF transmitter and waits for receiver acknowledgment.
5. Nothing is “done” until the old credential is proven dead: a provider read shows it disabled, and a canary call with it fails.

**Agentless where possible, inline only where you own the path.** This is the honest split with Clutch’s model. Provider-native controls (C0b, C1, C2 at the authorization server, CAEP) need no agent. M2–M3 need a point on the call path; v4 puts it in an MCP gateway and egress proxy, not inside every resource.

## Safe migration protocol

The controller is what turns standing-trust accounting into eradication. It changes one credential one rung at a time, and every forward step needs evidence the previous step worked.

*Diagram: No credential is retired until a canary proves it dead (migration controller · 7 states, 3 failure paths)*

+ One rung of the migration controller; repeats per ladder step
+ Observe · 7+ days, full job cycle; list consumers
+ Propose · change + rollback; no new Tier-0 pairs
+ Approve · owner + security sign the exact digest
+ Dual-run · new credential live; old still valid
+ Cut · disable old, keep 30-day hold
+ Verify · provider read-back; canary call fails
+ Retired · delete after hold; close the case
+ Next rung · C0 to C1 to C2 to C3 M0 to M1 to M2 to M3
+ Rollback · re-enable old credential within 5 min; case stays open, evidence recorded 🟡
+ Observe → Propose
+ Propose → Approve
+ Approve → Dual-run
+ Dual-run → Cut: all consumers moved
+ Cut → Verify
+ Verify → Retired
+ Retired → Next rung
+ Next rung → Observe
+ Cut → Rollback: consumer errors
+ Verify → Rollback: old still works
+ Dual-run ⇢ Rollback
+ Rollback → Observe: re-observe with the new evidence

Amber paths are failures; each lands in Rollback, which restores service first and then re-enters Observe with the failure as evidence. The dashed path is a dual-run failure: the new credential does not work for some consumer.

**Gates per state**

1. *Observe.* Consumers come from provider logs over at least one full schedule cycle (7 days default, 35 for monthly jobs). Unknown consumers block progression.
2. *Propose.* The change is provider-native and expressed as data (IAM policy, trust policy, CA policy, network policy). `preflight` must show no new principal–sink pair, no new data action and no lost legitimate consumer.
3. *Approve.* Two authenticated principals, owner and security, sign the change digest. Approval expires in 7 days.
4. *Dual-run.* New credential issued; old remains valid. Each consumer’s switch is observed in logs, not assumed.
5. *Cut.* Old credential disabled, not deleted. Hold 30 days.
6. *Verify.* Provider read shows disabled; a canary call with the old credential fails; no consumer error rate change over 24 h. CAEP `credential-change` emitted.
7. *Retired.* Delete after hold, then start the next rung.

**Action catalogue.** The controller may run unattended only for actions marked reversible and non-Tier-0 in a signed catalogue (for example, disabling an AWS access key unused for 90 days). Everything else waits at Approve. The existing `plan`, `reserve`, `readback` and `cutover` commands become the controller’s verification steps; the new code is the provider executor and the rollback.

## Gatehouse v2

Gatehouse moves from a library that each resource must link to a gateway that sits on the agent’s call path, speaks the protocols resources already accept, and keeps the v1 verifier for resources IronGraph owns.

**Placement**

| Path | Gateway form | What it enforces |
| --- | --- | --- |
| Agent → MCP tool | MCP gateway acting as the OAuth resource server for the tools behind it | Audience-bound tokens (RFC 8707), AuthZEN/COAZ-MCP decision per call, argument digest binding, manifest pinning |
| Agent → SaaS API | Egress proxy with credential injection (M1) | The agent holds no SaaS secret; the proxy injects a short-lived token per call after a policy decision |
| Agent → enterprise app supporting XAA | IdP-brokered ID-JAG | IronGraph feeds the IdP policy (deny if the grant would create a new Tier-0 pair) |
| Workload → workload inside a trust domain | Transaction Token Service | Txn-Token carries subject, purpose, requesting workload and graph revision; downstream services verify it |
| Resource IronGraph owns | Gatehouse v1 receiver | Unchanged single-use proof, plus the fixes below |

**Fixes to the v1 verifier**

1. *Revision window, not ratchet.* Accept tasks whose `graph_revision` is within a window W of the highest seen for the same (audience, subject), default W = 50 revisions or 120 s. Reject below the window, and always reject if a revocation for that subject landed after the task’s revision.
2. *Distributed nonce ledger.* Nonces in a linearizable store (etcd, Spanner, DynamoDB conditional writes) keyed by (tenant, audience, nonce) with TTL = task expiry + skew. SQLite remains for single-host.
3. *Approval that humans can meet.* Split approval from execution: approvers sign an *approval grant* valid up to 15 min, bound to the exact argument digest and target; the 60 s task is then minted against that grant. Quorum keys stay distinct from issuer, graph and sender keys, as today.
4. *Revocation fan-out.* Suspensions publish to every gateway replica over SSF and take effect before acknowledgment; a gateway that cannot confirm receipt fails closed for Tier-0 tools only.
5. *Graph-delta check at decision time.* Before permitting a tool call with side effects, the gateway asks the projection whether the call’s declared effect would create a new principal–sink pair. If yes, step-up or deny.

**Why this beats both v1 and Clutch’s described guardrails.** It is the only design in either system that binds the decision to the exact arguments, the graph state and a revocable policy epoch, while still reaching third-party resources through protocols they already implement.

## APM maturity exit criteria

IronGraph can only move the Technology dimension. Each level below is claimed per tenant only when every criterion has evidence from that tenant, not from WORLDSIM.

| Level | Exit criteria (Technology) | KPIs that prove it |
| --- | --- | --- |
| L3 Defined | Signed intake from IdP, one cloud, CI/CD, vault and MCP gateway with conformance packs; dark identity cases live; costed cuts; coverage per scope | Path count, Tier-0 pairs, dark identity rate, source coverage, cut cost trend |
| L4 Quantitatively managed | Single journal is the only source of exposure numbers; cases delivered to SIEM/SOAR with receipts and dedupe; remediation closure by independent read-back; provisioning PRs carry a graph-delta check | Choke-point density, mean time to close a Tier-0 pair, % closures with read-back, % provisioning changes evaluated, detector precision on adjudicated cases |
| L5 Optimizing | Graph-delta check *required* on protected provisioning paths and agent registration; privilege zones expressed as Cedar policies the gateway enforces; migration controller running unattended for reversible steps | Paths prevented per month, % credentials at C2+, % agent calls at M2+, standing-trust half-life (median days a C0 credential survives after discovery) |

Standing-trust half-life is proposed as the headline L5 metric. It captures discovery speed, migration speed and closure proof in one number, and it falls only when the actuator works.

## Delivery plan

P0 blocks everything: discovery and actuation on a graph that an ingest token can rewrite would multiply the damage of defects 1–3. No calendar dates are set; each phase ends on its gate, not on a date.

*Diagram: Integrity first: nothing ships on a graph that can be forged (v4 delivery · 6 phases, 6 gates, not to scale)*

+ Six phases in order; each gate must pass on a real tenant before the next starts
+ P0 Integrity · signed pages only; no HTTP mutation; scoped faults; bound analyst identity · Gate: probes A and B pass inverted; admission fuzzed
+ P1 One engine · single journal, incremental reach, rebuild oracle, costed and node cuts · Gate: P99 under 2 s at 1M edges; zero oracle drift
+ P2 Discovery · connector SDK, 6 families, dark identity lifecycle, frontier scheduler · Gate: dark identity rate measured on a real tenant
+ P3 Actuator · migration controller, action catalogue, CAEP, read-back closure · Gate: one C0 to C1 move with a rollback drill
+ P4 Agent mediation · Gatehouse v2 gateway, Txn-Tokens, ID-JAG feed, AuthZEN PDP over Cedar · Gate: 100 concurrent tasks, no false rejects, no bypass
+ P5 Prevention · required graph-delta check on provisioning and agent registration · Gate: APM L4 evidence pack; half-life tracked monthly
+ P0 Integrity → P1 One engine
+ P1 One engine → P2 Discovery
+ P2 Discovery → P3 Actuator
+ P3 Actuator → P4 Agent mediation
+ P4 Agent mediation → P5 Prevention

P2 and P3 can overlap once P1’s oracle is green, because the controller only needs the engine, not full discovery. P4 depends on P3 for revocation fan-out.

## Open questions

- **Build or ingest discovery?** Connectors for the top 10 sources are a 2–3 quarter effort. Ingesting signed exports from Clutch, Astrix or BloodHound OpenGraph is faster but adds a dependency whose completeness IronGraph cannot verify except through the dark identity rate. Decide per source family.
- **Draft standards risk.** Transaction Tokens and ID-JAG are still Internet-Drafts. Pin versions behind adapters and budget one revision cycle per year.
- **Endpoint scanning footprint.** Finding local agents and MCP configs needs code on laptops (or an EDR export). Which EDR partners, and what privacy review?
- **Actuator authority.** Which provider actions may run without a human: disabling an unused key, yes; rotating a production signing credential, probably never. Needs a signed action catalogue with owners.
- **Model role.** With deterministic detectors and Cedar decisions, is the SGLang triage model still worth its operational cost? Keep it shadow until it beats a rules baseline on adjudicated cases.
- **Tenant model.** Single-tenant per process today. Multi-tenant journals need per-tenant keys and isolation tests before any SaaS offering.

## Sources

- [IronGraph vs Clutch Security: technical comparative analysis](https://claude.ai/artifact/FPR1CfGFgUWwU3AESDV1SX) (defect numbering used here)
- [IronGraph repository](https://github.com/afishnamedqwerty/IronGraph), commit `6d9813f`
- [SpecterOps Identity APM Maturity Model](https://specterops.io/wp-content/uploads/sites/3/2025/07/Identity-APM-Maturity-Model_1034-0.pdf)
- [Clutch Security](https://www.clutch.security/), [agent discovery](https://www.clutch.security/agentic-ai/discovery), [agent guardrails](https://www.clutch.security/agentic-ai/agent-guardrails), [zero trust protection](https://www.clutch.security/platform/zero-trust-protection)
- [MCP authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index)
- [IETF Transaction Tokens, draft -11](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/11/)
- [IETF Identity Assertion JWT Authorization Grant, draft -06](https://www.ietf.org/archive/id/draft-ietf-oauth-identity-assertion-authz-grant-06.txt); [WorkOS on Okta Agent SSO GA](https://workos.com/blog/agent-sso-resource-app-side)
- [IETF WIMSE architecture, draft -08](https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-wimse-arch-08.html)
- [OpenID CAEP 1.0](https://openid.net/specs/openid-caep-1_0.html); [SSF/CAEP/RISC Final approval](https://openid.net/press-release-openid-foundation-finalizes-global-standards-for-real-time-identity-security/)
- [OpenID AuthZEN Authorization API 1.0 Final](https://openid.net/authorization-api-1-0-final-specification-approved/); [AuthZEN specifications incl. COAZ-MCP](https://openid.net/wg/authzen/specifications/)
- [AWS IAM outbound identity federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_outbound.html)
