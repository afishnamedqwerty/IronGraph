# IronGraph v2.1 technical assessment

**Decision on 13 December 2026 — keep the current build in an isolated, synthetic evaluation environment.** It builds successfully, computes useful graph results and supports interactive triage. It is unsuitable as the authoritative continuous alert source, a release-blocking infrastructure gate, or an autonomous responder. A green health check can coincide with an empty graph, missing inference and no active collectors.

The most consequential failure is a **wrong-principal decision**. In a release-server replay, an administrator gave a user a one-hop path to Tier 0. D1 correctly identified the user. Enrichment switched to the administrator, the policy context reported `UNREACHABLE`, and the candidate list was empty. A model could reason perfectly over that input and still answer the wrong question. This should be fixed before tuning any model.

## Review basis

I examined commit `714adee393dcd192af1912ec5785413889723d94`, the 112 tracked files across the workspace, the local design archive, and the build layout. The project has ten Rust crates, a Python simulator and training factory, committed sample data, contracts and deployment blueprints. The requested `spec.md` is in the ignored `junkyard/` directory. I used that v2.1 specification for the complete system, [the tracked Part I specification](../../irongraph/irongraph.md) for detector details, and [the README](../../README.md) for claims and run commands. The archived simulator specification §12 supplies the quality-gate criteria. The earlier README and longer-term proposal are background. A clean clone will lack the ignored source documents.

**Measured** below means reproduced using the local release executable, linked release libraries or supplied datasets. **Source review** means a conclusion from the implementation and supplied configuration. Operational consequences and suggested changes are identified separately. No enterprise account, live checkpoint, GPU, external response target, cluster or private incident data was used. I did not change the product, policy, contracts or datasets.

| Decision | Evidence to read first |
|---|---|
| Use the core graph algorithms for further development | [Build and independent checks](#1-build-and-evidence) |
| Rely on alerts during live changes | [Runtime flow](#2-what-happens-to-a-live-change) and [reproduced path failures](#3-dynamic-path-accuracy) |
| Connect automated actions | [Reasoning and policy review](#5-reasoning-soc-and-response-readiness) |
| Evaluate a model release | [Dataset and gate review](#6-worldsim-data-quality-and-release-checks) |
| Plan a shadow pilot | [Acceptance criteria](#8-release-plan-and-acceptance-criteria) and [reproduction commands](#9-reproduction) |

## 1. Build and evidence

| Check | Observed result | What the result establishes |
|---|---|---|
| Fresh target, locked offline release build | Passed with Rust and Cargo 1.89.0, x86_64 Linux, all ten crates. 34.93 s locally. | The pinned workspace compiles independently of the pre-existing 134 MB debug executable. |
| Locked release workspace tests | Five integration tests passed. Zero crate unit tests and zero doc tests executed. | Selected in-process flows and a scripted loopback model work. |
| Independent graph comparison | All 4,096 directed graphs on four labeled vertices without self-loops passed. | For one sink, all 16,384 swept distances and statuses matched Floyd–Warshall. For one fixed source and sink, Dinic returned a minimum separating set and correct cardinality by exhaustive partition enumeration. |
| Gate 0 | `ExactMatch` for the committed training manifest and separately for the dry-run manifest. | The versions and compared digest strings agree. An incompatible wire value still passed. |
| `verify-cedar` | All four checks passed, covering 66, 960, 20 and 16 states. | Selected predicates in Rust pass 1,062 checks. See §5 for the gap to policy verification. |
| `equivalence-ci --worlds 5000` | 5,000 matches, zero divergences. | Repeated runs of one implementation agreed on aggregate summaries. |
| Packaging | Compose configuration rendered. Shell syntax passed for the factory and both launchers. The documented factory invocation failed at stage one. | A temporary directory-name correction allowed all seven stages to finish in dry-run mode. No training occurred. |
| Static hygiene | `cargo fmt --all -- --check` failed with 56 diff locations. Strict Clippy stopped on three large error returns, map iteration and the speculative cut predicate. | Quality checks remain red. The build itself succeeded. |

The clean server SHA-256 was `eb2e041c687082cbb7c212ce0b2e89e9682fffbdabb149cec100f0a4ed0d0299`. The lockfile SHA-256 was `1d5e9b6b7c679b0cdff864760326667a59271616b4124f50d3726700a6996bc3`. These identify the local inputs and output. Container reproducibility remains untested.

The graph comparison specifically tests final state on small, fresh, single-sink graphs with one registered control kind and unique immutable edge IDs. It says nothing about order, loss, freshness, runtime entry-set selection, long paths, model accuracy or concurrency. The tests below exercise those boundaries separately.

## 2. What happens to a live change

The compiled entry point builds one in-memory pipeline, runs the Rust policy checks and serves HTTP. These are the actual call paths in [main.rs, lines 73–169](../../crates/irongraph-server/src/main.rs), [api.rs, lines 100–255](../../crates/irongraph-server/src/api.rs) and [pipeline.rs, lines 128–420](../../crates/irongraph-server/src/pipeline.rs).

| Input | Work performed within the request | Where processing stops |
|---|---|---|
| Raw event | Normalize, validate again, resolve identity, store, evaluate D2/D3, aggregate | Returns an event and situations. No creation or removal of graph edges from ESR mutation events. |
| Node upsert | Write metadata and preserve prior reachability on replacement | Returns committed. No classification-driven recomputation or D1. |
| Control edge upsert | Recompute bounded reachability, cut and centrality, run D1 and aggregate | Returns deltas and situations. No automatic triage. |
| Control edge delete | Recompute unbounded reachability and check open remediation records | Returns deltas and closures. Other detector paths do not consume those deltas. |
| D4 audit | Inspect local counters, canaries, repairs and an empty reconciliation list | Returns audit situations. Some faults update graph state. |
| D5 snapshot | Run full sweep, compute exposure and update the detector phase | Discards sweep deltas. No signature, scheduled drift comparison, cluster backlog or D5 remediation. |
| Explicit situation triage | Enrich, call the configured model or fall back, score, evaluate recognized proposals, append local records | No delivery confirmation from a queue, analyst, PR host or containment receiver. |

**Measured.** A raw `oauth.grant.created` event marked mutating left graph edge count at zero. Explicit graph writes produced D1 situations. The ledger stayed empty through D5. Submitting a situation separately with inference offline produced one ledger entry, `INDETERMINATE`, no policy decisions and no executed actions. A fresh process started with zero nodes and zero entries.

**Source review.** The deployment sends Vector output to Redpanda. The server has no corresponding consumer, publisher, durable graph adapter, checkpoint restore, scheduling loop, canary controller or reconciliation worker. The nine collector definitions describe sources. They do not poll providers. The 26 ESR kinds include five absent from collector emissions, including the three cross-domain bridges. There is no process constructing those bridges from upstream edges or propagating the slowest dependency. No input path populates the OAuth grant or APM baseline maps in the serving binary. The sampled drift result is discarded. The drift HMAC key is a source constant.

**Impact.** Missing intermediary services cannot be compensated for by changing model thresholds. A separate caller must currently coordinate every transition. A crash after a graph update can lose its situation. A repeated upsert may then see no new transition. Three independent replicas can disagree about the same identity, graph, active chains, rollout and budget.

## 3. Dynamic path accuracy

### P0 · Preserve the exposed identity across the full decision

[D1, lines 52–79](../../crates/irongraph-detectors/src/d1_path_creation.rs) uses the changed node as the subject and attaches the creating event. [Enrichment, lines 49–64, 96–108, 186–199 and 344–350](../../crates/irongraph-enricher/src/enricher.rs) prefers the creating event's canonical actor. [The server, lines 310–390](../../crates/irongraph-server/src/pipeline.rs) then uses that identity for the trusted context, several response targets and the remediation principal.

In the replay, `okta:u` gained the path while `okta:admin` created it. The TCB reported the administrator's disconnected state. The fallback took no action. This demonstrates an attribution error and does not establish that a live action occurred. The bundled end-to-end test uses matching identities, which masks the distinction.

Carry separate immutable IDs for the affected principal, initiating actor, resource, causal edge and proposed action target. Require the principal to agree across D1, enrichment, policy evidence, cut calculation and closure. Keep initiator context for attribution. Test one change affecting several users and an administrator acting on someone else's behalf.

### P0 · Invalidate reachability on every relevant mutation

| Synthetic transition | Measured behavior | Cause and expected correction |
|---|---|---|
| Six disconnected users were swept, then joined into a six-hop chain ending at Tier 0. | D1 returned actors 1–5. Actor 0 was missing. Health TRE was 5/6. D5 found 6/6, with no delayed D1. | The bounded search stops at five and can preserve an old `UNREACHABLE`. Mark unresolved affected ancestors pending or compute exact reachability. Deliver sweep deltas to D1. |
| Edge arrived before its destination was classified Tier 0. | TRE stayed zero until D5, then one principal was reachable. | A placeholder's reachability survives the kind change. Recompute on promotion, demotion and registry revision. |
| The sole edge was moved from Tier 0 to an ordinary node with a higher version. | D5 still found one reachable principal. | The old incoming index still references the edge. Reject endpoint changes for immutable IDs or atomically remove both old index entries. |
| The final chain edge was deleted, then its old creation replayed. | Deletion produced six deltas and zero TRE. The replay produced two D1 situations under the new tight phase. | Deletion has no version or tombstone. Persist source epochs, monotonic revisions and deletion watermarks. |

[Graph engine, lines 129–300 and 354–570](../../crates/irongraph-graph/src/engine.rs) also admits version zero over existing positive versions, repeats equal-version writes, trusts caller control flags for unknown kinds, and recomputes on replacement based only on the new control flag. Duplicate writes grow mutation history. Unknown sources, kind mismatches, empty provenance and out-of-order updates need explicit dispositions. Validate collector ownership and ESR semantics at ingestion. Rebuild tests should compare both adjacency indexes to the canonical edge set after every mutation.

The intended 15-minute sweep has a library method. D5 calls it and throws away the returned transitions. D4 state changes similarly drop deltas. The shipped six-hop test explicitly invokes the sweep before assertions ([end_to_end.rs, lines 788–840](../../crates/irongraph-server/tests/end_to_end.rs)). That tests the algorithm, leaving the service's delayed notification gap undetected.

### P0 · Make stale evidence visible before a decision

**Measured.** A 3,600-second lag against the 300-second Okta bound produced zero D4 situations on explicit audit. Ten invalid records then produced one D4 situation. The affected one-hop principal remained counted as reachable after D5. The graph had not acquired the expected stale override.

* [Engine, lines 47–59 and 281–320](../../crates/irongraph-graph/src/engine.rs) initializes every configured source at zero lag and treats missing source state as fresh. Elapsed time since the last poll never enters the stale predicate. The check uses stored live lag. Edge commit lag contributes to the reported maximum only.
* [D4, lines 36–89 and 167–187](../../crates/irongraph-detectors/src/d4_integrity.rs) prefers that initialized value over measured event lag. It iterates observed sources, missing silent ones. DLQ, null spikes and entity repairs emit findings without updating the graph. Other branches replace an entire active-fault list with one finding ID.
* [CEP, lines 49–75](../../crates/irongraph-detectors/src/cep.rs) stores finding IDs before issuing situation IDs, associates by one affected source and has no fault resolution path. The API passes no reconciliation reports. Heartbeat checks, periodic canary issuance and data-driven recovery are absent.
* Reverse BFS propagates one strictly shorter path. Equal-cost alternatives never merge dependency sets. The initial Tier-0 node order comes from a hash map. The explanatory forward search can choose a different equal-length path. Align tie-breaking and dependency tracking with one documented freshness rule.

Track poll success, event time, receipt time, source watermark, completeness and outstanding faults separately. Treat absent required coverage as unknown. Use one versioned source-health record for graph materialization, routing, tools and policy. Test cold start, silence, simultaneous faults, partial recovery and a healthy alternate path. A stale region must never appear to improve exposure or advance rollout.

### P0 · Prove that a remediation removes the intended path

The [Dinic implementation](../../crates/irongraph-graph/src/mincut.rs) performed well on the exhaustive small-graph check. Most risk lies in the selection of sources and interpretation of the cut.

1. **Source selection.** [Engine, lines 422–477](../../crates/irongraph-graph/src/engine.rs) chooses reachable zero-indegree entries and falls back to all reachable nodes only if there are no entries anywhere. In a graph with a direct path from B and a separate C/D cycle with its own path to the same sink, the global cut was one. Explicitly including B and C required two edges. Define the protected source set, include independent source components and keep it stable between scenarios. Only cut-edge starts receive the current `on_min_cut` flag.
2. **Inverted outcome.** With independent A→T and B→T edges, removing A→T correctly disconnects A. The gate rejected that change because the global cut fell from two to one. Removing a nonexistent edge instead yielded `PrOpenedSpeculativeVerified`. The latter is a library control case. An empty, partial, stale or unrelated ranking can have the same missing postcondition. [Speculative gate, lines 64–180](../../crates/irongraph-graph/src/speculative.rs) never receives an intended principal. It special-cases a fall to zero, and counts only directly added boundary crossings using input flags. It accepts graph diffs with no plan translators, and checks signer strings and expiry without verifying signatures or persisting acceptance.
3. **Proposal and closure.** [Path manager, lines 55–124](../../crates/irongraph-cedar/src/path_manager.rs) constructs a URL locally. It correctly leaves a completed ticket awaiting CDC. Deleting A→T closed both test records, including the unrelated proposal. Any matching new `UNREACHABLE` closes all open records for that principal. There is no required previous state, proposed-edge match, revision ordering or separate attribution of out-of-band resolution. The server can record `OPENED_PR` even when the manager left the state `Open`.

There is a specification conflict here. A minimum **removal** cut measures how many edges must be removed to disconnect the specified sources. Fewer independent routes can be progress. A blanket ban on any decrease conflicts with §1.7. Separate preventive review from remediation. Require a complete proposed cut, verify disconnection for every intended subject against the same fresh revision, and check for newly exposed identities or boundary crossings. Rank complete alternative cuts, since individual edges in one multi-edge cut may all be necessary. Confirm closure on later authoritative observation, link the change when known, and reopen on recurrence.

## 4. Telemetry, traversal, preconditions and exposure

### P0 · Establish consistent identities and trusted lineage

[Normalization, lines 91–181 and 184–341](../../crates/irongraph-telemetry/src/normalizer.rs) provides useful class filtering, AWF separation, lag accounting, local dead letters and AI-profile presence checks. It expects generic fields such as `action` and `actor_id`. Missing class defaults to 6003, invalid time falls back to receipt, and the raw hash covers reserialized JSON. The code does not load a complete OCSF schema or implement the documented per-vendor collection and parsing matrix. Request parse failures before normalization return HTTP 400 outside the DLQ. Successful raw events pass validation twice, incrementing counters twice, while rejected ones count once. For nine valid events and one rejection, that yields a DLQ fraction of 1/19 instead of 1/10.

[Resolution, lines 84–230](../../crates/irongraph-telemetry/src/entity_resolution.rs) applies a key-name allowlist and preserves shared-account distinctions in its return type. It does not verify the origin or cryptographic binding of those attributes. The account ID on the raw envelope is lost. Two distinct accounts in the replay produced the same `okta:admin` fallback. A previously unseen target falls back to the bare native ID while the corresponding actor uses a provider prefix. Repairs update selected mappings, and the server discards returned ambiguity links. No repair rewrites historical graph endpoints or publishes an atomic identity revision.

Carry tenant, provider, account and issuer scope through both actor and target resolution. Use one canonical namespace for telemetry and graph writes. Resolve ambiguity through explicit graph links and durable repair events. Preserve the original bytes or a trusted source digest when claiming raw evidence integrity.

### Detector-specific assessment

| Detector | Working behavior | Remaining issues and required test |
|---|---|---|
| D1 creation | Detects new reachable states, shorter distances and newly selected cut starts on edge upsert. Phase 1 restricts scope. | Include node, delete, sweep and recovery transitions, with causal provenance and a revision. Replaying a revision must produce the same acknowledged finding once. |
| [D2 traversal](../../crates/irongraph-detectors/src/d2_path_traversal.rs), lines 71–166, 192–347 | Typed events can extend 7-day chains and compare sessions, ancestry, device, ticket and object continuity. | Raw normalization sets typed lineage to default. Two matching-session shared-hub steps yielded two length-one chains. Conversely a missing target matches all qualifying outgoing edges. The next edge's class decides continuity even when the previous step crossed a hub. A single seed can alert. Expiry is relative to the last event, pruning is demand-driven, the cap evicts FIFO, and the server discards the D4 fanout warning. Test matched, unmatched, mixed-class, late, duplicate and missing-target sequences through raw ingress. |
| [D3 preconditions](../../crates/irongraph-detectors/src/d3_precondition.rs), lines 40–110 | Has phase-specific hop, cut, NHI and anomaly rules. | Checks the initiating actor. An operator resetting a reachable user's MFA produced no D3. A self-reset did. The active-chain input is only whether the current event fired D2. Use event-specific affected subjects and actual chain state. Test delegated resets and cross-provider naming. |
| D4 integrity | Explicit graph freshness updates can force stale status and TA routing. Canary and reconciliation checks exist as library functions. | Run and deliver checks continuously. Assert fault onset and recovery at graph, situation, routing, TCB and closure boundaries. See §3. |
| [D5 exposure](../../crates/irongraph-detectors/src/d5_exposure.rs), lines 13–63 | On request, counts known reachability by primary kind, cut IDs and expired acceptance timestamps. Updates the D3 and D1 phase. | Every non-Tier-0 node goes in the denominator, including non-principal resources, pending and stale nodes. An empty estate returns zero and qualifies for the widest scope. The default phase is expanded before any valid snapshot. Report principal inventory and unknown counts, freeze promotion without coverage, and compare signed successive snapshots. |

[CEP, lines 58–181](../../crates/irongraph-detectors/src/cep.rs) merges by actor and shared resource, deduplicates event IDs locally and preserves the longest chain. It returns a new copy per finding. A negative time gap also passes the 15-minute comparison. Active windows never age out globally, a continuous burst can grow indefinitely and a merge retains the original phase. D2 uses event time while D1/D3 can use processing time. Establish a watermark, bounded lateness, explicit updates, durable deduplication and expiry. Situation IDs have only eight random hex digits per day. At 100,000 uniformly generated IDs in a day the approximate chance of at least one collision is 69% using the birthday approximation. Use a full unique ID and enforce uniqueness in storage.

## 5. Reasoning SOC and response readiness

### P0 · Establish the policy and execution boundary before enabling autonomy

**Policy source and verification.** [pdp.rs, lines 80–125 and 127–270](../../crates/irongraph-cedar/src/pdp.rs) checks six substrings in the Cedar text and hashes it. Authorization then runs hand-written Rust conditions. No Cedar parser, policy evaluator, entity hierarchy or SMT solver appears in the executed path. [verifier.rs, lines 20–278](../../crates/irongraph-cedar/src/verifier.rs) enumerates selected cases against those conditions. For example, its base context labels the same verdict benign and true positive. The velocity test covers five actions at four counter combinations. These are useful regression tests. A change to a threshold in the policy file alone would change the recorded hash without changing the evaluated threshold. Execute the reviewed policy artifact, validate its schema, and prove that policy changes alter decisions in differential tests. Make the coverage and assumptions of any formal proof explicit.

**Trusted inputs and safety.** [api.rs, lines 49–80, 100–120, 267–341](../../crates/irongraph-server/src/api.rs) accepts full situations, attestations, playbook facts, feedback and rollout settings. The shipped router has no visible authentication, role enforcement or tenant boundary. Shadow mode defaults on, but changing rollout is independent of TRE, elapsed shadow time or evaluation evidence. External enforcement, if any, needs to be demonstrated.

[The context builder, lines 138–257](../../crates/irongraph-cedar/src/tcb.rs) rereads the graph and ignores the model's authorization answer, which is valuable. It treats ticket and PR presence plus a graph enum as authority. Quorum and playbook claims lack independent signature verification, and the action on the attestation is not checked. The first causing edge governs provenance even in merged cases. The revert target is an edge ID checked using a node-membership function. The general auto-close check never consumes the router's `auto_close_permitted` veto. Containment and reversion have no universal stale-evidence condition in the supplied policy. Specify which actions remain safe on degraded inputs and enforce all vetoes at the final decision.

**Budgets and delivery.** Counters are local. The server takes one count snapshot for a whole proposed ladder, checks it and later records executions separately. Several proposals or parallel workers can consume the same remaining allowance. Use an atomic reservation scoped to tenant, exact action, target and decision revision, with idempotency and expiry.

[The action loop, lines 332–420](../../crates/irongraph-server/src/pipeline.rs) updates vectors, counters and local remediation records. It does not dispatch remote operations. Both human-escalation codes in the verdict schema lack mappings in `SoarAction::from_ladder_proposal`. This explains the empty decision list for the observed offline fallback. [Connectors, lines 20–138](../../crates/irongraph-server/src/connectors.rs) format JSON. The CAEP formatter uses a situation-local alias as the subject and can format a record without evidence of a successful revocation. Keep previews separate from delivery. Store proposed, authorized, dispatched, acknowledged, independently verified and failed states with timestamps and stable IDs.

**Audit.** [worm_ledger.rs, lines 18–80](../../crates/irongraph-server/src/worm_ledger.rs) hashes the previous entry and serialized record and can verify the in-memory chain. There is no persistent retention lock, independently anchored head, full alias table, durable tool transcript or restart recovery. The ledger stores the common TCB context even when action-specific membership is recalculated on a clone. Persist the exact evaluated context per decision, graph revision, policy, evidence map and receiver receipts. Apply access control, redaction and retention to sensitive narratives.

### P1 · Model integration has useful checks and unverified guarantees

* [Enrichment, lines 202–297](../../crates/irongraph-enricher/src/enricher.rs) extracts deterministic features from marked untrusted values. The mock tests one known phrase. Field names, activity names, types, owner and ticket metadata remain strings, and [the summarizer, lines 79–108](../../crates/irongraph-enricher/src/summarizer.rs) forces a taint flag without locally validating its full schema or testing for echoed content. Restrict all prompt fields to typed or trusted values, also in tool results. Test redaction with inert markers at every boundary.
* [Routing, lines 31–107](../../crates/irongraph-enricher/src/routing.rs) gives TA priority, but enrichment defines every known reachable non-Tier-0 principal as a clean-source violation. This sends even long paths to T1, limiting the intended T2 tier. Beyond-horizon paths can receive no explanation and a default age of 9,999 hours. Use an explicit unknown age and define what constitutes a clean-source violation.
* [OODA, lines 106–228 and 245–284](../../crates/irongraph-sglang/src/ooda.rs) requests constrained decoding only on a final budget turn. It accepts an earlier deserializable verdict. [Verdict checks, lines 112–194](../../crates/irongraph-contracts/src/verdict.rs) validate a reserialized Rust value, so unknown properties may already have disappeared. UID equality and bounds checks for evidence and rankings are useful. They do not establish relevance, unique hypotheses or complete cuts. Validate original output first and enforce a separate finalization step if guaranteed grammar use is required.
* [MCP, lines 75–120 and 306–431](../../crates/irongraph-mcp/src/server.rs) dispatches nine named in-process functions. It counts successful invocations, uses a generic alias resolver and does not validate all arguments against advertised schemas. Enrichment exhaustion, such as more than 32 cut candidates or 19 D4 references, can return HTTP 500 before fallback. Count attempts, bound response sizes and route incomplete evidence to a durable analyst queue.
* No model-latency, cache-hit, model-quality or injection-resistance estimates can be inferred from the scripted replies. [The integration fixture, lines 97–254](../../crates/irongraph-server/tests/end_to_end.rs) supplies its own token counts and records schema presence in a string. It does not require that the final response used grammar-constrained decoding.

### P0 for autonomous decisions · Calibration is unvalidated

[bayesian.rs, lines 76–215, 229–285 and 301–354](../../crates/irongraph-calibrator/src/bayesian.rs) initializes each trigger with 42 positive and 280 negative counts, fixed coefficients, additive hand weights and an assumed variance. This can clear action thresholds before local adjudication, as the integration test expects. There is no fitted GBDT artifact or empirical proof of posterior interval coverage. Refit uses verdict correctness as the target. Thus the 100/500 threshold counts correct and incorrect judgments, which differ from 100 true positives and 500 negatives.

**Measured.** [PAVA, lines 14–88](../../crates/irongraph-calibrator/src/isotonic.rs) predicted 0.001 or 0.500 for the same two equal scores with opposite labels simply by reversing row order. Equal scores need pooling before fitting. ECE is computed on fitting samples. A rolling independent holdout is missing. [Feedback, lines 67–115](../../crates/irongraph-server/src/feedback.rs) rejects identical analyst strings but relies on supplied correctness and random-audit flags. Derive labels from authenticated independent adjudications joined to immutable decisions. Define the estimand per action, validate ties and permutation invariance, measure coverage out of time and disable autonomous thresholds until the evidence exists.

## 6. WORLDSIM, data quality and release checks

### Measured contract and evaluation results

I parsed each committed JSONL dataset, compared split membership, validated raw reference outputs with the workspace JSON Schema validator and deserialized verdict inputs with the actual Rust `EnrichedSituationPayload` type. The two releases below have different provenance.

| Dataset | Rows | Invalid output under the supplied schema | Verdict inputs rejected by Rust |
|---|---:|---:|---:|
| Committed train + validation | 278 + 37 | 0 | 315 |
| Committed counterfactual + ingestion evaluations | 49 + 4 | 0 | 53 |
| Committed summarizer | 36 | 0 | N/A |
| Fresh dry-run train + validation + test | 88 + 17 + 13 | 0 | 118 |
| Fresh dry-run summarizer | 48 | 0 | N/A |

All 368 committed and 118 newly generated verdict inputs in the table used `PHASE_2_EXPANDED`. [Rust's enum](../../crates/irongraph-contracts/src/situation.rs) expects `PHASE2_EXPANDED`. Changing just that value in an in-memory diagnostic copy made every input deserialize. This is a reproducible training/serving contract mismatch. It does not imply the HTTP triage endpoint rejects all cases, since that endpoint takes a raw situation and builds its own payload. Passing JSON Schema checks establishes output shape only. Separate checks on the 278 committed and 102 newly generated RLVR environment inputs found the same phase mismatch. These records overlap the SFT data and have no separate reference output for schema validation.

**Committed release.** All 278 RLVR inputs matched SFT training inputs. Of 49 counterfactual evaluation rows, 17 are marked train and share four families with the RLVR set. I found zero exact training payload duplicates in that suite. The remaining 32 rows carry test labels. The entire suite has only four critical true-positive reference labels. All four ingestion-audit rows have indeterminate labels. The [committed report](../../causal_data/release_v2.1/gate_report.json) claims success but omits individual G3, G4 and G9 results. These are reference labels, with no evidence of predictions from an evaluated checkpoint.

**Fresh dry run.** The [launcher](../../causal_factory/run_enterprise_factory.sh) addresses `part2_factory` throughout. Both README variants fail in the current tree. Its default expansion also converts the documented empty live-mode setting back to dry run. I copied the factory to its expected name in a temporary directory with the same contracts. The sample produced two Tier 1 anchors and two holdouts, 12 Tier 2 records, 70 Tier 3 records from 12 families, 48 Tier 4 records and 32 Tier 5 records. No Tier 3 visibility arms survived. The generator reported 12 unverified drops. Of 32 Tier 5 rows, **24 had failed internal verification**. All 24 were packaged, including 20 of 88 training examples, two of 17 validation and two of 13 test examples. The overall quality flag was true. Gate 0 also returned `ExactMatch` for the resulting dry-run manifest.

### Why the gates overstate readiness

| Source | Evidence and consequence |
|---|---|
| [Tier 1, lines 63–144](../../causal_factory/scripts/00_onboard_enterprise_tier1.py) | The reference date is fixed. Profile fitting and base rates use all records before the temporal split. The incident label and motif drive a new simulated trace. This cannot establish calibration on a real point-in-time holdout. |
| [Tier 2, lines 45–79](../../causal_factory/scripts/02_generate_tier2_purple_team.py) | The simulator generates the golden logs. Agreement and zero unknown fields are literals. There is no comparison against a separate capture here. |
| [Renderer, lines 259–347, 421–435, 454–480 and 587–660](../../causal_factory/worldsim/renderer_pipeline.py) | Python reimplements the observed graph, detector triggers, routing and tool results. It labels the first two observed path edges as cut members. D3 is a default when no other trigger applies. Several faults simply add D4 IDs. Duplicate, clock skew and cache horizon lack corresponding fault branches here. The Rust runtime is never replayed for parity. |
| [Verifiers, lines 212–307](../../causal_factory/worldsim/oracle_verifiers.py) | V1 checks keys and version. V6 combines V5 with label agreement. V8 tests a narrow auto-close condition. V12 defaults to a caller boolean. Tier 4 checks a constructed target. No checkpoint response is required. |
| [Gates, lines 353–415](../../causal_factory/worldsim/oracle_verifiers.py) | G2 uses a sampled normal reference and always passes, even with a reported p-value of 0.0053 here. G3 AUC 0.54, G4 agreement 97.5% and G9 success are constants. G5 tests ID-hash parity with a 0.65 threshold, versus 0.55 in the simulator spec. G6 hashes exact strings, G7 tests only family IDs, G8 uses two regex patterns. The combined flag considers only G1, G6, G7 and G8. |
| [Tier 5, lines 55–108](../../causal_factory/scripts/05_generate_tier5_ingestion_faults.py) and [packaging, lines 92–135, 166–183](../../causal_factory/scripts/06_run_qa_gates_and_package.py) | Failed trajectories can be retained. The release hash covers counts and gates, without dataset content or a signing key. RLVR packaging includes all splits, though the live trainer subsequently filters train. |
| [Trainer, lines 48–114, 206–305 and 308–360](../../causal_factory/scripts/07_finetune_tinker.py) | Earlier tool turns are placed in the masked prompt. The live rollout samples a completion without running the nine-tool environment. The quick score omits or fixes several verifiers. Summarizer examples are counted without a separate training step. A dry run can export production-like manifest names. |

### Gate 0 and equivalence

[Manifest comparison, lines 100–225](../../crates/irongraph-contracts/src/manifest.rs) rejects major differences and returns a rerun decision for minor differences. It ignores patch numbers, model identity, calibrator content and actual contract bytes. Changed implementation strings require a nonempty report path. The referenced signed file is absent here. The CLI prints non-error decisions with successful exit status, and `serve` does not call compatibility admission.

[Equivalence, lines 25–70 and 83–177](../../crates/irongraph-server/src/equivalence.rs) constructs two copies of the same seeded generator. Each world contains three to seven principals, one sink and one chain of one to four edges of one kind. The signature covers seed, TRE, counts, cut cardinality and D1 count. One parity rate is reused for payloads, reachability and detectors. The suite never compares distinct binaries, normalized payloads, per-node deltas, D2–D5, MCP or policy decisions. A run with zero worlds also passes by construction.

Bind the deployment to signed artifact and contract content hashes. Compare independently built reference and candidate implementations on identical chronological input streams. Require separate results for full normalized events, reachability transitions, evidence, detectors, final decisions and receiver outcomes. Include negative controls that must be caught, such as an altered phase spelling, omitted delta, shifted source timestamp or changed policy threshold.

## 7. Deployment and performance

* [Dockerfile](../../deploy/Dockerfile) omits `Cargo.lock` and builds without `--locked`. [Compose](../../deploy/docker-compose.yml) starts supporting services and exposes ports, but service dependencies do not wire those systems into the server. [Vector](../../deploy/vector/ocsf-normalizer.toml) adds metadata and routes by limited field predicates. The identity lane can match independently of normalized validity. The supplied [Cypher explanation](../../deploy/cypher/schema_and_queries.cypher) is commented out.
* [Kubernetes](../../deploy/k8s/irongraph-t0-isolation.yaml) specifies three server replicas with independent state. The file lacks the named inference Services, mounted launch scripts, summarizer model volume and server certificate mounts for its configured paths. Tolerations alone do not select dedicated nodes. The verdict launcher enables TLS conditionally and the summarizer uses HTTP. [Envoy](../../deploy/envoy/mcp-pep.yaml) routes to a tool prefix absent from Axum. The actual MCP calls are in process. These are static deployment findings. No images were pulled or cluster created.
* [Health](../../crates/irongraph-server/src/api.rs) reports `ok` from local graph and manifest values. It does not establish model identity, collector coverage, graph catch-up, worker liveness or queue delivery. Split liveness from readiness and surface lag and unavailable dependencies explicitly.
* [Engine, lines 354–570](../../crates/irongraph-graph/src/engine.rs) runs a multi-source BFS, scans all nodes and edges, computes a global flow and runs [centrality](../../crates/irongraph-graph/src/mincut.rs) from every non-sink under the graph write lock. Centrality alone can cost O(V × (V + E)) per update. The speculative path deep-clones twice and recomputes per mutation. A local release timing on one 513-node directed chain measured **67.032 ms median** across 11 version increments of the final edge with unchanged connectivity. This is an illustrative single-process timing. It cannot establish sustained ingress capacity or production latency.
* [Pipeline, lines 274–302](../../crates/irongraph-server/src/pipeline.rs) holds graph reads through summarization and graph and event-store reads across network inference. A slow verdict thus delays graph writes and event ingestion. Up to six turns can each consume a 4.8-second timeout before counting enrichment. The specification's end-to-end limit is much shorter. Clone bounded evidence or pin a revision without holding writer-blocking guards, impose one deadline, and revalidate state before action.
* Events, mutation history, posture history, ledger, repairs and several detector collections grow without a durable retention policy. A timeline scans stored events. Use bounded indexed windows, archived history, retry limits, lag-aware backpressure and replay checkpoints. Move expensive analytics off the write path while publishing their exact revision and age.

## 8. Release plan and acceptance criteria

**First milestone — one observable flow with an independent expected result.** Start with a synthetic directory change where the initiator differs from the affected principal. Normalize it, construct its graph mutation, persist the graph revision and its outgoing events together, and consume them automatically. Deliver one deduplicated situation to a test analyst queue even if inference is unavailable. Revoke the grant, observe removal, and close only after fresh reachability and change attribution agree. Restart between each stage and repeat with duplicate and reordered input. Use this case to gate all later work.

| Priority | Engineering outcome | Evidence required to advance |
|---|---|---|
| P0 · Graph and identity | Correct subject, tenant, version, index integrity, long-path and stale-state handling | Differential event replay after each mutation, multiple sinks, cycles, parallel edges, late type changes, source silence and recovery. Zero false unreachable results or lost required transitions in the suite. |
| P0 · Continuous alerts | Durable event delivery, scheduled sweeps, D4/D5 workers, triage and human fallback | Acknowledged findings survive process termination and replica handoff. No manual intervening API call. A replay causes no duplicate effect. |
| P0 · Path closure | Separate preventative and corrective gate semantics, verify complete cuts and postconditions | Valid partial-estate remediation passes. No-op, missing-edge, incomplete-cut and stale proposals cannot be marked verified. Ticket completion alone never closes. |
| P0 · Authorization | Authenticated roles, verified evidence, policy execution, atomic budgets and durable audit | Changed policy changes evaluated behavior. Concurrent decisions respect shared limits. Every shadow decision has zero remote effects. Every later execution requires an independently confirmed receipt. |
| P1 · Evaluation | Shared data contracts, disjoint held-out families, implemented gates and calibration | Cross-language round trips pass. Failed trajectories are excluded. Invalid artifacts stop promotion. Actual checkpoint predictions and independent labels are retained for scoring. |
| P1 · Deployment | Locked images, working services, workload identity, durable backends and observability | Rehearse dependency loss, backlog catch-up, rolling restart and failover at representative estate size. Record latency percentiles, completeness and memory growth. |

### Scorecard for an eventual shadow pilot

The supplied spec calls for 250,000 normalized events/s, P99 normalization under 250 ms, P95 graph commit under 45 s, horizon update under 30 s, D1/D3 under 60 s post-commit, D2 P99 under 5 s and D4 P99 under 10 minutes. Measure event receipt, durable commit, detector output, triage completion and human or receiver acknowledgement separately. Count missing outputs as failures. Track daily known and unknown exposure by principal class alongside total inventory, time to verified closure, recurrence and hub false joins.

No measured production precision, recall, critical miss bound, calibration error or latency SLO is established by this repository. Require the spec's 30-day shadow observation, unbiased dual-reviewed samples, at least 99.5% auto-close precision, ECE below 0.04, and zero misses across at least 3,000 representative critical cases before considering the requested autonomy. With 3,000 independent trials and zero misses the exact one-sided 95% upper bound is `1 − 0.05^(1/3000) ≈ 0.0998%`. Repeated arms of one family cannot simply be counted as independent incidents.

Resolve design ambiguities in one tracked contract before promotion. The full spec and Part I differ on the 15% boundary, hub continuity conditions, accepted aliases and the decidable indeterminate cap (6% versus 5%). They also need a common rule for stale alternative paths, eligible TRE principals, what qualifies as a clean-source violation and whether a lower cut signals improvement. Keep the README explicit about implemented, simulated, externally required and measured behavior.

## 9. Reproduction

Run from the workspace root on Linux with the locked crates available locally. The helpers are independent of the workspace test suite. [replay.py](replay.py) starts disposable loopback-only shadow servers with inference deliberately unavailable. [check.sh](check.sh) links [check.rs](check.rs) against the clean release libraries. The graph oracle uses assertions. Other diagnostics print observations for comparison and do not fail the process for each known defect. [data.py](data.py) measures cohort overlap and optional dry-run packaging.

```bash
export CARGO_TARGET_DIR="$(mktemp -d)/target"
cargo build --locked --offline --release --workspace
cargo test --locked --offline --release --workspace
server="$CARGO_TARGET_DIR/release/irongraph-server"
"$server" gate0-check --training-manifest causal_data/release_v2.1/training_manifest.yaml \
    --production-manifest contracts/manifest.yaml
"$server" verify-cedar
"$server" equivalence-ci --worlds 5000
python3 docs/review/replay.py
REVIEW_TIMING=1 bash docs/review/check.sh
python3 docs/review/data.py
docker compose -f deploy/docker-compose.yml config --quiet
cargo fmt --all -- --check
cargo clippy --release --workspace --all-targets --offline --locked -- -D warnings
```

The factory diagnostic below uses only the supplied sample in a disposable copy. I used Python 3.10.12 and NumPy 2.2.6. After an initial run with system PyYAML 5.4.1, I repeated the run with a temporary copy of cached PyYAML 6.0.3 to meet the declared minimum. Both produced the same gate report hash and failure counts.

```bash
scratch="$(mktemp -d)"
cp -r contracts "$scratch/"
cp -r causal_factory "$scratch/part2_factory"
TINKER_MODE=--dry-run bash "$scratch/part2_factory/run_enterprise_factory.sh"
run="$scratch/part2_factory/out/enterprise_run"
python3 docs/review/data.py "$run"
bash docs/review/check.sh "$run"/packaged/{sft_*,rlvr_*,summarizer*}.jsonl
"$server" gate0-check --training-manifest "$run/tinker_model/training_manifest.yaml" \
    --production-manifest contracts/manifest.yaml
```
