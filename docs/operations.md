# Hybrid operations and acceptance evidence

IronGraph has a runnable single-tenant investigation service, a change verifier and a cooperating resource verifier. All three operate on native IronGraph contracts. The journal can issue a signed graph attestation through a trusted library caller or the privileged `hybrid attest` command. See the [deployment runbook](production.md) for the signed installer and receiver executable. HTTP clients cannot request signatures, execute changes or enable autonomy. The service runs in shadow mode.

## Reproduce the local checks

From the repository root, run `bash tests/verify_hybrid.sh` with cached Cargo dependencies, the Python factory environment and loopback access. It runs formatting, Clippy, both Rust test suites, the CLI trace, V13/V14 examples, strict Cedar validation, the v2 oracle and the factory's Gate 0 manifest comparison. The [reference trace](hybrid.md) also runs separately with `bash tests/hybrid_cli.sh`.

| Check on this working tree | Local result |
|---|---|
| Rust formatting and Clippy with warnings denied | Passed for the workspace and Gatehouse |
| Locked Rust suites | 28 workspace tests, including 17 hybrid integration tests, and one separate Gatehouse test passed |
| [HTTP process test](../tests/hybrid_http.py) | Authenticated loopback intake, role rejection, five signed pages, duplicate suppression, D4 and historical TRE-A passed |
| Registry, decision and citation checks | 55 mapped kinds, strict v4.1 Cedar validation, v2 policy checks and V13/V14 examples passed |
| Existing v2 equivalence oracle | 5,000 of 5,000 synthetic worlds matched |
| Enterprise factory dry run | Gate 0 returned `ExactMatch` for the v2 training and production manifests |
| Separate deployment syntax checks | Compose configuration and Kubernetes YAML parsed. No container or cluster was deployed. |

| Observation in the signed trace | Operational meaning |
|---|---|
| Revision 3 has three of five eligible principals reaching T. The simulated K1 cut reduces TRE by 4,000 basis points and TRE-A by zero. | A cheaper graph cut can disrupt W while leaving the agent path intact. |
| Removing the CI copy at revision 4 disconnects P. W retains the vault route. | Verify the exact placement, actor, provider and scheduled job before closing a change. |
| Retiring K1 at revision 5 leaves one principal out of five and one exposed origin out of one. | Inspect U → R → Tool → S → T. The downstream service S still supplies authority. |
| The K1 use and R's tool call have different request evidence. | Keep these leads separate. A request link requires a unique successful pair with the same signed task, request binding and runtime, ordered within 180 seconds. It cannot establish a resource effect. |

`graph.tre_a.origins` counts distinct untrusted origins with a verified ingress to an agent and onward reach. A single origin can expose several agents. `routes` gives supporting witnesses, not an exhaustive enumeration of simple paths. Inspect `reachable_unmediated`, `unknown_mediation` and `graph.standing` independently. The latter tracks static C0/C0b authentication bindings, session, ambient, renewable and downstream relationships. An unbounded or unclassified credential requires investigation. `graph.migration` compares legacy and hybrid control classifications over the same active evidence. Full parity with the separately running v2 engine remains untested.

## Configure access

Use one process, trust file, journal and receiver ledger per tenant. Keep CLI and database access restricted to trusted operators. Both HTTP binaries expect a trusted TLS terminator for traffic beyond loopback. The access file maps lowercase SHA-256 digests of independent, high-entropy bearer tokens to roles. Treat bearer files as secrets. Generate an isolated example for the synthetic tenant in Bash.

```bash
umask 077
work=$(mktemp -d)
python3 - "$work" <<'PY'
from pathlib import Path
import hashlib, json, secrets, sys
root = Path(sys.argv[1])
principals = {}
for role in ("ingest", "analyst", "admin"):
    token = secrets.token_urlsafe(32)
    (root / role).write_text(token)
    principals[hashlib.sha256(token.encode()).hexdigest()] = role
(root / "access.json").write_text(json.dumps({"tenant":"synthetic", "principals":principals}))
PY
ig=(target/debug/irongraph-server hybrid --trust tests/fixtures/hybrid/trust.json --db "$work/demo.sqlite")
"${ig[@]}" import tests/fixtures/hybrid/pages.json --replay
"${ig[@]}" listen --access "$work/access.json" --bind 127.0.0.1:8081 &
pid=$!
```

Use the same shell once the service has started. The query pins historical time. At wall time this fixture is stale, so the monitor should raise integrity cases.

```bash
curl -fsS -H "Authorization: Bearer $(cat "$work/analyst")" \
  -H 'Content-Type: application/json' http://127.0.0.1:8081/v3/explain \
  -d '{"at":1700000004,"revision":5,"context":"task1","entry":["U"]}'
kill "$pid"
```

The v2 binary accepts `serve --access PATH` or `IRONGRAPH_ACCESS_FILE`. Without this file it permits only loopback shadow mode and rejects administrative endpoints. Loopback remains writable by local processes. The authenticated service binds an empty state directory to the tenant in `tenant.id`. Migrate unbound legacy state in isolation after checking ownership. The Compose example expects an absolute access file path. The Kubernetes template expects Secret `irongraph-access` with key `access.json` and uses a TCP probe. Verify application readiness separately using authenticated `/ready`.

| Role | Hybrid service | v2 HTTP service |
|---|---|---|
| `ingest` | POST `/v3/pages` with one signed page | Telemetry and graph mutation |
| `analyst` | POST `/v3/explain` with optional at, revision, context and entry array. GET `/v3/cases` for pending cases | Health, readiness, detector audits, speculative review, policy verification, ledger, remediation reads and payload formatting |
| `admin` | Both sets of routes | All routes including triage, feedback, refit and rollout |

A supplied `X-IronGraph-Tenant` must match the configured tenant. The v3 page additionally authenticates its tenant, producer and scope by signature. A bearer alone cannot submit unverified evidence. Use a separate secret for each integration. Rotate inbound tokens by replacing the file and restarting the service.

## Receive and deliver evidence

Follow the [page signing contract](hybrid.md#evidence-and-storage). A producer must provide a complete replacement checkpoint with every delta, including heartbeats. Populate `expected` in [Trust](../crates/irongraph-lineage/src/lib.rs) independently of the registered `producers` map. Each expected producer names its scope, family, required relation-to-subject sets, verification start, review expiry and externally reviewed 32-byte conformance digest in hex. Family values are `cloud_iam`, `idp`, `hr`, `vault`, `cicd`, `scm`, `collaboration`, `saas`, `endpoint`, `ai_platform`, `self_hosted` and `helpdesk`. These are inventory categories. Provider adapters and independent review of conformance artifacts are still required.

A missing scope, unreviewed source, expired review, stream gap, contradictory support or missing checkpoint prevents a clean evaluation. A tombstone withdraws one producer's support. Check `graph.covered_through`, `freshness_deadline`, `graph.faults` and `coverage.inventory_current`. Fresh positives can remain useful when complete negative evidence is unavailable. The strict authorization path requires coverage through the current second. Delayed feeds can therefore sustain investigations while denying live issuance. The included fixture omits expected coverage and review keys intentionally. The reported checkpoint fraction is a point-in-time diagnostic. The longer-term declared-consumer coverage KPI requires independent reconciliation.

Pass `--integrations PATH` to `hybrid listen` to poll a native signed feed. A source-only configuration can look like this.

```json
{
  "sources": {
    "ci-east": {
      "url": "https://collector.example.invalid/signed-pages",
      "token_file": "/run/secrets/ci-east"
    }
  }
}
```

The [transport](../crates/irongraph-server/src/hybrid/service.rs) requests `GET ?after=SEQUENCE` every five seconds after the previous attempt. Return a JSON array of signed pages in sequence order. The cursor advances as each page commits. URLs require HTTPS without user info, query, fragment or redirects. The service caps responses at 8 MiB, times out after ten seconds and reads bearer files on each request. A separate 30-second monitor records D4 episodes even when feeds stop.

For delivery add `sink` with an `endpoint` object of the same shape and a `receipt_key` array of 32 public-key bytes. The service posts a redacted case summary with an idempotency key. Accept duplicates and return a signed `Delivery` with the exact case ID, SHA-256 of the serialized dispatch body and a stable remote ID. Use the [shared Rust wire types](../crates/irongraph-wire/src/lib.rs) for byte order, hashing and Ed25519 domain separation. The receipt audience is `irongraph` and lifetime at most 300 seconds. Failed deliveries retry after the queue pass and ten-second delay. A stale receipt cannot acknowledge a changed payload. `ack` is a privileged local manual override that does not validate a remote signature. Delivery never establishes remediation.

The journal keeps unredacted facts and prior case versions locally. Restrict backups and logs accordingly. Signature checks and SQLite transactions provide no external immutable archive. Operate a separate journal for replay and keep fixture public keys out of deployed trust files.

## Review a change

Set `trust.review` with at least two distinct `approvers`, one independent `provider` key, a different `workload` key, and positive `per_partition` and `global` limits. These keys use arrays of 32 bytes. Collector keys use hex. Limits apply to a rolling five-minute window within this SQLite journal. The partition is the selected supporting producer. Keep signing keys outside the journal.

1. Run `hybrid … preflight candidate.json --revision REV` on a normalized prospective `Page`. Supply the registered tenant, producer, scope, next sequence, event, current observation time, empty coverage and effective changes. Only verified additions and matched withdrawals are eligible. Use `--at` for a historical simulation. The CLI returns nonzero on invalid input, incomplete evidence, new exposure, additional standing authority or reduced weighted cuts for retained eligible entries. It never imports a candidate. Bind the result to the candidate digest and revision in the provisioning system and recheck immediately before deployment. This command does not parse Terraform plans or sign deployment permits.
2. For a reviewed removal, use `hybrid … plan ENTRY EDGE_ID --context TASK`. Take the relation ID from `explain.facts`. Inspect the remedial verb, expected losses, dependent jobs and simulation in every applicable context. Only single-edge removals with a confirmed disconnection qualify. A scoped change must use its own task.
3. Both approvers sign the same returned `Delta` for audience `irongraph`. Pass the original plan and both key/message pairs as [Approval](../crates/irongraph-server/src/hybrid/lifecycle.rs) to `hybrid … reserve approval.json`. The plan expires in 60 seconds or earlier if either approval expires. Coverage-only heartbeats can advance during review. The journal rechecks the original and current plans and rejects any intervening fact changes. Reservation consumes budget but issues no provider request.
4. The separate change controller must enforce approval expiry, resource version, deduplication and the approved effect. Record partial or uncertain outcomes for human reconciliation. Do not retry an uncertain effect blindly.
5. Import the signed provider observation through the normal collector. Run `hybrid … readback proof.json` with a provider-signed applied `Receipt` and later independently signed `SCHEDULED_RUN` receipts for every required job. The latest withdrawal from each original source must agree with the plan and precede the job checks. The verifier compares the resulting projection with the simulation across observed contexts and records a verified revision. Inspect `remaining_agent_routes` separately.
6. Use `hybrid … cutover proof.json` for [workload migration](../crates/irongraph-server/src/hybrid/cutover.rs). The provider and workload runner independently sign the same revision, inventory and mapping digests, old and replacement versions, workload, principal, task, scheduled request and control times. Supply separate attestations of old credential denial, session denial and unrestricted renewal denial after withdrawal and before the scheduled run. The verifier checks the corresponding scoped C2 binding with a finite lifetime up to 900 seconds, approved consumption, matching successful use, coverage and residual authority. New minting power, alternate credentials, sessions, tool identities, grants or ambient access affecting the workload or principal invalidate the proof. The resulting record applies to one workload at that revision. The signers remain responsible for observing and testing actual provider behavior.

See [executable test cases](../crates/irongraph-server/tests/hybrid.rs) for complete signed examples, including the failure cases. The sample keys are deliberately public test material.

## Enforce a downstream invocation

The [graph issuer](../crates/irongraph-server/src/hybrid/authority.rs) and [Gatehouse](../gatehouse/src/lib.rs) also support a [fixed status-read executable](../gatehouse/src/bin/ig-receiver.rs). Embed the verifier in the resource path. The host must derive the service identity, task context, argument bytes and sender from trusted runtime and transport state. An agent-supplied identity claim is insufficient.

1. Collect finite, verified, same-task proofs of invoker, class, tool manifest, downstream binding and resource operation. For `INVOKED_BY` use the digest of the serialized tuple `("irongraph.intent.v1", tenant, audience, authority)` with the computed protection flag. The tool and downstream bindings carry the manifest digest in hex.
2. `Journal::attest` requires a covered revision, a registered M2 or M3 runtime and complete standing-authority inventory. Protected routes require M3. The method refuses alternate authority and caps expiry at the earliest applicable fact, entity, coverage or review deadline. An explicit C2 authentication binding must match the sender and task. The journal reserves the nonce transactionally.
3. A separate issuer signs a task containing the authority digest. The sender signs the invocation. The receiver checks the exact subject, class, target, downstream and operation as one entitlement under the pinned tool manifest. Protected tasks require two distinct approvals. The ordinary maximum lifetime is 180 seconds and step-up tasks have a 60-second limit.
4. `Receiver::execute` consumes the nonce before calling the resource. Use the nonce for provider idempotency. A crash after consumption leaves an uncertain outcome requiring reconciliation. An independent resource key signs `Usage`. Send it to `Journal::usage` with the trusted resource verification key. A failure receipt remains a failure. A graph authorization alone proves no usage.
5. `Receiver::contain` verifies two administrator signatures before a local instance, class or fleet suspension. The embedding host must guard lower-level administrative methods. Replicas must share the transactional nonce and suspension state. Independent ledgers permit replay. Network-wide distribution, disconnected recovery, managed key rollover and measured kill latency need a deployment test.

## Decision assurance

[Case construction](../crates/irongraph-server/src/hybrid/decision.rs) uses the official v4.1 Cedar engine for D6A, public exposure and incident-level agent candidates. A missing effect scope, independent autonomy evidence, model calibration or action budget cannot be supplied by the event. These shadow cases deliberately deny execution. A policy error produces a blocked case. The offline vector command remains separate.

[WORLDSIM citation checks](../causal_factory/worldsim/oracle_verifiers.py) evaluate a trusted hybrid tool session. V13 checks positional citations and opaque vendor aliases. V14 requires a D6A verdict to cite the complete usage and declaration checkpoint for the same subject, revision and evaluation time. These checks have executable example cases. They have yet to qualify a trained v3 model.

`hybrid … cohort evaluation.json` checks two matching [signed adjudications](../crates/irongraph-server/src/hybrid/release.rs) for one action, collector combination, risk tier, mapping and threshold. It requires at least 30 days of stable shadow, no open critical misses, current evidence and at least 300 distinct above-threshold incident families. The one-sided exact 95% binomial upper error bound must be at most 1%. At 300 trials zero errors passes and one fails. The CLI exits nonzero for a failed assessment. Even a pass returns `autonomy_enabled=false`. Independently audit the sampling frame, missing decisions, threshold preregistration, repeated looks, signer independence and drift. Synthetic trials exercise the evaluator only.

## Delivery status

The [original review](hybrid-completion.md#c5-delivery-order-and-ownership) specifies the rollout order. The following distinctions apply to this build.

| Stage | Local deliverable | Remaining acceptance evidence or engineering |
|---|---|---|
| 0 · Intake | Tenant-bound access, release installer, systemd units, backup and recovery, authenticated probes and monitoring | Deployed identity ingress, transport and credential rotation, outage and restore exercises |
| 1 · Investigation | Scoped AWS IAM adapter, trusted agent exports, KMS fingerprint adapter, signed HTTPS feeds, request correlation and version-bound case receipts | Broader native collectors, scanning, live KMS, endpoint, vault, CI, HR, cloud and SIEM canaries |
| 2 · Graph | Contextual TRE, independent TRE-A, residual standing authority, semantic migration comparison | Complete event-stream parity, incremental equivalence under load, historical coverage and capacity measurements |
| 3 · Decisions | Signed release packaging, official shadow PDP, 11-action boundary matrix, approvals, budgets and receipt verification | External signing process, full differential and symbolic assurance, trained model gates, reversible provider executor and recovery |
| 4 · Lifecycle | Preflight, scoped withdrawal, AWS condition and trust drafts, seven-day audit replay and signed C2 cutover checks | Provider validation, live dry run, federation issuance, scheduling, certification, offboarding, enforced SCM and IaC gates |
| 5 · Agents | Exact graph and receiver proofs, protected status read, resource outcomes and signed suspension | Mandatory placement on actual tool paths, endpoint broker, bypass testing, distributed enforcement and receiver SLOs |
| 6 · Expansion | Cohort verification, signed measurement review and latency thresholds | Real 30-day adjudication, KPI history, independent assessment and controlled production rollout |

No stage earns a production exit from repository tests alone. The [KPI ledger](hybrid-completion.md#c6-kpi-acceptance-ledger) defines the external populations and observation windows still needed.
