# Hybrid identity pilot

This guide covers the local investigation and policy simulation path for [the v3.2 design](../irongraph_hybrid.md). It uses native IronGraph evidence. It has no Clutch integration or runtime dependency. The pilot writes a tenant-local journal and analyst cases. See [production deployment](production.md) and [hybrid operations](operations.md) for the authenticated service, approved change workflow, receiver integration and current release boundaries.

## Run the reference trace

Run from the repository root with the locked Rust dependencies installed. The CLI smoke check also uses Bash and Python 3. The existing workspace integration tests need permission to bind a loopback mock server.

```bash
cargo build --locked -p irongraph-server
cargo test --locked --workspace
cargo test --locked --manifest-path gatehouse/Cargo.toml
bash tests/hybrid_cli.sh
```

To inspect each result, use an empty private directory. Everything under [tests/fixtures/hybrid](../tests/fixtures/hybrid) is synthetic. The signing seed is public in test code. Never use this trust file with customer evidence. The exercise uses historical Unix seconds and its own replay clock.

```bash
umask 077
work=$(mktemp -d)
bin=target/debug/irongraph-server
fixtures=tests/fixtures/hybrid
hybrid=("$bin" hybrid --db "$work/pilot.sqlite" --trust "$fixtures/trust.json")

"$bin" verify-hybrid
"$bin" prepare-evidence --trust "$fixtures/trust.json" "$fixtures/metadata.json"
"${hybrid[@]}" import "$fixtures/pages.json" --replay
"${hybrid[@]}" explain --at 1700000002 --revision 3 --context task1 --entry P
"${hybrid[@]}" compare 3 4 --baseline-at 1700000002 --at 1700000003 --context task1 --entry P
"${hybrid[@]}" tool lineage.get_secret_blast_radius K1 --at 1700000002 --revision 3 --context task1
"${hybrid[@]}" shadow RevokePubliclyExposedCredential K1 "$fixtures/shadow.json" --at 1700000002 --revision 3 --context task1
"${hybrid[@]}" outbox
```

| Observation | Expected interpretation |
|---|---|
| Revision 1 | A created K1 and H sponsors it. P can read the CI object. W has the vault route. Two copies establish duplication. |
| Revision 2 | W is an approved consumer and has recorded usage. |
| Revision 3 | K1 was used by R outside W's declaration. The scoped tool call carries a taint signal. Three of five eligible principals reach T. P has a four-edge witness of cost two and separate read impact on D. |
| Simulated cut at revision 3 | Removing the authentication binding costs one and reduces modeled TRE by 4,000 basis points. This would also disrupt W. Review dependencies before choosing a remedy. |
| Revisions 3 to 4 | The actual signed withdrawal removes just the CI placement. P loses the route. Repeating the comparison for W leaves `observed_disconnect` false. |
| Revision 5 | The old authentication binding is withdrawn. U → R → Tool → S → T survives. TRE-A remains 1/1. Migration, session expiry and reissuance require separate evidence. |

The shadow example uses a hypothetical public-exposure test vector. K1's path to T protects it even with favorable inputs. The example makes no claim that K1 appeared in public. Only use `--replay` with an isolated exercise database. Without it, the importer's clock governs freshness and the archived fixture will be stale.

## Evidence and storage

- [The registry](../crates/irongraph-esr/src/lib.rs) compiles the [55 mappings](../contracts/tier1/esr_semantic.v3.yaml), validates legacy coverage and computes a digest over the v3 contract, v2 ESR and Tier-0 registry. The v3 inventory carries explicit Tier-0 flags. Include all relevant protected assets in each approved inventory.
- [The local adapter](../crates/irongraph-lineage/src/discovery.rs) consumes normalized issuer, placement, creation, sponsorship, consumer and use records. Authenticate the exports before preparing a page. Exact issuer, account, public credential reference and version select a single issuance. Provider request and session must also match a time-valid caller receipt. An unresolved join fails preparation. Never populate an identifier with credential material, prompts, source contents or a raw token. Input validation cannot recognize every secret disguised as an ID.
- `prepare-evidence` emits an unsigned page and hex-encoded signing bytes for a trusted collector. Sign the decoded bytes with that producer's Ed25519 key. The wire message is compact JSON for the tuple `("irongraph.page.v1", Page)` using the typed Rust field order and explicit defaults. Use [Page::signing_bytes](../crates/irongraph-lineage/src/lib.rs) for interoperability. Submit a JSON array of `{"page": ..., "signature": "<hex>"}` envelopes. The CLI has no private-key option. Raw key equality is confined to a separate in-process HMAC helper.
- Trust is provisioned locally. Pin one tenant, inventory, scope per producer, authorized relation kinds, freshness limits and verification keys per journal. The file and database require host access controls. Each producer starts at sequence one and has one generation. Rotate trust or change mappings by validating the historical sources and rebuilding a separate journal. Preserve older journals for their original trust periods.
- [The journal](../crates/irongraph-server/src/hybrid.rs) commits one signed page and its cases atomically in SQLite WAL mode. An import array can partially commit. Correct errors and resend the array. Exact duplicates return the prior revision. A signed gap raises D4 until contiguous replay reaches the watermark. Signed conflicts require reconciliation and a new journal. Invalid signatures are rejected before admission. The journal rechecks signatures, row metadata and sequence continuity during replay. Host-level rollback protection and encryption at rest are deployment responsibilities.
- Each page is a delta with a replacement coverage checkpoint for its producer. Include every still-relevant subject/kind interval, reconciliation and pagination status, permission check and canary timestamp. Missing coverage limits negative claims. The adapter fixture deliberately lacks coverage. Its six records alone cannot prove unauthorized use. Coverage is bounded to registered producers, relations and inventory.
- Use `--revision` for the committed history boundary and `--at` for effective time. Intervals include their start and exclude their end. A later sequence replaces that producer's support from its effective time. Delete the old relation explicitly when changing endpoints, context or action. Use separate contiguous pages for successive changes to the same relation. Historical reads pin accepted evidence. Unpinned reads also include pending delivery faults. Investigate cases for rejected deliveries separately.

## Analysis and response boundaries

[Control projection](../crates/irongraph-graph/src/hybrid.rs) uses 0–1 path costs, reports an unbounded witness per sink, tracks uncertainty and reports data actions separately. Pass an observed context to include its conditional grants alongside unconditional facts. Omitting it can yield `CONTEXT_REQUIRED`. Never combine witnesses across contexts. Costed cut proposals use only priced relations with a registered remedy. Prices and effective-policy assertions come from trusted producers. Shared operational costs, outages, policy precedence and remote feasibility still need provider review.

[Detectors](../crates/irongraph-detectors/src/hybrid.rs) emit deterministic signals for coverage faults, unapproved use, agent posture, departure, placements, tool and data activity and lifecycle review. The import path adds newly observed control pairs and data impact after the initial page. Cases include the first supporting revision, context, applicable graph witnesses, data impact and [review recommendations](../crates/irongraph-server/src/governance.rs). Treat recurring signals as new episodes. Use `hybrid … ack CASE_ID RECEIPT` only after delivery. Duplicate matching receipts are idempotent. Receipt acknowledgment removes the case from pending export. It never changes the graph.

`compare` uses the same evaluation time for both revisions unless `--baseline-at` is supplied. New pairs, data access or incomplete coverage block the comparison. Observed disconnect additionally requires a previously confirmed path, subsequent signed withdrawal evidence on each recorded witness and no remaining possible route in that context. Provider closure stays false. Existing sessions, queued work and replacement workload health need independent verification.

[The four investigation tools](../crates/irongraph-mcp/src/hybrid.rs) return positional aliases in a pinned session with an eight-call limit. Use `lineage.get_secret_blast_radius`, `lineage.get_sponsor_chain`, `agent.get_runtime_profile` and `lineage.get_collector_coverage`. The local operator passes a real subject to initialize N01. Operator explanations and case exports contain sensitive identifiers. The nine-tool v2 inference contract remains separate.

[The official Cedar evaluator](../crates/irongraph-cedar/src/hybrid.rs) validates the [schema](../contracts/tier1/irongraph.v4.1.cedarschema) and [policy bundle](../contracts/policies/track_a_v4.1.cedar) strictly. The offline shadow command takes a **test vector** and conservatively protects uncertain and reachable targets. An allow is a simulation. This command cannot authenticate model outputs, reserve distributed budgets or authorize an effect. Invalid contexts fail the command.

[Gatehouse](../gatehouse/src/lib.rs) is a separate Rust package. Its library checks an independent graph attestation, task proof and actual invocation at a cooperating receiver. The exact entitlement includes downstream identity and operation. The resource signs its result independently. The embedding service must supply trusted time, policy, authenticated sender identity, current graph revision, verified manifest and the exact validated argument bytes it will execute. The maximum task lifetime is 180 seconds, or 60 seconds with approval. Protected tools need two distinct authorized keys. The receiver consumes a nonce before returning success. All replicas must use the same transactional ledger. Preserve it across restarts. Provide downstream idempotency for crashes after consumption. Instance, class and fleet suspensions are local administrative controls. The tests exercise two handles on one database. No network-wide revocation guarantee follows.

## Changes to the v2 bridge

The HTTP path continues to use ESR 2.1, the legacy policy evaluator and existing inference contract. A mapped mutating event now requires source, account, native target and a reconciled grant in `unmapped.permission_change`. For a repository collaborator update the inner object can be

```json
{"subject_native_id":"user","grant_id":"membership","revision":42,"effective":["CAN_MODIFY_WORKFLOW"]}
```

The complete effective set covers candidate rights for that activity. A removal carries an empty set and a newer revision. Use the same stable account, grant, subject and target. Keep the administrator in the original actor field. Missing reconciliation, conflicting anchors, unknown kinds and unauthorized producers can latch graph integrity faults, degrade readiness and require an authoritative rebuild. Review legacy adapters before rollout. The binary applies tenant access controls to the router. Terminate TLS at a trusted ingress and use a separate state directory per tenant.

## Remaining rollout gates

This implements a bounded pilot across the four additions and a resource-side Pillar 4 verifier. It replays history and recomputes projections locally. Profile and checkpoint before expanding volume. It does not run continuous cloud, SaaS or endpoint discovery, or learn new inventory from unsigned data. The HTTPS transport uses signed metadata feeds and a generic case receiver. Live provider policy compilation, native SIEM adapters, autonomous changes, managed issuer services, federation issuance, distributed revocation and model migration remain open. The [migration gates and negative controls](../irongraph_hybrid.md#92-migration-plan) remain the production acceptance criteria. In particular, verify independent provider read-back, alternate routes, overlapping credentials, workload continuity, key rotation and receiver coverage before promoting any action.
