# 05. Deploying Gatehouse v2 Inline PEP (`ig_gatehouse_pep`), Envoy MCP Gateway & `ig-receiver`

> **Component:** Standalone `ig_gatehouse_pep` HTTP Network Daemon · Envoy mTLS + Fail-Closed `ext_authz` Gateway (`deploy/envoy/mcp-pep.yaml`) · M1 HSM Egress Broker · Distributed Linearizable CAS `NonceLedger` · `ig-receiver` Resource Verifier.
>
> **Back to Index:** [deploy.md](../deploy.md)

---

## 1. Architecture: Envoy + `ig_gatehouse_pep` Inline Enforcement Plane

Gatehouse v2 operates as an **inline network enforcement gateway** inside `irongraph-t0` (never embedded inside untrusted agent pods):

```mermaid
flowchart LR
    Caller["K8s SPIRE Pod (C2)\nor MDM/TPM Host (C3)"] -->|"mTLS (SVID / Device Cert)\n+ Txn-Token + DPoP\n+ SignedProvenance"| Envoy["Envoy MCP PEP (:8443)\ndeploy/envoy/mcp-pep.yaml"]
    Envoy -->|"Fail-Closed HTTP ext_authz\n(max 64 KiB, failure_mode_allow=false)"| PEP["ig_gatehouse_pep (:9001)\nL1 + L2 + L3 + Lineage DLP +\n8-Invariant Frontier Cedar +\nCAS NonceLedger"]
    PEP <-->|"Read-Only POST /v3/gatehouse/delta\nAsync Ring / Sync POST /v3/usage"| CP["irongraph-server (:8081)\nLive Stage B Graph"]
    PEP -->|"Path D Only (/m1/egress)"| Legacy["Legacy Non-Federated SaaS APIs\n(Broker HSM Secret Injection)"]
```

---

## 2. Configuring `ig_gatehouse_pep` (`pep-config.json`)

The compiled binary `target/release/ig_gatehouse_pep` (built by `deploy/production/build.sh`) accepts `--config` (`IRONGRAPH_PEP_CONFIG`) and `--bind` (`IRONGRAPH_PEP_BIND`, default `127.0.0.1:9001`).

Create `/etc/irongraph/pep-config.json` (`chmod 0600`):

```json
{
  "replica_id": "pep-us-east-01",
  "tenant": "prod-acme",
  "trust_domain": "enterprise.internal",
  "issuer_pub_key": [/* 32-byte Ed25519 Central STS public key */],
  "orchestrator_pub_key": [/* 32-byte Ed25519 Layer 2 *-planner enclave public key */],
  "idp_pub_key": [/* 32-byte Ed25519 Enterprise IdP public key (ID-JAG Path B) */],
  "idp_issuer_uri": "https://idp.enterprise.internal",
  "resource_as_aud": "https://saas-proxy.enterprise.internal",
  "caep_authority_pub_key": [/* 32-byte Ed25519 OpenID SSF/CAEP authority key */],
  "enclave_pub_key": [/* 32-byte Ed25519 SGLang / Proxy Cognitive Telemetry key */],
  "graph_pub_key": [/* 32-byte Ed25519 offline Journal::attest public key */],
  "pinned_tools": {
    "github.create_pr": {
      "tool_name": "github.create_pr",
      "manifest_sha256": "<64-hex SHA-256 of pinned MCP tool manifest>",
      "coaz_cel_digest": "<64-hex SHA-256 of pinned COAZ-MCP _meta descriptor>",
      "allowed_scopes": ["repo:pr:write"],
      "declassifiers": {
        "repo_id": "StrictUuid"
      }
    }
  },
  "forbidden_param_values": {
    "branch": ["main", "master", "release/*"]
  },
  "graph_delta_url": "https://irongraph.corp.internal/v3/gatehouse/delta",
  "graph_delta_bearer": "<scoped analyst bearer token>",
  "usage_ingress_url": "https://irongraph.corp.internal/v3/usage",
  "usage_ingress_bearer": "<scoped ingest bearer token>",
  "m1_broker_pkcs8": null
}
```

> **Path D M1 HSM Egress Broker:** Populate `m1_broker_pkcs8` (or bind to your hardware KMS/PKCS#11 signer) **exclusively** on dedicated M1 egress broker replicas isolated from agent networks.

### Start `ig_gatehouse_pep` & Verify Health

```bash
target/release/ig_gatehouse_pep \
  --config /etc/irongraph/pep-config.json \
  --bind 127.0.0.1:9001

# Verify readiness & loaded Frontier Ensemble Cedar (8 invariants)
curl -fsS http://127.0.0.1:9001/health
```

### Complete Live Endpoint Reference (`ig_gatehouse_pep`)

| Endpoint | Purpose | Enforcement Highlights |
|---|---|---|
| `POST /ext_authz` | Envoy MCP PEP authorization | Full L1 (`C2` SPIRE / `C3` `ES256` DPoP) + L2 (`*-planner` isolation + CaMeL declassifiers) + L3 (4-way `Txn-Token`, pinned COAZ-MCP, target-resource lineage `gatehouse/delta`, inline egress DLP) + Swarm-Aware 8-Invariant Frontier Cedar + `DepthSimplexSessionRatchet`; opaque `GATEHOUSE_POLICY_DENIED` on any failure |
| `POST /ext_authz/human-hva` | Human `HighValueAsset` access *(alias: `/ext_authz/human-ai-env`)* | Track B `C3` `ES256` DPoP + `"ENFORCED"` VPC-SC perimeter (`external_public_api_blocked`, `source_ip_within_perimeter`, `egress_cross_org_blocked`) across `prod`, `staging`, and `test_sandbox` |
| `POST /authzen/v1/evaluation` | OpenID AuthZEN 1.0 PEP | Standards-compliant AuthZEN 1.0 / COAZ-MCP evaluation |
| `POST /oauth2/id-jag/exchange` | Path B Enterprise SaaS | `ID-JAG draft-06` → `RFC 7523` single-audience exchange gated by live `POST /v3/gatehouse/delta` |
| `POST /m1/egress` | Path D Legacy APIs | Zero-agent-secret credential injection via broker HSM + independent `Signed<Usage>` receipt to `POST /v3/usage` |
| `POST /ssf/caep/revoke` | Containment Fan-Out | Receives dual-admin signed OpenID SSF/CAEP 1.0 Instance/Class/Fleet kills across replicas in `< 5 s` (unreachable replicas fail closed for Tier-0 tools) |
| `GET /health` | K8s / Envoy Probes | Replica ID, confirmed revocation epoch, Tier-0 fail-closed status, locked ratchets |

---

## 3. Deploying Envoy MCP Gateway (`deploy/envoy/mcp-pep.yaml`)

[deploy/envoy/mcp-pep.yaml](../../deploy/envoy/mcp-pep.yaml) terminates SPIFFE/Device mTLS on `:8443` and proxies `/mcp/v1/tools/*` strictly behind fail-closed `ext_authz`:

1. Update `match_typed_subject_alt_names` with your SPIFFE trust domain (`spiffe://<your-domain>/ns/`) and keep `urn:irongraph:device:`.
2. Mount SPIRE CSI SVID certs at `/run/spire/certs/{svid.pem,key.pem,bundle.pem}`.
3. Verify critical invariants remain untouched:
   - `require_client_certificate: true`
   - `failure_mode_allow: false` (fail-closed if `ig_gatehouse_pep` is unreachable)
   - `with_request_body.max_request_bytes: 65536` (`allow_partial_message: false`)
   - Forwarded headers: `txn-token`, `dpop`, `x-irongraph-provenance`, `x-irongraph-tenant`

```bash
# Validate Envoy static configuration before rollout
envoy --mode validate -c deploy/envoy/mcp-pep.yaml

# Run Envoy front proxy (or deploy as K8s Deployment in irongraph-t0)
envoy -c deploy/envoy/mcp-pep.yaml
```

---

## 4. Distributed Linearizable CAS Nonce Ledger & Tail-Latency Tuning

For multi-replica horizontal PEP fleets (especially 100–300 pod Swarm-M3 deployments):
- Back `ExternalCasNonceLedger<S>` ([gatehouse/src/lib.rs](../../gatehouse/src/lib.rs)) with a local-region Raft/etcd or Redis cluster implementing `LinearizableCasStore::put_if_absent(key, ttl)` budgeted at **`< 2 ms` P99** to keep total local PEP authorization within `<= 9999 us`.
- Non-Tier-0 / read-only `Signed<Usage>` receipts spool through `AsyncUsageRingBuffer` and batch-flush every `1 s` to `POST /v3/usage`, keeping synchronous receipt confirmation strictly for `Tier0ControlPlane` and `HighValueAsset` mutations.

---

## 5. Deploying `ig-receiver` for IronGraph-Owned Protected Resources

For internal resources directly owned by your organization, deploy `gatehouse/target/release/ig-receiver` alongside an offline `Journal::attest` signer:

```bash
# 1. Offline isolated issuer attests one bounded single-use Authority + Task (never on HTTP server!)
/srv/irongraph/release/irongraph-server hybrid \
  --trust /srv/irongraph/config/trust.json --db /srv/irongraph/state/journal.sqlite \
  attest request.json --audience prod-kms-executor --graph-key /secure-hsm/graph.pem > attested_task.json

# 2. Resource host verifies signature, revision window (W=50/120s), single-use nonce, executes & signs Usage receipt
gatehouse/target/release/ig-receiver \
  --db /var/lib/ig-receiver/nonces.sqlite \
  --graph-key /etc/ig-receiver/graph.pub.pem \
  --resource-key /etc/ig-receiver/resource.pem \
  --task attested_task.json > usage_receipt.json

# 3. Reconcile signed Usage receipt back into the SQLite journal
curl -X POST --cert client.crt --key client.key --cacert ca.crt \
  -H "Authorization: Bearer $INGEST_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  -H "Content-Type: application/json" --data-binary @usage_receipt.json \
  https://irongraph.corp.internal/v3/usage
```

---

**Next Step:** Configure WORLDSIM fine-tuning, OMS v1.0 Gate 0, self-hosted SGLang pools, v3 calibration feedback, and 9 SOC/SOAR connectors in **[06. SGLang OODA, WORLDSIM, Calibrator & SOAR](06_sglang_ooda_worldsim_and_soar.md)**.
