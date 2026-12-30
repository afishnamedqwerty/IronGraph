# 01. Deploying the IronGraph Identity Graph Control Plane

> **Component:** `irongraph-server` (Signed SQLite WAL Lineage Journal + Hot-Path Two-Stage Incremental Graph Engine + Async Single-Flight Oracle + Continuous Detectors D1–D8) · NGINX mTLS Ingress · Kubernetes `irongraph-t0` Compartment.
>
> **Back to Index:** [deploy.md](../deploy.md)

---

## 1. Host Prerequisites & Locked Release Build

IronGraph runs **one tenant per process** with **one signed SQLite WAL journal** inside a dedicated unprivileged account (`irongraph`) or isolated Tier-0 Kubernetes namespace (`irongraph-t0`).

```bash
# 1. Verify toolchain (rustc, cargo, openssl, python3 >= 3.10, sqlite3) and prepare .venv
bash deploy/production/setup.sh
source .venv/bin/activate

# 2. Compile locked release binaries and run startup formal policy assurance
#    Set CARGO_NET_OFFLINE=true for air-gapped build environments.
bash deploy/production/build.sh
```

`build.sh` compiles three production binaries and verifies both Cedar bundles before succeeding:
- `target/release/irongraph-server` — Control plane daemon, CLI (`explain`, `compare`, `preflight`, `plan`, `reserve`, `readback`, `cutover`, `triage`, `gate0-check`)
- `target/release/ig_gatehouse_pep` — Standalone Gatehouse v2 inline PEP & M1 HSM Egress Broker (covered in [Guide 05](05_gatehouse_pep_envoy_and_receiver.md))
- `gatehouse/target/release/ig-receiver` — Resource-side single-use proof verifier (covered in [Guide 05](05_gatehouse_pep_envoy_and_receiver.md))
- Runs `verify-hybrid` (**57 ESR v3 kinds**, Cedar v4.1 11 actions + Rule 5b zero dead schema fields, Frontier Ensemble 8 invariants) and `verify-cedar` (4 bounded symbolic safety theorems).

---

## 2. Cryptographic Trust Bootstrap & Signed Installation

### Option A — Zero-Touch Enterprise Onboarding (`onboard.sh`)

Run on an isolated bootstrap workstation (**keep `$BOOTSTRAP_DIR/keys/*.pem` off the production runtime host**):

```bash
bash deploy/production/onboard.sh \
  --tenant prod-acme \
  --prefix /srv/irongraph \
  --bootstrap-dir /secure-bootstrap/prod-acme \
  --aws-account 123456789012
```

What `onboard.sh` performs atomically:
1. Invokes [bootstrap_tenant.py](../../deploy/production/bootstrap_tenant.py) to generate **separated offline Ed25519 keypairs** (release signer, per-producer collector keys, offline `Journal::attest` graph issuer key, `>= 2` human approver keys, provider verifier, workload attestation CA key, receiver resource key, and M1 broker key).
2. Builds and Ed25519-signs an immutable release bundle (`igctl.py package` → `manifest.json` + `manifest.sig`).
3. Installs into `/srv/irongraph` (`igctl.py install`) verifying SHA-256 checksums, rejecting symlinks or tampered artifacts, writing `config/trust.json`, `config/access.json`, and `config/integrations.json`.
4. Validates permissions, key separation, contracts, and the unprivileged systemd unit (`service.sh check /srv/irongraph`) with zero socket bind.

### Option B — Manual Packaging & Air-Gapped Transfer (`igctl.py`)

```bash
# On the build/signing host:
python3 deploy/production/igctl.py package \
  --output /secure-bootstrap/release-bundle \
  --signing-key /secure-bootstrap/keys/release.pem

# Transfer release-bundle + release.pub.pem + config/{trust.json,conformance,integrations.json} to runtime host:
python3 deploy/production/igctl.py install \
  --prefix /srv/irongraph \
  --release /tmp/release-bundle \
  --public-key /tmp/release.pub.pem \
  --trust /tmp/trust.json \
  --conformance /tmp/conformance \
  --integrations /tmp/integrations.json

# Verify installation integrity at any time:
python3 deploy/production/igctl.py doctor --prefix /srv/irongraph
```

---

## 3. Configuring `trust.json` (Stratified Sinks & Perimeter References)

In IronGraph v5.1, every node in `/srv/irongraph/config/trust.json` separates **infrastructure control planes** (`Tier0ControlPlane` → feeds `TRE` & Cedar `Tier0_Effective`) from **High-Value Assets** (`HighValueAsset(HvaClass)` → feeds `TRE_HVA` & read-only `DATA_ACCESS` reach without diluting `TRE` or deadlocking Rule 5b):

```json
{
  "tenant": "prod-acme",
  "producers": {
    "aws-org-iam": {
      "public_key": "<64-hex Ed25519 pubkey>",
      "scope": "aws-org:o-prod123",
      "kinds": ["CAN_ASSUME_ROLE", "AUTHENTICATES_AS", "CAN_ACCESS_RESOURCE"],
      "max_age_s": 300,
      "canary_sla_s": 900
    }
  },
  "expected": {
    "aws-org-iam": {
      "scope": "aws-org:o-prod123",
      "family": "cloud_iam",
      "required": {
        "CAN_ASSUME_ROLE": ["ml-eng@corp.internal"]
      },
      "verified_since": 1767225600,
      "review_expires": 1798761600,
      "conformance_digest": "<sha256 of conformance pack>"
    }
  },
  "nodes": {
    "prod-kms-root": {
      "role": "Role",
      "tier0": true,
      "sink_tier": { "tier": "TIER0_CONTROL_PLANE" },
      "environment": "prod",
      "registered": true
    },
    "model-weights-test-sandbox": {
      "role": "Resource",
      "tier0": false,
      "sink_tier": { "tier": "HIGH_VALUE_ASSET", "class": "AI_MODEL_IP" },
      "enforced_perimeter": {
        "perimeter_id": "vpcsc-ai-eval-01",
        "enforcement_mode": "ENFORCED",
        "external_public_api_blocked": true,
        "egress_cross_org_blocked": true,
        "verified_at": 1767225600,
        "authoritative": true
      },
      "environment": "test_sandbox",
      "registered": true
    },
    "ml-eng@corp.internal": {
      "role": "Human",
      "tier0": false,
      "credential": "C3",
      "mediation": "M3",
      "environment": "corp",
      "registered": true
    }
  }
}
```

> **Rule:** Any `HighValueAsset(_)` node missing `"enforcement_mode": "ENFORCED"` or `"authoritative": true` immediately triggers **`P1 HVA_PERIMETER_EXPOSED`** and blocks new grants in `POST /v3/preflight`.

---

## 4. Starting the Service & Terminating Mutual TLS (NGINX)

### 4.1 Systemd Activation (Unprivileged Loopback `127.0.0.1:8081`)

```bash
# Validate unit, files, trust pin, and zero-secret permissions
bash deploy/production/service.sh check /srv/irongraph

# Enable and start the unprivileged systemd service
bash deploy/production/service.sh enable /srv/irongraph
```

The daemon binds exclusively to `127.0.0.1:8081` with SQLite `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` and runs its full-rebuild verification oracle on startup plus asynchronously on a single-flight WAL snapshot every `max(25 micro-batches, 600 s)`.

### 4.2 Mutual TLS Reverse Proxy (NGINX)

Copy [deploy/production/nginx.conf.example](../../deploy/production/nginx.conf.example) into `/etc/nginx/conf.d/irongraph.conf`, update `server_name` and certificate paths (`/etc/irongraph/tls/{server.crt,server.key,clients-ca.crt}`), and reload:

```bash
sudo cp deploy/production/nginx.conf.example /etc/nginx/conf.d/irongraph.conf
sudo nginx -t && sudo systemctl reload nginx
```

All `/v3/*` routes (`pages`, `usage`, `explain`, `preflight`, `gatehouse/delta`, `triage`, `ledger`, `connectors/format`, `cases`, `dark-identities`, `dark-identities/transition`, `governance/trust-epoch`, `feedback/submit`, `feedback/confirm`, `calibrator/refit`, `maturity`, `live`, `ready`, `metrics`) are strictly allowlisted; every other path returns `404` and **zero HTTP graph mutation routes exist**.

### 4.3 Kubernetes Tier-0 Isolation (`irongraph-t0`)

For Kubernetes control-plane deployments (including co-located SGLang GPU isolation), apply [deploy/k8s/irongraph-t0-isolation.yaml](../../deploy/k8s/irongraph-t0-isolation.yaml):

```bash
kubectl apply -f deploy/k8s/irongraph-t0-isolation.yaml
kubectl -n irongraph-t0 get pods,networkpolicy
```

---

## 5. Day-2 Operations: `TRUST_EPOCH`, CI/CD `preflight`, Health & Backup/Restore

### 5.1 Live Inventory & Tier-0 Updates (`POST /v3/governance/trust-epoch`)

Never edit `trust.json` manually on a running journal (which intentionally breaks the genesis `binding` pin). Instead submit a signed epoch update with zero downtime and zero offline replay:
- **Class A (`TrustEpochClass::ClassA`):** Governance, `Tier0ControlPlane`, producer/approver key rotations — requires **2 distinct Ed25519 signatures** from `trust.json → review.approvers`.
- **Class B (`TrustEpochClass::ClassB`):** Automated SPIRE/MDM `C2`/`C3` workload enrollment — signed by the verified enterprise workload attestation CA (`trust.json → review.workload`), strictly forbidding sink or producer changes.

### 5.2 CI/CD Pre-Merge Speculative Gating (`POST /v3/preflight`)

Add a blocking step in GitHub Actions / GitLab CI / Terraform pipelines:

```bash
# CLI form (or HTTP POST /v3/preflight with analyst bearer token + client mTLS cert)
/srv/irongraph/release/irongraph-server \
  --contracts-dir /srv/irongraph/release/contracts \
  hybrid --trust /srv/irongraph/config/trust.json --db /srv/irongraph/state/journal.sqlite \
  preflight proposed_iac_page.json --revision 42
```

- **`Tier0ControlPlane`:** Rejects (`admissible: false`) any new principal–sink pair or min-cut cost reduction.
- **`HighValueAsset(_)`:** Permits new readers iff beneficiary holds attested `C2`/`C3` + `M3` and the target passes `enforced_perimeter_verified() == true`.

### 5.3 Health Probes, Prometheus Metrics & Backup/Restore

```bash
# Readiness & Prometheus scrape verification
curl --cert client.crt --key client.key --cacert ca.crt \
  -H "Authorization: Bearer $ANALYST_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  https://irongraph.corp.internal/v3/ready

curl --cert client.crt --key client.key --cacert ca.crt \
  -H "Authorization: Bearer $ANALYST_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  https://irongraph.corp.internal/v3/metrics
```

Key Prometheus gauges to alert on immediately:
- `irongraph_hybrid_ready == 0` or `irongraph_hybrid_oracle_divergences > 0` (**P0**)
- `irongraph_hybrid_tre_bp` (`Tier0ControlPlane` exposure) & `irongraph_hybrid_tre_hva_unprotected_bp` (`HighValueAsset` readers missing C3+M3+Perimeter)
- `irongraph_hybrid_dark_tier0_reach_open > 0` (**P1**) & `irongraph_hybrid_trust_epoch`

```bash
# Atomic SQLite online backup & verified restore
python3 deploy/production/igctl.py backup --prefix /srv/irongraph --output /backups/journal-$(date +%F).sqlite
python3 deploy/production/igctl.py restore --prefix /srv/irongraph --input /backups/journal-2026-12-30.sqlite
```

---

**Next Step:** Configure multi-domain brownfield collectors and OCSF telemetry in **[02. Brownfield Collectors & OCSF Fabric](02_brownfield_collectors_and_ocsf.md)**.
