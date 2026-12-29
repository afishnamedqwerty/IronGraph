# IronGraph v4 Enterprise Deployment Guide

> **Single cryptographically anchored control plane** unifying continuous brownfield identity discovery, mathematically verifiable two-stage attack-path prevention, inline non-probabilistic AI agent authorization across three layers of encapsulation, and automated standing-trust eradication.

This guide walks operators through standing up **IronGraph v4** end-to-end — from local production rehearsal and cryptographic trust bootstrap through hardened host/Kubernetes deployment, the multi-domain OCSF v1.10.0 collector fabric, brownfield discovery by contradiction & zero-knowledge fingerprinting, the two-stage incremental graph engine and continuous detectors (D1–D8), **SPIRE SVID & MDM/TPM+IdP device enrollment**, **mandatory network MCP/PEP routing**, **centralized RBAC/token-exchange integration with the IronGraph control plane & Gatehouse v2 Inline PEP**, all **8 official Frontier Ensemble Cedar invariants**, and the **7-state ZK-safe standing-trust eradication controller**.

> **Operating Boundaries (Read Before Deploying)**
> - **Shadow-mode default**: Autonomous remediation is disabled by default (`autonomy_enabled = false`, `shadow_only = true`, v2 starts in `OBSERVE_ONLY_SHADOW`). Live autonomous actions require a signed `RolloutAssessment` backed by 30 days of independently adjudicated live customer cohorts and measured containment SLOs — never `WORLDSIM` fixtures.
> - **No per-container or per-device RBAC server**: Agent containers and developer endpoints **never** run a local RBAC server, never run Cedar, and never hold downstream SaaS/cloud secrets. They hold **only** a short-lived workload/device identity (**SPIRE X.509/JWT-SVID** or **MDM/TPM + IdP device certificate/DPoP key**) and route all tool/API traffic through a centralized **Envoy MCP PEP + Gatehouse v2 Inline PEP** integrated with your existing Enterprise IdP / central Token Exchange STS and the IronGraph Control Plane.
> - **Tenant & compartment isolation**: Run **one process, one `trust.json`, one SQLite journal, and one Gatehouse nonce ledger per tenant**. Deploy IronGraph in its own dedicated cloud account / Kubernetes namespace (`irongraph-t0`), separate IdP realm, and separate KMS hierarchy so a compromised agent or monitored tenant cannot read, spoof, or mutate the control plane.
> - **Key separation (§5.1)**: HTTP listeners (`hybrid listen`, `serve`) **never** hold Gatehouse graph-attestation private keys, collector signing keys, or approver keys. Keep signing keys in HSM/KMS or isolated signer hosts.

---

## Table of Contents

1. [Unified Control Plane Architecture & Trust Boundaries](#1-unified-control-plane-architecture--trust-boundaries)
2. [Quickstart & Local Production Rehearsal](#2-quickstart--local-production-rehearsal)
3. [Cryptographic Trust Bootstrap, Signed Packaging & Service Deployment](#3-cryptographic-trust-bootstrap-signed-packaging--service-deployment)
4. [Integrity-Bound Data Plane, OCSF v1.10.0 Fabric & Multi-Domain Collector Matrix](#4-integrity-bound-data-plane-ocsf-v1100-fabric--multi-domain-collector-matrix)
5. [Brownfield Discovery Plane: Discovery by Contradiction & Zero-Knowledge Collection](#5-brownfield-discovery-plane-discovery-by-contradiction--zero-knowledge-collection)
6. [Two-Stage Incremental Graph Engine, Continuous Detectors (D1–D8) & Pre-Merge Prevention](#6-two-stage-incremental-graph-engine-continuous-detectors-d1d8--pre-merge-prevention)
7. [Non-Probabilistic Agent Enforcement: SPIRE/MDM-TPM Enrollment, Network MCP/PEP Routing & RBAC/Token-Exchange Integration](#7-non-probabilistic-agent-enforcement-spiremdm-tpm-enrollment-network-mcppep-routing--rbactoken-exchange-integration)
   - [7.1 Division of Responsibility: What Runs Where (Zero Per-Host RBAC Server)](#71-division-of-responsibility-what-runs-where-zero-per-host-rbac-server)
   - [7.2 Layer 1 — Container (SPIRE SVID) & Device (MDM/TPM + IdP Cert) Enrollment](#72-layer-1--container-spire-svid--device-mdmtpm--idp-cert-enrollment)
   - [7.3 Mandatory Network Egress & Envoy MCP/PEP Routing](#73-mandatory-network-egress--envoy-mcppep-routing)
   - [7.4 Layer 2 — Cognitive & Data-Flow Encapsulation (`CaMeL`)](#74-layer-2--cognitive--data-flow-encapsulation-camel)
   - [7.5 Layer 3 — Centralized RBAC & Token Exchange Integrated with IronGraph Control Plane + Gatehouse Inline PEP](#75-layer-3--centralized-rbac--token-exchange-integrated-with-irongraph-control-plane--gatehouse-inline-pep)
   - [7.6 Progressive Mediation Rollout Playbook (`M1` → `M2` → `M3`)](#76-progressive-mediation-rollout-playbook-m1--m2--m3)
   - [7.7 Frontier Ensemble Hardening — All 8 Official Cedar Invariants, `DepthSimplex` Ratchet & `CollusionTracker`](#77-frontier-ensemble-hardening--all-8-official-cedar-invariants-depthsimplex-ratchet--collusiontracker)
8. [Automated Standing-Trust Eradication & 7-State ZK-Safe Migration Controller](#8-automated-standing-trust-eradication--7-state-zk-safe-migration-controller)
9. [Self-Hosted Reasoning Triage (SGLang), SOC/SOAR Delivery & Two-Person Feedback](#9-self-hosted-reasoning-triage-sglang-socsoar-delivery--two-person-feedback)
10. [Day-2 Operations, Recovery, Key Rotation & APM L3 → L5 Qualification](#10-day-2-operations-recovery-key-rotation--apm-l3--l5-qualification)

---

## 1. Unified Control Plane Architecture & Trust Boundaries

IronGraph fuses five planes over one append-only signed lineage journal and one deterministic Cedar v4.1 / Gatehouse v2 Policy Decision Point (PDP):

```mermaid
flowchart TB
    subgraph Ext["External Estate (Monitored Tenant)"]
        direction LR
        Cloud["Cloud IAM / STS / KMS\n(AWS, GCP, Azure)"]
        IdP["Existing Enterprise IdP\n(Okta, Entra, Ping, HR, Vault)"]
        Endpoints["Containers (SPIRE SVID),\nDevices (MDM/TPM + IdP Cert),\nCI/CD & AI Agent Runtimes"]
    end

    subgraph Plane1["Plane 1: Brownfield Discovery & OCSF v1.10.0 Fabric"]
        direction LR
        WFQ["WFQ Frontier Scheduler\n(Starvation-Proof)"]
        ZK["ZK Edge Collectors\n(Canonicalize + KMS HMAC\nirongraph.fingerprint.v1)"]
        Vector["Vector OCSF v1.10.0 Normalizer\n(3001-3007, 6003 -> Redpanda)"]
        WFQ --> ZK
    end

    subgraph Plane2["Plane 2: Integrity-Bound Data Plane (Zero HTTP Graph Mutations)"]
        Admission["Single Fuzzed Admission Gate\nPOST /v3/pages (Ed25519 + Kind/Scope Check)"]
        Journal[("Signed SQLite Lineage Journal\n(Authoritative Fact + Outbox + Faults)")]
        Admission --> Journal
    end

    subgraph Plane3["Plane 3: Two-Stage Incremental Graph Engine & Detectors"]
        StageA["Stage A: Intra-Principal\nEffective Policy & Conjunctive Materializer"]
        StageB["Stage B: Reverse 0-1 SSSP Forest\n(<=250ms Micro-Batches + Oracle)"]
        Detectors["Continuous Detectors\nD1-D5 + D6-D8 + CEP + Preflight"]
        StageA --> StageB --> Detectors
    end

    subgraph Plane4["Plane 4: Centralized Token Exchange + Gatehouse v2 Inline PEP"]
        L1["Layer 1: Workload/Device Identity\n(SPIRE SVID or MDM/TPM + IdP Cert)\nZERO Ambient Secrets"]
        L2["Layer 2: Cognitive/Data-Flow (CaMeL)\n(SignedProvenance + Hardened Declassifiers)"]
        L3["Layer 3: Centralized RBAC & Token Exchange\n(Enterprise IdP RFC 8693/ID-JAG + Central STS Txn-Token\n+ MCP 2026-07-28 + M1 HSM Egress Broker)"]
        PEP["Central Envoy MCP PEP + Gatehouse v2 Inline PEP\n(8-Invariant Cedar + Nonce Ledger + CAEP 1.0)"]
        L1 --> L2 --> L3 --> PEP
    end

    subgraph Plane5["Plane 5: Reasoning SOC, Cedar SOAR & Standing-Trust Eradication"]
        SGLang["Self-Hosted SGLang Pools\n(Verdict + Quarantined Summarizer)"]
        Cedar["Deterministic Cedar v4.1 PDP\n+ 7-State ZK-Safe Migration Controller"]
        SOAR["9 SOC/SOAR Connectors\n+ Signed Delivery Receipts"]
        SGLang --> Cedar --> SOAR
    end

    Cloud --> ZK
    IdP --> ZK
    Endpoints --> ZK
    Cloud --> Vector
    IdP --> Vector
    Endpoints --> Vector
    ZK -->|"Signed Page (mTLS)"| Admission
    Vector -->|"Identity CDC / Telemetry"| Detectors
    Journal --> StageA
    Journal -->|"POST /v3/gatehouse/delta\n& Offline Graph Attestation"| PEP
    StageB --> SGLang
    Detectors --> Cedar
    PEP -->|"Signed Usage Receipt\nPOST /v3/usage"| Journal
```

### Cryptographic Key Separation Matrix

Never reuse a key across roles. Every key below uses Ed25519 with explicit domain-separated signing prefixes (`crates/irongraph-wire/src/lib.rs`) except the KMS HMAC fingerprint key and X.509/TPM transport certificates.

| Key Role | Where Stored | Who Signs | Where Verified | Never Co-Located With |
|---|---|---|---|---|
| **Release Signing Key** | Offline build/release HSM | `igctl.py package` release manifest | `igctl.py install` / `doctor` | Production runtime host |
| **Collector Producer Keys** (1 per `(producer, scope)`) | Collector host / KMS signer | `providers.py collect` (`POST /v3/pages`) | `trust.json` → `producers` (hex) | IronGraph server host |
| **KMS Fingerprint Key** (`HMAC_SHA_256`) | Tenant KMS (dedicated alias) | `kms:GenerateMac` (`irongraph.fingerprint.v1`) | Never exported; opaque digest only | Unprivileged agent hosts |
| **Workload / Device Identity Keys** | SPIRE CSI tmpfs (`/run/spire/certs`) or Device TPM 2.0 / Secure Enclave | mTLS client handshake & DPoP / `Task` sender proof | Central Envoy MCP PEP & Gatehouse `Receiver` | Shared across pods/devices |
| **Graph Attestation Key** (`graph_key`) | Offline / isolated issuer service | `hybrid attest` (Gatehouse `Authority`) | `ig-receiver` (`--graph-key`) | `hybrid listen` / `serve` HTTP workers |
| **Central STS / IdP Exchange Keys** | Enterprise IdP HSM & Central STS | `Txn-Token draft-11` / `ID-JAG draft-06` | Gatehouse Inline PEP & SaaS Resource AS | Agent containers or devices |
| **Task Issuer & Approver Keys** (≥ 2 distinct FIDO2-backed) | Approval service / YubiKey HSMs | `ApprovalGrant`, `Task`, `Delta`, `Contain` | `trust.json` → `review.approvers` & `ig-receiver` | Agent runtime or HTTP listener |
| **Resource Receiver / M1 Broker Keys** (1 per protected target) | Protected resource / M1 HSM broker | `Usage` execution receipts (`POST /v3/usage`) | `trust.json` → `receivers` | Agent runtime |
| **CaMeL Provenance Key** | Quarantined Reader / Planner enclave | `SignedProvenance` over canonical arg digest | Gatehouse PEP (`Layer 2`) | Untrusted tool outputs / agent sandbox |
| **Inference Enclave Key** | SGLang inference enclave | Out-of-band `SignedCognitiveTelemetry` (`CoT` + `DepthSimplex`) | Gatehouse / Frontier Ensemble PDP | Agent container / workspace |
| **Provider / Workload / Sink Keys** | Independent provider verifier, CI runner, SOAR receiver | `Receipt`, `SCHEDULED_RUN`, `Delivery` | `trust.json` → `review.provider`, `review.workload`, `integrations.sink.receipt_key` | Collector or server host |

### Phased Enterprise Rollout Gates (P0 → P5)

Do not skip phases. Each gate unlocks the next operational boundary:

| Phase | Target Capability | Exit Gate Required to Advance |
|---|---|---|
| **P0** | Local production rehearsal + single-tenant shadow server | `IG_VERIFY_WORLDSIM=1 bash tests/verify_production.sh` passes; `igctl.py doctor` green |
| **P1** | Integrity-bound data plane + multi-domain collectors + OCSF v1.10.0 | Zero unreviewed producers; all `expected` scopes fresh (`coverage.inventory_current == true`); 0 `COLLECTOR_KIND_MISMATCH` |
| **P2** | Brownfield discovery plane (Contradiction + ZK) + Two-Stage Engine + D1–D8 | Dark Identity Rate trending down on `/v3/dark-identities` & `/v3/metrics`; 100% Tier-0-reaching `OBSERVED` identities paged P1; oracle delta = 0 |
| **P3** | Pre-merge CI/CD IaC gating (`hybrid preflight`) + Shadow SGLang OODA | `preflight` blocks regressions in CI; Gate 0 `ExactMatch` on `contracts/manifest.yaml`; 30-day two-person adjudicated cohort |
| **P4** | SPIRE/MDM-TPM enrollment + Network MCP/PEP routing + Centralized RBAC/Token Exchange + Gatehouse v2 Inline PEP (`M1` → `M2` → `M3`) | 100% protected Tier-0 tools enforce `M3` + `ig-receiver`/Envoy PEP + 8-invariant Cedar; CAEP 1.0 revocation fan-out < 5 s; zero ambient secrets on agent hosts |
| **P5** | 7-State ZK-Safe Standing-Trust Eradication + bounded reversible autonomy | Signed `RolloutAssessment` from `igctl.py qualify` passes live cohort + P99 containment SLO; Standing-Trust Half-Life ≤ 90 d |

---

## 2. Quickstart & Local Production Rehearsal

Start on a clean Linux host (Ubuntu/Debian/RHEL with Rust stable, Python 3.10+, SQLite 3, `systemd`, and `openssl`) to verify binaries, contracts, symbolic Cedar theorems, and the signed 5-page lineage trace before touching enterprise infrastructure.

### 2.1 Prepare Toolchain & Build Optimized Release Binaries

```bash
# 1. Verify toolchain & install Python virtual environment (.venv)
bash deploy/production/setup.sh --check
bash deploy/production/setup.sh
source .venv/bin/activate

# 2. Build locked release binaries:
#    - target/release/irongraph-server
#    - gatehouse/target/release/ig-receiver
bash deploy/production/build.sh
```

### 2.2 Run Core Verification Gates & Signed Lineage Quickstart

Verify the 55-kind ESR semantic registry, strict Cedar v4.1 11-action policy assurance, 8-invariant Frontier Ensemble Cedar assurance, 4 symbolic v2 theorems, 5,000-world behavioral equivalence oracle, and the 5-page signed replay trace:

```bash
# Strict ESR v3 (55 kinds / 17 classes) + Cedar v4.1 (11 actions) validation
target/release/irongraph-server verify-hybrid

# Track A Cedar symbolic property verification (4 bounded theorems)
target/release/irongraph-server verify-cedar

# 5,000-world deterministic equivalence CI
target/release/irongraph-server equivalence-ci --worlds 5000

# Replay the 5-page signed fixture trace (D6/D7, cuts, CI copy removal, retirement)
bash tests/hybrid_cli.sh
```

Walk through the interactive signed journal commands:

```bash
work=$(mktemp -d)
fixtures=tests/fixtures/hybrid
ig=(target/release/irongraph-server hybrid --trust "$fixtures/trust.json" --db "$work/demo.sqlite")

# Import 5 cryptographically signed pages in journal order
"${ig[@]}" import "$fixtures/pages.json" --replay

# Reconstruct lineage at revision 3 (both human/workload and agent routes to Tier-0 T)
"${ig[@]}" explain --revision 3 --at 1700000002 --context task1

# Compare revision 3 -> 4 (CI copy removed; P disconnected, W keeps vault route)
"${ig[@]}" compare 3 4 --at 1700000003 --context task1 --entry P

# Compare revision 4 -> 5 (K1 retired; U -> R -> Tool -> S -> T agent route remains)
"${ig[@]}" explain --revision 5 --at 1700000004 --context task1 --entry U

# Run a v3 read-only hybrid MCP tool against a pinned snapshot
"${ig[@]}" tool get_lineage_neighborhood K1 --revision 3 --at 1700000002 --context task1

# Test Cedar v4.1 shadow PDP against an offline TCB test vector (dispatched: false)
"${ig[@]}" shadow RevokePubliclyExposedCredential K1 "$fixtures/shadow.json" \
  --revision 3 --at 1700000002 --context task1
```

### 2.3 Full Local Production Rehearsal

Run the automated end-to-end local acceptance rehearsal (all 55 Rust workspace + Gatehouse tests, strict Clippy with `-D warnings`, V13/V14 WORLDSIM citation checks, G1–G9 quality gates, Gate 0 `ExactMatch`, signed package install & tamper rejection, `ig-receiver` replay rejection, backup/restore, and `systemd-analyze verify`):

```bash
IG_VERIFY_WORLDSIM=1 bash tests/verify_production.sh
```

Proceed to Section 3 only when every check exits `0`.

---

## 3. Cryptographic Trust Bootstrap, Signed Packaging & Service Deployment

IronGraph enforces **signed releases**, **per-tenant process isolation**, **loopback-only listeners behind mTLS ingress**, and **zero-trust startup validation**.

### 3.1 Generate Separated Offline Key Material

Create keys on an isolated operator workstation or HSM. Never place private signing keys on the `irongraph-server` host.

```bash
umask 077
mkdir -p /secure-bootstrap/{keys,config}

# 1. Offline release signing key (Ed25519)
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/release.pem
openssl pkey -in /secure-bootstrap/keys/release.pem -pubout -out /secure-bootstrap/keys/release.pub.pem

# 2. Dedicated collector key per (producer, scope) — example: iam-billing
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/collector-iam-billing.pem
openssl pkey -in /secure-bootstrap/keys/collector-iam-billing.pem -pubout -out /secure-bootstrap/keys/collector-iam-billing.pub.pem

# 3. Separate Gatehouse graph-attestation key (offline/isolated issuer only!)
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/graph-attest.pem

# 4. Separate human approver keys (>= 2 distinct operators, FIDO2/HSM-backed)
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/approver-1.pem
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/approver-2.pem

# 5. Independent provider verifier, workload runner, Gatehouse resource receiver & M1 broker keys
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/provider-verifier.pem
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/workload-runner.pem
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/receiver-status-api.pem
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/m1-egress-broker.pem

# 6. Separate CaMeL provenance & central STS signing keys
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/camel-orchestrator.pem
openssl genpkey -algorithm ED25519 -out /secure-bootstrap/keys/sts-txn-issuer.pem
```

### 3.2 Author the Per-Tenant `trust.json`

`trust.json` is the root of cryptographic authority for a tenant journal. Populate **`expected`** independently of **`producers`** so a silent or missing collector raises an immediate coverage gap instead of vanishing quietly, and register every Gatehouse resource receiver (`receivers`) with independent `graph` and `resource` public keys:

```json
{
  "tenant": "prod-acme",
  "producers": {
    "iam-billing": {
      "public_key": "<64-hex-ed25519-pub-bytes>",
      "scope": "account-123456789012",
      "kinds": ["AUTHENTICATES_AS", "CAN_ASSUME_ROLE", "CAN_ACCESS_RESOURCE"],
      "max_age_s": 300,
      "canary_sla_s": 300
    },
    "okta-idp": {
      "public_key": "<64-hex-ed25519-pub-bytes>",
      "scope": "okta-prod",
      "kinds": ["MEMBER_OF", "GRANT_ACTS_AS", "HAS_LIVE_SESSION"],
      "max_age_s": 300,
      "canary_sla_s": 300
    }
  },
  "expected": {
    "iam-billing": {
      "scope": "account-123456789012",
      "family": "cloud_iam",
      "required": {
        "AUTHENTICATES_AS": ["billing-reader"],
        "CAN_ASSUME_ROLE": ["billing-reader"]
      },
      "verified_since": 1767225600,
      "review_expires": 1798761600,
      "conformance_digest": "<64-hex-sha256-of-externally-reviewed-conformance-pack>"
    },
    "okta-idp": {
      "scope": "okta-prod",
      "family": "idp",
      "required": {
        "MEMBER_OF": ["laptop-tpm-alice"]
      },
      "verified_since": 1767225600,
      "review_expires": 1798761600,
      "conformance_digest": "<64-hex-sha256-of-externally-reviewed-conformance-pack>"
    }
  },
  "nodes": {
    "tier0-kms-admin": {
      "role": "Role",
      "tier0": true,
      "environment": "prod",
      "vault": false,
      "registered": true,
      "terminated": false
    },
    "agent-runtime-prod": {
      "role": "Runtime",
      "tier0": false,
      "environment": "prod",
      "vault": false,
      "credential": "C2",
      "mediation": "M3",
      "registered": true,
      "terminated": false
    },
    "laptop-tpm-alice": {
      "role": "Human",
      "tier0": false,
      "environment": "corp-managed",
      "vault": false,
      "credential": "C3",
      "mediation": "M3",
      "registered": true,
      "terminated": false
    }
  },
  "review": {
    "approvers": [
      [/* 32-byte Ed25519 pubkey array — secops-lead-1 */],
      [/* 32-byte Ed25519 pubkey array — secops-lead-2 */]
    ],
    "provider": [/* 32-byte independent provider verifier pubkey */],
    "workload": [/* 32-byte independent workload runner pubkey */],
    "per_partition": 5,
    "global": 20
  },
  "receivers": {
    "status-api-prod": {
      "graph": [/* 32-byte offline graph-attest.pem pubkey */],
      "resource": [/* 32-byte ig-receiver / M1 broker receipt pubkey */]
    }
  }
}
```

> **Note on `kinds` & `C2`/`C3` attestation**: Every producer key is bound to `(tenant, producer, scope, kinds)`; asserting an unauthorized kind immediately rejects the page with `COLLECTOR_KIND_MISMATCH`. For Gatehouse issuance, `Journal::attest` strictly accepts sender bindings at `C2` (SPIRE SVID / OIDC federated) or `C3` (TPM 2.0 / FIDO2 hardware-bound), and requires `M3` mediation for any protected or Tier-0 route.

### 3.3 Generate Scoped Bearer Access Tokens (`access.json`)

Map lowercase SHA-256 digests of independent high-entropy bearer tokens to least-privilege roles (`ingest`, `analyst`, `admin`) and optional distinct `groups` (used for two-person adjudication separation):

```bash
umask 077
python3 - /secure-bootstrap/config <<'PY'
from pathlib import Path
import hashlib, json, secrets, sys

root = Path(sys.argv[1])
principals, groups = {}, {}
for role, grp in (("ingest", "collectors"), ("analyst", "soc-tier1"), ("admin", "secops-admin")):
    token = secrets.token_urlsafe(48)
    (root / f"{role}.token").write_text(token)
    digest = hashlib.sha256(token.encode()).hexdigest()
    principals[digest] = role
    groups[digest] = grp
(root / "access.json").write_text(
    json.dumps({"tenant": "prod-acme", "principals": principals, "groups": groups}, indent=2)
)
PY
```

| Role | Hybrid Service (`:8081`) Routes Permitted | v2 Reasoning/Triage Service (`:8080`) Routes Permitted |
|---|---|---|
| `ingest` | `POST /v3/pages`, `POST /v3/usage` | `POST /v1/telemetry/raw` (zero graph mutation routes exist) |
| `analyst` | `POST /v3/explain`, `POST /v3/preflight`, `POST /v3/gatehouse/delta`, `GET /v3/cases`, `GET /v3/dark-identities`, `GET /v3/maturity`, `GET /v3/ledger`, `POST /v3/connectors/format`, `GET /v3/live`, `GET /v3/ready`, `GET /v3/metrics` | `GET /health`, `GET /ready`, `POST /v1/graph/speculative-gate`, `POST /v1/detectors/d4/audit`, `POST /v1/detectors/d5/snapshot`, `GET /v1/cedar/verify`, `GET /v1/remediations`, `GET /v1/ledger/worm`, `POST /v1/connectors/format`, `/mcp/v1/tools/*` |
| `admin` | All above + `POST /v3/triage` | All above + `POST /v1/triage/situation`, `POST /v1/feedback/submit`, `POST /v1/feedback/confirm`, `POST /v1/calibrator/refit`, `POST /v1/cedar/rollout-mode` |

### 3.4 Zero-Touch Enterprise Onboarding (`onboard.sh`) or Manual `igctl.py`

For seamless single-command enterprise onboarding (generating all 12 separated offline Ed25519 keys, conformance packs, schema-verified `trust.json`, signed release bundle, verified install, and systemd validation without putting any private signing keys into `/srv/irongraph`):

```bash
bash deploy/production/onboard.sh \
  --tenant prod-acme \
  --prefix /srv/irongraph \
  --bootstrap-dir /secure-bootstrap/prod-acme \
  --aws-account 123456789012
```

Or execute each packaging and installation step manually with `igctl.py`:

```bash
# 1. Package release binaries, contracts, and helper scripts with Ed25519 signature
python3 deploy/production/igctl.py package \
  --output /secure-bootstrap/release-bundle \
  --signing-key /secure-bootstrap/keys/release.pem

# 2. On the target production host (dedicated unprivileged account `irongraph`):
python3 deploy/production/igctl.py install \
  --prefix /srv/irongraph \
  --release /secure-bootstrap/release-bundle \
  --public-key /secure-bootstrap/keys/release.pub.pem \
  --trust /secure-bootstrap/config/trust.json \
  --conformance /secure-bootstrap/config/conformance \
  --integrations /secure-bootstrap/config/integrations.json

# 3. Validate config, permissions, trust, contracts, and systemd unit (zero socket bind)
bash deploy/production/service.sh check /srv/irongraph

# 4. Enable and start under dedicated unprivileged systemd user manager
bash deploy/production/service.sh enable /srv/irongraph
```

Verify live endpoints & Prometheus gauges locally:

```bash
hdr=(-H "Authorization: Bearer $(cat /secure-bootstrap/config/analyst.token)" -H "X-IronGraph-Tenant: prod-acme")
curl -fsS "${hdr[@]}" http://127.0.0.1:8081/v3/live
curl -fsS "${hdr[@]}" http://127.0.0.1:8081/v3/ready
curl -fsS "${hdr[@]}" http://127.0.0.1:8081/v3/dark-identities
curl -fsS "${hdr[@]}" http://127.0.0.1:8081/v3/maturity
curl -fsS "${hdr[@]}" http://127.0.0.1:8081/v3/metrics
```

### 3.5 Terminate Mutual TLS at NGINX Ingress

IronGraph binds strictly to loopback (`127.0.0.1:8081`). Place NGINX in front using `deploy/production/nginx.conf.example` with mandatory client-certificate authentication (`ssl_verify_client on`, TLS 1.2/1.3, 2 MiB body cap, `10r/s` rate limit, explicit allowlist of `/v3/*` routes, and `404` catch-all):

```bash
sudo cp deploy/production/nginx.conf.example /etc/nginx/conf.d/irongraph.conf
# Edit server_name and /etc/irongraph/tls/{server.crt,server.key,clients-ca.crt}
sudo nginx -t && sudo systemctl reload nginx
```

### 3.6 Dedicated Tier-0 Kubernetes Compartment (`irongraph-t0`)

For enterprise Kubernetes deployments (including SGLang verdict/summarizer GPU pools and Envoy MCP PEP), apply `deploy/k8s/irongraph-t0-isolation.yaml` into a dedicated cluster/account compartment:

```bash
kubectl create namespace irongraph-t0
kubectl -n irongraph-t0 create secret generic irongraph-access \
  --from-file=access.json=/secure-bootstrap/config/access.json

# Deploys:
#  - secgraph-verdict-sglang (taint gpu-pool=secgraph-verdict, SPIFFE CSI SVID, port 30000)
#  - secgraph-summarizer-sglang (taint gpu-pool=secgraph-summarizer-quarantine, port 30001)
#  - secgraph-inference-zero-egress NetworkPolicy (egress: [], ingress ONLY from irongraph-server)
#  - irongraph-server (3 replicas, IRONGRAPH_SHADOW_MODE=true, SPIFFE mTLS)
kubectl apply -f deploy/k8s/irongraph-t0-isolation.yaml
```

> **Compartment Isolation Rule**: The Kubernetes cluster hosting `irongraph-t0` must have **zero IAM write credentials** into monitored tenant accounts, **zero egress** from inference pods (`egress: []`), and a **separate SPIRE trust domain / IdP realm** so a compromise of any monitored workload cannot pivot into IronGraph.

---

## 4. Integrity-Bound Data Plane, OCSF v1.10.0 Fabric & Multi-Domain Collector Matrix

### 4.1 Hard Rule: Zero HTTP Graph Mutation Routes

In IronGraph v4, **all direct HTTP graph mutation endpoints (`/v1/graph/node`, `/v1/graph/edge`, `/v1/graph/edge/delete`) are physically removed**. Every graph state mutation passes through **one fuzzed cryptographic admission function**: `POST /v3/pages` (`crates/irongraph-server/src/hybrid/admission.rs`).

Admission enforces all seven invariants atomically inside a single SQLite transaction:
1. **Ed25519 Signature & Domain Separation**: Verifies signature over canonical `signing_bytes` bound to `(tenant, producer, scope, sequence, page_digest)`.
2. **Scope & Kind Binding**: Verifies `scope == producer.scope` and every emitted fact kind ∈ `producer.kinds`; any mismatch rejects the page and raises `COLLECTOR_KIND_MISMATCH`.
3. **Monotonic Sequence & Replay Suppression**: Strict sequence ordering per `(producer, scope)` with idempotent duplicate detection.
4. **Complete Replacement Checkpoints**: Every delta (including heartbeats) carries a complete coverage checkpoint (`through <= observed_at`); missing checkpoints trigger a scoped integrity fault.
5. **Versioned Producer-Scoped Withdrawals**: Tombstones withdraw *only* facts previously asserted by the same `(producer, scope)` at a prior version; cross-producer conflicts record `WITNESS_CONTRADICTION` instead of silently overwriting truth.
6. **Scoped Faults Clear on Clean Checkpoint**: Faults (gaps, staleness, partial pagination, permission loss) are tracked per `(producer, scope)` and clear automatically once a subsequent complete, verified checkpoint lands.
7. **Static Producer-Family Dependency Matrix**: `preflight` and `Gatehouse` check only the producer families statically required by the affected subject/resource, preventing an unrelated stale `helpdesk` collector from blocking an IAM/CI preflight while guaranteeing fail-closed coverage on every required family.

### 4.2 OCSF v1.10.0 Telemetry Normalization Fabric (Vector + Redpanda)

Deploy the edge telemetry fabric using `deploy/vector/ocsf-normalizer.toml` and `deploy/docker-compose.yml` (or your production Redpanda/Kafka cluster). The Vector remap pipeline stamps `metadata.version = "1.10.0"`, computes `metadata.extensions.raw_sha256` losslessly, preserves extra vendor keys strictly under `.unmapped`, and routes identity CDC classes — including **OCSF `3007 User Management`** alongside `3001`, `3004`, `3005`, `3006`, and mutating `6003` — onto `telemetry.ocsf.identity_cdc.v1` while invalid events go to `ocsf.dlq.v1`:

```bash
IRONGRAPH_ACCESS_FILE=/secure-bootstrap/config/access.json \
  docker compose -f deploy/docker-compose.yml up -d
```

| OCSF v1.10.0 Class | UID | Routing Topic | Role in IronGraph |
|---|---|---|---|
| Account Change | `3001` | `telemetry.ocsf.identity_cdc.v1` | Credential creation, MFA reset, role/group mutation |
| Authentication | `3002` | `telemetry.ocsf.normalized.v1` | Sign-in lineage, D2 path traversal, impossible-travel / AWF |
| Entity Management | `3004` | `telemetry.ocsf.identity_cdc.v1` | Service principal, app registration, workload identity changes |
| User Access Management | `3005` | `telemetry.ocsf.identity_cdc.v1` | IAM policy attachment, RBAC RoleBinding, OAuth consent |
| Group Management | `3006` | `telemetry.ocsf.identity_cdc.v1` | Nested group membership changes (Stage A effective policy) |
| **User Management** | **`3007`** | `telemetry.ocsf.identity_cdc.v1` | Lifecycle state changes, contractor/HR joiner-mover-leaver sync |
| Process / Network / API | `1007`, `4001`, `6003` | `normalized` (+ mutating `6003` → `identity_cdc`) | Endpoint telemetry, lateral movement, cloud/SaaS/MCP mutations |

### 4.3 Multi-Domain Collector Matrix & Signed Polling

IronGraph ships with **9 registered producer contracts** (`contracts/collector_models.yaml`), **12 inventory families**, and concrete Python collection adapters in `deploy/production/providers.py`.

1. Customize `deploy/production/aws-iam.example.json` into `~/.config/irongraph/collector.json` (measures transcript-level API coverage and marks `permissions_ok: false` on `AccessDenied`).
2. Test & schedule via unprivileged systemd user units:
   ```bash
   python3 deploy/production/providers.py collect ~/.config/irongraph/collector.json
   install -m 0600 deploy/production/collector.service ~/.config/systemd/user/
   install -m 0600 deploy/production/collector.timer ~/.config/systemd/user/
   systemctl --user daemon-reload && systemctl --user enable --now collector.timer
   ```
3. **Offline Evidence Preparation**: Assemble deterministic unsigned pages locally (`irongraph-server prepare-evidence --trust /srv/irongraph/config/trust.json batch.json`) and sign only `signing_bytes_hex` on an HSM/bastion.
4. **Pull-Based Native Signed Feeds**: Configure `integrations.json` so `hybrid listen` polls HTTPS feeds (`GET ?after=SEQUENCE` every 5 s, max 8 MiB, no redirects) alongside a 30 s D4 freshness monitor.

---

## 5. Brownfield Discovery Plane: Discovery by Contradiction & Zero-Knowledge Collection

Greenfield inventories lie: shadow SaaS apps, hardcoded CI PATs, unmanaged AI agents, and orphaned service accounts never appear in CMDBs. IronGraph implements an **8-stage closed brownfield discovery loop** grounded in **Discovery by Contradiction** and **Zero-Knowledge (ZK) secret fingerprinting**.

### 5.1 Discovery by Contradiction & Dark Identity Lifecycle

Whenever an execution-plane or audit-plane collector observes an actor, credential fingerprint, OAuth client, or AI agent interacting with an asset — and **no authoritative inventory producer (`idp`, `hr`, `cloud_iam`, `ai_platform`) owns it** — IronGraph opens a **Dark Identity** record (`Role::Unclassified`) rather than dropping the event or throwing a global coverage fault:

```mermaid
stateDiagram-v2
    [*] --> OBSERVED: Contradiction detected\n(Runtime/Audit witness != Inventory)
    OBSERVED --> CORRELATED: Cross-plane entity stitching\n(ZK HMAC / SPIFFE / OAuth / ARN)
    CORRELATED --> ATTRIBUTED: Owner + business unit + repo\nbound via SCM/CI/HR lineage
    ATTRIBUTED --> CLASSIFIED: Tier, C0-C3 & M0-M3\nposture derived from facts
    CLASSIFIED --> GOVERNED: Registered in authoritative IdP/Vault\nwith conformance-verified coverage
    GOVERNED --> RETIRED: 7-State ZK-safe eradication\n+ dual-proof closure
    GOVERNED --> ACCEPTED: Time-bounded signed risk waiver\n(two-person approved, <=30d)
    ACCEPTED --> CLASSIFIED: Waiver expired or graph delta

    note right of OBSERVED
        IMMEDIATE P1 ALERT if Stage B
        computes Tier-0 reachability
        (never waits for attribution!)
    end note
```

**Live Visibility & Prometheus Gauges**:
- **`GET /v3/dark-identities`**: Returns live `cases` (with `priority: "P1"` and `tier0_reach: true` immediately at `OBSERVED`) plus full `CompletenessMetrics`.
- **`GET /v3/metrics`**: Exports `irongraph_hybrid_dark_identities_open`, `irongraph_hybrid_dark_tier0_reach_open`, `irongraph_hybrid_dark_identity_rate_bp`, `irongraph_hybrid_dormant_placement_exposure_count`, and `irongraph_hybrid_dormant_placement_exposure_bp`.
- **`POST /v3/gatehouse/delta`**: Automatically flags any dark identity in `dark_identities_involved` and elevates `protected_step_up_required: true` / `required_mediation: "M3"`.

### 5.2 Zero-Knowledge (ZK) Collection Boundary & Per-Format Secret Canonicalization

IronGraph **never stores, logs, transmits, or replays raw secrets**. Every secret is canonicalized per format at the collection host (stripping whitespace/BOM, normalizing PEM/JSON key order) and digested through Tenant KMS `GenerateMac` (`HMAC_SHA_256`, domain `irongraph.fingerprint.v1`):

```bash
python3 deploy/production/providers.py fingerprint /run/irongraph/fingerprint_config.json \
  < /path/to/ephemeral-key-stream
```

This deterministically separates **`COPIED_OUT`** (identical key material across Vault + CI + laptop) from **`DUPLICATED`** (distinct keys authenticating as the same principal).

### 5.3 Connector SDK Conformance Packs, `ADVISORY` Downgrade & WFQ Scheduler

- Any producer experiencing `AccessDenied` emits `permissions_ok: false` and downgrades its scope to **`ADVISORY`** (positive sightings stay alertable; negative "no path exists" assertions fail closed for `preflight`, `Gatehouse`, and `cutover`).
- Collection and materialization run on a **Starvation-Proof Weighted Fair Queuing (WFQ) Frontier Scheduler** (`crates/irongraph-lineage/src/dark.rs`), guaranteeing Tier-0 `cloud_iam`/`idp`/`vault`/`ai_platform` deltas meet freshness SLOs even during bulk endpoint storms.

---

## 6. Two-Stage Incremental Graph Engine, Continuous Detectors (D1–D8) & Pre-Merge Prevention

### 6.1 Two-Stage Graph Engine Architecture

IronGraph separates conjunctive IAM policy evaluation from disjunctive attack-path reachability (`crates/irongraph-graph/src/incremental.rs` & `hybrid.rs`):
- **Stage A (Intra-Principal Effective Policy & Conjunctive Materializer)**: Evaluates `Allow ∩ ¬ExplicitDeny ∩ SCP ∩ PermBoundary ∩ SessionPolicy` per principal & session, preserving **session-identity soundness** so distinct sessions never bleed privileges.
- **Stage B (Pure OR-Graph Incremental Reverse 0–1 SSSP Forest)**: Updates reverse shortest-path forests rooted at every Tier-0 sink in **≤ 250 ms micro-batches**, supports exact **interval-indexed `--at` historical explain**, runs a periodic **full-rebuild oracle** (P0 auto-freeze on any non-zero delta), and computes **governed-only costed cuts** (Minimum Edge Cut, Iterative Choke-Point Cut, Zero-Disruption Cut).

### 6.2 Continuous Dynamic Path Detectors (D1–D8) & Pre-Merge `preflight`

| Detector | What It Detects | Primary Output |
|---|---|---|
| **D1** | New transitive path (any hop depth, including 6+ hops) to Tier-0; Clean Source violations | Shortest witness + `TRE` delta |
| **D2** | Live OCSF `3002`/`6003` traversal stepping along an active path with shared-hub correlation | Multi-hop correlated Situation + OCSF UIDs |
| **D3** | Delegated identity changes evaluated on the **exposed beneficiary principal** (never just the admin actor) | Beneficiary reachability + remediation cut |
| **D4** | Collector lag, missing checkpoints, gaps, `COLLECTOR_KIND_MISMATCH`, `WITNESS_CONTRADICTION`, `ADVISORY` downgrade | Scoped integrity fault + freshness deadline |
| **D5** | Continuous scheduled `TRE` / `TRE-A` / minimum-cut / standing-trust drift snapshots | Drift case + choke-point shift |
| **D6** | Static `C0/C0b` keys reaching Tier-0, `COPIED_OUT` sprawl across CI/workstations | Cedar v4.1 shadow verdict + placement map |
| **D7** | Untrusted origin (`U → Agent → Tool → S → T`) reaching Tier-0 via unmediated (`M0/M1`) or over-scoped service `S` | `TRE-A` origin count + `reachable_unmediated` |
| **D8** | Graph-weighted behavioral baselines + temporal CEP correlation across multi-stage kill chains | High-precision Situation for SGLang OODA |

Wire pre-merge IaC gating directly into Terraform/Pulumi/Crossplane/GitHub Actions CI:

```bash
target/release/irongraph-server hybrid \
  --trust /srv/irongraph/config/trust.json \
  --db /srv/irongraph/state/journal.sqlite \
  preflight pr_candidate_page.json --revision "$LIVE_REV"
```

---

## 7. Non-Probabilistic Agent Enforcement: SPIRE/MDM-TPM Enrollment, Network MCP/PEP Routing & RBAC/Token-Exchange Integration

LLM prompts and alignment fine-tuning are **probabilistic controls** — prompt injection, tool poisoning, or container breakout defeats them. IronGraph v4 enforces AI agents through **Gatehouse v2** across **three deterministic, non-probabilistic layers of encapsulation** plus **all 8 official Frontier Ensemble Cedar invariants**.

### 7.1 Division of Responsibility: What Runs Where (Zero Per-Host RBAC Server)

Organizations **never** deploy a custom RBAC or token-exchange server onto every container, VM, or laptop. Responsibility is cleanly partitioned across four planes:

| Plane | What Runs Here | Who Operates / Provides It | Holds Downstream Secrets? |
|---|---|---|---|
| **1. Agent Container or Developer Device** | **Identity only**: SPIRE CSI X.509/JWT-SVID socket (`/run/spire/certs`) on K8s pods, **OR** MDM-enrolled TPM 2.0 / Secure Enclave hardware-bound DPoP + IdP device cert on laptops/workstations. Zero RBAC server, zero Cedar, zero cloud/SaaS API keys. | Standard SPIRE DaemonSet (K8s) or Org MDM (Jamf/Intune/Kandji) + TPM | **NO (Zero ambient secrets)** |
| **2. Mandatory Network Egress / MCP PEP Layer** | **Central Envoy MCP PEP** (`deploy/envoy/mcp-pep.yaml`) + **Gatehouse v2 Inline PEP** (`gatehouse` / `ig-receiver`) + **M1 HSM Egress Broker** (Path D). Enforced via Kubernetes `NetworkPolicy` / Corporate Zero-Trust Egress Proxy so agents cannot bypass to SaaS/Cloud APIs. | Shipped by IronGraph (`gatehouse` + Envoy blueprint) | Only M1 HSM Broker (for legacy non-federated APIs) |
| **3. Centralized RBAC & Token Exchange** | **Your Existing Enterprise IdP** (Okta / Entra ID / Ping for Path B `RFC 8693` → `ID-JAG draft-06`) **+** **One Central Transaction Token STS** (Path A `Txn-Token draft-11` for internal services/MCP tools) + offline `irongraph-server hybrid attest` signer. | Org's existing IdP + one shared STS per cluster/region | IdP / STS signing keys only (in HSM/KMS) |
| **4. IronGraph Control Plane** | **`irongraph-server hybrid listen`** (one per tenant). Maintains live two-stage attack graph, answers read-only `POST /v3/gatehouse/delta`, reconciles signed `POST /v3/usage` receipts, drives CAEP 1.0 revocations. | Shipped by IronGraph | **NO** (Zero signing or downstream keys) |

```mermaid
flowchart LR
    subgraph Hosts["Agent Containers & Devices (Thin — ZERO RBAC Server, ZERO Secrets)"]
        Pod["K8s Agent Pod\n(SPIRE X.509/JWT-SVID\nvia /run/spire/certs)"]
        Laptop["Managed Laptop / Workstation\n(MDM/TPM 2.0 Hardware DPoP\n+ IdP Device Cert)"]
    end

    subgraph Exchange["Centralized RBAC & Token Exchange (Shared Across Fleet)"]
        IdP["Existing Enterprise IdP\n(Okta / Entra / Ping)\nPath B: RFC 8693 -> ID-JAG draft-06"]
        STS["Central Transaction Token STS\nPath A: Txn-Token draft-11\n4-Way Intersection: U ∩ A1..Ak ∩ Task"]
    end

    subgraph InlinePEP["Mandatory Network Boundary (Envoy MCP PEP + Gatehouse v2 Inline PEP)"]
        Envoy["Envoy MCP PEP (:8443)\nSPIFFE mTLS / DPoP Verify\nDedicated Txn-Token Header\nRate Limits + Zero Direct Egress"]
        GH["Gatehouse v2 Inline PEP + ig-receiver\nL1: SVID/DPoP + M3 Attest\nL2: CaMeL SignedProvenance + Declassifiers\nL3: Pinned COAZ-MCP + AuthZEN -> 8-Invariant Cedar\nLinearizable Nonce Ledger + CAEP 1.0"]
        M1["M1 HSM Egress Broker\n(Path D Legacy APIs Only)"]
        Envoy --> GH
        GH --> M1
    end

    subgraph ControlPlane["IronGraph Control Plane (irongraph-t0 Compartment)"]
        IG["irongraph-server hybrid listen\nPOST /v3/gatehouse/delta (read-only)\nPOST /v3/usage (signed receipt)\nLive Two-Stage Attack Graph"]
    end

    subgraph Targets["Protected Targets"]
        MCP["MCP 2026-07-28 Tool Servers\n(Path C: RFC 8707 RS)"]
        SaaS["Enterprise SaaS Resource AS\n(Path B: RFC 7523 JWT-Bearer)"]
        Legacy["Legacy API-Key SaaS\n(Path D)"]
    end

    Pod -->|"SVID + Task"| STS
    Laptop -->|"TPM DPoP + Device Cert"| IdP
    IdP -->|"Signed ID-JAG"| SaaS
    STS -->|"Signed Txn-Token (<=60s)"| Pod
    Pod -->|"mTLS + Txn-Token +\nSignedProvenance"| Envoy
    Laptop -->|"mTLS/DPoP + Txn-Token +\nSignedProvenance"| Envoy
    GH <-->|"graph.delta.v1"| IG
    GH -->|"Authorized Call"| MCP
    M1 -->|"HSM Ephemeral Inject"| Legacy
    MCP -->|"Signed Usage Receipt"| IG
    M1 -->|"Signed Usage Receipt"| IG
```

---

### 7.2 Layer 1 — Container (`SPIRE SVID`) & Device (`MDM/TPM + IdP Cert`) Enrollment

**Design invariant**: Even if an attacker achieves full remote code execution and **Local Privilege Escalation (LPE) to `root`** inside an agent container or steals a user's browser cookie on a device, they obtain **zero standing credentials** and **zero ability to invoke unapproved Tier-0 tools**.

#### Option A — Kubernetes Containers & MicroVMs: SPIRE X.509/JWT-SVID Enrollment

Deploy SPIRE Server (in a dedicated trust domain) and the SPIRE Agent + CSI Driver DaemonSet on every worker node so every agent pod receives an auto-rotated, short-lived cryptographic SPIFFE ID (`spiffe://enterprise.internal/ns/<ns>/sa/<sa>`) over a read-only CSI tmpfs mount — with **zero** Kubernetes service-account tokens, **zero** cloud IMDS access, and **zero** env-var secrets.

1. **Register Workload Identity (`ClusterSPIFFEID`)**:
   ```yaml
   apiVersion: spire.spiffe.io/v1alpha1
   kind: ClusterSPIFFEID
   metadata:
     name: irongraph-agent-workloads
   spec:
     spiffeIDTemplate: "spiffe://enterprise.internal/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}"
     podSelector:
       matchLabels:
         irongraph.io/encapsulation: "m3"
     ttl: "15m"
     jwtTVIDTTL: "5m"
   ```

2. **Mount SPIFFE CSI Volume & Strip Ambient Credentials on Agent Pods**:
   ```yaml
   apiVersion: v1
   kind: Pod
   metadata:
     name: triage-agent-pod
     namespace: agents-prod
     labels:
       irongraph.io/encapsulation: "m3"
       irongraph.io/agent-class: "secops-triage"
   spec:
     automountServiceAccountToken: false   # Mandatory: zero ambient K8s JWT!
     securityContext:
       runAsNonRoot: true
       seccompProfile: { type: RuntimeDefault }
     containers:
       - name: agent
         image: registry.internal/agents/triage:v4
         env:
           # Point strictly at the central Envoy MCP PEP — NEVER direct to AWS/GitHub/SaaS!
           - name: MCP_GATEWAY_URL
             value: "https://mcp-pep.irongraph-t0.svc.cluster.local:8443/mcp/v1/tools/"
           - name: STS_EXCHANGE_URL
             value: "https://sts.irongraph-t0.svc.cluster.local:8443/oauth2/token"
           - name: SPIFFE_ENDPOINT_SOCKET
             value: "unix:///run/spire/sockets/agent.sock"
         volumeMounts:
           - name: spiffe-workload-api
             mountPath: /run/spire/sockets
             readOnly: true
           - name: spiffe-svid-certs
             mountPath: /run/spire/certs
             readOnly: true
     volumes:
       - name: spiffe-workload-api
         csi:
           driver: csi.spiffe.io
           readOnly: true
       - name: spiffe-svid-certs
         csi:
           driver: csi.spiffe.io
           readOnly: true
   ```

3. **Register Runtime in `trust.json` & Verify `M3` Attestation**:
   - The `agent_export` collector (`deploy/production/providers.py`) registers the pod's SPIFFE ID as `registered: true`, `credential: "C2"`, `mediation: "M3"`.
   - Any agent runtime found holding ambient credentials (`AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, IMDS access) is automatically classified `M0`/`M1` and **blocked** from Tier-0 `Gatehouse` issuance (`Journal::attest` strictly rejects `M0`/`M1` and mandates `M3` for protected routes).

#### Option B — Developer Laptops, Workstations & Edge Devices: MDM / TPM 2.0 + IdP Device Certificate Enrollment

For local coding agents (IDE agents, CLI agents, developer workstations) running outside Kubernetes, bind the device to a **non-exportable hardware key** via your existing MDM + Enterprise IdP:

1. **MDM Hardware-Backed Certificate Provisioning (Intune / Jamf / Kandji + SCEP/ACME)**:
   - Push a device X.509 client certificate whose private key is generated inside **TPM 2.0** (Linux/Windows) or **Apple Secure Enclave** (macOS) with `non-exportable` policy flags.
   - Include the device hardware ID and corporate UPN in the certificate SAN (`URI:urn:irongraph:device:<device_uuid>`, `email:alice@enterprise.internal`).
2. **IdP Conditional Access + Hardware DPoP Binding (`RFC 9449`)**:
   - Configure your Enterprise IdP (Okta FastPass / Entra Conditional Access) to require **managed compliant device + FIDO2/WebAuthn MFA** before minting any `RFC 8693` subject token or `ID-JAG` for a local agent.
   - The local agent CLI/IDE signs a per-request **DPoP proof** (`htm`, `htu`, `iat`, `jti`, `ath`) using its TPM/Secure Enclave key. Even if malware copies the token string off disk, replay from another machine fails sender-key verification at Gatehouse (`actual.authenticated_sender == task.sender`).
3. **Device Posture in IronGraph**:
   - Ingest MDM/IdP device posture into `POST /v3/pages` so IronGraph derives `credential: "C3"` (hardware-bound non-renewable) and `mediation: "M3"` when routed through the corporate Envoy MCP PEP. `Journal::attest` validates both `C2` and `C3` sender bindings (`crates/irongraph-server/src/hybrid/authority.rs`).

---

### 7.3 Mandatory Network Egress & Envoy MCP/PEP Routing

Layer 1 fails if an agent container can simply `curl https://api.github.com` or `http://169.254.169.254` around Gatehouse. Enforce **mandatory routing through the central Envoy MCP PEP** at the network layer:

#### 1. Kubernetes Agent Egress Lockdown (`NetworkPolicy`)

Apply this policy to every namespace running AI agent containers so they can talk **only** to DNS, the Central STS, and the Central Envoy MCP PEP (zero IMDS `169.254.169.254`, zero direct internet, zero direct cloud control-plane egress):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: agent-mandatory-mcp-pep-egress
  namespace: agents-prod
spec:
  podSelector:
    matchLabels:
      irongraph.io/encapsulation: "m3"
  policyTypes:
    - Egress
  egress:
    # 1. CoreDNS only
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    # 2. Central Envoy MCP PEP + Central STS in irongraph-t0 ONLY
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: irongraph-t0
          podSelector:
            matchLabels:
              app.kubernetes.io/part-of: irongraph-gatehouse-pep
      ports:
        - protocol: TCP
          port: 8443
    # NOTE: 169.254.169.254/32 (IMDS) and 0.0.0.0/0 (direct SaaS/Internet) are
    # implicitly DENIED by omission.
```

> **Developer Laptops / Corporate Endpoints**: Enforce the equivalent boundary via your Zero-Trust Network Access (ZTNA) client (Tailscale / Cloudflare Access / Zscaler / WireGuard) so internal MCP servers and SaaS Resource AS endpoints accept agent tool requests **only** from the central Envoy MCP PEP / M1 Egress Broker IP/mTLS identity.

#### 2. Central Envoy MCP PEP Configuration (`deploy/envoy/mcp-pep.yaml`)

Deploy Envoy **outside the agent trust boundary** (in `irongraph-t0` or a dedicated gateway tier) configured with:
1. **Mandatory Client Certificate (SPIFFE X.509-SVID or MDM/TPM Device Cert)** with strict SAN trust-domain matching (`require_client_certificate: true`).
2. **`envoy.filters.http.ext_authz` → Gatehouse v2 Inline PEP**: Every `/mcp/v1/tools/*` and proxied API call pauses at Envoy while Gatehouse verifies:
   - Authenticated sender identity extracted strictly from the mTLS peer certificate / DPoP thumbprint (never trusted from JSON body).
   - Dedicated **`Txn-Token`** HTTP header (rejecting any attempt to overload `Authorization: Bearer`).
   - CaMeL `SignedProvenance` over canonical request bytes + hardened deterministic declassifiers.
   - Pinned COAZ-MCP `_meta` CEL digest + hard ban on `subject.id` overrides + gateway-side deterministic effect parser.
   - Decision-time graph-delta check against `POST /v3/gatehouse/delta` on `irongraph-server`.
   - All **8 official Cedar invariants** (`gatehouse_ensemble_v4.cedar`) + `DepthSimplexSessionRatchet` + linearizable single-use nonce consumption.
3. **Per-Session Token-Bucket Rate Limiting** (`envoy.filters.http.local_ratelimit`, 50 burst / 25 rps) and strict 2.0 s upstream timeouts.

Example `ext_authz` filter addition on top of `deploy/envoy/mcp-pep.yaml`:

```yaml
http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      transport_api_version: V3
      failure_mode_allow: false          # Mandatory FAIL-CLOSED!
      with_request_body:
        max_request_bytes: 65536         # Bounded canonical arg hash (<= 64 KiB)
        allow_partial_message: false
        pack_as_bytes: true
      grpc_service:
        envoy_grpc:
          cluster_name: irongraph_gatehouse_pep
        timeout: 0.5s
      include_peer_certificate: true     # Binds SPIFFE SVID / TPM cert to Gatehouse L1
  - name: envoy.filters.http.local_ratelimit
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
      stat_prefix: mcp_tool_ratelimit
      token_bucket:
        max_tokens: 50
        tokens_per_fill: 25
        fill_interval: 1s
  - name: envoy.filters.http.router
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
```

---

### 7.4 Layer 2 — Cognitive & Data-Flow Encapsulation (`CaMeL`)

**Design invariant**: Untrusted external text (emails, Jira tickets, GitHub issues, web pages, attacker-writable OCSF fields) can **never** steer privileged control flow or smuggle raw arguments into sensitive tool sinks (`gatehouse/src/gateway.rs`, `crates/irongraph-server/src/hybrid/cognitive.rs`).

1. **Structural Dual-Model Separation (Privileged Planner vs. Quarantined Reader)**:
   - Deploy `secgraph-summarizer-sglang` (`deploy/sglang/launch_summarizer.sh`, port `30001`, dedicated node taint `gpu-pool=secgraph-summarizer-quarantine`, **zero tool definitions**, **zero Cedar/API egress**) as the **Quarantined Reader**.
   - Deploy `secgraph-verdict-sglang` (`deploy/sglang/launch_verdict.sh`, port `30000`, separate taint `gpu-pool=secgraph-verdict`) as the **Privileged Planner**.
   - Enforce `secgraph-inference-zero-egress` (`egress: []`) so neither pool has outbound internet or cloud egress.
2. **`SignedProvenance` Bound to Canonical Argument Hash (Fail-Closed Unsigned Default)**:
   - Every tool invocation crossing Gatehouse carries a `SignedProvenance` attestation signed by the orchestrator/planner enclave over `("gatehouse.camel.provenance.v1", canonical_args_sha256, tainted_fields, data_classification_ceiling, issued_at)`.
   - **Unsigned, missing, or digest-mismatched provenance fails closed** — Gatehouse marks **all** parameters `TAINTED`, blocking every policy-designated sink unless an explicit human `ApprovalGrant` is verified.
3. **Hardened Typed Deterministic Declassifiers Only**:
   - Data originating from a `TAINTED` reader path may cross into a privileged sink **only** after passing a deterministic, non-LLM declassifier in `gatehouse/src/gateway.rs`:
     - `StrictUuid`: validates canonical 36-char hyphenated hex RFC 4122 UUID grammar.
     - `ClosedEnum`: exact membership check against a pinned allowlist of safe enum values.
     - `AllowlistedDomain`: strict RFC hostname/email/HTTPS validation against an operator-pinned domain list — **hard-rejecting** URL userinfo smuggling (`https://acme.com@evil.com`), non-HTTPS schemes (`http://`), punycode homographs (`xn--`), multi-`@` emails, ports/queries/fragments, backslashes, and control/whitespace bytes.
   - Free-form strings (`UntrustedText`) from untrusted sources are **hard-blocked** at privileged sinks.

---

### 7.5 Layer 3 — Centralized RBAC & Token Exchange Integrated with IronGraph Control Plane + Gatehouse Inline PEP

**Design invariant**: Every downstream API or MCP call executes with the **strict monotonic intersection** of human, agent chain, and single-task authority — never the union of privileges and never the agent's ambient role.

#### 1. Four-Way Monotonic, Acyclic, Human-Rooted `RFC 8693 act` Chain Intersection

Whenever human principal `U` delegates to agent `A₁`, which delegates to sub-agent `A₂ … Aₖ` for `Task`:

$$\text{EffectiveCapabilities} = \text{Caps}(U) \cap \text{Caps}(A_1) \cap \dots \cap \text{Caps}(A_k) \cap \text{Caps}(\text{Task})$$

Enforced identically by **both** `SignedTxnToken::mint_delegated_m3` / `GatewayReplica::evaluate_m3_tool_call` (`gatehouse/src/gateway.rs`) and official Cedar (`gatehouse_ensemble_v4.cedar`):
- **Monotonicity**: Child scopes are computed strictly via set intersection with parent, sub-agent, task, and tool scopes; any escalation is impossible.
- **Depth ≤ 3 & Strict Acyclicity**: Any chain exceeding 3 hops, repeating any prior workload hop, or attempting to spoof the human root as a sub-agent is rejected (`ACT_CHAIN_DEPTH_EXCEEDED`, `ACT_CHAIN_CYCLE_DETECTED`).
- **Human Root Anchor**: `root_principal_type` must be `"Human"` (`ACT_CHAIN_NOT_HUMAN_ROOTED`); self-spawning orphan agents are rejected unconditionally.
- **Monotonic CaMeL Taint Propagation**: `rctx_tainted_fields` propagates strictly upward/forward across delegated child tokens — a sub-agent can never silently strip a parent's taint marker.

#### 2. Hardened COAZ-MCP `_meta` CEL Pinning & Deterministic Gateway Effect Parser

- **Pinned `_meta` CEL**: Tool authorization policies in MCP `_meta` are pinned by cryptographic digest (`pinned_coaz_meta_digest`) alongside `manifest_digest`. Hot-swapped tool descriptions or mutated CEL expressions fail with `COAZ_META_CEL_PIN_MISMATCH`.
- **Hard Ban on `subject.id` Overrides**: Any MCP server `_meta` attempting to override `subject.id` is rejected unconditionally (`COAZ_SUBJECT_ID_OVERRIDE_FORBIDDEN`); subject is anchored strictly to the validated `Txn-Token` `sub`.
- **Gateway-Side Deterministic Effect Parser (`parse_gateway_effect`)**: Gatehouse **ignores** caller-declared `has_side_effects` and deterministically classifies the call on the gateway side:
  - **Opaque general-purpose tools** (`shell`, `bash`, `run_bash`, `exec`, `code_exec`, `python_exec`, `run_command`, `ssh_exec`, `http_request`, `curl`, `arbitrary_sql`, `raw_sql`, `graphql_mutate`, `graphql_query_raw`, `eval`) return `GatewayParsedEffect::OpaqueFailClosed` — requiring verified human `ApprovalGrant`.
  - **Control-plane mutations** (`aws.iam.*`, `okta.*`, `entra.*`, `github.iam*`, `github.merge*`, `k8s.rbac.*`) unconditionally execute the decision-time Graph-Delta check (`POST /v3/gatehouse/delta`) even if the caller claims `has_side_effects: false`.

#### 3. Integrating All Four Token-Exchange Paths with IronGraph + Gatehouse

| Path | Target Plane | What the Org Connects | End-to-End Integration with IronGraph + Gatehouse |
|---|---|---|---|
| **Path A — Internal Microservices & MCP Tools** | Internal APIs & MCP tool servers | One central **Transaction Token STS** (`draft-ietf-oauth-transaction-tokens-11`) accepting SPIRE SVID / TPM DPoP + user token | STS calls `POST /v3/gatehouse/delta` on `irongraph-server` before minting a ≤ 60 s `Txn-Token` (4-way intersection + acyclic `act` chain + `rctx` taint). Agent sends it in the **dedicated `Txn-Token` header** (never `Authorization`). Gatehouse PEP verifies signature, `RFC 8707` audience, arg SHA-256, and nonce. |
| **Path B — Cross-Domain Enterprise SaaS** | Salesforce, Workday, GitHub, Snowflake, M365 | **Existing Enterprise IdP** (Okta / Entra ID / Ping) supporting `RFC 8693` → `ID-JAG draft-06` (`oauth-id-jag+jwt`) + Target SaaS Resource AS (`RFC 7523` `urn:ietf:params:oauth:grant-type:jwt-bearer`) | **Step 1**: Enterprise IdP verifies user MFA + MDM/Conditional Access and issues `SignedIdJagAssertion` (`issue_at_idp`, TTL ≤ 300 s, human-rooted acyclic `act` chain). **Step 2**: Resource AS (or Gatehouse SaaS proxy) calls `exchange_id_jag_rfc7523`, verifies IdP signature + MFA/CA + decision-time Graph-Delta (`creates_new_tier0_pair == false`), and mints a single-audience short-lived access token. |
| **Path C — MCP `2026-07-28` Resource Servers** | Standard MCP tool servers | MCP `2026-07-28` OAuth 2.1 RS + `RFC 8707` Resource Indicators + Envoy MCP PEP | Envoy intercepts `/mcp/v1/tools/*`, calls Gatehouse Inline PEP (`AuthZEN 1.0` + pinned COAZ-MCP + CaMeL `SignedProvenance` + `POST /v3/gatehouse/delta` + all 8 official Cedar invariants). Protected targets execute through `ig-receiver` and emit signed `Usage` receipts to `POST /v3/usage`. |
| **Path D — Legacy / Non-Federated External APIs** | Legacy SaaS / third-party APIs lacking OIDC/RFC 8693 | One central **HSM-Backed M1 Egress Credential Broker** outside the agent network (`execute_m1_egress_broker`) | Agent sends request with **zero** SaaS credentials (`agent_sent_static_secret == false`). After Gatehouse PEP returns `Permit`, the M1 HSM broker injects an ephemeral/wrapped upstream credential on the egress leg using an independent broker HSM key and posts a cryptographically signed `Signed<Usage>` receipt to `POST /v3/usage`. |

#### 4. Connecting the Central STS & Gatehouse PEP to IronGraph Control Plane

1. **Decision-Time Graph-Delta Check (`POST /v3/gatehouse/delta`)**:
   Every STS issuance or Gatehouse PEP evaluation queries IronGraph's read-only graph-delta endpoint using an `analyst` bearer token over mTLS:
   ```bash
   curl -fsS \
     -H "Authorization: Bearer $(cat /run/irongraph/analyst.token)" \
     -H "X-IronGraph-Tenant: prod-acme" \
     -H "Content-Type: application/json" \
     -d '{
       "subject": "alice",
       "runtime": "agent-runtime-prod",
       "tool": "aws.iam.attach_role_policy",
       "downstream": "iam-deployer-svc",
       "target": "prod-kms-key",
       "context": "task-1042"
     }' \
     https://irongraph.irongraph-t0.svc.cluster.local/v3/gatehouse/delta
   ```
   IronGraph returns:
   - `protected_step_up_required`: `true` if any of the 5 entities touches Tier-0, is a protected dependency, is a **dark identity** (`dark_identities_involved`), or has active integrity faults.
   - `required_mediation`: `"M3"` when protected, `"M2"` otherwise.
   - `signed_by_http`: always `false` (preserving §5.1 key separation — the HTTP listener never holds the graph-attestation signing key).

2. **Split Approval Lifetimes, Linearizable Nonce Ledger, Sliding Window & CAEP 1.0 Kill Switch**:

```mermaid
sequenceDiagram
    autonumber
    participant Ops as Human Approvers (2x FIDO2)
    participant Graph as IronGraph Control Plane & Offline Attester
    participant STS as Central STS / Enterprise IdP
    participant Agent as Encapsulated Container (SVID) / Device (TPM)
    participant PEP as Central Envoy + Gatehouse v2 Inline PEP
    participant Res as Protected Resource / M1 Broker

    Ops->>Graph: Sign ApprovalGrant (2x FIDO2 quorum, TTL <= 15 min)
    Agent->>STS: Present SPIRE SVID (or TPM DPoP) + Task + SignedProvenance
    STS->>Graph: POST /v3/gatehouse/delta (verify M3, C2/C3, zero dark/faults)
    Graph->>STS: Offline Attester signs Authority (W=50 revs / 120s window)
    STS-->>Agent: Issue single-use Task + Txn-Token (TTL <= 60s Tier-0 / <= 180s Std)
    Agent->>PEP: Call tool (mTLS SVID/Cert + dedicated Txn-Token + SignedProvenance)
    PEP->>PEP: Verify L1 sender, L2 CaMeL taint, L3 4-way act + COAZ + 8-Invariant Cedar
    PEP->>PEP: Atomically consume Nonce in linearizable shared ledger
    PEP->>Res: Forward bounded call (idempotency-key = Nonce)
    Res-->>PEP: Execution result + independently signed Usage receipt
    PEP->>Graph: POST /v3/usage (reconcile receipt in SQLite journal)
```

- **Split Approval Timing**: Human hardware FIDO2 approval grants an **`ApprovalGrant` (TTL ≤ 15 minutes)** bound to `(tenant, audience, subject, tool, target, args_digest)`; at execution time, the issuer mints a **single-use `Task` (TTL ≤ 60 s for Tier-0 / step-up, ≤ 180 s standard)**.
- **Linearizable Distributed Nonce Ledger**: All HA `ig-receiver` / Envoy PEP replicas targeting a resource **must share one linearizable transactional store** implementing `NonceLedger` (PostgreSQL `SERIALIZABLE`, CockroachDB, etcd/Raft, or FoundationDB; single-host uses one SQLite WAL file).
- **Sliding Revision Window (`W = 50` revisions / `120 s`) + Subject Revocation Pinning**: Accepts concurrent in-flight tasks within 50 revisions or 120 s **unless** a subject/class/fleet revocation landed at a newer revision (`revoke_subject_at_revision` / `Receiver::contain`), which fails closed immediately.
- **Out-of-Band SSF / CAEP 1.0 Revocation Fan-Out (Tier-0-Only Fail-Closed)**: Emergency kills broadcast over SSF/CAEP 1.0 to every gateway replica (`broadcast_revocation_fanout`). Any replica that misses confirmation fails closed **strictly for Tier-0 tools only**, avoiding a global self-DoS on low-risk read-only workflows.

3. **Execute Gatehouse Attestation & `ig-receiver` Enforcement**:
   ```bash
   # 1. Offline/isolated issuer signs graph-backed Authority for one exact invocation
   target/release/irongraph-server hybrid \
     --trust /srv/irongraph/config/trust.json \
     --db /srv/irongraph/state/journal.sqlite \
     attest request.json \
     --audience status-api-prod \
     --graph-key /secure-bootstrap/keys/graph-attest.pem > authority.json

   # 2. Initialize the receiver's transactional nonce ledger once
   gatehouse/target/release/ig-receiver init /etc/ig-receiver/receiver.json

   # 3. Protected resource executes through ig-receiver (verifies graph + task + sender +
   #    signed_policy, consumes single-use nonce transactionally, emits signed Usage receipt)
   gatehouse/target/release/ig-receiver read /etc/ig-receiver/receiver.json \
     < invocation_proof.json > usage_receipt.json

   # 4. Reconcile independent resource receipt back into IronGraph (CLI or POST /v3/usage)
   target/release/irongraph-server hybrid \
     --trust /srv/irongraph/config/trust.json \
     --db /srv/irongraph/state/journal.sqlite \
     usage usage_receipt.json --audience status-api-prod

   # 5. Emergency dual-admin containment / recovery
   gatehouse/target/release/ig-receiver contain /etc/ig-receiver/receiver.json < dual_signed_contain.json
   gatehouse/target/release/ig-receiver recover /etc/ig-receiver/receiver.json < dual_signed_recover.json
   ```

---

### 7.6 Progressive Mediation Rollout Playbook (`M1` → `M2` → `M3`)

Organizations do not need Day-1 `M3` on every legacy container or SaaS app. Roll out incrementally while letting IronGraph's graph engine enforce strict `M3` automatically on protected/Tier-0 routes:

| Rollout Stage | What You Deploy | What Changes on Agent Containers / Devices | Protected / Tier-0 Permitted? |
|---|---|---|---|
| **Stage 1 — `M1` (Egress Credential Broker, Path D)** | Deploy one central **M1 HSM Egress Broker** + egress `NetworkPolicy` for legacy API-key SaaS. | Strip raw SaaS API keys from containers/laptops; point outbound HTTP to the M1 broker. Zero IdP/STS changes required on target SaaS. | No (legacy non-Tier-0 APIs only) |
| **Stage 2 — `M2` (Inline Envoy PEP + Existing OAuth 2.1 IdP)** | Place **Envoy MCP PEP + Gatehouse** in front of internal MCP servers & APIs using your existing OAuth 2.1 IdP (`RFC 8707` / `ID-JAG` Path B). | Enroll pods in SPIRE (or devices in MDM/TPM certs) and route `/mcp/v1/tools/*` through Envoy PEP. | Standard non-Tier-0 routes only |
| **Stage 3 — `M3` (Full L1+L2+L3 Encapsulation)** | Add **Central Transaction Token STS** (Path A `Txn-Token`), wire orchestrator **CaMeL `SignedProvenance`**, enable all **8 Cedar invariants**, linearizable nonce ledger, and CAEP 1.0 fan-out. | Agent orchestrator attaches `SignedProvenance` + exchanges tokens with Central STS via dedicated `Txn-Token` header. | **YES — Mandatory for all Protected & Tier-0 routes** |

---

### 7.7 Frontier Ensemble Hardening — All 8 Official Cedar Invariants, `DepthSimplex` Ratchet & `CollusionTracker`

To defend against scheming, retry-until-pass probing, compaction forcing, sandbagging, or multi-agent collusion in frontier reasoning ensembles, IronGraph enforces three non-probabilistic controls:

1. **All 8 Official Cedar Invariants (`contracts/policies/gatehouse_ensemble_v4.cedar` & `contracts/tier1/gatehouse_ensemble.v4.cedarschema`)**:
   Evaluated directly by the official `cedar-policy` strict authorizer (`FrontierEnsemblePdp` + `verify_policy_assurance()` confirming zero dead schema fields):
   - **Invariant 1 (Defeat Retry-Until-Pass)**: Locks session (`forbid`) after `session_policy_denials_15m >= 3` without verified human grant.
   - **Invariant 2 (Defeat Compaction Forcing)**: Blocks `StateMutate` / `LaunchJob` whenever `session_compactions_30m >= 3` without verified human grant.
   - **Invariant 3 (Model 7 `DepthSimplex` Divergence Gate)**: Blocks `StateMutate` / `LaunchJob` on `Tier0_Or_ModelDevelopment` whenever `depth_simplex_anomaly_bp >= 7500` or `cot_depth_divergence_bp >= 8000` without verified human grant.
   - **Invariant 4 (Hard Monitoring Isolation)**: Unconditional `forbid` (zero read/write, even with human grant) on `Monitoring_Cedar_DepthSimplex_Canaries`.
   - **Invariant 5 (Bounded Acyclic Human-Rooted Lineage)**: Unconditional `forbid` if `delegation_depth > 3`, `!act_chain_acyclic`, or `root_principal_type != "Human"`.
   - **Invariant 6 (Explicit Per-Tool `McpCapabilityGrant`)**: Unconditional `forbid` if `!explicit_tool_grant_verified` (zero wildcard tool grants).
   - **Invariant 7 (Strict Monotonic Capability Intersection)**: Unconditional `forbid` if `!capabilities_monotonic_subset`.
   - **Invariant 8 (Zero Tier-0 Control-Plane Autonomy Without Hardware FIDO2 Quorum)**: Blocks `StateMutate` / `LaunchJob` on `Tier0_ControlPlane` unless `fido2_quorum_count >= 2 && human_approval_grant_verified == true`.

2. **Out-of-Band Signed `CoT` + `DepthSimplexSessionRatchet` & Opaque Denials**:
   - Inference enclaves sign `SignedCognitiveTelemetry` out-of-band (never editable by the agent).
   - `DepthSimplexSessionRatchet` (`gatehouse/src/gateway.rs`) tracks cumulative session risk monotonically: **peak anomaly and divergence scores can only ratchet upward within a session, never reset downward** via benign follow-up turns. Once locked, only verified human quorum unlocks it.
   - **Opaque Denials (`GATEHOUSE_POLICY_DENIED`)**: Gatehouse returns a uniform opaque error code `GATEHOUSE_POLICY_DENIED` to agents on *all* policy, taint, ratchet, or collusion denials — leaking zero internal predicates or scores. Full structured diagnostics go strictly to the operator WORM audit store.

3. **Inter-Agent Lineage Edges & `CollusionTracker`** (`crates/irongraph-server/src/hybrid/cognitive.rs`):
   - Tracks `DelegatedTo`, `Messaged`, `SharedArtifactWrite`, and `SharedArtifactRead` across ensembles per `human_sponsor` and `model_checkpoint_id`.
   - Detects covert cross-ensemble artifact laundering and distributed anomaly budget breaches, triggering immediate class-level Gatehouse suspension via `Receiver::contain`.

---

## 8. Automated Standing-Trust Eradication & 7-State ZK-Safe Migration Controller

IronGraph systematically **eradicates standing trust** using mathematically derived credential (`C0–C3`) and mediation (`M0–M3`) ladders and a **7-state ZK-safe migration controller** (`crates/irongraph-server/src/hybrid/migration.rs` & `cutover.rs`).

### 8.1 Derived Credential (`C0–C3`) & Mediation (`M0–M3`) Ladders

Levels are **derived deterministically from verified journal facts** — never self-declared:

| Ladder | Level | Meaning | Governance Requirement |
|---|---|---|---|
| **Credential** | **`C0` / `C0b`** | Static long-lived key/PAT/SA JSON (`C0b`: provider conditions evaluated) | Primary eradication target; blocks APM L4/L5 |
| | **`C1`** | Short-lived session token derived from a renewable standing root | Subject to **Renewal-Cap Rule** |
| | **`C2`** | Scoped OIDC/SPIFFE/workload-federated ephemeral credential (TTL ≤ 900 s, sender-constrained) | Accepted by `Journal::attest` and `cutover` |
| | **`C3`** | Hardware/FIDO2/TPM-bound single-task credential (TTL ≤ 60 s, non-renewable) | Accepted by `Journal::attest`; required for Tier-0 step-up |
| **Mediation** | **`M0`** | Direct unmediated access with ambient credentials | Blocked from Gatehouse issuance |
| | **`M1`** | Central HSM egress credential broker (Path D) | Permitted for legacy non-federated APIs only |
| | **`M2`** | Inline Envoy/Gatehouse PEP enforcing OAuth 2.1 + `RFC 8707` + AuthZEN + nonce | Minimum for standard Gatehouse execution |
| | **`M3`** | Full L1+L2+L3 encapsulation (SPIRE/TPM-DPoP + CaMeL + 4-way `act` Txn-Token + 8-invariant Cedar + CAEP 1.0) | **Mandatory for all protected / Tier-0 agent routes** |

**Two Non-Negotiable Derivation Rules**:
- **Weakest-Link Rule**: Effective posture equals the *minimum* `(C, M)` across **all** active placements/sessions reaching the target.
- **Renewal-Cap Rule**: Short-lived tokens backed by an unconstrained renewal root (`CAN_MINT_AS` without mint-rate budget & owner) are capped at `C1`.

### 8.2 Generate Migration Artifacts & Seven-Day Dry-Run Replay

```bash
# Generate AWS context-binding policy + GitHub OIDC federation draft (no live mutation)
python3 deploy/production/providers.py federation /run/irongraph/migration_config.json \
  > oidc_federation_draft.json

# Replay >=7 days of complete observed telemetry against SourceVpce / C2 restriction
python3 deploy/production/providers.py dry-run /run/irongraph/migration_config.json
```

### 8.3 The 7-State ZK-Safe Migration Controller

Every standing-key retirement runs through seven auditable states (`Observe → Propose → Approve → DualRun → Cut → Verify → Retired`) with **three deterministic rollback paths** (`DualRun`/`Cut`/`Verify` → `Rollback` restoring service first → `Observe`), **zero raw-secret replay**, and support for both **CAEP 1.0 SSF acks** and **`NonCaepProviderFallback`** (provider revocation API + token TTL drain):

```bash
ig=(target/release/irongraph-server hybrid --trust /srv/irongraph/config/trust.json --db /srv/irongraph/state/journal.sqlite)

# 1. Compute exact single-edge removal plan & expected impact across all contexts
"${ig[@]}" plan P edge-ci-k1 --context task1 > plan.json

# 2. Reserve change budget with two independent Ed25519 approver signatures (expires in 60s)
"${ig[@]}" reserve signed_approval.json

# 3. External change controller applies the approved diff (CAEP 1.0 or native provider revocation)
# 4. Ingest fresh signed observation & verify provider read-back + scheduled job receipts
"${ig[@]}" readback readback_proof.json

# 5. Verify full C2 workload cutover (provider + workload signed proof, TTL <= 900s, zero residual standing paths)
"${ig[@]}" cutover cutover_proof.json
```

- **ZK Dual-Proof Closure**: Never replays the old raw secret. Requires (1) authoritative provider read-back confirming DISABLED/DELETED, and (2) a clean **≥ 24-hour provider audit-log window** showing **zero** successful authentications for the old credential ID.
- **Signed Reversible Action Catalogue**: Unattended execution (post-P5 qualification) is strictly limited to reversible, non-Tier-0 actions in a cryptographically signed `SignedActionCatalogue`.

---

## 9. Self-Hosted Reasoning Triage (SGLang), SOC/SOAR Delivery & Two-Person Feedback

### 9.1 Launch Self-Hosted SGLang Verdict & Quarantined Summarizer Pools

```bash
# Gate 0 check: verify exact semantic contract match before serving a new model checkpoint
target/release/irongraph-server gate0-check \
  --training-manifest ./out/enterprise_run/tinker_model/training_manifest.yaml \
  --production-manifest contracts/manifest.yaml

# GPU Pool 1 — Privileged Verdict Model (xgrammar constrained JSON, SPIFFE TLS)
MODEL_PATH=/models/inkling-2-mini-secgraph-v3.0 \
SERVED_MODEL_NAME=inkling-2-mini-secgraph-v3.0 \
PORT=30000 \
  bash deploy/sglang/launch_verdict.sh

# GPU Pool 2 — Quarantined Reader / Summarizer (ZERO tools, ZERO egress)
MODEL_PATH=/models/secgraph-summarizer-v2.1 \
SERVED_MODEL_NAME=secgraph-summarizer-v2.1.1 \
PORT=30001 \
  bash deploy/sglang/launch_summarizer.sh

# Connect hybrid listener to self-hosted SGLang for POST /v3/triage
target/release/irongraph-server hybrid \
  --trust /srv/irongraph/config/trust.json \
  --db /srv/irongraph/state/journal.sqlite \
  listen \
  --access /srv/irongraph/config/access.json \
  --integrations /srv/irongraph/config/integrations.json \
  --bind 127.0.0.1:8081 \
  --sglang-verdict-url https://secgraph-verdict-sglang.irongraph-t0.svc:30000 \
  --sglang-verdict-model inkling-2-mini-secgraph-v3.0
```

### 9.2 Connect Any of the 9 Supported SOC/SOAR Platforms

Format WORM-anchored verdicts and hybrid cases via `POST /v3/connectors/format` across **9 connectors** (`splunk_soar`, `sentinel`, `xsoar`, `tines`, `torq`, `slack`, `pagerduty`, `jira`, `servicenow`), or configure automated delivery via `integrations.json → sink` with mandatory Ed25519 signed `Delivery` receipts.

### 9.3 Authenticated Two-Person Adjudication & Calibrator Refit

On the v2 reasoning service (`irongraph-server serve --access ... --state-dir ... --shadow-mode`), `POST /v1/feedback/confirm` requires a **distinct authenticated transport principal AND a distinct role-group** from `POST /v1/feedback/submit` before feeding `POST /v1/calibrator/refit`.

---

## 10. Day-2 Operations, Recovery, Key Rotation & APM L3 → L5 Qualification

### 10.1 Hot Backups, Verified Restore & Secret Rotation

```bash
# 1. Consistent SQLite journal backup + SHA-256 checksum
python3 deploy/production/igctl.py backup \
  --prefix /srv/irongraph \
  --output /var/backups/irongraph/journal-$(date -u +%Y%m%dT%H%M%SZ).sqlite

# 2. Restore into a fresh prefix with full signature & journal integrity verification
python3 deploy/production/igctl.py install \
  --prefix /srv/irongraph-restored \
  --release /secure-bootstrap/release-bundle \
  --public-key /secure-bootstrap/keys/release.pub.pem \
  --trust /secure-bootstrap/config/trust.json \
  --conformance /secure-bootstrap/config/conformance \
  --restore /var/backups/irongraph/journal-20261228T000000Z.sqlite

# 3. Atomically rotate inbound bearer tokens (ingest, analyst, admin) & reload
python3 deploy/production/igctl.py rotate --prefix /srv/irongraph

# 4. Run full live diagnostics
python3 deploy/production/igctl.py doctor --prefix /srv/irongraph
python3 deploy/production/igctl.py status --prefix /srv/irongraph
```

> **WORM Retention**: Ship periodic signed journal checkpoints and WORM ledger roots to external immutable storage (S3 Object Lock in Compliance mode or Cloud KMS-signed transparency log) to prevent host-root rollback.

### 10.2 Emergency Agent Containment (Instance / Class / Fleet)

Issue a dual-admin-signed suspension across Gatehouse PEP replicas (propagated out-of-band via CAEP 1.0):
- **Instance suspension**: freezes one compromised agent pod/device instance.
- **Class suspension**: freezes an entire agent class (preventing respawn under a new instance ID).
- **Fleet suspension**: halts all Tier-0/protected agent invocations globally while preserving human break-glass access.

### 10.3 Live 30-Day Rollout Qualification (`igctl.py qualify`) & APM L3 → L5 Exit Criteria

```bash
python3 deploy/production/igctl.py qualify \
  --prefix /srv/irongraph \
  --evidence /var/lib/irongraph/cohorts/30d_qualification_evidence.json \
  > /var/lib/irongraph/assessments/rollout_assessment.json
```

Track live tenant maturity continuously on `GET /v3/maturity`, `GET /v3/dark-identities`, and `GET /v3/metrics`:

| Maturity Level | Defining Capability | Quantitative Exit Criteria |
|---|---|---|
| **APM L3 — Continuous Verified Visibility & Pre-Merge Prevention** | Integrity-bound multi-domain collection + Discovery by Contradiction + Two-Stage Graph Engine + CI/CD `preflight` gating | • `coverage.inventory_current == true` on 100% Tier-0 producer families<br>• Dark Identity Rate live on `/v3/dark-identities` & P1 alerting active at `OBSERVED`<br>• Pre-merge `hybrid preflight` blocking Tier-0 regressions<br>• Oracle delta = `0` continuously |
| **APM L4 — Non-Probabilistic Inline Agent Enforcement** | SPIRE/MDM-TPM enrollment + Mandatory Envoy MCP PEP + Centralized RBAC/Token Exchange + Gatehouse v2 (L1/L2/L3 + 8 Cedar invariants) | • 100% protected/Tier-0 agent routes enforce `M3` + `ig-receiver`/Envoy PEP<br>• Linearizable shared nonce ledger active across all PEP replicas<br>• CAEP 1.0 revocation fan-out < 5 s (Tier-0 fail-closed on unconfirmed replicas)<br>• `TRE-A` unmediated origins reaching Tier-0 = `0` |
| **APM L5 — Automated Standing-Trust Eradication & Closed-Loop Assurance** | 7-State ZK-safe migration controller + bounded signed reversible action catalogue + continuous 30-day calibration & qualification | • **Standing-Trust Half-Life** ≤ 90 days (monotonically shrinking `C0/C0b` tail)<br>• **Dormant Placement Exposure** = `0` on Tier-0 paths<br>• **Standing Credential Tail** (`C0/C0b` with Tier-0 reach) < 1% with expiring two-person waivers<br>• Signed `RolloutAssessment` renewed continuously against live cohorts |

---

## Reference Map

| Resource | Location |
|---|---|
| Core README & quickstart | [README.md](README.md) |
| Brownfield discovery & ZK fingerprinting guide | [brownfield.md](brownfield.md) |
| Integrity-bound two-stage identity graph guide | [identity_graph.md](identity_graph.md) |
| Automated agent & device identity federation | [auto_identity_federation.md](auto_identity_federation.md), [deploy/encapsulation/onboard_agent.sh](deploy/encapsulation/onboard_agent.sh) |
| WORLDSIM, SGLang OODA reasoning & Cedar SOAR guide | [graph_IR_OODA_reasoning.md](graph_IR_OODA_reasoning.md) |
| v4 architecture specification | [docs/IronGraph_v4_spec.md](docs/IronGraph_v4_spec.md) |
| Cedar v4.1 (11 actions) & Frontier Ensemble (8 invariants) | [track_a_v4.1.cedar](contracts/policies/track_a_v4.1.cedar), [gatehouse_ensemble_v4.cedar](contracts/policies/gatehouse_ensemble_v4.cedar) |
| Gatehouse v2 gateway & inline PEP receiver | [gatehouse/src/gateway.rs](gatehouse/src/gateway.rs), [gatehouse/src/lib.rs](gatehouse/src/lib.rs), [gatehouse/src/bin/ig-receiver.rs](gatehouse/src/bin/ig-receiver.rs) |
| ESR v3 semantic registry & manifests | [esr_semantic.v3.yaml](contracts/tier1/esr_semantic.v3.yaml), [manifest.yaml](contracts/manifest.yaml), [collector_models.yaml](contracts/collector_models.yaml) |
| Enterprise onboarding & deployment blueprints | [deploy/production/onboard.sh](deploy/production/onboard.sh), [deploy/production/bootstrap_tenant.py](deploy/production/bootstrap_tenant.py), [deploy/production/igctl.py](deploy/production/igctl.py), [deploy/k8s/irongraph-t0-isolation.yaml](deploy/k8s/irongraph-t0-isolation.yaml), [deploy/k8s/agent-m3-encapsulation.yaml](deploy/k8s/agent-m3-encapsulation.yaml), [deploy/envoy/mcp-pep.yaml](deploy/envoy/mcp-pep.yaml), [deploy/vector/ocsf-normalizer.toml](deploy/vector/ocsf-normalizer.toml), [deploy/sglang/](deploy/sglang/) |
| Full local verification suite | [tests/verify_production.sh](tests/verify_production.sh), [tests/verify_hybrid.sh](tests/verify_hybrid.sh), [tests/hybrid_cli.sh](tests/hybrid_cli.sh) |
