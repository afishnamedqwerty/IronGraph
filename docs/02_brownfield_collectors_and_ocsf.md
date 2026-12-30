# 02. Deploying Brownfield Collectors, OCSF Telemetry Fabric & Zero-Knowledge Fingerprinting

> **Component:** All 8 `deploy/production/providers.py` Signed Collectors · Vector OCSF Normalizer · Format-Agnostic Cross-Account KMS `irongraph.fingerprint.v2` · Live WFQ Scheduler · Dark Identity Transitions & 7-State Migration Dry-Runs.
>
> **Back to Index:** [deploy.md](../deploy.md)

---

## 1. Zero-Knowledge Collection Boundary & Key Separation Rules

Every collector runs **inside the customer network boundary** as a read-only process holding **one dedicated Ed25519 producer key** bound 1:1 to `(producer, scope, kinds)` in `trust.json`:
1. **No Raw Secrets Leave the Collector:** High-entropy secrets (`API_KEY`, `PAT`, `OAUTH_REFRESH`, `JSON_SA_KEY`, `16..=65536` bytes) are canonicalized locally and hashed into a Tenant AWS KMS `HMAC_SHA_256` digest (`irongraph.fingerprint.v2`) before emitting any signed page.
2. **Transcript-Measured Coverage (`ApiTranscript`):** Collectors never hardcode `permissions_ok: true` or `all_pages: true`. Stripping any read scope or truncating pagination automatically downgrades the scope to `ConnectorAssurance::Advisory`.
3. **Zero Global Blindness on Unknowns:** Uninventoried principals or standalone sandboxes observed in authoritative logs create `DarkIdentityCase`s (`Role::Unclassified`) and **never** raise a global `INVALID_ASSERTION` fault.

---

## 2. Configuring All 8 Shipped Collector Adapters (`providers.py`)

[deploy/production/providers.py](../../deploy/production/providers.py) ships **8 production adapters**, each invoked with `python3 deploy/production/providers.py collect <collector-config.json>`:

| Adapter (`"adapter"`) | Source Family | What It Collects & Proves | Starter Schema / Reference |
|---|---|---|---|
| `aws_iam` | `cloud_iam` | Single-account AWS IAM users, access keys, last-used metadata, transcript-measured `ListAccessKeys` pagination & canary | [aws-iam.example.json](../../deploy/production/aws-iam.example.json) |
| `aws_org_iam` | `cloud_iam` | Multi-account AWS Organizations IAM role assumptions, SCP/perimeter enforcement transcripts (`irongraph.aws_org_iam.v1`) | `export_file` + `canary_file` |
| `idp_oauth` | `idp` | Okta / Entra ID OAuth consent grants, group memberships, AND **`federated_projects`** (anchors standalone cloud testing sandboxes authenticated via corporate IdP to Discovery by Contradiction) | `schema: "irongraph.idp_oauth.v1"` |
| `github_cicd` | `cicd` / `scm` | GitHub org/repo secret placements (by KMS HMAC MAC only), workflow consumers, Actions OIDC role trust (`irongraph.github_cicd.v1`) | `schema: "irongraph.github_cicd.v1"` |
| `vault_audit` | `vault` | HashiCorp Vault / Cloud Secrets Manager audit-device read/write events correlated by KMS HMAC MAC (`VAULTED_ONLY` vs. `COPIED_OUT`) | `schema: "irongraph.vault_audit.v1"` |
| `agent_export` | `ai_platform` / `endpoint` | Signed K8s SPIRE / endpoint MCP runtime & tool registrations (`graph-registration.json`) | `schema: "irongraph.agent_export.v1"` |
| `device_posture` | `endpoint` | MDM + TPM 2.0 / Apple Secure Enclave `ES256` DPoP enrollment exports (`device-posture-export.json` from [Guide 04](04_tpm_device_enrollment_and_hva_perimeter.md)) | `schema: "irongraph.device_posture_export.v1"` |
| `egress_dns_witness` | `endpoint` | Passive corporate ZTNA / proxy / DNS observations (`*.googleapis.com`, `*.amazonaws.com`, `*.azure.com`) catching unfederated credit-card / local-IAM shadow sandboxes as `DARK_SANDBOX_UNMONITORED` | `schema: "irongraph.egress_dns_witness.v1"` |

### Example Collector Config (`/etc/irongraph/collectors/idp-oauth.json`)

```json
{
  "adapter": "idp_oauth",
  "tenant": "prod-acme",
  "producer": "idp-oauth-corp",
  "scope": "idp:okta-prod",
  "endpoint": "https://irongraph.corp.internal/v3/pages",
  "signing_key": "/etc/irongraph/keys/idp-oauth-corp.pem",
  "bearer_token_file": "/etc/irongraph/tokens/ingest.token",
  "ca_bundle": "/etc/irongraph/tls/ca.crt",
  "client_cert": "/etc/irongraph/tls/collector.crt",
  "client_key": "/etc/irongraph/tls/collector.key",
  "state_file": "/var/lib/irongraph-collector/idp-oauth.seq",
  "export_file": "/var/spool/irongraph/idp-oauth-export.json"
}
```

### Example `egress_dns_witness` Export Input

```json
{
  "schema": "irongraph.egress_dns_witness.v1",
  "tenant": "prod-acme",
  "scope": "ztna:egress-dns",
  "observed_at": 1798675200,
  "permissions_ok": true,
  "all_pages": true,
  "covered_subjects": ["egress-dns-proxy"],
  "observations": [
    {
      "source_principal": "dev-laptop-42",
      "cloud_provider": "gcp",
      "target_host": "storage.googleapis.com",
      "observed_account_or_project": "standalone-eval-sandbox-77"
    }
  ]
}
```

Run any collector manually to verify signed admission:

```bash
python3 deploy/production/providers.py collect /etc/irongraph/collectors/idp-oauth.json
```

---

## 3. Scheduling Collectors: Systemd Timers vs. Live WFQ Frontier Scheduler

### Option A — Systemd Collector Timer (Edge Collector Hosts)

Install [deploy/production/collector.service](../../deploy/production/collector.service) and [deploy/production/collector.timer](../../deploy/production/collector.timer) per collector scope:

```bash
sudo cp deploy/production/collector.service /etc/systemd/system/irongraph-collector-iam.service
sudo cp deploy/production/collector.timer /etc/systemd/system/irongraph-collector-iam.timer
# Edit Environment=COLLECTOR_CONFIG=/etc/irongraph/collectors/aws-iam.json in the unit file
sudo systemctl daemon-reload
sudo systemctl enable --now irongraph-collector-iam.timer
```

### Option B — Live Closed-Loop WFQ Scheduling (`integrations.json`)

When collectors are registered under `integrations.json → sources`, `irongraph-server hybrid listen` dynamically recomputes each producer's poll interval after every cycle via `Journal::wfq_poll_interval_s` (`schedule_discovery_budget`):
- Producers adjacent to `Tier0ControlPlane` / `HighValueAsset` sinks or dark-identity clusters automatically accelerate down to `15 s`.
- Hard per-family WFQ ceilings prevent leaf starvation (`Idp`/`CloudIam <= 300 s`, `Cicd`/`Vault`/`AiPlatform`/`Scm <= 600 s`, `Saas`/`Endpoint`/leaf `<= 1800 s`).

---

## 4. Format-Agnostic Cross-Account KMS Fingerprinting (`irongraph.fingerprint.v2`)

To correlate credentials copied across Vault, GitHub CI, laptops, and standalone cloud test sandboxes **without ever sending raw secret bytes to IronGraph**, configure a Tenant AWS KMS HMAC key (`HMAC_SHA_256`):

```json
{
  "tenant": "prod-acme",
  "scheme": "v2",
  "format": "PAT",
  "kms_key_arn": "arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555"
}
```

```bash
printf '%s' "$CANDIDATE_SECRET" | python3 deploy/production/providers.py fingerprint /etc/irongraph/kms-fingerprint.json
```

- **Cross-Format & Cross-Account Equality:** Per-format canonicalizers run first (stripping `Bearer `, whitespace, and sorting JSON SA keys), while `format`, `provider`, `account`, and `version` are omitted from the `irongraph.fingerprint.v2` preimage. A Vault KV `API_KEY` and an endpoint `.env` `PAT` produce the **exact same 32-byte opaque MAC**.
- **Mixed-Version Fleet Guard:** During rolling `v1 → v2` collector upgrades, mixed-version joins automatically downgrade to `Advisory` rather than reporting zero sprawl.

---

## 5. OCSF Telemetry Normalization Fabric (Vector + Redpanda/Kafka)

Deploy [deploy/vector/ocsf-normalizer.toml](../../deploy/vector/ocsf-normalizer.toml) on edge collector nodes to normalize CloudTrail, GCP Audit, Azure Activity, Okta/Entra, GitHub, Kubernetes API, EDR, and data-plane read logs (`storage.objects.get`, `git-upload-pack`, `artifactregistry.download`) into canonical OCSF events:

```bash
# Validate Vector pipeline syntax & run against local Redpanda/Kafka brokers
vector validate --no-environment deploy/vector/ocsf-normalizer.toml
vector --config deploy/vector/ocsf-normalizer.toml
```

---

## 6. Dark Identity Triage & 7-State Migration Dry-Runs

```bash
# 1. Inspect open dark identities & empirical completeness metrics
curl --cert client.crt --key client.key --cacert ca.crt \
  -H "Authorization: Bearer $ANALYST_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  https://irongraph.corp.internal/v3/dark-identities

# 2. Record a durable dark-identity transition (persisted in SQLite dark_transitions across restarts)
curl -X POST --cert client.crt --key client.key --cacert ca.crt \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "X-IronGraph-Tenant: prod-acme" \
  -H "Content-Type: application/json" \
  -d '{"dark_id":"shadow-key-99","target_state":"CORRELATED","actor":"sec-analyst@corp.internal","evidence":"cloudtrail-evt-42","at":1798675200}' \
  https://irongraph.corp.internal/v3/dark-identities/transition

# 3. Synthesize AWS context-binding (C0b) + GitHub OIDC federation drafts (C1) & 7-day traffic dry-run
python3 deploy/production/providers.py federation /etc/irongraph/migration-iam.json
python3 deploy/production/providers.py dry-run /etc/irongraph/migration-iam.json
```

---

**Next Step:** Instrument Kubernetes agent workloads with SPIRE CSI and Swarm-Safe M3 in **[03. Kubernetes SPIRE CSI & Swarm-Safe M3](03_spire_k8s_and_swarm_m3.md)**.
