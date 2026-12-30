# 04. Deploying On-Device OS Enrollment (MDM + TPM 2.0 / Apple Secure Enclave `ES256` + `RFC 9449` DPoP) & Human `HighValueAsset` Perimeters

> **Component:** Track B Hardware-Bound Device Federation (`C3`/`M3`) for Local OS Agents, Developer Coding CLIs & Human Access to `HighValueAsset` Environments (Prod, Staging & Standalone `test_sandbox` AI Envs).
>
> **Back to Index:** [deploy.md](../deploy.md)

---

## 1. Zero-Ambient-Secret Workstation Audit

Before enrolling any developer laptop or VM host, verify the shell holds **zero** ambient static cloud/SaaS/LLM API keys (`AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_APPLICATION_CREDENTIALS`, etc.):

```bash
bash deploy/encapsulation/onboard_agent.sh audit-env
# Must exit 0 with: {"clean": true, "leaked_vars": []}
```

---

## 2. Provisioning Hardware Silicon Keys & MDM Device Certificates

IronGraph defaults to **ECDSA P-256 (`ES256`)** — natively supported in hardware silicon across 100% of Fortune 500 endpoints without software key wrappers (`EdDSA` remains optional).

| OS Platform | Hardware Security Module | Provisioning Path | Device SAN Requirement |
|---|---|---|---|
| **Linux** (Workstations / VMs) | Discrete / Firmware **TPM 2.0** (`/dev/tpmrm0`, `tpm2-pkcs11` / `tpm2-tss`) | Smallstep / ACME / SCEP device attestation | `URI:urn:irongraph:device:<uuid>` + `email:<upn>` |
| **macOS** | **Apple Secure Enclave** (`kSecAttrTokenIDSecureEnclave`) | Jamf Pro / Kandji ACME managed certificate payload | `URI:urn:irongraph:device:<uuid>` + `email:<upn>` |
| **Windows** | **TPM 2.0** via Microsoft Platform Crypto Provider (CNG) | Microsoft Intune SCEP / Cloud PKI | `URI:urn:irongraph:device:<uuid>` + `email:<upn>` |

### Example: Linux TPM 2.0 Non-Exportable P-256 Key Initialization

```bash
# Confirm TPM resource manager exists
ls -l /dev/tpmrm0

# Initialize PKCS#11 token backed by TPM 2.0 and generate a non-exportable P-256 DPoP key
tpm2_ptool init
tpm2_ptool addtoken --pid=1 --label="tpm2" --sopin="$SO_PIN" --userpin="$USER_PIN"
tpm2_ptool addkey --algorithm=ecc256 --label="tpm2" --key-label="irongraph-dpop" --userpin="$USER_PIN"
```

Configure your MDM (Intune / Jamf / Kandji / Smallstep) to issue a client mTLS certificate with `extendedKeyUsage = clientAuth` and `subjectAltName = URI:urn:irongraph:device:<device-uuid>,email:<user@corp.internal>` backed by the hardware key, writing the certificate to `/etc/irongraph/mdm/device_cert.pem`.

---

## 3. Enrolling the Device (`onboard_agent.sh device-tpm`)

### 3.1 Production Hardware Enrollment (`C3` / `M3`)

```bash
bash deploy/encapsulation/onboard_agent.sh device-tpm \
  --tenant prod-acme \
  --scope endpoints-prod \
  --device-id 550e8400-e29b-41d4-a716-446655440000 \
  --upn alice@enterprise.internal \
  --agent-class local-coding-agent \
  --key-alg ES256 \
  --vpc-sc-perimeter vpcsc-ai-crown-jewel-01 \
  --mcp-gateway https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/ \
  --idp-issuer https://idp.enterprise.internal \
  --sts-url https://sts.enterprise.internal:8443/oauth2/token \
  --cert /etc/irongraph/mdm/device_cert.pem \
  --dpop-key-handle "pkcs11:token=tpm2;object=irongraph-dpop;type=private" \
  --out-dir ~/.config/irongraph-agent
```

### 3.2 Local CI / Pre-Production Rehearsal (`--rehearsal`)

Generates an ephemeral P-256 (`ES256`) test certificate and executes an end-to-end `RFC 9449` DPoP sign/verify self-test (explicitly stamped `"rehearsal_only": true` and `"hardware_key_non_exportable": false` so it can never impersonate a real `C3` hardware endpoint):

```bash
bash deploy/encapsulation/onboard_agent.sh device-tpm \
  --tenant prod-acme \
  --device-id 550e8400-e29b-41d4-a716-446655440000 \
  --upn alice@enterprise.internal \
  --key-alg ES256 \
  --vpc-sc-perimeter vpcsc-ai-crown-jewel-01 \
  --mcp-gateway https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/ \
  --idp-issuer https://idp.enterprise.internal \
  --sts-url https://sts.enterprise.internal:8443/oauth2/token \
  --rehearsal \
  --out-dir /tmp/onboard-device-rehearsal
```

Generated files (`chmod 0600`):
- `encapsulation.json` — Local agent/CLI configuration pinning `dpop_key_jkt_sha256`, `dedicated_txn_token_header: "Txn-Token"`, `camel_signed_provenance_required: true`, and `human_ai_env_policy` covering `["prod", "staging", "test_sandbox"]` for `["TIER0_INFRA", "AI_IP_CROWN_JEWEL"]`.
- `device-posture-export.json` — Signed-ready export for `providers.py collect` (`adapter: "device_posture"`).

---

## 4. Ingesting Device Posture into the Identity Graph

Configure a `device_posture` collector pointing at your MDM/endpoint export spool and push into `POST /v3/pages` (see [Guide 02](02_brownfield_collectors_and_ocsf.md)):

```json
{
  "adapter": "device_posture",
  "tenant": "prod-acme",
  "producer": "mdm-device-posture",
  "scope": "endpoints-prod",
  "endpoint": "https://irongraph.corp.internal/v3/pages",
  "signing_key": "/etc/irongraph/keys/mdm-device-posture.pem",
  "bearer_token_file": "/etc/irongraph/tokens/ingest.token",
  "ca_bundle": "/etc/irongraph/tls/ca.crt",
  "client_cert": "/etc/irongraph/tls/collector.crt",
  "client_key": "/etc/irongraph/tls/collector.key",
  "state_file": "/var/lib/irongraph-collector/device-posture.seq",
  "export_file": "/var/spool/irongraph/device-posture-export.json"
}
```

```bash
python3 deploy/production/providers.py collect /etc/irongraph/collectors/device-posture.json
```

---

## 5. Enforcing Track B `C3` + Cloud VPC-SC `ENFORCED` Perimeters for Human `HighValueAsset` Access

Do **not** restrict Track B `C3` hardware authentication to AI agents. Any human accessing an environment tagged `SinkTier::HighValueAsset(_)` (model codebases, weights, eval harnesses, regulated PII, core source code, financial ledgers — **including standalone `test_sandbox` projects**) MUST traverse:

1. **Corporate ZTNA / Private Service Connect Egress** into a cloud-enforced perimeter (`GCP VPC Service Controls` / `AWS Org SCP + VPC Endpoints` / `Azure Private Link`) operating in **`enforcement_mode: "ENFORCED"`** (dry-run fails closed) with `external_public_api_blocked: true` and `egress_cross_org_blocked: true`.
2. **Inline PEP Verification (`POST /ext_authz/human-hva`)** on `ig_gatehouse_pep` (configured in [Guide 05](05_gatehouse_pep_envoy_and_receiver.md)), which runs `verify_human_hva_access()` proving:
   - Non-exportable `C3` TPM 2.0 / Apple Secure Enclave `ES256` DPoP + linearizable CAS single-use `jti`
   - Compliant MDM device posture (`mdm_compliant == true`)
   - Active `"ENFORCED"` VPC-SC perimeter (`source_ip_within_perimeter == true`, `external_public_api_blocked == true`, `egress_cross_org_blocked == true`)

**Result:** An external attacker with a stolen/exploited employee credential or session cookie is rejected before a single cloud API read or `git-upload-pack` succeeds — even on standalone testing sandboxes.

---

**Next Step:** Deploy Envoy and the standalone `ig_gatehouse_pep` inline PEP daemon in **[05. Gatehouse v2 Inline PEP, Envoy & `ig-receiver`](05_gatehouse_pep_envoy_and_receiver.md)**.
