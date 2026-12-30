# IronGraph v5.1 Deployment Guide Index

> **Modular, component-by-component installation and configuration guides for deploying IronGraph v5.1 in enterprise environments — from the cryptographically signed Identity Graph control plane to SPIRE/Swarm-M3 Kubernetes clusters, MDM/TPM hardware endpoints, Gatehouse v2 inline PEPs, multi-domain brownfield collectors, and self-hosted SGLang OODA reasoning.**

---

## 1. Deployment Order & Component Dependency Architecture

Deploy components in order from the authoritative control plane outward so every downstream collector, PEP, and reasoning pool anchors to verified keys and `trust.json` contracts:

```mermaid
flowchart LR
    C1["01. Identity Graph Control Plane\nirongraph-server + WAL SQLite\n+ NGINX mTLS + irongraph-t0"]
    C2["02. Brownfield Collectors & OCSF\n8 providers.py Adapters +\nVector OCSF + KMS fingerprint.v2"]
    C3["03. K8s SPIRE & Swarm-M3\nSPIRE CSI DaemonSet +\nIsolated Planner/Executor +\nCilium + Istio Ambient"]
    C4["04. On-Device MDM/TPM & HVA\nES256 TPM/Secure Enclave +\nRFC 9449 DPoP + VPC-SC"]
    C5["05. Gatehouse v2 & Envoy PEP\nig_gatehouse_pep + Envoy ext_authz +\nM1 HSM Broker + CAS Ledger"]
    C6["06. SGLang OODA, WORLDSIM & SOAR\nOMS v1.0 Gate 0 + SGLang Pools +\nv3 Feedback + 9 SOAR + Qualify"]

    C1 --> C2
    C1 --> C5
    C5 --> C3
    C5 --> C4
    C2 --> C6
    C1 --> C6
```

---

## 2. Component Installation & Configuration Guides

| # | Component Guide | What You Install & Configure | Primary Binaries / Scripts |
|---|---|---|---|
| **01** | **[Identity Graph Control Plane](deploy/01_identity_graph_control_plane.md)** | Toolchain, locked release builds, separated offline Ed25519 keys, `trust.json` (`Tier0ControlPlane` + `HighValueAsset`), `igctl.py` signed install, systemd service, NGINX mTLS, `irongraph-t0` K8s isolation, `TRUST_EPOCH` (Class A/B), `preflight`, backup/restore | `setup.sh`, `build.sh`, `onboard.sh`, `bootstrap_tenant.py`, `igctl.py`, `service.sh`, `nginx.conf.example` |
| **02** | **[Brownfield Collectors & OCSF Fabric](deploy/02_brownfield_collectors_and_ocsf.md)** | Vector OCSF normalizer + Redpanda/Kafka CDC, all **8 shipped collectors** (`aws_iam`, `aws_org_iam`, `idp_oauth`, `github_cicd`, `vault_audit`, `agent_export`, `device_posture`, `egress_dns_witness`), format-agnostic KMS `fingerprint.v2`, systemd timers, live WFQ scheduling, dark identity transitions & 7-state migration dry-runs | `providers.py`, `ocsf-normalizer.toml`, `collector.service`, `collector.timer` |
| **03** | **[Kubernetes SPIRE CSI & Swarm-Safe M3](deploy/03_spire_k8s_and_swarm_m3.md)** | SPIRE Server + SPIRE Agent & `csi.spiffe.io` DaemonSet, standard M3 encapsulation with physically isolated `*-planner` / `*-executor` compartments, and high-fanout **Swarm-Safe M3** (100–300 PARL/Gemini CLI/A2A workers over Cilium eBPF 1.20+ & Istio Ambient) | `onboard_agent.sh k8s-spire`, `render_k8s_spire.py`, `render_k8s_swarm_m3.py`, `agent-m3-encapsulation.yaml` |
| **04** | **[On-Device TPM/SE Enrollment & Human HVA Perimeters](deploy/04_tpm_device_enrollment_and_hva_perimeter.md)** | Zero-ambient-secret shell audit, MDM + native hardware `ES256` (Linux TPM 2.0, macOS Apple Secure Enclave, Windows TPM CNG) + `RFC 9449` DPoP enrollment, Cloud VPC-SC `ENFORCED` perimeter enforcement for human `HighValueAsset` access (including standalone `test_sandbox` AI envs), and `device_posture` ingestion | `onboard_agent.sh audit-env`, `onboard_agent.sh device-tpm`, `enroll_device_tpm.py`, `providers.py` |
| **05** | **[Gatehouse v2 Inline PEP, Envoy & `ig-receiver`](deploy/05_gatehouse_pep_envoy_and_receiver.md)** | Standalone `ig_gatehouse_pep` HTTP daemon (`PepConfig`), Envoy `ext_authz` mTLS gateway (`mcp-pep.yaml`), all 7 live PEP routes (`/ext_authz`, `/ext_authz/human-hva`, `/authzen/v1/evaluation`, `/oauth2/id-jag/exchange`, `/m1/egress`, `/ssf/caep/revoke`, `/health`), lineage DLP, distributed CAS `NonceLedger`, and `ig-receiver` | `ig_gatehouse_pep`, `ig-receiver`, `mcp-pep.yaml` |
| **06** | **[SGLang OODA, WORLDSIM, Calibrator & SOAR](deploy/06_sglang_ooda_worldsim_and_soar.md)** | 5-tier WORLDSIM dataset factory + G1–G9 + Tinker fine-tuning, Gate 0 + OpenSSF Model Signing (OMS) v1.0 (`safetensors`-only), dual isolated SGLang pools (`:30000`/`:30001`), unified v3 two-person feedback & calibrator refit, WORM ledger, 9 SOC/SOAR connectors, live red-team canaries, and 30-day `igctl.py qualify` | `run_enterprise_factory.sh`, `launch_verdict.sh`, `launch_summarizer.sh`, `live_redteam_canary.py`, `igctl.py qualify` |

---

## 3. Prerequisites & 5-Minute Local Verification Rehearsal

Before touching staging or production infrastructure, verify your build host and run the complete local production rehearsal (zero live cloud credentials required; boots in shadow-only mode):

```bash
# 1. Verify Rust, OpenSSL, systemd, and Python toolchain (.venv)
bash deploy/production/setup.sh
source .venv/bin/activate

# 2. Build locked release binaries (irongraph-server, ig_gatehouse_pep, ig-receiver)
#    and execute startup formal assurance (57 ESR kinds, Cedar v4.1, 8 Frontier invariants, 4 symbolic theorems)
bash deploy/production/build.sh

# 3. Run the complete local production acceptance rehearsal + scheduled red-team canary
bash tests/verify_production.sh
python3 tests/live_redteam_canary.py
```

> **Shadow-First Guarantee:** IronGraph unconditionally boots with `shadow_only = true` and `autonomy_enabled = false`. Autonomous non-Tier-0 containment remains disabled until a real 30-day customer cohort passes `igctl.py qualify` (see [Guide 06](deploy/06_sglang_ooda_worldsim_and_soar.md)).

---

## 4. Companion Architecture Specifications

- **Master v5 / v5.1 Specification:** [Irongraph_v5_spec.md](Irongraph_v5_spec.md) & [revisions.md](../revisions.md)
- **Component Deep-Dive Guides:** [identity_graph.md](identity_graph.md) · [brownfield.md](brownfield.md) · [auto_identity_federation.md](auto_identity_federation.md) · [graph_IR_OODA_reasoning.md](graph_IR_OODA_reasoning.md)
