# IronGraph v4 Automated Identity Federation: Containers (SPIRE SVID), On-Device OS Hosts (MDM/TPM + DPoP), IdP/Token Exchange & Live Identity Graph

> **Eliminating standing trust and Local Privilege Escalation (LPE) blast radius across every AI agent runtime — without running per-host RBAC servers, without distributing static API keys, and with full cryptographic lineage into the live IronGraph Identity Graph.**

---

## Table of Contents

1. [Core Principle: Identity-Only Hosts, Centralized Enforcement & Zero Ambient Secrets](#1-core-principle-identity-only-hosts-centralized-enforcement--zero-ambient-secrets)
2. [Track A — Automated Container Federation (Kubernetes SPIRE Server + CSI Driver)](#2-track-a--automated-container-federation-kubernetes-spire-server--csi-driver)
3. [Track B — Automated On-Device OS Federation (MDM + TPM 2.0 / Secure Enclave + RFC 9449 DPoP)](#3-track-b--automated-on-device-os-federation-mdm--tpm-20--secure-enclave--rfc-9449-dpop)
4. [Three-Layer Encapsulation & Centralized IdP / Token Exchange (All 4 Protocol Paths)](#4-three-layer-encapsulation--centralized-idp--token-exchange-all-4-protocol-paths)
5. [Closed-Loop Integration with the Live IronGraph Identity Graph](#5-closed-loop-integration-with-the-live-irongraph-identity-graph)
6. [Refactored Enterprise Onboarding Toolkit (`deploy/encapsulation/`)](#6-refactored-enterprise-onboarding-toolkit-deployencapsulation)
7. [Cryptographic Verification & Reference Map](#7-cryptographic-verification--reference-map)

---

## 1. Core Principle: Identity-Only Hosts, Centralized Enforcement & Zero Ambient Secrets

Traditional agent deployments break down under prompt injection or container/host Local Privilege Escalation (LPE) because the agent runtime holds **ambient credentials** (`AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, service account JSONs, or cloud IMDS access) and enforces guardrails inside the same compromised process.

IronGraph v4 separates **identity provenance** from **authorization and secret custody** across four non-overlapping planes:

| Plane | What Lives Here | Cryptographic Proof Emitted | Holds Downstream SaaS/Cloud Secrets? |
|---|---|---|---|
| **Agent Container (K8s / MicroVM)** | **SPIRE CSI tmpfs SVID only** (`/run/spire/certs`, `/run/spire/sockets`) | Auto-rotated X.509-SVID (`≤ 15 m`) + JWT-SVID (`≤ 5 m`) (`C2`) | **No** (`automountServiceAccountToken: false`, IMDS blocked) |
| **On-Device OS Host (Laptop / Workstation)** | **MDM Device Cert + TPM 2.0 / Secure Enclave Hardware Key only** | Client mTLS cert (`urn:irongraph:device:<uuid>`) + per-request `RFC 9449` DPoP (`ES256` P-256 default or `EdDSA`, `C3`) | **No** (hardware key is non-exportable; zero static env keys) |
| **Central IdP / STS & Envoy + `ig-gatehouse-pep`** | Existing Enterprise IdP (`Okta`/`Entra`/`Ping`) + Central STS + Envoy MCP PEP + standalone `ig-gatehouse-pep` HTTP daemon + 8-Invariant Cedar + Distributed Linearizable CAS Nonce Ledger | `Txn-Token draft-11`, `ID-JAG draft-06`, `RFC 7523`, `Signed<Usage>` | Only Path D M1 HSM Egress Broker (`/m1/egress`, for legacy non-federated APIs) |
| **IronGraph Control Plane (`irongraph-t0`)** | Signed SQLite Lineage Journal + Two-Stage Graph Engine + D1–D8 + Discovery by Contradiction + 7-State Migration Controller | Read-only `POST /v3/gatehouse/delta`, offline `Authority` attestations, `POST /v3/usage` reconciliation | **No** (zero signing or downstream keys in HTTP workers) |

**Result**: Even if an attacker achieves `root` inside an agent pod or copies a token string off a developer laptop, there are **zero static secrets to exfiltrate**, **zero direct network paths to cloud/SaaS APIs**, and **zero ability to mint or replay sender-constrained credentials** from another host.

---

## 2. Track A — Automated Container Federation (Kubernetes SPIRE Server + CSI Driver)

For containerized LLM agents, orchestrators, and autonomous CI/CD runners, IronGraph delegates workload identity lifecycle completely to **SPIRE** — eliminating manual certificate issuance, static K8s secrets, and long-lived IAM keys.

```mermaid
sequenceDiagram
    autonumber
    participant Kube as Kubelet & Node Attestor
    participant SpireS as SPIRE Server (Dedicated Trust Domain)
    participant SpireA as SPIRE Agent + CSI Driver (DaemonSet)
    participant Pod as Hardened M3 Agent Pod (Zero Secrets)
    participant Envoy as Central Envoy MCP PEP (:8443)
    participant GH as Gatehouse v2 Inline PEP

    Kube->>SpireS: Node Attestation (AWS IID / GCP IIT / Azure MSI / PSAT)
    SpireA->>Kube: Workload Attestation (Pod UID, NS, SA, Labels, Image Digest)
    SpireS-->>SpireA: Issue X.509-SVID (TTL <= 15m) + JWT-SVID (TTL <= 5m)
    SpireA->>Pod: Project read-only CSI tmpfs (/run/spire/certs & /run/spire/sockets)
    Pod->>Envoy: Mutual TLS handshake (X.509-SVID) + Dedicated Txn-Token + SignedProvenance
    Envoy->>GH: Fail-closed ext_authz (peer X.509-SVID + canonical args <= 64 KiB)
    GH->>GH: verify_layer1_encapsulation(SpireContainerSvid) -> C2 / M3
```

### Enforced Container Federation Invariants

Verified at render time by [render_k8s_spire.py](../deploy/encapsulation/render_k8s_spire.py) and at runtime by `verify_layer1_encapsulation` in [gatehouse/src/gateway.rs](../gatehouse/src/gateway.rs):

1. **Physically Isolated Layer 2 Planner Enclave (Resolving the L1/L2 LPE Paradox)**:
   - Every `M3` container deployment ([render_k8s_spire.py](../deploy/encapsulation/render_k8s_spire.py)) splits into two non-overlapping SPIFFE identities with zero shared `/proc` or writable secret mounts:
     - **Privileged Planner Enclave (`spiffe://<domain>/ns/<ns>/sa/<name>-planner`)**: Holds the ephemeral Ed25519 `SignedProvenance` signing key in non-dumpable memory (`PR_SET_DUMPABLE=0`), never mounts `/workspace`, and never executes untrusted tools.
     - **Untrusted Tool-Execution Container (`spiffe://<domain>/ns/<ns>/sa/<name>-executor`)**: Runs the agent harness/CLI and holds **zero** provenance signing keys.
   - `SignedProvenance::verify_planner_isolation` in [gatehouse/src/gateway.rs](../gatehouse/src/gateway.rs) pins `provenance.signer_spiffe_id` strictly to `*-planner`, rejecting any self-signed proof forged by a compromised `*-executor` pod.
2. **Strict SPIFFE Trust-Domain & Identity Binding**:
   - Every container receives a deterministic identity: `spiffe://<trust_domain>/ns/<namespace>/sa/<service_account>`.
   - `ClusterSPIFFEID` selects exclusively pods labeled `irongraph.io/encapsulation: "m3"` and pins `ttl <= 15m` (900 s) for X.509-SVIDs and `jwtTVIDTTL <= 5m` (300 s) for JWT-SVIDs.
2. **Zero Ambient Cloud or Cluster Credentials**:
   - `automountServiceAccountToken: false` on both the `ServiceAccount` and `PodSpec` (zero mounted K8s JWTs).
   - `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`.
   - `render_k8s_spire.py` and `verify_layer1_encapsulation` reject any forbidden ambient secret variable (`AWS_ACCESS_KEY_ID`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, etc.).
3. **Mandatory Network Egress Lockdown (`NetworkPolicy`)**:
   - Agent namespaces permit egress **exclusively** to `kube-system` CoreDNS (`53/UDP,TCP`) and `irongraph-t0` pods labeled `app.kubernetes.io/part-of: irongraph-gatehouse-pep` on port `8443/TCP`.
   - Cloud metadata endpoints (`169.254.169.254/32` IMDS) and direct internet/SaaS egress (`0.0.0.0/0`) are implicitly denied by omission — making Envoy + Gatehouse non-bypassable even after container LPE.
4. **Derived Identity Graph Posture**:
   - Enrolled SPIRE containers automatically enter the IronGraph Identity Graph as `credential: "C2"` (federated, short-lived, sender-constrained via mTLS SVID) and `mediation: "M3"`.

---

## 3. Track B — Automated On-Device OS Federation (MDM + TPM 2.0 / Secure Enclave + RFC 9449 DPoP)

Developer IDE agents, local coding CLIs, and endpoint copilot runtimes execute outside Kubernetes on Linux, macOS, and Windows hosts. Instead of handing laptops long-lived PATs or `~/.aws/credentials`, IronGraph anchors every on-device OS instance to **non-exportable hardware silicon** via your existing MDM and Enterprise IdP.

```mermaid
sequenceDiagram
    autonumber
    participant MDM as Enterprise MDM (Intune / Jamf / Kandji)
    participant TPM as Device Hardware Silicon (TPM 2.0 / Secure Enclave)
    participant Agent as Local OS Agent CLI / IDE (Zero Static Keys)
    participant IdP as Enterprise IdP (Okta / Entra / Ping)
    participant Envoy as Central Envoy MCP PEP (:8443)
    participant GH as Gatehouse v2 Inline PEP + Nonce Ledger

    MDM->>TPM: ACME/SCEP hardware keygen (non-exportable) + Device Cert (SAN: urn:irongraph:device:<uuid>)
    Agent->>IdP: Device Cert + FIDO2/WebAuthn MFA + DPoP Proof (jkt = sha256(TPM pub))
    IdP-->>Agent: Short-lived Subject Token / ID-JAG bound to cnf.jkt
    Agent->>TPM: Sign per-request RFC 9449 DPoP (htm, htu, iat, jti, ath, jkt)
    Agent->>Envoy: mTLS Device Cert + DPoP header + Dedicated Txn-Token + SignedProvenance
    Envoy->>GH: Fail-closed ext_authz (peer cert + DPoP + args)
    GH->>GH: verify_layer1_encapsulation(DeviceTpmDpop) + consume jti -> C3 / M3
```

### Hardware Key Backends Supported

| OS Platform | Hardware Security Module | Hardware Signature Algorithm | MDM Provisioning Mechanism | Backend Tag |
|---|---|---|---|---|
| **Linux** (Workstations / VMs) | Discrete / Firmware **TPM 2.0** (`/dev/tpmrm0`, `tpm2-pkcs11` / `tpm2-tss`) | **`ES256` (ECDSA P-256)** native default (TCG PC Client Profile); `EdDSA` optional | SCEP / ACME / Smallstep device attestation | `TPM2.0` |
| **macOS** | **Apple Secure Enclave** (Keychain `kSecAttrTokenIDSecureEnclave`) | **`ES256` (ECDSA P-256)** native hardware silicon | Jamf / Kandji ACME managed certificate payload | `APPLE_SECURE_ENCLAVE` |
| **Windows** | **TPM 2.0** via Microsoft Platform Crypto Provider (CNG) | **`ES256` (ECDSA P-256)** native default | Microsoft Intune SCEP / Cloud PKI | `WINDOWS_TPM_CNG` |

### Enforced On-Device Federation Invariants

Verified locally by [enroll_device_tpm.py](../deploy/encapsulation/enroll_device_tpm.py) (`--key-alg ES256` default) and cryptographically at Gatehouse by `HardwarePublicKey` (`Es256P256` / `Ed25519`), `SignedDpopProof::sign_es256` / `verify_with_key`, `DeviceTpmAttestation::es256_public_key`, and `verify_layer1_encapsulation` in [gatehouse/src/gateway.rs](../gatehouse/src/gateway.rs):

1. **Non-Exportable Hardware Key (`ES256` P-256 Default) & MDM Compliance**:
   - The device's ECDSA P-256 (`ES256`) private key is generated natively inside TPM 2.0 / Apple Secure Enclave (supported across 100% of Fortune 500 endpoint silicon without requiring software Ed25519 wrappers) and cannot be exported (`hardware_key_non_exportable == true`).
   - The client X.509 certificate embeds `URI:urn:irongraph:device:<uuid>` and corporate UPN in its Subject Alternative Name (SAN), enforced by Envoy (`match_typed_subject_alt_names`) and Gatehouse.
   - Any device failing MDM compliance (`mdm_compliant == false`) or using an exportable software key fails closed immediately.
2. **Per-Request `RFC 9449` DPoP Proof & Distributed Linearizable CAS Anti-Replay**:
   - Every token exchange and tool call carries a freshly signed `dpop+jwt` proof (`ES256` or `EdDSA`) binding:
     - `htm` (HTTP method) & `htu` (exact HTTPS endpoint URI)
     - `ath` (SHA-256 of the presented access/transaction token)
     - `jkt` (SHA-256 thumbprint of the hardware public key — compressed SEC1 P-256 or Ed25519)
     - `iat` (`|now - iat| <= 60 s`) & single-use `jti`
   - Gatehouse consumes `jti` atomically through a linearizable CAS `NonceLedger` ([gatehouse/src/lib.rs](../gatehouse/src/lib.rs): `LinearizableCasStore`, `ExternalCasNonceLedger<S>`, and `SharedAtomicCasStore` supporting multi-replica etcd/Redis/FoundationDB `put_if_absent` backends). Replaying a proof across any PEP replica or stealing the token onto a second machine without the TPM chip fails closed instantaneously.
3. **Zero-Trust Egress Routing**:
   - Corporate ZTNA (Tailscale / Cloudflare Access / Zscaler / WireGuard) routes `/mcp/v1/tools/*` and SaaS broker traffic exclusively through the Central Envoy MCP PEP; target internal MCP servers reject direct laptop IPs.
4. **Derived Identity Graph Posture**:
   - Enrolled TPM/Secure-Enclave devices enter the live Identity Graph via `providers.py collect` (`adapter: "device_posture"`) as `credential: "C3"` (hardware-bound, non-renewable) and `mediation: "M3"`.

---

## 4. Three-Layer Encapsulation & Centralized IdP / Token Exchange (All 4 Protocol Paths)

Once Layer 1 establishes cryptographic workload/device provenance (`C2` SPIRE SVID or `C3` TPM+DPoP), every agent call flows through **Layer 2 (`CaMeL`)** and **Layer 3 (Centralized RBAC & Token Exchange)** — unifying all four enterprise protocol paths into one deterministic policy plane:

```mermaid
flowchart LR
    subgraph L1["Layer 1: Federated Identity (Zero Ambient Secrets)"]
        K8s["K8s Agent Pod\nSPIRE X.509/JWT-SVID (C2)"]
        Dev["On-Device OS Host\nMDM/TPM Cert + RFC 9449 DPoP (C3)"]
    end

    subgraph L2["Layer 2: Cognitive / Data-Flow (CaMeL)"]
        Prov["Planner Enclave Signs SignedProvenance\n(canonical_args_sha256 + tainted_fields)\nHardened Declassifiers: StrictUuid / ClosedEnum / AllowlistedDomain"]
    end

    subgraph Exchange["Layer 3: Centralized RBAC & 4 Token-Exchange Paths"]
        PathA["Path A: Internal & MCP\nCentral STS -> Txn-Token draft-11\n4-Way Intersection: U ∩ A1..Ak ∩ Task\nDedicated Txn-Token Header"]
        PathB["Path B: Enterprise SaaS\nExisting IdP (Okta/Entra/Ping)\nRFC 8693 -> ID-JAG draft-06\n-> SaaS Resource AS RFC 7523"]
        PathC["Path C: MCP 2026-07-28 RS\nRFC 8707 + Pinned COAZ-MCP _meta\n+ AuthZEN 1.0 -> 8-Invariant Cedar"]
        PathD["Path D: Legacy Non-Federated APIs\nCentral M1 HSM Egress Broker\nZero Agent Secret + Signed Usage"]
    end

    subgraph Control["IronGraph Control Plane (irongraph-t0)"]
        Graph["Two-Stage Attack Graph\nPOST /v3/gatehouse/delta (read-only)\nPOST /v3/usage (signed receipt)\nSSF/CAEP 1.0 Revocation Fan-Out"]
    end

    K8s --> Prov
    Dev --> Prov
    Prov --> PathA
    Prov --> PathB
    PathA --> PathC
    PathC --> PathD
    PathA <-->|"graph.delta.v1"| Graph
    PathB <-->|"creates_new_tier0_pair?"| Graph
    PathC <-->|"graph.delta.v1 + Usage"| Graph
    PathD -->|"Signed Usage Receipt"| Graph
```

### How Federation Connects to Your Existing IdP & STS

1. **Path A — Internal Services & MCP Tools (`Txn-Token draft-11`)**:
   - The agent presents its **SPIRE JWT-SVID** (container) or **TPM Device Cert + DPoP + Human Subject Token** (on-device) to your **Central Transaction Token STS**.
   - Before minting, the STS queries `POST /v3/gatehouse/delta` on IronGraph to verify zero dark-identity involvement, zero integrity faults, and whether `M3` step-up is required.
   - The STS mints a `<= 60 s` `SignedTxnToken` computing the strict **4-way monotonic intersection**:
     $$\text{Caps}_{\text{eff}} = \text{Caps}(U) \cap \text{Caps}(A_1) \cap \dots \cap \text{Caps}(A_k) \cap \text{Caps}(\text{Task})$$
     enforcing `act_chain` depth `<= 3`, strict acyclicity, `"Human"` root anchor, and monotonic CaMeL `rctx` taint propagation.
   - The agent transmits the token strictly in the **dedicated `Txn-Token` header** (never `Authorization`).

2. **Path B — Cross-Domain Enterprise SaaS (`RFC 8693` → `ID-JAG draft-06` → `RFC 7523`)**:
   - For SaaS targets (Salesforce, Workday, Snowflake, GitHub, M365), your **existing Enterprise IdP** (Okta / Entra ID / Ping) stays the central broker — no agent ever inherits a human browser cookie wholesale:
     - **Step 1 (IdP `RFC 8693`)**: IdP verifies human FIDO2 MFA + MDM/SPIRE workload identity + Conditional Access and issues a signed `ID-JAG` (`typ: "oauth-id-jag+jwt"`, `draft-06`, TTL `<= 300 s`, human-rooted acyclic `act` chain) via `SignedIdJagAssertion::issue_at_idp`.
     - **Step 2 (Resource AS `RFC 7523`)**: Target Resource AS (or Gatehouse SaaS proxy) calls `exchange_id_jag_rfc7523` (`urn:ietf:params:oauth:grant-type:jwt-bearer`), verifies the IdP signature, audience, MFA/CA assertions, and decision-time Graph-Delta (`creates_new_tier0_pair == false`), and issues a single-audience short-lived access token.

3. **Path C — MCP `2026-07-28` Resource Servers (`RFC 8707` + Pinned COAZ-MCP + `AuthZEN 1.0` → 8-Invariant Cedar via `ig-gatehouse-pep`)**:
   - Envoy ([deploy/envoy/mcp-pep.yaml](../deploy/envoy/mcp-pep.yaml)) intercepts `/mcp/v1/tools/*` and forwards the peer SVID/TPM certificate + canonical request bytes (`<= 64 KiB`) via fail-closed HTTP `ext_authz` to the standalone executable **`ig-gatehouse-pep`** network daemon ([crates/irongraph-server/src/bin/ig_gatehouse_pep.rs](../crates/irongraph-server/src/bin/ig_gatehouse_pep.rs), [crates/irongraph-server/src/pep.rs](../crates/irongraph-server/src/pep.rs), built by [build.sh](../deploy/production/build.sh)).
   - `ig-gatehouse-pep` serves seven live HTTP endpoints:
     - `POST /ext_authz` & `POST /authzen/v1/evaluation`: Executes full L1 (`verify_layer1_encapsulation`), L2 (`SignedProvenance::verify_planner_isolation` + hardened declassifiers), L3 (pinned COAZ-MCP `_meta` + **target-resource lineage effect classifier** `requires_live_graph_delta_by_lineage` triggering `POST /v3/gatehouse/delta` on `.github/workflows/*`, `*.tf`, Helm/Crossplane, Lambda/Cloud Run code buckets, and privileged K8s ConfigMaps + **inline authorized-channel egress DLP** `inspect_authorized_channel_egress_dlp` blocking raw secrets, `irongraph.fingerprint.v2` MAC matches, and base64/base32 URL smuggling), and official **Swarm-Aware 8-Invariant Frontier Cedar** (`FrontierEnsemblePdp` + `DepthSimplexSessionRatchet`) with uniform opaque `GATEHOUSE_POLICY_DENIED` on failure.
     - `POST /ext_authz/human-hva` *(deprecated alias: `/ext_authz/human-ai-env`)*: Enforces Track B `C3` hardware-bound `ES256` DPoP **plus** cloud-transcript-verified `"ENFORCED"` VPC Service Controls perimeter (`verify_human_hva_access`: rejects `"DRY_RUN"`, requires `external_public_api_blocked`, `source_ip_within_perimeter`, `egress_cross_org_blocked`) for **human access** to any `HighValueAsset(_)` environment across `["prod", "staging", "test_sandbox"]`.
     - **Swarm-Safe M3 Profile (`encapsulation_profile: "swarm-m3"`, [render_k8s_swarm_m3.py](../deploy/encapsulation/render_k8s_swarm_m3.py))**: Enables 100–300 dynamically spawned PARL / Gemini CLI / A2A containers over **Cilium eBPF 1.20+** (`cni.exclusive=false`, `socketLB.hostNamespaceOnly=true`, zero Cilium L7 on Ambient pods) + **Istio Ambient** (`STRICT` mTLS + Waypoint-attached source-SPIFFE `AuthorizationPolicy`), pre-registered role-scoped `AgentClass` ServiceAccounts (`swarm-worker-ro`, `swarm-worker-draft`, `swarm-worker-verify` — zero dark-identity cascade), dedicated zero-secret `irongraph-inference-proxy` (streaming `> 64 KiB` contexts cleanly), `StrictUuid` scoped artifact bus, flat 2-tier PARL (`max_act_depth <= 3`), size-bounded `/workspace` `emptyDir`, Swarm-Aware Compaction Forcing (exempting `Read`/`WriteDraft`-only workers), cardinality-normalized `Class` kill (`distinct_pods >= 3` AND ratio threshold), and `AsyncUsageRingBuffer` batch receipt flushing for read-only/non-Tier-0 calls.
     - `POST /oauth2/id-jag/exchange`: Performs Path B `ID-JAG draft-06` → `RFC 7523` single-audience SaaS exchange gated by live Graph-Delta.
     - `POST /m1/egress`: Executes Path D Central M1 HSM Egress Broker secret injection and emits signed `Signed<Usage>` receipts to `POST /v3/usage`.
     - `POST /ssf/caep/revoke`: Receives dual-admin signed OpenID SSF/CAEP 1.0 Instance/Class/Fleet kill events across PEP replicas in `< 5 s`.
     - `GET /health`: Readiness probe exposing loaded policy digest, active revocations, and nonce-ledger health.
   - Gatehouse validates:
     - **L1**: `verify_layer1_encapsulation` (SPIRE SVID or `ES256`/`EdDSA` TPM+DPoP + distributed CAS `NonceLedger`)
     - **L2**: `SignedProvenance` over canonical arg SHA-256 (missing/tampered defaults to ALL params `TAINTED`) + hardened deterministic declassifiers (`StrictUuid`, `ClosedEnum`, `AllowlistedDomain`)
     - **L3**: Pinned tool manifest + pinned COAZ-MCP `_meta` CEL digest + hard ban on `subject.id` overrides + gateway-side deterministic effect parser (`run_bash`/`graphql_mutate`/`shell` fail closed; `aws.iam.*`/`k8s.rbac.*` unconditionally run Graph-Delta)
     - **Frontier Hardening**: Official `cedar-policy` `FrontierEnsemblePdp` enforcing **all 8 invariants** (Retry-Until-Pass, Compaction Forcing, Model 7 `DepthSimplex`, Hard Monitoring Isolation, Bounded Acyclic Human-Rooted Lineage, Explicit Per-Tool `McpCapabilityGrant`, Strict Capability Monotonicity, and Tier-0 FIDO2 Quorum `>= 2`) + `DepthSimplexSessionRatchet` (one-way monotonic risk lock) + uniform opaque agent denial (`GATEHOUSE_POLICY_DENIED`).

4. **Path D — Legacy / Non-Federated External APIs (`ig-gatehouse-pep` `/m1/egress` Central M1 HSM Egress Broker)**:
   - For SaaS APIs that still only accept static API keys, the agent sends the request with **zero** credentials (`agent_sent_static_secret == false`). After Gatehouse returns `Permit`, `ig-gatehouse-pep` (`POST /m1/egress` → `execute_m1_egress_broker`) injects an ephemeral/wrapped upstream credential outside the agent network using an independent broker HSM key and emits a signed `Signed<Usage>` receipt to `POST /v3/usage`.

---

## 5. Closed-Loop Integration with the Live IronGraph Identity Graph

Automated federation is not a siloed auth proxy — every enrollment, invocation, anomaly, and revocation closes the loop directly inside IronGraph's single cryptographically anchored Identity Graph:

```mermaid
flowchart TB
    SpireReg["K8s SPIRE Enrollment\n(agent_export collector)"] -->|"Signed POST /v3/pages\nINSTANTIATES_CLASS (C2/M3)"| Journal
    DevReg["MDM/TPM Enrollment\n(device_posture collector)"] -->|"Signed POST /v3/pages\nINSTANTIATES_CLASS + jkt (C3/M3)"| Journal
    Shadow["Shadow / Unenrolled Pod or Laptop\n(Observed in CloudTrail / IdP / MCP Logs)"] -->|"Contradiction vs Inventory"| Dark

    subgraph ControlPlane["IronGraph Control Plane"]
        Journal[("Signed SQLite Lineage Journal")]
        Dark["Discovery by Contradiction\nRole::Unclassified -> P1 at OBSERVED\nGET /v3/dark-identities & /v3/metrics"]
        Engine["Two-Stage Incremental Graph Engine\nStage A Conjunctive Policy -> Stage B 0-1 SSSP\nD1-D8 Detectors + Governed Cuts"]
        Delta["POST /v3/gatehouse/delta\nFlags Tier-0, Protected Deps,\nDark Identities & Faults -> M3 Required"]
        Erad["7-State ZK-Safe Migration Controller\nRetires Legacy C0 Keys -> C2/C3\n(24h Zero-Auth ZK Closure)"]
        Journal --> Engine
        Dark --> Engine
        Engine --> Delta
        Engine --> Erad
    end

    Delta -->|"Decision-Time Oracle"| Gatehouse["Envoy + Gatehouse v2 Inline PEP\n+ ig-receiver + M1 HSM Broker"]
    Gatehouse -->|"Signed Usage Receipt\nPOST /v3/usage"| Journal
    Gatehouse -->|"Instance/Class/Fleet Kill\nOpenID SSF/CAEP 1.0 (<5s)"| Revoke["All PEP Replicas & IdP\n(Unconfirmed Replica Fails Closed\nfor Tier-0 Tools Only)"]
```

### Five Closed-Loop Graph Guarantees

1. **Zero-Friction Graph Registration (`C2`/`C3` + `M3`)**:
   - Container onboarding (`render_k8s_spire.py`) outputs `graph-registration.json` for `agent_export`, and on-device onboarding (`enroll_device_tpm.py`) outputs `device-posture-export.json` for `providers.py collect` (`adapter: "device_posture"`).
   - Both land via cryptographically signed `POST /v3/pages` (zero direct HTTP graph mutations), binding the exact SPIFFE ID or hardware DPoP thumbprint (`dpop_jkt_sha256`) into `INSTANTIATES_CLASS` and `AUTHENTICATES_AS` edges.
   - `Journal::attest` strictly verifies `matches!(credential, Some(Credential::C2 | Credential::C3))` and `mediation == Some(Mediation::M3)` for every protected/Tier-0 route.
2. **Instant Shadow-Agent Detection (Discovery by Contradiction)**:
   - If an engineering team spins up an unenrolled container or runs a local coding agent with a personal PAT outside SPIRE/MDM, the very first CloudTrail/IdP/MCP log line creates a **Dark Identity** (`Role::Unclassified`).
   - If Stage B computes any path to Tier-0, IronGraph opens a **P1 case immediately at `OBSERVED`**, surfaces it on `GET /v3/dark-identities` and `GET /v3/metrics` (`irongraph_hybrid_dark_tier0_reach_open`), and `POST /v3/gatehouse/delta` automatically flags `dark_identities_involved` + `protected_step_up_required: true`.
3. **Decision-Time Graph-Delta Prevention**:
   - Even an enrolled `C2`/`C3` agent with a valid IdP/STS token **cannot** execute a tool call (`aws.iam.*`, `k8s.rbac.*`, `github.iam*`, `ID-JAG` cross-app grant) that creates a new principal → Tier-0 sink pair: Gatehouse queries the live Stage B graph projection and returns `Deny` / `StepUpRequired`.
4. **Signed Execution Receipt Reconciliation (`POST /v3/usage`)**:
   - Every protected resource execution (`ig-receiver` or M1 HSM broker) signs an independent `Signed<Usage>` receipt (binding `authority_digest`, `nonce`, `context`, `downstream`, `operation`, `target`, `request_id`, `succeeded`) and posts it back to `POST /v3/usage`. Unconfirmed or expired invocations surface directly on `GET /v3/ready` and `GET /v3/metrics`.
5. **Automated Standing-Trust Eradication & `< 5 s` CAEP 1.0 Containment**:
   - As workloads and laptops migrate onto SPIRE (`C2`) and TPM+DPoP (`C3`), the **7-state ZK-safe migration controller** (`Observe → Propose → Approve → DualRun → Cut → Verify → Retired`) verifies 24-hour zero-auth closure on the old static `C0` keys and drives **Standing-Trust Half-Life** toward APM L5 targets.
   - If `CollusionTracker`, `DepthSimplexSessionRatchet`, or an incident commander triggers containment, dual-admin signed **OpenID SSF/CAEP 1.0** suspensions (`broadcast_revocation_fanout`) halt the compromised Instance, Agent Class, or Fleet across all PEP replicas in `< 5 s` (failing closed strictly for Tier-0 tools on any unreachable replica).

---

## 6. Refactored Enterprise Onboarding Toolkit (`deploy/encapsulation/`)

All 3-layer LPE agent onboarding flows are consolidated behind one unified CLI: [deploy/encapsulation/onboard_agent.sh](../deploy/encapsulation/onboard_agent.sh).

### 6.1 Audit Any Container or Developer Shell for Ambient Secrets

```bash
bash deploy/encapsulation/onboard_agent.sh audit-env
# Exits 0 with {"clean": true, "leaked_vars": []} only when zero ambient static keys exist
```

### 6.2 Onboard a Kubernetes Agent Container (SPIRE SVID + CSI Driver → `C2` / `M3`)

```bash
bash deploy/encapsulation/onboard_agent.sh k8s-spire \
  --tenant prod-acme \
  --trust-domain enterprise.internal \
  --namespace agents-prod \
  --control-plane-ns irongraph-t0 \
  --agent-name triage-agent \
  --agent-class secops-triage \
  --image registry.internal/agents/triage:v4.2.0 \
  --out-dir /tmp/onboard-triage \
  --apply
```

Generates and validates:
- `/tmp/onboard-triage/agent-m3-encapsulation.yaml` (`Namespace`, `ClusterSPIFFEID` 15m/5m, mandatory `NetworkPolicy` blocking IMDS & direct egress, `ServiceAccount` with `automountServiceAccountToken: false`, hardened `Deployment` with SPIFFE CSI tmpfs + `MCP_GATEWAY_URL` + `STS_EXCHANGE_URL` + `IRONGRAPH_CAMEL_PROVENANCE_REQUIRED=true`).
- `/tmp/onboard-triage/graph-registration.json` (ready-to-merge `trust.json` `Runtime` node + `agent_export` descriptor).

### 6.3 Onboard an On-Device OS Instance (MDM + TPM 2.0 / Secure Enclave + `RFC 9449` DPoP → `C3` / `M3`)

**Production (MDM-provisioned hardware certificate + TPM/Secure-Enclave PKCS#11/Keychain handle, `--key-alg ES256` default)**:

```bash
bash deploy/encapsulation/onboard_agent.sh device-tpm \
  --tenant prod-acme \
  --device-id 550e8400-e29b-41d4-a716-446655440000 \
  --upn alice@enterprise.internal \
  --agent-class local-coding-agent \
  --key-alg ES256 \
  --mcp-gateway https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/ \
  --idp-issuer https://idp.enterprise.internal \
  --sts-url https://sts.enterprise.internal:8443/oauth2/token \
  --cert /etc/irongraph/mdm/device_cert.pem \
  --dpop-key-handle "pkcs11:token=tpm2;object=irongraph-dpop;type=private" \
  --out-dir ~/.config/irongraph-agent
```

**Local CI / Pre-Production Rehearsal** (generates an ephemeral P-256 `ES256` test certificate + runs `RFC 9449` DPoP sign/verify self-test; explicitly stamped `rehearsal_only: true` and `hardware_key_non_exportable: false`):

```bash
bash deploy/encapsulation/onboard_agent.sh device-tpm \
  --tenant prod-acme \
  --device-id 550e8400-e29b-41d4-a716-446655440000 \
  --upn alice@enterprise.internal \
  --key-alg ES256 \
  --mcp-gateway https://mcp-pep.enterprise.internal:8443/mcp/v1/tools/ \
  --idp-issuer https://idp.enterprise.internal \
  --sts-url https://sts.enterprise.internal:8443/oauth2/token \
  --rehearsal \
  --out-dir /tmp/onboard-device-rehearsal
```

Ingest the resulting `device-posture-export.json` into the live IronGraph Identity Graph using the `device_posture` adapter in [deploy/production/providers.py](../deploy/production/providers.py):

```bash
python3 deploy/production/providers.py collect ~/.config/irongraph/device-posture-collector.json
```

---

## 7. Cryptographic Verification & Reference Map

| Component | File | What It Enforces |
|---|---|---|
| **Layer 1 SPIRE SVID & `ES256`/`EdDSA` TPM DPoP Verifier** | [gatehouse/src/gateway.rs](../gatehouse/src/gateway.rs) | `HardwarePublicKey` (`Es256P256` / `Ed25519`), `SignedDpopProof::sign_es256`, `SpireSvidAttestation`, `DeviceTpmAttestation`, `verify_layer1_encapsulation` (TTL, zero ambient secrets, IMDS lock, hardware non-exportability, DPoP `ath`/`jkt`) |
| **Layer 2, Layer 3 & Distributed Linearizable CAS Nonce Ledger** | [gatehouse/src/gateway.rs](../gatehouse/src/gateway.rs), [gatehouse/src/lib.rs](../gatehouse/src/lib.rs) | `LinearizableCasStore` / `ExternalCasNonceLedger<S>` / `SharedAtomicCasStore`, `SignedProvenance`, hardened `DeclassifierRule`, 4-way monotonic acyclic human-rooted `SignedTxnToken`, two-step `ID-JAG`/`RFC 7523`, pinned COAZ-MCP, `execute_m1_egress_broker`, `DepthSimplexSessionRatchet`, CAEP 1.0 fan-out |
| **Standalone `ig-gatehouse-pep` Inline PEP & M1 Egress Daemon** | [ig_gatehouse_pep.rs](../crates/irongraph-server/src/bin/ig_gatehouse_pep.rs), [pep.rs](../crates/irongraph-server/src/pep.rs) | Executable HTTP daemon wired to Envoy `ext_authz` serving `/ext_authz`, `/authzen/v1/evaluation`, `/oauth2/id-jag/exchange`, `/m1/egress`, `/ssf/caep/revoke`, `/health` |
| **All 8 Official Frontier Cedar Invariants** | [gatehouse_ensemble_v4.cedar](../contracts/policies/gatehouse_ensemble_v4.cedar), [irongraph-cedar/src/hybrid.rs](../crates/irongraph-cedar/src/hybrid.rs) | Strict `cedar-policy` validation of all 4 METR runtime invariants + 4 structural encapsulation invariants (zero dead schema fields) |
| **Graph Attestation (`C2`/`C3` + `M3`) & Live Delta** | [authority.rs](../crates/irongraph-server/src/hybrid/authority.rs), [service.rs](../crates/irongraph-server/src/hybrid/service.rs) | `Journal::attest`, `POST /v3/gatehouse/delta`, `POST /v3/usage`, `GET /v3/dark-identities`, `GET /v3/maturity`, `GET /v3/metrics` |
| **3-Layer Agent & Swarm-M3 Onboarding CLI & Renderers** | [onboard_agent.sh](../deploy/encapsulation/onboard_agent.sh), [render_k8s_spire.py](../deploy/encapsulation/render_k8s_spire.py), [render_k8s_swarm_m3.py](../deploy/encapsulation/render_k8s_swarm_m3.py), [enroll_device_tpm.py](../deploy/encapsulation/enroll_device_tpm.py) | Unified `k8s-spire` (isolated `*-planner`/`*-executor`), `swarm-m3` (Cilium + Istio Ambient PARL), `device-tpm` (`ES256` + VPC-SC), and `audit-env` workflows |
| **Device Posture & Multi-Domain Collectors** | [providers.py](../deploy/production/providers.py) | 7 shipped adapters (`aws_iam`, `aws_org_iam`, `idp_oauth`, `github_cicd`, `vault_audit`, `agent_export`, `device_posture`), ZK KMS `fingerprint`, `federation`, and 7-day `dry-run` |
| **Envoy PEP & K8s Blueprints** | [mcp-pep.yaml](../deploy/envoy/mcp-pep.yaml), [agent-m3-encapsulation.yaml](../deploy/k8s/agent-m3-encapsulation.yaml), [irongraph-t0-isolation.yaml](../deploy/k8s/irongraph-t0-isolation.yaml) | SPIFFE/Device mTLS SAN pinning, fail-closed HTTP `ext_authz` to `ig-gatehouse-pep`, zero-IMDS `NetworkPolicy`, and `irongraph-t0` compartment isolation |
| **Companion Enterprise Guides** | [identity_graph.md](identity_graph.md), [brownfield.md](brownfield.md), [graph_IR_OODA_reasoning.md](graph_IR_OODA_reasoning.md), [deploy_guide.md](deploy_guide.md) | Two-stage graph engine, brownfield discovery, WORLDSIM OODA reasoning, and end-to-end production bootstrap |
