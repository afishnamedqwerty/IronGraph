# 03. Deploying Kubernetes Agent Encapsulation: SPIRE Server/CSI DaemonSet & Swarm-Safe M3 (Cilium + Istio Ambient)

> **Component:** SPIRE Server + SPIRE Agent & `csi.spiffe.io` DaemonSet · Physically Isolated Layer 2 `*-planner` / `*-executor` Compartments · Standard `k8s-spire` M3 Agents · High-Fanout `swarm-m3` Profile (100–300 PARL / Gemini CLI / A2A Workers over Cilium eBPF 1.20+ & Istio Ambient).
>
> **Back to Index:** [deploy.md](../deploy.md)

---

## 1. Instrumenting Kubernetes with SPIRE Server + SPIRE Agent & CSI Driver DaemonSet

Agent pods hold **zero static API keys** and **zero Kubernetes ServiceAccount JWTs** (`automountServiceAccountToken: false`). All Layer 1 workload identity (`C2`/`M3`) is projected automatically via read-only tmpfs from the **SPIRE CSI Driver DaemonSet** (`csi.spiffe.io`).

### 1.1 Install SPIRE Server, SPIRE Agent DaemonSet & CSI Driver (Helm)

```bash
helm repo add spiffe https://spiffe.github.io/helm-charts-hardened/
helm repo update

helm upgrade --install spire-crds spiffe/spire-crds \
  --namespace spire-system --create-namespace

helm upgrade --install spire spiffe/spire \
  --namespace spire-system \
  --set global.spire.trustDomain="enterprise.internal" \
  --set global.spire.clusterName="prod-k8s-us-east" \
  --set spire-server.caTTL="24h" \
  --set spire-server.defaultX509SVIDTTL="15m" \
  --set spire-server.defaultJWTSVIDTTL="5m" \
  --set spiffe-csi-driver.enabled=true \
  --set spire-agent.sds.enabled=true
```

### 1.2 Verify the DaemonSet & Workload API Socket

```bash
kubectl -n spire-system get statefulset,daemonset,pods
# Expect: spire-server-0 (Ready), spire-agent (DaemonSet Ready on every node), spiffe-csi-driver (DaemonSet Ready)

kubectl -n spire-system exec spire-server-0 -- \
  /opt/spire/bin/spire-server healthcheck
```

> **Node Attestation:** Configure cloud-native node attestation (`aws_iid`, `gcp_iit`, `azure_msi`, or hardened `k8s_psat`) in your SPIRE Helm values so compromised nodes cannot spoof workload selectors.

---

## 2. Standard M3 Agent Onboarding (`onboard_agent.sh k8s-spire`)

Every standard M3 agent deployment rendered by [render_k8s_spire.py](../../deploy/encapsulation/render_k8s_spire.py) enforces **physical Layer 2 Planner/Executor isolation** (v5.1 Revision II §2.1):
- **`<agent>-planner` ServiceAccount** (`spiffe://<domain>/ns/<ns>/sa/<agent>-planner`): Holds the ephemeral Ed25519 CaMeL `SignedProvenance` key in non-dumpable memory (`PR_SET_DUMPABLE=0`), never mounts `/workspace`, and never executes tools.
- **`<agent>-executor` ServiceAccount** (`spiffe://<domain>/ns/<ns>/sa/<agent>-executor`): Runs the agent harness/CLI with **zero provenance signing keys** so `root` LPE inside the executor container cannot forge `tainted_fields: []`.

### 2.1 Render, Inspect & Apply an M3 Agent Bundle

```bash
bash deploy/encapsulation/onboard_agent.sh k8s-spire \
  --tenant prod-acme \
  --trust-domain enterprise.internal \
  --namespace agents-prod \
  --control-plane-ns irongraph-t0 \
  --agent-name triage-agent \
  --agent-class secops-triage \
  --image registry.internal/agents/triage:v5.1.0 \
  --x509-ttl-min 15 \
  --jwt-ttl-min 5 \
  --replicas 2 \
  --out-dir /tmp/onboard-triage \
  --apply
```

Generated artifacts in `/tmp/onboard-triage/`:
1. `agent-m3-encapsulation.yaml`:
   - `Namespace` (`irongraph.io/encapsulation-tier: "m3"`)
   - `ClusterSPIFFEID` (`ttl: 15m`, `jwtTVIDTTL: 5m`)
   - Mandatory egress `NetworkPolicy` permitting **only** CoreDNS (`53`) and `irongraph-gatehouse-pep` (`8443/TCP`) — implicitly denying Cloud IMDS (`169.254.169.254/32`) and direct internet egress
   - Separate `triage-agent-planner` & `triage-agent-executor` `ServiceAccount`s (`automountServiceAccountToken: false`)
   - Hardened `Deployment` (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `seccompProfile: RuntimeDefault`, CSI tmpfs `/run/spire/sockets` & `/run/spire/certs`)
2. `graph-registration.json`:
   - Ready to ingest via `providers.py collect` (`adapter: "agent_export"`) or automated **Class B `POST /v3/governance/trust-epoch`** enrollment.

### 2.2 Reference Static Blueprint

For GitOps / ArgoCD workflows, see the baseline manifest in [deploy/k8s/agent-m3-encapsulation.yaml](../../deploy/k8s/agent-m3-encapsulation.yaml).

---

## 3. Swarm-Safe M3 Profile (`encapsulation_profile: "swarm-m3"`)

When deploying **100–300 dynamically spawned multi-agent workers** (PARL orchestrators, Gemini CLI coding harnesses, or A2A swarms), use the **Swarm-Safe M3 Profile** ([render_k8s_swarm_m3.py](../../deploy/encapsulation/render_k8s_swarm_m3.py)) over **Cilium eBPF 1.20+ + Istio Ambient mesh**.

### 3.1 Mandatory Cilium eBPF + Istio Ambient Coexistence Install

> **Critical CNI Invariant:** Cilium and Istio Ambient **must never overlap at L7**. Always pin `cni.exclusive=false` and `socketLB.hostNamespaceOnly=true` so Cilium never strips Istio CNI or bypasses `ztunnel`, and **never** attach Cilium L7 HTTP rules to Ambient pods.

```bash
# 1. Install Cilium 1.20+ in Istio-Ambient-compatible mode
helm upgrade --install cilium cilium/cilium \
  --namespace kube-system \
  --set cni.exclusive=false \
  --set kubeProxyReplacement=true \
  --set socketLB.hostNamespaceOnly=true \
  --set hubble.enabled=true

# 2. Install Istio Ambient (ztunnel + Waypoint support)
istioctl install --set profile=ambient --skip-confirmation
```

### 3.2 Render & Deploy the `swarm-m3` Namespace & Pre-Registered Role Classes

```bash
python3 deploy/encapsulation/render_k8s_swarm_m3.py \
  --tenant prod-acme \
  --trust-domain enterprise.internal \
  --namespace swarm-prod \
  --control-plane-ns irongraph-t0 \
  --orchestrator-image registry.internal/swarm/orchestrator@sha256:<64-hex-digest> \
  --worker-image registry.internal/swarm/gemini-worker@sha256:<64-hex-digest> \
  --max-workers 300 \
  --out-dir /tmp/onboard-swarm-m3

kubectl apply -f /tmp/onboard-swarm-m3/swarm-m3-encapsulation.yaml
```

What `swarm-m3-encapsulation.yaml` configures out of the box:
- **Zero Dark-Identity Cascade:** Pre-registers 5 role-scoped `AgentClass` ServiceAccounts (`swarm-orchestrator`, `swarm-planner`, `swarm-worker-ro`, `swarm-worker-draft`, `swarm-worker-verify`) once in `swarm-graph-registration.json`; ephemeral `pod_uid` and `swarm_task_id` travel inside per-tool `<= 60 s` `SignedTxnToken`s while unenrolled shadow pods still trip `Role::Unclassified` immediately.
- **Cilium L3/L4 Egress Lockdown (`CiliumNetworkPolicy`):** Permits egress strictly to CoreDNS (`53`), `ig-gatehouse-pep` (`8443`), dedicated zero-secret `irongraph-inference-proxy` (`8443` — streams `> 64 KiB` LLM contexts cleanly without flooding SQLite), and intra-namespace Istio Ambient HBONE (`15008`). Implicitly blocks IMDS (`169.254.169.254/32`) and `0.0.0.0/0`.
- **Istio Ambient `STRICT` mTLS + Waypoint `AuthorizationPolicy`:** Pins east-west `swarm-orchestrator` / `swarm-planner` → worker SPIFFE rules strictly to the `swarm-waypoint` Gateway (eliminating destination `ztunnel` identity shadowing).
- **Safe Local Sandbox Compute:** Mounts a size-bounded `2Gi` `/workspace` `emptyDir` inside `readOnlyRootFilesystem: true` so coding harnesses run `cargo test`/`pytest`/`rg` locally with zero secrets, while banning local credentialed `stdio` MCP servers (`IRONGRAPH_LOCAL_STDIO_MCP_BANNED=true`).

---

## 4. Verification Checklist

```bash
# 1. Confirm SPIFFE SVID projection & TTL inside a running pod
kubectl -n agents-prod exec deploy/triage-agent -- ls -la /run/spire/certs /run/spire/sockets

# 2. Confirm zero ambient static secrets & zero mounted K8s ServiceAccount token
kubectl -n agents-prod exec deploy/triage-agent -- sh -c 'test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token && echo "SA_TOKEN_ABSENT_OK"'

# 3. Confirm IMDS and direct internet egress are blocked by NetworkPolicy / CiliumNetworkPolicy
kubectl -n agents-prod exec deploy/triage-agent -- sh -c '! curl -fsS --max-time 2 http://169.254.169.254/latest/meta-data/ && echo "IMDS_BLOCKED_OK"'
```

---

**Next Step:** Enroll developer laptops and on-device OS hosts with hardware TPM / Apple Secure Enclave `ES256` DPoP in **[04. On-Device TPM/SE Enrollment & Human HVA Perimeters](04_tpm_device_enrollment_and_hva_perimeter.md)**.
