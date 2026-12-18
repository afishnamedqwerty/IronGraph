# Deploying IronGraph for a controlled rollout

This runbook covers the single-tenant hybrid service and one cooperating Gatehouse receiver on Linux. Start in shadow mode. The HTTP service cannot issue graph signatures or execute provider changes. An operator can test a protected status read using a separate executable. The [rollout assessment](#assess-a-live-rollout) records evidence for one action and population. It never changes runtime mode.

## Prepare the build host

Use Rust 1.89 or newer with rustfmt and Clippy, a C compiler, Python 3.10 or newer with venv, Bash and OpenSSL 3.x. The production Python tools use the standard library and OpenSSL. The rehearsal additionally needs cryptography and the [factory dependencies](../causal_factory/requirements.txt). Use approved package mirrors and a controlled build account. Run these commands from the repository root.

```bash
bash deploy/production/setup.sh
source .venv/bin/activate
bash tests/verify_production.sh
```

Setup populates the virtual environment and both locked Cargo caches. For a provisioned machine use `bash deploy/production/setup.sh --check`. The verification script runs offline with loopback bindings and ephemeral test keys. It builds optimized artifacts, exercises the real listener, validates the deployment units if systemd is installed and runs [release and recovery tests](../tests/production.py). Run `bash deploy/production/build.sh` for the two optimized binaries alone.

## Sign and install a release

Use an offline Ed25519 release signing key and distribute its public key independently. The release manifest covers the two executables, provider adapter and contracts. The installer and service bootstrap are trusted checkout code. Review and distribute them through your own trusted build path. Separate the release signer, collector, graph issuer, task issuer, sender, approvers, workload signer and resource keys. Test keys from the repository must stay outside deployed trust.

```bash
umask 077
ctl=deploy/production/igctl.py
python3 "$ctl" package --output out/release-001 --signing-key "$RELEASE_SIGNING_KEY"
```

The package command uses an Ed25519 PEM signing key and requires a new output directory. On the service host use a dedicated unprivileged account, a private absolute installation path, and an independently pinned PEM public key. Keep all configuration and private files outside the checkout. Supply the following inputs.

| Input | What the installer checks |
|---|---|
| `trust.json` | [Typed inventory](../crates/irongraph-lineage/src/lib.rs) with one tenant, at least one Tier-0 node, registered producers, corresponding expected scopes, current reviews and nonfixture keys |
| `conformance/` | One reviewed artifact per digest. The filename is the lowercase SHA-256 of the exact file bytes. The installer verifies integrity. Independent reviewers establish what each artifact proves. |
| Optional `integrations.json` | Signed HTTPS feed and case sink definitions from the [transport guide](operations.md#receive-and-deliver-evidence). Use absolute token file paths readable by the service account. Omit the flag for push-only intake. |
| Optional `review` and `receivers` sections of trust | Review keys and budgets for lifecycle operations, or audience-specific Ed25519 public keys for issuer and receipt commands. Each key is a JSON array of 32 bytes. |

For a single IAM source, the following illustrates the structure. Replace the example IDs, timestamps, digest and key. The Tier-0 flag must come from the approved asset inventory. Every authoritative subject and relationship needs coverage. The example limits discovery to one credential binding.

```json
{
  "tenant": "tenant-a",
  "nodes": {
    "billing-version-1": {"role": "SecretArtifact", "credential": "C0"},
    "billing-reader": {"role": "Workload", "tier0": true}
  },
  "producers": {
    "iam-billing": {
      "scope": "account-billing", "public_key": "REPLACE_WITH_ED25519_HEX",
      "kinds": ["AUTHENTICATES_AS"], "max_age_s": 120, "canary_sla_s": 3600
    }
  },
  "expected": {
    "iam-billing": {
      "scope": "account-billing", "family": "cloud_iam",
      "required": {"AUTHENTICATES_AS": ["billing-version-1"]},
      "verified_since": 0, "review_expires": 1,
      "conformance_digest": "REPLACE_WITH_REVIEWED_REPORT_SHA256"
    }
  }
}
```

```bash
prefix="$HOME/irongraph"
python3 "$ctl" install --prefix "$prefix" --release out/release-001 \
  --public-key "$PINNED_RELEASE_PUBLIC_KEY" --trust "$CONFIG/trust.json" \
  --conformance "$CONFIG/conformance" --integrations "$CONFIG/integrations.json"
python3 "$ctl" doctor --prefix "$prefix"
bash deploy/production/service.sh check "$prefix"
```

Installation stages files in a private directory and publishes only after signature, checksum, Cedar, ESR, inventory and integration checks. It refuses existing installations. Access tokens are created under `config/{ingest,analyst,admin}.token`. Distribute each token to the appropriate principal through a secret manager. The server reads only their hashes in `config/access.json`. Limit access to the install directory. Protect the bootstrap, configuration, key pin and executable files from unauthorized edits. A user with arbitrary write access to the installation controls this trust boundary.

## Start and observe the service

For a foreground run, use `python3 "$ctl" run --prefix "$prefix"`. For a managed user service instead, run `bash deploy/production/service.sh enable "$prefix"`. The latter links and starts the generated unit under the current unprivileged systemd user manager. Configure user-manager persistence through your host provisioning system. Use a separate host or service manager per tenant. The generated unit assumes an absolute path without spaces, a system Python at `/usr/bin/python3`, and support for [systemd filesystem sandboxing](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html). Run the foreground command if the user manager is unavailable during evaluation.

Keep the listener on loopback. For remote feeds, provision a server certificate and client CA, adapt the [NGINX example](../deploy/production/nginx.conf.example), validate with `nginx -t` and test both trusted and untrusted clients. The example requires [client certificate verification](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_verify_client) in addition to an application bearer. Never expose the loopback listener directly through a public port forward.

All monitoring routes require the analyst or admin role. Use the service status command to audit the same journal locally.

```bash
python3 "$ctl" status --prefix "$prefix"
```

| Check | Interpretation |
|---|---|
| `GET /v3/live` | HTTP 204 indicates that the process can answer requests. |
| `GET /v3/ready` | HTTP 503 for missing inventory, an empty journal, expired canaries or reviews, stream faults, clock rollback or incomplete projections. The maximum accepted checkpoint lag is the smaller of 60 seconds and the strictest producer freshness bound. |
| `GET /v3/metrics` | Prometheus gauges expose coverage lag, revision, registered and expected sources, fault counts, pending cases and unconfirmed resource operations. A lag of −1 means no watermark. |
| `hybrid status --require-ready` | Nonzero exit when source readiness fails. Alert separately on expired unconfirmed operations and a growing delivery queue. |

Source readiness does not imply authorization. Graph attestations and change approvals require coverage through the decision second. A periodic poll alone will rarely meet this condition. Use contemporaneous signed evidence from the request path. Keep intake available during a readiness failure so a missing source can recover. The service replays signed history for readiness and analysis. Benchmark the supplied inventory, journal size and scrape frequency before assigning capacity.

## Configure the adapters

Run [providers.py](../deploy/production/providers.py) under a separate collector account. Supply only its ingestion token and signing key. The [service](../deploy/production/collector.service) and [timer](../deploy/production/collector.timer) examples use a per-user installation and one configuration per stream. Install the files in the collector user's systemd user unit directory, adjust the executable and configuration paths, verify the units, then enable the timer. The spool must remain private, writable and persistent. Lost responses cause the identical signed page to be retried. When a spool is lost or restored, reconcile the authoritative cursor before restarting. Do not reset it to work around a sequence conflict.

### AWS IAM credential metadata

Use AWS CLI v2 with a workload identity scoped to the named user. Supply permission for `sts:GetCallerIdentity`, `iam:GetUser` and [`iam:ListAccessKeys`](https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAccessKeys.html). Adapt [aws-iam.example.json](../deploy/production/aws-iam.example.json). Pin the account, ARN, immutable user ID and SHA-256 of each **public access key ID**. Never supply secret access keys to this mapping. The independent canary runner writes a protected JSON file with producer, scope, a Unix timestamp in `at` and `passed: true` after a successful test. The collector trusts the operating system boundary around this file.

```bash
python3 "$prefix/release/providers.py" collect "$CONFIG/collector.json"
```

The adapter rejects changed users, unexpected or missing versions and incomplete pages. It emits active bindings or explicit inactive withdrawals. Each snapshot covers only the observed second. A missing version requires independent retirement evidence. The adapter cannot establish secret use, permission reach or continuous absence between polls.

### Agent observations

Set `adapter` to `agent_export` and retain the tenant, producer, scope, signing and delivery fields. Add `export_file` and an `instances` map keyed by the trusted runtime instance ID. Each mapping names its inventory `runtime`, `class`, `environment` and approved `deployment_digest`. The export contains tenant, scope, observed_at and a runtimes array. Each row provides instance, environment and deployment_digest. Supported environments are endpoint, saas, self_hosted and cloud. Endpoint rows also supply a local_model boolean or a stdio_child boolean and matching process_id and child_parent_id.

These inputs come from a trusted EDR or platform exporter. The adapter signs short-lived positive `INSTANTIATES_CLASS` observations. It assigns no tool rights and emits no completeness claim. Missing authoritative checkpoints will keep that source out of readiness. Discovery of previously unmapped runtimes still requires inventory onboarding.

### KMS fingerprinting

Use a protected configuration containing `tenant`, `provider`, `account`, `version` and an immutable `kms_key_arn` for an HMAC-SHA-256 key. Pipe one exact candidate of at most 65,536 bytes from an approved in-boundary scanner into `providers.py fingerprint CONFIG`. Do not use command-line values or append a newline. The adapter sends a scoped digest to [KMS GenerateMac](https://docs.aws.amazon.com/kms/latest/APIReference/API_GenerateMac.html) and returns the MAC, version and hashed key reference. This is a fingerprinting primitive. It performs no repository crawling or provider credential resolution. Treat the digest as sensitive. Review the KMS trust boundary and dual-version migration before changing keys.

### Standing trust migration

`providers.py federation CONFIG` takes an AWS account string, exact GitHub repository, branch and source_vpce. It emits two **review drafts**. One would deny operations outside the approved VPC endpoint, including requests without the condition key. The second pins the GitHub issuer, audience and exact branch subject for [OIDC role trust](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-idp_oidc.html). Validate the actual token subject used by your organization and [VPC endpoint condition availability](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html#condition-keys-sourcevpce). Neither draft grants a permissions policy. Applying the deny policy without validation can interrupt workloads.

For `providers.py dry-run CONFIG`, add principal, authorized_consumers and audit_file. The audit export supplies the matching account, principal and review_digest, `complete: true`, Unix since and through bounds covering at least seven days, and uses with at, request_id, consumer and source_vpce. The adapter returns nonzero for duplicate requests, missing coverage, unknown or unobserved consumers and any authorized denial. This is a retrospective replay of the endpoint condition. The operator must authenticate the input export and independently check effective provider permissions. Follow the [change and cutover procedure](operations.md#review-a-change) before retiring old authority.

## Exercise the Gatehouse receiver

The [executable example](../tests/production.py) constructs the exact graph request, detached task signatures, policy, receiver configuration and receipts. Use `hybrid attest REQUEST --audience NAME --graph-key KEY.der` only from the trusted issuer. Configure `trust.receivers[NAME]` with graph and resource public keys. Registration changes the trust pin and requires a newly reviewed journal. The CLI uses PKCS#8 DER signing keys. A deployment that keeps keys in hardware should supply equivalent signatures through a reviewed integration.

The [receiver binary](../gatehouse/src/bin/ig-receiver.rs) supports one fixed local status read. A trusted supervisor selects the configuration, verifies caller identity and pins the sender, downstream principal, graph revision, task, manifest, resource path, content hash and policy. Do not let the requesting agent choose the configuration, executable arguments, resource files or keys. The resource must deny direct access to callers.

- Initialize a new receiver ledger once with `ig-receiver init CONFIG`. Back it up separately from the journal. Never initialize a replacement to bypass missing state.
- Supply a signed proof to `ig-receiver read CONFIG` on stdin. The argument bytes are exactly `{}`. The configured artifact is a JSON document of at most 4 KiB with a status of healthy, degraded or unavailable. The receiver signs a success or failure outcome after consuming the nonce.
- Pass the isolated receipt object to `hybrid usage RECEIPT --audience NAME`. An expired unconfirmed invocation needs reconciliation at the resource.
- Deliver two signed administrative commands to `ig-receiver contain CONFIG` as an array of key and signed-message pairs. The verifier persists suspension, policy epoch and graph revision protections. It rejects policy leases longer than 180 seconds.

Ensure all cooperating replicas share consistent nonce and suspension state. The binary has no network distributor and no general command execution route. It cannot prevent access through an alternate principal, another ledger or an unprotected service.

## Back up, rotate and recover

- Use `python3 "$ctl" backup --prefix "$prefix" --output /private/path/journal.sqlite`. Protect the returned digest independently. The SQLite backup includes committed WAL state. Store backups under encryption and restrict access to case evidence.
- To recover, verify the archived digest and use the install command with a **new prefix**, the same inventory and contracts, and `--restore /private/path/journal.sqlite`. The installer checks database integrity, trust binding and signed page replay. Stop the previous writer before switching endpoints. Reconcile sequences, reservations, outstanding receipts, collector spools and the separate receiver ledger. A restored database can be internally consistent and still omit recent actions. Prevent rollback through independent checkpoints.
- `python3 "$ctl" rotate --prefix "$prefix"` replaces the inbound bearer files. Redistribute them and restart the listener in a coordinated window. The running listener keeps its previous in-memory authorization map until restart. Rotation does not change graph, collector or receipt keys.
- For a binary upgrade or rollback, stage a signed release in a separate installation. Run the rehearsal and restore validation before switching traffic. Never silently alter a pinned trust file or reuse an old graph revision under changed semantics.

## Assess a live rollout

Run `python3 "$ctl" qualify --prefix "$prefix" --evidence DIRECTORY` after collecting genuine measurements. The directory must hold a signed [cohort](../crates/irongraph-server/src/hybrid/release.rs) in `cohort.json`, a report in `evidence.json` and independent Ed25519 signatures `review-0.sig` and `review-1.sig` over the exact report bytes. Use the two configured approver keys in report order.

| Report fields | Required values |
|---|---|
| format, source, tenant | `irongraph.live-assessment.v1`, `live`, and the tenant in trust |
| reviewers | Two distinct lowercase public key hex strings |
| release_sha256, trust_sha256, cohort_sha256 | SHA-256 of installed release/manifest.json, config/trust.json and the exact cohort file |
| action, risk_tier, producers, start, end | Same as the signed cohort. Window at least 30 days, ending within the last 24 hours. Only the five actions with v4.1 permit rules can be assessed. |
| critical_misses, unresolved_effects | Zero each |
| checks | True values for collector_conformance, model_holdout, graph_parity, policy_assurance, mandatory_mediation, provider_readback, recovery, lifecycle and data_boundary |
| measurements | Arrays of [Unix seconds, duration] for local_authorization_us, receiver_kill_ms, caep_ms and d6a_push_ms. The local evaluator requires at least 100 samples per series and calculates nearest-rank P99. |

The P99 limits are under 10 ms for local authorization, at most 5 seconds for receiver suspension, under 15 seconds for CAEP and at most 30 seconds for push D6A. These are acceptance targets. The cohort evaluator separately requires at least 300 independent above-threshold families, current coverage and a one-sided 95% upper error bound of at most 1%. The reviewer must audit sampling, missing signals, duplicate trials, calibration, model provenance and the evidence behind each signoff. A signature authenticates a report. It cannot prove that the reviewer measured the correct population.

A successful assessment reports `autonomy_enabled=false`. No general cloud mutation executor, production model release, broad agent discovery deployment or distributed revocation network was established by the local rehearsal. Track these separately in the [stage ledger](operations.md#delivery-status).
