#!/usr/bin/env python3
"""Bounded customer-side adapters. AWS calls are read-only or KMS MAC operations."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit
from http.client import HTTPConnection, HTTPSConnection


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def encode(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def aws(*args, payload=None):
    proc = subprocess.run(["aws", *args, "--output", "json", "--no-cli-pager"],
                          env={**os.environ, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"},
                          input=payload or b"", capture_output=True, timeout=30, check=True)
    return json.loads(proc.stdout)


def canonicalize_secret(fmt, candidate):
    """Per-format canonicalization before KMS HMACing (comments.md §2)."""
    require(fmt in ("API_KEY", "PAT", "OAUTH_REFRESH", "JSON_SA_KEY"), "ineligible secret format for equality matching")
    if fmt == "JSON_SA_KEY":
        parsed = json.loads(candidate.decode("utf-8"))
        require(isinstance(parsed, dict), "JSON_SA_KEY must be a JSON object")
        canon = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    else:
        try:
            text = candidate.decode("utf-8").strip()
            if len(text) > 7 and text[:7].lower() == "bearer ":
                text = text[7:].strip()
            canon = text.encode("utf-8")
        except UnicodeDecodeError:
            canon = candidate
    require(16 <= len(canon) <= 65536, "candidate must be 16..65536 bytes (exclude weak passwords)")
    return canon


def fingerprint(config, candidate):
    """Consume a single high-entropy candidate from a local scanner. Send only a scoped digest to KMS.

    Defaults to cross-account `irongraph.fingerprint.v2` (omitting destination account/provider/version
    so secrets copied from prod/corp into standalone test sandboxes produce identical opaque MACs).
    Set `scheme: "v1"` in config only for legacy version/account-scoped equality.
    """
    fmt = config.get("format", "API_KEY")
    scheme = config.get("scheme", "v2")
    require(scheme in ("v1", "v2"), "unsupported fingerprint scheme")
    canonical = canonicalize_secret(fmt, candidate)
    key = config["kms_key_arn"]
    require(re.fullmatch(r"arn:aws:kms:[a-z0-9-]+:\d{12}:key/[a-zA-Z0-9-]+", key), "pin an immutable KMS key ARN")
    if scheme == "v2":
        require(isinstance(config.get("tenant"), str) and config["tenant"].strip(), "missing fingerprint tenant")
        # v5.1 Revision I §1.3: Format-agnostic cross-account preimage (canonicalizer ran above;
        # `format`, `provider`, `account`, and `version` are omitted so Vault `API_KEY` vs endpoint
        # `PAT` drift never breaks cross-account `COPIED_OUT` equality).
        preimage = bytearray(b"irongraph.fingerprint.v2")
        for part in (config["tenant"].encode(), canonical):
            preimage.extend(len(part).to_bytes(8, "big"))
            preimage.extend(part)
    else:
        tags = [config[k] for k in ("tenant", "provider", "account", "version")]
        require(all(isinstance(v, str) and v.strip() for v in tags), "missing fingerprint scope")
        preimage = bytearray(b"irongraph.fingerprint.v1")
        for part in (config["tenant"].encode(), config["provider"].encode(), config["account"].encode(),
                     config["version"].encode(), fmt.encode(), canonical):
            preimage.extend(len(part).to_bytes(8, "big"))
            preimage.extend(part)
    hashed = hashlib.sha256(bytes(preimage)).digest()
    result = aws("kms", "generate-mac", "--key-id", key, "--mac-algorithm", "HMAC_SHA_256",
                 "--message", "fileb:///dev/stdin", payload=hashed)
    mac = base64.b64decode(result["Mac"], validate=True)
    require(result["KeyId"] == key and result["MacAlgorithm"] == "HMAC_SHA_256" and len(mac) == 32,
            "fingerprint key or algorithm mismatch")
    return {
        "scheme": f"irongraph.fingerprint.{scheme}",
        "fingerprint_version": 2 if scheme == "v2" else 1,
        "key_version": config.get("version", "cross-account"),
        "detected_format": fmt,
        "format": fmt,
        "key_ref": digest(key.encode()),
        "fingerprint": mac.hex(),
    }


def change(kind, origin, target, binding, predicate, now, decision="Verified", expiry=None):
    return {"kind": kind, "from": origin, "to": target, "binding": binding, "predicate": predicate,
            "evidence": digest(encode([kind, binding, now, decision])), "decision": decision,
            "valid_from": now, "valid_until": expiry, "context": None, "action": None,
            "public": False, "tainted": False, "cost": None}


def iam(config):
    """Read AWS IAM key metadata with transcript-measured coverage (v4 Defect 9)."""
    arn = config["user_arn"]
    match = re.fullmatch(r"arn:aws:iam::(\d{12}):user/(?:[A-Za-z0-9+=,.@_-]+/)*([A-Za-z0-9+=,.@_-]+)", arn)
    require(match, "expected a single IAM user ARN")
    account, user = match.groups()
    required_actions = config.get("required_actions", ["sts:GetCallerIdentity", "iam:GetUser", "iam:ListAccessKeys"])
    granted_actions = []
    page_tokens = ["page-0"]
    all_pages = False
    permissions_ok = True
    try:
        require(aws("sts", "get-caller-identity")["Account"] == account, "wrong AWS account")
        granted_actions.append("sts:GetCallerIdentity")
        before = aws("iam", "get-user", "--user-name", user)["User"]
        require(before["Arn"] == arn and before["UserId"] == config["user_id"], "IAM identity changed")
        granted_actions.append("iam:GetUser")
        result = aws("iam", "list-access-keys", "--user-name", user)
        granted_actions.append("iam:ListAccessKeys")
        all_pages = not result.get("IsTruncated") and not result.get("NextToken") and not result.get("Marker")
        require(all_pages, "incomplete IAM response")
        after = aws("iam", "get-user", "--user-name", user)["User"]
        require(after["Arn"] == arn and after["UserId"] == before["UserId"], "identity changed during read")
    except subprocess.CalledProcessError as exc:
        err_txt = (exc.stderr or b"").decode("utf-8", "ignore")
        if "AccessDenied" in err_txt or "UnauthorizedOperation" in err_txt:
            permissions_ok = False
            result = {"AccessKeyMetadata": []}
        else:
            raise
    if "granted_actions_override" in config:
        granted_actions = list(config["granted_actions_override"])
    permissions_ok = permissions_ok and set(required_actions).issubset(set(granted_actions))
    versions = dict(config["artifacts"])
    allow_discovery = bool(config.get("allow_discovery", False))
    require(versions and len(set(versions.values())) == len(versions), "expected distinct version bindings")
    seen = {}
    for row in result["AccessKeyMetadata"]:
        ref = digest(row["AccessKeyId"].encode())
        require(row["UserName"] == user and row["Status"] in ("Active", "Inactive") and ref not in seen,
                "unexpected credential metadata")
        if ref not in versions:
            if not allow_discovery:
                require(False, "unexpected credential inventory")
            versions[ref] = f"aws-iam-key:{account}:{ref[:16]}"
        seen[ref] = row["Status"]
    missing = set(versions.keys()) - set(seen.keys())
    if permissions_ok and missing and not allow_discovery:
        require(False, "missing credential requires independent retirement evidence")
    now = int(time.time())
    canary = json.loads(Path(config["canary_file"]).read_bytes())
    canary_ok = (canary["producer"] == config["producer"] and canary["scope"] == config["scope"]
                 and canary["passed"] is True and type(canary["at"]) is int and 0 <= now - canary["at"] <= 86400)
    require(canary_ok or not permissions_ok, "no current independent canary")
    kind = "AUTHENTICATES_AS"
    changes = []
    if permissions_ok:
        changes = [change(kind, versions[k], config["principal"], k, "active_binding", now,
                          "Verified" if seen[k] == "Active" else "Delete") for k in sorted(seen)]
        for k in sorted(missing):
            changes.append(change(kind, versions[k], config["principal"], k, "active_binding", now, "Delete"))
    reconciled = bool(permissions_ok and all_pages and canary_ok)
    transcript = {
        "producer": config["producer"],
        "account": account,
        "required_actions": sorted(required_actions),
        "granted_actions": sorted(granted_actions),
        "page_tokens": page_tokens,
        "all_pages": all_pages,
        "canary_at": canary["at"],
        "reconciled": reconciled,
    }
    t_digest = digest(encode(["irongraph.transcript.v1", transcript]))
    subjects = [a["from"] for a in changes] if changes else sorted(versions.values())
    coverage = [{"kind": kind, "subject": subj, "since": now, "through": now,
                 "canary_at": canary["at"], "reconciled": reconciled,
                 "permissions_ok": permissions_ok, "all_pages": all_pages,
                 "transcript_digest": t_digest}
                for subj in subjects]
    return now, coverage, changes


def agent(config):
    """Read a trusted EDR export. No process command lines, tokens or file contents."""
    feed = json.loads(Path(config["export_file"]).read_bytes())
    now = int(time.time())
    require(feed["scope"] == config["scope"] and feed["tenant"] == config["tenant"] and
            0 <= now - feed["observed_at"] <= 120, "stale or mismatched runtime observations")
    allow_unregistered = bool(config.get("allow_unregistered", False))
    changes = []
    for row in feed["runtimes"]:
        require(row["environment"] in ("endpoint", "saas", "self_hosted", "cloud")
                and re.fullmatch("[a-f0-9]{64}", row["deployment_digest"]), "invalid runtime deployment")
        identity = config["instances"].get(row["instance"])
        if identity is None:
            require(allow_unregistered, "unregistered runtime or deployment")
            runtime_id = f"unregistered:{row['environment']}:{digest(encode([row['instance']]))[:16]}"
            class_id = config.get("unregistered_class", "unregistered-agent-class")
        else:
            require(row["environment"] == identity["environment"]
                    and row["deployment_digest"] == identity["deployment_digest"],
                    "unregistered runtime or deployment")
            runtime_id = identity["runtime"]
            class_id = identity["class"]
        if row["environment"] == "endpoint":
            require(row["local_model"] is True or (row["stdio_child"] is True and
                    row["child_parent_id"] == row["process_id"] and row["process_id"]),
                    "unconfirmed endpoint process relationship")
        changes.append(change("INSTANTIATES_CLASS", runtime_id, class_id,
                              digest(encode([row["instance"], row["deployment_digest"]])),
                              "attested_runtime", feed["observed_at"], expiry=feed["observed_at"] + 180))
    require(changes and len({a["from"] for a in changes}) == len(changes), "ambiguous agent export")
    # Positive observations alone cannot assert completeness or grant tool access.
    return feed["observed_at"], [], changes


def device_posture(config):
    """Ingest MDM/TPM 2.0 / Secure Enclave device posture into signed IronGraph lineage pages.
    Binds each hardware DPoP key thumbprint (`dpop_jkt_sha256`) to its device runtime & class."""
    feed = json.loads(Path(config["export_file"]).read_bytes())
    now = int(time.time())
    require(
        feed.get("schema") == "irongraph.device_posture_export.v1"
        and feed["scope"] == config["scope"]
        and feed["tenant"] == config["tenant"]
        and 0 <= now - feed["observed_at"] <= 300,
        "stale or mismatched device posture export",
    )
    changes = []
    for dev in feed["devices"]:
        require(
            dev["device_uri"].startswith("urn:irongraph:device:")
            and re.fullmatch("[a-f0-9]{64}", dev["dpop_jkt_sha256"])
            and dev["cert_valid_from"] <= now < dev["cert_valid_until"],
            "invalid device certificate or DPoP thumbprint",
        )
        require(
            dev.get("mdm_compliant") is True and dev.get("hardware_key_non_exportable") is True,
            "device fails MDM compliance or hardware non-exportable key gate",
        )
        changes.append(
            change(
                "INSTANTIATES_CLASS",
                dev["node_id"],
                dev["agent_class"],
                dev["dpop_jkt_sha256"],
                "attested_hardware_device",
                feed["observed_at"],
                expiry=min(feed["observed_at"] + 900, dev["cert_valid_until"]),
            )
        )
    require(changes and len({c["from"] for c in changes}) == len(changes), "ambiguous device posture export")
    return feed["observed_at"], [], changes


def aws_org_iam(config):
    """Multi-account AWS Organizations IAM fan-out collector with per-account transcript coverage.
    Reads paginated account snapshots (or live read-only AWS STS AssumeRole responses) and
    downgrades any account encountering AccessDenied strictly to ADVISORY."""
    feed = json.loads(Path(config["org_export_file"]).read_bytes())
    now = int(time.time())
    require(
        feed.get("schema") == "irongraph.aws_org_iam.v1"
        and feed["tenant"] == config["tenant"]
        and feed["scope"] == config["scope"]
        and 0 <= now - feed["observed_at"] <= 300,
        "stale or mismatched AWS Organizations export",
    )
    canary = json.loads(Path(config["canary_file"]).read_bytes())
    canary_ok = (
        canary["producer"] == config["producer"]
        and canary["scope"] == config["scope"]
        and canary["passed"] is True
        and type(canary["at"]) is int
        and 0 <= now - canary["at"] <= 86400
    )
    changes, coverage = [], []
    for acct in feed["accounts"]:
        acct_id = acct["account_id"]
        require(re.fullmatch(r"\d{12}", acct_id), f"invalid AWS account ID: {acct_id}")
        perms_ok = bool(acct.get("permissions_ok", False))
        all_pages = bool(acct.get("all_pages", False)) and not acct.get("next_token")
        reconciled = bool(perms_ok and all_pages and canary_ok)
        t_digest = digest(encode(["irongraph.transcript.v1", config["producer"], acct_id, perms_ok, all_pages]))
        if perms_ok:
            for grant in acct.get("role_assumptions", []):
                changes.append(
                    change(
                        "CAN_ASSUME_ROLE",
                        grant["principal"],
                        grant["target_role"],
                        digest(encode([acct_id, grant["principal"], grant["target_role"]])),
                        "joint_policy_allows",
                        feed["observed_at"],
                        "Verified" if grant.get("active", True) else "Delete",
                    )
                )
        for subj in sorted(acct.get("covered_subjects", [f"aws-acct:{acct_id}"])):
            coverage.append(
                {
                    "kind": "CAN_ASSUME_ROLE",
                    "subject": subj,
                    "since": feed["observed_at"],
                    "through": feed["observed_at"],
                    "canary_at": canary["at"],
                    "reconciled": reconciled,
                    "permissions_ok": perms_ok,
                    "all_pages": all_pages,
                    "transcript_digest": t_digest,
                }
            )
    require(coverage, "empty AWS Organizations export")
    return feed["observed_at"], coverage, changes


def idp_oauth(config):
    """Paginated Enterprise IdP (Okta / Entra ID) OAuth consent & group-membership collector."""
    feed = json.loads(Path(config["export_file"]).read_bytes())
    now = int(time.time())
    require(
        feed.get("schema") == "irongraph.idp_oauth.v1"
        and feed["tenant"] == config["tenant"]
        and feed["scope"] == config["scope"]
        and 0 <= now - feed["observed_at"] <= 300,
        "stale or mismatched IdP OAuth export",
    )
    all_pages = bool(feed.get("all_pages", False)) and not feed.get("next_link")
    perms_ok = bool(feed.get("permissions_ok", False))
    changes = []
    for grant in feed.get("oauth_grants", []):
        changes.append(
            change(
                "GRANT_ACTS_AS",
                grant["grant_id"],
                grant["principal"],
                digest(encode([grant["grant_id"], grant["principal"], grant.get("scopes", [])])),
                "delegated_oauth_grant",
                feed["observed_at"],
                "Verified" if grant.get("active", True) else "Delete",
                expiry=grant.get("expires_at"),
            )
        )
    for mem in feed.get("memberships", []):
        changes.append(
            change(
                "MEMBER_OF",
                mem["member"],
                mem["group"],
                digest(encode([mem["member"], mem["group"]])),
                "group_membership",
                feed["observed_at"],
                "Verified" if mem.get("active", True) else "Delete",
            )
        )
    # IdP SSO/OAuth-anchored sandbox discovery: any standalone cloud testing project authenticated
    # via corporate IdP emits a live `AUTHENTICATES_AS` witness so unmonitored sandboxes trigger
    # Discovery by Contradiction (`DARK_SANDBOX_UNMONITORED`) instead of flying blind.
    for proj in feed.get("federated_projects", []):
        changes.append(
            change(
                "AUTHENTICATES_AS",
                proj["principal"],
                proj["project_id"],
                digest(encode(["idp_sso_federation", proj["principal"], proj["project_id"]])),
                "active_binding",
                feed["observed_at"],
                "Verified" if proj.get("active", True) else "Delete",
            )
        )
    t_digest = digest(encode(["irongraph.transcript.v1", config["producer"], perms_ok, all_pages]))
    coverage = [
        {
            "kind": "MEMBER_OF",
            "subject": subj,
            "since": feed["observed_at"],
            "through": feed["observed_at"],
            "canary_at": feed["observed_at"],
            "reconciled": bool(perms_ok and all_pages),
            "permissions_ok": perms_ok,
            "all_pages": all_pages,
            "transcript_digest": t_digest,
        }
        for subj in sorted(feed.get("covered_subjects", []))
    ]
    return feed["observed_at"], coverage, changes


def github_cicd(config):
    """GitHub / GitLab Org CI/CD secret metadata & OIDC trust collector (zero raw secret values)."""
    feed = json.loads(Path(config["export_file"]).read_bytes())
    now = int(time.time())
    require(
        feed.get("schema") == "irongraph.github_cicd.v1"
        and feed["tenant"] == config["tenant"]
        and feed["scope"] == config["scope"]
        and 0 <= now - feed["observed_at"] <= 300,
        "stale or mismatched CI/CD export",
    )
    changes = []
    for sec in feed.get("repo_secrets", []):
        require(re.fullmatch("[a-f0-9]{64}", sec["fingerprint_mac"]), "CI secret must be KMS HMAC fingerprint")
        changes.append(
            change(
                "CONTAINS_SECRET",
                sec["store_id"],
                sec["artifact_id"],
                sec["fingerprint_mac"],
                "secret_placement",
                feed["observed_at"],
                "Verified" if sec.get("present", True) else "Delete",
            )
        )
    for oidc in feed.get("oidc_trusts", []):
        changes.append(
            change(
                "CAN_MINT_AS",
                oidc["workflow_id"],
                oidc["target_role"],
                digest(encode([oidc["workflow_id"], oidc["target_role"], oidc.get("sub_claim", "")])),
                "oidc_federation_trust",
                feed["observed_at"],
            )
        )
    return feed["observed_at"], [], changes


def vault_audit(config):
    """HashiCorp Vault / Cloud Secrets Manager audit-log collector with ZK HMAC fingerprint correlation."""
    feed = json.loads(Path(config["export_file"]).read_bytes())
    now = int(time.time())
    require(
        feed.get("schema") == "irongraph.vault_audit.v1"
        and feed["tenant"] == config["tenant"]
        and feed["scope"] == config["scope"]
        and 0 <= now - feed["observed_at"] <= 300,
        "stale or mismatched Vault audit export",
    )
    changes = []
    for ev in feed.get("reads", []):
        require(re.fullmatch("[a-f0-9]{64}", ev["fingerprint_mac"]), "Vault audit must carry KMS HMAC fingerprint")
        changes.append(
            change(
                "CONSUMED_BY",
                ev["artifact_id"],
                ev["reader_principal"],
                ev["fingerprint_mac"],
                "vault_secret_read",
                ev["at"],
            )
        )
    return feed["observed_at"], [], changes


def egress_dns_witness(config):
    """v5.1 Passive ZTNA/Proxy/DNS shadow-sandbox collector (`*.googleapis.com`, `*.amazonaws.com`, `*.azure.com`)."""
    feed = json.loads(Path(config["export_file"]).read_bytes())
    now = int(time.time())
    require(
        feed.get("schema") == "irongraph.egress_dns_witness.v1"
        and feed["tenant"] == config["tenant"]
        and feed["scope"] == config["scope"]
        and 0 <= now - feed["observed_at"] <= 300,
        "stale or mismatched egress DNS witness export",
    )
    all_pages = bool(feed.get("all_pages", False)) and not feed.get("next_token")
    perms_ok = bool(feed.get("permissions_ok", False))
    changes = []
    for obs in feed.get("observations", []):
        host = obs["target_host"]
        if not host.endswith((".googleapis.com", ".amazonaws.com", ".azure.com")):
            continue
        changes.append(
            change(
                "AUTHENTICATES_AS",
                obs["source_principal"],
                obs["observed_account_or_project"],
                digest(encode(["egress_dns_witness", obs["source_principal"], host, obs["observed_account_or_project"]])),
                "active_binding",
                feed["observed_at"],
                "Verified",
            )
        )
    t_digest = digest(encode(["irongraph.transcript.v1", config["producer"], perms_ok, all_pages]))
    coverage = [
        {
            "kind": "AUTHENTICATES_AS",
            "subject": subj,
            "since": feed["observed_at"],
            "through": feed["observed_at"],
            "canary_at": feed["observed_at"],
            "reconciled": bool(perms_ok and all_pages),
            "permissions_ok": perms_ok,
            "all_pages": all_pages,
            "transcript_digest": t_digest,
        }
        for subj in sorted(feed.get("covered_subjects", ["egress-dns-proxy"]))
    ]
    return feed["observed_at"], coverage, changes


def find_irongraph_bin():
    env_bin = os.environ.get("IRONGRAPH_SERVER_BIN")
    here = Path(__file__).resolve()
    candidates = [
        here.parent / "irongraph-server",
        Path(env_bin) if env_bin else None,
        here.parents[2] / "target/release/irongraph-server" if len(here.parents) > 2 else None,
        here.parents[2] / "target/debug/irongraph-server" if len(here.parents) > 2 else None,
    ]
    for cand in candidates:
        if cand and cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    which = shutil.which("irongraph-server")
    if which:
        return which
    raise ValueError("irongraph-server binary not found for ML-DSA-87 signing")


def signed_page(config, sequence):
    now, coverage, changes = {
        "aws_iam": iam,
        "aws_org_iam": aws_org_iam,
        "idp_oauth": idp_oauth,
        "github_cicd": github_cicd,
        "vault_audit": vault_audit,
        "agent_export": agent,
        "device_posture": device_posture,
        "egress_dns_witness": egress_dns_witness,
    }[config["adapter"]](config)
    page = {"tenant": config["tenant"], "producer": config["producer"], "scope": config["scope"],
            "sequence": sequence, "event": digest(encode([sequence, changes])), "observed_at": now,
            "coverage": coverage, "changes": changes}
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / "signed"
        data.write_bytes(encode(["irongraph.page.v1", page]))
        sig = subprocess.run([find_irongraph_bin(), "pqc", "sign", "--key", config["signing_key"],
                              "--in", data], capture_output=True, check=True, timeout=10).stdout
    require(len(sig) == 4627, "ML-DSA-87 signing failed")
    return {"page": page, "signature": sig.hex()}


def post(config, signed):
    url = urlsplit(config["endpoint"])
    require(url.path == "/v3/pages" and url.hostname and not url.username and not url.password
            and not url.query and not url.fragment, "invalid intake URL")
    if url.scheme == "https":
        ctx = ssl.create_default_context(cafile=config.get("ca_file"))
        if "cert_file" in config:
            ctx.load_cert_chain(config["cert_file"], config["cert_key"])
        conn = HTTPSConnection(url.hostname, url.port, timeout=15, context=ctx)
    else:
        require(url.scheme == "http" and url.hostname in ("127.0.0.1", "::1"), "TLS required")
        conn = HTTPConnection(url.hostname, url.port, timeout=15)
    try:
        token = Path(config["token_file"]).read_text().strip()
        require(len(token) >= 32, "invalid ingestion token")
        conn.request("POST", url.path, encode(signed), {"Content-Type": "application/json",
                     "Authorization": "Bearer " + token, "X-IronGraph-Tenant": config["tenant"]})
        response = conn.getresponse()
        require(response.status == 200, "page rejected")
        revision = json.loads(response.read(4096))["revision"]
        require(type(revision) is int and revision > 0, "invalid intake result")
        return revision
    finally:
        conn.close()


def collect(config):
    directory = Path(config["spool"])
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = directory / "cursor.json"
        pin = digest(encode([config[k] for k in ("tenant", "scope", "producer", "adapter")]))
        state = json.loads(path.read_bytes()) if path.exists() else {"pin": pin, "next": 1}
        require(state["pin"] == pin, "spool bound to another stream")

        def persist():
            with tempfile.NamedTemporaryFile(dir=directory, delete=False) as tmp:
                tmp.write(encode(state))
                tmp.flush()
                os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

        if "pending" not in state:
            state["pending"] = signed_page(config, state["next"])
            persist()
        revision = post(config, state["pending"])
        state["next"] += 1
        del state["pending"]
        persist()
        return {"revision": revision, "next_sequence": state["next"]}


def federation(config):
    """Render reviewed policy candidates. No IAM or SCM writes."""
    account = config["account"]
    repo, branch, vpce = (config[k] for k in ("repository", "branch", "source_vpce"))
    require(re.fullmatch(r"\d{12}", account) and re.fullmatch(r"[\w.-]+/[\w.-]+", repo, re.ASCII)
            and re.fullmatch(r"[\w./-]+", branch, re.ASCII) and ".." not in branch
            and re.fullmatch("vpce-[a-f0-9]{8,17}", vpce), "expected exact AWS, repository, branch and endpoint")
    host = "token.actions.githubusercontent.com"
    subject = f"repo:{repo}:ref:refs/heads/{branch}"
    bound = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*",
             "Condition": {"StringNotEquals": {"aws:SourceVpce": vpce}}}]}
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
             "Principal": {"Federated": f"arn:aws:iam::{account}:oidc-provider/{host}"},
             "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {
                 host + ":aud": "sts.amazonaws.com", host + ":sub": subject}}}]}
    return {"context_draft": bound, "federation_trust_draft": trust,
            "review_digest": digest(encode([bound, trust])), "applied": False}


def dry_run(config, now):
    """Replay one reviewed AWS SourceVpce restriction against successful accesses."""
    proposal = federation(config)
    audit = json.loads(Path(config["audit_file"]).read_bytes())
    start, end = audit["since"], audit["through"]
    require(type(start) is int and type(end) is int and start >= 0 and end-start >= 7*86400
            and 0 <= now-end <= 86400 and audit["complete"] is True
            and audit["account"] == config["account"] and audit["principal"] == config["principal"]
            and audit["review_digest"] == proposal["review_digest"], "dry-run scope, time or coverage invalid")
    consumers = set(config["authorized_consumers"])
    require(consumers and all(isinstance(x, str) and x.strip() for x in consumers), "no declared consumers")
    observed, requests = set(), set()
    denials = 0
    unknown = 0
    for event in audit["uses"]:
        require(type(event["at"]) is int and start <= event["at"] < end and event["request_id"]
                and event["request_id"] not in requests, "invalid or duplicate request")
        requests.add(event["request_id"])
        if event["consumer"] not in consumers:
            unknown += 1
            continue
        observed.add(event["consumer"])
        if event.get("source_vpce") != config["source_vpce"]:
            denials += 1
    return {"review_digest":proposal["review_digest"], "requests":len(requests),
            "authorized_denials":denials, "unknown_consumers":unknown, "unseen_consumers":len(consumers-observed),
            "dry_run_passed":not denials and not unknown and consumers == observed, "applied":False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["collect", "fingerprint", "federation", "dry-run"])
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    config = json.loads(args.config.read_bytes())
    if args.action == "fingerprint":
        result = fingerprint(config, sys.stdin.buffer.read(65537))
    elif args.action == "dry-run":
        result = dry_run(config, int(time.time()))
    elif args.action == "federation":
        result = federation(config)
    else:
        result = collect(config)
    print(json.dumps(result))
    if result.get("dry_run_passed") is False:
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        reason = str(error)[:200] if isinstance(error, (ValueError, KeyError, OSError)) else type(error).__name__
        sys.exit(f"Adapter failed ({type(error).__name__}): {reason}")

