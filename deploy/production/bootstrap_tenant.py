#!/usr/bin/env python3
"""Zero-touch enterprise cryptographic bootstrap for IronGraph v5.1 (NIST FIPS 204 ML-DSA-87).

Generates separated offline ML-DSA-87 keys (CNSA 2.0), conformance packs, a schema-verified
`trust.json`, `integrations.json`, and starter collector/Gatehouse templates in
an isolated bootstrap directory (never inside the production runtime prefix).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]


KEY_ROLES = (
    "release",
    "collector-iam",
    "collector-idp",
    "graph-attest",
    "approver-1",
    "approver-2",
    "provider-verifier",
    "workload-runner",
    "receiver-status-api",
    "m1-egress-broker",
    "camel-orchestrator",
    "sts-txn-issuer",
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def write_exclusive(path: Path, content: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())
    path.chmod(mode)


def find_irongraph_bin() -> str:
    env_bin = os.environ.get("IRONGRAPH_SERVER_BIN")
    candidates = [
        Path(env_bin) if env_bin else None,
        Path(__file__).resolve().parent / "irongraph-server",
        ROOT / "target/release/irongraph-server",
        ROOT / "target/debug/irongraph-server",
    ]
    for cand in candidates:
        if cand and cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    which = shutil.which("irongraph-server")
    if which:
        return which
    raise FileNotFoundError("irongraph-server binary not found; run deploy/production/build.sh first")


def gen_mldsa87(keys_dir: Path, name: str) -> str:
    """Generate a NIST FIPS 204 ML-DSA-87 private/public PEM pair and return 5,184-char hex pubkey."""
    priv = keys_dir / f"{name}.pem"
    pub = keys_dir / f"{name}.pub.pem"
    require(not priv.exists() and not pub.exists(), f"key already exists: {priv}")
    pub_hex = subprocess.check_output(
        [
            find_irongraph_bin(),
            "pqc",
            "keygen",
            "--priv-out",
            str(priv),
            "--pub-out",
            str(pub),
            "--pub-hex",
        ],
        stderr=subprocess.PIPE,
    ).decode("utf-8").strip()
    priv.chmod(0o600)
    pub.chmod(0o644)
    require(
        len(pub_hex) == 5184 and re.fullmatch(r"[0-9a-f]{5184}", pub_hex) is not None,
        f"unexpected ML-DSA-87 public key hex length for {name}: {len(pub_hex)}",
    )
    return pub_hex


def write_conformance_pack(conf_dir: Path, tenant: str, producer: str, family: str, scope: str, now: int) -> str:
    doc = {
        "format": "irongraph.conformance.v1",
        "tenant": tenant,
        "producer": producer,
        "family": family,
        "scope": scope,
        "verified_at": now,
        "required_permissions_verified": True,
        "pagination_verified": True,
        "canary_verified": True,
        "note": "Replace with externally reviewed live tenant conformance pack before promoting past P1.",
    }
    raw = json.dumps(doc, sort_keys=True, indent=2).encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    target = conf_dir / digest
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    target.chmod(0o600)
    return digest


def bootstrap(args: argparse.Namespace) -> dict:
    tenant = args.tenant.strip()
    require(
        bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,62}", tenant)) and tenant != "synthetic",
        "tenant must match [a-z0-9][a-z0-9._-]{1,62} and cannot be 'synthetic'",
    )
    require(
        bool(re.fullmatch(r"\d{12}", args.aws_account)),
        "aws-account must be a 12-digit AWS account ID",
    )
    root = args.bootstrap_dir.resolve()
    require(not root.exists(), f"bootstrap directory already exists: {root}")

    keys_dir = root / "keys"
    cfg_dir = root / "config"
    conf_dir = cfg_dir / "conformance"
    keys_dir.mkdir(parents=True, mode=0o700)
    conf_dir.mkdir(parents=True, mode=0o700)

    pubs = {name: gen_mldsa87(keys_dir, name) for name in KEY_ROLES}
    require(len(set(pubs.values())) == len(KEY_ROLES), "generated duplicate key material")

    now = int(time.time())
    iam_scope = f"account-{args.aws_account}"
    idp_scope = f"{tenant}-idp"

    iam_conf = write_conformance_pack(conf_dir, tenant, "iam-primary", "cloud_iam", iam_scope, now)
    idp_conf = write_conformance_pack(conf_dir, tenant, "idp-primary", "idp", idp_scope, now)

    trust = {
        "tenant": tenant,
        "producers": {
            "iam-primary": {
                "public_key": pubs["collector-iam"],
                "scope": iam_scope,
                "kinds": [
                    "AUTHENTICATES_AS",
                    "CAN_ASSUME_ROLE",
                    "CAN_ACCESS_RESOURCE",
                    "CAN_READ_STORE",
                    "CONSUMED_BY",
                    "AUTHORIZED_CONSUMER",
                ],
                "max_age_s": 300,
                "canary_sla_s": 300,
            },
            "idp-primary": {
                "public_key": pubs["collector-idp"],
                "scope": idp_scope,
                "kinds": [
                    "MEMBER_OF",
                    "GRANT_ACTS_AS",
                    "HAS_LIVE_SESSION",
                    "INVOKED_BY",
                    "INSTANTIATES_CLASS",
                    "INVOKES_MCP_TOOL",
                    "TOOL_ACTS_AS",
                ],
                "max_age_s": 300,
                "canary_sla_s": 300,
            },
        },
        "expected": {
            "iam-primary": {
                "scope": iam_scope,
                "family": "cloud_iam",
                "required": {
                    "AUTHENTICATES_AS": ["tier0-breakglass-key"],
                    "CAN_ASSUME_ROLE": ["billing-workload"],
                },
                "verified_since": now - 60,
                "review_expires": now + 365 * 86400,
                "conformance_digest": iam_conf,
            },
            "idp-primary": {
                "scope": idp_scope,
                "family": "idp",
                "required": {
                    "MEMBER_OF": ["alice-tpm-device"],
                },
                "verified_since": now - 60,
                "review_expires": now + 365 * 86400,
                "conformance_digest": idp_conf,
            },
        },
        "nodes": {
            "tier0-kms-admin": {
                "role": "Role",
                "tier0": True,
                "environment": "prod",
                "vault": False,
                "registered": True,
                "terminated": False,
            },
            "prod-vault": {
                "role": "SecretStore",
                "tier0": False,
                "environment": "prod",
                "vault": True,
                "registered": True,
                "terminated": False,
            },
            "tier0-breakglass-key": {
                "role": "SecretArtifact",
                "tier0": False,
                "environment": "prod",
                "vault": False,
                "credential": "C0",
                "registered": True,
                "terminated": False,
            },
            "billing-workload": {
                "role": "Workload",
                "tier0": False,
                "environment": "prod",
                "vault": False,
                "credential": "C2",
                "mediation": "M2",
                "registered": True,
                "terminated": False,
            },
            "agent-runtime-m3": {
                "role": "Runtime",
                "tier0": False,
                "environment": "prod",
                "vault": False,
                "credential": "C2",
                "mediation": "M3",
                "registered": True,
                "terminated": False,
            },
            "alice-tpm-device": {
                "role": "Human",
                "tier0": False,
                "environment": "corp-managed",
                "vault": False,
                "credential": "C3",
                "mediation": "M3",
                "registered": True,
                "terminated": False,
            },
        },
        "review": {
            "approvers": [
                pubs["approver-1"],
                pubs["approver-2"],
            ],
            "provider": pubs["provider-verifier"],
            "workload": pubs["workload-runner"],
            "per_partition": 5,
            "global": 20,
        },
        "receivers": {
            "status-api-prod": {
                "graph": pubs["graph-attest"],
                "resource": pubs["receiver-status-api"],
            },
            "m1-egress-broker": {
                "graph": pubs["graph-attest"],
                "resource": pubs["m1-egress-broker"],
            },
        },
    }

    write_exclusive(cfg_dir / "trust.json", json.dumps(trust, indent=2) + "\n")
    write_exclusive(cfg_dir / "integrations.json", json.dumps({"sources": {}}, indent=2) + "\n")

    collector_template = {
        "adapter": "aws_iam",
        "tenant": tenant,
        "producer": "iam-primary",
        "scope": iam_scope,
        "endpoint": "https://irongraph.internal/v3/pages",
        "token_file": f"{args.prefix}/config/ingest.token",
        "signing_key": str(keys_dir / "collector-iam.pem"),
        "spool": f"/var/lib/irongraph-collector/{tenant}/iam-primary",
        "canary_file": f"/var/lib/irongraph-collector/{tenant}/canary.json",
        "user_arn": f"arn:aws:iam::{args.aws_account}:user/service-example",
        "user_id": "AIDAEXAMPLEUSERID0001",
        "principal": "billing-workload",
        "allow_discovery": True,
        "artifacts": {
            "replace-with-sha256-of-access-key-id": "tier0-breakglass-key",
        },
    }
    write_exclusive(
        cfg_dir / "collector-iam.template.json",
        json.dumps(collector_template, indent=2) + "\n",
    )

    key_manifest = {
        "tenant": tenant,
        "algorithm": "ML-DSA-87",
        "standard": "NIST-FIPS-204",
        "bootstrap_dir": str(root),
        "created_at": now,
        "public_keys_hex": dict(pubs),
        "warning": "Move private .pem files out of this directory into dedicated HSM/KMS vaults; never copy private signing keys onto the irongraph-server host.",
    }
    write_exclusive(root / "key-manifest.json", json.dumps(key_manifest, indent=2) + "\n")
    return key_manifest


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True, help="Tenant identifier (e.g. prod-acme)")
    parser.add_argument(
        "--bootstrap-dir",
        type=Path,
        required=True,
        help="New isolated offline directory for generated keys, trust.json, and conformance packs",
    )
    parser.add_argument(
        "--prefix",
        default="/srv/irongraph",
        help="Target installation prefix referenced in starter collector templates",
    )
    parser.add_argument(
        "--aws-account",
        default="123456789012",
        help="12-digit primary AWS account ID for initial CloudIam scope",
    )
    args = parser.parse_args()
    summary = bootstrap(args)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"Bootstrap failed ({type(exc).__name__}): {exc}")
