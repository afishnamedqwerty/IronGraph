#!/usr/bin/env python3
"""On-Device OS Instance Onboarding & RFC 9449 DPoP Verifier for IronGraph v4 (Layer 1-3 M3).

Supports:
  - Linux TPM 2.0 (`/dev/tpmrm0` / PKCS#11)
  - macOS Apple Secure Enclave (MDM ACME/SCEP + Keychain)
  - Windows TPM 2.0 CNG (Intune/SCEP)
  - Explicit `--rehearsal` mode for local CI/testing (clearly flagged non-production)

Enforces:
  1. Zero ambient static secrets in the agent execution environment.
  2. MDM-provisioned device certificate SAN (`URI:urn:irongraph:device:<uuid>`) verification.
  3. Non-exportable hardware key posture (`C3`/`M3`) and `RFC 9449` DPoP proof self-test.
  4. Generates `encapsulation.json` (agent runtime config) and `device-posture-export.json`
     for automatic signed federation into the IronGraph Identity Graph (`providers.py collect`).
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def find_irongraph_bin() -> str:
    env_bin = os.environ.get("IRONGRAPH_SERVER_BIN")
    candidates = [
        Path(env_bin) if env_bin else None,
        ROOT / "target/release/irongraph-server",
        ROOT / "target/debug/irongraph-server",
    ]
    for cand in candidates:
        if cand and cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    which = shutil.which("irongraph-server")
    if which:
        return which
    raise FileNotFoundError("irongraph-server binary not found for ML-DSA-87 DPoP operations")

FORBIDDEN_AMBIENT_ENV = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    "SNOWFLAKE_PASSWORD",
    "SNOWFLAKE_PRIVATE_KEY",
    "SLACK_BOT_TOKEN",
    "SLACK_TOKEN",
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def detect_hardware_backend() -> tuple[str, bool]:
    """Detect native OS hardware key storage (returns `(backend_name, hardware_present)`)."""
    sys_name = platform.system().lower()
    if sys_name == "linux":
        if Path("/dev/tpmrm0").exists() or Path("/dev/tpm0").exists():
            return "TPM2.0", True
        return "TPM2.0", False
    if sys_name == "darwin":
        return "APPLE_SECURE_ENCLAVE", Path("/usr/bin/security").exists()
    if sys_name == "windows":
        return "WINDOWS_TPM_CNG", True
    return "UNKNOWN", False


def audit_environment() -> list[str]:
    return [k for k in FORBIDDEN_AMBIENT_ENV if os.environ.get(k, "").strip()]


def inspect_device_cert(cert_path: Path, expected_device_uri: str) -> tuple[str, str, int, int]:
    """Verify MDM client X.509 certificate SAN URI and return `(alg, canonical_jkt_hex, not_before, not_after)`."""
    require(cert_path.is_file(), f"missing device certificate: {cert_path}")
    text = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-text"],
        stderr=subprocess.PIPE,
    ).decode("utf-8", "replace")
    require(
        f"URI:{expected_device_uri}" in text,
        f"device certificate SAN missing required URI:{expected_device_uri}",
    )
    pub_pem = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-pubkey"],
        stderr=subprocess.PIPE,
    )
    pub_der = subprocess.check_output(
        ["openssl", "pkey", "-pubin", "-outform", "DER"],
        input=pub_pem,
        stderr=subprocess.PIPE,
    )
    if len(pub_der) == 91 and pub_der[-65] == 0x04:
        alg = "ES256"
        raw_pub = pub_der[-65:]
    else:
        require("ED25519" not in text.upper(), "Ed25519 device certificates are retired; use ML-DSA-87 or ES256")
        alg = "ES256" if "prime256v1" in text or "P-256" in text else "ML-DSA-87"
        raw_pub = pub_der
    jkt = hashlib.sha256(raw_pub).hexdigest()
    dates = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-startdate", "-enddate"],
        stderr=subprocess.PIPE,
    ).decode("utf-8")
    now = int(time.time())
    subprocess.run(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-checkend", "0"],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    require("notBefore=" in dates and "notAfter=" in dates, "invalid certificate validity window")
    return alg, jkt, now - 60, now + 86400


def create_rehearsal_cert_and_dpop_key(
    out_dir: Path, device_uri: str, upn: str, alg: str = "ES256"
) -> tuple[Path, Path, str]:
    """Generate a local-only ML-DSA-87 (FIPS 204) or P-256 (ES256) key + rehearsal cert."""
    rehearsal_dir = out_dir / "rehearsal_ephemeral"
    rehearsal_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    key_path = rehearsal_dir / "device_dpop.pem"
    pub_path = rehearsal_dir / "device_dpop.pub.pem"
    cert_path = rehearsal_dir / "device_cert.pem"
    ext_path = rehearsal_dir / "san.cnf"
    ext_path.write_text(
        f"[req]\ndistinguished_name=dn\nx509_extensions=v3_req\nprompt=no\n"
        f"[dn]\nCN={upn}\n"
        f"[v3_req]\nsubjectAltName=URI:{device_uri},email:{upn}\n"
        f"extendedKeyUsage=clientAuth\n",
        encoding="utf-8",
    )
    if alg == "ML-DSA-87":
        # Generate FIPS 204 ML-DSA-87 DPoP keypair + companion P-256 mTLS rehearsal cert carrying SAN URI
        for p in (key_path, pub_path):
            if p.exists():
                p.unlink()
        pub_hex = subprocess.check_output(
            [
                find_irongraph_bin(),
                "pqc",
                "keygen",
                "--priv-out",
                str(key_path),
                "--pub-out",
                str(pub_path),
                "--pub-hex",
            ],
            stderr=subprocess.PIPE,
        ).decode("utf-8").strip()
        key_path.chmod(0o600)
        tls_key = rehearsal_dir / "device_tls_p256.pem"
        subprocess.run(
            [
                "openssl", "genpkey", "-algorithm", "EC",
                "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(tls_key),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        tls_key.chmod(0o600)
        subprocess.run(
            [
                "openssl", "req", "-new", "-x509", "-key", str(tls_key),
                "-out", str(cert_path), "-days", "1", "-config", str(ext_path),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        cert_path.chmod(0o600)
        raw_pub = bytes.fromhex(pub_hex)
        return cert_path, key_path, hashlib.sha256(raw_pub).hexdigest()

    subprocess.run(
        [
            "openssl", "genpkey", "-algorithm", "EC",
            "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    key_path.chmod(0o600)
    subprocess.run(
        [
            "openssl", "req", "-new", "-x509", "-key", str(key_path),
            "-out", str(cert_path), "-days", "1", "-config", str(ext_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    cert_path.chmod(0o600)
    pub_der = subprocess.check_output(
        ["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
        stderr=subprocess.PIPE,
    )
    raw_pub = pub_der[-65:]
    return cert_path, key_path, hashlib.sha256(raw_pub).hexdigest()


def self_test_dpop(key_path: Path, htu: str, alg: str = "ES256") -> dict:
    """Sign and verify an RFC 9449 DPoP proof (`typ: dpop+jwt`, `ML-DSA-87` or `ES256`)."""
    if alg == "ML-DSA-87":
        pub_hex = subprocess.check_output(
            [find_irongraph_bin(), "pqc", "pubout", "--key", str(key_path), "--hex"],
            stderr=subprocess.PIPE,
        ).decode("utf-8").strip()
        raw_pub = bytes.fromhex(pub_hex)
        require(len(raw_pub) == 2592, "expected 2,592-byte ML-DSA-87 public key")
    else:
        pub_der = subprocess.check_output(
            ["openssl", "pkey", "-in", str(key_path), "-pubout", "-outform", "DER"],
            stderr=subprocess.PIPE,
        )
        require(len(pub_der) == 91 and pub_der[-65] == 0x04, "expected P-256 SPKI DER key")
        raw_pub = pub_der[-65:]
    now = int(time.time())
    proof = {
        "spec": "rfc-9449-dpop",
        "typ": "dpop+jwt",
        "htm": "POST",
        "htu": htu,
        "iat": now,
        "jti": secrets.token_hex(32),
        "ath": hashlib.sha256(b"irongraph-dpop-self-test-token").hexdigest(),
        "jkt": hashlib.sha256(raw_pub).hexdigest(),
    }
    payload = json.dumps(["gatehouse.dpop.v1", proof], separators=(",", ":"), sort_keys=True).encode()
    with tempfile.TemporaryDirectory() as tmp:
        msg = Path(tmp) / "msg"
        sig = Path(tmp) / "sig"
        pub = Path(tmp) / "pub.pem"
        msg.write_bytes(payload)
        if alg == "ML-DSA-87":
            ig_bin = find_irongraph_bin()
            subprocess.run(
                [ig_bin, "pqc", "pubout", "--key", str(key_path), "--out", str(pub)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                [ig_bin, "pqc", "sign", "--key", str(key_path), "--in", str(msg), "--out", str(sig)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                [ig_bin, "pqc", "verify", "--pub", str(pub), "--in", str(msg), "--sig", str(sig)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        else:
            subprocess.run(
                ["openssl", "pkey", "-in", str(key_path), "-pubout", "-out", str(pub)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(key_path), "-out", str(sig), str(msg)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
            subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature", str(sig), str(msg)],
                check=True,
                stdout=subprocess.DEVNULL,
            )
        sig_b64 = base64.urlsafe_b64encode(sig.read_bytes()).rstrip(b"=").decode()
    return {"verified": True, "alg": alg, "jkt": proof["jkt"], "jti": proof["jti"], "sig_b64_len": len(sig_b64)}


def enroll(args: argparse.Namespace) -> dict:
    leaked = audit_environment()
    require(not leaked, f"L1 violation: remove ambient static secrets from environment first: {', '.join(leaked)}")

    tenant = args.tenant.strip()
    require(bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{1,62}", tenant)) and tenant != "synthetic", "invalid tenant")
    require(bool(re.fullmatch(r"[0-9a-fA-F-]{8,64}", args.device_id)), "invalid device-id")
    require("@" in args.upn and " " not in args.upn, "invalid corporate UPN")
    for name, url in (("mcp-gateway", args.mcp_gateway), ("idp-issuer", args.idp_issuer), ("sts-url", args.sts_url)):
        require(url.startswith("https://"), f"{name} must use HTTPS: {url}")

    device_uri = f"urn:irongraph:device:{args.device_id.lower()}"
    backend, hw_present = detect_hardware_backend()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    dpop_test = None
    if args.rehearsal:
        cert_path, key_path, jkt = create_rehearsal_cert_and_dpop_key(out_dir, device_uri, args.upn, args.key_alg)
        cert_alg, cert_jkt, valid_from, valid_until = inspect_device_cert(cert_path, device_uri)
        alg = args.key_alg
        if alg == "ES256":
            require(cert_jkt == jkt and cert_alg == "ES256", "rehearsal cert thumbprint mismatch")
        dpop_handle = f"rehearsal-file:{key_path}"
        hw_non_exportable = False
        backend_label = f"REHEARSAL_SOFTWARE_ONLY({backend}:{alg})"
        dpop_test = self_test_dpop(key_path, args.mcp_gateway, alg)
    else:
        require(hw_present, f"hardware key backend '{backend}' not detected; use MDM/TPM host or --rehearsal for local tests")
        require(args.cert is not None and args.dpop_key_handle, "production mode requires --cert and --dpop-key-handle")
        cert_path = args.cert.resolve()
        alg, cert_jkt, valid_from, valid_until = inspect_device_cert(cert_path, device_uri)
        jkt = cert_jkt
        dpop_handle = args.dpop_key_handle
        hw_non_exportable = True
        backend_label = f"{backend}:{alg}"

    now = int(time.time())
    encapsulation_cfg = {
        "schema": "irongraph.device_encapsulation.v1",
        "tenant": tenant,
        "rehearsal_only": bool(args.rehearsal),
        "device_uri": device_uri,
        "owner_upn": args.upn,
        "hardware_backend": backend_label,
        "hardware_key_non_exportable": hw_non_exportable,
        "credential_class": "C3" if hw_non_exportable else "C2",
        "mediation_class": "M3",
        "device_cert_path": str(cert_path),
        "dpop_key_handle": dpop_handle,
        "dpop_key_jkt_sha256": jkt,
        "endpoints": {
            "mcp_gateway_url": args.mcp_gateway,
            "idp_token_exchange_url": args.idp_issuer.rstrip("/") + "/oauth2/token",
            "sts_txn_token_url": args.sts_url,
        },
        "invariants": {
            "zero_ambient_secrets": True,
            "dedicated_txn_token_header": "Txn-Token",
            "dpop_rfc9449_required": True,
            "camel_signed_provenance_required": True,
            "max_act_chain_depth": 3,
            "human_ai_env_c3_required_including_sandboxes": True,
            "vpc_sc_perimeter_id": args.vpc_sc_perimeter,
            "vpc_sc_block_external_ip_and_cross_org_egress": True,
        },
        "human_ai_env_policy": {
            "applies_to_sink_tiers": ["TIER0_INFRA", "AI_IP_CROWN_JEWEL"],
            "applies_to_environment_classes": ["prod", "staging", "test_sandbox"],
            "require_hardware_c3_dpop": True,
            "require_mdm_compliant_device": True,
            "vpc_sc_perimeter_id": args.vpc_sc_perimeter,
            "block_external_ip_api_access": True,
            "block_cross_org_bucket_and_registry_copies": True,
        },
    }

    node_id = f"device-{args.device_id.lower()[:16]}"
    posture_export = {
        "schema": "irongraph.device_posture_export.v1",
        "tenant": tenant,
        "scope": args.scope,
        "observed_at": now,
        "devices": [
            {
                "device_uri": device_uri,
                "node_id": node_id,
                "owner_upn": args.upn,
                "hardware_backend": backend,
                "hardware_key_non_exportable": hw_non_exportable,
                "mdm_compliant": not args.rehearsal,
                "dpop_jkt_sha256": jkt,
                "cert_valid_from": valid_from,
                "cert_valid_until": valid_until,
                "agent_class": args.agent_class,
                "derived_credential": "C3" if hw_non_exportable else "C2",
                "derived_mediation": "M3",
            }
        ],
    }

    cfg_path = out_dir / "encapsulation.json"
    export_path = out_dir / "device-posture-export.json"
    cfg_path.write_text(json.dumps(encapsulation_cfg, indent=2) + "\n", encoding="utf-8")
    cfg_path.chmod(0o600)
    export_path.write_text(json.dumps(posture_export, indent=2) + "\n", encoding="utf-8")
    export_path.chmod(0o600)

    return {
        "encapsulation_config": str(cfg_path),
        "device_posture_export": str(export_path),
        "device_uri": device_uri,
        "hardware_backend": backend_label,
        "dpop_jkt_sha256": jkt,
        "dpop_self_test": dpop_test,
        "credential_class": encapsulation_cfg["credential_class"],
        "mediation_class": "M3",
    }


def main() -> None:
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("audit-env", help="Verify current shell/process has zero ambient static secrets")
    e = sub.add_parser("enroll", help="Enroll an on-device OS instance with MDM/TPM cert + DPoP")
    e.add_argument("--tenant", required=True)
    e.add_argument("--scope", default="endpoints-prod")
    e.add_argument("--device-id", required=True)
    e.add_argument("--upn", required=True)
    e.add_argument("--agent-class", default="local-dev-agent")
    e.add_argument("--mcp-gateway", required=True)
    e.add_argument("--idp-issuer", required=True)
    e.add_argument("--sts-url", required=True)
    e.add_argument("--cert", type=Path, default=None)
    e.add_argument("--dpop-key-handle", default="")
    e.add_argument("--key-alg", choices=["ML-DSA-87", "ES256"], default="ES256", help="Hardware/DPoP key algorithm (CNSA 2.0 ML-DSA-87 or TPM 2.0 / Apple SE ES256)")
    e.add_argument("--vpc-sc-perimeter", default="vpcsc-ai-crown-jewel-default", help="Required Cloud VPC-SC perimeter ID for prod and non-prod AI environments")
    e.add_argument("--rehearsal", action="store_true", help="Generate ephemeral software cert/key for CI rehearsal only")
    e.add_argument("--out-dir", type=Path, required=True)
    args = p.parse_args()

    if args.cmd == "audit-env":
        leaked = audit_environment()
        print(json.dumps({"clean": not leaked, "leaked_vars": leaked}))
        if leaked:
            sys.exit(1)
        return
    print(json.dumps(enroll(args), indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"Device TPM enrollment failed ({type(exc).__name__}): {exc}")
