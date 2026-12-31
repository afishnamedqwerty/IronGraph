#!/usr/bin/env python3
"""Single-host release packaging, installation and recovery for the signed journal."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
ROLES = ("ingest", "analyst", "admin")


def require(test, message):
    if not test:
        raise ValueError(message)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def write(path, data):
    with path.open("x") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def files(root):
    result = {}
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "links are forbidden in a release")
        if path.is_dir():
            continue
        require(path.is_file(), "invalid release file")
        if path.name in ("manifest.sig", "manifest.json") and path.parent == root:
            continue
        result[str(path.relative_to(root))] = sha(path)
    return result


def find_pqc_bin(release_dir=None):
    env_bin = os.environ.get("IRONGRAPH_SERVER_BIN")
    candidates = [
        Path(release_dir) / "irongraph-server" if release_dir else None,
        Path(env_bin) if env_bin else None,
        Path(__file__).resolve().parent / "release/irongraph-server",
        ROOT / "target/release/irongraph-server",
        ROOT / "target/debug/irongraph-server",
    ]
    for cand in candidates:
        if cand and cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    which = shutil.which("irongraph-server")
    if which:
        return which
    raise ValueError("irongraph-server binary not found; run build.sh first")


def pqc(release_dir, *args):
    subprocess.run([find_pqc_bin(release_dir), "pqc", *args], check=True, stdout=subprocess.DEVNULL)


def package(args):
    out = args.output.absolute()
    binary = ROOT / "target/release/irongraph-server"
    receiver = ROOT / "gatehouse/target/release/ig-receiver"
    require(binary.is_file() and receiver.is_file(), "run build.sh first")
    out.mkdir(parents=True, exist_ok=False)
    for source in (binary, receiver, ROOT / "deploy/production/providers.py"):
        shutil.copyfile(source, out / source.name)
        (out / source.name).chmod(0o700)
    shutil.copytree(ROOT / "contracts", out / "contracts", symlinks=True)
    write(out / "manifest.json", json.dumps({"format": "irongraph.release.v1",
          "files": files(out)}, sort_keys=True, separators=(",", ":")))
    pqc(out, "sign", "--key", args.signing_key,
        "--in", out / "manifest.json", "--out", out / "manifest.sig")
    print("Release manifest SHA-256", sha(out / "manifest.json"))


def verify(release, key):
    require(not release.is_symlink(), "invalid release directory")
    pqc(release, "verify", "--pub", key,
        "--in", release / "manifest.json", "--sig", release / "manifest.sig")
    manifest = json.loads((release / "manifest.json").read_text())
    require(manifest.get("format") == "irongraph.release.v1"
            and manifest["files"] == files(release), "release checksum mismatch")


def command(root, *args, db=None):
    base = root / "release"
    return [base / "irongraph-server", "--contracts-dir", base / "contracts", "hybrid",
            "--trust", root / "config/trust.json", "--db", db or root / "state/journal.sqlite", *args]


def integration_args(root):
    return ["--integrations", root / "config/integrations.json"]


def doctor(root):
    verify(root / "release", root / "config/release.pub")
    for check in ("verify-cedar", "verify-hybrid"):
        subprocess.run([root / "release/irongraph-server", "--contracts-dir",
                        root / "release/contracts", check], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(command(root, "check-config", "--access", root / "config/access.json",
                           "--conformance", root / "config/conformance", *integration_args(root),
                           db=":memory:"), check=True)
    state = root / "state/journal.sqlite"
    if state.exists():
        subprocess.run(command(root, "status"), check=True, stdout=subprocess.DEVNULL)


ROLE_GROUPS = {"ingest": "collectors", "analyst": "soc-tier1", "admin": "secops-admin"}


def generate_access(config, tenant):
    principals = {}
    groups = {}
    for role in ROLES:
        raw = secrets.token_urlsafe(48)
        write(config / (role + ".token"), raw)
        digest = hashlib.sha256(raw.encode()).hexdigest()
        principals[digest] = role
        groups[digest] = ROLE_GROUPS[role]
    write(config / "access.json", json.dumps({"tenant": tenant, "principals": principals, "groups": groups}, indent=2))


def install(args, root):
    require(not root.exists() and not root.is_symlink(), "choose a new installation directory")
    require(re.fullmatch(r"/[a-zA-Z0-9_./-]+", str(root)), "use a simple absolute path")
    require(args.public_key.resolve() != args.release.resolve() and
            args.release.resolve() not in args.public_key.resolve().parents,
            "pin the public key outside the release")
    verify(args.release, args.public_key)
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root.parent) as temp:
        stage = Path(temp) / "stage"
        config = stage / "config"
        config.mkdir(parents=True)
        (stage / "state").mkdir()
        shutil.copytree(args.release, stage / "release", symlinks=True)
        shutil.copyfile(args.public_key, config / "release.pub")
        shutil.copyfile(args.trust, config / "trust.json")
        inventory = json.loads((config / "trust.json").read_text())
        require(inventory["tenant"] != "synthetic", "the public demo tenant is forbidden")
        (config / "conformance").mkdir()
        for source in inventory["expected"].values():
            digest = source["conformance_digest"].lower()
            require(re.fullmatch("[0-9a-f]{64}", digest), "bad evidence digest")
            shutil.copyfile(args.conformance / digest, config / "conformance" / digest)
        if args.integrations:
            shutil.copyfile(args.integrations, config / "integrations.json")
        else:
            write(config / "integrations.json", "{}")
        generate_access(config, inventory["tenant"])
        doctor(stage)
        if args.restore:
            restore(stage, args.restore)
        shutil.copyfile(Path(__file__).resolve(), stage / "igctl.py")
        write(stage / "irongraph.service", unit(root, system_mode=False))
        write(stage / "irongraph.system.service", unit(root, system_mode=True))
        stage.rename(root)
    print("Installed in", root, "with private bearer files in config/. Service has not started.")


def unit(root, system_mode=False):
    # Unprivileged systemd --user managers (e.g. systemd 249) cannot mount PrivateTmp/ProtectSystem
    # namespaces without CAP_SYS_ADMIN; emit user-safe directives for --user and full sandboxing for system units.
    hardening = (
        f"PrivateTmp=true\nProtectSystem=strict\nReadWritePaths={root}/state\n"
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nCapabilityBoundingSet=\n"
        if system_mode
        else ""
    )
    wanted = "multi-user.target" if system_mode else "default.target"
    return f"""[Unit]
Description=IronGraph signed investigation service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory={root}
ExecStartPre=/usr/bin/python3 {root}/igctl.py doctor --prefix {root}
ExecStart={root}/release/irongraph-server hybrid --db state/journal.sqlite --trust config/trust.json listen --access config/access.json --integrations config/integrations.json --bind 127.0.0.1:8081
Environment=IRONGRAPH_CONTRACTS_DIR={root}/release/contracts
Restart=on-failure
RestartSec=5s
TimeoutStopSec=30s
UMask=0077
NoNewPrivileges=true
{hardening}LimitCORE=0

[Install]
WantedBy={wanted}
"""


def snapshot(source, dest):
    require(source.is_file() and not dest.exists(), "missing source or existing destination")
    # SQLite backup includes committed WAL pages while the journal is serving requests.
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        copy = Path(tmp) / "copy.sqlite"
        src = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
        dst = sqlite3.connect(copy)
        try:
            src.backup(dst)
            require(dst.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "database damaged")
            require(dst.execute("SELECT count(*) FROM binding").fetchone()[0] == 1,
                    "missing trust binding")
            dst.execute("PRAGMA journal_mode=DELETE")
        finally:
            dst.close()
            src.close()
        os.link(copy, dest)
        fd = os.open(dest.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def restore(root, source):
    # Invoked only during installation into a new directory. Never overwrite a live database.
    candidate = root / "state/journal.sqlite"
    snapshot(source, candidate)
    subprocess.run(command(root, "status"), check=True, stdout=subprocess.DEVNULL)


def evaluate_measurements(data, now):
    start, end = data["start"], data["end"]
    require(all(type(v) is int for v in (start, end)) and 0 <= now-end <= 86400
            and 0 <= start <= end-30*86400, "need a recent 30-day measurement window")
    require(data["source"] == "live" and all(type(data[k]) is int and data[k]==0
            for k in ("critical_misses","unresolved_effects")), "live evidence or incident reconciliation missing")
    checks = ("collector_conformance", "model_holdout", "graph_parity", "policy_assurance",
              "mandatory_mediation", "provider_readback", "recovery", "lifecycle", "data_boundary")
    for check in checks:
        require(data["checks"].get(check) is True, "missing signoff for " + check)
    summary = {}
    for key, budget in [("local_authorization_us", 9999), ("receiver_kill_ms", 5000),
                        ("caep_ms", 14999), ("d6a_push_ms", 30000)]:
        rows = data["measurements"][key]
        require(isinstance(rows, list) and len(rows) >= 100 and all(
            isinstance(row, list) and len(row)==2 and all(type(n) is int for n in row)
            and start <= row[0] < end and row[1] >= 0 for row in rows), "invalid latency sample")
        durations = sorted(row[1] for row in rows)
        p99 = durations[(99*len(rows)+99)//100-1]
        require(p99 <= budget, "latency objective missed for " + key)
        summary[key] = {"p99": p99, "n": len(rows)}
    return summary


def qualify(root, directory):
    # Both approvers sign the same raw report. The cohort has independent typed signatures.
    manifest = directory / "evidence.json"
    raw = manifest.read_bytes()
    data = json.loads(raw)
    trust = json.loads((root / "config/trust.json").read_bytes())
    require(data["format"] == "irongraph.live-assessment.v1" and data["tenant"] == trust["tenant"]
            and data["release_sha256"] == sha(root / "release/manifest.json")
            and data["trust_sha256"] == sha(root / "config/trust.json"), "wrong release, inventory or tenant")
    reviewers = data["reviewers"]
    require(len(reviewers) == 2 and reviewers[0] != reviewers[1], "independent review required")
    approvers_hex = {
        (k.lower() if isinstance(k, str) else bytes(k).hex())
        for k in trust["review"]["approvers"]
    }
    with tempfile.TemporaryDirectory() as tmp:
        message = Path(tmp) / "message"
        message.write_bytes(raw)
        for index, key in enumerate(reviewers):
            require(re.fullmatch("[a-f0-9]{5184}", key) and key in approvers_hex,
                    "untrusted reviewer")
            pqc(root / "release", "verify", "--pub-hex", key,
                "--in", message, "--sig", directory / f"review-{index}.sig")
    require(data["action"] in (
            "AutoCloseSituation", "BlockUnregisteredSecretConsumer", "QuarantineSecretArtifact",
            "RevokePubliclyExposedCredential", "InvokeKillSwitchInstance", "InvokeKillSwitchClass",
            "ThrottleIntegrationEgress", "EmitCaepSessionRevoked", "RevokeOAuthClient"),
            "no autonomous permit for this action")
    summary = evaluate_measurements(data, int(time.time()))
    cohort = (directory / "cohort.json").read_bytes()
    require(hashlib.sha256(cohort).hexdigest() == data["cohort_sha256"], "changed cohort")
    sample = json.loads(cohort)["adjudications"][0][1]["body"]
    require(all(data[k] == sample[k] for k in ("start","end","action","risk_tier","producers")),
            "wrong measurement population")
    with tempfile.TemporaryDirectory() as tmp:
        pinned = Path(tmp) / "cohort.json"
        pinned.write_bytes(cohort)
        result = json.loads(subprocess.check_output(command(root, "cohort", pinned)))
    status = json.loads(subprocess.check_output(command(root, "status", "--require-ready")))
    require(status["expired_unconfirmed_invocations"] == 0, "unresolved execution receipts")
    print(json.dumps({"measurements":summary, "cohort":result, "revision":status["revision"],
                      "release_sha256":data["release_sha256"], "autonomy_enabled":False}))


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    build = sub.add_parser("package")
    build.add_argument("--output", type=Path, required=True)
    build.add_argument("--signing-key", type=Path, required=True)
    for action in ("install", "doctor", "run", "status", "backup", "rotate", "qualify"):
        spec = sub.add_parser(action)
        spec.add_argument("--prefix", type=Path, required=True)
        if action == "install":
            for name in ("release", "public-key", "trust", "conformance", "integrations", "restore"):
                spec.add_argument("--" + name, type=Path, required=name not in ("integrations", "restore"))
        if action == "qualify":
            spec.add_argument("--evidence", type=Path, required=True)
        if action == "backup":
            spec.add_argument("--output", type=Path, required=True)
        if action == "run":
            spec.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    if args.action == "package":
        package(args)
        return
    root = args.prefix.resolve()
    if args.action == "install":
        install(args, root)
        return
    if args.action == "doctor":
        doctor(root)
        return
    verify(root / "release", root / "config/release.pub")
    if args.action == "qualify":
        doctor(root)
        qualify(root, args.evidence)
    elif args.action == "backup":
        snapshot(root / "state/journal.sqlite", args.output)
        print("Backup SHA-256", sha(args.output))
    elif args.action == "status":
        subprocess.run(command(root, "status", "--require-ready"), check=True)
    elif args.action == "rotate":
        config = root / "config"
        with tempfile.TemporaryDirectory(dir=config) as tmp:
            generate_access(Path(tmp), json.loads((config / "trust.json").read_text())["tenant"])
            for name in [r + ".token" for r in ROLES] + ["access.json"]:
                (Path(tmp) / name).chmod(0o600)
                (Path(tmp) / name).replace(config / name)
            fd = os.open(config, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        print("Replace client credentials and restart the service to activate the new keys.")
    else:
        doctor(root)
        argv = command(root, "listen", "--bind", f"127.0.0.1:{args.port}",
                       "--access", root / "config/access.json", *integration_args(root))
        os.execv(argv[0], argv)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, sqlite3.Error, subprocess.CalledProcessError) as error:
        sys.exit(f"Installation or validation failed ({type(error).__name__}): {error}")

