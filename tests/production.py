"""Exercise ML-DSA-87 signed release, offline adapters, current graph authorization and restore."""
import contextlib
import io
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy/production"))
import providers as p
import igctl

CTL = [sys.executable, ROOT / "deploy/production/igctl.py"]
IG_BIN = ROOT / "target/release/irongraph-server"
TENANT = "local-verification"


def run(cmd, payload=None, reject=False):
    proc = subprocess.run(cmd, input=payload, capture_output=True, timeout=30)
    assert bool(proc.returncode) == reject, (cmd, proc.stderr[:500], proc.stdout[:300])
    return proc.stdout


class MlDsa87Key:
    """NIST FIPS 204 ML-DSA-87 test keypair backed by `irongraph-server pqc`."""

    def __init__(self, directory: Path, name: str):
        self.priv_path = directory / f"{name}.pem"
        self.pub_path = directory / f"{name}.pub.pem"
        self.pub_hex = run([
            IG_BIN, "pqc", "keygen",
            "--priv-out", str(self.priv_path),
            "--pub-out", str(self.pub_path),
            "--pub-hex",
        ]).decode().strip()
        assert len(self.pub_hex) == 5184

    def sign(self, data: bytes) -> bytes:
        sig = run([IG_BIN, "pqc", "sign", "--key", str(self.priv_path), "--in", "-"], payload=data)
        assert len(sig) == 4627
        return sig

    def verify(self, sig: bytes, data: bytes) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            msg = Path(tmp) / "msg"
            sig_file = Path(tmp) / "sig"
            msg.write_bytes(data)
            sig_file.write_bytes(sig)
            run([IG_BIN, "pqc", "verify", "--pub", str(self.pub_path), "--in", str(msg), "--sig", str(sig_file)])


def doc(path, value):
    path.write_bytes(p.encode(value))
    return path


def negative(f, *args):
    try:
        f(*args)
    except ValueError:
        return
    raise AssertionError("expected rejection")


def assessment_contract(root, measurements):
    # Validate independent ML-DSA-87 report signatures and artifact binding in isolation.
    # The real journal cohort verifier has its own typed Rust tests.
    kdir = root / "assessment-keys"
    kdir.mkdir(parents=True)
    reviewer_a = MlDsa87Key(kdir, "reviewer-a")
    reviewer_b = MlDsa87Key(kdir, "reviewer-b")
    reviewers = [reviewer_a.pub_hex, reviewer_b.pub_hex]
    instance = root / "assessment-test"
    (instance / "config").mkdir(parents=True)
    (instance / "release").mkdir()
    trust = doc(instance / "config/trust.json", {"tenant": TENANT, "review": {"approvers": reviewers}})
    manifest = doc(instance / "release/manifest.json", {"synthetic": True})
    cohort = {"action": "BlockUnregisteredSecretConsumer", "risk_tier": "low", "producers": ["test"],
              "start": measurements["start"], "end": measurements["end"]}
    population = doc(instance / "cohort.json", {"adjudications": [[reviewers[0], {"body": cohort}]]})
    report = dict(measurements, **cohort, format="irongraph.live-assessment.v1",
                  tenant=TENANT, reviewers=reviewers, trust_sha256=igctl.sha(trust),
                  release_sha256=igctl.sha(manifest), cohort_sha256=igctl.sha(population))
    raw = doc(instance / "evidence.json", report).read_bytes()
    for n, key in enumerate((reviewer_a, reviewer_b)):
        (instance / f"review-{n}.sig").write_bytes(key.sign(raw))
    output = io.StringIO()
    with patch.object(subprocess, "check_output", side_effect=[
            b'{"evidence_passed":true}', b'{"expired_unconfirmed_invocations":0,"revision":3}']), \
            contextlib.redirect_stdout(output):
        igctl.qualify(instance, instance)
    assert json.loads(output.getvalue())["autonomy_enabled"] is False
    population.write_bytes(b"changed cohort")
    negative(igctl.qualify, instance, instance)
    (instance / "review-1.sig").write_bytes(reviewer_a.sign(raw))
    try:
        # Suppress only the diagnostic for the intentional bad signature.
        original = subprocess.run
        with patch.object(subprocess, "run", side_effect=lambda *a, **kw: original(*a, stderr=subprocess.PIPE, **kw)):
            igctl.qualify(instance, instance)
    except subprocess.CalledProcessError:
        pass
    else:
        raise AssertionError("duplicate review signature")


def adapters(root, collector: MlDsa87Key):
    now = int(time.time())
    live = {"source": "live", "start": now - 30 * 86400, "end": now, "critical_misses": 0,
            "unresolved_effects": 0, "checks": dict.fromkeys(("collector_conformance", "model_holdout",
            "graph_parity", "policy_assurance", "mandatory_mediation", "provider_readback", "recovery",
            "lifecycle", "data_boundary"), True), "measurements": {k: [[now - i, 1] for i in range(1, 101)]
            for k in ("local_authorization_us", "receiver_kill_ms", "caep_ms", "d6a_push_ms")}}
    assessment_contract(root, live)
    assert igctl.evaluate_measurements(live, now)["receiver_kill_ms"]["p99"] == 1
    negative(igctl.evaluate_measurements, dict(live, source="replay"), now)
    live["measurements"]["local_authorization_us"][-2:] = [[now - 1, 10000], [now - 2, 10000]]
    negative(igctl.evaluate_measurements, live, now)
    name = "iam-read"
    canary = doc(root / "canary", {"producer": name, "scope": "billing", "at": now, "passed": True})
    config = {"tenant": TENANT, "producer": name, "scope": "billing", "adapter": "aws_iam",
              "principal": "S", "artifacts": {p.digest(b"opaque-test-id"): "K1"},
              "user_arn": "arn:aws:iam::123456789012:user/report", "user_id": "stable",
              "canary_file": str(canary), "spool": str(root / "spool"),
              "signing_key": str(collector.priv_path)}
    user = {"User": {"Arn": config["user_arn"], "UserId": "stable"}}
    result = {"AccessKeyMetadata": [{"UserName": "report", "AccessKeyId": "opaque-test-id", "Status": "Active"}]}
    with patch.object(p, "aws", side_effect=[{"Account": "123456789012"}, user, result, user]), \
            patch.object(p, "post", side_effect=[TimeoutError(), 9]) as post:
        try:
            p.collect(config)
        except TimeoutError:
            pass
        assert p.collect(config)["next_sequence"] == 2
        signed = post.call_args_list[0].args[1]
        assert signed == post.call_args_list[1].args[1]
        assert b"opaque-test-id" not in p.encode(signed)
        collector.verify(bytes.fromhex(signed["signature"]), p.encode(["irongraph.page.v1", signed["page"]]))
    trust = {"tenant": TENANT, "nodes": {"K1": {"role": "SecretArtifact", "credential": "C0"},
             "S": {"role": "Workload", "tier0": True}},
             "producers": {name: {"public_key": collector.pub_hex, "scope": "billing",
             "kinds": ["AUTHENTICATES_AS"], "max_age_s": 300, "canary_sla_s": 300}}}
    cli = [IG_BIN, "hybrid", "--trust", doc(root / "iam-trust", trust),
           "--db", root / "iam.sqlite"]
    run(cli + ["import", doc(root / "iam-pages", [signed])])
    assert json.loads(run(cli + ["explain"]))["graph"]["standing"]["static_bindings"] == [["K1", "S"]]
    with patch.object(p, "aws", side_effect=[{"Account": "123456789012"}, user, {"IsTruncated": True}]):
        negative(p.iam, config)
    fp = {"tenant": TENANT, "provider": "aws", "account": "a", "version": "v1",
          "kms_key_arn": "arn:aws:kms:us-east-1:123456789012:key/abc"}
    with patch.object(p, "aws", return_value={"KeyId": fp["kms_key_arn"], "MacAlgorithm": "HMAC_SHA_256",
                                              "Mac": p.base64.b64encode(bytes(32)).decode()}) as mac:
        assert len(p.fingerprint(fp, b"high-entropy-candidate-token")["fingerprint"]) == 64
        assert b"high-entropy-candidate-token" not in mac.call_args.kwargs["payload"]
        # comments.md §2: per-format canonicalization strips Bearer/whitespace & sorts JSON_SA_KEY
        assert p.canonicalize_secret("PAT", b"  Bearer ghp_0123456789abcdef0123\n") == b"ghp_0123456789abcdef0123"
        assert (p.canonicalize_secret("JSON_SA_KEY", b'{"b":"2","a":"1234567890123456"}')
                == p.canonicalize_secret("JSON_SA_KEY", b'{ "a": "1234567890123456", "b": "2" }'))
        negative(p.fingerprint, fp, b"short")
        negative(p.fingerprint, dict(fp, format="PASSWORD"), b"high-entropy-candidate-token")
    # Verify opt-in discovery handles newly created and deleted IAM access keys without crashing
    disc_cfg = dict(config, allow_discovery=True)
    res_new_and_del = {"AccessKeyMetadata": [{"UserName": "report", "AccessKeyId": "AKIA_NEW_BACKDOOR_KEY", "Status": "Active"}]}
    with patch.object(p, "aws", side_effect=[{"Account": "123456789012"}, user, res_new_and_del, user]):
        _, _, dchanges = p.iam(disc_cfg)
        assert any(c["decision"] == "Verified" and c["from"].startswith("aws-iam-key:123456789012:") for c in dchanges)
        assert any(c["decision"] == "Delete" and c["from"] == "K1" for c in dchanges)
    scope = {"account": "123456789012", "repository": "example/repo", "branch": "main", "source_vpce": "vpce-12345678"}
    assert not p.federation(scope)["applied"]
    negative(p.federation, dict(scope, branch="*"))
    audit = {"account": scope["account"], "principal": "S", "complete": True,
             "review_digest": p.federation(scope)["review_digest"], "since": now - 7 * 86400, "through": now,
             "uses": [{"request_id": "one", "at": now - 1, "consumer": "job", "source_vpce": scope["source_vpce"]}]}
    scope.update(principal="S", authorized_consumers=["job"], audit_file=str(doc(root / "audit", audit)))
    assert p.dry_run(scope, now)["dry_run_passed"]
    del audit["uses"][0]["source_vpce"]
    doc(root / "audit", audit)
    assert p.dry_run(scope, now)["authorized_denials"] == 1
    record = {"instance": "abc", "deployment_digest": "a" * 64, "environment": "endpoint",
              "stdio_child": True, "process_id": 2, "child_parent_id": 2, "local_model": False}
    export = {"tenant": TENANT, "scope": "billing", "runtimes": [record], "observed_at": now}
    config.update(export_file=str(doc(root / "events", export)),
                  instances={"abc": dict(record, runtime="R", **{"class": "job"})})
    assert p.agent(config)[2][0]["kind"] == "INSTANTIATES_CLASS"
    record["child_parent_id"] = 3
    doc(root / "events", export)
    negative(p.agent, config)
    # Verify opt-in discovery emits unregistered shadow agent instead of crashing
    shadow_rec = {"instance": "shadow-1", "deployment_digest": "b" * 64, "environment": "endpoint",
                  "local_model": True, "stdio_child": False}
    shadow_export = {"tenant": TENANT, "scope": "billing", "runtimes": [shadow_rec], "observed_at": now}
    shadow_cfg = dict(config, allow_unregistered=True, export_file=str(doc(root / "shadow_events", shadow_export)), instances={})
    _, _, schanges = p.agent(shadow_cfg)
    assert schanges[0]["from"].startswith("unregistered:endpoint:")
    # v4 Defect 9: stripping iam:ListAccessKeys (AccessDenied) produces permissions_ok=False (ADVISORY) + transcript_digest
    denied = subprocess.CalledProcessError(254, ["aws"], stderr=b"An error occurred (AccessDenied) when calling ListAccessKeys")
    with patch.object(p, "aws", side_effect=[{"Account": "123456789012"}, user, denied]):
        _, scov, schgs = p.iam(config)
    assert not schgs and scov and scov[0]["permissions_ok"] is False and scov[0]["reconciled"] is False
    assert len(scov[0]["transcript_digest"]) == 64


def exercise(root):
    kdir = root / "keys"
    kdir.mkdir(parents=True)
    release, collector, issuer, graph, sender, resource = [
        MlDsa87Key(kdir, name)
        for name in ("release", "collector", "issuer", "graph", "sender", "resource")
    ]
    adapters(root, collector)
    bundle = root / "bundle"
    run(CTL + ["package", "--output", bundle, "--signing-key", str(release.priv_path)])
    roles = {"H": "Human", "S": "Workload", "T": "Role", "R": "Runtime",
             "job": "AgentClass", "D": "Resource", "Tool": "Tool", "K1": "SecretArtifact"}
    nodes = {name: {"role": role} for name, role in roles.items()}
    nodes["T"]["tier0"] = True
    nodes["R"].update(registered=True, mediation="M2")
    nodes["K1"]["credential"] = "C0"
    principals = ["H", "S", "T", "R", "job"]
    required = {"INVOKED_BY": ["R"], "INSTANTIATES_CLASS": ["R"], "INVOKES_MCP_TOOL": ["R", "job"],
                "TOOL_ACTS_AS": ["Tool"], "CAN_ACCESS_RESOURCE": principals, "CAN_MINT_AS": principals,
                "AGENT_RUNS_AS": ["R", "job"], "AUTHENTICATES_AS": ["K1"]}
    proofs = root / "conformance"
    proofs.mkdir()
    evidence = b"synthetic test only"
    proof = proofs / p.digest(evidence)
    proof.write_bytes(evidence)
    start = int(time.time())
    inventory = {"tenant": TENANT, "nodes": nodes,
        "producers": {"source": {"public_key": collector.pub_hex, "scope": "test",
            "kinds": list(required), "max_age_s": 120, "canary_sla_s": 120}},
        "expected": {"source": {"scope": "test", "family": "cloud_iam", "verified_since": start - 1,
            "review_expires": start + 3600, "conformance_digest": proof.name, "required": required}},
        "receivers": {"status": {"graph": graph.pub_hex, "resource": resource.pub_hex}}}
    trust = doc(root / "trust.json", inventory)
    prefix = root / "instance"
    install = CTL + ["install", "--release", bundle, "--public-key", str(release.pub_path), "--trust", trust, "--conformance", proofs]
    proof.write_bytes(b"changed")
    run(install + ["--prefix", prefix], reject=True)
    assert not prefix.exists()
    proof.write_bytes(evidence)
    run(install + ["--prefix", prefix])
    run(CTL + ["doctor", "--prefix", prefix])
    run([sys.executable, prefix / "igctl.py", "doctor", "--prefix", prefix])
    if os.environ.get("IG_VERIFY_UNITS") == "1":
        run(["systemd-analyze", "verify", prefix / "irongraph.service"])
    run(CTL + ["status", "--prefix", prefix], reject=True)
    old = (prefix / "config/ingest.token").read_bytes()
    run(CTL + ["rotate", "--prefix", prefix])
    assert (prefix / "config/ingest.token").read_bytes() != old
    ctl = [prefix / "release/irongraph-server", "--contracts-dir", prefix / "release/contracts",
           "hybrid", "--trust", prefix / "config/trust.json", "--db", prefix / "state/journal.sqlite"]
    # Anchor all current-time proof checks in one second. Historical replay cannot authorize.
    time.sleep(1 - time.time() % 1)
    now = int(time.time())
    a = {"context": "task", "subject": "H", "class": "job", "runtime": "R", "tool": "Tool", "manifest": [7] * 32,
         "downstream": "S", "operation": "read", "target": "D", "args_digest": list(hashlib.sha256(b"{}").digest()),
         "sender": sender.pub_hex, "policy_epoch": 1, "graph_revision": 1, "nonce": [5] * 32, "protected": False}
    intent = p.digest(p.encode(["irongraph.intent.v1", TENANT, "status", a]))
    manifest = bytes(a["manifest"]).hex()
    changes = [p.change(kind, origin, target, binding, predicate, now, expiry=now + 100)
               for kind, origin, target, binding, predicate in [
        ("INVOKED_BY", "R", "H", intent, "signed_invocation"), ("INSTANTIATES_CLASS", "R", "job", "att", "attested_runtime"),
        ("INVOKES_MCP_TOOL", "R", "Tool", manifest, "effective_tool_grant"),
        ("TOOL_ACTS_AS", "Tool", "S", manifest, "downstream_binding"),
        ("CAN_ACCESS_RESOURCE", "S", "D", "approved", "effective_operation")]]
    for c in changes:
        c["context"] = "task"
    changes[-1]["action"] = "read"
    coverage = [{"kind": k, "subject": subject, "since": now, "through": now, "canary_at": now,
                 "reconciled": True, "permissions_ok": True, "all_pages": True}
                for k, subjects in required.items() for subject in subjects]
    page = {"tenant": TENANT, "producer": "source", "scope": "test", "sequence": 1, "event": "first",
            "observed_at": now, "coverage": coverage, "changes": changes}
    envelope = {"page": page, "signature": collector.sign(p.encode(["irongraph.page.v1", page])).hex()}
    run(ctl + ["import", doc(root / "pages", [envelope])])
    issue = ctl + ["attest", doc(root / "request", a), "--graph-key", str(graph.priv_path), "--audience", "status"]
    authority = json.loads(run(issue))
    run(issue, reject=True)
    assert json.loads(run(ctl + ["status", "--require-ready"]))["unconfirmed_invocations"] == 1
    task = {"authority_digest": list(hashlib.sha256(p.encode(a)).digest()), "tenant": TENANT,
            "audience": "status", "subject": "H", "class": "job", "instance": "R", "sender": sender.pub_hex,
            "tool": "Tool", "manifest": a["manifest"], "target": "D", "args_digest": a["args_digest"],
            "policy_epoch": 1, "graph_revision": 1, "nonce": a["nonce"], "issued": now, "expires": now + 80}
    proof = {"authority": authority, "task": task,
             "issuer": issuer.sign(p.encode(["gatehouse.task.v2", "issue", task])).hex(),
             "sender": sender.sign(p.encode(["gatehouse.task.v2", "invoke", task])).hex(),
             "approvals": []}
    artifact = doc(root / "artifact", {"status": "healthy"})
    policy = {"tenant": TENANT, "audience": "status", "epoch": 1, "expires": now + 120, "issuer": issuer.pub_hex,
              "graph_key": graph.pub_hex, "approvers": [], "tools": {"Tool": {"manifest": a["manifest"],
              "requires_approval": False, "tier0": False, "allowed": [["H", "job", "D", "S", "read"]]}}}
    config = {"policy": policy, "published_at": now, "ledger": str(root / "ledger.sqlite"),
              "signing_key": str(resource.priv_path), "status_file": str(artifact),
              "status_sha256": list(hashlib.sha256(artifact.read_bytes()).digest()), "manifest": a["manifest"],
              "tool": "Tool", "target": "D", "downstream": "S", "context": "task", "sender": sender.pub_hex, "revision": 1}
    cfg = doc(root / "config", config)
    receiver = prefix / "release/ig-receiver"
    run([receiver, "init", cfg])
    result = json.loads(run([receiver, "read", cfg], p.encode(proof)))
    assert result["status"] == "healthy"
    run([receiver, "read", cfg], p.encode(proof), reject=True)
    run(ctl + ["usage", doc(root / "receipt", result["receipt"]), "--audience", "status"])
    snapshot = root / "copy.sqlite"
    run(CTL + ["backup", "--prefix", prefix, "--output", snapshot])
    recovered = root / "restored"
    run(install + ["--prefix", recovered, "--restore", snapshot])
    after = json.loads(run(CTL + ["status", "--prefix", recovered]))
    assert after["revision"] == 1 and after["unconfirmed_invocations"] == 0
    (bundle / "providers.py").write_text("tampering")
    run(install + ["--prefix", root / "tampered"], reject=True)
    print("ML-DSA-87 release integrity, scoped adapters, install, receiver, signed usage and restore passed")


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
