"""Exercise a disposable local release server in shadow mode with synthetic records only.
Run from the workspace root. Prints observations so changes remain visible across builds.
"""
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import time

BIN = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "release/irongraph-server"
NOW = datetime.now(timezone.utc)
STAMP = NOW.isoformat()


@contextmanager
def server():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    # Keep inference offline. A bound, non-listening socket gives a deterministic transport failure.
    with socket.socket() as offline:
        offline.bind(("127.0.0.1", 0))
        url = "http://127.0.0.1:" + str(offline.getsockname()[1])
        proc = subprocess.Popen([BIN, "serve", "--shadow-mode", "--bind", f"127.0.0.1:{port}",
                                 "--sglang-verdict-url", url], env={"RUST_LOG": "off"})

        def call(path="health", data=None, expected=200):
            with_connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                body = None if data is None else json.dumps(data)
                route = "/" + ("" if path == "health" else "v1/") + path
                with_connection.request("GET" if body is None else "POST", route, body,
                                        {"Content-Type": "application/json"})
                response = with_connection.getresponse()
                result = json.load(response)
                if response.status != expected:
                    raise RuntimeError((path, response.status, result))
                return result
            finally:
                with_connection.close()

        try:
            for _ in range(200):
                if proc.poll() is not None:
                    raise RuntimeError("server exited during startup")
                try:
                    call()
                    break
                except ConnectionRefusedError:
                    time.sleep(0.025)
            else:
                raise RuntimeError("startup timed out")
            yield call
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def node(name, kind="IDPUser"):
    return dict(id=name, kinds=[kind], tier0_reachability=dict(
        status="PENDING", horizon=5, on_min_cut=False, computed_at=STAMP, inputs_max_source_lag_s=0))


def edge(src, dst, key, kind="HAS_OAUTH_SCOPE", version=1):
    return dict(edge_id=key, start=src, end=dst, kind=kind, event_version=version,
                producing_collector="okta_openhound", created_event_uid="", first_observed_at=STAMP,
                last_confirmed_at=STAMP, source_lag_at_commit_s=0, is_control_edge=True,
                lineage_class="LINEAGE_SPECIFIC", change_provenance_state="LEGACY_BASELINE",
                registry_version="2.1.0")


def raw(actor, action, target, account="org1", lag=0, **fields):
    event = dict(actor_id=actor, action=action, target_native_id=target,
                 event_time=(NOW - timedelta(seconds=lag)).isoformat(), **fields)
    return dict(raw=dict(source="okta", source_account_id=account, received_at=STAMP, raw_json=event))


def snapshot(call):
    return call("detectors/d5/snapshot", {})["reachable_non_tier0_count"]


def run():
    with server() as api:
        api("graph/node", node("T", "Tier0Asset"))
        for i in range(6):
            api("graph/node", node(str(i)))
        assert snapshot(api) == 0
        for i in range(6):
            result = api("graph/edge", dict(edge=edge(str(i), str(i+1) if i < 5 else "T", str(i))))
        print("Six hops, D1 actors", sorted(s["canonical_actor_id"] for s in result["d1_situations"]))
        print("TRE before sweep", api()["tre_ratio"], "reachable after D5", snapshot(api))
        print("Automatic triages recorded", api("ledger/worm")["entry_count"])
        record = api("triage/situation", dict(situation=result["d1_situations"][0]))
        print("Offline verdict", record["verdict"]["triage_class"], "actions", record["executed_actions"],
              "decisions", record["cedar_decisions"], "ledger count", api("ledger/worm")["entry_count"])
        print("After deletion", len(api("graph/edge/delete", dict(edge_id="5"))["reachability_deltas"]),
              "deltas, TRE", api()["tre_ratio"])
        print("Old insert replay after delete", len(api("graph/edge", dict(edge=edge("5", "T", "5")))
                                                    ["d1_situations"]), "D1 situations")
    with server() as api:
        print("After restart", api()["nodes"], "nodes,", api("ledger/worm")["entry_count"], "records")
        api("graph/edge", dict(edge=edge("a", "T", "x")))
        api("graph/node", node("T", "Tier0Asset"))
        print("Late Tier-0 classification, TRE before D5", api()["tre_ratio"], "reachable after D5", snapshot(api))
        api("graph/edge", dict(edge=edge("a", "other", "x", version=2)))
        print("Retargeted sole edge away from T, reachable after D5", snapshot(api))
    with server() as api:
        api("graph/node", node("T", "Tier0Asset"))
        api("graph/node", node("okta:admin"))
        snapshot(api)
        event = api("telemetry/raw", raw("admin", "oauth.grant.created", "u", lag=3600,
                                         is_mutating=True, lineage={"session_uid": "sample"}))["event"]
        print("Raw mutation, graph edges", api()["edges"], "typed session", event["lineage"].get("session_uid"))
        other = api("telemetry/raw", raw("admin", "test", "u", account="org2"))["event"]
        print("Two accounts, same fallback ID", event["canonical_actor_uuid"] == other["canonical_actor_uuid"])
        print("One-hour lag, D4 situations", len(api("detectors/d4/audit", {})["d4_situations"]))
        result = api("graph/edge", dict(edge=edge("okta:u", "T", "e"), creating_event=event))
        sit = result["d1_situations"][0]
        record = api("triage/situation", dict(situation=sit))
        print("D1 actor", sit["canonical_actor_id"], "creator", event["canonical_actor_uuid"],
              "TCB reach", record["tcb_context"]["reach_status"], "candidates",
              len(record["enriched_payload"]["remediation_candidates"]))
        for _ in range(10):
            api("telemetry/raw", dict(raw=dict(source="okta", source_account_id="org1",
                                               received_at=STAMP, raw_json={})), 422)
        audit = api("detectors/d4/audit", {})
        print("DLQ spike, D4 situations", len(audit["d4_situations"]), "reachable after D5", snapshot(api))
    with server() as api:
        api("graph/node", node("T", "Tier0Asset"))
        for n in ("a", "b"):
            api("telemetry/raw", raw(n, "baseline", "T"))
        api("graph/edge", dict(edge=edge("okta:a", "okta:b", "a", "MEMBER_OF")))
        api("graph/edge", dict(edge=edge("okta:b", "T", "b", "MEMBER_OF")))
        for n, target in [("a", "b"), ("b", "T")]:
            hits = api("telemetry/raw", raw(n, "group.privilege.evaluated", target,
                                           lineage={"session_uid": "same"}))["situations"]
            print("Shared hub step", n, "chain lengths", [len(s["traversal_chain"]) for s in hits])
        for n in ["operator", "b"]:
            hits = api("telemetry/raw", raw(n, "mfa.factor.reset", "b"))["situations"]
            print("MFA reset on b by", n, [s["trigger_types"] for s in hits])


if __name__ == "__main__":
    run()
