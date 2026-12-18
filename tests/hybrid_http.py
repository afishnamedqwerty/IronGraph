"""Run the signed fixture through the real HTTP listener on an isolated loopback port."""
import hashlib
import json
from http.client import HTTPConnection
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time


def exercise(root):
    fixture = Path("tests/fixtures/hybrid")
    tokens = {role: secrets.token_urlsafe(32) for role in ("ingest", "analyst")}
    access = root / "access.json"
    access.write_text(json.dumps({
        "tenant": "synthetic",
        "principals": {hashlib.sha256(v.encode()).hexdigest(): k for k, v in tokens.items()},
    }))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cmd = ["target/debug/irongraph-server", "hybrid", "--trust", fixture / "trust.json",
           "--db", root / "demo.sqlite", "listen", "--access", access,
           "--bind", f"127.0.0.1:{port}"]

    def request(route, role, body=None, expected=200):
        conn = HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            headers = {"Authorization": "Bearer " + tokens[role]} if role else {}
            conn.request("GET" if body is None else "POST", "/v3/" + route,
                                    None if body is None else json.dumps(body), headers)
            response = conn.getresponse()
            data = response.read()
            assert response.status == expected, (route, response.status)
            if route == "metrics":
                return data
            return json.loads(data) if data else None
        finally:
            conn.close()

    with subprocess.Popen(cmd) as server:
        try:
            for _ in range(100):
                if server.poll() is not None:
                    raise RuntimeError("hybrid listener exited")
                try:
                    request("cases", None, expected=401)
                    break
                except ConnectionRefusedError:
                    time.sleep(0.05)
            else:
                raise TimeoutError("listener did not start")
            request("live", "analyst", expected=204)
            assert not request("ready", "analyst", expected=503)["ready"]
            request("metrics", "ingest", expected=403)
            assert b"irongraph_hybrid_ready 0" in request("metrics", "analyst")
            pages = json.loads((fixture / "pages.json").read_text())
            request("pages", "analyst", pages[0], 403)
            for revision, page in enumerate(pages, 1):
                assert request("pages", "ingest", page)["revision"] == revision
            assert request("pages", "ingest", pages[-1])["revision"] == 5
            graph = request("explain", "analyst", {"at": 1700000004, "revision": 5,
                            "context": "task1", "entry": ["U"]})["graph"]
            assert graph["tre_a"]["origins"]["confirmed"] == 1
            assert graph["standing"]["downstream"] == [["Tool", "S"]]
            assert any(c["evidence"]["code"] == "D4" for c in request("cases", "analyst"))
        finally:
            server.terminate()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        exercise(Path(directory))
    print("Authenticated loopback checks passed")
