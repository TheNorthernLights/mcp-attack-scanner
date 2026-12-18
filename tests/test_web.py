"""Tests for the local web dashboard backend (web/app.py).

Two halves: the security guards (token, Host check, headers, no secret
leakage), and real end-to-end scans driven through the API against the labs.
"""

from __future__ import annotations

import sys
import time

import pytest
from fastapi.testclient import TestClient

from mcp_attack_scanner.client import TargetConfig, Transport
from mcp_attack_scanner.config import NamedTarget
from mcp_attack_scanner.history import HistoryStore
from mcp_attack_scanner.web.app import create_app, is_loopback

from .conftest import TEST_LAB, lab_config

TOKEN = "test-token-123"
AUTH = {"X-Scanner-Token": TOKEN}


def _lab_target(name: str, package: str) -> NamedTarget:
    return NamedTarget(name=name, config=TargetConfig(
        transport=Transport.STDIO, command=sys.executable,
        args=["-m", f"{package}.server"], cwd=str(TEST_LAB)))


@pytest.fixture
def store(tmp_path):
    return HistoryStore(tmp_path / "h.db")


@pytest.fixture
def client(store):
    targets = [
        _lab_target("vulnerable-lab", "vulnerable_mcp_lab"),
        _lab_target("clean-lab", "clean_mcp_lab"),
        NamedTarget(name="secret-api", config=TargetConfig(
            transport=Transport.HTTP, url="http://127.0.0.1:9/mcp",
            headers={"Authorization": "Bearer SUPER-SECRET-VALUE"},
            connect_timeout=3)),
    ]
    app = create_app(store=store, targets=targets, token=TOKEN)
    with TestClient(app, base_url="http://localhost:8765") as c:
        yield c


def _wait(client, scan_id, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        scan = client.get(f"/api/scans/{scan_id}", headers=AUTH).json()
        if scan["status"] not in ("queued", "running"):
            return scan
        time.sleep(0.2)
    raise AssertionError(f"scan {scan_id} did not finish")


# ------------------------------------------------------------------ guards


def test_api_requires_the_token(client):
    assert client.get("/api/meta").status_code == 401
    assert client.get("/api/meta",
                      headers={"X-Scanner-Token": "wrong"}).status_code == 401
    assert client.get("/api/meta", headers=AUTH).status_code == 200


def test_token_in_query_string_is_not_accepted_for_api_calls(client):
    assert client.get(f"/api/meta?token={TOKEN}").status_code == 401


def test_index_page_loads_without_token_but_holds_no_data(client):
    page = client.get("/")
    assert page.status_code == 200
    assert "app.js" in page.text
    assert client.get("/static/app.js").status_code == 200


def test_dns_rebinding_host_is_rejected(client):
    for host in ("evil.example", "evil.example:8765", "127.0.0.1.nip.io"):
        resp = client.get("/api/meta", headers={**AUTH, "Host": host})
        assert resp.status_code == 403, host
    for host in ("localhost:8765", "127.0.0.1:8765", "[::1]:8765", "localhost"):
        assert client.get("/api/meta", headers={**AUTH, "Host": host}
                          ).status_code == 200, host


def test_security_headers_on_every_response(client):
    for resp in (client.get("/"), client.get("/api/meta"),
                 client.get("/api/meta", headers=AUTH)):
        csp = resp.headers["Content-Security-Policy"]
        assert "script-src 'self'" in csp and "unsafe-inline" not in csp
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "no-referrer"
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert client.get("/api/meta", headers=AUTH).headers["Cache-Control"] \
        == "no-store"


def test_no_cors_is_granted(client):
    resp = client.options("/api/scans", headers={
        **AUTH, "Origin": "https://evil.example",
        "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in resp.headers


def test_header_values_from_config_never_reach_the_browser(client):
    body = client.get("/api/targets", headers=AUTH).text
    assert "SUPER-SECRET-VALUE" not in body
    secret = [t for t in client.get("/api/targets", headers=AUTH)
              .json()["targets"] if t["name"] == "secret-api"][0]
    assert secret["header_names"] == ["Authorization"]


def test_api_docs_are_disabled(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_is_loopback():
    assert is_loopback("127.0.0.1") and is_loopback("::1")
    assert is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("192.168.1.5")


# ------------------------------------------------------------- validation


@pytest.mark.parametrize("body, status", [
    ({}, 422),
    ({"target_name": "clean-lab", "target": {"transport": "stdio",
                                              "command": "x"}}, 422),
    ({"target_name": "no-such-target"}, 404),
    ({"target": {"transport": "stdio"}}, 400),
    ({"target": {"transport": "http", "url": "file:///etc/passwd"}}, 400),
    ({"target": {"transport": "http", "url": "http://x/mcp",
                 "headers": {"Bad:Name": "v"}}}, 400),
    ({"target": {"transport": "stdio", "command": "x", "evil": 1}}, 422),
    ({"target": {"transport": "smoke-signals"}}, 422),
])
def test_bad_scan_requests_are_rejected(client, body, status):
    resp = client.post("/api/scans", json=body, headers=AUTH)
    assert resp.status_code == status, resp.text
    assert client.get("/api/scans", headers=AUTH).json()["total"] == 0


def test_unknown_scan_is_404(client):
    assert client.get("/api/scans/nope", headers=AUTH).status_code == 404
    assert client.delete("/api/scans/nope", headers=AUTH).status_code == 404


# ------------------------------------------------------------- end to end


def test_meta_lists_all_attack_modules(client):
    meta = client.get("/api/meta", headers=AUTH).json()
    assert {m["attack_id"] for m in meta["attack_modules"]} == {
        "tool_chain_exfil", "permission_escalation",
        "prompt_injection_tool_output"}
    assert all(m["title"] and m["description"] for m in meta["attack_modules"])


def test_scan_config_target_through_the_api(client):
    started = client.post("/api/scans", json={"target_name": "vulnerable-lab"},
                          headers=AUTH)
    assert started.status_code == 202
    scan = _wait(client, started.json()["id"])

    assert scan["status"] == "completed"
    assert scan["source"] == "ui"
    assert scan["target_name"] == "vulnerable-lab"
    assert scan["vulnerable_count"] == 3
    assert scan["progress"] is None
    assert {f["attack_id"] for f in scan["report"]["findings"]} == {
        "tool_chain_exfil", "permission_escalation",
        "prompt_injection_tool_output"}

    stats = client.get("/api/stats", headers=AUTH).json()
    assert stats["vulnerable_findings"] == 3
    assert len(stats["by_category"]) == 3


def test_scan_ad_hoc_clean_target_has_no_findings(client):
    cfg = lab_config("clean_mcp_lab")
    started = client.post("/api/scans", json={
        "target": {"transport": "stdio", "command": cfg.command,
                   "args": cfg.args},
        "name": "adhoc-clean"}, headers=AUTH)
    scan = _wait(client, started.json()["id"])
    assert scan["status"] == "completed"
    assert scan["target_name"] == "adhoc-clean"
    assert scan["report"]["findings"] == []


def test_unreachable_target_fails_cleanly(client):
    started = client.post("/api/scans", json={"target_name": "secret-api"},
                          headers=AUTH)
    scan = _wait(client, started.json()["id"])
    assert scan["status"] == "failed"
    assert scan["error"].startswith("could not connect to target")
    assert "SUPER-SECRET-VALUE" not in str(scan)


def test_progress_is_reported_while_running(client, store):
    started = client.post("/api/scans", json={"target_name": "vulnerable-lab"},
                          headers=AUTH).json()
    # Straight after starting, the scan is certainly still active (it takes
    # seconds), so deleting it must be refused. Checking this inside the poll
    # loop below would race with the scan finishing between two requests.
    assert client.delete(f"/api/scans/{started['id']}",
                         headers=AUTH).status_code == 409
    seen_progress = False
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        scan = client.get(f"/api/scans/{started['id']}", headers=AUTH).json()
        if scan["status"] not in ("queued", "running"):
            break
        assert scan["progress"] is not None
        seen_progress = True
        time.sleep(0.05)
    assert seen_progress
    assert client.delete(f"/api/scans/{started['id']}",
                         headers=AUTH).status_code == 204
    assert store.get(started["id"]) is None


def test_list_and_filter_scans(client):
    for name in ("clean-lab", "clean-lab", "vulnerable-lab"):
        _wait(client, client.post("/api/scans", json={"target_name": name},
                                  headers=AUTH).json()["id"])
    everything = client.get("/api/scans", headers=AUTH).json()
    assert everything["total"] == 3
    clean = client.get("/api/scans?target=clean-lab", headers=AUTH).json()
    assert clean["total"] == 2
    page = client.get("/api/scans?limit=1&offset=1", headers=AUTH).json()
    assert len(page["scans"]) == 1 and page["total"] == 3


def test_tool_preview(client):
    resp = client.post("/api/tools", json={"target_name": "vulnerable-lab"},
                       headers=AUTH)
    assert resp.status_code == 200, resp.text
    names = {t["name"] for t in resp.json()["tools"]}
    assert {"read_file", "send_notification", "get_user_record"} <= names

    bad = client.post("/api/tools", json={"target": {
        "transport": "stdio", "command": "definitely-not-a-binary-xyz"}},
        headers=AUTH)
    assert bad.status_code == 400
    assert "not found on PATH" in bad.json()["detail"]


# ---------------------------------------------------- review fixes (v0.2)


def test_env_secrets_never_reach_labels_history_or_reports(tmp_path,
                                                           monkeypatch):
    from mcp_attack_scanner.config import load_config

    monkeypatch.setenv("LAB_SECRET", "S3CR3T-FROM-ENV")
    monkeypatch.setenv("URL_SECRET", "URLS3CR3T")
    config = tmp_path / "t.yaml"
    config.write_text(
        "targets:\n"
        f"  - name: lab\n    command: {sys.executable!r}\n"
        "    args: ['-m', 'clean_mcp_lab.server', '--api-key=${LAB_SECRET}']\n"
        f"    cwd: {str(TEST_LAB)!r}\n"
        "  - name: remote\n    transport: http\n"
        "    url: http://127.0.0.1:9/mcp?token=${URL_SECRET}\n"
        "    connect_timeout: 2\n")
    targets = load_config(config)
    assert "S3CR3T-FROM-ENV" in targets[0].config.args[-1]   # used for real
    assert "${LAB_SECRET}" in targets[0].label               # but not shown

    store = HistoryStore(tmp_path / "h.db")
    app = create_app(store=store, targets=targets, token=TOKEN)
    with TestClient(app, base_url="http://localhost:8765") as c:
        listed = c.get("/api/targets", headers=AUTH).text
        ids = [c.post("/api/scans", json={"target_name": n},
                      headers=AUTH).json()["id"] for n in ("lab", "remote")]
        scans = [_wait(c, i) for i in ids]
    assert scans[0]["status"] == "completed"
    blob = listed + str(scans) + (tmp_path / "h.db").read_bytes().decode(
        "utf-8", "replace")
    assert "S3CR3T-FROM-ENV" not in blob
    assert "URLS3CR3T" not in blob


def test_url_credentials_are_stripped_from_labels():
    from mcp_attack_scanner.scanner import target_label

    cfg = TargetConfig(transport=Transport.HTTP,
                       url="https://user:pa55@mcp.example.com/mcp")
    assert target_label(cfg) == "https://mcp.example.com/mcp"


def test_malformed_env_reference_is_an_error():
    from mcp_attack_scanner.config import ConfigError, parse_config

    with pytest.raises(ConfigError, match="malformed"):
        parse_config({"targets": [{"name": "a", "transport": "http",
                                   "url": "https://x/${TOKEN"}]},
                     base_dir=TEST_LAB, environ={})


def test_scan_timeout_stops_a_slow_scan(store):
    app = create_app(store=store, token=TOKEN, scan_timeout=0.01, targets=[
        _lab_target("vulnerable-lab", "vulnerable_mcp_lab")])
    with TestClient(app, base_url="http://localhost:8765") as c:
        scan_id = c.post("/api/scans", json={"target_name": "vulnerable-lab"},
                         headers=AUTH).json()["id"]
        scan = _wait(c, scan_id)
    assert scan["status"] == "failed"
    assert "took longer than" in scan["error"]


def test_cancel_a_running_scan(client):
    scan_id = client.post("/api/scans", json={"target_name": "vulnerable-lab"},
                          headers=AUTH).json()["id"]
    assert client.post(f"/api/scans/{scan_id}/cancel",
                       headers=AUTH).status_code == 202
    scan = _wait(client, scan_id)
    assert scan["status"] == "failed" and scan["error"] == "scan cancelled"
    # Nothing left to cancel, and the finished scan can be deleted.
    assert client.post(f"/api/scans/{scan_id}/cancel",
                       headers=AUTH).status_code == 409
    assert client.delete(f"/api/scans/{scan_id}",
                         headers=AUTH).status_code == 204


def test_database_failure_still_finishes_the_scan(store, monkeypatch):
    app = create_app(store=store, token=TOKEN, targets=[
        _lab_target("clean-lab", "clean_mcp_lab")])

    def broken(*args, **kwargs):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(store, "mark_running", broken)
    with TestClient(app, base_url="http://localhost:8765") as c:
        scan_id = c.post("/api/scans", json={"target_name": "clean-lab"},
                         headers=AUTH).json()["id"]
        scan = _wait(c, scan_id)
    assert scan["status"] == "failed"
    assert "database is locked" in scan["error"]


def test_any_loopback_address_and_explicit_host_are_allowed(store):
    app = create_app(store=store, targets=[], token=TOKEN,
                     extra_hosts=("192.168.1.20",))
    with TestClient(app, base_url="http://localhost:8765") as c:
        for host in ("127.0.0.2:8765", "192.168.1.20:8765"):
            assert c.get("/api/meta", headers={**AUTH, "Host": host}
                         ).status_code == 200, host
        # Binding a LAN address must not turn the Host check off entirely.
        assert c.get("/api/meta", headers={**AUTH, "Host": "evil.example"}
                     ).status_code == 403
