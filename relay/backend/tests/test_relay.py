"""End-to-end tests for Relay REST API, OAuth 2.1 + PKCE, MCP tools, and runner endpoints."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from relay.backend import crypto, db, main, oauth_mcp


def _pkce_pair() -> tuple[str, str]:
    verifier = "relay_test_pkce_verifier_1234567890_abcdefghijklmnopqrstuvwxyz"
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "relay.db"
    key_file = tmp_path / ".relay_key"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("RELAY_KEY_PATH", str(key_file))
    crypto.clear_crypto_cache()
    oauth_mcp._AUTH_CODES.clear()
    oauth_mcp._PASSCODE_FAILURES.clear()
    db.init_db()
    with db.get_db() as conn:
        oauth_mcp.ensure_mcp_credentials(conn)
    with TestClient(main.app) as c:
        yield c


def test_health_and_project_lifecycle(client: TestClient):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    # Create project
    r = client.post("/api/projects", json={"slug": "Demo App", "name": "Demo App", "description": "Test proj"})
    assert r.status_code == 201
    proj = r.json()
    assert proj["slug"] == "demo-app"

    # Duplicate slug rejected
    assert client.post("/api/projects", json={"slug": "demo-app", "name": "Dup"}).status_code == 409

    # Docs upsert + read
    r = client.put("/api/projects/demo-app/docs/GEMINI.md", json={"content": "# Rules\nKeep terse.", "updated_by": "gemini"})
    assert r.status_code == 200
    assert client.get("/api/projects/demo-app/docs/GEMINI.md").json()["content"].startswith("# Rules")

    # Post message + read thread
    r = client.post("/api/projects/demo-app/messages", json={"author": "user", "body": "Hello board"})
    assert r.status_code == 201
    msgs = client.get("/api/projects/demo-app/messages").json()
    assert len(msgs) == 1
    assert msgs[0]["body"] == "Hello board"

    # Create milestone + approve
    r = client.post(
        "/api/projects/demo-app/milestones",
        json={"number": "1", "title": "Init", "plan_markdown": "# M1\nDo thing.", "created_by": "gemini"},
    )
    assert r.status_code == 201
    ms = r.json()
    assert ms["status"] == "planned"
    assert client.get("/api/projects/demo-app/docs/PLAN.md").json()["content"] == "# M1\nDo thing."

    r = client.post(f"/api/milestones/{ms['id']}/approve")
    assert r.status_code == 200
    assert r.json()["status"] == "approved"

    # Delete project
    assert client.delete("/api/projects/demo-app").status_code == 200
    assert client.get("/api/projects").json() == []


def test_oauth_pkce_dcr_and_mcp_tools(client: TestClient):
    # Unauthenticated /mcp returns 401 with resource_metadata challenge
    unauth = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert unauth.status_code == 401
    assert "resource_metadata=" in unauth.headers.get("www-authenticate", "")

    # Discovery metadata
    prm = client.get("/.well-known/oauth-protected-resource").json()
    assert prm["resource"].endswith("/mcp")
    prm2 = client.get("/.well-known/oauth-protected-resource/mcp").json()
    assert prm2 == prm
    asm = client.get("/.well-known/oauth-authorization-server").json()
    assert "S256" in asm["code_challenge_methods_supported"]
    assert asm["registration_endpoint"].endswith("/oauth/register")

    # Fetch passcode from status API
    status = client.get("/api/mcp/status").json()
    passcode = status["passcode"]
    assert passcode

    # Dynamic Client Registration
    reg = client.post(
        "/oauth/register",
        json={
            "client_name": "Test Gemini Client",
            "redirect_uris": ["https://client.example.com/callback"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert reg.status_code == 201
    client_id = reg.json()["client_id"]

    verifier, challenge = _pkce_pair()

    # Authorize GET renders consent form
    page = client.get(
        "/oauth/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": "https://client.example.com/callback",
            "response_type": "code",
            "state": "xyz123",
            "scope": "relay:read relay:write",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert page.status_code == 200
    assert "Authorize Relay MCP" in page.text

    # Bad passcode rejected
    bad = client.post(
        "/oauth/authorize",
        data={
            "client_id": client_id,
            "redirect_uri": "https://client.example.com/callback",
            "state": "xyz123",
            "scope": "relay:read relay:write",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "passcode": "WRONG-PASS",
            "decision": "approve",
        },
        follow_redirects=False,
    )
    assert bad.status_code == 400
    assert "Invalid passcode" in bad.text

    # Correct passcode redirects with code
    ok = client.post(
        "/oauth/authorize",
        data={
            "client_id": client_id,
            "redirect_uri": "https://client.example.com/callback",
            "state": "xyz123",
            "scope": "relay:read relay:write",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "passcode": passcode,
            "decision": "approve",
        },
        follow_redirects=False,
    )
    assert ok.status_code == 302
    loc = urlparse(ok.headers["location"])
    qs = parse_qs(loc.query)
    assert qs["state"] == ["xyz123"]
    code = qs["code"][0]

    # Token exchange with PKCE verifier
    tok = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": "https://client.example.com/callback",
            "code_verifier": verifier,
        },
    )
    assert tok.status_code == 200
    tokens = tok.json()
    access = tokens["access_token"]
    refresh = tokens["refresh_token"]
    headers = {"Authorization": f"Bearer {access}"}

    # MCP initialize + tools/list
    init_res = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
    assert init_res.status_code == 200
    assert init_res.json()["result"]["serverInfo"]["name"] == "relay-mcp"

    tools_res = client.post("/mcp", headers=headers, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tool_names = {t["name"] for t in tools_res.json()["result"]["tools"]}
    assert {"list_projects", "create_project", "read_thread", "post_message", "put_doc", "create_milestone", "update_milestone", "get_pending_work"}.issubset(tool_names)

    # Create project & milestone via MCP
    def call_tool(cid: int, name: str, args: dict):
        res = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": cid, "method": "tools/call", "params": {"name": name, "arguments": args}},
        )
        assert res.status_code == 200
        body = res.json()["result"]
        assert not body.get("isError"), body
        return json.loads(body["content"][0]["text"])

    proj = call_tool(3, "create_project", {"slug": "mcp-proj", "name": "MCP Project"})
    assert proj["slug"] == "mcp-proj"

    call_tool(4, "put_doc", {"project_slug": "mcp-proj", "name": "GEMINI.md", "content": "# Rules"})
    ms = call_tool(
        5,
        "create_milestone",
        {"project_slug": "mcp-proj", "number": "1", "title": "Wire endpoint", "plan_markdown": "# Plan 1", "auto_approve": True},
    )
    assert ms["status"] == "approved"

    pending = call_tool(6, "get_pending_work", {"role": "antigravity"})
    assert len(pending["approved_for_antigravity"]) == 1

    updated = call_tool(
        7,
        "update_milestone",
        {"milestone_id": ms["id"], "status": "done", "report": "All green.", "second_eyes": "none", "commit_hash": "abc1234"},
    )
    assert updated["status"] == "done"

    thread = call_tool(8, "read_thread", {"project_slug": "mcp-proj"})
    assert len(thread["messages"]) >= 2

    # Refresh token rotation
    ref_res = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh},
    )
    assert ref_res.status_code == 200
    assert ref_res.json()["access_token"] != access


def test_runner_claim_and_complete(client: TestClient):
    status = client.get("/api/mcp/status").json()
    runner_headers = {"Authorization": f"Bearer {status['runner_token']}"}

    # Missing auth fails and rotate endpoint is not exposed under /api/runner/
    assert client.get("/api/runner/next").status_code == 401
    assert client.post("/api/runner/rotate-token").status_code in (404, 405)
    rotated = client.post("/api/mcp/rotate-runner-token")
    assert rotated.status_code == 200
    assert rotated.json()["runner_token"] != status["runner_token"]
    runner_headers = {"Authorization": f"Bearer {rotated.json()['runner_token']}"}

    client.post("/api/projects", json={"slug": "alpha", "name": "Alpha"})
    client.put("/api/projects/alpha/docs/GEMINI.md", json={"content": "# GEMINI rules"})
    ms = client.post(
        "/api/projects/alpha/milestones",
        json={"number": "1", "title": "First", "plan_markdown": "# PLAN 1", "auto_approve": True},
    ).json()

    # Claim respects slug filter
    assert client.get("/api/runner/next?slugs=other", headers=runner_headers).json()["job"] is None
    job = client.get("/api/runner/next?slugs=alpha", headers=runner_headers).json()["job"]
    assert job is not None
    assert job["milestone_id"] == ms["id"]
    assert job["docs"]["GEMINI.md"] == "# GEMINI rules"
    assert job["docs"]["PLAN.md"] == "# PLAN 1"

    # Second poll returns None (atomic claim)
    assert client.get("/api/runner/next?slugs=alpha", headers=runner_headers).json()["job"] is None

    # Complete milestone
    done = client.post(
        f"/api/runner/complete/{ms['id']}",
        headers=runner_headers,
        json={"status": "done", "report": "Passed 10/10", "second_eyes": "none", "commit_hash": "deadbee"},
    )
    assert done.status_code == 200
    assert done.json()["status"] == "done"

    # Thread now contains plan, pickup, and report
    msgs = client.get("/api/projects/alpha/messages").json()
    assert len(msgs) == 3
    assert "deadbee" in msgs[-1]["body"]


def test_cf_access_jwt_verification(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    import time
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    team_domain = "https://yourteam.cloudflareaccess.com"
    aud_tag = "a" * 64
    kid = "test-kid-1"

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def sign_jwt(payload: dict) -> str:
        header_b64 = b64u(json.dumps({"alg": "RS256", "kid": kid, "typ": "JWT"}).encode("utf-8"))
        payload_b64 = b64u(json.dumps(payload).encode("utf-8"))
        sig = priv.sign(f"{header_b64}.{payload_b64}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{header_b64}.{payload_b64}.{b64u(sig)}"

    monkeypatch.setattr(oauth_mcp, "_fetch_cf_jwks", lambda domain, force_refresh=False: {kid: pub})

    res = client.put(
        "/api/mcp/settings",
        json={"cf_access_enabled": True, "cf_team_domain": "yourteam", "cf_aud": aud_tag},
    )
    assert res.status_code == 200
    assert res.json()["cf_team_domain"] == team_domain
    assert res.json()["cf_access_enabled"] is True

    now = int(time.time())
    valid_jwt = sign_jwt({"iss": team_domain, "aud": [aud_tag], "exp": now + 600, "email": "user@example.com"})
    r = client.post(
        "/mcp",
        headers={"Cf-Access-Jwt-Assertion": valid_jwt},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )
    assert r.status_code == 200
    assert len(r.json()["result"]["tools"]) >= 10

    # Wrong audience -> 401
    bad_aud = sign_jwt({"iss": team_domain, "aud": ["b" * 64], "exp": now + 600})
    assert client.post("/mcp", headers={"Cf-Access-Jwt-Assertion": bad_aud}, json={"jsonrpc": "2.0", "id": 2, "method": "ping"}).status_code == 401

    # Expired token -> 401
    expired = sign_jwt({"iss": team_domain, "aud": [aud_tag], "exp": now - 600})
    assert client.post("/mcp", headers={"Cf-Access-Jwt-Assertion": expired}, json={"jsonrpc": "2.0", "id": 3, "method": "ping"}).status_code == 401


def test_runner_message_monitoring_and_loop_guard(client: TestClient):
    status = client.get("/api/mcp/status").json()
    runner_headers = {"Authorization": f"Bearer {status['runner_token']}"}

    # Missing auth fails
    assert client.get("/api/runner/messages/pending").status_code == 401

    client.post("/api/projects", json={"slug": "chat-proj", "name": "Chat Project"})

    # User message WITHOUT @agy/@antigravity should NOT trigger
    client.post("/api/projects/chat-proj/messages", json={"author": "user", "body": "Just a note."})
    resp = client.get("/api/runner/messages/pending?after_id=0&slugs=chat-proj", headers=runner_headers)
    assert resp.status_code == 200
    assert resp.json()["item"] is None

    # User message WITH @agy SHOULD trigger
    u_msg = client.post("/api/projects/chat-proj/messages", json={"author": "user", "body": "Hey @agy check this"}).json()
    item = client.get(f"/api/runner/messages/pending?after_id=0&slugs=chat-proj&max_auto_turns=2", headers=runner_headers).json()["item"]
    assert item is not None
    assert item["message_id"] == u_msg["id"]
    assert item["loop_limit_reached"] is False

    # Reply via runner endpoint
    rep = client.post(
        "/api/runner/messages/chat-proj/reply",
        headers=runner_headers,
        json={"author": "antigravity", "body": "On it!"},
    )
    assert rep.status_code == 201
    rep_id = rep.json()["id"]

    # Gemini plan message (kind=plan) should NOT trigger chat auto-reply
    plan_ms = client.post(
        "/api/projects/chat-proj/milestones",
        json={"number": "1", "title": "Build", "plan_markdown": "# Plan", "created_by": "gemini"},
    )
    assert plan_ms.status_code == 201
    assert client.get(f"/api/runner/messages/pending?after_id={rep_id}&slugs=chat-proj", headers=runner_headers).json()["item"] is None

    # Gemini chat message SHOULD trigger, and with consecutive agent turns >= max_auto_turns (2), loop_limit_reached is True
    g_msg = client.post("/api/projects/chat-proj/messages", json={"author": "gemini", "body": "Ready for step 2?"}).json()
    loop_item = client.get(
        f"/api/runner/messages/pending?after_id={rep_id}&slugs=chat-proj&max_auto_turns=2",
        headers=runner_headers,
    ).json()["item"]
    assert loop_item is not None
    assert loop_item["message_id"] == g_msg["id"]
    assert loop_item["consecutive_agent_turns"] >= 2
    assert loop_item["loop_limit_reached"] is True


