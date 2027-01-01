"""End-to-end tests for Relay REST API, OAuth 2.1 + PKCE, MCP tools, and runner endpoints."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient

from relay.backend import crypto, db, main, oauth_mcp


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert m, "csrf_token hidden input not found"
    return m.group(1)


def _get_plaintext_creds() -> dict:
    with db.get_db() as conn:
        return oauth_mcp.ensure_mcp_credentials(conn)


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
    oauth_mcp._CONSENT_CSRF_TOKENS.clear()
    oauth_mcp._DCR_ATTEMPTS.clear()
    oauth_mcp._CF_JWKS_CACHE.clear()
    oauth_mcp._CF_JWKS_LAST_FORCE_REFRESH.clear()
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

    # Fetch passcode from DB helper (status API masks secrets per F-06)
    status_resp = client.get("/api/mcp/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["secrets_masked"] is True
    passcode = _get_plaintext_creds()["passcode"]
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

    # Authorize GET renders consent form with CSRF token and visible redirect URI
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
    assert "https://client.example.com/callback" in page.text
    assert page.headers.get("x-frame-options") == "DENY"
    assert "frame-ancestors 'none'" in page.headers.get("content-security-policy", "")
    csrf_tok = _extract_csrf(page.text)

    # Bad passcode rejected
    bad = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": csrf_tok,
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
    csrf_tok2 = _extract_csrf(bad.text)

    # Correct passcode redirects with code
    ok = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": csrf_tok2,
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
    initial_token = _get_plaintext_creds()["runner_token"]
    runner_headers = {"Authorization": f"Bearer {initial_token}"}

    # Missing auth fails and rotate endpoint is not exposed under /api/runner/
    assert client.get("/api/runner/next").status_code == 401
    assert client.post("/api/runner/rotate-token").status_code in (404, 405)
    rotated = client.post("/api/mcp/rotate-runner-token")
    assert rotated.status_code == 200
    assert rotated.json()["runner_token"] != initial_token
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
        json={
            "status": "done",
            "report": "Passed 10/10",
            "second_eyes": "none",
            "commit_hash": "deadbee",
            "usage_footer": "---\n`gemini-helium-high` · 12.0k tok · 5.0s · Quota: 5h `40%` / 1w `58%`",
        },
    )
    assert done.status_code == 200
    assert done.json()["status"] == "done"

    # Thread now contains plan, pickup, and report with usage footer strictly at the end
    msgs = client.get("/api/projects/alpha/messages").json()
    assert len(msgs) == 3
    body = msgs[-1]["body"]
    assert "deadbee" in body
    assert body.index("Second Eyes:") < body.index("deadbee") < body.index("Quota: 5h")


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
    runner_token = _get_plaintext_creds()["runner_token"]
    runner_headers = {"Authorization": f"Bearer {runner_token}"}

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


# --- Milestone 2 Security Regression Tests (F-01 – F-19) ---


def test_f01_ingress_header_does_not_bypass_runner_auth(client: TestClient):
    res = client.get("/api/runner/next", headers={"X-Ingress-Path": "/api/hassio_ingress/fake"})
    assert res.status_code == 401
    res2 = client.get("/api/runner/messages/pending", headers={"X-Ingress-Path": "/api/hassio_ingress/fake"})
    assert res2.status_code == 401


def test_f02_ui_auth_guard_when_cf_access_enabled(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    import time
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    team_domain = "https://myteam.cloudflareaccess.com"
    aud_tag = "c" * 64
    kid = "ui-kid-1"
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()

    def b64u(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def sign_jwt(payload: dict) -> str:
        h = b64u(json.dumps({"alg": "RS256", "kid": kid, "typ": "JWT"}).encode("utf-8"))
        p = b64u(json.dumps(payload).encode("utf-8"))
        sig = priv.sign(f"{h}.{p}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return f"{h}.{p}.{b64u(sig)}"

    monkeypatch.setattr(oauth_mcp, "_fetch_cf_jwks", lambda domain, force_refresh=False: {kid: pub})
    assert client.put(
        "/api/mcp/settings",
        json={"cf_access_enabled": True, "cf_team_domain": "myteam", "cf_aud": aud_tag},
    ).status_code == 200

    # Remote request (simulated via CF-Connecting-IP) without JWT or bearer -> 401
    remote = client.get("/api/projects", headers={"CF-Connecting-IP": "203.0.113.10"})
    assert remote.status_code == 401

    # Remote client host directly without JWT -> 401
    with TestClient(main.app, client=("203.0.113.10", 54321)) as remote_client:
        assert remote_client.get("/api/projects").status_code == 401
        assert remote_client.get("/api/mcp/status").status_code == 401
        # Spoofed X-Ingress-Path from non-Supervisor IP -> 401
        assert remote_client.get("/api/projects", headers={"X-Ingress-Path": "/ingress/abc"}).status_code == 401
        # Valid CF Access JWT -> 200
        jwt_tok = sign_jwt({"iss": team_domain, "aud": [aud_tag], "exp": int(time.time()) + 600, "email": "e@example.com"})
        assert remote_client.get("/api/projects", headers={"Cf-Access-Jwt-Assertion": jwt_tok}).status_code == 200

    # Verified HA Supervisor Ingress IP + X-Ingress-Path -> 200
    with TestClient(main.app, client=("172.30.32.2", 54321)) as ingress_client:
        assert ingress_client.get("/api/projects", headers={"X-Ingress-Path": "/api/hassio_ingress/ok"}).status_code == 200

    # Cross-origin state-changing request rejected (CSRF guard)
    csrf_res = client.post(
        "/api/projects",
        headers={"Origin": "https://evil.example.com"},
        json={"slug": "csrf", "name": "CSRF"},
    )
    assert csrf_res.status_code == 403


def test_f03_cf_team_domain_strict_validation(client: TestClient):
    for bad in (
        "https://evil.example.com",
        "http://yourteam.cloudflareaccess.com",
        "https://user:pass@yourteam.cloudflareaccess.com",
        "https://yourteam.cloudflareaccess.com:8443",
        "https://yourteam.cloudflareaccess.com/extra",
        "https://yourteam.cloudflareaccess.com.evil.com",
    ):
        r = client.put("/api/mcp/settings", json={"cf_team_domain": bad})
        assert r.status_code == 400, f"Expected 400 for {bad}, got {r.status_code}"

    ok = client.put("/api/mcp/settings", json={"cf_team_domain": "https://good-team.cloudflareaccess.com"})
    assert ok.status_code == 200
    assert ok.json()["cf_team_domain"] == "https://good-team.cloudflareaccess.com"


def test_f05_oauth_deny_blocks_open_redirect(client: TestClient):
    reg = client.post(
        "/oauth/register",
        json={
            "client_name": "Legit Client",
            "redirect_uris": ["https://client.example.com/callback"],
            "token_endpoint_auth_method": "none",
        },
    ).json()
    _, challenge = _pkce_pair()
    page = client.get(
        "/oauth/authorize",
        params={
            "client_id": reg["client_id"],
            "redirect_uri": "https://client.example.com/callback",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    csrf_tok = _extract_csrf(page.text)

    # Attempting to deny to an unregistered attacker redirect_uri must return 400, never 302
    bad_deny = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": csrf_tok,
            "client_id": reg["client_id"],
            "redirect_uri": "https://evil.example.com/phish",
            "decision": "deny",
        },
        follow_redirects=False,
    )
    assert bad_deny.status_code == 400
    assert "location" not in bad_deny.headers

    # Valid deny redirects safely to registered URI
    ok_deny = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": csrf_tok,
            "client_id": reg["client_id"],
            "redirect_uri": "https://client.example.com/callback",
            "state": "s1",
            "decision": "deny",
        },
        follow_redirects=False,
    )
    assert ok_deny.status_code == 302
    assert ok_deny.headers["location"].startswith("https://client.example.com/callback?")
    assert "error=access_denied" in ok_deny.headers["location"]


def test_f06_masked_secrets_and_no_store_headers(client: TestClient):
    creds = _get_plaintext_creds()
    resp = client.get("/api/mcp/status")
    assert resp.status_code == 200
    assert resp.headers.get("cache-control") == "no-store"
    assert resp.headers.get("pragma") == "no-cache"
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("referrer-policy") == "no-referrer"
    data = resp.json()
    assert data["secrets_masked"] is True
    for key in ("client_secret", "passcode", "runner_token"):
        assert data[key] != creds[key]
        assert data[key].startswith("••••")
        assert data[key].endswith(creds[key][-4:])

    # Rotate reveals newly generated secrets once, subsequent status call masks them again
    rot = client.post("/api/mcp/rotate-credentials", json={"rotate_passcode": True})
    assert rot.status_code == 200
    assert rot.headers.get("cache-control") == "no-store"
    rot_data = rot.json()
    assert set(rot_data["secrets_revealed"]) == {"client_secret", "passcode"}
    assert not rot_data["client_secret"].startswith("••••")
    assert not rot_data["passcode"].startswith("••••")

    after = client.get("/api/mcp/status").json()
    assert after["client_secret"].startswith("••••")
    assert after["passcode"].startswith("••••")


def test_f08_evicted_dcr_client_rejected_on_refresh(client: TestClient):
    creds = _get_plaintext_creds()
    reg = client.post(
        "/oauth/register",
        json={
            "client_name": "Ephemeral Client",
            "redirect_uris": ["https://client.example.com/callback"],
            "token_endpoint_auth_method": "none",
        },
    ).json()
    client_id = reg["client_id"]
    verifier, challenge = _pkce_pair()

    page = client.get(
        "/oauth/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": "https://client.example.com/callback",
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    ok = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": _extract_csrf(page.text),
            "client_id": client_id,
            "redirect_uri": "https://client.example.com/callback",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "passcode": creds["passcode"],
            "decision": "approve",
        },
        follow_redirects=False,
    )
    code = parse_qs(urlparse(ok.headers["location"]).query)["code"][0]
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
    assert tok.headers.get("pragma") == "no-cache"
    refresh = tok.json()["refresh_token"]

    # Evict DCR client from DB
    with db.get_db() as conn:
        clients = oauth_mcp._load_dynamic_clients(conn)
        clients.pop(client_id, None)
        oauth_mcp._save_dynamic_clients(conn, clients)

    # Refresh must fail closed with invalid_client
    ref = client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "client_id": client_id, "refresh_token": refresh},
    )
    assert ref.status_code == 400
    assert ref.json()["error"] == "invalid_client"


def test_f11_readonly_scope_blocks_write_tools(client: TestClient):
    creds = _get_plaintext_creds()
    reg = client.post(
        "/oauth/register",
        json={
            "client_name": "ReadOnly Client",
            "redirect_uris": ["https://client.example.com/callback"],
            "token_endpoint_auth_method": "none",
        },
    ).json()
    client_id = reg["client_id"]
    verifier, challenge = _pkce_pair()

    page = client.get(
        "/oauth/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": "https://client.example.com/callback",
            "response_type": "code",
            "scope": "relay:read",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    ok = client.post(
        "/oauth/authorize",
        data={
            "csrf_token": _extract_csrf(page.text),
            "client_id": client_id,
            "redirect_uri": "https://client.example.com/callback",
            "scope": "relay:read",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "passcode": creds["passcode"],
            "decision": "approve",
        },
        follow_redirects=False,
    )
    code = parse_qs(urlparse(ok.headers["location"]).query)["code"][0]
    tok = client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "redirect_uri": "https://client.example.com/callback",
            "code_verifier": verifier,
        },
    ).json()
    assert tok["scope"] == "relay:read"
    headers = {"Authorization": f"Bearer {tok['access_token']}"}

    # Read tool succeeds
    r_read = client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_projects", "arguments": {}}},
    )
    assert r_read.status_code == 200
    assert not r_read.json()["result"].get("isError")

    # Write tool blocked
    r_write = client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "create_project", "arguments": {"slug": "nope", "name": "Nope"}},
        },
    )
    assert r_write.status_code == 200
    res_body = r_write.json()["result"]
    assert res_body.get("isError") is True
    assert "relay:write" in res_body["content"][0]["text"]


def test_f09_dcr_rejects_bad_redirect_and_auth_method(client: TestClient):
    assert client.post(
        "/oauth/register",
        json={"redirect_uris": ["https://client.example.com/cb#frag"], "token_endpoint_auth_method": "none"},
    ).status_code == 400
    assert client.post(
        "/oauth/register",
        json={"redirect_uris": ["https://client.example.com/" + "a" * 2050], "token_endpoint_auth_method": "none"},
    ).status_code == 400
    assert client.post(
        "/oauth/register",
        json={"redirect_uris": ["https://client.example.com/cb"], "token_endpoint_auth_method": "private_key_jwt"},
    ).status_code == 400


def test_f07_f14_runner_security_helpers(tmp_path: Path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("relay_runner", Path("mac-runner/relay_runner.py"))
    runner = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(runner)

    # Non-HTTPS rejected except loopback
    with pytest.raises(ValueError):
        runner._validate_relay_url("http://relay.example.com")
    assert runner._validate_relay_url("http://127.0.0.1:8000/") == "http://127.0.0.1:8000"
    assert runner._validate_relay_url("https://relay.example.com/") == "https://relay.example.com"

    # Symlink refusal & 512 KB cap in sync_docs_to_repo
    outside = tmp_path / "outside.md"
    outside.write_text("orig", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "PLAN.md").symlink_to(outside)
    with pytest.raises(ValueError):
        runner.sync_docs_to_repo(repo, {"PLAN.md": "pwned"})
    assert outside.read_text(encoding="utf-8") == "orig"

    with pytest.raises(ValueError):
        runner.sync_docs_to_repo(repo, {"GEMINI.md": "x" * (512 * 1024 + 1)})

    # Secret redaction
    redacted = runner._redact_secrets(
        "Authorization: Bearer relay_run_abc123 CF-Access-Client-Secret: topsecret99",
        extra_secrets=["topsecret99"],
    )
    assert "relay_run_abc123" not in redacted
    assert "topsecret99" not in redacted
    assert "[REDACTED]" in redacted


def test_m21_ha_ingress_origin_allowed_with_external_public_url(client: TestClient):
    res = client.put(
        "/api/mcp/settings",
        json={"public_url": "https://relay.example.com"},
    )
    assert res.status_code == 200

    with TestClient(main.app, client=("172.30.32.2", 50000)) as ingress_client:
        r = ingress_client.post(
            "/api/projects",
            headers={
                "X-Ingress-Path": "/api/hassio_ingress/testtoken",
                "X-Forwarded-Host": "192.168.1.51:8123",
                "Origin": "http://192.168.1.51:8123",
            },
            json={"slug": "ingress-ok", "name": "Ingress OK"},
        )
        assert r.status_code == 201

        # Foreign Origin still rejected even on verified HA Ingress
        bad = ingress_client.post(
            "/api/projects",
            headers={
                "X-Ingress-Path": "/api/hassio_ingress/testtoken",
                "X-Forwarded-Host": "192.168.1.51:8123",
                "Origin": "https://evil.example.net",
            },
            json={"slug": "ingress-bad", "name": "Ingress Bad"},
        )
        assert bad.status_code == 403


def test_m21_oauth_token_malformed_json_returns_400(client: TestClient):
    r_bad = client.post(
        "/oauth/token",
        content="{bad json",
        headers={"Content-Type": "application/json"},
    )
    assert r_bad.status_code == 400
    assert r_bad.json() == {"error": "invalid_request"}

    r_list = client.post(
        "/oauth/token",
        content="[]",
        headers={"Content-Type": "application/json"},
    )
    assert r_list.status_code == 400
    assert r_list.json() == {"error": "invalid_request"}


def test_m21_parse_report_fields_bullets():
    import importlib.util

    spec = importlib.util.spec_from_file_location("relay_runner", Path("mac-runner/relay_runner.py"))
    runner = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(runner)

    sample = (
        "Done!\n"
        "- **Second Eyes:** Check edge case on empty input\n"
        "* **Commit:** `abc1234def567`\n"
    )
    parsed = runner.parse_report_fields(sample)
    assert parsed["second_eyes"] == "Check edge case on empty input"
    assert parsed["commit_hash"] == "abc1234def567"


def test_archive_unarchive_and_delete_project(client: TestClient):
    creds = _get_plaintext_creds()
    runner_headers = {"Authorization": f"Bearer {creds['runner_token']}"}

    r = client.post("/api/projects", json={"slug": "old-board", "name": "Old Board"})
    assert r.status_code == 201
    assert r.json()["archived"] == 0

    ms = client.post(
        "/api/projects/old-board/milestones",
        json={"number": "1", "title": "Queued", "plan_markdown": "# P1", "auto_approve": True},
    ).json()
    client.post("/api/projects/old-board/messages", json={"author": "gemini", "body": "Hello?"})

    # Archive board
    p = client.patch("/api/projects/old-board", json={"archived": True})
    assert p.status_code == 200
    assert p.json()["archived"] == 1

    # REST include_archived filtering
    assert client.get("/api/projects?include_archived=false").json() == []
    assert len(client.get("/api/projects?include_archived=true").json()) == 1

    # Runner skips archived boards
    assert client.get("/api/runner/next?slugs=old-board", headers=runner_headers).json()["job"] is None
    assert client.get("/api/runner/messages/pending?after_id=0&slugs=old-board", headers=runner_headers).json()["item"] is None

    # MCP list_projects excludes archived by default, includes when requested
    mcp_res = client.post(
        "/mcp",
        headers=runner_headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list_projects", "arguments": {}}},
    )
    assert json.loads(mcp_res.json()["result"]["content"][0]["text"]) == []
    mcp_all = client.post(
        "/mcp",
        headers=runner_headers,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_projects", "arguments": {"include_archived": True}}},
    )
    assert len(json.loads(mcp_all.json()["result"]["content"][0]["text"])) == 1

    # Unarchive restores visibility
    u = client.patch("/api/projects/old-board", json={"archived": False})
    assert u.status_code == 200
    assert u.json()["archived"] == 0
    assert client.get("/api/runner/messages/pending?after_id=0&slugs=old-board", headers=runner_headers).json()["item"] is not None
    assert client.get("/api/runner/next?slugs=old-board", headers=runner_headers).json()["job"]["milestone_id"] == ms["id"]

    # Delete removes board
    assert client.delete("/api/projects/old-board").status_code == 200
    assert client.get("/api/projects").json() == []


def test_delete_milestone_rest_and_mcp(client: TestClient):
    creds = _get_plaintext_creds()
    runner_headers = {"Authorization": f"Bearer {creds['runner_token']}"}

    client.post("/api/projects", json={"slug": "ms-del", "name": "MS Del"})
    m1 = client.post(
        "/api/projects/ms-del/milestones",
        json={"number": "1", "title": "Draft 1", "plan_markdown": "# D1"},
    ).json()
    m2 = client.post(
        "/api/projects/ms-del/milestones",
        json={"number": "2", "title": "Draft 2", "plan_markdown": "# D2"},
    ).json()

    # Delete m1 via REST
    d1 = client.delete(f"/api/milestones/{m1['id']}")
    assert d1.status_code == 200
    assert d1.json() == {"deleted": m1["id"]}
    assert client.delete(f"/api/milestones/{m1['id']}").status_code == 404

    # Delete m2 via MCP
    mcp_res = client.post(
        "/mcp",
        headers=runner_headers,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "delete_milestone", "arguments": {"milestone_id": m2["id"]}}},
    )
    assert mcp_res.status_code == 200
    payload = json.loads(mcp_res.json()["result"]["content"][0]["text"])
    assert payload["deleted"] == m2["id"]
    assert client.get("/api/projects/ms-del/milestones").json() == []


def test_runner_project_dir_discovery_and_autocreate(tmp_path: Path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("relay_runner", Path("mac-runner/relay_runner.py"))
    runner = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(runner)

    ws = tmp_path / "workspace"
    ws.mkdir()
    existing_fb = ws / "FileBackup"
    existing_fb.mkdir()
    mapped_dir = tmp_path / "custom-sol"
    mapped_dir.mkdir()

    cfg = {
        "workspace_root": str(ws),
        "search_roots": [str(ws)],
        "auto_create_projects": True,
        "projects": {"sol": str(mapped_dir)},
    }

    # Explicit map wins
    assert runner._resolve_project_dir(cfg, "sol", "Sol") == mapped_dir.resolve()
    # Discovery matches existing folder case/punctuation-insensitively
    assert runner._resolve_project_dir(cfg, "file-backup", "File Backup") == existing_fb.resolve()
    assert runner._resolve_project_dir(cfg, "filebackup", "FileBackup") == existing_fb.resolve()
    # Unknown slug auto-creates inside workspace_root
    created = runner._resolve_project_dir(cfg, "brand-new-app", "Brand New App")
    assert created == (ws / "brand-new-app").resolve()
    assert created.is_dir()
    # Traversal refused
    assert runner._resolve_project_dir(cfg, "../escape", "Escape") is None


def test_runner_doc_project_root_and_empty_report_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import importlib.util
    import subprocess

    spec = importlib.util.spec_from_file_location("relay_runner", Path("mac-runner/relay_runner.py"))
    runner = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(runner)

    ws = tmp_path / "workspace"
    ws.mkdir()
    existing = ws / "FileBackup"
    existing.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    cfg = {
        "relay_url": "https://relay.example.com",
        "runner_token": "relay_run_testtoken",
        "workspace_root": str(ws),
        "search_roots": [str(ws)],
        "auto_create_projects": True,
        "projects": {},
        "agy_path": "/bin/echo",
    }

    # 1. Valid Project Root in GEMINI.md resolves to existing repo without creating slug dir
    resolved = runner._resolve_project_dir(
        cfg,
        "file-backup-tcc",
        "FileBackup TCC",
        docs={"GEMINI.md": f"- **Project Root:** `{existing}`\n"},
    )
    assert resolved == existing.resolve()
    assert not (ws / "file-backup-tcc").exists()

    # 2. Root outside allowed roots or nonexistent refuses and does NOT auto-create
    assert (
        runner._resolve_project_dir(
            cfg,
            "bad-outside",
            "Bad Outside",
            docs={"GEMINI.md": f"- **Project Root:** `{outside}`\n"},
        )
        is None
    )
    assert not (ws / "bad-outside").exists()
    assert (
        runner._resolve_project_dir(
            cfg,
            "bad-missing",
            "Bad Missing",
            docs={"CODEBASE_MAP.md": f"Root: `{ws / 'does-not-exist'}`\n"},
        )
        is None
    )
    assert not (ws / "bad-missing").exists()

    # 3. allow_create=False refuses to create unknown slug dir
    assert runner._resolve_project_dir(cfg, "chat-only-slug", "Chat Only", allow_create=False) is None
    assert not (ws / "chat-only-slug").exists()

    # 4. Empty response on exit 0 marks milestone failed, never done
    posted: list[dict] = []

    def fake_http_json(url, token, method="GET", payload=None, extra_headers=None):
        posted.append({"url": url, "payload": payload})
        return {"ok": True}

    def fake_run(cmd, cwd=None, capture_output=True, text=True, timeout=None):
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"response": "", "duration_seconds": 1.0}),
            stderr="",
        )

    monkeypatch.setattr(runner, "http_json", fake_http_json)
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    monkeypatch.setattr(runner, "_fetch_quota_summary", lambda agy_bin: "")

    runner.run_milestone_job(
        cfg,
        {
            "milestone_id": 42,
            "project_slug": "file-backup-tcc",
            "project_name": "FileBackup TCC",
            "number": "1",
            "title": "Test Empty Report",
            "docs": {"GEMINI.md": f"- **Project Root:** `{existing}`\n", "PLAN.md": "# Plan\n"},
        },
    )
    assert len(posted) == 1
    assert posted[0]["payload"]["status"] == "failed"
    assert "empty report" in posted[0]["payload"]["report"].lower()

    # 5. Relative folder-name-only Project Root resolves across search_roots
    study_root = tmp_path / "united"
    study_root.mkdir()
    study_dir = study_root / "Study Guide"
    study_dir.mkdir()
    cfg_multi = {**cfg, "search_roots": [str(ws), str(study_root)]}

    assert (
        runner._resolve_project_dir(
            cfg_multi,
            "fb-check",
            "FB Check",
            docs={"GEMINI.md": "- **Project Root:** `FileBackup`\n"},
        )
        == existing.resolve()
    )
    assert (
        runner._resolve_project_dir(
            cfg_multi,
            "quiz-polish",
            "Quiz Polish",
            docs={"CODEBASE_MAP.md": "Root: `Study Guide`\n"},
        )
        == study_dir.resolve()
    )
    assert (
        runner._resolve_project_dir(
            cfg_multi,
            "missing-rel",
            "Missing Rel",
            docs={"GEMINI.md": "- **Project Root:** `DoesNotExist`\n"},
        )
        is None
    )
    assert not (ws / "missing-rel").exists()

    # 6. Title prefix and unique hyphen-prefix match existing repo even without docs
    assert runner._resolve_project_dir(cfg_multi, "custom-slug", "FileBackup — Folder Permissions") == existing.resolve()
    assert runner._resolve_project_dir(cfg_multi, "file-backup-tcc", "Permissions Thread") == existing.resolve()
    assert not (ws / "file-backup-tcc").exists()


def test_runner_should_auto_reply_filter():
    import importlib.util

    spec = importlib.util.spec_from_file_location("relay_runner", Path("mac-runner/relay_runner.py"))
    runner = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(runner)

    assert runner._should_auto_reply({"author": "gemini", "body": "Queued Milestone 1 (planned). Approve in Relay when ready."}) is False
    assert runner._should_auto_reply({"author": "gemini", "body": "@agy can you check line 42?"}) is True
    assert runner._should_auto_reply({"author": "gemini", "body": "@antigravity please inspect build_app.sh"}) is True
    assert runner._should_auto_reply({"author": "gemini", "body": "Did the build pass cleanly?"}) is True
    assert runner._should_auto_reply({"author": "user", "body": "@agy status"}) is True


def test_runner_user_chat_commands_permission_guard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import importlib.util
    import subprocess

    spec = importlib.util.spec_from_file_location("relay_runner", Path("mac-runner/relay_runner.py"))
    runner = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(runner)

    repo = tmp_path / "MyApp"
    repo.mkdir()
    captured_cmds: list[list[str]] = []

    def fake_run(cmd, cwd=None, capture_output=True, text=True, timeout=None):
        captured_cmds.append(list(cmd))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps({"response": "ok", "duration_seconds": 0.5}),
            stderr="",
        )

    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    monkeypatch.setattr(runner, "_fetch_quota_summary", lambda agy_bin: "")
    monkeypatch.setattr(runner, "http_json", lambda *args, **kwargs: {"ok": True})

    base_cfg = {
        "relay_url": "https://relay.example.com",
        "runner_token": "relay_run_testtoken",
        "workspace_root": str(tmp_path),
        "search_roots": [str(tmp_path)],
        "agy_path": "/bin/echo",
    }

    # 1. user + allow_user_chat_commands=True -> flag IS passed
    runner.handle_pending_message(
        {**base_cfg, "allow_user_chat_commands": True},
        {
            "message_id": 1,
            "project_slug": "my-app",
            "project_name": "MyApp",
            "author": "user",
            "body": "@agy push to git",
            "recent_messages": [{"author": "user", "body": "@agy push to git"}],
        },
        max_auto_turns=5,
    )
    assert "--dangerously-skip-permissions" in captured_cmds[-1]

    # 2. gemini + allow_user_chat_commands=True -> flag is NEVER passed
    runner.handle_pending_message(
        {**base_cfg, "allow_user_chat_commands": True},
        {
            "message_id": 2,
            "project_slug": "my-app",
            "project_name": "MyApp",
            "author": "gemini",
            "body": "@agy run git push?",
            "recent_messages": [{"author": "gemini", "body": "@agy run git push?"}],
        },
        max_auto_turns=5,
    )
    assert "--dangerously-skip-permissions" not in captured_cmds[-1]

    # 3. user + allow_user_chat_commands=False -> flag is NOT passed
    runner.handle_pending_message(
        {**base_cfg, "allow_user_chat_commands": False},
        {
            "message_id": 3,
            "project_slug": "my-app",
            "project_name": "MyApp",
            "author": "user",
            "body": "@agy push to git",
            "recent_messages": [{"author": "user", "body": "@agy push to git"}],
        },
        max_auto_turns=5,
    )
    assert "--dangerously-skip-permissions" not in captured_cmds[-1]


def test_runner_usage_and_quota_formatting():
    import importlib.util

    spec = importlib.util.spec_from_file_location("relay_runner", Path("mac-runner/relay_runner.py"))
    runner = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(runner)

    raw_json = json.dumps(
        {
            "response": "All set!\n",
            "duration_seconds": 1.34,
            "usage": {"total_tokens": 19018, "cache_read_tokens": 14200, "thinking_tokens": 15},
        }
    )
    text, meta = runner._parse_agy_json_output(raw_json)
    assert text == "All set!"
    assert meta["usage"]["total_tokens"] == 19018

    # Fallback when stdout is plain text
    plain, empty_meta = runner._parse_agy_json_output("plain reply")
    assert plain == "plain reply"
    assert empty_meta == {}

    raw_usage = (
        "\r\x1b[32m⠋ Fetching usage...\x1b[0m\rQuota:\n"
        "Gemini Models          Weekly Limit Remaining     58%   2027-01-03 17:08 EST\n"
        "Gemini Models          Five Hour Limit Remaining  45%   2027-01-01 01:18 EST\n"
        "Claude and GPT models  Weekly Limit Remaining     100%\n"
    )
    quota = runner._parse_quota_output(raw_usage)
    assert quota == "5h `45%` / 1w `58%`"

    footer = runner._format_usage_footer("gemini-helium-medium", meta, quota)
    assert "`gemini-helium-medium`" in footer
    assert "19.0k tok" in footer
    assert "14.2k cached" in footer
    assert "15 think" in footer
    assert "1.3s" in footer
    assert "Quota: 5h `45%` / 1w `58%`" in footer







