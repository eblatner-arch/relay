"""FastAPI application for Relay — Agent Message Board & OAuth 2.1 MCP Server."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Set, Tuple
from urllib.parse import urlencode, urlparse

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .db import get_db, init_db
from .notify import send_ha_notification
from .oauth_mcp import (
    RateLimitError,
    VALID_MILESTONE_STATUSES,
    build_authorization_server_metadata,
    build_protected_resource_metadata,
    consume_consent_csrf_token,
    create_authorization_code,
    create_milestone_record,
    ensure_mcp_credentials,
    exchange_token,
    get_mcp_status,
    get_project_by_slug,
    handle_mcp_rpc,
    insert_message,
    is_valid_client_redirect,
    issue_consent_csrf_token,
    normalize_scope,
    normalize_slug,
    register_dynamic_client,
    render_consent_page,
    resolve_public_origin,
    revoke_mcp_tokens,
    rotate_mcp_credentials,
    rotate_runner_token,
    save_mcp_settings,
    update_milestone_record,
    upsert_document,
    verify_bearer_token,
    verify_cf_access_jwt,
    verify_runner_token,
)

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
MAX_SSE_CLIENTS = 32
_HA_SUPERVISOR_IP = "172.30.32.2"
_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "testclient"}

# --- Lightweight SSE Broadcaster ---

_SSE_CLIENTS: Set[asyncio.Queue[str]] = set()


def _broadcast_event(event_type: str, project_slug: str = "") -> None:
    payload = json.dumps({"type": event_type, "project_slug": project_slug, "ts": time.time()})
    dead: List[asyncio.Queue[str]] = []
    for q in list(_SSE_CLIENTS):
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            dead.append(q)
    for q in dead:
        _SSE_CLIENTS.discard(q)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    init_db()
    with get_db() as conn:
        ensure_mcp_credentials(conn)
    yield


app = FastAPI(title="Relay — Agent Message Board & MCP", version="0.3.4", lifespan=lifespan)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next: Any) -> Response:
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    path = request.url.path
    if path.startswith("/api/mcp/") or path == "/oauth/token":
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    elif path == "/oauth/authorize":
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response


# --- Pydantic Request Schemas ---


class ProjectCreatePayload(BaseModel):
    slug: str = Field(max_length=80)
    name: str = Field(max_length=120)
    description: str = Field(default="", max_length=1000)


class ProjectPatchPayload(BaseModel):
    archived: Optional[bool] = None
    name: Optional[str] = Field(default=None, max_length=120)
    description: Optional[str] = Field(default=None, max_length=1000)


class MessageCreatePayload(BaseModel):
    author: str = Field(default="user", max_length=32)
    body: str = Field(min_length=1, max_length=50_000)
    kind: str = Field(default="chat", max_length=32)
    milestone_id: Optional[int] = None


class DocPutPayload(BaseModel):
    content: str = Field(default="", max_length=512_000)
    updated_by: str = Field(default="user", max_length=32)


class MilestoneCreatePayload(BaseModel):
    number: str = Field(max_length=32)
    title: str = Field(max_length=200)
    plan_markdown: str = Field(default="", max_length=512_000)
    auto_approve: bool = False
    created_by: str = Field(default="user", max_length=32)


class MilestonePatchPayload(BaseModel):
    status: Optional[str] = Field(default=None, max_length=32)
    report: Optional[str] = Field(default=None, max_length=50_000)
    second_eyes: Optional[str] = Field(default=None, max_length=10_000)
    commit_hash: Optional[str] = Field(default=None, max_length=64)
    author: str = Field(default="user", max_length=32)


class RunnerCompletePayload(BaseModel):
    status: str = Field(default="done", max_length=32)
    report: str = Field(default="", max_length=50_000)
    second_eyes: str = Field(default="", max_length=10_000)
    commit_hash: str = Field(default="", max_length=64)
    usage_footer: str = Field(default="", max_length=500)


class RunnerMessageReplyPayload(BaseModel):
    body: str = Field(min_length=1, max_length=50_000)
    author: str = Field(default="antigravity", max_length=32)
    kind: str = Field(default="chat", max_length=32)


class McpSettingsPayload(BaseModel):
    enabled: Optional[bool] = None
    allow_writes: Optional[bool] = None
    allow_dcr: Optional[bool] = None
    public_url: Optional[str] = Field(default=None, max_length=512)
    passcode: Optional[str] = Field(default=None, max_length=128)
    cf_access_enabled: Optional[bool] = None
    cf_team_domain: Optional[str] = Field(default=None, max_length=256)
    cf_aud: Optional[str] = Field(default=None, max_length=256)


class McpRotatePayload(BaseModel):
    rotate_passcode: bool = False


class McpRevokePayload(BaseModel):
    session_id: Optional[str] = Field(default=None, max_length=64)


# --- Helpers ---


def _extract_bearer(request: Request) -> str:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return ""


def _trusted_proxy_networks() -> List[Any]:
    raw = os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1,::1,172.30.32.0/23")
    nets: List[Any] = []
    for item in raw.split(","):
        token = item.strip()
        if not token or token == "*":
            continue
        try:
            nets.append(ipaddress.ip_network(token, strict=False))
        except ValueError:
            continue
    return nets


def _is_trusted_proxy(host: str) -> bool:
    if not host:
        return False
    if host in ("127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in net for net in _trusted_proxy_networks())


def _extract_client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "global"
    if _is_trusted_proxy(peer):
        cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
        if cf_ip:
            return cf_ip
        xff = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        if xff:
            return xff
    return peer


def _verify_same_origin(request: Request, conn: Any, *, is_ha_ingress: bool = False) -> None:
    if request.method.upper() not in _STATE_CHANGING_METHODS:
        return
    origin_hdr = (request.headers.get("origin") or "").strip()
    if not origin_hdr:
        return
    parsed_origin = urlparse(origin_hdr)
    if parsed_origin.scheme not in ("http", "https") or not parsed_origin.netloc:
        raise HTTPException(status_code=403, detail="Cross-origin request rejected.")
    allowed_origins = set()
    req_host = (request.headers.get("host") or request.url.netloc or "").strip().lower()
    if req_host:
        allowed_origins.add(f"{request.url.scheme.lower()}://{req_host}")
    public_origin = resolve_public_origin(conn, request.headers, request.url).strip().rstrip("/").lower()
    if public_origin:
        allowed_origins.add(public_origin)
    if is_ha_ingress:
        xf_host = (request.headers.get("x-forwarded-host") or "").split(",")[0].strip().lower()
        xf_proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        for host in (xf_host, req_host):
            if not host:
                continue
            if xf_proto in ("http", "https"):
                allowed_origins.add(f"{xf_proto}://{host}")
            allowed_origins.add(f"http://{host}")
            allowed_origins.add(f"https://{host}")
    norm_origin = f"{parsed_origin.scheme.lower()}://{parsed_origin.netloc.lower()}"
    if norm_origin not in allowed_origins:
        raise HTTPException(status_code=403, detail="Cross-origin request rejected.")


def _require_runner_auth(request: Request, conn: Any) -> None:
    """Strictly require a valid runner bearer token on all /api/runner/* routes."""
    token = _extract_bearer(request)
    if not verify_runner_token(conn, token):
        raise HTTPException(status_code=401, detail="Invalid or missing runner bearer token.")


def _require_ui_auth(request: Request, conn: Any) -> None:
    """Protect UI/REST/SSE/admin /api/* routes with loopback, HA Ingress, bearer token, or CF Access JWT."""
    peer = request.client.host if request.client else ""
    has_forwarded = bool(
        (request.headers.get("cf-connecting-ip") or "").strip()
        or (request.headers.get("x-forwarded-for") or "").strip()
    )
    is_ha_ingress = peer == _HA_SUPERVISOR_IP and bool(request.headers.get("x-ingress-path"))
    authenticated = False
    if peer in _LOOPBACK_HOSTS and not has_forwarded:
        authenticated = True
    elif is_ha_ingress:
        authenticated = True
    else:
        token = _extract_bearer(request)
        if token and verify_bearer_token(conn, token):
            authenticated = True
        else:
            cf_jwt = (request.headers.get("cf-access-jwt-assertion") or "").strip()
            if cf_jwt and verify_cf_access_jwt(conn, cf_jwt):
                authenticated = True
    if not authenticated:
        raise HTTPException(status_code=401, detail="Authentication required.")
    _verify_same_origin(request, conn, is_ha_ingress=is_ha_ingress)


def _flush_notifications(notifications: List[Tuple[str, str, str]]) -> None:
    for event, title, message in notifications:
        send_ha_notification(event, title, message)


# --- Health & Live Events ---


@app.get("/api/health")
def api_health() -> Dict[str, Any]:
    return {"status": "ok", "version": app.version}


@app.get("/api/events")
async def api_events(request: Request) -> StreamingResponse:
    with get_db() as conn:
        _require_ui_auth(request, conn)
    if len(_SSE_CLIENTS) >= MAX_SSE_CLIENTS:
        raise HTTPException(status_code=429, detail="Too many active event streams.")
    queue: asyncio.Queue[str] = asyncio.Queue(maxsize=32)
    _SSE_CLIENTS.add(queue)

    async def stream() -> AsyncIterator[str]:
        try:
            yield f"data: {json.dumps({'type': 'connected', 'ts': time.time()})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=20.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            _SSE_CLIENTS.discard(queue)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# --- Projects ---


@app.get("/api/projects")
def api_list_projects(request: Request, include_archived: bool = Query(default=True)) -> List[Dict[str, Any]]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        where_clause = "" if include_archived else "WHERE p.archived = 0"
        rows = conn.execute(
            f"""
            SELECT p.*,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'planned') AS planned_count,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'approved') AS approved_count,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'running') AS running_count,
                (SELECT COUNT(*) FROM milestones m WHERE m.project_id = p.id AND m.status = 'done') AS done_count,
                (SELECT COUNT(*) FROM messages msg WHERE msg.project_id = p.id) AS message_count
            FROM projects p
            {where_clause}
            ORDER BY p.updated_at DESC, p.id DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/projects", status_code=201)
def api_create_project(payload: ProjectCreatePayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        try:
            slug = normalize_slug(payload.slug)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if get_project_by_slug(conn, slug):
            raise HTTPException(status_code=409, detail=f"Project '{slug}' already exists.")
        cur = conn.execute(
            "INSERT INTO projects (slug, name, description) VALUES (?, ?, ?)",
            (slug, payload.name.strip(), payload.description.strip()),
        )
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (cur.lastrowid,)).fetchone()
    _broadcast_event("project", slug)
    return dict(row)


@app.patch("/api/projects/{slug}")
def api_patch_project(slug: str, payload: ProjectPatchPayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        new_archived = int(bool(payload.archived)) if payload.archived is not None else int(proj["archived"])
        new_name = payload.name.strip() if payload.name is not None and payload.name.strip() else str(proj["name"])
        new_desc = payload.description.strip() if payload.description is not None else str(proj["description"] or "")
        conn.execute(
            "UPDATE projects SET name = ?, description = ?, archived = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (new_name, new_desc, new_archived, proj["id"]),
        )
        row = conn.execute("SELECT * FROM projects WHERE id = ?", (proj["id"],)).fetchone()
    _broadcast_event("project", slug)
    return dict(row)


@app.delete("/api/projects/{slug}")
def api_delete_project(slug: str, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        conn.execute("DELETE FROM projects WHERE id = ?", (proj["id"],))
    _broadcast_event("project", slug)
    return {"deleted": slug}


# --- Messages ---


@app.get("/api/projects/{slug}/messages")
def api_list_messages(slug: str, request: Request, limit: int = Query(default=100, ge=1, le=500)) -> List[Dict[str, Any]]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        rows = conn.execute(
            "SELECT * FROM (SELECT * FROM messages WHERE project_id = ? ORDER BY id DESC LIMIT ?) ORDER BY id ASC",
            (proj["id"], limit),
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/projects/{slug}/messages", status_code=201)
def api_create_message(slug: str, payload: MessageCreatePayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        msg = insert_message(
            conn,
            int(proj["id"]),
            payload.author,
            payload.body.strip(),
            kind=payload.kind,
            milestone_id=payload.milestone_id,
        )
    _broadcast_event("message", slug)
    return msg


# --- Documents ---


@app.get("/api/projects/{slug}/docs")
def api_list_docs(slug: str, request: Request) -> List[Dict[str, Any]]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        rows = conn.execute(
            "SELECT id, project_id, name, content, updated_by, updated_at FROM documents WHERE project_id = ? ORDER BY name ASC",
            (proj["id"],),
        ).fetchall()
        return [dict(r) for r in rows]


@app.get("/api/projects/{slug}/docs/{doc_name}")
def api_get_doc(slug: str, doc_name: str, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        row = conn.execute(
            "SELECT * FROM documents WHERE project_id = ? AND name = ?",
            (proj["id"], doc_name),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Document not found.")
        return dict(row)


@app.put("/api/projects/{slug}/docs/{doc_name}")
def api_put_doc(slug: str, doc_name: str, payload: DocPutPayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        try:
            doc = upsert_document(conn, int(proj["id"]), doc_name, payload.content, payload.updated_by)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    _broadcast_event("doc", slug)
    return doc


# --- Milestones ---


@app.get("/api/projects/{slug}/milestones")
def api_list_milestones(slug: str, request: Request, status: Optional[str] = None) -> List[Dict[str, Any]]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        if status:
            if status not in VALID_MILESTONE_STATUSES:
                raise HTTPException(status_code=400, detail="Invalid milestone status.")
            rows = conn.execute(
                "SELECT * FROM milestones WHERE project_id = ? AND status = ? ORDER BY id DESC",
                (proj["id"], status),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM milestones WHERE project_id = ? ORDER BY id DESC",
                (proj["id"],),
            ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/projects/{slug}/milestones", status_code=201)
def api_create_milestone(slug: str, payload: MilestoneCreatePayload, request: Request) -> Dict[str, Any]:
    notifications: List[Tuple[str, str, str]] = []
    with get_db() as conn:
        _require_ui_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        ms = create_milestone_record(
            conn,
            proj,
            number=payload.number,
            title=payload.title,
            plan_markdown=payload.plan_markdown,
            auto_approve=payload.auto_approve,
            created_by=payload.created_by,
            on_notify=lambda e, t, m: notifications.append((e, t, m)),
        )
    _flush_notifications(notifications)
    _broadcast_event("milestone", slug)
    return ms


@app.patch("/api/milestones/{milestone_id}")
def api_patch_milestone(milestone_id: int, payload: MilestonePatchPayload, request: Request) -> Dict[str, Any]:
    notifications: List[Tuple[str, str, str]] = []
    with get_db() as conn:
        _require_ui_auth(request, conn)
        try:
            ms, slug = update_milestone_record(
                conn,
                milestone_id,
                status=payload.status,
                report=payload.report,
                second_eyes=payload.second_eyes,
                commit_hash=payload.commit_hash,
                author=payload.author,
                on_notify=lambda e, t, m: notifications.append((e, t, m)),
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    _flush_notifications(notifications)
    _broadcast_event("milestone", slug)
    return ms


@app.post("/api/milestones/{milestone_id}/approve")
def api_approve_milestone(milestone_id: int, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        try:
            ms, slug = update_milestone_record(conn, milestone_id, status="approved", author="user", post_thread_update=False)
            insert_message(
                conn,
                int(ms["project_id"]),
                "user",
                f"Approved **Milestone {ms['number']}: {ms['title']}** for execution.",
                kind="system",
                milestone_id=milestone_id,
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    _broadcast_event("milestone", slug)
    return ms


@app.delete("/api/milestones/{milestone_id}")
def api_delete_milestone(milestone_id: int, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        row = conn.execute(
            """
            SELECT m.id, p.slug AS project_slug
            FROM milestones m
            JOIN projects p ON p.id = m.project_id
            WHERE m.id = ?
            """,
            (milestone_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Milestone not found.")
        conn.execute("DELETE FROM milestones WHERE id = ?", (milestone_id,))
        slug = str(row["project_slug"])
    _broadcast_event("milestone", slug)
    return {"deleted": milestone_id}


# --- Mac Runner Endpoints ---


@app.get("/api/runner/next")
def api_runner_next(request: Request, slugs: str = Query(default="")) -> Dict[str, Any]:
    with get_db() as conn:
        _require_runner_auth(request, conn)
        slug_list = [s.strip().lower() for s in slugs.split(",") if s.strip()]
        if slug_list:
            placeholders = ",".join("?" for _ in slug_list)
            row = conn.execute(
                f"""
                SELECT m.*, p.slug AS project_slug, p.name AS project_name
                FROM milestones m
                JOIN projects p ON p.id = m.project_id
                WHERE m.status = 'approved' AND p.archived = 0 AND p.slug IN ({placeholders})
                ORDER BY m.updated_at ASC, m.id ASC
                LIMIT 1
                """,
                slug_list,
            ).fetchone()
        else:
            row = conn.execute(
                """
                SELECT m.*, p.slug AS project_slug, p.name AS project_name
                FROM milestones m
                JOIN projects p ON p.id = m.project_id
                WHERE m.status = 'approved' AND p.archived = 0
                ORDER BY m.updated_at ASC, m.id ASC
                LIMIT 1
                """
            ).fetchone()

        if not row:
            return {"job": None}

        # Atomically claim the milestone so two runners cannot grab the same one
        cur = conn.execute(
            "UPDATE milestones SET status = 'running', updated_at = CURRENT_TIMESTAMP WHERE id = ? AND status = 'approved'",
            (row["id"],),
        )
        if cur.rowcount == 0:
            return {"job": None}

        doc_rows = conn.execute(
            "SELECT name, content FROM documents WHERE project_id = ? AND name IN ('GEMINI.md', 'CODEBASE_MAP.md', 'PLAN.md')",
            (row["project_id"],),
        ).fetchall()
        docs = {str(d["name"]): str(d["content"]) for d in doc_rows}
        if row["plan_snapshot"] and not docs.get("PLAN.md"):
            docs["PLAN.md"] = str(row["plan_snapshot"])

        insert_message(
            conn,
            int(row["project_id"]),
            "antigravity",
            f"Picked up **Milestone {row['number']}: {row['title']}** — running now.",
            kind="system",
            milestone_id=int(row["id"]),
        )
        proj_slug = str(row["project_slug"])

    _broadcast_event("milestone", proj_slug)
    return {
        "job": {
            "milestone_id": int(row["id"]),
            "project_slug": proj_slug,
            "project_name": str(row["project_name"]),
            "number": str(row["number"]),
            "title": str(row["title"]),
            "docs": docs,
        }
    }


@app.post("/api/runner/complete/{milestone_id}")
def api_runner_complete(milestone_id: int, payload: RunnerCompletePayload, request: Request) -> Dict[str, Any]:
    notifications: List[Tuple[str, str, str]] = []
    with get_db() as conn:
        _require_runner_auth(request, conn)
        status = payload.status.strip().lower()
        if status not in ("done", "failed"):
            raise HTTPException(status_code=400, detail="Runner completion status must be 'done' or 'failed'.")
        try:
            ms, slug = update_milestone_record(
                conn,
                milestone_id,
                status=status,
                report=payload.report,
                second_eyes=payload.second_eyes,
                commit_hash=payload.commit_hash,
                usage_footer=payload.usage_footer,
                author="antigravity",
                on_notify=lambda e, t, m: notifications.append((e, t, m)),
            )
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
    _flush_notifications(notifications)
    _broadcast_event("milestone", slug)
    return ms


@app.post("/api/mcp/rotate-runner-token")
def api_runner_rotate_token(request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        token = rotate_runner_token(conn)
    return {"runner_token": token, "secrets_revealed": ["runner_token"]}


@app.get("/api/runner/messages/pending")
def api_runner_messages_pending(
    request: Request,
    after_id: int = Query(default=0, ge=0),
    slugs: str = Query(default=""),
    max_auto_turns: int = Query(default=5, ge=1, le=50),
) -> Dict[str, Any]:
    with get_db() as conn:
        _require_runner_auth(request, conn)
        max_row = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM messages").fetchone()
        latest_id = int(max_row["max_id"]) if max_row else 0

        slug_list = [s.strip().lower() for s in slugs.split(",") if s.strip()]
        params: List[Any] = [after_id]
        slug_clause = ""
        if slug_list:
            placeholders = ",".join("?" for _ in slug_list)
            slug_clause = f"AND p.slug IN ({placeholders})"
            params.extend(slug_list)

        row = conn.execute(
            f"""
            SELECT m.*, p.slug AS project_slug, p.name AS project_name
            FROM messages m
            JOIN projects p ON p.id = m.project_id
            WHERE m.id > ?
              AND p.archived = 0
              {slug_clause}
              AND (
                (m.author = 'gemini' AND m.kind IN ('chat', 'question'))
                OR (
                  m.author = 'user'
                  AND (LOWER(m.body) LIKE '%@agy%' OR LOWER(m.body) LIKE '%@antigravity%')
                )
              )
            ORDER BY m.id ASC
            LIMIT 1
            """,
            params,
        ).fetchone()

        if not row:
            return {"item": None, "latest_id": latest_id}

        project_id = int(row["project_id"])
        tail_rows = conn.execute(
            "SELECT author FROM messages WHERE project_id = ? AND id <= ? ORDER BY id DESC LIMIT 60",
            (project_id, row["id"]),
        ).fetchall()
        consecutive_agent_turns = 0
        for tr in tail_rows:
            a = str(tr["author"] or "")
            if a in ("gemini", "antigravity"):
                consecutive_agent_turns += 1
            elif a == "user":
                break

        recent_rows = conn.execute(
            "SELECT * FROM (SELECT * FROM messages WHERE project_id = ? AND id <= ? ORDER BY id DESC LIMIT 10) ORDER BY id ASC",
            (project_id, row["id"]),
        ).fetchall()

        doc_rows = conn.execute(
            "SELECT name, content FROM documents WHERE project_id = ? AND name IN ('GEMINI.md', 'CODEBASE_MAP.md', 'PLAN.md')",
            (project_id,),
        ).fetchall()
        docs = {str(d["name"]): str(d["content"]) for d in doc_rows}

        return {
            "item": {
                "message_id": int(row["id"]),
                "project_slug": str(row["project_slug"]),
                "project_name": str(row["project_name"]),
                "author": str(row["author"]),
                "body": str(row["body"]),
                "consecutive_agent_turns": consecutive_agent_turns,
                "loop_limit_reached": consecutive_agent_turns >= max_auto_turns,
                "recent_messages": [dict(r) for r in recent_rows],
                "docs": docs,
            },
            "latest_id": latest_id,
        }


@app.post("/api/runner/messages/{slug}/reply", status_code=201)
def api_runner_message_reply(slug: str, payload: RunnerMessageReplyPayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_runner_auth(request, conn)
        proj = get_project_by_slug(conn, slug)
        if not proj:
            raise HTTPException(status_code=404, detail="Project not found.")
        msg = insert_message(
            conn,
            int(proj["id"]),
            payload.author,
            payload.body.strip(),
            kind=payload.kind,
        )
    _broadcast_event("message", slug)
    return msg


# --- MCP Settings ---


@app.get("/api/mcp/status")
def api_mcp_status(request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        origin = resolve_public_origin(conn, request.headers, request.url)
        return get_mcp_status(conn, request_origin=origin, include_secrets=False)


@app.put("/api/mcp/settings")
def api_mcp_save_settings(payload: McpSettingsPayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        try:
            save_mcp_settings(
                conn,
                enabled=payload.enabled,
                allow_writes=payload.allow_writes,
                allow_dcr=payload.allow_dcr,
                public_url=payload.public_url,
                passcode=payload.passcode,
                cf_access_enabled=payload.cf_access_enabled,
                cf_team_domain=payload.cf_team_domain,
                cf_aud=payload.cf_aud,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        origin = resolve_public_origin(conn, request.headers, request.url)
        status = get_mcp_status(conn, request_origin=origin, include_secrets=False)
        if payload.passcode and payload.passcode.strip():
            status["passcode"] = payload.passcode.strip()
            status["secrets_revealed"] = ["passcode"]
        return status


@app.post("/api/mcp/rotate-credentials")
def api_mcp_rotate_credentials(payload: McpRotatePayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        rotated = rotate_mcp_credentials(conn, rotate_passcode=payload.rotate_passcode)
        origin = resolve_public_origin(conn, request.headers, request.url)
        status = get_mcp_status(conn, request_origin=origin, include_secrets=False)
        status["client_id"] = rotated["client_id"]
        status["client_secret"] = rotated["client_secret"]
        revealed = ["client_secret"]
        if payload.rotate_passcode:
            status["passcode"] = rotated["passcode"]
            revealed.append("passcode")
        status["secrets_revealed"] = revealed
        return status


@app.post("/api/mcp/revoke")
def api_mcp_revoke(payload: McpRevokePayload, request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        _require_ui_auth(request, conn)
        revoked = revoke_mcp_tokens(conn, session_id=payload.session_id)
        origin = resolve_public_origin(conn, request.headers, request.url)
        status = get_mcp_status(conn, request_origin=origin, include_secrets=False)
        return {"revoked": revoked, **status}


# --- OAuth 2.1 Discovery & Authorization Endpoints ---


@app.get("/.well-known/oauth-protected-resource")
@app.get("/.well-known/oauth-protected-resource/mcp")
def oauth_protected_resource_metadata(request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        origin = resolve_public_origin(conn, request.headers, request.url)
        return build_protected_resource_metadata(origin)


@app.get("/.well-known/oauth-authorization-server")
def oauth_authorization_server_metadata(request: Request) -> Dict[str, Any]:
    with get_db() as conn:
        origin = resolve_public_origin(conn, request.headers, request.url)
        return build_authorization_server_metadata(conn, origin)


@app.post("/oauth/register")
async def oauth_dynamic_register(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON body.") from exc
    client_ip = _extract_client_ip(request)
    with get_db() as conn:
        try:
            reg = register_dynamic_client(conn, body if isinstance(body, dict) else {}, client_ip=client_ip)
            return JSONResponse(content=reg, status_code=201)
        except RateLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/oauth/authorize")
def oauth_authorize_get(
    client_id: str = Query(default=""),
    redirect_uri: str = Query(default=""),
    response_type: str = Query(default="code"),
    state: str = Query(default=""),
    scope: str = Query(default="relay:read relay:write"),
    code_challenge: str = Query(default=""),
    code_challenge_method: str = Query(default="S256"),
) -> HTMLResponse:
    if response_type != "code":
        raise HTTPException(status_code=400, detail="Unsupported response_type (expected 'code').")
    if not code_challenge or code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="PKCE S256 code_challenge is required.")
    with get_db() as conn:
        status = get_mcp_status(conn)
        if not status["enabled"]:
            return HTMLResponse("<h1>Relay MCP is disabled</h1>", status_code=403)
        ok, info = is_valid_client_redirect(conn, client_id, redirect_uri)
        if not ok:
            raise HTTPException(status_code=400, detail=info)
        csrf_token = issue_consent_csrf_token()
        return HTMLResponse(
            render_consent_page(
                client_id=client_id,
                client_name=info,
                redirect_uri=redirect_uri,
                state=state,
                scope=normalize_scope(scope),
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                csrf_token=csrf_token,
            )
        )


@app.post("/oauth/authorize")
async def oauth_authorize_post(request: Request) -> Response:
    form = await request.form()
    decision = str(form.get("decision") or "deny")
    client_id = str(form.get("client_id") or "")
    redirect_uri = str(form.get("redirect_uri") or "")
    state = str(form.get("state") or "")
    scope = normalize_scope(str(form.get("scope") or "relay:read relay:write"))
    code_challenge = str(form.get("code_challenge") or "")
    code_challenge_method = str(form.get("code_challenge_method") or "S256")
    csrf_token = str(form.get("csrf_token") or "")
    passcode = str(form.get("passcode") or "")

    with get_db() as conn:
        ok, info = is_valid_client_redirect(conn, client_id, redirect_uri)
        if not ok:
            raise HTTPException(status_code=400, detail=info)

        if not consume_consent_csrf_token(csrf_token):
            return HTMLResponse(
                render_consent_page(
                    client_id=client_id,
                    client_name=info or client_id,
                    redirect_uri=redirect_uri,
                    state=state,
                    scope=scope,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    csrf_token=issue_consent_csrf_token(),
                    error="Session expired or invalid CSRF token. Please try again.",
                ),
                status_code=400,
            )

        sep = "&" if "?" in redirect_uri else "?"
        if decision != "approve":
            params = {"error": "access_denied"}
            if state:
                params["state"] = state
            return RedirectResponse(url=f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)

        client_ip = _extract_client_ip(request)
        code, error = create_authorization_code(
            conn,
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope=scope,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            passcode=passcode,
            client_ip=client_ip,
        )
        if error or not code:
            return HTMLResponse(
                render_consent_page(
                    client_id=client_id,
                    client_name=info or client_id,
                    redirect_uri=redirect_uri,
                    state=state,
                    scope=scope,
                    code_challenge=code_challenge,
                    code_challenge_method=code_challenge_method,
                    csrf_token=issue_consent_csrf_token(),
                    error=error or "Authorization failed.",
                ),
                status_code=400,
            )

    params = {"code": code}
    if state:
        params["state"] = state
    return RedirectResponse(url=f"{redirect_uri}{sep}{urlencode(params)}", status_code=302)


@app.post("/oauth/token")
async def oauth_token_endpoint(request: Request) -> JSONResponse:
    ctype = (request.headers.get("content-type") or "").lower()
    if "application/json" in ctype:
        try:
            data = await request.json()
        except Exception:
            return JSONResponse(content={"error": "invalid_request"}, status_code=400)
        if not isinstance(data, dict):
            return JSONResponse(content={"error": "invalid_request"}, status_code=400)
    else:
        form = await request.form()
        data = dict(form)

    client_id = str(data.get("client_id") or "")
    client_secret = str(data.get("client_secret") or "")

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8")
            if ":" in decoded:
                basic_id, basic_secret = decoded.split(":", 1)
                client_id = client_id or basic_id
                client_secret = client_secret or basic_secret
        except Exception:
            pass

    with get_db() as conn:
        token_resp, err = exchange_token(
            conn,
            grant_type=str(data.get("grant_type") or ""),
            client_id=client_id,
            client_secret=client_secret,
            code=str(data.get("code") or ""),
            redirect_uri=str(data.get("redirect_uri") or ""),
            code_verifier=str(data.get("code_verifier") or ""),
            refresh_token=str(data.get("refresh_token") or ""),
        )
    if err or not token_resp:
        return JSONResponse(content={"error": err or "invalid_request"}, status_code=400)
    return JSONResponse(content=token_resp, headers={"Cache-Control": "no-store"})


# --- Streamable HTTP MCP Endpoint ---


@app.post("/mcp")
async def mcp_post_endpoint(request: Request) -> Response:
    with get_db() as conn:
        origin = resolve_public_origin(conn, request.headers, request.url)
        token = _extract_bearer(request)
        session = verify_bearer_token(conn, token)
        if not session:
            cf_jwt = (request.headers.get("cf-access-jwt-assertion") or "").strip() or token
            session = verify_cf_access_jwt(conn, cf_jwt)
        if not session:
            return JSONResponse(
                content={"error": "unauthorized"},
                status_code=401,
                headers={
                    "WWW-Authenticate": f'Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource"'
                },
            )
        try:
            body = await request.json()
        except Exception:
            return JSONResponse(
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                status_code=400,
            )

        changes: List[tuple[str, str]] = []
        notifications: List[Tuple[str, str, str]] = []

        def on_change(evt: str, slug: str) -> None:
            changes.append((evt, slug))

        def on_notify(evt: str, title: str, message: str) -> None:
            notifications.append((evt, title, message))

        if isinstance(body, list):
            responses = []
            for item in body:
                if isinstance(item, dict):
                    res = handle_mcp_rpc(conn, item, session, on_change=on_change, on_notify=on_notify)
                    if res is not None:
                        responses.append(res)
            result_payload: Any = responses if responses else None
        elif isinstance(body, dict):
            result_payload = handle_mcp_rpc(conn, body, session, on_change=on_change, on_notify=on_notify)
        else:
            return JSONResponse(
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}},
                status_code=400,
            )

    _flush_notifications(notifications)
    for evt, slug in changes:
        _broadcast_event(evt, slug)

    if result_payload is None:
        return Response(status_code=202)
    return JSONResponse(content=result_payload)


@app.get("/mcp")
def mcp_get_endpoint(request: Request) -> Response:
    with get_db() as conn:
        origin = resolve_public_origin(conn, request.headers, request.url)
        token = _extract_bearer(request)
        session = verify_bearer_token(conn, token)
        if not session:
            cf_jwt = (request.headers.get("cf-access-jwt-assertion") or "").strip() or token
            session = verify_cf_access_jwt(conn, cf_jwt)
        if not session:
            return JSONResponse(
                content={"error": "unauthorized"},
                status_code=401,
                headers={
                    "WWW-Authenticate": f'Bearer resource_metadata="{origin}/.well-known/oauth-protected-resource"'
                },
            )
    return Response(status_code=405, headers={"Allow": "POST, DELETE"})


@app.delete("/mcp")
def mcp_delete_endpoint() -> Response:
    return Response(status_code=204)


# --- Static Frontend Serving ---


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


_NO_CACHE_HEADERS = {"Cache-Control": "no-cache, no-store, must-revalidate"}


@app.get("/")
def serve_index() -> FileResponse:
    return FileResponse(str(FRONTEND_DIR / "index.html"), headers=_NO_CACHE_HEADERS)


@app.get("/{asset_name}")
def serve_root_asset(asset_name: str) -> Response:
    if asset_name in ("styles.css", "app.js"):
        path = FRONTEND_DIR / asset_name
        if path.exists():
            return FileResponse(str(path), headers=_NO_CACHE_HEADERS)
    index_path = FRONTEND_DIR / "index.html"
    if index_path.exists():
        return FileResponse(str(index_path), headers=_NO_CACHE_HEADERS)
    raise HTTPException(status_code=404, detail="Not found.")
