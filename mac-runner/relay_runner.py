#!/usr/bin/env python3
"""Zero-dependency local auto-runner that executes approved Relay milestones and replies to messages via `agy` CLI."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config.json"
MAX_DOC_BYTES = 512 * 1024  # 512 KB
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_SECRET_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)\S+"),
    re.compile(r"(?i)(cf-access-client-secret[:=\s]+)\S+"),
    re.compile(r"\brelay_(?:run|at|rt|secret|dcr_sec)_[A-Za-z0-9_-]+"),
)


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise HTTPError(req.full_url, code, f"Redirect blocked ({code})", headers, fp)


_HTTP_OPENER = build_opener(_NoRedirectHandler())


def _validate_relay_url(raw_url: str) -> str:
    cleaned = str(raw_url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if not parsed.netloc or parsed.scheme not in ("http", "https"):
        raise ValueError("relay_url must be a valid https:// URL.")
    if parsed.scheme != "https" and host not in _LOOPBACK_HOSTS:
        raise ValueError("relay_url must use https:// (http:// is only allowed for localhost/127.0.0.1/::1).")
    return cleaned


def _redact_secrets(text: str, extra_secrets: Optional[List[str]] = None) -> str:
    out = str(text or "")
    for secret in extra_secrets or []:
        if secret:
            out = out.replace(secret, "[REDACTED]")
    out = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", out)
    out = _SECRET_PATTERNS[1].sub(r"\1[REDACTED]", out)
    out = _SECRET_PATTERNS[2].sub("[REDACTED]", out)
    return out


def _cf_access_headers(cfg: Dict[str, Any]) -> Dict[str, str]:
    cid = str(cfg.get("cf_access_client_id") or "").strip()
    csec = str(cfg.get("cf_access_client_secret") or "").strip()
    if cid and csec:
        return {
            "CF-Access-Client-Id": cid,
            "CF-Access-Client-Secret": csec,
        }
    return {}


def load_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(
            f"Config not found at {path}. Copy config.example.json to config.json and fill in your values."
        )
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            print(
                f"[relay-runner] WARNING: {path} has mode {mode:04o}; recommend chmod 600.",
                file=sys.stderr,
                flush=True,
            )
    except OSError:
        pass
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("config.json must be a JSON object.")
    data["relay_url"] = _validate_relay_url(str(data.get("relay_url") or ""))
    return data


def state_path_for(config_path: Path) -> Path:
    return config_path.parent / "state.json"


def load_state(path: Path) -> Optional[Dict[str, Any]]:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def save_state(path: Path, state: Dict[str, Any]) -> None:
    tmp = path.with_suffix(".tmp")
    encoded = json.dumps(state, indent=2).encode("utf-8")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, encoded)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def find_agy_binary(explicit: str = "") -> Optional[str]:
    if explicit:
        p = Path(explicit).expanduser()
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
    found = shutil.which("agy")
    if found:
        return found
    for candidate in (
        Path.home() / ".local" / "bin" / "agy",
        Path.home() / ".antigravity" / "bin" / "agy",
        Path("/opt/homebrew/bin/agy"),
        Path("/usr/local/bin/agy"),
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def http_json(
    url: str,
    token: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    extra_headers: Optional[Dict[str, str]] = None,
) -> Any:
    _validate_relay_url(url)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Relay-Runner/0.3",
    }
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, method=method, headers=headers)
    with _HTTP_OPENER.open(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _fmt_tok(n: int) -> str:
    if n >= 1000:
        return f"{n / 1000:.1f}k"
    return str(n)


def _parse_agy_json_output(raw_stdout: str) -> Tuple[str, Dict[str, Any]]:
    text = (raw_stdout or "").strip()
    if not text:
        return "", {}
    try:
        parsed = json.loads(text)
    except Exception:
        return text, {}
    if not isinstance(parsed, dict) or "response" not in parsed:
        return text, {}
    meta: Dict[str, Any] = {}
    if isinstance(parsed.get("duration_seconds"), (int, float)):
        meta["duration_seconds"] = float(parsed["duration_seconds"])
    if isinstance(parsed.get("usage"), dict):
        meta["usage"] = parsed["usage"]
    return str(parsed.get("response") or "").strip(), meta


def _parse_quota_output(raw: str) -> str:
    cleaned = _ANSI_RE.sub("", (raw or "").replace("\r", "\n"))
    five_h = ""
    weekly = ""
    for line in cleaned.splitlines():
        if "gemini models" not in line.lower():
            continue
        m_pct = re.search(r"(\d+)\s*%", line)
        if not m_pct:
            continue
        low = line.lower()
        if "five hour" in low:
            five_h = f"{m_pct.group(1)}%"
        elif "weekly" in low:
            weekly = f"{m_pct.group(1)}%"
    parts = []
    if five_h:
        parts.append(f"5h `{five_h}`")
    if weekly:
        parts.append(f"1w `{weekly}`")
    return " / ".join(parts)


def _fetch_quota_summary(agy_bin: str) -> str:
    try:
        proc = subprocess.run([agy_bin, "usage"], capture_output=True, text=True, timeout=10)
        if proc.returncode != 0:
            return ""
        return _parse_quota_output((proc.stdout or "") + "\n" + (proc.stderr or ""))
    except Exception:
        return ""


def _format_usage_footer(model: str, meta: Dict[str, Any], quota: str) -> str:
    parts: List[str] = [f"`{model or 'default'}`"]
    usage = meta.get("usage") if isinstance(meta.get("usage"), dict) else {}
    total = int(usage.get("total_tokens") or 0)
    cached = int(usage.get("cache_read_tokens") or 0)
    think = int(usage.get("thinking_tokens") or 0)
    if total > 0:
        detail_bits: List[str] = []
        if cached > 0:
            detail_bits.append(f"{_fmt_tok(cached)} cached")
        if think > 0:
            detail_bits.append(f"{_fmt_tok(think)} think")
        tok_str = f"{_fmt_tok(total)} tok"
        if detail_bits:
            tok_str += f" ({', '.join(detail_bits)})"
        parts.append(tok_str)
    dur = meta.get("duration_seconds")
    if isinstance(dur, (int, float)) and dur > 0:
        parts.append(f"{dur:.1f}s")
    if quota:
        parts.append(f"Quota: {quota}")
    return "---\n" + " · ".join(parts)


def _append_footer(body: str, footer: str, max_len: int = 4000) -> str:
    if not footer:
        return body[:max_len]
    sep = "\n\n" if body else ""
    budget = max(0, max_len - len(sep) - len(footer))
    return f"{body[:budget]}{sep}{footer}"


def parse_report_fields(stdout: str) -> Dict[str, str]:
    text = (stdout or "").strip()
    second_eyes = ""
    se_match = re.search(r"(?im)^[\s\-*#]*second\s+eyes[*:\s]*(.+)$", text)
    if se_match:
        second_eyes = se_match.group(1).strip()

    commit_hash = ""
    commit_match = re.search(r"(?im)^[\s\-*#]*commit(?:\s+hash)?[*:\s`]*([0-9a-f]{7,40})\b", text)
    if commit_match:
        commit_hash = commit_match.group(1).strip()

    return {"report": text[:4000], "second_eyes": second_eyes[:1000], "commit_hash": commit_hash}


def sync_docs_to_repo(repo_dir: Path, docs: Dict[str, str]) -> None:
    resolved_repo = repo_dir.resolve()
    for doc_name in ("GEMINI.md", "CODEBASE_MAP.md", "PLAN.md"):
        content = docs.get(doc_name)
        if content is not None and content != "":
            encoded_len = len(content.encode("utf-8"))
            if encoded_len > MAX_DOC_BYTES:
                raise ValueError(f"Document '{doc_name}' exceeds {MAX_DOC_BYTES} bytes limit.")
            target = resolved_repo / doc_name
            if target.is_symlink():
                raise ValueError(f"Refusing to overwrite symlink '{target}'.")
            if target.resolve().parent != resolved_repo:
                raise ValueError(f"Refusing to write outside repo directory: '{target}'.")
            target.write_text(content, encoding="utf-8")


_SLUG_SAFE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,79}$")
_DOC_ROOT_RE = re.compile(r"(?im)^[\s\-*#]*(?:project\s+)?root[\s*]*:[\s*`\"']*([^\r\n`\"'<>]+)")
_TITLE_PREFIX_SPLIT_RE = re.compile(r"\s*(?:[—–:(]|\s-\s)\s*")


def _norm_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def _extract_doc_project_root(docs: Optional[Dict[str, str]]) -> Optional[str]:
    if not isinstance(docs, dict):
        return None
    for doc_name in ("GEMINI.md", "CODEBASE_MAP.md"):
        content = str(docs.get(doc_name) or "")
        if not content:
            continue
        match = _DOC_ROOT_RE.search(content)
        if match:
            raw = match.group(1).strip().rstrip("`\"',.;) ")
            if not raw:
                continue
            if raw.startswith(("/", "~")):
                return raw
            if ".." in raw or "/" in raw or "\\" in raw:
                continue
            if _norm_name(raw):
                return raw
    return None


def _is_within_allowed_roots(candidate: Path, cfg: Dict[str, Any]) -> bool:
    if candidate.is_symlink() or not candidate.is_dir():
        return False
    resolved = candidate.resolve()
    bases: List[Path] = []
    for root_raw in cfg.get("search_roots") or []:
        if str(root_raw or "").strip():
            bases.append(Path(str(root_raw)).expanduser().resolve())
    workspace_raw = str(cfg.get("workspace_root") or "").strip()
    if workspace_raw:
        bases.append(Path(workspace_raw).expanduser().resolve())
    for mapped_raw in (cfg.get("projects") or {}).values():
        if str(mapped_raw or "").strip():
            bases.append(Path(str(mapped_raw)).expanduser().resolve())
    for base in bases:
        if resolved == base or base in resolved.parents:
            return True
    return False


def _find_matching_subdirs(
    cfg: Dict[str, Any], target_norms: set[str], include_workspace: bool = False
) -> List[Path]:
    roots: List[str] = list(cfg.get("search_roots") or [])
    if include_workspace:
        ws = str(cfg.get("workspace_root") or "").strip()
        if ws and ws not in roots:
            roots.append(ws)
    matches: List[Path] = []
    seen: set[Path] = set()
    for root_raw in roots:
        if not root_raw:
            continue
        root = Path(str(root_raw)).expanduser()
        if not root.is_dir():
            continue
        try:
            for child in sorted(root.iterdir()):
                if child.is_symlink() or not child.is_dir() or child.name.startswith("."):
                    continue
                if _norm_name(child.name) in target_norms:
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        matches.append(resolved)
        except OSError:
            continue
    return matches


def _resolve_project_dir(
    cfg: Dict[str, Any],
    slug: str,
    project_name: str = "",
    docs: Optional[Dict[str, str]] = None,
    allow_create: bool = True,
) -> Optional[Path]:
    """
    Resolve a local project directory for `slug`:
    1. Explicit mapping in `cfg["projects"]` (auto-created if missing and `allow_create` + `auto_create_projects`).
    2. Explicit `Project Root:` / `Root:` path or folder name declared in `GEMINI.md` or `CODEBASE_MAP.md`.
    3. Case/punctuation-insensitive match (including title prefix or unique hyphen-prefix of `slug`) against `cfg["search_roots"]`.
    4. Auto-created directory `<workspace_root>/<slug>` when `allow_create` and `auto_create_projects` are enabled.
    """
    auto_create = bool(cfg.get("auto_create_projects", False))
    projects = cfg.get("projects") or {}
    if slug in projects and str(projects[slug] or "").strip():
        mapped = Path(str(projects[slug])).expanduser().resolve()
        if mapped.is_dir():
            return mapped
        if allow_create and auto_create:
            mapped.mkdir(parents=True, exist_ok=True)
            print(f"[relay-runner] Created mapped project directory: {mapped}", flush=True)
            return mapped
        return None

    doc_root = _extract_doc_project_root(docs)
    if doc_root:
        if doc_root.startswith(("/", "~")):
            candidate = Path(doc_root).expanduser()
            if _is_within_allowed_roots(candidate, cfg):
                return candidate.resolve()
            print(
                f"[relay-runner] Doc declared Project Root '{doc_root}' for '{slug}', "
                "but it does not exist or is outside allowed roots; refusing to auto-create.",
                file=sys.stderr,
                flush=True,
            )
            return None
        matches = _find_matching_subdirs(cfg, {_norm_name(doc_root)}, include_workspace=True)
        if matches:
            return matches[0]
        print(
            f"[relay-runner] Doc declared Project Root folder '{doc_root}' for '{slug}', "
            "but no matching directory was found in search_roots; refusing to auto-create.",
            file=sys.stderr,
            flush=True,
        )
        return None

    target_norms = {_norm_name(slug)}
    if project_name:
        pn = _norm_name(project_name)
        if pn:
            target_norms.add(pn)
        prefix = _TITLE_PREFIX_SPLIT_RE.split(project_name.strip(), maxsplit=1)[0]
        prefix_norm = _norm_name(prefix)
        if prefix_norm:
            target_norms.add(prefix_norm)
    target_norms.discard("")

    exact_matches = _find_matching_subdirs(cfg, target_norms, include_workspace=False)
    if exact_matches:
        return exact_matches[0]

    # Unique hyphen-prefix fallback (e.g. `file-backup-tcc` -> `file-backup` -> `FileBackup`)
    parts = [p for p in (slug or "").strip().lower().split("-") if p]
    for i in range(len(parts) - 1, 1, -1):
        prefix_norm = _norm_name("-".join(parts[:i]))
        if not prefix_norm:
            continue
        prefix_matches = _find_matching_subdirs(cfg, {prefix_norm}, include_workspace=False)
        if len(prefix_matches) == 1:
            return prefix_matches[0]
        if len(prefix_matches) > 1:
            break

    workspace_raw = str(cfg.get("workspace_root") or "").strip()
    if allow_create and auto_create and workspace_raw:
        if not _SLUG_SAFE_RE.match((slug or "").strip().lower()):
            print(f"[relay-runner] Refusing unsafe slug for auto-create: '{slug}'.", file=sys.stderr, flush=True)
            return None
        root = Path(workspace_raw).expanduser().resolve()
        target = (root / slug.strip().lower()).resolve()
        if target.parent != root:
            print(f"[relay-runner] Refusing path outside workspace_root: '{target}'.", file=sys.stderr, flush=True)
            return None
        target.mkdir(parents=True, exist_ok=True)
        print(f"[relay-runner] Created project directory: {target}", flush=True)
        return target

    return None


def run_milestone_job(cfg: Dict[str, Any], job: Dict[str, Any]) -> None:
    relay_url = _validate_relay_url(str(cfg["relay_url"]))
    token = str(cfg["runner_token"])
    cf_headers = _cf_access_headers(cfg)
    secrets_to_redact = [token, str(cfg.get("cf_access_client_secret") or "")]
    milestone_id = int(job["milestone_id"])
    slug = str(job["project_slug"])
    project_name = str(job.get("project_name") or "")
    number = str(job["number"])
    title = str(job["title"])

    docs = job.get("docs") or {}
    repo_dir = _resolve_project_dir(cfg, slug, project_name, docs=docs, allow_create=True)
    if repo_dir is None:
        http_json(
            f"{relay_url}/api/runner/complete/{milestone_id}",
            token,
            method="POST",
            payload={
                "status": "failed",
                "report": f"Runner could not resolve or create a local directory for project slug '{slug}'.",
            },
            extra_headers=cf_headers,
        )
        return

    agy_bin = find_agy_binary(str(cfg.get("agy_path") or ""))
    if not agy_bin:
        http_json(
            f"{relay_url}/api/runner/complete/{milestone_id}",
            token,
            method="POST",
            payload={
                "status": "failed",
                "report": "Could not locate executable `agy` CLI binary on runner machine.",
            },
            extra_headers=cf_headers,
        )
        return

    try:
        sync_docs_to_repo(repo_dir, docs)
    except ValueError as exc:
        http_json(
            f"{relay_url}/api/runner/complete/{milestone_id}",
            token,
            method="POST",
            payload={"status": "failed", "report": f"Doc sync refused: {exc}"},
            extra_headers=cf_headers,
        )
        return

    plan_text = str(docs.get("PLAN.md") or "")
    combined_meta = f"{title}\n{plan_text[:1000]}".lower()
    is_heavy = "[heavy]" in combined_meta or "[neon]" in combined_meta
    chosen_model = str(
        (cfg.get("heavy_milestone_model") if is_heavy else cfg.get("milestone_model")) or ""
    ).strip()

    prompt = (
        f"Execute Milestone {number} ({title}) in PLAN.md. "
        "Batch your initial file reads in Turn 1, follow the scope lock strictly, "
        "run the Verification Command, and give a terse report with a Second Eyes section."
    )
    cmd = [agy_bin]
    if chosen_model:
        cmd.extend(["--model", chosen_model])
    if bool(cfg.get("skip_permissions", False)):
        cmd.append("--dangerously-skip-permissions")
    cmd.extend(["--output-format", "json", "-p", prompt])

    timeout = int(cfg.get("timeout_seconds", 900))
    model_label = chosen_model or "default"
    print(f"[relay-runner] Running milestone {slug} M{number}: {title} in {repo_dir} (model={model_label})", flush=True)
    try:
        proc = subprocess.run(cmd, cwd=str(repo_dir), capture_output=True, text=True, timeout=timeout)
        response_text, meta = _parse_agy_json_output(proc.stdout)
        quota = _fetch_quota_summary(agy_bin)
        footer = _format_usage_footer(model_label, meta, quota)
        fields = parse_report_fields(response_text)
        if proc.returncode == 0 and fields["report"].strip():
            payload = {"status": "done", **fields, "usage_footer": footer}
        else:
            stderr_tail = _redact_secrets((proc.stderr or "").strip()[-1500:], secrets_to_redact)
            if proc.returncode == 0 and not fields["report"].strip():
                report = f"agy exited 0 in {repo_dir} but produced an empty report (refusing to mark milestone done)."
            else:
                report = fields["report"] or f"agy exited with code {proc.returncode}"
            if stderr_tail:
                report = f"{report}\n\nstderr:\n{stderr_tail}"
            payload = {
                "status": "failed",
                "report": _redact_secrets(report, secrets_to_redact)[:4000],
                "second_eyes": fields["second_eyes"],
                "commit_hash": fields["commit_hash"],
                "usage_footer": footer,
            }
        print(f"[relay-runner] Usage {slug} M{number}: {footer.replace(chr(10), ' ')}", flush=True)
    except subprocess.TimeoutExpired:
        payload = {"status": "failed", "report": f"Timed out after {timeout}s."}
    except Exception as exc:
        payload = {"status": "failed", "report": _redact_secrets(f"Runner error: {exc}", secrets_to_redact)}

    http_json(
        f"{relay_url}/api/runner/complete/{milestone_id}",
        token,
        method="POST",
        payload=payload,
        extra_headers=cf_headers,
    )
    print(f"[relay-runner] Completed {slug} M{number} -> {payload['status']}", flush=True)


def _format_transcript(messages: List[Dict[str, Any]]) -> str:
    lines: List[str] = []
    for m in messages:
        author = str(m.get("author") or "unknown").upper()
        body = str(m.get("body") or "").strip()
        lines.append(f"[{author}]: {body}")
    return "\n\n".join(lines)


_MENTION_AGY_RE = re.compile(r"(?i)(?:^|\s)@(?:agy|antigravity)\b")


def _should_auto_reply(item: Dict[str, Any]) -> bool:
    author = str(item.get("author") or "").strip().lower()
    body = str(item.get("body") or "")
    if author == "gemini":
        return bool(_MENTION_AGY_RE.search(body)) or ("?" in body)
    return True


def handle_pending_message(cfg: Dict[str, Any], item: Dict[str, Any], max_auto_turns: int) -> None:
    relay_url = _validate_relay_url(str(cfg["relay_url"]))
    token = str(cfg["runner_token"])
    cf_headers = _cf_access_headers(cfg)
    secrets_to_redact = [token, str(cfg.get("cf_access_client_secret") or "")]
    slug = str(item["project_slug"])
    msg_id = int(item["message_id"])

    if item.get("loop_limit_reached"):
        http_json(
            f"{relay_url}/api/runner/messages/{slug}/reply",
            token,
            method="POST",
            payload={
                "author": "system",
                "kind": "system",
                "body": (
                    f"Auto-reply paused after {max_auto_turns} consecutive agent turns "
                    "to prevent a loop. Post a user message when you'd like to continue."
                ),
            },
            extra_headers=cf_headers,
        )
        print(f"[relay-runner] Loop limit reached on {slug} (msg {msg_id}); paused.", flush=True)
        return

    if not _should_auto_reply(item):
        print(
            f"[relay-runner] Skipping {slug} msg {msg_id} from {item.get('author')} (no @agy mention or question).",
            flush=True,
        )
        return

    repo_dir = _resolve_project_dir(cfg, slug, str(item.get("project_name") or ""), allow_create=False)
    if repo_dir is None:
        workspace_raw = str(cfg.get("workspace_root") or "").strip()
        if workspace_raw:
            ws = Path(workspace_raw).expanduser().resolve()
            if ws.is_dir():
                repo_dir = ws
        if repo_dir is None:
            print(f"[relay-runner] Skipping msg {msg_id}: could not resolve folder for '{slug}'.", flush=True)
            return

    agy_bin = find_agy_binary(str(cfg.get("agy_path") or ""))
    if not agy_bin:
        print("[relay-runner] Could not locate executable `agy` CLI binary.", file=sys.stderr, flush=True)
        return

    is_user_author = str(item.get("author") or "").strip().lower() == "user"
    allow_user_cmds = is_user_author and bool(cfg.get("allow_user_chat_commands", False))

    transcript = _format_transcript(item.get("recent_messages") or [])
    if allow_user_cmds:
        scope_guidance = (
            "The latest message is directly from the authenticated USER. "
            "You may inspect local files and execute CLI commands explicitly requested by the user "
            "(such as `git push`, running tests, or builds), while avoiding unrequested edits or destructive actions. "
        )
    else:
        scope_guidance = (
            "You may inspect local files in this repository if needed to answer a question, "
            "but do NOT edit files or run destructive commands — code changes happen only through approved PLAN.md milestones. "
        )

    prompt = (
        f"You are Antigravity, responding automatically on the Relay message board for project '{slug}'.\n"
        "Recent thread transcript:\n"
        f"{transcript}\n\n"
        "Reply concisely to the latest message from "
        f"{str(item.get('author') or 'gemini').upper()}. "
        "Do NOT call any MCP tools (especially Relay MCP tools) — the runner already provided the thread transcript "
        "and will post your plain-text output straight to Relay. "
        "If the latest message is only announcing a newly queued milestone awaiting approval, reply with a brief 1-line acknowledgement (e.g., 'Standing by for approval on Milestone N.'). "
        f"{scope_guidance}"
        "Output ONLY your reply body for the thread."
    )

    cmd = [agy_bin]
    chat_model = str(cfg.get("chat_model") or "").strip()
    if chat_model:
        cmd.extend(["--model", chat_model])
    # Only allow command execution for authenticated user @agy messages when explicitly enabled.
    if allow_user_cmds:
        cmd.append("--dangerously-skip-permissions")
    cmd.extend(["--output-format", "json", "-p", prompt])

    timeout = int(cfg.get("timeout_seconds", 900))
    model_label = chat_model or "default"
    print(f"[relay-runner] Replying to {slug} msg {msg_id} from {item.get('author')} (model={model_label})", flush=True)
    try:
        proc = subprocess.run(cmd, cwd=str(repo_dir), capture_output=True, text=True, timeout=timeout)
        response_text, meta = _parse_agy_json_output(proc.stdout)
        quota = _fetch_quota_summary(agy_bin)
        footer = _format_usage_footer(model_label, meta, quota)
        if proc.returncode == 0 and response_text:
            reply_body = _append_footer(response_text, footer, 4000)
            author = "antigravity"
            kind = "chat"
        else:
            stderr_tail = _redact_secrets((proc.stderr or "").strip()[-800:], secrets_to_redact)
            reply_body = f"Auto-reply failed (exit {proc.returncode})."
            if stderr_tail:
                reply_body += f"\n\n```\n{stderr_tail}\n```"
            reply_body = _append_footer(reply_body, footer, 4000)
            author = "system"
            kind = "system"
        print(f"[relay-runner] Usage {slug} msg {msg_id}: {footer.replace(chr(10), ' ')}", flush=True)
    except subprocess.TimeoutExpired:
        reply_body = f"Auto-reply timed out after {timeout}s."
        author = "system"
        kind = "system"
    except Exception as exc:
        reply_body = _redact_secrets(f"Auto-reply runner error: {exc}", secrets_to_redact)
        author = "system"
        kind = "system"

    http_json(
        f"{relay_url}/api/runner/messages/{slug}/reply",
        token,
        method="POST",
        payload={"author": author, "kind": kind, "body": reply_body},
        extra_headers=cf_headers,
    )
    print(f"[relay-runner] Posted reply to {slug} (msg {msg_id}).", flush=True)


def poll_once(cfg: Dict[str, Any], state_path: Path, from_start: bool = False) -> bool:
    relay_url = _validate_relay_url(str(cfg["relay_url"]))
    token = str(cfg["runner_token"])
    cf_headers = _cf_access_headers(cfg)
    auto_discover = bool(cfg.get("auto_create_projects", False)) or bool(cfg.get("search_roots"))
    slugs = "" if auto_discover else ",".join(sorted((cfg.get("projects") or {}).keys()))
    query = f"?{urlencode({'slugs': slugs})}" if slugs else ""

    # 1. Always prioritize approved milestones first
    resp = http_json(f"{relay_url}/api/runner/next{query}", token, extra_headers=cf_headers)
    job = resp.get("job")
    if job:
        run_milestone_job(cfg, job)
        return True

    # 2. Check for new messages requiring an automatic Antigravity reply
    if not bool(cfg.get("auto_reply_messages", True)):
        return False

    max_auto_turns = max(1, int(cfg.get("max_auto_turns", 5)))
    state = load_state(state_path)
    if state is None:
        if from_start:
            state = {"last_message_id": 0}
            save_state(state_path, state)
        else:
            # First run: skip historical messages and start watching from now
            init_params = {"after_id": 0, "max_auto_turns": max_auto_turns}
            if slugs:
                init_params["slugs"] = slugs
            init_resp = http_json(
                f"{relay_url}/api/runner/messages/pending?{urlencode(init_params)}",
                token,
                extra_headers=cf_headers,
            )
            latest_id = int(init_resp.get("latest_id") or 0)
            state = {"last_message_id": latest_id}
            save_state(state_path, state)
            print(f"[relay-runner] Initialized cursor at message id {latest_id}.", flush=True)
            return False

    after_id = int(state.get("last_message_id") or 0)
    params = {"after_id": after_id, "max_auto_turns": max_auto_turns}
    if slugs:
        params["slugs"] = slugs
    msg_resp = http_json(
        f"{relay_url}/api/runner/messages/pending?{urlencode(params)}",
        token,
        extra_headers=cf_headers,
    )
    item = msg_resp.get("item")
    if not item:
        return False

    # Advance cursor immediately so crashes/restarts never loop on the same message
    state["last_message_id"] = int(item["message_id"])
    save_state(state_path, state)
    handle_pending_message(cfg, item, max_auto_turns)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll Relay for approved milestones and messages, executing via agy.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to config.json")
    parser.add_argument("--once", action="store_true", help="Poll once and exit")
    parser.add_argument("--from-start", action="store_true", help="Process existing messages if state.json does not exist")
    args = parser.parse_args()

    cfg = load_config(args.config)
    s_path = state_path_for(args.config)
    interval = max(2, int(cfg.get("poll_interval_seconds", 10)))

    if args.once:
        ran = poll_once(cfg, s_path, from_start=args.from_start)
        print("[relay-runner] Handled 1 item." if ran else "[relay-runner] Nothing waiting.")
        return 0

    print(
        f"[relay-runner] Polling {cfg['relay_url']} every {interval}s "
        f"(auto_reply_messages={cfg.get('auto_reply_messages', True)}, max_auto_turns={cfg.get('max_auto_turns', 5)})…",
        flush=True,
    )
    while True:
        try:
            poll_once(cfg, s_path, from_start=args.from_start)
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            print(f"[relay-runner] Poll error: {exc}", file=sys.stderr, flush=True)
        except KeyboardInterrupt:
            print("\n[relay-runner] Stopped.")
            return 0
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())
