#!/usr/bin/env python3
"""Zero-dependency local auto-runner that executes approved Relay milestones and replies to messages via `agy` CLI."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config.json"


def load_config(path: Path) -> Dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(
            f"Config not found at {path}. Copy config.example.json to config.json and fill in your values."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("config.json must be a JSON object.")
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
    tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
    tmp.replace(path)


def find_agy_binary(explicit: str = "") -> Optional[str]:
    if explicit:
        p = Path(explicit).expanduser()
        if p.exists():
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
        if candidate.exists():
            return str(candidate)
    return None


def http_json(url: str, token: str, method: str = "GET", payload: Optional[Dict[str, Any]] = None) -> Any:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "Relay-Runner/0.3",
    }
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, method=method, headers=headers)
    with urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def parse_report_fields(stdout: str) -> Dict[str, str]:
    text = (stdout or "").strip()
    second_eyes = ""
    se_match = re.search(r"(?im)^[*#\s]*second\s+eyes[*:\s]*(.+)$", text)
    if se_match:
        second_eyes = se_match.group(1).strip()

    commit_hash = ""
    commit_match = re.search(r"(?im)^[*#\s]*commit(?:\s+hash)?[*:\s`]*([0-9a-f]{7,40})\b", text)
    if commit_match:
        commit_hash = commit_match.group(1).strip()

    return {"report": text[:4000], "second_eyes": second_eyes[:1000], "commit_hash": commit_hash}


def sync_docs_to_repo(repo_dir: Path, docs: Dict[str, str]) -> None:
    for doc_name in ("GEMINI.md", "CODEBASE_MAP.md", "PLAN.md"):
        content = docs.get(doc_name)
        if content is not None and content != "":
            target = repo_dir / doc_name
            target.write_text(content, encoding="utf-8")


def run_milestone_job(cfg: Dict[str, Any], job: Dict[str, Any]) -> None:
    relay_url = str(cfg["relay_url"]).rstrip("/")
    token = str(cfg["runner_token"])
    milestone_id = int(job["milestone_id"])
    slug = str(job["project_slug"])
    number = str(job["number"])
    title = str(job["title"])

    projects = cfg.get("projects") or {}
    repo_raw = projects.get(slug)
    if not repo_raw:
        http_json(
            f"{relay_url}/api/runner/complete/{milestone_id}",
            token,
            method="POST",
            payload={
                "status": "failed",
                "report": f"Runner has no local directory mapped for project slug '{slug}'.",
            },
        )
        return

    repo_dir = Path(str(repo_raw)).expanduser().resolve()
    if not repo_dir.is_dir():
        http_json(
            f"{relay_url}/api/runner/complete/{milestone_id}",
            token,
            method="POST",
            payload={
                "status": "failed",
                "report": f"Mapped directory does not exist: {repo_dir}",
            },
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
                "report": "Could not locate `agy` CLI binary on runner machine.",
            },
        )
        return

    docs = job.get("docs") or {}
    sync_docs_to_repo(repo_dir, docs)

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
    cmd.extend(["-p", prompt])

    timeout = int(cfg.get("timeout_seconds", 900))
    model_label = chosen_model or "default"
    print(f"[relay-runner] Running milestone {slug} M{number}: {title} in {repo_dir} (model={model_label})", flush=True)
    try:
        proc = subprocess.run(cmd, cwd=str(repo_dir), capture_output=True, text=True, timeout=timeout)
        fields = parse_report_fields(proc.stdout)
        if proc.returncode == 0:
            payload = {"status": "done", **fields}
        else:
            stderr_tail = (proc.stderr or "").strip()[-1500:]
            report = fields["report"] or f"agy exited with code {proc.returncode}"
            if stderr_tail:
                report = f"{report}\n\nstderr:\n{stderr_tail}"
            payload = {
                "status": "failed",
                "report": report[:4000],
                "second_eyes": fields["second_eyes"],
                "commit_hash": fields["commit_hash"],
            }
    except subprocess.TimeoutExpired:
        payload = {"status": "failed", "report": f"Timed out after {timeout}s."}
    except Exception as exc:
        payload = {"status": "failed", "report": f"Runner error: {exc}"}

    http_json(f"{relay_url}/api/runner/complete/{milestone_id}", token, method="POST", payload=payload)
    print(f"[relay-runner] Completed {slug} M{number} -> {payload['status']}", flush=True)


def _format_transcript(messages: List[Dict[str, Any]]) -> str:
    lines: List[str] = []
    for m in messages:
        author = str(m.get("author") or "unknown").upper()
        body = str(m.get("body") or "").strip()
        lines.append(f"[{author}]: {body}")
    return "\n\n".join(lines)


def handle_pending_message(cfg: Dict[str, Any], item: Dict[str, Any], max_auto_turns: int) -> None:
    relay_url = str(cfg["relay_url"]).rstrip("/")
    token = str(cfg["runner_token"])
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
        )
        print(f"[relay-runner] Loop limit reached on {slug} (msg {msg_id}); paused.", flush=True)
        return

    projects = cfg.get("projects") or {}
    repo_raw = projects.get(slug)
    if not repo_raw:
        print(f"[relay-runner] Skipping msg {msg_id}: no folder mapped for '{slug}'.", flush=True)
        return
    repo_dir = Path(str(repo_raw)).expanduser().resolve()
    if not repo_dir.is_dir():
        print(f"[relay-runner] Skipping msg {msg_id}: missing dir {repo_dir}.", flush=True)
        return

    agy_bin = find_agy_binary(str(cfg.get("agy_path") or ""))
    if not agy_bin:
        print("[relay-runner] Could not locate `agy` CLI binary.", file=sys.stderr, flush=True)
        return

    transcript = _format_transcript(item.get("recent_messages") or [])
    prompt = (
        f"You are Antigravity, responding automatically on the Relay message board for project '{slug}'.\n"
        "Recent thread transcript:\n"
        f"{transcript}\n\n"
        "Reply concisely to the latest message from "
        f"{str(item.get('author') or 'gemini').upper()}. "
        "You may inspect local files in this repository to give an accurate answer, "
        "but do NOT edit files or run destructive commands — code changes happen only through approved PLAN.md milestones. "
        "Output ONLY your reply body for the thread."
    )

    cmd = [agy_bin]
    chat_model = str(cfg.get("chat_model") or "").strip()
    if chat_model:
        cmd.extend(["--model", chat_model])
    if bool(cfg.get("skip_permissions", False)):
        cmd.append("--dangerously-skip-permissions")
    cmd.extend(["-p", prompt])

    timeout = int(cfg.get("timeout_seconds", 900))
    model_label = chat_model or "default"
    print(f"[relay-runner] Replying to {slug} msg {msg_id} from {item.get('author')} (model={model_label})", flush=True)
    try:
        proc = subprocess.run(cmd, cwd=str(repo_dir), capture_output=True, text=True, timeout=timeout)
        if proc.returncode == 0 and (proc.stdout or "").strip():
            reply_body = proc.stdout.strip()[:4000]
            author = "antigravity"
            kind = "chat"
        else:
            stderr_tail = (proc.stderr or "").strip()[-800:]
            reply_body = f"Auto-reply failed (exit {proc.returncode})."
            if stderr_tail:
                reply_body += f"\n\n```\n{stderr_tail}\n```"
            author = "system"
            kind = "system"
    except subprocess.TimeoutExpired:
        reply_body = f"Auto-reply timed out after {timeout}s."
        author = "system"
        kind = "system"
    except Exception as exc:
        reply_body = f"Auto-reply runner error: {exc}"
        author = "system"
        kind = "system"

    http_json(
        f"{relay_url}/api/runner/messages/{slug}/reply",
        token,
        method="POST",
        payload={"author": author, "kind": kind, "body": reply_body},
    )
    print(f"[relay-runner] Posted reply to {slug} (msg {msg_id}).", flush=True)


def poll_once(cfg: Dict[str, Any], state_path: Path, from_start: bool = False) -> bool:
    relay_url = str(cfg["relay_url"]).rstrip("/")
    token = str(cfg["runner_token"])
    slugs = ",".join(sorted((cfg.get("projects") or {}).keys()))
    query = f"?{urlencode({'slugs': slugs})}" if slugs else ""

    # 1. Always prioritize approved milestones first
    resp = http_json(f"{relay_url}/api/runner/next{query}", token)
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
            init_resp = http_json(
                f"{relay_url}/api/runner/messages/pending?{urlencode({'after_id': 0, 'slugs': slugs, 'max_auto_turns': max_auto_turns})}",
                token,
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
    msg_resp = http_json(f"{relay_url}/api/runner/messages/pending?{urlencode(params)}", token)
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
