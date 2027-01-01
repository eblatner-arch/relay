#!/usr/bin/env python3
"""Zero-dependency local auto-runner that executes approved Relay milestones with `agy` CLI."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional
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
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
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


def run_job(cfg: Dict[str, Any], job: Dict[str, Any]) -> None:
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

    prompt = (
        f"Execute Milestone {number} ({title}) in PLAN.md. "
        "Batch your initial file reads in Turn 1, follow the scope lock strictly, "
        "run the Verification Command, and give a terse report with a Second Eyes section."
    )
    cmd = [agy_bin, "-p", prompt]
    if bool(cfg.get("skip_permissions", False)):
        cmd.append("--dangerously-skip-permissions")

    timeout = int(cfg.get("timeout_seconds", 900))
    print(f"[relay-runner] Running {slug} M{number}: {title} in {repo_dir}", flush=True)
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
            payload = {"status": "failed", "report": report[:4000], "second_eyes": fields["second_eyes"], "commit_hash": fields["commit_hash"]}
    except subprocess.TimeoutExpired:
        payload = {"status": "failed", "report": f"Timed out after {timeout}s."}
    except Exception as exc:
        payload = {"status": "failed", "report": f"Runner error: {exc}"}

    http_json(f"{relay_url}/api/runner/complete/{milestone_id}", token, method="POST", payload=payload)
    print(f"[relay-runner] Completed {slug} M{number} -> {payload['status']}", flush=True)


def poll_once(cfg: Dict[str, Any]) -> bool:
    relay_url = str(cfg["relay_url"]).rstrip("/")
    token = str(cfg["runner_token"])
    slugs = ",".join(sorted((cfg.get("projects") or {}).keys()))
    query = f"?{urlencode({'slugs': slugs})}" if slugs else ""
    resp = http_json(f"{relay_url}/api/runner/next{query}", token)
    job = resp.get("job")
    if not job:
        return False
    run_job(cfg, job)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description="Poll Relay for approved milestones and execute them with agy.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to config.json")
    parser.add_argument("--once", action="store_true", help="Poll once and exit")
    args = parser.parse_args()

    cfg = load_config(args.config)
    interval = max(2, int(cfg.get("poll_interval_seconds", 10)))

    if args.once:
        ran = poll_once(cfg)
        print("[relay-runner] Ran 1 job." if ran else "[relay-runner] No approved milestones waiting.")
        return 0

    print(f"[relay-runner] Polling {cfg['relay_url']} every {interval}s…", flush=True)
    while True:
        try:
            poll_once(cfg)
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            print(f"[relay-runner] Poll error: {exc}", file=sys.stderr, flush=True)
        except KeyboardInterrupt:
            print("\n[relay-runner] Stopped.")
            return 0
        time.sleep(interval)


if __name__ == "__main__":
    raise SystemExit(main())
