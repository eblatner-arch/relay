"""Optional Home Assistant Supervisor notification helper."""

from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict
from urllib.error import URLError
from urllib.request import Request, urlopen

logger = logging.getLogger(__name__)
OPTIONS_PATH = Path("/data/options.json")
_SERVICE_RE = re.compile(r"^[a-z0-9_]+$")


def _load_addon_options() -> Dict[str, Any]:
    if not OPTIONS_PATH.exists():
        return {}
    try:
        data = json.loads(OPTIONS_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def send_ha_notification(event: str, title: str, message: str) -> bool:
    """
    Send a Home Assistant notification via Supervisor API when configured.
    `event` is `"plan"` or `"milestone_done"`.
    Cleanly no-ops outside HAOS or when unconfigured.
    """
    token = os.environ.get("SUPERVISOR_TOKEN", "").strip()
    if not token:
        return False

    opts = _load_addon_options()
    service = str(opts.get("notify_service") or "").strip()
    if not service:
        return False

    if service.startswith("notify."):
        service = service.split(".", 1)[1]

    if not _SERVICE_RE.fullmatch(service):
        logger.warning("Ignoring invalid notify_service value: %r", service)
        return False

    if event == "plan" and not bool(opts.get("notify_on_plan", True)):
        return False
    if event == "milestone_done" and not bool(opts.get("notify_on_milestone_done", True)):
        return False

    url = f"http://supervisor/core/api/services/notify/{service}"
    payload = json.dumps({"title": title, "message": message[:500]}).encode("utf-8")
    req = Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urlopen(req, timeout=5) as resp:
            return 200 <= resp.status < 300
    except (URLError, TimeoutError, OSError):
        return False
