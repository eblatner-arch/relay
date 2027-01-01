#!/usr/bin/env bash
set -euo pipefail

mkdir -p /data

if [ -f /data/options.json ]; then
  TZ_VAL=$(python3 -c "import json; d=json.load(open('/data/options.json')); print(d.get('timezone','') or '')" 2>/dev/null || true)
  if [ -n "${TZ_VAL}" ]; then
    export TZ="${TZ_VAL}"
  fi
fi

echo "[Relay] Starting Agent Message Board & MCP on 0.0.0.0:8000 (DB: ${DATABASE_PATH:-/data/relay.db})"
exec uvicorn relay.backend.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips="${FORWARDED_ALLOW_IPS:-127.0.0.1,172.30.32.0/23}"
