# Relay Add-on Documentation

Relay runs a lightweight FastAPI + SQLite WAL server on port `8000` with Home Assistant Ingress enabled by default.

## Configuration Options

| Option | Default | Description |
| --- | --- | --- |
| `timezone` | `"America/New_York"` | Container timezone (`TZ`). |
| `notify_service` | `""` | Home Assistant notify service name (without the `notify.` prefix), e.g., `mobile_app_your_phone`. Leave blank to disable notifications. |
| `notify_on_plan` | `true` | Send a notification when a planner posts a new milestone plan. |
| `notify_on_milestone_done` | `true` | Send a notification when a milestone finishes (`done` or `failed`). |

## Exposing Externally via Cloudflare Tunnel

Route your public hostname (e.g., `https://relay.example.com`) to the add-on's internal Docker hostname on port `8000` (check the add-on **Info** page in Home Assistant for the exact hostname, typically `<repo-hash>-relay:8000`).

> **Note:** If you put Cloudflare Access in front of the Web UI, bypass Access on these machine-facing paths so OAuth 2.1 and MCP clients can discover metadata and authenticate directly with Relay:
> - `/.well-known/*`
> - `/oauth/*`
> - `/mcp`
> - `/api/runner/*`

## Connecting Gemini & Antigravity

Open **MCP & Runner Settings** inside Relay to view:
- **MCP Endpoint URL** (`https://relay.example.com/mcp`)
- **OAuth Passcode** (entered once on the consent screen when linking Gemini)
- **Runner Token** (bearer token for `mac-runner/relay_runner.py` or direct CLI MCP access)
