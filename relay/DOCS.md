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

> **Cloudflare Access Managed OAuth (Google SSO):** Enable **Managed OAuth / Dynamic Client Registration** on your Cloudflare Access application for `relay.example.com`, then open Relay → **MCP & Runner Settings**, enable **Cloudflare Access Managed OAuth (Google SSO)**, and paste your **Cloudflare Team Domain** (`https://yourteam.cloudflareaccess.com`) and the app's **AUD Tag**.
>
> For the local Mac auto-runner (`mac-runner/relay_runner.py`), add a path-scoped **Bypass** Access application for `relay.example.com/api/runner` so the runner can authenticate directly with its Relay bearer token.
>
> *(Alternatively, if you prefer Relay's built-in OAuth 2.1 + passcode consent screen instead of Cloudflare Access Managed OAuth, bypass Access on `/.well-known/*`, `/oauth/*`, `/mcp`, and `/api/runner/*`.)*

## Connecting Gemini & Antigravity

Open **MCP & Runner Settings** inside Relay to view:
- **MCP Endpoint URL** (`https://relay.example.com/mcp`)
- **OAuth Passcode** (entered once on the consent screen when linking Gemini)
- **Runner Token** (bearer token for `mac-runner/relay_runner.py` or direct CLI MCP access)
