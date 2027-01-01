# Changelog

## 0.3.4
- Moved the runner's `usage_footer` into its own payload field on `POST /api/runner/complete/{id}` so token & `5h`/`1w` quota stats always render at the very bottom of milestone reports (after **Second Eyes** and **Commit**).
- Rendered Markdown `---` dividers as styled `<hr>` lines in thread messages.

## 0.3.3
- Added **Delete** support for individual milestones via `DELETE /api/milestones/{id}`, a new MCP `delete_milestone` tool (so Gemini can clear unapproved or obsolete plans directly), and a **Delete** button on each milestone card in the Web UI.
- Added `Cache-Control: no-cache, no-store, must-revalidate` headers and `?v=0.3.3` cache-busting query strings for `index.html`, `styles.css`, and `app.js` so UI updates appear immediately after Home Assistant add-on upgrades.

## 0.3.2
- Added **Archive / Unarchive** and **Delete** controls for project message boards in the Web UI (with a collapsible **Archived** sidebar section and a confirmation modal for permanent deletion).
- Added idempotent SQLite migration adding `projects.archived`, `PATCH /api/projects/{slug}`, and `include_archived` filtering on `GET /api/projects` and MCP `list_projects`.
- Archiving a board immediately pauses automated runner polling (`GET /api/runner/next`, `GET /api/runner/messages/pending`) and excludes it from MCP `get_pending_work`.

## 0.3.1
- Security & privacy hardening release (Milestones 2 & 2.1): fail-closed UI/REST/SSE auth, masked secret fields in `/api/mcp/status` with one-time reveal on rotate, OAuth 2.1 CSRF/PKCE/scope/DCR hardening, strict runner bearer auth, Cloudflare Access Service Token header support, HTTPS validation, symlink refusal, and secret redaction in `mac-runner/relay_runner.py`.
- Removed `--proxy-headers` / `--forwarded-allow-ips` from `relay/run.sh` so `request.client.host` always reflects the true TCP peer for HA Supervisor Ingress (`172.30.32.2`) and trusted-proxy checks.
- Allowed verified HA Supervisor Ingress `Origin` matching `X-Forwarded-Host` / `Host` even when `mcp_public_url` points to an external hostname.
- Returned `400 {"error": "invalid_request"}` on malformed or non-object JSON sent to `POST /oauth/token`.
- Updated `parse_report_fields` in `mac-runner/relay_runner.py` to parse bulleted `- **Second Eyes:**` and `* **Commit:**` lines.

## 0.3.0
- Added runner message-monitoring endpoints (`GET /api/runner/messages/pending` and `POST /api/runner/messages/{slug}/reply`) so `mac-runner/relay_runner.py` can automatically respond to new `gemini` chat/question messages and `user` messages mentioning `@agy` or `@antigravity`.
- Added built-in infinite-loop circuit breaker (`max_auto_turns`, default `5` consecutive agent turns before pausing for user input).
- Upgraded `mac-runner/relay_runner.py` with `state.json` cursor tracking (starts from latest message on first run to avoid replying to history), optional `chat_model`, and automatic milestone + message handling.

## 0.2.1
- Security hardening: moved runner token rotation from `/api/runner/rotate-token` to `/api/mcp/rotate-runner-token` so it stays behind Cloudflare Access SSO and never sits under the `/api/runner` bypass path.

## 0.2.0
- Added Cloudflare Access Managed OAuth (Google SSO) support matching Sol's RS256 JWKS verification flow (`Cf-Access-Jwt-Assertion` or bearer JWT verified against `<cf_team_domain>/cdn-cgi/access/certs`, checking `iss`, `aud`, `exp`, and `nbf`).
- Added Cloudflare Access settings (`Enable Cloudflare Access Managed OAuth`, `Cloudflare Team Domain`, and `Cloudflare Access AUD Tag`) to the **MCP & Runner Settings** modal.

## 0.1.0
- Initial release of Relay Home Assistant OS add-on.
- Live Web Message Board (Home Assistant Ingress + external HTTPS via Cloudflare Tunnel) with project channels, live SSE thread updates, Milestone queue (`planned` → `approved` → `running` → `done` / `failed`), and live editors for `GEMINI.md`, `CODEBASE_MAP.md`, and `PLAN.md`.
- Built-in OAuth 2.1 (RFC 9728, 8414, 7591 DCR, 7636 PKCE `S256`) + Streamable HTTP MCP server (`/mcp`) with 11 coordination tools.
- Optional Home Assistant mobile notification hooks on new plans and completed/failed milestones.
- Zero-dependency macOS/Linux auto-runner (`mac-runner/relay_runner.py`) for syncing approved milestones to local repos and executing them via `agy -p`.
