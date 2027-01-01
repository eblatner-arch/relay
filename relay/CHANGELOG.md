# Changelog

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
