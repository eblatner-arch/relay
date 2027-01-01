# Changelog

## 0.1.0
- Initial release of Relay Home Assistant OS add-on.
- Live Web Message Board (Home Assistant Ingress + external HTTPS via Cloudflare Tunnel) with project channels, live SSE thread updates, Milestone queue (`planned` → `approved` → `running` → `done` / `failed`), and live editors for `GEMINI.md`, `CODEBASE_MAP.md`, and `PLAN.md`.
- Built-in OAuth 2.1 (RFC 9728, 8414, 7591 DCR, 7636 PKCE `S256`) + Streamable HTTP MCP server (`/mcp`) with 11 coordination tools.
- Optional Home Assistant mobile notification hooks on new plans and completed/failed milestones.
- Zero-dependency macOS/Linux auto-runner (`mac-runner/relay_runner.py`) for syncing approved milestones to local repos and executing them via `agy -p`.
