# 13 API and MCP

## REST API
The operator API is on the operator listener (default `http://127.0.0.1:8080`). It takes `Authorization: Bearer <token>` (an API token) or, for the dashboard, a session cookie. Bodies and answers are JSON. Lists use cursors (`limit`, `cursor`). A real change above risk `read` needs `"ack_risk": true`, otherwise the answer is `409 ack_required`.

```sh
curl -s -H "Authorization: Bearer $(cat data/bootstrap-token)" http://127.0.0.1:8080/v1/hosts
```

| Area | Endpoints |
|---|---|
| Hosts | `GET /v1/hosts`, `GET\|PATCH\|DELETE /v1/hosts/{id}`, `POST /v1/hosts/{id}/approve`, `POST /v1/hosts/{id}/revoke`, `GET /v1/hosts/{id}/usage`, `GET /v1/hosts/{id}/agent-log` |
| Enrollment | `POST /v1/install-links`, `POST\|GET /v1/enroll-tokens`, `DELETE /v1/enroll-tokens/{id}`, `GET /v1/enroll-info` |
| Recipes | `PUT /v1/recipes`, `GET /v1/recipes`, `GET\|DELETE /v1/recipes/{name}`, `POST /v1/recipes/{name}/versions/{v}/promote` |
| Jobs | `POST /v1/jobs`, `POST /v1/jobs/plan` (preview, creates nothing), `GET /v1/jobs`, `GET /v1/jobs/{id}`, `POST /v1/jobs/{id}/cancel` |
| Schedules | `POST\|GET /v1/schedules`, `PATCH\|DELETE /v1/schedules/{id}`, `POST /v1/schedules/{id}/run` |
| Patching | `GET /v1/patching`, `GET /v1/metrics?range=24h\|7d\|30d` |
| AI runs | `POST\|GET /v1/ai-runs`, `GET /v1/ai-runs/options`, `GET /v1/ai-runs/{id}`, `GET /v1/ai-runs/{id}/events`, `POST /v1/ai-runs/{id}/cancel`, `POST /v1/ai-runs/{id}/proposals/{pid}/approve\|reject`, `POST /v1/ai-runs/{id}/approve-all` |
| LLM provider | `GET\|PUT\|DELETE /v1/llm/provider`, `POST /v1/llm/provider/test`, `GET /v1/usage` |
| Settings and certificates | `GET\|PUT /v1/settings`, `GET /v1/certificates`, `POST /v1/certificates/server/reissue`, `POST /v1/certificates/rotation`, `POST /v1/server/restart` |
| Users and tokens | `GET\|POST /v1/users`, `PATCH\|DELETE /v1/users/{id}`, `POST\|GET /v1/tokens`, `PATCH\|DELETE /v1/tokens/{id}`, `POST /v1/mcp/tokens` |
| Audit | `GET /v1/audit`, `GET /v1/audit/verify` |
| Info | `GET /v1/version`, `GET /v1/me`, `GET /healthz`, `GET /readyz` |

The agent API (`/agent/v1/...`) is for agents only and needs a client certificate from the server's CA.

## MCP (Model Context Protocol)
Off by default. Turn it on under **Settings** (live) or with `spec.mcp.enabled: true`. The operator listener then serves `/mcp` (Streamable HTTP, JSON answers; protocol versions 2025-11-25, 2025-06-18, 2025-03-26).

Create a token: **API tokens > Enable MCP**, or `POST /v1/mcp/tokens` with optional `{"scopes": [...]}`. The token is shown once with ready snippets for Claude Code, Codex and generic `mcp.json` clients.

Rules:
- An MCP token works only at `/mcp` (the REST API answers `403`), and `/mcp` takes only MCP tokens, never the session cookie. A request with an `Origin` naming another host is refused.
- Every call is audited as `mcp.call` (tool and status; not the arguments or results), with actor `mcp:<token id>`. 60 calls per minute per token. Results over 256 KiB are cut.
- Each tool calls the REST handler that does the same thing, so its checks, signing and audit apply.
- There is no tool that approves hosts, promotes or verifies recipes, manages tokens or users, revokes or deletes hosts, or changes the LLM provider. `install_links_create` always makes links whose hosts wait for approval.
- An MCP client may give the no-sandbox acknowledgement (`ack_risk`) for `jobs_create` and `ai_runs_approve`. Issue `run` scope only to clients you trust.
- Job output, transcripts and AI runs come back marked as untrusted data.

| Scope | Tools |
|---|---|
| `mcp:read` | `hosts_list`, `hosts_get`, `recipes_list`, `recipes_get`, `jobs_list`, `jobs_get`, `jobs_plan`, `schedules_list`, `fleet_metrics`, `patching_get`, `pi_sessions_list`, `ai_runs_list`, `ai_runs_get`, `ai_runs_events`, `usage_list`, `audit_verify` |
| `mcp:propose` | `recipes_put` (stores a **draft**; a person verifies it). A draft cannot run for an MCP client in any phase, except on `sandbox=true` hosts. |
| `mcp:run` | `jobs_create`, `jobs_cancel`, `ai_runs_create`, `ai_runs_approve`, `ai_runs_reject`, `ai_runs_approve_all`, `ai_runs_cancel`, `install_links_create`, `pi_session_fetch`, `pi_transcript_get` |
| `mcp:admin` (opt-in, not in the default token) | `settings_get`, `settings_update`, `server_restart`, `certificates_get`, `server_cert_reissue` |

`tools/list` shows only the tools of the token's scopes. The `ai.commands` setting applies to MCP clients as to people, and an MCP client cannot change it.

Not built: PostgreSQL keeps no token scopes, so it refuses MCP tokens; there is no stdio mode and no MCP resources.
