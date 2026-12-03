# 10 Settings

Where a setting can live, from weakest to strongest:

1. `pi-stone.yaml` (`apiVersion: pi-stone/v1`, `kind: ServerConfig`, keys under `spec`).
2. The dashboard **Admin > Settings** (or `GET`/`PUT /v1/settings`, or the MCP tool `settings_update` with the `admin` scope). Saved in `<data_dir>/settings.yaml` (mode 0600). They win over the YAML.
3. `PISTONE_*` environment variables. They win over everything, and the dashboard shows the setting locked.

A saved change must load and validate like a fresh start, or nothing is saved. Every change is audited as `settings.update`. `PUT` takes `{"key": value}`; `null` removes the stored value.

## Keys you can change in the dashboard
| Key | Environment | Live | What it does |
|---|---|---|---|
| `log_level` | `PISTONE_LOG_LEVEL` | yes | `debug`, `info`, `warn` or `error`. |
| `mcp.enabled` | `PISTONE_MCP_ENABLED` | yes | The `/mcp` endpoint for AI clients. Off by default. |
| `ai.commands` | `PISTONE_AI_COMMANDS` | yes | `recipes` (default): pi runs verified recipes only. `any`: pi may also propose shell commands; each needs approval unless the run is in free mode. |
| `ui.refresh_seconds` | `PISTONE_UI_REFRESH_SECONDS` | yes | How often dashboard lists reload (5 to 3600; negative turns it off). |
| `cve.osv` | `PISTONE_CVE_OSV` | restart | Look up CVEs at OSV.dev and the CISA KEV list. Sends package names and versions. Off by default. |
| `operator.listen` | `PISTONE_OPERATOR_LISTEN` | restart | Dashboard and API address. A non-loopback address needs TLS. |
| `operator.tls.internal_ca` | `PISTONE_OPERATOR_TLS_INTERNAL_CA` | restart | Serve the dashboard with a certificate from the internal CA. |
| `agent.listen` | `PISTONE_AGENT_LISTEN` | restart | Agent API address (mutual TLS). |
| `agent.public_url` | `PISTONE_AGENT_PUBLIC_URL` | restart | The `https` URL hosts use to reach the agent API. |
| `agent.poll_interval_seconds`, `agent.poll_timeout_seconds` | `PISTONE_AGENT_POLL_*` | restart | Agent polling. |
| `routing.mode`, `routing.public_url`, `routing.trusted_proxies` | `PISTONE_ROUTING_*` | restart | Standard, edge proxy or Cloudflare tunnel ([11](11-routing-certificates.md)). |
| `server_cert_sans` | | restart | Extra DNS names or IPs in the agent API certificate. |
| `llm.models`, `llm.max_output_tokens`, `llm.daily_tokens_per_host`, `llm.daily_tokens_per_pi_user`, `llm.probe_minutes` | `PISTONE_LLM_*` | restart | LLM limits ([08](08-llm-providers.md)). |

Settings that need a restart show "restart needed" until you press **Restart server** (`POST /v1/server/restart`). The server restarts in the same process, so this also works as a container's PID 1 or under systemd. If it does not come back (for example a listener address is in use), remove `<data_dir>/settings.yaml` and start it again.

## Not settable from the dashboard
Secrets and the paths of secret files, `data_dir`, the database, the LLM upstream URL (the **LLM provider** page sets it together with its key) and the cloudflared binary path. A changed path or upstream could send a secret elsewhere or run another program. An MCP client with `admin` scope has the same keys and limits, and cannot change listeners, `operator.tls.internal_ca` or `routing.trusted_proxies`.

## Agent settings (`/etc/pi-stone/pi-stone-agent.yaml`)
Set on the host. The server cannot change them.

```yaml
apiVersion: pi-stone/v1
kind: AgentConfig
spec:
  server: https://pi-stone.example.com:8443
  state_dir: /var/lib/pi-stone-agent
  policy:
    allow_risks: [read, write]              # default read, write. Add restart, reboot only if you need them.
    allow_runtimes: [bash, python]          # default also powershell
    max_cell_seconds: 600                   # longest cell
    require_dry_run_first: false
  ai: { enabled: false }                    # see 09
  pi_hosts: { inventory: false }            # see 09
```
Environment names follow `PISTONE_<SECTION>_<KEY>`, for example `PISTONE_AI_PI_BIN`, `PISTONE_PI_HOSTS_INVENTORY`.

## Users and tokens
- **Users:** the first start makes `admin`. The password is in `<data_dir>/bootstrap-password` until `admin` changes it. A session cookie is `HttpOnly`, `SameSite=Strict`, valid 12 hours. Everyone is an admin (no roles yet). Rename, reset a password, delete: **Users** page, or `pi-stonectl user ...`.
- **API tokens:** for `pi-stonectl`, scripts and MCP. **API tokens** page or `pi-stonectl token create --name NAME`. Revoke any time.
- With PostgreSQL there are no user accounts yet: the login page takes an API token.
