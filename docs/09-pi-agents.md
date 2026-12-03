# 09 pi agents

Two things are called "pi agent" here, and they are separate:

| | What | Where it runs |
|---|---|---|
| **pi-stone agent** | The service that receives signed jobs and runs recipes. | Every managed host. |
| **pi** ([pi.dev](https://pi.dev)) | An AI coding agent. Pi-Stone can start it for you (AI runs), or connect the pi that people already use. | Hosts that you choose. |

All AI features are **off by default** and are switched on in the host's own config, not by the server. See the limits in [03 Security model](03-security-model.md#what-an-ai-agent-can-do).

## 1. Prerequisites
- An LLM provider on the server ([08 LLM providers](08-llm-providers.md)).
- The host is enrolled ([04 Onboarding hosts](04-onboarding-hosts.md)).

## 2. Put pi on a host
**With the install link (Linux and macOS):**
```sh
pi-stonectl install-link create --with-pi --approval manual
```
The script also downloads `node-<os>-<arch>.tar.gz` and `pi-<os>-<arch>.tar.gz` from your server, checks each against the SHA-256 baked into the script, unpacks them to `/opt/pi-stone/node` and `/opt/pi-stone/pi`, writes the wrapper `/opt/pi-stone/pi-run`, links it as `/usr/local/bin/pi` (an existing `pi` that is not this link is left alone), and for a new config sets `spec.ai.enabled: true` and `pi_bin`. Nothing is fetched from the internet at install time.

**Make the bundles** (once per OS and CPU, by an operator):
```sh
scripts/build-pi-bundle.sh ./out      # builds pi-<os>-<arch>.tar.gz (a pinned pi release plus the pi-stone extension)
```
The node bundle is the official Node tarball renamed to `node-<os>-<arch>.tar.gz`; check it against nodejs.org's `SHASUMS256.txt` first. Copy both into the server's dist directory. On minimal Debian and Ubuntu hosts install `libatomic1`.

**By hand:** install pi yourself and put this in `/etc/pi-stone/pi-stone-agent.yaml`, then restart the agent:
```yaml
spec:
  ai:
    enabled: true
    pi_bin: /usr/local/bin/pi
    # models: [vendor/model]      # optional: limit the models a run may use
    # max_seconds: 1500
```

## 3. Use it in the terminal (dashboard) and CLI
- **AI tasks** page, or `pi-stonectl ai run --host ID --prompt "..."`: one pi run on one host. Watch it: `pi-stonectl ai events RUN`. Stop it: `pi-stonectl ai cancel RUN`.
- **Terminal** page (or the terminal button on a host row): panes like tmux. It talks to the Pi-Stone API for the host; it is **not a shell on the host**. Commands: `facts`, `recipes`, `jobs`, `run RECIPE [check|apply] [--dry] [NAME=value]` (normal checks and confirmation), and `pi PROMPT` to ask pi on that host.
- In the terminal `pi approve` and `pi reject` decide a pending proposal.

## 4. What pi can do through recipes
pi runs with **no built-in tools**. The pi-stone extension gives it only:
- `host_facts`: facts of this host.
- `recipe_list`: recipe names, versions and statuses (no recipe content).
- `run_check` and `propose_change`: run a recipe on this host. A read-only recipe runs at once. A change waits until an operator approves it (`pi-stonectl ai approve RUN PROPOSAL`, the run drawer, or `pi approve`). The server pins the version, checks the host and parameters, and refuses anything else.
- `recipe_draft` (only if you ticked **Convert to recipe**): hands you recipe YAML that pi wrote. It never runs by itself. You read it and press **Save as recipe**; it starts as a draft.

Any other tool name is blocked. A proposal waits 15 minutes; at most 3 pending and 10 per run.

## 5. Settings that widen what AI may do
All off by default. Turn on only what you need.

| Setting | Where | Effect |
|---|---|---|
| `ai.commands: any` | Server settings (live) | pi may propose shell commands (`pi.command`). Each is still a signed job that waits for approval. |
| Free mode (`pi free`, `free: true` + `ack_risk`) | Per run, needs `ai.commands: any` and a person | Proposals are approved without asking. Hosts you can lose only. |
| `spec.pi_hosts.inventory: true` | Host | Report pi installs per Unix account (versions, provider names, session counts; never keys or file content). |
| `spec.pi_hosts.sessions: true` | Host | Report session metadata (ids, models, tokens, cost, tool counts; never message text). |
| `spec.pi_hosts.transcripts: true` | Host (needs `sessions`) | Allow an operator to fetch one redacted transcript on demand. |
| `spec.pi_hosts.gateway_users: [alice]` | Host | Point those users' pi at the server's LLM gateway: no provider key on the host. |

## 6. The panel gateway for people's own pi
With `gateway_users`, the agent adds a provider named `pi-stone` to `~/.pi/agent/models.json` of the listed users (a backup is kept once; other providers stay). It listens on `127.0.0.1:47011` only (`relay_port`) and uses a random 32-byte key for that account. In pi choose a `pi-stone` model (`/model`). Usage is metered per account and capped by `llm.daily_tokens_per_pi_user`. An account removed from the list loses the provider at the next agent start. Restart the agent after the server's model list changes.

## 7. AI clients over MCP (optional)
Turn on **Settings > MCP** and create a token on the **API tokens** page (**Enable MCP**). The server prints ready snippets for Claude Code, Codex and other MCP clients. An MCP token works only at `/mcp`, with scopes `read`, `propose`, `run` (and opt-in `admin`). Every call is audited and rate-limited (60 per minute). An MCP client cannot change `ai.commands`, approve hosts, verify recipes, manage tokens or change the LLM provider. See [13 API and MCP](13-api-mcp.md).

## Safety summary
- AI starts only where the host config says so.
- It cannot run anything that is not a signed, version-pinned recipe, unless `ai.commands: any`.
- Changes wait for a person unless a person starts a free-mode run.
- Everything it does is a job with output and an audit entry. The prompt is not stored in the audit log.
- Treat model output and host output as untrusted text.
