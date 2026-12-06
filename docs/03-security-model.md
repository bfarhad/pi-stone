# 03 Security model

Pi-Stone manages hosts without SSH. This page says what protects a host, what an operator and an AI agent can and cannot do, and what is not solved yet. Pi-Stone is pre-release: the [limits](#known-limits) are real.

## How a host is reached: no SSH
- **Agents dial out.** The agent opens a long-poll connection to the server's agent port (default 8443). It never listens for the control plane, so no inbound port, no SSH daemon and no SSH key is needed for management.
- **Mutual TLS.** The server runs its own CA. An agent has a client certificate from that CA, and the server has a certificate for its own name. Both sides check each other. The agent trusts only this CA for the agent connection, not the system CAs. The agent port also answers the two calls a new host needs before it has a certificate (`/agent/v1/enroll` with a one-time token, and the `/install/` downloads); every other call without a valid client certificate gets `401`.
- **Enrollment.** A host enrolls once with a one-time token (inside an install link). The enroll command pins the server key (`--pinnedpubkey` for the download, `--ca-pin sha256:...` for the CA), so only your server can answer. The token works once and expires.
- **No inbound path to a host.** The only listener on a host is a loopback relay, and only when you turn the pi gateway on ([09 pi agents](09-pi-agents.md)).

## What runs on a host: signed jobs and recipes
- **Signed.** The server signs every job (and AI run order) with a key that stays on the server. The agent checks signature, host id, expiry and replay before it runs anything. A job it cannot verify is dropped.
- **Verified recipes only.** A change (`apply`) runs only for a recipe in status `verified` or `approved`. A person promotes a recipe to `verified` after reading it. Unverified drafts can apply only on hosts labelled `sandbox=true`. A person at the dashboard or CLI may run the `check` phase of a draft on any host to try it. An MCP client and pi may not: for them every phase needs a verified or approved recipe, or a `sandbox=true` host.
- **Risk and acknowledgement.** Each recipe declares `risk`: `read`, `write`, `restart` or `reboot`. A real run above `read` needs an explicit acknowledgement (`ack_risk`, a dialog in the dashboard, `--yes` in the CLI) because there is no sandbox. The acknowledgement is audited.
- **Check and dry run should change nothing.** The `check` phase is meant for inspection cells, and a dry run sets `DRY_RUN=True`. Nothing enforces it: a cell is code and runs as the agent's user, so read every cell, check cells too, before you verify a recipe.
- **Lint.** The server lints recipes: a write recipe needs a rollback entry, and a recipe that contains a secret (a private key, a cloud key, a token) is refused. Lint is a guardrail, not a sandbox: a recipe cell is code, so read it before you verify it.
- **The agent's own policy wins.** `pi-stone-agent.yaml` can restrict what the host accepts, and the server cannot override it:

```yaml
spec:
  policy:
    allow_risks: [read, write]      # refuse restart and reboot recipes on this host
    allow_runtimes: [bash]          # refuse python cells
    max_cell_seconds: 120
    require_dry_run_first: true
```
- **Approval for new hosts.** With `--approval manual` (or the checkbox in the Enroll wizard) a new host connects but gets no job until an operator approves it. Reject is revoke. Revoked hosts cannot connect.

## What an AI agent can do
AI is **off by default** and can only be turned on in the host's own config.

| Setting | Effect |
|---|---|
| nothing set | No AI run starts. |
| Host: `spec.ai.enabled: true` | An operator can start a pi run on this host. pi has **no shell and no built-in tools**. Its only tools come from the pi-stone extension: read facts, list recipe names, run a `check`, and **propose** a change. The server refuses any other tool. |
| A proposal | A read-only recipe runs at once. Anything that changes the host waits as `pending` (15 minutes) until an operator approves it. Approval needs the same acknowledgement as a dashboard job, and the job is attributed `ai:<run> approved by <operator>`. At most 3 pending and 10 proposals per run. |
| Server: `ai.commands: any` | pi may also propose its own shell commands (the built-in recipe `pi.command`). Each is still a signed job and still waits for an operator. An MCP client cannot change this setting. |
| Run with `free: true` and `ack_risk` | Proposals are approved without asking (up to 50 per run). Needs `ai.commands: any`, a person (not an MCP client), and is audited. Use it only on a host you can lose. |
| Host: `spec.pi_hosts.*` | Interactive pi that people run themselves: inventory, session metadata, on-demand redacted transcripts and the panel LLM gateway. Each is its own switch, all off. |

An AI run cannot reach another host, another run, an unverified recipe (except on `sandbox=true`), or the signing key. Its LLM calls go through the server's gateway with a per-run key, so the provider key never reaches the host.

Model and host output is untrusted text. The dashboard shows it as text.

## Audit
Every privileged action (jobs, approvals, settings, tokens, AI runs, certificate changes, MCP calls) goes into a hash-chained log. `pi-stonectl audit verify` fails if an entry was changed or removed. The log holds ids and sizes, not prompts or job output.

## Secrets
- The LLM provider key is **write-only**: stored in `<data_dir>/llm-provider.key` (mode 0600), never returned by the API, never audited. The API shows the last four characters.
- Install links and enrollment tokens are shown once. The server stores only hashes.
- API tokens have scopes. An MCP token works only at `/mcp`.
- Command-line secrets come from files (`--token-file`, `--key-file`, `--password-file`), not arguments.
- Job output is redacted for common secret patterns, best effort.

## Hardening checklist
1. Keep `data_dir` private (0700, its own user). It holds the signing key and the CA key.
2. Keep the dashboard on loopback, or put it behind a proxy or tunnel with its own login ([11 Routing and certificates](11-routing-certificates.md)). Do not expose `/mcp` without need.
3. Use `--approval manual` for every install link.
4. Read a recipe before you promote it to `verified`.
5. Leave `ai.commands` at `recipes` unless you watch the run. Never use free mode on production.
6. Set an agent `policy` on sensitive hosts (`allow_risks: [read]` makes a host report-only).
7. Back up the data directory and treat the backup as secret.
8. Run `pi-stonectl audit verify` on a schedule.
9. Update the server and agents; subscribe to releases.

## Known limits
- The job signing key is a file. Whoever reads it can run code on every enrolled host.
- One `admin` scope: no roles, no multi-tenancy. Every operator can approve every proposal.
- Recipes run as the agent's user (root on most hosts) without a sandbox. Recipe lint is not a sandbox.
- The agent runs as root. A non-root mode is not built.
- Hardened Linux: package updates were tested on Rocky Linux 9 with SELinux enforcing (a unit setting broke them before 0.8.55). AppArmor and `noexec` temporary directories are not tested. See [14 Troubleshooting](14-troubleshooting.md).
- The LLM key is a file, not in a secret manager.
- The compose file uses an unencrypted database link and is for labs only.
- Redaction of AI transcripts and job output is best effort.
- No Windows install, no key management service, no recipe sandbox.
