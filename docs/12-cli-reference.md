# 12 CLI reference: `pi-stonectl`

```
pi-stonectl [global flags] <command> [args]
```

## Global flags
| Flag | Environment | |
|---|---|---|
| `--server URL` | `PISTONE_SERVER` | Operator API, default `http://127.0.0.1:8080`. |
| `--token-file PATH` | `PISTONE_TOKEN_FILE` | File with the API token. Prefer this: `--token` shows in the process list. |
| `--token T` | `PISTONE_TOKEN` | Token as a value. |
| `--ca-file PATH` | | PEM CA bundle to trust for `https`. |
| `-o json\|yaml\|table` | | Output format (default table). |

Exit codes: `0` ok, `1` API or I/O error (the server's message is printed), `2` usage error. `audit verify` exits `1` when the chain does not verify.

## Commands
| Command | |
|---|---|
| `host list [--limit N] [--cursor C] [--label K=V]`, `host get ID` | List and show hosts. |
| `host approve ID`, `host revoke ID`, `host delete ID` | Approve a pending host, revoke, delete a revoked host. |
| `host update ID [--name N] [--label K=V]... [--no-labels] [--notes TEXT]` | Edit a host. |
| `install-link create [--ttl 1h] [--label K=V]... [--approval manual] [--with-pi]` | One-time install command. |
| `enroll-token create [--ttl 1h] [--uses N] [--label K=V]... [--approval manual]`, `list`, `delete ID` | Enrollment tokens. |
| `enroll-info` | Agent URL, CA fingerprint (for `--ca-pin`) and routing. |
| `recipe apply -f FILE`, `list`, `get NAME [--version N]` | Store and read recipes and scaffolds. |
| `recipe promote NAME --version N --to STATE` | Move a version through its lifecycle (`verified`, `deprecated`, ...). |
| `recipe export NAME [--version N] [-f FILE]`, `recipe export --all [-f FILE]` | Export YAML. |
| `job create --recipe R --host ID... [--version N] [--phase check\|apply] [--param K=V]... [--dry-run] [--plan] [--yes] [--ttl 15m]` | Create jobs. `--plan` only previews. `--yes` gives the risk acknowledgement for scripts. |
| `job create ... --at TIME\|WAIT [--every 24h] [--name N]` | Schedule it instead of running now. |
| `job get ID`, `job list [--host ID] [--state S] [--limit N] [--cursor C]`, `job cancel ID` | Inspect and cancel jobs. |
| `schedule list`, `pause ID`, `resume ID`, `delete ID` | Schedules. |
| `ai run --host ID (--prompt TEXT \| --prompt-file F) [--model M] [--recipe]` | Start a pi run. `--recipe` lets pi hand back a recipe draft. |
| `ai list [--host ID] [--state S] [--limit N]`, `ai get ID`, `ai events ID [--after N]`, `ai cancel ID` | Follow and stop runs. |
| `ai approve RUN PROPOSAL [--yes]`, `ai reject RUN PROPOSAL` | Decide a proposal. |
| `ai draft save RUN DRAFT`, `ai draft discard RUN DRAFT` | Keep or drop a recipe draft. |
| `llm show`, `llm test`, `llm remove` | LLM provider status, test, removal. |
| `llm set --models M,M [--preset openrouter\|custom\|ollama] [--base-url URL] [--key-file F\|-] [--max-output-tokens N] [--daily-tokens N]` | Set the provider. The key is read from a file or stdin. |
| `audit verify` | Check the audit hash chain. |
| `token create --name NAME`, `token list`, `token revoke ID`, `token rename ID NAME` | API tokens. |
| `user list`, `user create NAME --password-file F`, `user rename ID NAME`, `user password ID --password-file F`, `user delete ID` | Users. Passwords come from a file (`-` for stdin), never an argument. |
| `--version` | Version. |

## The server and the agent
```
pi-stone serve --config FILE              run the control plane (--dev: in-memory store, tests only)
pi-stone healthcheck                      call /healthz and /readyz, exit non-zero on failure
pi-stone service install|uninstall|start|stop|status [--print] [--config PATH] [--user]
pi-stone-agent enroll --server URL (--token T | --token-file F) (--ca-pin sha256:HEX | --insecure-first-contact) --state-dir DIR [--ca-file PEM]
pi-stone-agent run --config FILE
pi-stone-agent service ...                same as the server's
```
