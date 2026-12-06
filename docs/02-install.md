# 02 Install

## What you need
| Part | Needs |
|---|---|
| Server (`pi-stone`) | Linux, macOS or FreeBSD. One writable data directory. Port 8443 reachable by the hosts. Optional PostgreSQL. |
| Agent (`pi-stone-agent`) | Linux, macOS or FreeBSD host, root for the service, outbound HTTPS to the server's agent port, `curl` for the installer. Recipe cells need `bash` (and `python3` for Python cells). |
| CLI (`pi-stonectl`) | Any machine that can reach the operator API. |

Windows: the agent cross-compiles, but there is no installer or service yet.

## Build from source
```sh
make build          # bin/pi-stone, bin/pi-stone-agent, bin/pi-stonectl (CGO off, static)
make cross          # agent and CLI for every platform, with SHA256SUMS-<version>
```
A release page (when one exists) has the same binaries and `SHA256SUMS`: check them before you run them.

## Run modes
All modes use the same commands. Config is YAML with `PISTONE_*` overrides, and secrets are files, never values in the YAML. Examples: [deploy/pi-stone-local.yaml](../deploy/pi-stone-local.yaml) (embedded store), [deploy/pi-stone.yaml](../deploy/pi-stone.yaml) (PostgreSQL), [deploy/pi-stone-agent.yaml](../deploy/pi-stone-agent.yaml).

| Mode | How |
|---|---|
| Foreground | `pi-stone serve --config pi-stone.yaml` |
| Daemon | `sudo pi-stone service install --config /etc/pi-stone/pi-stone.yaml`, then `pi-stone service start\|stop\|status\|uninstall`. Linux writes a systemd unit, macOS a launchd plist, FreeBSD an rc.d script. `--print` shows the definition and changes nothing. |
| Container | `make docker`, then run the image `pi-stone/pi-stone:<version>`: distroless, non-root (65532), read-only root, data volume `/var/lib/pi-stone`. |
| Compose | `deploy/compose.yaml`: the server and PostgreSQL. |

The server's systemd unit is sandboxed (`DynamicUser`, `ProtectSystem=strict`). The system-wide agent's is not, because its recipes change the host; it has a private `/tmp` and, since 0.8.55, no `NoNewPrivileges`: with SELinux enforcing it stops `rpm` scriptlets, so package updates fail ([14 Troubleshooting](14-troubleshooting.md)). The per-user agent unit keeps it.

The unit keeps state in the systemd state directory (`/var/lib/pi-stone`), so set `data_dir` to that path.

## State storage
| Engine | When | Setting |
|---|---|---|
| Embedded file (bbolt) | Default. One file `<data_dir>/state.db`, one server process, no other service. A lab or up to about 500 hosts. | leave `spec.database` out |
| PostgreSQL | Many hosts or high availability. | `spec.database.host` or `url` |

The embedded engine is a key-value store (no SQL, no extra service). There is no other database backend: MongoDB, Redis and the like are not supported. A new engine means a new package under `internal/store/` that implements the store interface and passes the shared conformance tests in `internal/store/storetest`.

A second server on the same data directory refuses to start. Some pages answer `501` on PostgreSQL (user accounts, token scopes for MCP, some pi session views): the embedded engine is the complete one.

## Compose (server with PostgreSQL)
```sh
cd deploy
mkdir -p secrets && chmod 700 secrets
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' > secrets/pg_password && chmod 644 secrets/pg_password
: > secrets/enroll_token
docker compose up -d --wait
alias ctl='docker compose exec -T pi-stone pi-stonectl --token-file /var/lib/pi-stone/bootstrap-token'
ctl enroll-info
```
The operator API listens on `127.0.0.1` inside the container (a listener without TLS must be loopback), so use `docker compose exec`. To let agents on other hosts in, publish port 8443 on an address they can reach and set `agent.public_url` to it. The compose file is for labs: the database connection is unencrypted on a private network and the password file is readable by local users.

## Back up and upgrade
- **Back up:** stop the server and copy the whole data directory (`state.db`, the CA files, `signing.key`, `llm-provider.key`). Treat the copy as secret.
- **Upgrade:** stop the server, back up, replace the binaries, start it. Put the new agent builds into `<data_dir>/dist/`. Agents update themselves after a real `linux.os.upgrade` run, or run their install link again.
- **Roll back:** stop, restore the data directory copy and the old binaries.

## Files and ports
| Item | Default |
|---|---|
| Dashboard and operator API | `127.0.0.1:8080` (a non-loopback address needs TLS) |
| Agent API (mutual TLS) | `0.0.0.0:8443` |
| Server data | `<data_dir>` (`/var/lib/pi-stone` in a service or container) |
| Agent config, state | `/etc/pi-stone/pi-stone-agent.yaml`, `/var/lib/pi-stone-agent` |
| Optional pi and node | `/opt/pi-stone`, `/usr/local/bin/pi` |
