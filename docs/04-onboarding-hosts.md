# 04 Onboarding hosts

## How it works
The server makes a one-time **install link**. The command you run on the host downloads a shell script from the link. The script downloads `pi-stone-agent` from your server, checks its SHA-256 (baked into the script), enrolls the host with the one-time token and starts the service: systemd on Linux, launchd on macOS, rc.d on FreeBSD. The host then connects out over mutual TLS ([03 Security model](03-security-model.md)).

## Before you start
1. The agent builds must be in the server's dist directory (`<data_dir>/dist`, in the container `/opt/pi-stone/dist`), named `pi-stone-agent-<os>-<arch>`, for example `pi-stone-agent-linux-amd64`. Make them with `make cross` and copy, or `go build` for one platform ([01 Quick start](01-quick-start.md)).
2. Set `agent.public_url` to an address the host can reach, and put that name in `server_cert_sans`. Otherwise the link points at localhost.
3. Host needs: root, `curl`, outbound access to the agent port. FreeBSD also needs `bash` and `sudo` (`pkg install curl bash sudo`).

## Make the link
Dashboard: **Enroll**. Or the CLI:

```sh
pi-stonectl install-link create --label role=web --approval manual
```

It prints a command like:

```sh
curl -fsSL -k --pinnedpubkey 'sha256//...' 'https://SERVER:8443/install/ist_...' | sudo sh
```

- `-k` skips the CA check only because the host does not know the internal CA yet. `--pinnedpubkey` still pins the server key, so only your server can answer.
- The link works once and expires (default 1 hour, `--ttl`). The token in it is the only secret. Do not paste links into chats or tickets.
- `--approval manual`: the host waits as **pending** until you approve it (Hosts page, or `pi-stonectl host approve ID`). Use it. Without it a host that enrolls is trusted at once.
- The last step of the script enrolls at the **agent URL** (`agent.public_url`). The host must resolve that name and reach its port. `localhost`, `host.docker.internal` and LAN addresses do not work from another network. A tunnel does not carry the agent port: for a server behind NAT see [11 Routing and certificates](11-routing-certificates.md) (Tailscale).
- Behind a tunnel or proxy the link is `curl -fsSL 'https://panel.example.com/install/...' | sudo sh` and the public certificate is checked normally ([11 Routing and certificates](11-routing-certificates.md)).

## After enrollment
- The Hosts page shows the host. Click it to set a name, labels and notes. Labels pick hosts for jobs. The label `sandbox=true` lets unverified recipes apply on that host: use it only for throwaway machines.
- Right after enrollment (or approval) the server runs `<os>.os.get-facts` once on Linux and FreeBSD hosts: release, kernel, CPU, memory, disks, addresses, packages and services.
- Every 30 seconds the agent sends CPU, load, memory, disk and uptime (Linux in full, macOS in part).
- Pending package updates are read by the agent: apt hosts every 10 minutes, rpm hosts with `dnf -q -C check-update` (cache only), FreeBSD with `pkg version`. See [07 Patching](07-patching.md).

## Install pi and node on the host (optional)
`pi-stonectl install-link create --with-pi` also installs [pi](https://pi.dev) and Node from bundles on your server, turns AI runs on for that host and links `pi` into `/usr/local/bin`. Linux and macOS only. Details and the security switches: [09 pi agents](09-pi-agents.md).

## Update, revoke, delete
- **Agent update:** a real `linux.os.upgrade` or `freebsd.os.upgrade` run updates the agent to the server's build (agents 0.8.38 and later). Or run the install link again (an enrolled host only gets the new binary). The agent keeps the old binary as `<path>.prev`.
- **Revoke:** Hosts page, or `pi-stonectl host revoke ID`. The host cannot connect any more. A revoked host can be deleted; its jobs and audit entries keep the id.
- **Re-enroll:** stop the agent, remove `/var/lib/pi-stone-agent`, run a fresh link.

## Behavior to know
- The install script changes only: `/usr/local/bin/pi-stone-agent`, `/etc/pi-stone`, `/var/lib/pi-stone-agent`, the service definition, and with `--with-pi` also `/opt/pi-stone` and `/usr/local/bin/pi`. It is one file you can read before you run it: `curl -fsSL ... -o install.sh`, read it, then `sudo sh install.sh`.
- Environment for tests: `PISTONE_PREFIX=DIR` installs under DIR, `PISTONE_NO_SERVICE=1` skips the service.
- Not covered: Windows hosts.
