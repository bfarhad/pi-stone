# 14 Troubleshooting

## Install and enrollment
| Symptom | Cause and fix |
|---|---|
| `409 ... no pi-stone-agent builds in .../dist` when making an install link | Copy `pi-stone-agent-linux-amd64` (and `-arm64`) into `<data_dir>/dist`. See [01](01-quick-start.md). |
| `409` for a `--with-pi` link | The `node-*` and `pi-*` bundles are missing from dist. See [09](09-pi-agents.md). |
| Install script: `checksum mismatch` | The file in dist changed after the link was made. Make a new link. |
| `enrollment failed: an install link works once and expires` | The link was used or is older than its TTL. Make a new one. |
| `this host is already enrolled: only the binary was updated` | The host has state in `/var/lib/pi-stone-agent`. To enroll again: stop the agent, remove that directory, run a new link. |
| `enroll: ... lookup host.docker.internal ... no such host` (or another name the host cannot resolve) | The link carries `agent.public_url`, and it is wrong for this host. Set it to a name the host resolves and reaches, add the name to `server_cert_sans`, **Restart server**, make a new link. See [11](11-routing-certificates.md). |
| `curl: (28) Connection timed out` to port 8443 from a host | Nothing reaches the agent port: a closed router forward, a firewall, or NAT/CGNAT. See [11](11-routing-certificates.md) (Tailscale). |
| `curl: (6) Could not resolve host` right after you made the DNS record | The resolver cached "no such name". Wait up to about 30 minutes, or use `--resolve` or a temporary `/etc/hosts` line. |
| Link points at `localhost` | Set `agent.public_url` to an address the host can reach and add the name to `server_cert_sans`. Make a new link. |
| Host does not appear | Check the host can reach the agent port (`curl -vk https://SERVER:8443`) and `journalctl -u pi-stone-agent`. The agent only dials out. |
| Host stays `pending` | You used `--approval manual`: approve it on the Hosts page. |
| `run as root: pipe the download into 'sudo sh'` | The installer needs root. A non-root install is not supported. |
| `pi: command not found` after install | Open a new shell, or use `/opt/pi-stone/pi-run`. Check `/usr/local/bin/pi` is a link to it. An existing `pi` there is left alone. |

## Jobs
| Symptom | Fix |
|---|---|
| `409 ack_required` | Real runs above `read` need `ack_risk` (the dialog, or `--yes`). |
| The plan says a host will not run | The plan names the reason: revoked, OS mismatch, recipe not verified, host offline, runtime missing. |
| Apply refused: recipe not verified | Promote the version (`recipe promote`), or use a host labelled `sandbox=true` for a draft. |
| A long upgrade fails at the time limit | A cell stops at `policy.max_cell_seconds` (default 600). Raise it in the agent config. |
| `error: failed to exec scriptlet interpreter /bin/sh: Operation not permitted`, or an update refused with `the agent runs with NoNewPrivileges and SELinux is enforcing` | rpm host with SELinux and an agent unit from before 0.8.55. See **SELinux enforcing** below. |
| `upgrade-software` fails at its last cell | Software updates are still pending (a repository error, a held package). Read the cell output. |
| Patching shows no updates | The package lists are old. Run the scan recipe. |

## Server
| Symptom | Fix |
|---|---|
| Server does not start: another process uses the data directory | One server per data directory. |
| The public URL answers `530` (error 1033) in tunnel mode | `cloudflared` is not running on the server. Install it, or check the server log for `tunnel stopped, restarting`. See [11](11-routing-certificates.md). |
| The dashboard cannot be reached from another machine | It listens on loopback. Use a proxy or tunnel ([11](11-routing-certificates.md)), not `0.0.0.0` without TLS. |
| Lost the `admin` password | Create another user with the operator token: `pi-stonectl --token-file data/bootstrap-token user create NAME --password-file F`, then reset the old one. |
| `audit verify` fails | The log was changed or truncated. Keep the data directory as evidence and restore from a backup. |
| Settings page: restart needed | Press **Restart server**. If it does not come back, remove `<data_dir>/settings.yaml`. |

## AI runs
| Symptom | Fix |
|---|---|
| No answer, run `failed` | `pi-stonectl llm test`. Check the provider is reachable from the **server** (the gateway calls it, not the host). |
| Run does not start | The host needs `spec.ai.enabled: true` and a working `pi_bin`. One run at a time per host. |
| Proposal stays pending | It waits for an operator for 15 minutes, then expires. Approve it in the run drawer or `pi-stonectl ai approve`. |
| `429` on pi | The daily token cap for the host or the Unix account is used up. |

## Hardened systems
SELinux on Rocky Linux 9 was tested; the other cases are **not tested** and are listed so you can try them on a lab host first.

- **SELinux enforcing (Rocky, RHEL, AlmaLinux, Fedora).** Agent units written before 0.8.55 set `NoNewPrivileges=true`. With SELinux enforcing, `rpm` cannot switch to its scriptlet domain, so every package update run by the agent fails with `error: failed to exec scriptlet interpreter /bin/sh: Operation not permitted`. `dnf` can stop in the middle and leave old and new versions of packages (`openssh`, `polkit`, `selinux-policy`, `grub2` and others) installed together. Since 0.8.55 the unit does not set it. Since 0.8.56 `linux.os.upgrade`, `linux.os.upgrade-software` and `linux.os.patch-cves` stop before `dnf` when the agent has `NoNewPrivs: 1` and SELinux is enforcing. Tested on one Rocky Linux 9 host.

  To fix a host installed earlier, on the host (console or SSH):
  ```sh
  grep NoNewPrivs /proc/$(pidof pi-stone-agent)/status     # 1 means the old unit
  sudo mkdir -p /etc/systemd/system/pi-stone-agent.service.d
  printf '[Service]\nNoNewPrivileges=no\n' | sudo tee /etc/systemd/system/pi-stone-agent.service.d/selinux.conf
  sudo systemctl daemon-reload && sudo systemctl restart pi-stone-agent
  grep NoNewPrivs /proc/$(pidof pi-stone-agent)/status     # must show 0
  ```
  Do not run `pi-stone-agent service install` on such a host to fix it: an old binary writes the old unit again. Restart the agent only when no job runs on the host.

  If a failed update already left the host half updated, repair it from a login shell, **not** as a pi-stone job, and do not reboot until `dnf check` is clean:
  ```sh
  sudo dnf check
  sudo dnf upgrade
  sudo dnf remove --duplicates
  sudo dnf distro-sync
  sudo dnf check
  ```
  Read each transaction list before you confirm it. This recovery was done by hand on one host and is not a tested procedure. If it does not converge, snapshot and rebuild the host.
- **AppArmor.** The agent has no AppArmor profile. It runs as a systemd service from `/usr/local/bin`, which the default Ubuntu and Debian profiles leave unconfined, so it should work. This is **not tested**: look for denials (`journalctl -k | grep -i apparmor`) and report what you find.
- **`noexec` temporary directories.** The installer runs the downloaded agent once from a temporary directory to check that it works. On a host with `/tmp` mounted `noexec` that check fails: run the script with a directory that allows execution: `curl ... | sudo TMPDIR=/var/tmp sh` (and check `/var/tmp` is not `noexec` either).
- **Running without root.** The installer and the service need root, and recipe cells run as the agent's user. A read-only agent that cannot change the host is a possible future mode, not a current one. Use `policy.allow_risks: [read]` to make a host report-only.
- **Hosts behind NAT.** Fine: agents dial out. The server's agent port must be reachable from the hosts. When the **server** is behind NAT, a Cloudflare tunnel does not help the agents: see [11](11-routing-certificates.md) (Tailscale).

## Getting help
Open an issue with the version (`pi-stone --version`), what you ran, and the error. Remove tokens, install links and host names first. For a security problem use [SECURITY.md](../SECURITY.md).
