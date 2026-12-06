# 11 Routing and certificates

## What can be proxied
The **operator listener** (dashboard, API, `/mcp`, `/install/*`) can sit behind a reverse proxy or a tunnel. The **agent API** keeps mutual TLS on its own port in every mode. A proxy or tunnel that ends TLS cannot carry it, so agents need a direct route to port 8443, or a proxy that passes TLS through (layer 4).

## Modes (`spec.routing`)
| Mode | Use |
|---|---|
| `standard` (default) | No change. Install links use the agent URL and pin the server certificate. |
| `edge` | A proxy you run (nginx, Caddy, Traefik, a load balancer) ends TLS and forwards to the operator listener. Set `public_url: https://panel.example.com`. Only peers in `trusted_proxies` may set `X-Forwarded-For` (default: this host). |
| `tunnel` | A Cloudflare tunnel with no inbound port. pi-stone starts `cloudflared tunnel run --token-file <file>` itself, restarts it if it exits, and stops it with the server. In Cloudflare point the tunnel's public hostname to `http://127.0.0.1:8080`. |

```yaml
spec:
  routing:
    mode: tunnel
    public_url: https://panel.example.com
    tunnel: { token_file: /run/secrets/cloudflared_token }
```
Or from the dashboard **Settings**: set mode and public URL and save the tunnel token (write-only, stored at `<data_dir>/cloudflared-token`, mode 0600). Routing changes apply after **Restart server**. The server image ships `cloudflared`. On a native install (for example `brew install cloudflared` on macOS) the binary must be in the `PATH` of the server, or set `routing.tunnel.cloudflared` to its path. Without it the server log repeats `tunnel stopped, restarting ... "cloudflared" ... not found in $PATH` and the public URL answers `530` (Cloudflare error 1033: no connector).

In `edge` and `tunnel` mode:
- Install links are `curl -fsSL 'https://<public_url>/install/<token>' | sudo sh`. The public certificate is checked by the system CAs. The script downloads the agent from the public URL and checks every file's SHA-256, then enrolls at the **agent URL** with the server CA as before.
- The operator listener serves `/install/*`, the session cookie is `Secure`, and `/mcp` accepts that `Origin`.

**Security.** The dashboard now has a public name. Put it behind a second login (for example Cloudflare Access or an authenticating proxy) and keep `/install/*` open so new hosts can enroll: the links are one-time and every download is checked against a SHA-256 in the script. Do not expose `/mcp` unless you use it.

## A tunnel does not carry the agent port
A tunnel gives people and install links a way in to the operator listener. It does not give the agents a way in. Every agent still dials the **agent URL** (`agent.public_url`, port 8443, mutual TLS), and a host in another network must be able to reach it.

| Your server | Agent route | Use |
|---|---|---|
| Has a public IP, or a router that forwards TCP 8443 to it | Direct: `agent.public_url` is a DNS name that points to that address | Limit the forward to the addresses of your hosts |
| Behind NAT, CGNAT (the router's WAN address is `100.64.0.0/10` or private) or a modem you do not control, and the hosts are elsewhere | A private network such as Tailscale (next section) | Port forwarding does not work, and exposing the port is not needed |
| Hosts and server in the same LAN | Direct, LAN address | Add the name to `server_cert_sans` |

A symptom of a closed route: `curl -vk https://NAME:8443` from the host ends with `Connection timed out`, and a packet capture on the server (`tcpdump -ni en0 'tcp port 8443'`) shows nothing arriving.

## Server behind NAT: Tailscale for the agent port
Tailscale gives the server and the hosts addresses in one private network (`100.x.y.z`), so the agent port needs no open port on your router. Tested with a server on macOS behind a home router and one Rocky Linux 9 host in another network. Debian and other hosts were not tested.

1. Install Tailscale on the server and on every host and sign in to the same tailnet. On a host that has its own DNS settings use `sudo tailscale up --accept-dns=false`.
2. Make a DNS name that points to the server's Tailscale address, for example an `A` record `pi-stone-agent.example.com` to `100.x.y.z`. If your DNS is Cloudflare, switch the proxy off for this record (**DNS only**): the agent port cannot pass a proxy.
3. In **Settings** (or `pi-stone.yaml`) set:

   | Setting | Value |
   |---|---|
   | `agent.public_url` | `https://pi-stone-agent.example.com:8443` |
   | `agent.listen` | `0.0.0.0:8443` (tested). The server's Tailscale address only is tighter but was not tested. With `0.0.0.0` the port is also open to your LAN: use a host firewall |
   | `server_cert_sans` | keep the existing names and add `pi-stone-agent.example.com` |

4. **Restart server**, then check from a host: `curl -vk https://pi-stone-agent.example.com:8443` must show `Connected`. A `404` after the TLS handshake is correct.
5. Only now make an install link: it carries the agent URL, so links made earlier fail with `lookup ... no such host` or point at the old name.

Notes:
- A resolver that looked up the name before the record existed may keep the answer "no such name" for up to about 30 minutes (`curl: (6) Could not resolve host`). Wait, or test with `curl --resolve NAME:8443:100.x.y.z ...`.
- The Tailscale address is private. A public DNS record that holds it reveals the address but gives no access.
- A host's own firewall must allow outbound TCP 443 (Tailscale relays) and 8443 to the server's Tailscale address. Direct paths also use UDP.
- Hosts and the server must stay online in Tailscale, or the agents go offline.

## Certificates
**Admin > Certificates** (or `GET /v1/certificates`) shows the internal CA and the agent API certificate: fingerprint, subject, expiry, names and signer.

- **Reissue** issues a new agent API certificate from the active CA, using the names in your settings. New connections use it at once and agents keep working. Install commands made before pin the old key and fail: create them again.
- **CA rotation** replaces the CA without enrolling hosts again (dashboard only):
  1. `start`: makes a new CA. The server trusts both. Agents that are behind are asked to renew and get the new CA bundle and a client certificate from it.
  2. `switch`: the new CA becomes active. Refused while a host does not trust it yet.
  3. `retire`: deletes the old CA. Refused while a host still uses a certificate from it.
- `force: true` takes a step anyway; hosts that are not ready must be enrolled again. The audit entry `ca.rotate` lists them.
- Agents older than 0.8.31 cannot follow a rotation: update them first.
- Each step is audited (`certificate.reissue`, `ca.rotate`).
