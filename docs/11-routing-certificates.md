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
Or from the dashboard **Settings**: set mode and public URL and save the tunnel token (write-only, stored at `<data_dir>/cloudflared-token`, mode 0600). Routing changes apply after **Restart server**. The server image ships `cloudflared`; elsewhere set `routing.tunnel.cloudflared` to its path.

In `edge` and `tunnel` mode:
- Install links are `curl -fsSL 'https://<public_url>/install/<token>' | sudo sh`. The public certificate is checked by the system CAs. The script downloads the agent from the public URL and checks every file's SHA-256, then enrolls at the **agent URL** with the server CA as before.
- The operator listener serves `/install/*`, the session cookie is `Secure`, and `/mcp` accepts that `Origin`.

**Security.** The dashboard now has a public name. Put it behind a second login (for example Cloudflare Access or an authenticating proxy) and keep `/install/*` open so new hosts can enroll: the links are one-time and every download is checked against a SHA-256 in the script. Do not expose `/mcp` unless you use it.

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
