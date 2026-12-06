<h1 align="center">Pi-Stone</h1>

<h3 align="center">Patch and manage Linux, BSD and macOS hosts with signed recipes, over mutual TLS. No SSH. AI help is optional and off by default.</h3>

<br>

<p align="center">
    <a href="https://github.com/bfarhad/pi-stone/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/bfarhad/pi-stone/ci.yml?branch=main&style=for-the-badge&logo=github&logoColor=white&label=build"
         alt="Build status">
    <a href="https://github.com/bfarhad/pi-stone/actions/workflows/release.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/bfarhad/pi-stone/release.yml?style=for-the-badge&logo=github&logoColor=white&label=release%20test"
         alt="Release test status">
    <a href="https://github.com/bfarhad/pi-stone/releases">
    <img src="https://img.shields.io/github/v/release/bfarhad/pi-stone?include_prereleases&style=for-the-badge&logo=github&logoColor=white"
         alt="Latest release">
    <a href="https://github.com/bfarhad/pi-stone/commits/main">
    <img src="https://img.shields.io/github/last-commit/bfarhad/pi-stone.svg?style=for-the-badge&logo=github&logoColor=white"
         alt="GitHub last commit">
    <a href="https://github.com/bfarhad/pi-stone/issues">
    <img src="https://img.shields.io/github/issues/bfarhad/pi-stone.svg?style=for-the-badge&logo=github&logoColor=white"
         alt="GitHub issues">
    <a href="https://github.com/bfarhad/pi-stone/pulls">
    <img src="https://img.shields.io/github/issues-pr-raw/bfarhad/pi-stone.svg?style=for-the-badge&logo=github&logoColor=white"
         alt="GitHub pull requests">
    <a href="LICENSE">
    <img src="https://img.shields.io/github/license/bfarhad/pi-stone.svg?style=for-the-badge&logo=apache&logoColor=white"
         alt="License">
    <img src="https://img.shields.io/github/go-mod/go-version/bfarhad/pi-stone?style=for-the-badge&logo=go&logoColor=white"
         alt="Go version">
</p>

---

<h4 align="center">
  <a href="#about">About</a> •
  <a href="#security-in-short">Security</a> •
  <a href="#build-and-run">Build and run</a> •
  <a href="#example">Example</a> •
  <a href="#documentation">Documentation</a> •
  <a href="#contributing">Contributing</a> •
  <a href="#license">License</a>
</h4>

---

# About

Pi-Stone is a small control plane for keeping a fleet of hosts patched and in order. You write **recipes** (shell or Python cells with a risk level), an operator verifies them, and the server sends them to hosts as **signed jobs**. An agent on each host checks the signature and runs the recipe. A daily scan shows pending updates and known CVEs, and built-in recipes upgrade packages with or without the kernel.

You can also let an AI agent ([pi](https://pi.dev)) help. It works through the same recipes, and every change it proposes waits for a person unless you turn that off in the settings.

> **Status: pre-release (0.x).** Use it on lab and test hosts first. Read [Security](docs/03-security-model.md) before you point it at anything that matters.

| Binary | Role |
|---|---|
| `pi-stone` | Control plane: dashboard, operator API, agent API (mutual TLS), internal CA, recipes, signed jobs, hash-chained audit log. |
| `pi-stone-agent` | Runs on each managed host. Dials out only, verifies every signed job, runs recipe cells. |
| `pi-stonectl` | Command line client for the operator API. |

State is one embedded file by default (a lab or up to about 500 hosts) or PostgreSQL.

# Security in short

- **No SSH.** Agents connect out to the server over mutual TLS with a certificate from the server's own CA. Nothing listens on the host for the control plane.
- **Signed jobs.** Every job is signed by the server. The agent checks signature, host, expiry and replay before it runs anything.
- **Only allowed operations.** A host runs verified recipes, each with a declared risk. A change above `read` needs an explicit acknowledgement, and an agent's own policy can refuse risks or runtimes.
- **AI cannot change anything by default.** pi gets no shell. It can read facts and propose recipes, and every proposal that changes something waits for an operator. Free-form shell commands and auto-approval are separate settings, both off.
- **Audit.** Every privileged action is written to a hash-chained log (`pi-stonectl audit verify`).

Details and limits: [docs/03-security-model.md](docs/03-security-model.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

# Build and run

You need Go 1.26 or newer, or Docker.

**As a Go app**

```sh
make build                     # bin/pi-stone, bin/pi-stone-agent, bin/pi-stonectl
make test                      # go test ./...
./bin/pi-stone serve --config deploy/pi-stone-local.yaml
```

The dashboard is at <http://127.0.0.1:8080/ui/>. On first start the user `admin` is created and its password is in `data/bootstrap-password`. The operator API token for the CLI is `data/bootstrap-token`.

**As a Docker container**

```sh
make docker                    # builds pi-stone/pi-stone:<version> (distroless, non-root, read-only root)
```

A compose file with PostgreSQL is in [deploy/compose.yaml](deploy/compose.yaml). Step by step: [docs/01-quick-start.md](docs/01-quick-start.md) and [docs/02-install.md](docs/02-install.md).

# Example

```sh
alias ctl='./bin/pi-stonectl --token-file data/bootstrap-token'

ctl recipe apply -f deploy/examples/hello.recipe.yaml         # store a recipe (starts as a draft)
ctl recipe promote hello --version 1 --to candidate
ctl recipe promote hello --version 1 --to verified            # a person verifies it (one step at a time)
ctl install-link create --label role=test                     # one-time command that enrolls a host
# run the printed command on the host (as root); it shows up in the dashboard
ctl job create --recipe hello --host <host-id> --phase apply  # a signed job
```

# Documentation

| Doc | Content |
|---|---|
| [01 Quick start](docs/01-quick-start.md) | First run in ten minutes. |
| [02 Install](docs/02-install.md) | Binaries, Docker, compose, service, backup, upgrade. |
| [03 Security model](docs/03-security-model.md) | mTLS, signing, approvals, risk, AI limits, hardening, known limits. |
| [04 Onboarding hosts](docs/04-onboarding-hosts.md) | Install links, approval, labels, revoke, agent update. |
| [05 Recipes](docs/05-recipes.md) | Format, phases, risk, verification, built-in recipes, writing your own. |
| [06 Scaffolds](docs/06-scaffolds.md) | Recipes in a fixed order. |
| [07 Patching](docs/07-patching.md) | Scans, CVEs, upgrade cycles, reboots, schedules. |
| [08 LLM providers](docs/08-llm-providers.md) | OpenRouter, custom endpoints, Ollama. |
| [09 pi agents](docs/09-pi-agents.md) | The agent, pi.dev, the terminal, AI runs, approvals, MCP. |
| [10 Settings](docs/10-settings.md) | Dashboard, YAML and environment settings. |
| [11 Routing and certificates](docs/11-routing-certificates.md) | Edge proxy, Cloudflare tunnel, server behind NAT (Tailscale), CA rotation. |
| [12 CLI reference](docs/12-cli-reference.md) | `pi-stonectl`. |
| [13 API and MCP](docs/13-api-mcp.md) | REST API and MCP tools. |
| [14 Troubleshooting](docs/14-troubleshooting.md) | Common problems and hardening notes. |

# Contributing

Pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: how to build, test and sign off your commits. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

# License

[Apache License 2.0](LICENSE).
