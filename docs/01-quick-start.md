# 01 Quick start

Ten minutes from a clone to a recipe that ran on a host. Use a lab machine and a throwaway Linux VM or container as the host. Pi-Stone is pre-release code: read [03 Security model](03-security-model.md) before you use it on anything else.

You need Go 1.26 or newer, `make`, and one Linux host that can reach the server on port 8443.

## 1. Build

```sh
make build
```

This makes `bin/pi-stone` (server), `bin/pi-stone-agent` and `bin/pi-stonectl` (CLI).

## 2. Start the server

Open `deploy/pi-stone-local.yaml` and set the address your host can reach. For a host on another machine use its DNS name or IP, and add that name to `server_cert_sans`:

```yaml
spec:
  agent:
    public_url: https://192.0.2.10:8443     # what hosts use to reach the agent API
  server_cert_sans: [192.0.2.10]            # the certificate must be valid for that name
```

Then start it:

```sh
./bin/pi-stone serve --config deploy/pi-stone-local.yaml
```

On first start the server writes, under `data/`: the state file, a CA and server certificate, the job signing key, an operator token (`bootstrap-token`) and the password of the user `admin` (`bootstrap-password`). Keep `data/` private: whoever reads the signing key can run code on every enrolled host.

The dashboard is at <http://127.0.0.1:8080/ui/>. It listens on loopback only. Sign in as `admin` with the password from `data/bootstrap-password`, and change it under your user row in **Users**.

## 3. Set up the CLI

```sh
alias ctl='./bin/pi-stonectl --token-file data/bootstrap-token'
ctl recipe list
```

You should see the built-in recipes (`linux.os.get-facts`, `linux.os.cve-scan`, `linux.os.upgrade`, and others).

## 4. Give the server an agent build to hand out

An install link downloads the agent from the server, so put a build for the host's OS and CPU in `data/dist/`:

```sh
mkdir -p data/dist
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o data/dist/pi-stone-agent-linux-amd64 ./cmd/pi-stone-agent
# arm64 hosts: GOARCH=arm64 and the name pi-stone-agent-linux-arm64
```

The server checks the file's SHA-256 and bakes it into every install script, so a swapped file is rejected by the host.

## 5. Enroll a host

```sh
ctl install-link create --label role=test --approval manual
```

It prints a one-time command like `curl -fsSL -k --pinnedpubkey 'sha256//...' 'https://SERVER:8443/install/ist_...' | sudo sh`. Run it **on the host, as root**. The link works once and expires in one hour. `--approval manual` makes the host wait for you before it can get jobs.

The host shows up in the dashboard (**Hosts**). Approve it there, or with:

```sh
ctl host list
ctl host approve <host-id>
```

Right after approval the server runs `linux.os.get-facts` on the host once: release, kernel, CPU, memory, packages and services are its first report.

## 6. Run a recipe

```sh
ctl recipe apply -f deploy/examples/hello.recipe.yaml     # stored as a draft
ctl recipe promote hello --version 1 --to candidate
ctl recipe promote hello --version 1 --to verified         # a person verifies it
ctl job create --recipe hello --host <host-id> --phase apply   # several hosts: repeat the flag, --host A --host B
ctl job list
ctl job get <job-id>
```

A recipe moves one step at a time: `draft`, `candidate`, `verified`, `approved` (`deprecated` from any state). `verified` is enough to run. `hello` has risk `read`, so it needs no confirmation. For a recipe that changes the host, the CLI asks you to confirm (`--yes` for scripts) because there is no sandbox. Dry-run first: `--dry-run`.

## Next
- Install options and Docker: [02 Install](02-install.md)
- How hosts join and what protects them: [04 Onboarding hosts](04-onboarding-hosts.md), [03 Security model](03-security-model.md)
- Patching: [07 Patching](07-patching.md)
