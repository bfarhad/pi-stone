# 05 Recipes

A recipe is a YAML document: a short description for people and one or more **cells** of code. The server stores every saved edit as a new version, and a person promotes a version one step at a time: `draft`, `candidate`, `verified`, `approved`. Any state can go to `deprecated`. `verified` and `approved` can run changes.

## Format
```yaml
apiVersion: pi-stone/v1
kind: Recipe
metadata:
  name: touch-file                # <os>.<area>.<action> for built-ins; any name for yours
spec:
  kind: demo.touch-file
  risk: write                     # read | write | restart | reboot
  idempotent: true
  rollback: cell                  # auto | cell | { none: "why there is none" }
  params:
    TARGET: { type: string, default: /tmp/pi-stone.touch }
  cells:
    - id: prompt                  # the first cell is always the markdown description
      type: markdown
      source: |
        Create an empty file at TARGET. Rollback removes it.
    - id: apply-linux
      type: code
      runtime: bash               # bash | python | powershell
      os: linux                   # linux | darwin | freebsd | windows
      phase: apply                # check | apply | verify | rollback
      source: |
        set -eu
        : "${PARAMETER_DRY_RUN:=False}"
        if [ "$PARAMETER_DRY_RUN" = "True" ]; then echo "dry run: would create $PARAMETER_TARGET"; exit 0; fi
        : > "$PARAMETER_TARGET"
```
Parameters reach the cell as `PARAMETER_<NAME>` environment variables, plus `PARAMETER_DRY_RUN`. More examples: [deploy/examples](../deploy/examples).

Rules the linter enforces: the first cell is markdown; an apply cell must exist; code cells need `os` and `source`; a recipe above risk `read` needs a rollback entry or a rollback cell; a recipe that contains a secret (a private key, a cloud key, a token) is refused.

## Phases
| Phase | Runs | Use |
|---|---|---|
| `check` | inspection cells only | See what would change. Safe on any host. |
| `apply` | the change | Needs a verified recipe and, above `read`, an acknowledgement. |
| `verify`, `rollback` | not started by themselves | Cells for a person or a later step to run. If something must run after apply, make it a second apply cell. |

A **dry run** runs the apply cells with `DRY_RUN=True`: a good recipe only reports.

## Lifecycle
```sh
pi-stonectl recipe apply -f my.recipe.yaml            # stored as a new draft version
pi-stonectl recipe promote my-recipe --version 3 --to candidate    # one step at a time:
pi-stonectl recipe promote my-recipe --version 3 --to verified     # draft > candidate > verified > approved
pi-stonectl recipe list
pi-stonectl recipe export my-recipe -f my.yaml        # the stored YAML
pi-stonectl recipe export --all -f everything.yaml    # all recipes and scaffolds, split by ---
```
The dashboard **Recipes** page does the same, plus Clone, Download, Import and Delete. A built-in recipe cannot be deleted (it comes back at the next start): deprecate it instead.

**Read a recipe before you verify it.** Cells are code that runs on the host as the agent's user. A recipe imported from someone else is a draft until you promote it.

## Built-in recipes
They are stored at every start as `verified` and audited as `system`. A recipe whose text did not change is not stored again. Names are `<os>.<area>.<action>`.

| Recipe | Risk | What it does |
|---|---|---|
| `linux.os.get-facts`, `freebsd.os.get-facts` | read | Release, kernel, CPU, memory, disks, addresses, virtualization, package count, services. Runs once on each new host. |
| `linux.os.cve-scan`, `freebsd.os.cve-scan` | write | Refresh the package lists (`apt-get update` or `dnf makecache`; `pkg update` and `pkg audit -F`) and list pending updates. Installs nothing. A daily schedule for all hosts is made the first time it is stored. |
| `linux.os.upgrade-software`, `freebsd.os.upgrade-software` | write | Install pending package updates **without the kernel** and without a reboot. Fails at the end if software updates are still pending, and shows the kernel updates left. |
| `linux.os.upgrade`, `freebsd.os.upgrade` | write | Install **all** pending updates. FreeBSD also runs `freebsd-update` for base and kernel. Says when a reboot is needed; never reboots. Updates the agent to the server's build afterwards. |
| `linux.os.patch-cves`, `freebsd.os.patch-cves` | write | Upgrade only the packages whose update fixes a CVE. Patching fills the `PACKAGES` parameter. |
| `pi.command` | write | Runs one shell command written by pi. Used only when `ai.commands: any` and an operator approves ([09 pi agents](09-pi-agents.md)). |

All the write recipes have no rollback: package upgrades are not undone, so restore a snapshot if an update breaks a host. A real run asks for the acknowledgement. The built-in daily scan carries it from the server itself.

Example recipes for learning (not built in): `deploy/examples/hello.recipe.yaml` (read-only) and `touch-file.recipe.yaml` (write with rollback).

## Writing your own
1. Start from an example. Keep cells short and make them idempotent: a second run changes nothing.
2. Honour `PARAMETER_DRY_RUN`.
3. Set `risk` honestly. A recipe that restarts a service is `restart`, one that reboots is `reboot`.
4. Add a rollback cell or `rollback: { none: "reason" }`.
5. Test on a `sandbox=true` host with a dry run, then `check`, then `apply`.
6. Promote to `verified` once you have read the final text.
