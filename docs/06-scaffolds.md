# 06 Scaffolds

A scaffold runs recipes **in a set order**. It is stored like a recipe, with `kind: Scaffold` and a list of steps instead of code cells. Risk, parameters and rollback come from the recipes it names.

```yaml
apiVersion: pi-stone/v1
kind: Scaffold
metadata: { name: linux-patch-cycle }
spec:
  kind: os.patch-cycle
  cells:
    - { id: prompt, type: markdown, source: "Refresh lists, then upgrade software without the kernel." }
  steps:
    - { recipe: linux.os.cve-scan }
    - { recipe: linux.os.upgrade-software }
```
Ready to use: [deploy/examples/linux-patch-cycle.scaffold.yaml](../deploy/examples/linux-patch-cycle.scaffold.yaml) and [freebsd-patch-cycle.scaffold.yaml](../deploy/examples/freebsd-patch-cycle.scaffold.yaml).

## How to use one
```sh
pi-stonectl recipe apply -f deploy/examples/linux-patch-cycle.scaffold.yaml
pi-stonectl recipe promote linux-patch-cycle --version 1 --to candidate
pi-stonectl recipe promote linux-patch-cycle --version 1 --to verified
pi-stonectl job create --recipe linux-patch-cycle --host <host-id> --plan      # preview: every step on every host
pi-stonectl job create --recipe linux-patch-cycle --host <host-id> --phase apply
```

- **Same lifecycle as a recipe:** versions, promotion from draft to verified, deprecate, clone, export and import. A name is either a recipe or a scaffold, never both.
- **One job per step and host.** On each host a step waits for the one before it. If a step fails, is cancelled or expires, the later steps of that host are cancelled. Hosts do not wait for each other. A run makes at most 2000 jobs.
- **Steps:** `version` 0 or none means the newest verified version when the jobs are made. `phase: check` keeps a step to its inspection cells. `params` fixes values for that step. A parameter that no step takes is refused.
- **Gates:** an apply needs the scaffold itself verified, and every step's recipe passes the usual checks. The risk confirmation is asked when any step needs it.
- **Limits:** scaffolds do not nest. pi cannot propose a scaffold. No conditional steps and no parallel steps.
