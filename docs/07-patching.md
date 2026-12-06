# 07 Patching

Pi-Stone keeps a picture of which updates and CVEs are pending on each host, and gives you recipes to install them in a controlled order. It never installs updates by itself: a person or a schedule you made starts every change.

## The cycle
```
 scan (daily, automatic)  →  Patching page  →  plan  →  software-only upgrade  →  check  →  kernel upgrade  →  reboot (you)
 linux.os.cve-scan           pending + CVEs     pick      linux.os.upgrade-software            linux.os.upgrade
 freebsd.os.cve-scan                            hosts     freebsd.os.upgrade-software          freebsd.os.upgrade
```

1. **Scan.** The first time `linux.os.cve-scan` (and `freebsd.os.cve-scan`) is stored, the server makes a daily schedule on **all approved hosts of that OS** that fit at run time. A host that enrolls later is included from the next run. Hosts waiting for approval and offline hosts are skipped. It refreshes the package lists and installs nothing. Edit, pause or delete the schedule on the Jobs page; a deleted one is not made again.
2. **Patching page.** Shows per host the pending updates, the security ones, the CVEs with a fix, and how old the package lists are (a warning after 7 days). It also shows whether the OS release still gets free security updates.
3. **Plan.** Pick hosts and press **Plan update…**, or patch only the CVE fixes (**Patch…**, **Patch CVEs only**).
4. **Software update without kernel.** Run `<os>.os.upgrade-software`. Packages upgrade; the kernel is left out; **nothing reboots**. A package's own service may restart when the package does. The last cell fails if software updates are still pending, and prints the running kernel and the kernel updates left.
5. **Kernel and base update.** Plan it for a quiet window and run `<os>.os.upgrade`. It installs everything pending (FreeBSD: also `freebsd-update fetch install` for base and kernel), says **"reboot required"** when a new kernel is installed, and updates the agent. It does **not** reboot the host.
6. **Reboot.** You reboot the host in your own way. The agent reconnects. Run `get-facts` or look at the Hosts page to confirm the new kernel.

## Update with or without a restart
| Recipe | Kernel | Reboot | Services |
|---|---|---|---|
| `<os>.os.upgrade-software` | not installed | never | restart only if a package does it; needrestart only lists |
| `<os>.os.patch-cves` | only if named in the list | never | as above |
| `<os>.os.upgrade` | installed | never; the job says if one is needed | may restart |

No built-in recipe reboots a host.

## CVE data
- **apt hosts (Debian, Ubuntu):** the agent runs `apt list --upgradable` at start, every 10 minutes and after each job. It only reads lists, so they are as new as the last `apt update` (the scan does that).
- **rpm hosts (RHEL family):** `dnf -q -C check-update` (cache only). There is no security pocket on rpm hosts, so Security stays 0.
- **rpm hosts with SELinux enforcing:** the recipes that run `dnf upgrade` stop before `dnf` when the agent was installed before 0.8.55 and still has `NoNewPrivileges` (see [14 Troubleshooting](14-troubleshooting.md)). They tell you the command that fixes the unit. This protects the host from a half-finished update.
- **FreeBSD:** `pkg version` and `pkg audit` (VuXML) on installed packages and the base system. Run `freebsd.os.cve-scan` first (`pkg audit -F`).
- **OSV (opt-in):** with `cve.osv: true` the server asks [OSV.dev](https://osv.dev) which advisories affect each installed package version (Ubuntu, Debian, AlmaLinux, Rocky). It sends package names, versions and the OS release, nothing else. Off by default. Patching then lists CVEs with a fix, with severity and known-exploited flags.
- **Release support:** Patching says when an OS release no longer gets free security updates. The dates are a table in `internal/server/ossupport.go`; a new release needs a line there.

## Schedules
```sh
pi-stonectl job create --recipe linux.os.upgrade-software --host <id> --at 2026-12-01T03:00:00Z --every 24h --name nightly-software
pi-stonectl schedule list | pause ID | resume ID | delete ID
```
The server creates the jobs when a schedule is due, through the same path as a manual job, so all checks and the audit apply then. The recipe version is pinned, the acknowledgement for a real run is given when you create the schedule, at least 5 minutes between repeats, up to 100 schedules. A server that was down skips the runs it missed. A failure (host offline, recipe no longer verified) shows on the schedule.

## Safe rollout
One job is made per host. Name several hosts by repeating the flag: `--host <id> --host <id>`; a comma list is not split.

1. Run the scan and read Patching.
2. Dry run `upgrade-software` on one host, then apply on it.
3. Check the host, then roll out to a label (`--label role=web`).
4. Kernel updates last, one group at a time, with a snapshot.

Not covered: Alpine hosts, CVEs in packages with no pending update, FreeBSD release upgrades (`freebsd-update -r`), release upgrades on Linux.
