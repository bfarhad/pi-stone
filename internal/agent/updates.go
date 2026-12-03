package agent

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const (
	updatesEach  = 10 * time.Minute
	updatesMax   = 500  // about 120 KiB of JSON
	installedMax = 6000 // about 400 KiB; with the pending list the heartbeat stays under the server's 1 MiB limit
)

// collectUpdates lists pending updates from apt's package lists (Debian, Ubuntu). It reads only: no apt update.
// nil when apt fails.
func collectUpdates(ctx context.Context) *proto.Updates {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "apt", "list", "--upgradable")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	u := &proto.Updates{Manager: "apt", Collected: time.Now().UTC(), Packages: parseAptUpgradable(string(out))}
	if fi, err := os.Stat("/var/lib/apt/lists"); err == nil {
		u.ListsUpdated = fi.ModTime().UTC() // apt update replaces files there
	}
	if out, err := exec.CommandContext(ctx, "dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n").Output(); err == nil {
		u.Installed = parseDpkgInstalled(string(out))
	}
	if len(u.Packages) == 0 {
		return u
	}
	args := []string{"-W", "-f", "${Package}\t${source:Package}\t${source:Version}\n"}
	for _, p := range u.Packages {
		args = append(args, p.Name)
	}
	src := map[string][2]string{}
	if out, err := exec.CommandContext(ctx, "dpkg-query", args...).Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if f := strings.Split(l, "\t"); len(f) == 3 {
				src[f[0]] = [2]string{f[1], f[2]}
			}
		}
	}
	for i := range u.Packages {
		if s, ok := src[u.Packages[i].Name]; ok {
			u.Packages[i].Source, u.Packages[i].SourceVersion = s[0], s[1]
		}
	}
	return u
}

// parseDpkgInstalled keeps installed packages ("ii") as source name and version, once per source.
func parseDpkgInstalled(out string) []proto.InstalledPackage {
	seen, ps := map[string]bool{}, []proto.InstalledPackage{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "\t")
		if len(f) != 3 || !strings.HasPrefix(f[0], "ii") || f[1] == "" || f[2] == "" || seen[f[1]+" "+f[2]] {
			continue
		}
		seen[f[1]+" "+f[2]] = true
		if ps = append(ps, proto.InstalledPackage{Name: f[1], Version: f[2]}); len(ps) == installedMax {
			break
		}
	}
	return ps
}

// collectRPM lists installed rpm packages for advisories (AlmaLinux, Rocky Linux) and the pending updates dnf knows
// from its cache (dnf -C: no download; linux.os.cve-scan refreshes the cache with dnf makecache).
func collectRPM(ctx context.Context) *proto.Updates {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n").Output()
	if err != nil {
		return nil
	}
	u := &proto.Updates{Manager: "rpm", Collected: time.Now().UTC(), Packages: []proto.PendingUpdate{}, Installed: []proto.InstalledPackage{}}
	inst := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if n, v, ok := strings.Cut(l, "\t"); ok && n != "" && n != "gpg-pubkey" && len(u.Installed) < installedMax {
			u.Installed = append(u.Installed, proto.InstalledPackage{Name: n, Version: v})
			inst[n] = v
		}
	}
	cmd := exec.CommandContext(ctx, "dnf", "-q", "-C", "check-update")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err = cmd.Output()
	if ee, ok := err.(*exec.ExitError); err != nil && (!ok || ee.ExitCode() != 100) { // 100: updates are available
		return u // no dnf or no cache yet: no pending list, as before 0.8.50
	}
	u.Packages = parseDnfCheckUpdate(string(out), inst)
	for _, m := range globs("/var/cache/dnf/*/repodata/repomd.xml") {
		if fi, err := os.Stat(m); err == nil && fi.ModTime().After(u.ListsUpdated) {
			u.ListsUpdated = fi.ModTime().UTC()
		}
	}
	return u
}

func globs(patterns ...string) []string {
	var out []string
	for _, p := range patterns {
		m, _ := filepath.Glob(p)
		out = append(out, m...)
	}
	return out
}

// parseDnfCheckUpdate reads lines like "openssl.x86_64   1:3.0.7-25.el9_3   baseos". Advisories name binary packages on
// rpm hosts, so a package is its own source. It stops at "Obsoleting Packages".
func parseDnfCheckUpdate(out string, inst map[string]string) []proto.PendingUpdate {
	ps := []proto.PendingUpdate{}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "Obsoleting") {
			break
		}
		f := strings.Fields(l)
		if len(f) != 3 || len(ps) >= updatesMax {
			continue
		}
		dot := strings.LastIndexByte(f[0], '.')
		if dot <= 0 {
			continue
		}
		n := f[0][:dot]
		ps = append(ps, proto.PendingUpdate{Name: n, Installed: inst[n], Candidate: f[1], Source: n, SourceVersion: inst[n]})
	}
	return ps
}

// parseAptUpgradable reads lines like "libc6/noble-updates,noble-security 2.39-0ubuntu8.12 amd64 [upgradable from: 2.39-0ubuntu8.9]".
func parseAptUpgradable(out string) []proto.PendingUpdate {
	ps := []proto.PendingUpdate{}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() && len(ps) < updatesMax {
		name, rest, ok := strings.Cut(sc.Text(), "/")
		f := strings.Fields(rest)
		if !ok || len(f) < 3 {
			continue // "Listing..." and warnings
		}
		_, from, _ := strings.Cut(rest, "[upgradable from: ")
		ps = append(ps, proto.PendingUpdate{Name: name, Candidate: f[1], Installed: strings.TrimSuffix(from, "]"), Security: strings.Contains(f[0], "-security")})
	}
	return ps
}

// updatesLoop collects pending updates at start, every updatesEach and after each job, and hands a new list
// to the next heartbeat.
func (a *agent) updatesLoop(ctx context.Context) {
	collect := collectUpdates
	switch a.facts.PackageManager { // facts name the tool found
	case "apt-get":
	case "dnf", "yum":
		collect = collectRPM
	case "pkg":
		collect = collectPkg
	default:
		return
	}
	for ctx.Err() == nil {
		if u := collect(ctx); u != nil {
			a.updates.Store(u)
			a.heartbeat(ctx)
		}
		select {
		case <-ctx.Done():
		case <-a.updatesNow:
		case <-time.After(updatesEach):
		}
	}
}
