package agent

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// FreeBSD: installed packages and pending updates from pkg, advisories from pkg audit (VuXML). It reads only: the
// freebsd.os.cve-scan recipe refreshes the catalog (pkg update) and the vulnerability database (pkg audit -F).

const advisoriesMax = 2000

// collectPkg reads pkg. nil when pkg fails.
func collectPkg(ctx context.Context) *proto.Updates {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "pkg", "query", "%n\t%v").Output()
	if err != nil {
		return nil
	}
	u := &proto.Updates{Manager: "pkg", Collected: time.Now().UTC(), Packages: []proto.PendingUpdate{}, Installed: []proto.InstalledPackage{}}
	for _, l := range strings.Split(string(out), "\n") {
		if n, v, ok := strings.Cut(l, "\t"); ok && n != "" && len(u.Installed) < installedMax {
			u.Installed = append(u.Installed, proto.InstalledPackage{Name: n, Version: v})
		}
	}
	if fi, err := os.Stat("/var/db/pkg/repos"); err == nil {
		u.ListsUpdated = fi.ModTime().UTC()
	}
	cmd := exec.CommandContext(ctx, "pkg", "version", "-vURL=")
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := cmd.Output(); err == nil {
		u.Packages = parsePkgVersion(string(out))
	}
	base, kern := baseVersion(runCmd("freebsd-version", "-u")), baseVersion(runCmd("freebsd-version", "-k"))
	var args []string
	if base != "" && kern != "" {
		args = []string{"FreeBSD-" + base, "FreeBSD-kernel-" + kern}
	}
	advs := pkgAudit(ctx, nil)
	if advs == nil {
		return u // no vulnerability database yet: freebsd.os.cve-scan fetches it
	}
	advs = append(advs, pkgAudit(ctx, args)...)
	// A pending update fixes an advisory when pkg audit no longer lists it for the candidate version.
	cand := map[string]string{}
	var cargs []string
	for _, p := range u.Packages {
		cand[p.Name] = p.Candidate
	}
	for _, a := range advs {
		if c := cand[a.Package]; c != "" {
			cargs = append(cargs, a.Package+"-"+c)
		}
	}
	still := map[string]bool{}
	if len(cargs) > 0 {
		for _, a := range pkgAudit(ctx, cargs) {
			still[a.Package+" "+a.ID] = true
		}
	}
	sec := map[string]bool{}
	for i := range advs {
		a := &advs[i]
		if a.Package == "FreeBSD" || a.Package == "FreeBSD-kernel" {
			a.FixedByUpdate = a.Fixed != "" // freebsd-update installs the release's latest patch level
		} else {
			a.FixedByUpdate = cand[a.Package] != "" && !still[a.Package+" "+a.ID]
		}
		sec[a.Package] = sec[a.Package] || a.FixedByUpdate
	}
	for i := range u.Packages {
		u.Packages[i].Security = sec[u.Packages[i].Name]
	}
	u.Advisories = advs[:min(len(advs), advisoriesMax)]
	return u
}

// baseVersion turns freebsd-version output (14.5-RELEASE-p3) into the version VuXML uses for the base system (14.5_3).
func baseVersion(v string) string {
	rel, rest, ok := strings.Cut(v, "-")
	if !ok || rel == "" {
		return ""
	}
	if _, p, ok := strings.Cut(rest, "-p"); ok && p != "" {
		return rel + "_" + p
	}
	return rel
}

// pkgVersionLine reads "curl-8.4.0   <   needs updating (remote has 8.11.1)".
var pkgVersionLine = regexp.MustCompile(`^(\S+)-(\S+)\s+<\s+needs updating \(remote has (\S+)\)`)

func parsePkgVersion(out string) []proto.PendingUpdate {
	ps := []proto.PendingUpdate{}
	for _, l := range strings.Split(out, "\n") {
		if m := pkgVersionLine.FindStringSubmatch(l); m != nil && len(ps) < updatesMax {
			ps = append(ps, proto.PendingUpdate{Name: m[1], Installed: m[2], Candidate: m[3]})
		}
	}
	return ps
}

// pkgAudit runs pkg audit on the installed packages (args nil) or on name-version args. nil when pkg audit gives no
// report, for example before the vulnerability database is fetched.
func pkgAudit(ctx context.Context, args []string) []proto.HostAdvisory {
	cmd := exec.CommandContext(ctx, "pkg", append([]string{"audit", "-q", "--raw=json-compact"}, args...)...)
	out, _ := cmd.Output() // exit 1 when a package is vulnerable
	return parsePkgAudit(out, func(a, b string) int {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		o, _ := exec.CommandContext(c, "pkg", "version", "-t", a, b).Output()
		switch strings.TrimSpace(string(o)) {
		case "<":
			return -1
		case ">":
			return 1
		}
		return 0
	})
}

type pkgAuditReport struct {
	Packages map[string]struct {
		Version string `json:"version"`
		Issues  []struct {
			Affected    []string `json:"Affected versions"`
			Description string   `json:"description"`
			CVE         []string `json:"cve"`
			URL         string   `json:"url"`
		} `json:"issues"`
	} `json:"packages"`
}

var vuxmlID = regexp.MustCompile(`/freebsd/([0-9a-f-]{36})\.html$`)

// parsePkgAudit reads the report; cmp compares two FreeBSD package versions like pkg version -t.
func parsePkgAudit(out []byte, cmp func(a, b string) int) []proto.HostAdvisory {
	var r pkgAuditReport
	if json.Unmarshal(out, &r) != nil {
		return nil
	}
	advs := []proto.HostAdvisory{}
	for name, p := range r.Packages {
		for _, is := range p.Issues {
			a := proto.HostAdvisory{Package: name, Installed: p.Version, CVEs: is.CVE, Summary: is.Description, URL: is.URL, Fixed: fixedOf(is.Affected, p.Version, cmp)}
			if m := vuxmlID.FindStringSubmatch(is.URL); m != nil {
				a.ID = m[1]
			} else {
				a.ID = is.URL
			}
			advs = append(advs, a)
		}
	}
	return advs
}

// fixedOf takes the fixed version from the VuXML range that holds the installed version: ranges look like "< 8.5.0" or
// ">= 14.5 : < 14.5_4", one per branch. "" when that range has no "<" bound (no fix yet).
func fixedOf(ranges []string, installed string, cmp func(a, b string) int) string {
	if len(ranges) == 1 { // pkg audit listed the package, so the installed version is in this one: no comparing
		for _, part := range strings.Split(ranges[0], ":") {
			if f := strings.Fields(part); len(f) == 2 && f[0] == "<" {
				return f[1]
			}
		}
		return ""
	}
	for _, r := range ranges {
		in, fixed := true, ""
		for _, part := range strings.Split(r, ":") {
			f := strings.Fields(part)
			if len(f) != 2 {
				continue
			}
			c := cmp(installed, f[1])
			switch f[0] {
			case "<":
				in, fixed = in && c < 0, f[1]
			case "<=":
				in = in && c <= 0
			case ">":
				in = in && c > 0
			case ">=":
				in = in && c >= 0
			case "=":
				in = in && c == 0
			}
		}
		if in {
			return fixed
		}
	}
	return ""
}
