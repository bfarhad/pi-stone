package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/recipe"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Patching: the installed packages and pending updates agents report, and with cve.osv on, the advisories that
// affect the installed versions (OSV.dev), marked when CISA lists the CVE as known exploited (KEV).

const (
	cveFirstWait = 30 * time.Second
	cveSyncEach  = 15 * time.Minute
	cveRecheck   = 6 * time.Hour // a package version is asked again after this
	kevRefresh   = 24 * time.Hour
	osvMaxBody   = 16 << 20
	osvMaxPages  = 10
	osvBatch     = 1000 // the most queries OSV takes in one querybatch call
)

type osvKey struct{ Eco, Name, Version string }

// advisory is one OSV record as it applies to one package of one ecosystem.
type advisory struct {
	ID, CVE, Summary, Severity, Fixed string // Fixed: first fixed version of the package; "" when there is none yet
}

// shortcut: the cache is memory only; after a restart every package version is asked again (one call each).
type cveState struct {
	osvURL, kevURL string // tests point these at a fake
	client         *http.Client

	mu     sync.Mutex
	asked  map[osvKey]time.Time
	advs   map[osvKey][]advisory
	kev    map[string]bool
	kevAt  time.Time
	synced time.Time
	err    string
}

func (c *cveState) init() {
	c.osvURL = "https://api.osv.dev"
	c.kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	c.client = &http.Client{Timeout: time.Minute}
	c.asked, c.advs = map[osvKey]time.Time{}, map[osvKey][]advisory{}
}

var ubuntuVersion, debianVersion = regexp.MustCompile(`^(\d\d)\.(04|10)$`), regexp.MustCompile(`^(\d+)`)

// osvEcosystem is the OSV ecosystem of a host's release; "" when OSV has no apt advisories for it.
func osvEcosystem(f proto.Facts) string {
	switch {
	case f.OSName == "Ubuntu" && ubuntuVersion.MatchString(f.OSVersion):
		m := ubuntuVersion.FindStringSubmatch(f.OSVersion)
		if y, _ := strconv.Atoi(m[1]); y%2 == 0 && m[2] == "04" {
			return "Ubuntu:" + f.OSVersion + ":LTS"
		}
		return "Ubuntu:" + f.OSVersion
	case strings.HasPrefix(f.OSName, "Debian") && debianVersion.MatchString(f.OSVersion):
		return "Debian:" + debianVersion.FindString(f.OSVersion)
	case (f.OSName == "AlmaLinux" || f.OSName == "Rocky Linux") && debianVersion.MatchString(f.OSVersion):
		return f.OSName + ":" + debianVersion.FindString(f.OSVersion)
	}
	return ""
}

// hostPackages are the package versions of a host that advisories name: the whole inventory when the agent sends one,
// else the source packages of its pending updates (agents before 0.8.38).
func hostPackages(h store.Host, eco string) []osvKey {
	u := h.Updates
	if eco == "" || u == nil {
		return nil
	}
	var ks []osvKey
	seen := map[osvKey]bool{}
	add := func(n, v string) {
		if k := (osvKey{eco, n, v}); n != "" && v != "" && !seen[k] {
			seen[k] = true
			ks = append(ks, k)
		}
	}
	for _, p := range u.Installed {
		add(p.Name, p.Version)
	}
	for _, p := range u.Packages {
		add(p.Source, p.SourceVersion)
	}
	return ks
}

// allHosts lists every host that is not revoked.
func (s *Server) allHosts(ctx context.Context) ([]store.Host, error) {
	var out []store.Host
	for after := int64(0); ; {
		hs, err := s.st.ListHosts(ctx, store.HostFilter{}, after, 500)
		if err != nil {
			return nil, err
		}
		for _, h := range hs {
			if !h.Revoked {
				out = append(out, h)
			}
		}
		if len(hs) < 500 {
			return out, nil
		}
		after = hs[len(hs)-1].Seq
	}
}

// cveLoop keeps the advisory cache current while cve.osv is on.
func (s *Server) cveLoop(ctx context.Context) {
	if !s.cfg.Spec.CVE.OSV {
		return
	}
	for wait := cveFirstWait; ; wait = cveSyncEach {
		select {
		case <-ctx.Done():
			return
		case <-s.closing:
			return
		case <-time.After(wait):
		}
		if err := s.syncCVE(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("CVE lookup failed", "error", err.Error())
		}
	}
}

// syncCVE asks OSV about package versions not asked within cveRecheck and refreshes the KEV list once a day.
func (s *Server) syncCVE(ctx context.Context) error {
	c := &s.cve
	hosts, err := s.allHosts(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	var todo []osvKey
	seen := map[osvKey]bool{}
	c.mu.Lock()
	for _, h := range hosts {
		for _, k := range hostPackages(h, osvEcosystem(h.Facts)) {
			if !seen[k] && now.Sub(c.asked[k]) > cveRecheck {
				c.asked[k] = now // also marks it while asking, so a failure waits for the next recheck
				todo = append(todo, k)
			}
			seen[k] = true
		}
	}
	for k := range c.advs { // versions no host reports any more
		if !seen[k] {
			delete(c.advs, k)
			delete(c.asked, k)
		}
	}
	kevDue := now.Sub(c.kevAt) > kevRefresh
	c.mu.Unlock()

	var errs []string
	if kevDue {
		if kev, err := c.fetchKEV(ctx); err != nil {
			errs = append(errs, "KEV: "+err.Error())
		} else {
			c.mu.Lock()
			c.kev, c.kevAt = kev, now
			c.mu.Unlock()
		}
	}
	// One batch call per osvBatch packages finds the few with advisories; only those are asked for details.
	var hit []osvKey
	for i := 0; i < len(todo) && ctx.Err() == nil; i += osvBatch {
		part := todo[i:min(i+osvBatch, len(todo))]
		has, err := c.batch(ctx, part)
		if err != nil {
			errs = append(errs, "OSV: "+err.Error())
			c.mu.Lock()
			for _, k := range part {
				delete(c.asked, k)
			}
			c.mu.Unlock()
			continue
		}
		c.mu.Lock()
		for j, k := range part {
			if has[j] {
				hit = append(hit, k)
			} else {
				c.advs[k] = []advisory{}
			}
		}
		c.mu.Unlock()
	}
	for _, k := range hit {
		advs, err := c.query(ctx, k)
		if err != nil {
			errs = append(errs, "OSV: "+err.Error())
			c.mu.Lock()
			delete(c.asked, k) // ask again at the next sync
			c.mu.Unlock()
			if ctx.Err() != nil {
				break
			}
			continue
		}
		c.mu.Lock()
		c.advs[k] = advs
		c.mu.Unlock()
	}
	c.mu.Lock()
	c.synced, c.err = now, strings.Join(errs[:min(len(errs), 3)], "; ")
	c.mu.Unlock()
	if len(errs) > 0 {
		return fmt.Errorf("%d lookups failed, first: %s", len(errs), errs[0])
	}
	return nil
}

type osvVuln struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Urgency string `json:"urgency"` // Debian
		} `json:"ecosystem_specific"`
	} `json:"affected"`
}

// batch asks OSV which of up to osvBatch package versions have any advisory (ids only).
func (c *cveState) batch(ctx context.Context, ks []osvKey) ([]bool, error) {
	qs := make([]map[string]any, len(ks))
	for i, k := range ks {
		qs[i] = map[string]any{"package": map[string]string{"ecosystem": k.Eco, "name": k.Name}, "version": k.Version}
	}
	var resp struct {
		Results []struct {
			Vulns     []struct{} `json:"vulns"`
			NextToken string     `json:"next_page_token"`
		} `json:"results"`
	}
	if err := c.call(ctx, "POST", c.osvURL+"/v1/querybatch", map[string]any{"queries": qs}, &resp); err != nil {
		return nil, err
	}
	if len(resp.Results) != len(ks) {
		return nil, fmt.Errorf("querybatch: %d results for %d queries", len(resp.Results), len(ks))
	}
	has := make([]bool, len(ks))
	for i, r := range resp.Results {
		has[i] = len(r.Vulns) > 0 || r.NextToken != ""
	}
	return has, nil
}

// query asks OSV which advisories affect one package version.
func (c *cveState) query(ctx context.Context, k osvKey) ([]advisory, error) {
	advs := []advisory{}
	token := ""
	for page := 0; page < osvMaxPages; page++ {
		body := map[string]any{"package": map[string]string{"ecosystem": k.Eco, "name": k.Name}, "version": k.Version}
		if token != "" {
			body["page_token"] = token
		}
		var resp struct {
			Vulns     []osvVuln `json:"vulns"`
			NextToken string    `json:"next_page_token"`
		}
		if err := c.call(ctx, "POST", c.osvURL+"/v1/query", body, &resp); err != nil {
			return nil, err
		}
		for _, v := range resp.Vulns {
			advs = append(advs, v.advisory(k))
		}
		if token = resp.NextToken; token == "" {
			break
		}
	}
	return advs, nil
}

func (v osvVuln) advisory(k osvKey) advisory {
	a := advisory{ID: cleanStr(v.ID, 80), Severity: "unknown"}
	cves := map[string]bool{}
	for _, id := range append(append([]string{v.ID}, v.Upstream...), v.Aliases...) {
		if strings.HasPrefix(id, "CVE-") {
			cves[id] = true
		}
	}
	for id := range cves {
		if len(cves) == 1 { // a notice that bundles several CVEs (USN, DSA) keeps its own id
			a.CVE = cleanStr(id, 40)
		}
	}
	sum := v.Summary
	if sum == "" {
		sum, _, _ = strings.Cut(strings.TrimSpace(v.Details), "\n")
	}
	a.Summary = cleanStr(sum, 200)
	for _, sv := range v.Severity {
		if sv.Type == "Ubuntu" {
			a.Severity = cleanStr(sv.Score, 20)
		}
	}
	for _, af := range v.Affected {
		if af.Package.Ecosystem != k.Eco || af.Package.Name != k.Name {
			continue
		}
		if u := af.EcosystemSpecific.Urgency; u != "" && a.Severity == "unknown" {
			a.Severity = cleanStr(u, 20)
		}
		for _, r := range af.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" && (a.Fixed == "" || debVerCmp(f, a.Fixed) < 0) {
					a.Fixed = cleanStr(f, 128)
				}
			}
		}
	}
	return a
}

func (c *cveState) fetchKEV(ctx context.Context) (map[string]bool, error) {
	var resp struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := c.call(ctx, "GET", c.kevURL, nil, &resp); err != nil {
		return nil, err
	}
	if len(resp.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("empty list")
	}
	kev := make(map[string]bool, len(resp.Vulnerabilities))
	for _, v := range resp.Vulnerabilities {
		kev[v.CVE] = true
	}
	return kev, nil
}

func (c *cveState) call(ctx context.Context, method, url string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: HTTP %d", method, req.URL.Host, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, osvMaxBody)).Decode(out)
}

var severityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "negligible": 1, "unimportant": 1}

type patchHost struct {
	ID           string                `json:"id"`
	Name         string                `json:"name"`
	OS           string                `json:"os"`
	Supported    bool                  `json:"cve_supported"` // OSV has advisories for this release, or the host reports its own (pkg audit)
	HostOS       string                `json:"host_os"`       // linux or freebsd: the recipes for it are <host_os>.os.patch-cves and <host_os>.os.upgrade
	OSSupport    *osSupportView        `json:"os_support"`    // security support of the release; null when unknown
	Manager      string                `json:"manager,omitempty"`
	Installed    int                   `json:"installed"`    // packages in the inventory; 0 before agent 0.8.38
	CVEs         int                   `json:"cves"`         // advisories with a fix that affect this host
	Unfixed      int                   `json:"cves_unfixed"` // advisories that affect it with no fix yet
	Collected    *time.Time            `json:"collected"`
	ListsUpdated *time.Time            `json:"lists_updated"`
	Pending      int                   `json:"pending"`
	Security     int                   `json:"security"`
	Packages     []proto.PendingUpdate `json:"packages"`
	Vulnerable   []string              `json:"vulnerable"` // name=fixed (FreeBSD: name) of pending updates that fix a CVE: the PACKAGES of <host_os>.os.patch-cves
}

type vulnHost struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Package       string `json:"package"`
	Installed     string `json:"installed"`
	Candidate     string `json:"candidate,omitempty"`
	FixedByUpdate bool   `json:"fixed_by_update"` // the pending candidate is at least the fixed version
}

type vulnRow struct {
	ID       string     `json:"id"`
	CVE      string     `json:"cve,omitempty"`
	Summary  string     `json:"summary"`
	Severity string     `json:"severity"`
	KEV      bool       `json:"kev"`
	Source   string     `json:"source"`
	Fixed    string     `json:"fixed"`         // first fixed version; "" when there is no fix yet
	URL      string     `json:"url,omitempty"` // the advisory page when it is not on OSV (FreeBSD VuXML)
	Hosts    []vulnHost `json:"hosts"`
}

// withEpoch gives an advisory's fixed version, a source version, the epoch of the binary version: bsdutils is
// 1:2.34-0.1ubuntu9.6 while its source util-linux is 2.34-0.1ubuntu9.6, and an epoch outranks the rest of a version.
func withEpoch(fixed, bin string) string {
	if e, _, ok := strings.Cut(bin, ":"); ok && fixed != "" && !strings.Contains(fixed, ":") {
		return e + ":" + fixed
	}
	return fixed
}

// pkgArg is a package name or version linux.os.patch-cves accepts; the names come from hosts and the versions from OSV.
var pkgArg = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:_-]*$`)

// getPatching is GET /v1/patching: pending updates per host, and with cve.osv on the advisories of installed
// packages, split into those with a fixed version (vulns) and those without one yet (unfixed).
func (s *Server) getPatching(w http.ResponseWriter, r *http.Request, _ actor) error {
	hosts, err := s.allHosts(r.Context())
	if err != nil {
		return err
	}
	c := &s.cve
	c.mu.Lock()
	defer c.mu.Unlock()
	rows, now := []patchHost{}, s.now()
	vulns := map[string]*vulnRow{}
	for _, h := range hosts {
		eco := osvEcosystem(h.Facts)
		ph := patchHost{ID: h.ID, Name: h.Name, OS: strings.TrimSpace(h.Facts.OSName + " " + h.Facts.OSVersion), Supported: eco != "", HostOS: recipe.HostOS(h.Facts), OSSupport: osSupportOf(h.Facts, now), Packages: []proto.PendingUpdate{}}
		pend := map[string][]proto.PendingUpdate{} // source package -> its pending binary updates
		fixes := map[string]string{}               // binary package -> highest fixed version its pending update brings
		if u := h.Updates; u != nil {
			ph.Manager, ph.Installed = u.Manager, len(u.Installed)
			if u.Manager != "rpm" || !u.ListsUpdated.IsZero() { // rpm agents before 0.8.50 read no pending list: nothing to show as collected
				ph.Collected, ph.ListsUpdated, ph.Packages, ph.Pending = &u.Collected, &u.ListsUpdated, u.Packages, len(u.Packages)
			} else {
				ph.Collected = &u.Collected
			}
			for _, p := range u.Packages {
				if p.Security {
					ph.Security++
				}
				pend[p.Source] = append(pend[p.Source], p)
			}
		}
		for _, k := range hostPackages(h, eco) {
			for _, a := range c.advs[k] {
				key := a.ID + "\x00" + k.Eco + "\x00" + k.Name // per release: the fixed version differs between them
				v := vulns[key]
				if v == nil {
					v = &vulnRow{ID: a.ID, CVE: a.CVE, Summary: a.Summary, Severity: a.Severity, KEV: c.kev[a.CVE], Source: k.Name, Fixed: a.Fixed}
					vulns[key] = v
				}
				vh := vulnHost{ID: h.ID, Name: h.Name, Package: k.Name, Installed: k.Version}
				if ps := pend[k.Name]; len(ps) > 0 {
					names := make([]string, len(ps))
					for i, p := range ps {
						names[i] = p.Name
					}
					// The candidate is a binary version and Fixed a source version; they match for most packages.
					vh.Package, vh.Candidate = strings.Join(names, ", "), ps[0].Candidate
					vh.FixedByUpdate = a.Fixed != "" && debVerCmp(ps[0].Candidate, withEpoch(a.Fixed, ps[0].Candidate)) >= 0
					for _, p := range ps {
						f := withEpoch(a.Fixed, p.Candidate)
						if a.Fixed != "" && debVerCmp(p.Candidate, f) >= 0 && pkgArg.MatchString(p.Name) && pkgArg.MatchString(f) && (fixes[p.Name] == "" || debVerCmp(f, fixes[p.Name]) > 0) {
							fixes[p.Name] = f
						}
					}
				}
				if n := len(v.Hosts); n == 0 || v.Hosts[n-1].ID != h.ID {
					v.Hosts = append(v.Hosts, vh)
					if a.Fixed != "" {
						ph.CVEs++
					} else {
						ph.Unfixed++
					}
				}
			}
		}
		if u := h.Updates; u != nil && u.Manager == "pkg" {
			ph.Supported = true
			for _, a := range u.Advisories {
				cve := ""
				if len(a.CVEs) == 1 {
					cve = a.CVEs[0]
				}
				fixed := a.Fixed
				if fixed == "" && a.FixedByUpdate {
					fixed = "pending update"
				}
				key := a.ID + "\x00FreeBSD\x00" + a.Package
				v := vulns[key]
				if v == nil {
					v = &vulnRow{ID: a.ID, CVE: cve, Summary: a.Summary, Severity: "unknown", KEV: c.kev[cve], Source: a.Package, Fixed: fixed, URL: a.URL}
					vulns[key] = v
				}
				vh := vulnHost{ID: h.ID, Name: h.Name, Package: a.Package, Installed: a.Installed, FixedByUpdate: a.FixedByUpdate}
				for _, p := range u.Packages {
					if p.Name == a.Package {
						vh.Candidate = p.Candidate
					}
				}
				if a.FixedByUpdate && pkgArg.MatchString(a.Package) {
					fixes[a.Package] = "" // pkg upgrade takes names
				}
				if n := len(v.Hosts); n == 0 || v.Hosts[n-1].ID != h.ID {
					v.Hosts = append(v.Hosts, vh)
					if fixed != "" {
						ph.CVEs++
					} else {
						ph.Unfixed++
					}
				}
			}
		}
		ph.Vulnerable = make([]string, 0, len(fixes))
		for n, v := range fixes {
			if v != "" {
				n += "=" + v
			}
			ph.Vulnerable = append(ph.Vulnerable, n)
		}
		sort.Strings(ph.Vulnerable)
		rows = append(rows, ph)
	}
	list, unfixed := make([]*vulnRow, 0, len(vulns)), []*vulnRow{}
	for _, v := range vulns {
		if v.Fixed == "" {
			unfixed = append(unfixed, v)
		} else {
			list = append(list, v)
		}
	}
	for _, l := range [][]*vulnRow{list, unfixed} {
		sort.Slice(l, func(i, j int) bool {
			a, b := l[i], l[j]
			if a.KEV != b.KEV {
				return a.KEV
			}
			if ra, rb := severityRank[a.Severity], severityRank[b.Severity]; ra != rb {
				return ra > rb
			}
			if len(a.Hosts) != len(b.Hosts) {
				return len(a.Hosts) > len(b.Hosts)
			}
			return a.ID+a.Source < b.ID+b.Source
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].Security > rows[j].Security || rows[i].Security == rows[j].Security && rows[i].Pending > rows[j].Pending
	})
	osv := map[string]any{"enabled": s.cfg.Spec.CVE.OSV, "kev_entries": len(c.kev), "unfixed_advisories": len(unfixed)}
	if !c.synced.IsZero() {
		osv["synced"] = c.synced
	}
	if c.err != "" {
		osv["error"] = c.err
	}
	writeJSON(w, http.StatusOK, map[string]any{"osv": osv, "hosts": rows, "vulns": list[:min(len(list), 500)], "unfixed": unfixed[:min(len(unfixed), 500)]})
	return nil
}

// cleanUpdates bounds what an agent sends before it is stored with the host.
func cleanUpdates(u *proto.Updates, now time.Time) *proto.Updates {
	out := &proto.Updates{Manager: cleanStr(u.Manager, 16), Collected: u.Collected.UTC(), ListsUpdated: u.ListsUpdated.UTC(), Packages: []proto.PendingUpdate{}}
	for _, t := range []*time.Time{&out.Collected, &out.ListsUpdated} {
		if t.After(now) {
			*t = now
		}
	}
	for _, p := range u.Packages[:min(len(u.Packages), 500)] {
		out.Packages = append(out.Packages, proto.PendingUpdate{Name: cleanStr(p.Name, 128), Installed: cleanStr(p.Installed, 128), Candidate: cleanStr(p.Candidate, 128),
			Security: p.Security, Source: cleanStr(p.Source, 128), SourceVersion: cleanStr(p.SourceVersion, 128)})
	}
	for _, a := range u.Advisories[:min(len(u.Advisories), 2000)] {
		if a.ID == "" || a.Package == "" {
			continue
		}
		ca := proto.HostAdvisory{ID: cleanStr(a.ID, 80), Package: cleanStr(a.Package, 128), Installed: cleanStr(a.Installed, 128), Summary: cleanStr(a.Summary, 200),
			Fixed: cleanStr(a.Fixed, 128), FixedByUpdate: a.FixedByUpdate}
		if strings.HasPrefix(a.URL, "https://") {
			ca.URL = cleanStr(a.URL, 300)
		}
		for _, c := range a.CVEs[:min(len(a.CVEs), 20)] {
			if strings.HasPrefix(c, "CVE-") {
				ca.CVEs = append(ca.CVEs, cleanStr(c, 40))
			}
		}
		out.Advisories = append(out.Advisories, ca)
	}
	// shortcut: the inventory lives in the host record, which every heartbeat and poll rewrites; move it to its own
	// bucket when fleets pass about 100 hosts.
	for _, p := range u.Installed[:min(len(u.Installed), 6000)] {
		if n, v := cleanStr(p.Name, 128), cleanStr(p.Version, 128); n != "" && v != "" {
			out.Installed = append(out.Installed, proto.InstalledPackage{Name: n, Version: v})
		}
	}
	return out
}

// debVerCmp compares two Debian versions like dpkg: <0, 0 or >0.
func debVerCmp(a, b string) int {
	ea, ua, ra := debSplit(a)
	eb, ub, rb := debSplit(b)
	if ea != eb {
		return ea - eb
	}
	if c := debPartCmp(ua, ub); c != 0 {
		return c
	}
	return debPartCmp(ra, rb)
}

func debSplit(v string) (epoch int, upstream, revision string) {
	if e, rest, ok := strings.Cut(v, ":"); ok {
		epoch, _ = strconv.Atoi(e)
		v = rest
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// debOrder: "~" sorts before everything, even the end of the string; letters before other characters.
func debOrder(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	switch c := s[i]; {
	case isDigit(c):
		return 0
	case c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z':
		return int(c)
	case c == '~':
		return -1
	default:
		return int(c) + 256
	}
}

// debPartCmp is dpkg's verrevcmp.
func debPartCmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if ac, bc := debOrder(a, i), debOrder(b, j); ac != bc {
				return ac - bc
			}
			i, j = i+1, j+1
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for i < len(a) && j < len(b) && isDigit(a[i]) && isDigit(b[j]) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i, j = i+1, j+1
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if first != 0 {
			return first
		}
	}
	return 0
}
