package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

func TestDebVerCmp(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"2.39-0ubuntu8.12", "2.39-0ubuntu8.9", 1},
		{"1.0", "1.0", 0},
		{"1.0~rc1", "1.0", -1},
		{"1:0.9", "2.0", 1},
		{"1.0-1", "1.0-1+deb12u1", -1},
		{"8.5.0-2ubuntu10.7", "8.5.0-2ubuntu10.6", 1},
		{"1.0a", "1.0+", -1}, // letters before other characters
		{"1.01", "1.1", 0},
	} {
		if got := debVerCmp(c.a, c.b); (got > 0) != (c.want > 0) || (got < 0) != (c.want < 0) {
			t.Errorf("%s vs %s: %d, want sign %d", c.a, c.b, got, c.want)
		}
	}
}

func TestOSVEcosystem(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"Ubuntu", "24.04"}: "Ubuntu:24.04:LTS", {"Ubuntu", "24.10"}: "Ubuntu:24.10", {"Ubuntu", "23.04"}: "Ubuntu:23.04",
		{"Debian GNU/Linux", "12"}: "Debian:12", {"Fedora Linux", "40"}: "", {"macOS", "26.7"}: "",
		{"AlmaLinux", "9.4"}: "AlmaLinux:9", {"Rocky Linux", "8.10"}: "Rocky Linux:8",
	} {
		if got := osvEcosystem(proto.Facts{OSName: in[0], OSVersion: in[1]}); got != want {
			t.Errorf("%v: %q, want %q", in, got, want)
		}
	}
}

// Patching spec: agents report pending updates; with cve.osv the server asks OSV per source package version,
// keeps advisories with a fix, marks KEV and whether the pending update fixes them.
func TestPatchingCVE(t *testing.T) {
	var queries atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev.json" {
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001"}]}`))
			return
		}
		queries.Add(1)
		if r.URL.Path == "/v1/querybatch" {
			osvBatchAnswer(w, r, map[string]bool{"Ubuntu:24.04:LTS/glibc/2.39-0ubuntu8.9": true})
			return
		}
		var q struct {
			Package struct{ Ecosystem, Name string }
			Version string
		}
		json.NewDecoder(r.Body).Decode(&q)
		if r.URL.Path != "/v1/query" || q.Package.Ecosystem != "Ubuntu:24.04:LTS" || q.Package.Name != "glibc" || q.Version != "2.39-0ubuntu8.9" {
			w.Write([]byte(`{}`))
			return
		}
		w.Write([]byte(`{"vulns":[
			{"id":"UBUNTU-CVE-2026-0001","upstream":["CVE-2026-0001"],"summary":"heap overflow","severity":[{"type":"Ubuntu","score":"medium"}],
			 "affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"glibc"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2.39-0ubuntu8.10"}]}]}]},
			{"id":"UBUNTU-CVE-2026-0002","upstream":["CVE-2026-0002"],"severity":[{"type":"Ubuntu","score":"high"}],
			 "affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"glibc"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2.39-0ubuntu9.1"}]}]}]},
			{"id":"USN-9999-1","upstream":["CVE-2026-0003","CVE-2026-0004"],"summary":"glibc vulnerabilities",
			 "affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"glibc"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"2.39-0ubuntu8.12"}]}]}]},
			{"id":"UBUNTU-CVE-2016-20013","upstream":["CVE-2016-20013"],"severity":[{"type":"Ubuntu","score":"negligible"}],
			 "affected":[{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"glibc"},"ranges":[{"events":[{"introduced":"0"}]}]}]}]}`))
	}))
	defer fake.Close()
	e := newEnv(t, withEnv("PISTONE_MCP_ENABLED", "true"), withEnv("PISTONE_CVE_OSV", "true"))
	e.srv.cve.osvURL, e.srv.cve.kevURL = fake.URL, fake.URL+"/kev.json"
	a := e.enrollAgent("u1", nil)
	f := linuxFacts("u1")
	f.OSName, f.OSVersion = "Ubuntu", "24.04"
	upd := &proto.Updates{Manager: "apt", Collected: time.Now(), ListsUpdated: time.Now().Add(-time.Hour), Packages: []proto.PendingUpdate{
		{Name: "libc6", Installed: "2.39-0ubuntu8.9", Candidate: "2.39-0ubuntu8.12", Security: true, Source: "glibc", SourceVersion: "2.39-0ubuntu8.9"},
		{Name: "libc-bin", Installed: "2.39-0ubuntu8.9", Candidate: "2.39-0ubuntu8.12", Security: true, Source: "glibc", SourceVersion: "2.39-0ubuntu8.9"},
		{Name: "glibc-tools", Installed: "1:2.39-0ubuntu8.9", Candidate: "1:2.39-0ubuntu8.12", Source: "glibc", SourceVersion: "2.39-0ubuntu8.9"}, // the binary has an epoch, the source not
		{Name: "libc-dev bad", Installed: "2.39-0ubuntu8.9", Candidate: "2.39-0ubuntu8.12", Source: "glibc", SourceVersion: "2.39-0ubuntu8.9"},    // never passed on
		{Name: "curl", Installed: "8.5.0-2ubuntu10.6", Candidate: "8.5.0-2ubuntu10.7", Source: "curl", SourceVersion: "8.5.0-2ubuntu10.6"},
	}}
	e.mustStatus(a.post("/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: f, Updates: upd}), 200)
	e.mustStatus(a.heartbeat(f), 200) // a heartbeat without a list keeps the stored one

	p := e.mustStatus(e.do("GET", "/v1/patching", nil), 200).JSON(t)
	if p["osv"].(map[string]any)["enabled"] != true {
		t.Fatal("PISTONE_CVE_OSV not applied")
	}
	h := p["hosts"].([]any)[0].(map[string]any)
	if h["pending"] != 5.0 || h["security"] != 2.0 || h["cve_supported"] != true {
		t.Fatalf("host %v", h)
	}
	if len(p["vulns"].([]any)) != 0 {
		t.Fatal("advisories before a lookup")
	}
	if err := e.srv.syncCVE(t.Context()); err != nil {
		t.Fatal(err)
	}
	p = e.mustStatus(e.do("GET", "/v1/patching", nil), 200).JSON(t)
	vs := p["vulns"].([]any)
	if len(vs) != 3 {
		t.Fatalf("vulns %v", vs)
	}
	first, second := vs[0].(map[string]any), vs[1].(map[string]any)
	if first["cve"] != "CVE-2026-0001" || first["kev"] != true || first["fixed"] != "2.39-0ubuntu8.10" {
		t.Fatalf("KEV first: %v", first)
	}
	if fhs := first["hosts"].([]any); len(fhs) != 1 || fhs[0].(map[string]any)["fixed_by_update"] != true || fhs[0].(map[string]any)["package"] != "libc6, libc-bin, glibc-tools, libc-dev bad" {
		t.Fatalf("hosts of first %v", fhs)
	}
	if usn := vs[2].(map[string]any); usn["id"] != "USN-9999-1" || usn["cve"] != nil {
		t.Fatalf("a notice with several CVEs got one CVE: %v", usn)
	}
	if fh := first["hosts"].([]any)[0].(map[string]any); fh["fixed_by_update"] != true {
		t.Fatalf("host of first %v", fh)
	}
	if second["severity"] != "high" || second["hosts"].([]any)[0].(map[string]any)["fixed_by_update"] != false {
		t.Fatalf("second %v", second)
	}
	if osv := p["osv"].(map[string]any); osv["unfixed_advisories"] != 1.0 || osv["kev_entries"] != 1.0 || osv["error"] != nil {
		t.Fatalf("osv %v", osv)
	}
	// linux.os.patch-cves input: the highest fixed version the pending update brings, with the binary's epoch; not curl
	// (no CVE), not 9.1 (not fixed by it)
	if v := fmt.Sprint(p["hosts"].([]any)[0].(map[string]any)["vulnerable"]); v != "[glibc-tools=1:2.39-0ubuntu8.12 libc-bin=2.39-0ubuntu8.12 libc6=2.39-0ubuntu8.12]" {
		t.Fatalf("vulnerable %s", v)
	}
	// asked once per package version within the recheck time
	n := queries.Load()
	if err := e.srv.syncCVE(t.Context()); err != nil || queries.Load() != n {
		t.Fatalf("asked again: %v %d -> %d", err, n, queries.Load())
	}
	if txt, isErr := e.callTool(e.mcpToken(), "patching_get", nil); isErr || !strings.Contains(txt, "CVE-2026-0001") {
		t.Fatalf("patching_get: %s", txt)
	}
}

// osvBatchAnswer answers a fake /v1/querybatch: one id for each "ecosystem/name/version" in hits.
func osvBatchAnswer(w http.ResponseWriter, r *http.Request, hits map[string]bool) {
	var b struct {
		Queries []struct {
			Package struct{ Ecosystem, Name string }
			Version string
		}
	}
	json.NewDecoder(r.Body).Decode(&b)
	res := []any{}
	for _, q := range b.Queries {
		if hits[q.Package.Ecosystem+"/"+q.Package.Name+"/"+q.Version] {
			res = append(res, map[string]any{"vulns": []any{map[string]string{"id": "x"}}})
		} else {
			res = append(res, map[string]any{})
		}
	}
	json.NewEncoder(w).Encode(map[string]any{"results": res})
}

// Patching spec: with a package inventory (agent 0.8.38+) every installed package is checked, in one batch call;
// details are asked only for packages with advisories. A fix that no pending update brings, and advisories without a
// fix, are listed too; AlmaLinux hosts send rpm packages.
func TestPatchingInventory(t *testing.T) {
	var batches, details atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-9999"}]}`))
		case "/v1/querybatch":
			batches.Add(1)
			osvBatchAnswer(w, r, map[string]bool{"Ubuntu:24.04:LTS/openssl/3.0.13-0ubuntu3.4": true, "AlmaLinux:9/openssl/1:3.0.7-24.el9": true})
		default:
			details.Add(1)
			var q struct {
				Package struct{ Ecosystem, Name string }
			}
			json.NewDecoder(r.Body).Decode(&q)
			fixed := map[string]string{"Ubuntu:24.04:LTS": "3.0.13-0ubuntu3.5", "AlmaLinux:9": "1:3.0.7-25.el9_3"}[q.Package.Ecosystem]
			w.Write([]byte(`{"vulns":[
				{"id":"OSSL-FIX","upstream":["CVE-2026-1111"],"severity":[{"type":"Ubuntu","score":"high"}],
				 "affected":[{"package":{"ecosystem":"` + q.Package.Ecosystem + `","name":"openssl"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]},
				{"id":"OSSL-OPEN","upstream":["CVE-2026-2222"],"severity":[{"type":"Ubuntu","score":"low"}],
				 "affected":[{"package":{"ecosystem":"` + q.Package.Ecosystem + `","name":"openssl"},"ranges":[{"events":[{"introduced":"0"}]}]}]}]}`))
		}
	}))
	defer fake.Close()
	e := newEnv(t, withEnv("PISTONE_CVE_OSV", "true"))
	e.srv.cve.osvURL, e.srv.cve.kevURL = fake.URL, fake.URL+"/kev.json"
	ub, al, rp := e.enrollAgent("ub", nil), e.enrollAgent("al", nil), e.enrollAgent("rp", nil)
	fu, fa := linuxFacts("ub"), linuxFacts("al")
	fu.OSName, fu.OSVersion, fa.OSName, fa.OSVersion = "Ubuntu", "24.04", "AlmaLinux", "9.4"
	fr := fa
	fr.Hostname = "rp"
	e.mustStatus(ub.post("/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: fu, Updates: &proto.Updates{Manager: "apt", Collected: time.Now(), Packages: []proto.PendingUpdate{},
		Installed: []proto.InstalledPackage{{Name: "openssl", Version: "3.0.13-0ubuntu3.4"}, {Name: "zlib", Version: "1:1.3"}, {Name: "", Version: "x"}}}}), 200)
	e.mustStatus(al.post("/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: fa, Updates: &proto.Updates{Manager: "rpm", Collected: time.Now(),
		Installed: []proto.InstalledPackage{{Name: "openssl", Version: "1:3.0.7-24.el9"}, {Name: "bash", Version: "0:5.1.8-9.el9"}}}}), 200)
	// an rpm agent from 0.8.50 also sends the pending list it read from the dnf cache
	e.mustStatus(rp.post("/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: fr, Updates: &proto.Updates{Manager: "rpm", Collected: time.Now(), ListsUpdated: time.Now(),
		Packages:  []proto.PendingUpdate{{Name: "openssl", Installed: "1:3.0.7-24.el9", Candidate: "1:3.0.7-25.el9_3", Source: "openssl", SourceVersion: "1:3.0.7-24.el9"}},
		Installed: []proto.InstalledPackage{{Name: "openssl", Version: "1:3.0.7-24.el9"}}}}), 200)
	if err := e.srv.syncCVE(t.Context()); err != nil {
		t.Fatal(err)
	}
	if batches.Load() != 1 || details.Load() != 2 {
		t.Fatalf("%d batch calls, %d detail calls; want 1 and 2", batches.Load(), details.Load())
	}
	p := e.mustStatus(e.do("GET", "/v1/patching", nil), 200).JSON(t)
	vs, un := p["vulns"].([]any), p["unfixed"].([]any)
	if len(vs) != 2 || len(un) != 2 || p["osv"].(map[string]any)["unfixed_advisories"] != 2.0 {
		t.Fatalf("vulns %v unfixed %v", vs, un)
	}
	for _, v := range vs {
		for _, x := range v.(map[string]any)["hosts"].([]any) {
			h := x.(map[string]any)
			if h["name"] == "rp" {
				if h["fixed_by_update"] != true || h["candidate"] != "1:3.0.7-25.el9_3" {
					t.Fatalf("rpm pending update: %v", h)
				}
			} else if h["fixed_by_update"] != false || h["candidate"] != nil || h["package"] != "openssl" {
				t.Fatalf("a fix no update brings: %v", h)
			}
		}
	}
	for _, x := range p["hosts"].([]any) {
		h := x.(map[string]any)
		if h["cves"] != 1.0 || h["cves_unfixed"] != 1.0 || h["cve_supported"] != true {
			t.Fatalf("host %v", h)
		}
		if h["name"] == "al" && (h["manager"] != "rpm" || h["installed"] != 2.0 || h["pending"] != 0.0 || h["lists_updated"] != nil) {
			t.Fatalf("rpm host %v", h)
		}
		if os := h["os_support"].(map[string]any); os["status"] == "" || (h["name"] == "al" && os["release"] != "RHEL 9") || (h["name"] == "ub" && os["release"] != "Ubuntu 24.04") {
			t.Fatalf("os support %v", h)
		}
		if h["name"] == "rp" && (h["pending"] != 1.0 || h["lists_updated"] == nil || fmt.Sprint(h["vulnerable"]) != "[openssl=1:3.0.7-25.el9_3]") {
			t.Fatalf("rpm host with a pending list %v", h)
		}
		if h["name"] == "ub" && h["installed"] != 2.0 {
			t.Fatalf("empty names kept: %v", h)
		}
	}
}

// FreeBSD hosts report their own advisories (pkg audit): Patching lists them without OSV, the fixed ones go into
// vulnerable as plain names for freebsd.os.patch-cves, and a bad URL or CVE from the host is dropped.
func TestPatchingFreeBSD(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("bsd", nil)
	f := linuxFacts("bsd")
	f.OSFamily, f.OSName, f.OSVersion, f.PackageManager = "freebsd", "FreeBSD", "14.5", "pkg"
	vid := "3f1d8a2c-0000-11f0-8000-000000000001"
	e.mustStatus(a.post("/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: f, Updates: &proto.Updates{Manager: "pkg", Collected: time.Now(),
		Packages:  []proto.PendingUpdate{{Name: "curl", Installed: "8.4.0", Candidate: "8.11.1", Security: true}, {Name: "git", Installed: "2.45.0", Candidate: "2.45.1"}},
		Installed: []proto.InstalledPackage{{Name: "curl", Version: "8.4.0"}, {Name: "git", Version: "2.45.0"}},
		Advisories: []proto.HostAdvisory{
			{ID: vid, Package: "curl", Installed: "8.4.0", CVEs: []string{"CVE-2026-1111"}, Summary: "curl -- bug", URL: "https://vuxml.FreeBSD.org/freebsd/" + vid + ".html", Fixed: "8.5.0", FixedByUpdate: true},
			{ID: "base-1", Package: "FreeBSD", Installed: "14.5", CVEs: []string{"CVE-2026-2222", "<b>"}, Summary: "openssh", URL: "javascript:alert(1)", Fixed: "14.5_1", FixedByUpdate: true},
			{ID: "open-1", Package: "git", Installed: "2.45.0", Summary: "git -- no fix"},
		}}}), 200)
	p := e.mustStatus(e.do("GET", "/v1/patching", nil), 200).JSON(t)
	h := p["hosts"].([]any)[0].(map[string]any)
	if h["host_os"] != "freebsd" || h["cve_supported"] != true || h["cves"] != 2.0 || h["cves_unfixed"] != 1.0 || h["security"] != 1.0 {
		t.Fatalf("host %v", h)
	}
	if v := fmt.Sprint(h["vulnerable"]); v != "[FreeBSD curl]" {
		t.Fatalf("vulnerable %s", v)
	}
	for _, x := range p["vulns"].([]any) {
		v := x.(map[string]any)
		switch v["source"] {
		case "curl":
			if v["cve"] != "CVE-2026-1111" || v["fixed"] != "8.5.0" || v["url"] != "https://vuxml.FreeBSD.org/freebsd/"+vid+".html" || v["hosts"].([]any)[0].(map[string]any)["candidate"] != "8.11.1" {
				t.Fatalf("curl row %v", v)
			}
		case "FreeBSD":
			if v["url"] != nil || v["cve"] != "CVE-2026-2222" {
				t.Fatalf("base row kept a bad url or cve: %v", v)
			}
		default:
			t.Fatalf("row %v", v)
		}
	}
	if un := p["unfixed"].([]any); len(un) != 1 || un[0].(map[string]any)["source"] != "git" {
		t.Fatalf("unfixed %v", un)
	}
}
