package agent

import (
	"fmt"
	"strings"
	"testing"
)

func TestBaseVersion(t *testing.T) {
	for in, want := range map[string]string{"14.5-RELEASE-p3": "14.5_3", "14.5-RELEASE": "14.5", "15.0-STABLE": "15.0", "": "", "junk": ""} {
		if got := baseVersion(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestParsePkgVersion(t *testing.T) {
	out := "curl-8.4.0                         <   needs updating (remote has 8.11.1)\n" +
		"py311-urllib3-1.26.18,1            <   needs updating (remote has 2.2.3,1)\n" +
		"bash-5.2.37                        =   up-to-date with remote\n"
	if got := fmt.Sprint(parsePkgVersion(out)); got != "[{curl 8.4.0 8.11.1 false  } {py311-urllib3 1.26.18,1 2.2.3,1 false  }]" {
		t.Fatal(got)
	}
}

// The raw report of pkg audit (src/audit.c): ranges as "< 8.5.0" or ">= 8.0 : < 8.5.0", the VuXML id in the URL.
func TestParsePkgAudit(t *testing.T) {
	out := `{"pkg_count":1,"packages":{"curl":{"version":"8.4.0","issue_count":2,"issues":[` +
		`{"Affected versions":[">= 7.0 : < 8.5.0"],"description":"curl -- cookie bug","cve":["CVE-2023-46218"],"url":"https://vuxml.FreeBSD.org/freebsd/3f1d8a2c-0000-11f0-8000-000000000001.html"},` +
		`{"Affected versions":["<= 8.4.0"],"description":"curl -- no fix","url":"https://vuxml.FreeBSD.org/freebsd/3f1d8a2c-0000-11f0-8000-000000000002.html"}]}}}`
	advs := parsePkgAudit([]byte(out), func(a, b string) int { return debCmp(a, b) })
	if len(advs) != 2 || advs[0].ID != "3f1d8a2c-0000-11f0-8000-000000000001" || advs[0].Fixed != "8.5.0" || advs[0].Installed != "8.4.0" || advs[0].CVEs[0] != "CVE-2023-46218" || advs[1].Fixed != "" {
		t.Fatalf("%+v", advs)
	}
	if parsePkgAudit([]byte("pkg: vulnxml file /var/db/pkg/vuln.xml does not exist"), nil) != nil {
		t.Fatal("no report must be nil")
	}
	if a := parsePkgAudit([]byte(`{"pkg_count":0,"packages":{}}`), nil); a == nil || len(a) != 0 {
		t.Fatal("a clean report must be an empty list")
	}
}

func TestParseDnfCheckUpdate(t *testing.T) {
	out := "\nopenssl.x86_64            1:3.0.7-25.el9_3          baseos\nkernel-core.x86_64   5.14.0-427.el9   baseos\nObsoleting Packages\ngrub2-tools.x86_64  1:2.06-80.el9  baseos\n"
	got := fmt.Sprint(parseDnfCheckUpdate(out, map[string]string{"openssl": "1:3.0.7-24.el9"}))
	if got != "[{openssl 1:3.0.7-24.el9 1:3.0.7-25.el9_3 false openssl 1:3.0.7-24.el9} {kernel-core  5.14.0-427.el9 false kernel-core }]" {
		t.Fatal(got)
	}
}

// The base system lists one range per release branch: the one that holds the installed version gives the fix.
func TestFixedOfBranch(t *testing.T) {
	r := []string{">= 14.4 : < 14.4_12", ">= 14.5 : < 14.5_4", ">= 15.0 : < 15.0_6"}
	if got := fixedOf(r, "14.5", debCmp); got != "14.5_4" {
		t.Fatalf("14.5: %q", got)
	}
	if got := fixedOf([]string{"<= 1.5.7"}, "1.5.7", debCmp); got != "" {
		t.Fatalf("no fix: %q", got)
	}
}

// debCmp stands in for pkg version -t in tests; it orders the versions used here the same way.
func debCmp(a, b string) int {
	switch {
	case a == b:
		return 0
	case strings.ReplaceAll(a, "_", "~~") < strings.ReplaceAll(b, "_", "~~"):
		return -1
	}
	return 1
}
