package agent

import "testing"

func TestParseAptUpgradable(t *testing.T) {
	out := "WARNING: apt does not have a stable CLI interface.\n\nListing...\n" +
		"libc6/noble-updates,noble-security 2.39-0ubuntu8.12 amd64 [upgradable from: 2.39-0ubuntu8.9]\n" +
		"curl/noble-updates 8.5.0-2ubuntu10.7 amd64 [upgradable from: 8.5.0-2ubuntu10.6]\n"
	ps := parseAptUpgradable(out)
	if len(ps) != 2 {
		t.Fatalf("%+v", ps)
	}
	if p := ps[0]; p.Name != "libc6" || p.Candidate != "2.39-0ubuntu8.12" || p.Installed != "2.39-0ubuntu8.9" || !p.Security {
		t.Fatalf("%+v", p)
	}
	if ps[1].Security || ps[1].Installed != "8.5.0-2ubuntu10.6" {
		t.Fatalf("%+v", ps[1])
	}
	if ps := parseAptUpgradable("Listing...\n"); ps == nil || len(ps) != 0 {
		t.Fatal("nothing pending must be an empty list, not nil")
	}
}

func TestParseDpkgInstalled(t *testing.T) {
	out := "ii \tglibc\t2.39-0ubuntu8.12\nii \tglibc\t2.39-0ubuntu8.12\nrc \told\t1.0\nii \topenssl\t3.0.13-0ubuntu3.4\nii \t\t\nbad line\n"
	got := parseDpkgInstalled(out)
	if len(got) != 2 || got[0].Name != "glibc" || got[1].Version != "3.0.13-0ubuntu3.4" {
		t.Fatalf("%+v", got)
	}
}
