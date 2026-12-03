package server

import (
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// os support: a release past its end is ended (the end day itself still counts), within 180 days ending, unknown
// releases have no entry; clones follow RHEL, Debian goes by its major version.
func TestOSSupport(t *testing.T) {
	day := func(s string) time.Time { d, _ := time.Parse(time.DateOnly, s); return d.Add(12 * time.Hour) }
	for _, c := range []struct {
		name, ver, now, release, status, upgrade string
	}{
		{"Ubuntu", "20.04", "2026-11-29", "Ubuntu 20.04", "ended", "22.04"},
		{"Ubuntu", "20.04", "2025-05-29", "Ubuntu 20.04", "ending", "22.04"},
		{"Ubuntu", "20.04", "2025-05-30", "Ubuntu 20.04", "ended", "22.04"},
		{"Ubuntu", "22.04", "2026-11-29", "Ubuntu 22.04", "ok", "24.04"},
		{"Ubuntu", "22.04", "2027-01-01", "Ubuntu 22.04", "ending", "24.04"},
		{"Ubuntu", "24.04", "2026-11-29", "Ubuntu 24.04", "ok", "26.04"},
		{"Debian GNU/Linux", "11", "2026-11-29", "Debian 11", "ended", "12"},
		{"Debian GNU/Linux", "12.7", "2026-11-29", "Debian 12", "ok", "13"},
		{"Rocky Linux", "9.4", "2026-11-29", "RHEL 9", "ok", "10"},
		{"AlmaLinux", "8.10", "2029-06-01", "RHEL 8", "ended", "9"},
		{"CentOS Linux", "7", "2026-11-29", "CentOS Linux 7", "ended", "a supported clone"},
		{"Fedora Linux", "40", "2026-11-29", "", "", ""},
		{"macOS", "15.1", "2026-11-29", "", "", ""},
	} {
		got := osSupportOf(proto.Facts{OSName: c.name, OSVersion: c.ver}, day(c.now))
		if c.release == "" {
			if got != nil {
				t.Errorf("%s %s: %+v, want unknown", c.name, c.ver, got)
			}
			continue
		}
		if got == nil || got.Release != c.release || got.Status != c.status || got.Upgrade != c.upgrade {
			t.Errorf("%s %s on %s: %+v, want %s %s -> %s", c.name, c.ver, c.now, got, c.release, c.status, c.upgrade)
		}
	}
	for k, l := range osSupport { // every date parses
		if _, err := time.Parse(time.DateOnly, l.end); err != nil {
			t.Errorf("%s: %v", k, err)
		}
	}
}
