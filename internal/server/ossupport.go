package server

import (
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// OS release support: when the maker stops free security updates for a host's release, package updates no longer
// fix new CVEs and the host needs a release upgrade.

const osSupportWarn = 180 * 24 * time.Hour // "ends soon" this long before the end

// osLife is the end of free security support of one release and the release an in-place upgrade goes to next.
type osLife struct{ end, next string }

// shortcut: a table in the code, checked 2026-11 (Ubuntu standard support, Debian LTS, RHEL and clones full
// support); add each new release when it ships, Ubuntu every April and October.
var osSupport = map[string]osLife{
	"Ubuntu 14.04": {"2019-04-30", "16.04"}, "Ubuntu 16.04": {"2021-04-30", "18.04"}, "Ubuntu 18.04": {"2023-05-31", "20.04"},
	"Ubuntu 20.04": {"2025-05-29", "22.04"}, "Ubuntu 22.04": {"2027-06-01", "24.04"}, "Ubuntu 24.04": {"2029-05-31", "26.04"},
	"Ubuntu 26.04": {"2031-05-31", ""},
	"Ubuntu 23.10": {"2024-07-11", "24.04"}, "Ubuntu 24.10": {"2025-07-10", "25.04"}, "Ubuntu 25.04": {"2026-01-15", "25.10"},
	"Ubuntu 25.10": {"2026-07-09", "26.04"},
	"Debian 9":     {"2022-06-30", "10"}, "Debian 10": {"2024-06-30", "11"}, "Debian 11": {"2026-08-31", "12"},
	"Debian 12": {"2028-06-30", "13"}, "Debian 13": {"2030-06-30", ""},
	"RHEL 7": {"2024-06-30", "8"}, "RHEL 8": {"2029-05-31", "9"}, "RHEL 9": {"2032-05-31", "10"}, "RHEL 10": {"2035-05-31", ""},
	"CentOS Linux 7": {"2024-06-30", "a supported clone"}, "CentOS Linux 8": {"2021-12-31", "a supported clone"},
	"CentOS Stream 8": {"2024-05-31", "9"}, "CentOS Stream 9": {"2027-05-31", "10"},
}

// osSupportView is what Patching shows for a host's release. Status: ended, ending (within osSupportWarn) or ok.
type osSupportView struct {
	Release string `json:"release"`
	Status  string `json:"status"`
	Ends    string `json:"ends"`
	Upgrade string `json:"upgrade,omitempty"` // the release an in-place upgrade goes to
}

// osReleaseKey maps host facts to a key of osSupport; "" when the release is not in the table's families.
func osReleaseKey(f proto.Facts) string {
	major, _, _ := strings.Cut(f.OSVersion, ".")
	switch n := f.OSName; {
	case n == "Ubuntu":
		return "Ubuntu " + f.OSVersion
	case strings.HasPrefix(n, "Debian"):
		return "Debian " + major
	case strings.HasPrefix(n, "Red Hat Enterprise Linux"), n == "Rocky Linux", n == "AlmaLinux":
		return "RHEL " + major // the clones follow Red Hat's dates
	case strings.HasPrefix(n, "CentOS Stream"):
		return "CentOS Stream " + major
	case strings.HasPrefix(n, "CentOS"):
		return "CentOS Linux " + major
	}
	return ""
}

// osSupportOf says whether the host's release still gets security updates; nil when the table does not know it.
func osSupportOf(f proto.Facts, now time.Time) *osSupportView {
	k := osReleaseKey(f)
	l, ok := osSupport[k]
	if !ok {
		return nil
	}
	end, _ := time.Parse(time.DateOnly, l.end)
	v := &osSupportView{Release: k, Status: "ok", Ends: l.end, Upgrade: l.next}
	switch {
	case !now.Before(end.AddDate(0, 0, 1)): // support runs through the end day
		v.Status = "ended"
	case end.Sub(now) < osSupportWarn:
		v.Status = "ending"
	}
	return v
}
