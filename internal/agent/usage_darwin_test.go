package agent

import "testing"

func TestReadUsageDarwin(t *testing.T) {
	x, _, ok := readUsage()
	if !ok || x.MemTotal == 0 || x.DiskTotal == 0 || x.DiskUsed > x.DiskTotal || x.Uptime <= 0 || x.Load1 < 0 {
		t.Fatalf("%+v", x)
	}
}
