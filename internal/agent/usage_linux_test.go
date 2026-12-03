package agent

import "testing"

func TestParseUsage(t *testing.T) {
	c := parseProcStat("cpu  100 5 50 800 40 3 2 0 7 0\ncpu0 1 2 3 4\n")
	if c.total != 1000 || c.busy != 160 {
		t.Fatalf("proc stat %+v", c)
	}
	if c := parseProcStat("intr 1 2\n"); c.total != 0 {
		t.Fatalf("no cpu line %+v", c)
	}
	total, avail := parseMeminfo("MemTotal:       2048 kB\nMemFree:  100 kB\nMemAvailable:    512 kB\n")
	if total != 2048*1024 || avail != 512*1024 {
		t.Fatalf("meminfo %d %d", total, avail)
	}
	if firstFloat("0.52 0.40 0.30 1/200 999\n") != 0.52 {
		t.Fatal("loadavg")
	}
	u := &usageReader{}
	if x := u.read(); x == nil || x.CPUPercent != nil || x.MemTotal == 0 || x.DiskTotal == 0 || x.CPUs == 0 {
		t.Fatalf("first read %+v", x)
	}
	if x := u.read(); x.CPUPercent != nil && (*x.CPUPercent < 0 || *x.CPUPercent > 100) {
		t.Fatalf("cpu %v", *x.CPUPercent)
	}
}
