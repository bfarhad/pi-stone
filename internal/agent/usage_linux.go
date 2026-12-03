package agent

import (
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/bfarhad/pi-stone/internal/proto"
)

func readUsage() (proto.Usage, cpuTimes, bool) {
	var x proto.Usage
	var cpu cpuTimes
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		cpu = parseProcStat(string(b))
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		x.Load1 = firstFloat(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		x.Uptime = int64(firstFloat(string(b)))
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		total, avail := parseMeminfo(string(b))
		if total >= avail {
			x.MemTotal, x.MemUsed = total, total-avail
		}
	}
	x.DiskTotal, x.DiskUsed = rootDisk()
	return x, cpu, true
}

// parseProcStat reads the "cpu" line: user nice system idle iowait irq softirq steal ...; idle and iowait are not busy.
func parseProcStat(s string) cpuTimes {
	line, _, _ := strings.Cut(s, "\n")
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return cpuTimes{}
	}
	var t cpuTimes
	for i, v := range f[1:] {
		if i >= 8 { // guest time is already in user and nice
			break
		}
		n, _ := strconv.ParseUint(v, 10, 64)
		t.total += n
		if i != 3 && i != 4 {
			t.busy += n
		}
	}
	return t
}

// parseMeminfo returns MemTotal and MemAvailable in bytes.
func parseMeminfo(s string) (total, avail uint64) {
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseUint(f[0], 10, 64)
		switch k {
		case "MemTotal":
			total = n * 1024
		case "MemAvailable":
			avail = n * 1024
		}
	}
	return
}

func firstFloat(s string) float64 {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func rootDisk() (total, used uint64) {
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) != nil {
		return 0, 0
	}
	bs := uint64(st.Bsize)
	return st.Blocks * bs, (st.Blocks - st.Bfree) * bs
}
