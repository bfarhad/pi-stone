package agent

import (
	"encoding/binary"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// readUsage on macOS: load, memory size, disk and uptime. CPU share and memory in use need Mach calls: not read.
func readUsage() (proto.Usage, cpuTimes, bool) {
	var x proto.Usage
	if b, err := unix.SysctlRaw("vm.loadavg"); err == nil && len(b) >= 24 { // struct loadavg { fixpt_t ldavg[3]; long fscale; }
		if sc := binary.LittleEndian.Uint64(b[16:24]); sc > 0 {
			x.Load1 = float64(binary.LittleEndian.Uint32(b[0:4])) / float64(sc)
		}
	}
	if n, err := unix.SysctlUint64("hw.memsize"); err == nil {
		x.MemTotal = n
	}
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil {
		x.Uptime = int64(time.Since(time.Unix(tv.Unix())).Seconds())
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/", &st) == nil {
		bs := uint64(st.Bsize)
		x.DiskTotal, x.DiskUsed = st.Blocks*bs, (st.Blocks-st.Bfree)*bs
	}
	return x, cpuTimes{}, true
}
