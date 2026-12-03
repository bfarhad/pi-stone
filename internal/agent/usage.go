package agent

import (
	"runtime"
	"sync"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// cpuTimes are the busy and total CPU ticks since boot; the CPU share is the change between two readings.
type cpuTimes struct{ busy, total uint64 }

// usageReader keeps the previous CPU reading. Heartbeats come from the ticker and from the updates loop.
type usageReader struct {
	mu   sync.Mutex
	prev cpuTimes
}

func (u *usageReader) read() *proto.Usage {
	u.mu.Lock()
	defer u.mu.Unlock()
	x, cpu, ok := readUsage()
	if !ok {
		return nil
	}
	x.CPUs = runtime.NumCPU()
	if cpu.total > u.prev.total && cpu.busy >= u.prev.busy && u.prev.total > 0 {
		p := float64(cpu.busy-u.prev.busy) * 100 / float64(cpu.total-u.prev.total)
		x.CPUPercent = &p
	}
	if cpu.total > 0 {
		u.prev = cpu
	}
	return &x
}
