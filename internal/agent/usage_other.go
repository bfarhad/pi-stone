//go:build !linux && !darwin

package agent

import "github.com/bfarhad/pi-stone/internal/proto"

// readUsage: not read on this OS yet (Windows, BSD).
func readUsage() (proto.Usage, cpuTimes, bool) { return proto.Usage{}, cpuTimes{}, false }
