//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// A cell that backgrounds a child must not leave it running after the timeout.
func TestExecTimeoutKillsProcessGroup(t *testing.T) {
	e, _ := newExec(t)
	e.Timeout = 500 * time.Millisecond
	pidFile := filepath.Join(t.TempDir(), "pid")
	p := basePayload("j", "host-1", bashCell("c1", `sleep 60 & echo $! > "$PARAMETER_PIDFILE"; wait`))
	p.Params = map[string]string{"PIDFILE": pidFile}
	if r := runJob(t, e, p); r.Reason != "timeout" || r.Status != proto.StatusFailed {
		t.Fatalf("%+v", r)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	waitFor(t, "child to die", 5*time.Second, func() bool {
		// a killed child may linger as a zombie until reaped by init; Kill(0) succeeds on zombies,
		// so also accept ESRCH only.
		return syscall.Kill(pid, 0) == syscall.ESRCH
	})
}
