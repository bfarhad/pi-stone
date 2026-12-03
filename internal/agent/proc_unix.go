//go:build !windows

package agent

import (
	"os"
	"os/exec"
	"syscall"
)

// setProcAttr puts the child in its own process group and kills the whole group on cancel.
func setProcAttr(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
}

// Reexec replaces this process with exe (same process id, so a service manager keeps tracking it).
func Reexec(exe string) error { return syscall.Exec(exe, os.Args, os.Environ()) }
