//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

// reexec replaces this process with a fresh start of the same binary: same PID, so it also works as a container's
// PID 1 and without a supervisor.
func reexec() int {
	exe, err := os.Executable()
	if err == nil {
		err = syscall.Exec(exe, os.Args, os.Environ())
	}
	fmt.Fprintln(os.Stderr, "pi-stone: restart:", err)
	return 1
}
