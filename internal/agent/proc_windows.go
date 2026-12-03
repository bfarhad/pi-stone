//go:build windows

package agent

import (
	"errors"
	"os/exec"
)

// setProcAttr: on Windows only the direct child is killed (shortcut: no job object yet, so
// grandchildren can survive a timeout; add a job object when Windows gets a lab).
func setProcAttr(cmd *exec.Cmd) {}

// Reexec is not available on Windows; self-update is refused there before it gets this far.
func Reexec(string) error { return errors.New("restart in place is not supported on Windows") }
