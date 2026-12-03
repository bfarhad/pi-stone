package main

import (
	"fmt"
	"os"
)

// reexec on Windows exits non-zero so the service manager's recovery starts the server again.
func reexec() int {
	fmt.Fprintln(os.Stderr, "pi-stone: restart requested: start the service again")
	return 1
}
