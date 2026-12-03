// Package pistone holds the build version. The VERSION file is the only place to change it.
package pistone

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var raw string

// Version is MAJOR.MINOR.PATCH from the VERSION file.
var Version = strings.TrimSpace(raw)
