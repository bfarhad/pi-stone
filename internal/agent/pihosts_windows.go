//go:build windows

package agent

import "github.com/bfarhad/pi-stone/internal/proto"

// scanPi is not built for Windows yet: pi paths and account lookup differ there.
func scanPi(string, func(piFile)) []proto.PiInstall { return nil }

func parsePiSession(piFile) (proto.PiSession, bool) { return proto.PiSession{}, false }
