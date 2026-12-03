package agent

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// piFile is one session file the pi scan found.
type piFile struct {
	User, Home, Rel string
	UID             uint32
	Mod             time.Time
	Size            int64
}

const (
	piMaxReportSessions = 5000             // newest files per host considered; the server keeps the same number
	piSessionBatch      = 192 << 10        // bytes per post, under the server's 256 KiB agent body limit
	piParseTime         = 60 * time.Second // parse budget per cycle; the rest waits for the next cycle
)

type piStamp struct {
	mod  int64
	size int64
}

// sendPiSessions posts the metadata of session files that changed since they were last sent. A file counts as
// sent only after the server accepted its batch, so a failed post is retried next cycle. Only piLoop calls it.
func (a *agent) sendPiSessions(ctx context.Context, files []piFile) {
	sort.Slice(files, func(i, j int) bool { return files[i].Mod.After(files[j].Mod) })
	if len(files) > piMaxReportSessions {
		files = files[:piMaxReportSessions]
	}
	keep := make(map[string]piStamp, len(files))
	for _, f := range files {
		k := f.User + "\x00" + f.Rel
		if st, ok := a.piSeen[k]; ok {
			keep[k] = st
		}
	}
	a.piSeen = keep // forget files that are gone or no longer among the newest
	live := make(map[string]bool, len(files))
	for _, f := range files {
		live[f.User+"\x00"+f.Rel] = true
	}
	a.piMu.Lock()
	if a.piIdx == nil {
		a.piIdx = map[string]piFile{}
	}
	for k, f := range a.piIdx {
		if !live[f.User+"\x00"+f.Rel] {
			delete(a.piIdx, k)
		}
	}
	a.piMu.Unlock()

	var batch []proto.PiSession
	var keys []string
	var stamps []piStamp
	size := 0
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		if err := a.cl.post(ctx, "/agent/v1/pi/sessions", proto.PiSessionsRequest{Sessions: batch}, nil); err != nil {
			if ctx.Err() == nil {
				a.log.Warn("pi sessions report failed", "error", err.Error())
			}
			return false
		}
		for i, k := range keys {
			a.piSeen[k] = stamps[i]
		}
		batch, keys, stamps, size = batch[:0], keys[:0], stamps[:0], 0
		return true
	}
	deadline := time.Now().Add(piParseTime)
	for _, f := range files {
		k, st := f.User+"\x00"+f.Rel, piStamp{f.Mod.UnixNano(), f.Size}
		if a.piSeen[k] == st {
			continue
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			break
		}
		s, ok := parsePiSession(f)
		if !ok {
			a.piSeen[k] = st // not a session file: do not parse it again until it changes
			continue
		}
		a.piMu.Lock()
		a.piIdx[s.User+"\x00"+s.ID] = f
		a.piMu.Unlock()
		b, _ := json.Marshal(s)
		if size+len(b) > piSessionBatch || len(batch) >= 500 {
			if !flush() {
				return
			}
		}
		batch, keys, stamps, size = append(batch, s), append(keys, k), append(stamps, st), size+len(b)
	}
	flush()
}
