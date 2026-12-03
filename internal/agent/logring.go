package agent

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// logRing keeps the newest warnings and errors the agent logged, for the heartbeat. The agent never logs
// tokens or keys, so the lines are safe to send.
type logRing struct {
	mu    sync.Mutex
	lines []proto.LogLine
	sent  time.Time // time of the newest line the server accepted
}

const logRingSize = 50

func (r *logRing) add(l proto.LogLine) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, l)
	if len(r.lines) > logRingSize {
		r.lines = r.lines[len(r.lines)-logRingSize:]
	}
}

// pending returns the lines the server has not accepted yet.
func (r *logRing) pending() []proto.LogLine {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []proto.LogLine
	for _, l := range r.lines {
		if l.Time.After(r.sent) {
			out = append(out, l)
		}
	}
	return out
}

func (r *logRing) ack(lines []proto.LogLine) {
	if len(lines) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := lines[len(lines)-1].Time; t.After(r.sent) {
		r.sent = t
	}
}

// ringHandler passes every record to the real handler and keeps warnings and errors in the ring.
type ringHandler struct {
	slog.Handler
	ring  *logRing
	attrs []slog.Attr
}

// Enabled is true for warnings even when the real handler logs only errors, so the ring sees them.
func (h *ringHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return l >= slog.LevelWarn || h.Handler.Enabled(ctx, l)
}

func (h *ringHandler) Handle(ctx context.Context, rec slog.Record) error {
	if rec.Level >= slog.LevelWarn {
		var b strings.Builder
		add := func(a slog.Attr) bool {
			if b.Len() > 0 {
				b.WriteByte(' ')
			}
			fmt.Fprintf(&b, "%s=%v", a.Key, a.Value)
			return true
		}
		for _, a := range h.attrs {
			add(a)
		}
		rec.Attrs(add)
		h.ring.add(proto.LogLine{Time: rec.Time.UTC(), Level: rec.Level.String(), Msg: rec.Message, Attrs: b.String()})
	}
	if !h.Handler.Enabled(ctx, rec.Level) {
		return nil
	}
	return h.Handler.Handle(ctx, rec)
}

func (h *ringHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &ringHandler{Handler: h.Handler.WithAttrs(as), ring: h.ring, attrs: append(append([]slog.Attr{}, h.attrs...), as...)}
}

func (h *ringHandler) WithGroup(name string) slog.Handler {
	return &ringHandler{Handler: h.Handler.WithGroup(name), ring: h.ring, attrs: h.attrs}
}
