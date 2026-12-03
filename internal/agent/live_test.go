package agent

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// A running cell reports its output, redacted, before it ends.
func TestExecProgress(t *testing.T) {
	e, _ := newExec(t)
	old := progressEvery
	progressEvery = 50 * time.Millisecond
	t.Cleanup(func() { progressEvery = old })
	p := basePayload("j", "host-1", bashCell("c1", `echo "step one $PARAMETER_DB_PASSWORD"; sleep 1; echo done`))
	p.Params = map[string]string{"DB_PASSWORD": "hunter2-secret"}
	var mu sync.Mutex
	var seen []string
	r := e.Run(context.Background(), &p, func(cell, out string) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, cell+": "+out)
	})
	if r.Status != proto.StatusSucceeded {
		t.Fatalf("%+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	early := false
	for _, s := range seen {
		if strings.Contains(s, "hunter2") {
			t.Fatalf("secret in progress: %q", s)
		}
		if strings.HasPrefix(s, "c1: step one ***") && !strings.Contains(s, "done") {
			early = true
		}
	}
	if !early {
		t.Fatalf("no progress before the cell ended: %q", seen)
	}
}

// The tail keeps the last bytes and redacts a secret that crosses the cut.
func TestLiveTailRedactsAcrossCut(t *testing.T) {
	l := &limitedBuffer{max: 1 << 21}
	secret := "TOPSECRETVALUE"
	l.Write([]byte(strings.Repeat("a", progressTail) + secret[:4]))
	l.Write([]byte(secret[4:] + strings.Repeat("b", progressTail-6)))
	got := liveTail(l, []string{secret})
	if len(got) > progressTail || strings.Contains(got, "SECRETVALUE") || strings.Contains(got, "VALUE") {
		t.Fatalf("len %d, leak %v", len(got), strings.Contains(got, "VALUE"))
	}
}

// Warnings and errors reach the ring at any log level; the heartbeat sends them once.
func TestLogRing(t *testing.T) {
	ring := &logRing{}
	var buf bytes.Buffer
	log := slog.New(&ringHandler{Handler: slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}), ring: ring})
	log.Info("quiet")
	log.With("job_id", "j1").Warn("poll failed", "error", "refused")
	log.Error("boom")
	got := ring.pending()
	if len(got) != 2 || got[0].Msg != "poll failed" || got[0].Attrs != "job_id=j1 error=refused" || got[1].Level != "ERROR" {
		t.Fatalf("%+v", got)
	}
	if strings.Contains(buf.String(), "poll failed") || !strings.Contains(buf.String(), "boom") {
		t.Fatal("the real handler's level was not kept")
	}
	ring.ack(got)
	if len(ring.pending()) != 0 {
		t.Fatal("acked lines sent again")
	}
	for i := 0; i < logRingSize+5; i++ {
		log.Warn("w")
	}
	if n := len(ring.pending()); n != logRingSize {
		t.Fatalf("ring kept %d", n)
	}
}
