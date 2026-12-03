//go:build !windows

package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	piext "github.com/bfarhad/pi-stone/pi/extension"
)

// fakePiRun waits for the prompt, then answers like pi in RPC mode: some events and agent_end.
const fakePiRun = `#!/bin/sh
read -r line
printf '{"type":"agent_start","prompt":%s}\n' "$line"
printf '{"type":"message_update","text":"working"}\n'
printf '{"type":"agent_end"}\n'
sleep 30
`

func piBin(t *testing.T, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pi")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func aiOrder(f *fakeServer, id, model string) proto.Envelope {
	now := time.Now()
	return f.runOrder(proto.RunPayload{RunID: id, HostID: "host-1", Prompt: "check disk", Model: model, NotBefore: now, Expires: now.Add(time.Minute), Nonce: "n"})
}

func aiAgent(t *testing.T, f *fakeServer, dir string, ai AI) *running {
	return startAgent(t, f, dir, func(c *Config) { c.Spec.AI = ai; c.Spec.AI.MaxSeconds = 20 })
}

// ai-run: the agent runs pi for a signed order and posts the records and a succeeded end
func TestAIRunHappyPath(t *testing.T) {
	f, dir := newEnrolled(t)
	f.runQ = []proto.Envelope{aiOrder(f, "run_ok", "good/model")}
	a := aiAgent(t, f, dir, AI{Enabled: true, PiBin: piBin(t, fakePiRun)})
	waitFor(t, "run end", 15*time.Second, func() bool { _, d, _ := f.runSummary("run_ok"); return d != "" })
	recs, done, reason := f.runSummary("run_ok")
	if done != proto.StatusSucceeded || reason != "" || len(recs) != 3 || !strings.Contains(recs[0], `"message":"check disk"`) || recs[2] != `{"type":"agent_end"}` {
		t.Fatalf("done=%q reason=%q recs=%v", done, reason, recs)
	}
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a.log.String(), "check disk") {
		t.Error("prompt in agent log")
	}
	if fileExists(filepath.Join(dir, "work", "ai-run_ok")) {
		t.Error("work dir left behind")
	}
}

// ai-run: policy and verification refuse an order before pi starts
func TestAIRunRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		ai     AI
		order  func(f *fakeServer) proto.Envelope
		reason string
	}{
		"disabled": {AI{}, func(f *fakeServer) proto.Envelope { return aiOrder(f, "r1", "m") }, "disabled"},
		"model":    {AI{Enabled: true, PiBin: "/nonexistent", Models: []string{"other"}}, func(f *fakeServer) proto.Envelope { return aiOrder(f, "r1", "m") }, "model not allowed"},
		"tampered": {AI{Enabled: true, PiBin: "/nonexistent"}, func(f *fakeServer) proto.Envelope {
			e := aiOrder(f, "r1", "m")
			e.Payload = []byte(strings.Replace(string(e.Payload), "check disk", "rm -rf /  ", 1))
			return e
		}, "bad signature"},
		"wrong host": {AI{Enabled: true, PiBin: "/nonexistent"}, func(f *fakeServer) proto.Envelope {
			now := time.Now()
			return f.runOrder(proto.RunPayload{RunID: "r1", HostID: "other", Prompt: "p", Model: "m", NotBefore: now, Expires: now.Add(time.Minute)})
		}, "wrong host"},
		"expired": {AI{Enabled: true, PiBin: "/nonexistent"}, func(f *fakeServer) proto.Envelope {
			now := time.Now().Add(-time.Hour)
			return f.runOrder(proto.RunPayload{RunID: "r1", HostID: "host-1", Prompt: "p", Model: "m", NotBefore: now, Expires: now.Add(time.Minute)})
		}, "expired"},
		"no pi": {AI{Enabled: true, PiBin: "/nonexistent/pi"}, func(f *fakeServer) proto.Envelope { return aiOrder(f, "r1", "m") }, "pi:"},
	} {
		t.Run(name, func(t *testing.T) {
			f, dir := newEnrolled(t)
			f.runQ = []proto.Envelope{c.order(f)}
			aiAgent(t, f, dir, c.ai)
			waitFor(t, "run end", 15*time.Second, func() bool { _, d, _ := f.runSummary("r1"); return d != "" })
			_, done, reason := f.runSummary("r1")
			if done != proto.StatusFailed || !strings.Contains(reason, c.reason) {
				t.Fatalf("done=%q reason=%q, want %q", done, reason, c.reason)
			}
		})
	}
}

// ai-run: the same order twice runs once
func TestAIRunReplay(t *testing.T) {
	f, dir := newEnrolled(t)
	o := aiOrder(f, "run_rp", "m")
	f.runQ = []proto.Envelope{o}
	aiAgent(t, f, dir, AI{Enabled: true, PiBin: piBin(t, fakePiRun)})
	waitFor(t, "first end", 15*time.Second, func() bool { _, d, _ := f.runSummary("run_rp"); return d != "" })
	f.mu.Lock()
	f.runQ = []proto.Envelope{o}
	f.mu.Unlock()
	waitFor(t, "replay answered", 15*time.Second, func() bool {
		_, _, r := f.runSummary("run_rp")
		return strings.Contains(r, "replay")
	})
}

// ai-run: pi that dies early fails the run; a server cancel stops a pi that never ends
func TestAIRunPiExitsAndCancel(t *testing.T) {
	f, dir := newEnrolled(t)
	f.runQ = []proto.Envelope{aiOrder(f, "run_die", "m")}
	aiAgent(t, f, dir, AI{Enabled: true, PiBin: piBin(t, "#!/bin/sh\nread -r l\nprintf '{\"type\":\"agent_start\"}\\n'\nexit 3\n")})
	waitFor(t, "end", 15*time.Second, func() bool { _, d, _ := f.runSummary("run_die"); return d != "" })
	if _, done, reason := f.runSummary("run_die"); done != proto.StatusFailed || reason == "" {
		t.Fatalf("done=%q reason=%q", done, reason)
	}

	f2, dir2 := newEnrolled(t)
	f2.cancelRuns = true
	f2.runQ = []proto.Envelope{aiOrder(f2, "run_cx", "m")}
	aiAgent(t, f2, dir2, AI{Enabled: true, PiBin: piBin(t, "#!/bin/sh\nread -r l\nwhile :; do printf '{\"type\":\"tick\"}\\n'; sleep 0.2; done\n")})
	waitFor(t, "cancelled end", 15*time.Second, func() bool { _, d, _ := f2.runSummary("run_cx"); return d != "" })
	if _, done, reason := f2.runSummary("run_cx"); done != proto.StatusFailed || reason != "cancelled" {
		t.Fatalf("done=%q reason=%q", done, reason)
	}
}

// ai-run: records beyond the memory cap are dropped, long ones shortened, and the gap is marked
func TestRunBufBoundsMemoryAndMarksGap(t *testing.T) {
	b := &runBuf{ended: make(chan struct{})}
	big := json.RawMessage(`{"d":"` + strings.Repeat("x", aiRecordMax) + `"}`)
	b.add(big)
	if got := b.take(); len(got) != 1 || !strings.Contains(string(got[0]), "pistone_truncated") {
		t.Fatalf("long record: %q", got)
	}
	rec := json.RawMessage(`{"d":"` + strings.Repeat("x", 100<<10) + `"}`)
	for i := 0; i < 200; i++ { // 20 MB offered, 16 MB kept
		b.add(rec)
	}
	if b.bytes > aiPendingMax || b.dropped == 0 {
		t.Fatalf("bytes %d dropped %d", b.bytes, b.dropped)
	}
	marked := false
	for b.left() > 0 {
		recs := b.take()
		if len(recs) > aiPostCount+1 {
			t.Fatalf("post of %d records", len(recs))
		}
		for _, r := range recs {
			marked = marked || strings.Contains(string(r), `"pistone_dropped"`)
		}
	}
	if !marked {
		t.Fatal("no gap marker")
	}
}

// ai.commands: the extension offers run_command only when the signed order says so
func TestPiEnvCommands(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r := &Relay{ln: ln}
	has := func(env []string, v string) bool { return slices.Contains(env, v) }
	if env := piEnv(r, &proto.RunPayload{}); has(env, "PISTONE_COMMANDS=1") || has(env, "PISTONE_RECIPE_DRAFT=1") {
		t.Fatalf("off: %v", env)
	}
	if env := piEnv(r, &proto.RunPayload{Commands: true}); !has(env, "PISTONE_COMMANDS=1") {
		t.Fatalf("on: %v", env)
	}
}

// The agent loads the extension it was built with: the configured file when it matches, else its own copy beside it.
func TestAgentExtension(t *testing.T) {
	a := &agent{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if a.extension("") != "" {
		t.Fatal("no extension configured must stay none")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "index.ts")
	if err := os.WriteFile(cfg, piext.Source, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := a.extension(cfg); got != cfg {
		t.Fatalf("same content: %s", got)
	}
	if err := os.WriteFile(cfg, []byte("// an older bundle\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(dir, "index.agent.ts")
	for range 2 { // written once, then reused
		if got := a.extension(cfg); got != own {
			t.Fatalf("older bundle: %s", got)
		}
		if b, _ := os.ReadFile(own); !bytes.Equal(b, piext.Source) {
			t.Fatal("agent copy differs from the embedded extension")
		}
	}
	if b, _ := os.ReadFile(cfg); string(b) != "// an older bundle\n" {
		t.Fatal("the bundle's file was changed")
	}
}
