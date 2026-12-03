package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	piext "github.com/bfarhad/pi-stone/pi/extension"
)

// Limits of what one post to the server carries; the server caps a post at 1 MiB.
const (
	aiRecordMax  = 256 << 10 // a longer pi record is replaced by a marker
	aiPostBytes  = 512 << 10
	aiPostCount  = 200
	aiFlushEvery = time.Second
	aiPendingMax = 16 << 20 // records waiting to be posted; more are dropped
)

var piPromptTimeout = 30 * time.Second // tunable for tests: how long pi may take to accept the prompt

// handleRun verifies one signed run order and starts it. The run goes on in its own goroutine so
// jobs and heartbeats continue; the caller waits for it on shutdown through a.runs.
func (a *agent) handleRun(ctx context.Context, env proto.Envelope, ai AI) {
	p, rej := a.broker.VerifyRun(env)
	if rej != nil {
		a.log.Warn("run rejected", "reason", rej.Reason)
		if id := routeRunID(env.Payload); id != "" {
			a.postRunEnd(ctx, id, proto.StatusFailed, "rejected: "+rej.Reason)
		}
		return
	}
	switch {
	case !ai.Enabled:
		a.postRunEnd(ctx, p.RunID, proto.StatusFailed, "AI runs are disabled on this host")
		return
	case len(ai.Models) > 0 && !slices.Contains(ai.Models, p.Model):
		a.postRunEnd(ctx, p.RunID, proto.StatusFailed, "model not allowed on this host")
		return
	}
	a.log.Info("run accepted", "run_id", p.RunID, "model", p.Model)
	a.runs.Add(1)
	go func() {
		defer a.runs.Done()
		state, reason := a.runPi(ctx, p, ai)
		a.log.Info("run finished", "run_id", p.RunID, "state", state, "reason", reason)
	}()
}

// runBuf collects pi records and posts them in order. One flusher goroutine posts; pi's reader
// goroutine only appends.
type runBuf struct {
	mu      sync.Mutex
	pending []json.RawMessage
	bytes   int           // size of pending
	dropped int           // records dropped because pending was full
	ended   chan struct{} // closed on the first agent_end record
	endOnce sync.Once
	failed  string // set when pi answered the prompt with an error
}

func (b *runBuf) add(m json.RawMessage) {
	var h struct {
		Type    string `json:"type"`
		Command string `json:"command"`
		Success *bool  `json:"success"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(m, &h)
	if len(m) > aiRecordMax {
		m = json.RawMessage(`{"type":"pistone_truncated","bytes":` + strconv.Itoa(len(m)) + `}`)
	}
	b.mu.Lock()
	if b.bytes+len(m) > aiPendingMax {
		b.dropped++ // the server is slow or away: keep memory bounded, the transcript has a gap
	} else {
		b.pending = append(b.pending, m)
		b.bytes += len(m)
	}
	if h.Type == "response" && h.Command == "prompt" && h.Success != nil && !*h.Success {
		b.failed = "pi refused the prompt: " + cut(h.Error, 200)
	}
	b.mu.Unlock()
	if h.Type == "agent_end" || b.failed != "" {
		b.endOnce.Do(func() { close(b.ended) })
	}
}

// take returns up to the post limits of pending records.
func (b *runBuf) take() []json.RawMessage {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, size := 0, 0
	for n < len(b.pending) && n < aiPostCount && (n == 0 || size+len(b.pending[n]) <= aiPostBytes) {
		size += len(b.pending[n])
		n++
	}
	out := b.pending[:n:n]
	b.pending = b.pending[n:]
	b.bytes -= size
	if b.dropped > 0 { // tell the reader the transcript has a gap
		out = append(out, json.RawMessage(`{"type":"pistone_dropped","count":`+strconv.Itoa(b.dropped)+`}`))
		b.dropped = 0
	}
	return out
}

func (b *runBuf) left() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.dropped > 0 {
		return len(b.pending) + 1
	}
	return len(b.pending)
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// runPi runs pi for one order and reports the end to the server. It returns the final state.
func (a *agent) runPi(ctx context.Context, p *proto.RunPayload, ai AI) (state, reason string) {
	// The end must reach the server even when the agent is shutting down.
	defer func() { a.postRunEnd(ctx, p.RunID, state, reason) }()
	rctx, cancel := context.WithTimeout(ctx, time.Duration(ai.MaxSeconds)*time.Second)
	defer cancel()

	relay, err := NewRelayWith(a.cl.hc, a.cl.base, p.RunID, Local{
		Facts: func() proto.Facts { return a.facts },
		Recipes: func(ctx context.Context) ([]byte, error) {
			var raw json.RawMessage
			err := a.cl.get(ctx, "/agent/v1/recipes", &raw)
			return raw, err
		},
	})
	if err != nil {
		return proto.StatusFailed, "relay: " + err.Error()
	}
	defer relay.Close()
	work := filepath.Join(a.st.Dir, "work", "ai-"+p.RunID)
	if err := os.MkdirAll(work, 0o700); err != nil {
		return proto.StatusFailed, "work dir: " + err.Error()
	}
	defer os.RemoveAll(work)

	buf := &runBuf{ended: make(chan struct{})}
	pi, err := StartPi(rctx, PiOptions{Bin: ai.PiBin, Dir: filepath.Join(a.st.Dir, "pi"), WorkDir: work, Extension: a.extension(ai.Extension),
		Model: p.Model, Models: []string{p.Model}, RelayURL: relay.URL(), RelayKey: relay.Key(),
		Env: piEnv(relay, p)}, buf.add)
	if err != nil {
		return proto.StatusFailed, cut("pi: "+err.Error(), 300)
	}
	if err := pi.Send(map[string]any{"type": "prompt", "message": p.Prompt}); err != nil {
		_ = pi.Stop()
		return proto.StatusFailed, "pi did not take the prompt"
	}

	exited := make(chan error, 1)
	go func() { exited <- pi.Wait() }()
	tick := time.NewTicker(aiFlushEvery)
	defer tick.Stop()
	var perr error
	cancelled := false
loop:
	for {
		select {
		case <-buf.ended:
			break loop
		case perr = <-exited:
			exited <- perr
			break loop
		case <-rctx.Done():
			break loop
		case <-tick.C:
			if a.flushRun(rctx, p.RunID, buf) {
				cancelled = true
				break loop
			}
		}
	}
	_ = pi.Stop()
	// deliver what is left, with a context that survives the run's own deadline
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer fcancel()
	for buf.left() > 0 && !cancelled {
		cancelled = a.flushRun(fctx, p.RunID, buf)
	}
	switch {
	case cancelled:
		return proto.StatusFailed, "cancelled"
	case buf.failed != "":
		return proto.StatusFailed, buf.failed
	case ctx.Err() != nil:
		return proto.StatusFailed, "agent stopped"
	case rctx.Err() != nil:
		return proto.StatusFailed, "run time limit reached"
	}
	select {
	case <-buf.ended:
		return proto.StatusSucceeded, ""
	default:
		if perr != nil {
			return proto.StatusFailed, cut(perr.Error(), 300)
		}
		return proto.StatusFailed, "pi exited before the run ended"
	}
}

// flushRun posts pending records; it returns true when the server asked to stop.
func (a *agent) flushRun(ctx context.Context, id string, b *runBuf) bool {
	recs := b.take()
	if len(recs) == 0 {
		return false
	}
	var ack proto.RunAck
	if err := a.cl.post(ctx, "/agent/v1/runs/"+url.PathEscape(id)+"/events", proto.RunEvents{Records: recs}, &ack); err != nil {
		a.log.Warn("run records not delivered", "run_id", id, "records", len(recs), "error", err.Error())
		return false // dropped: a lost batch must not stall the run
	}
	return ack.Cancel
}

// postRunEnd reports the end of a run once, retrying network errors a few times.
func (a *agent) postRunEnd(ctx context.Context, id, state, reason string) {
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	for i := 0; ; i++ {
		err := a.cl.post(pctx, "/agent/v1/runs/"+url.PathEscape(id)+"/events", proto.RunEvents{Done: state, Reason: reason}, nil)
		if err == nil || i == 2 || pctx.Err() != nil {
			if err != nil {
				a.log.Error("run end not delivered", "run_id", id, "error", err.Error())
			}
			return
		}
		sleep(pctx, resultRetryDelay<<i)
	}
}

// extension returns the pi-stone-ext to load: the configured file when it is the one this agent was built with, else
// this agent's copy written beside it as index.agent.ts (same directory, so its imports resolve from the pi bundle).
// The pi bundle is installed once; the agent is updated by linux.os.upgrade, so without this its new tools would not reach pi.
func (a *agent) extension(path string) string {
	if path == "" {
		return ""
	}
	if b, err := os.ReadFile(path); err == nil && bytes.Equal(b, piext.Source) {
		return path
	}
	own := filepath.Join(filepath.Dir(path), "index.agent.ts")
	if b, err := os.ReadFile(own); err == nil && bytes.Equal(b, piext.Source) {
		return own
	}
	tmp := own + ".tmp"
	if err := os.WriteFile(tmp, piext.Source, 0o644); err != nil {
		a.log.Warn("pi extension: keeping the configured one", "error", err.Error())
		return path
	}
	if err := os.Rename(tmp, own); err != nil {
		os.Remove(tmp)
		a.log.Warn("pi extension: keeping the configured one", "error", err.Error())
		return path
	}
	return own
}

// piEnv is what the extension reads: where the local API is, and whether recipe drafts and shell commands are allowed.
func piEnv(relay *Relay, p *proto.RunPayload) []string {
	env := []string{"PISTONE_LOCAL_API=" + relay.LocalURL(), "PISTONE_LOCAL_KEY=" + relay.Key()}
	if p.RecipeDraft {
		env = append(env, "PISTONE_RECIPE_DRAFT=1")
	}
	if p.Commands {
		env = append(env, "PISTONE_COMMANDS=1")
	}
	return env
}
