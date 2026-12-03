//go:build !windows

package agent

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
)

const pemKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA-MARKER-PEM\n-----END OPENSSH PRIVATE KEY-----"

// Spec pi-sessions, scenario "Key in a tool result".
func TestBuildTranscriptRedacts(t *testing.T) {
	out, _ := json.Marshal("found sk-or-v1-MARKERabcdef0123456789 and\n" + pemKey + "\nMARKER-KEEP")
	file := `{"type":"session","id":"s1","timestamp":"2026-11-27T22:15:55Z","cwd":"/root"}` + "\n" +
		`{"type":"message","message":{"role":"toolResult","toolName":"bash","content":[{"type":"text","text":` + string(out) + `}],"isError":false}}` + "\n"
	tr := buildTranscript(strings.NewReader(file), "s1")
	b, _ := json.Marshal(tr)
	if tr.Error != "" || len(tr.Records) != 2 || tr.Redactions != 2 || tr.Truncated {
		t.Fatalf("transcript %s", b)
	}
	if strings.Contains(string(b), "MARKERabc") || strings.Contains(string(b), "MARKER-PEM") || !strings.Contains(string(b), "MARKER-KEEP") {
		t.Fatalf("redaction wrong: %s", b)
	}
}

func TestRedactText(t *testing.T) {
	for in, want := range map[string]string{
		"export API_TOKEN=abc123":                            "export API_TOKEN=[redacted]",
		`curl -H "Authorization: Bearer abc.def"`:            `curl -H "[redacted]"`,
		`{"apiKey": "plain-secret", "model": "x"}`:           `{"apiKey": [redacted], "model": "x"}`,
		"password: 'hunter2' ok":                             "password: [redacted] ok",
		"key AKIAABCDEFGHIJKLMNOP and ghp_0123456789":        "key [redacted] and [redacted]",
		"TOKEN=sk-abcdefgh12345678":                          "TOKEN=[redacted]",
		"git clone https://x:ghs_abcdefgh123@github.com/o/r": "git clone https[redacted]github.com/o/r",
		"task-runner basic setup, totalTokens 120":           "task-runner basic setup, totalTokens 120",
	} {
		n := 0
		if got := redactText(in, &n); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	n := 0
	v := redact(map[string]any{"apiKey": "x", "usage": map[string]any{"totalTokens": json.Number("5")}, "cmd": []any{"PASSWORD=y"}}, &n)
	if b, _ := json.Marshal(v); string(b) != `{"apiKey":"[redacted]","cmd":["PASSWORD=[redacted]"],"usage":{"totalTokens":5}}` || n != 2 {
		t.Fatalf("redact %s %d", b, n)
	}
}

func TestBuildTranscriptEdges(t *testing.T) {
	head := `{"type":"session","id":"s1"}` + "\n"
	if tr := buildTranscript(strings.NewReader(`{"type":"session","id":"other"}`), "s1"); tr.Error != "session file changed" {
		t.Fatalf("other header: %+v", tr)
	}
	if tr := buildTranscript(strings.NewReader(""), "s1"); tr.Error == "" {
		t.Fatalf("empty: %+v", tr)
	}
	long := `{"x":"` + strings.Repeat("a", piMaxRecord) + `"}`
	tr := buildTranscript(strings.NewReader(head+long+"\nnot json\n{\"type\":\"x\"}"), "s1")
	if tr.Error != "" || len(tr.Records) != 4 || !strings.Contains(string(tr.Records[1]), "256 KiB") || !strings.Contains(string(tr.Records[2]), "not JSON") {
		t.Fatalf("markers: %+v", tr)
	}
	rec := `{"x":"` + strings.Repeat("a", 200<<10) + `"}` + "\n"
	tr = buildTranscript(strings.NewReader(head+strings.Repeat(rec, 30)), "s1")
	size := 0
	for _, r := range tr.Records {
		size += len(r)
	}
	if !tr.Truncated || size > piMaxTranscript || !strings.Contains(string(tr.Records[len(tr.Records)-1]), "cut at 4 MiB") {
		t.Fatalf("cap: truncated=%v size=%d", tr.Truncated, size)
	}
}

// Spec pi-sessions: fetched; refused on the host; tampered or replayed order.
func TestHandleFetch(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]proto.PiTranscript{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var tr proto.PiTranscript
		_ = json.NewDecoder(r.Body).Decode(&tr)
		mu.Lock()
		id := strings.TrimPrefix(r.URL.Path, "/agent/v1/pi/fetches/")
		got[id] = append(got[id], tr)
		mu.Unlock()
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	e := newBrokerEnv(t)
	_, f := piSessionHome(t)
	const sid = "01a21f14-554f-739f-b579-e3dba0b5ddfa"
	a := &agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), cl: &apiClient{base: srv.URL, hc: srv.Client()}, broker: e.broker(t, Policy{}),
		piIdx: map[string]piFile{"root\x00" + sid: f}}
	order := func(id, host string, priv ed25519.PrivateKey) proto.Envelope {
		now := time.Now()
		b, _ := json.Marshal(proto.PiFetchPayload{FetchID: id, HostID: host, User: "root", SessionID: sid, NotBefore: now, Expires: now.Add(time.Minute), Nonce: id})
		return proto.Envelope{Payload: b, Signature: sign.Sign(priv, b)}
	}
	ctx := context.Background()
	a.handleFetch(ctx, order("pt_off", "host-1", e.priv))
	a.piCfg.Transcripts = true
	a.handleFetch(ctx, order("pt_ok", "host-1", e.priv))
	a.handleFetch(ctx, order("pt_ok", "host-1", e.priv)) // replay
	a.handleFetch(ctx, order("pt_bad", "host-1", newBrokerEnv(t).priv))
	a.handleFetch(ctx, order("pt_wrong", "host-2", e.priv))
	mu.Lock()
	defer mu.Unlock()
	if off := got["pt_off"]; len(off) != 1 || off[0].Error != "disabled on host" || len(off[0].Records) != 0 {
		t.Fatalf("off: %+v", off)
	}
	ok := got["pt_ok"]
	if len(ok) != 2 || ok[1].Error != "rejected: "+ReasonReplay {
		t.Fatalf("replay not rejected: %+v", ok)
	}
	out, _ := json.Marshal(ok[0])
	if ok[0].Error != "" || len(ok[0].Records) != 9 || ok[0].Redactions != 1 || strings.Contains(string(out), "MARKER-USER") || !strings.Contains(string(out), "MARKER-OUTPUT") {
		t.Fatalf("transcript %s", out)
	}
	if got["pt_bad"][0].Error != "rejected: "+ReasonBadSignature || got["pt_wrong"][0].Error != "rejected: "+ReasonWrongHost {
		t.Fatalf("tampered: %+v", got)
	}
}
