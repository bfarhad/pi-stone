package agent

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/bfarhad/pi-stone/internal/proto"
)

type seenReq struct {
	mu            sync.Mutex
	calls         int
	run, auth, ct string
	body          string
}

type seenSnap struct {
	calls         int
	run, auth, ct string
	body          string
}

func (s *seenReq) snap() seenSnap {
	s.mu.Lock()
	defer s.mu.Unlock()
	return seenSnap{calls: s.calls, run: s.run, auth: s.auth, ct: s.ct, body: s.body}
}

func fakeGateway(t *testing.T, status int, reply string) (*httptest.Server, *seenReq) {
	t.Helper()
	s := &seenReq{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.calls++
		s.run, s.auth, s.ct, s.body = r.Header.Get(relayRunHeader), r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)
		s.mu.Unlock()
		if r.URL.Path != relayPath {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Secret", "no")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return srv, s
}

func doRelay(t *testing.T, r *Relay, method, path, key, body string) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequest(method, strings.TrimSuffix(r.URL(), "/v1")+path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestRelayForwardsWithRunAndHidesKey(t *testing.T) {
	gw, seen := fakeGateway(t, 200, "data: hi\n\n")
	r, err := NewRelay(gw.Client(), gw.URL, "run-1")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !strings.HasPrefix(r.URL(), "http://127.0.0.1:") || len(r.Key()) < 32 {
		t.Fatalf("url %s key len %d", r.URL(), len(r.Key()))
	}
	code, body, h := doRelay(t, r, "POST", "/v1/chat/completions", r.Key(), `{"model":"m"}`)
	if code != 200 || body != "data: hi\n\n" || h.Get("Content-Type") != "text/event-stream" || h.Get("X-Secret") != "" {
		t.Fatalf("%d %q %v", code, body, h)
	}
	if sn := seen.snap(); sn.run != "run-1" || sn.body != `{"model":"m"}` || sn.ct != "application/json" || sn.auth != "" {
		t.Fatalf("upstream saw %+v", sn)
	}
	// the gateway status passes through
	gw2, _ := fakeGateway(t, 429, "no")
	r2, _ := NewRelay(gw2.Client(), gw2.URL, "r")
	defer r2.Close()
	if code, _, _ := doRelay(t, r2, "POST", "/v1/chat/completions", r2.Key(), `{}`); code != 429 {
		t.Fatalf("status %d", code)
	}
}

func TestRelayRejects(t *testing.T) {
	gw, seen := fakeGateway(t, 200, "x")
	r, _ := NewRelay(gw.Client(), gw.URL, "run-1")
	defer r.Close()
	for name, c := range map[string]struct {
		method, path, key string
		want              int
	}{
		"no key":    {"POST", "/v1/chat/completions", "", 401},
		"wrong key": {"POST", "/v1/chat/completions", "nope", 401},
		"get":       {"GET", "/v1/chat/completions", r.Key(), 405},
		"other":     {"POST", "/v1/embeddings", r.Key(), 404},
	} {
		if code, _, _ := doRelay(t, r, c.method, c.path, c.key, `{}`); code != c.want {
			t.Errorf("%s: %d want %d", name, code, c.want)
		}
	}
	if code, _, _ := doRelay(t, r, "POST", "/v1/chat/completions", r.Key(), strings.Repeat("x", relayBodyLimit+10)); code != 413 && code != 502 {
		t.Errorf("big body: %d", code)
	}
	if seen.snap().calls > 1 { // the oversize body may start a forward, nothing else may
		t.Fatalf("gateway calls %d", seen.snap().calls)
	}
	for _, bad := range []string{"", "a b", strings.Repeat("a", 65), "x/y"} {
		if _, err := NewRelay(gw.Client(), gw.URL, bad); err == nil {
			t.Errorf("run id %q accepted", bad)
		}
	}
	gw.Close()
	if code, _, _ := doRelay(t, r, "POST", "/v1/chat/completions", r.Key(), `{}`); code != 502 {
		t.Errorf("server down: %d", code)
	}
}

// local API: the extension's read-only calls need the run key and answer from the agent
func TestRelayLocalAPI(t *testing.T) {
	gw, seen := fakeGateway(t, 200, "x")
	r, err := NewRelayWith(gw.Client(), gw.URL, "run-1", Local{
		Facts:   func() proto.Facts { return proto.Facts{Hostname: "vm1"} },
		Recipes: func(context.Context) ([]byte, error) { return []byte(`{"items":[{"name":"hello"}]}`), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, p := range []string{"/pi-stone-agent/v1/facts", "/pi-stone-agent/v1/recipes"} {
		if st, _, _ := doRelay(t, r, "GET", p, "", ""); st != 401 {
			t.Errorf("%s without key: %d", p, st)
		}
		if st, _, _ := doRelay(t, r, "GET", p, "wrong", ""); st != 401 {
			t.Errorf("%s with a wrong key: %d", p, st)
		}
	}
	if st, body, _ := doRelay(t, r, "GET", "/pi-stone-agent/v1/facts", r.Key(), ""); st != 200 || !strings.Contains(body, `"hostname":"vm1"`) {
		t.Errorf("facts: %d %s", st, body)
	}
	if st, body, _ := doRelay(t, r, "GET", "/pi-stone-agent/v1/recipes", r.Key(), ""); st != 200 || !strings.Contains(body, "hello") {
		t.Errorf("recipes: %d %s", st, body)
	}
	if st, _, _ := doRelay(t, r, "POST", "/pi-stone-agent/v1/facts", r.Key(), ""); st == 200 {
		t.Error("facts accepted a POST")
	}
	if seen.snap().calls != 0 {
		t.Error("a local call reached the gateway")
	}
	// without handlers the paths are 404, and a server failure is a 502
	r2, _ := NewRelay(gw.Client(), gw.URL, "run-2")
	defer r2.Close()
	if st, _, _ := doRelay(t, r2, "GET", "/pi-stone-agent/v1/facts", r2.Key(), ""); st != 404 {
		t.Errorf("no handler: %d", st)
	}
	r3, _ := NewRelayWith(gw.Client(), gw.URL, "run-3", Local{Recipes: func(context.Context) ([]byte, error) { return nil, errors.New("down") }})
	defer r3.Close()
	if st, body, _ := doRelay(t, r3, "GET", "/pi-stone-agent/v1/recipes", r3.Key(), ""); st != 502 || strings.Contains(body, "down") {
		t.Errorf("server failure: %d %s", st, body)
	}
}

// proposals: the relay forwards to this run's endpoints only, with the run key
func TestRelayProposals(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		w.WriteHeader(409)
		io.WriteString(w, `{"error":{"code":"conflict","message":"host offline"}}`)
	}))
	defer srv.Close()
	r, err := NewRelay(srv.Client(), srv.URL, "run-9")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if st, _, _ := doRelay(t, r, "POST", "/pi-stone-agent/v1/proposals", "", `{}`); st != 401 {
		t.Errorf("without key: %d", st)
	}
	st, body, _ := doRelay(t, r, "POST", "/pi-stone-agent/v1/proposals", r.Key(), `{"recipe":"x","run_id":"other"}`)
	if st != 409 || !strings.Contains(body, "host offline") {
		t.Errorf("status and server text must pass: %d %s", st, body)
	}
	if st, _, _ := doRelay(t, r, "GET", "/pi-stone-agent/v1/proposals/prop_1", r.Key(), ""); st != 409 {
		t.Errorf("get: %d", st)
	}
	if st, _, _ := doRelay(t, r, "GET", "/pi-stone-agent/v1/proposals/a.b", r.Key(), ""); st != 400 {
		t.Errorf("bad id: %d", st)
	}
	if st, _, _ := doRelay(t, r, "POST", "/pi-stone-agent/v1/proposals", r.Key(), strings.Repeat("x", relayProposalBody+1)); st != 413 {
		t.Errorf("big body: %d", st)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 2 || calls[0] != `POST /agent/v1/runs/run-9/proposals {"recipe":"x","run_id":"other"}` || calls[1] != "GET /agent/v1/runs/run-9/proposals/prop_1 " {
		t.Errorf("calls %q", calls)
	}
}

// drafts: the relay names the run itself, needs the run key and caps the body
func TestRelayDrafts(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		w.WriteHeader(201)
		io.WriteString(w, `{"id":"draft_1"}`)
	}))
	defer srv.Close()
	r, err := NewRelay(srv.Client(), srv.URL, "run-9")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if st, _, _ := doRelay(t, r, "POST", "/pi-stone-agent/v1/drafts", "", `{}`); st != 401 {
		t.Errorf("without key: %d", st)
	}
	if st, _, _ := doRelay(t, r, "POST", "/pi-stone-agent/v1/drafts", r.Key(), `{"yaml":"y","reason":"r"}`); st != 201 {
		t.Errorf("draft: %d", st)
	}
	if st, _, _ := doRelay(t, r, "POST", "/pi-stone-agent/v1/drafts", r.Key(), strings.Repeat("x", relayDraftBody+1)); st != 413 {
		t.Errorf("big body: %d", st)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 || calls[0] != `POST /agent/v1/runs/run-9/drafts {"yaml":"y","reason":"r"}` {
		t.Errorf("calls %q", calls)
	}
}
