//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const sessionFile = `{"type":"session","version":3,"id":"01a21f14-554f-739f-b579-e3dba0b5ddfa","timestamp":"2026-11-27T22:15:55.984Z","cwd":"/root"}
{"type":"message","id":"a1","parentId":null,"timestamp":"2026-11-27T22:16:00.000Z","message":{"role":"system","content":"","sections":{"preamble":"MARKER-PROMPT"},"timestamp":1}}
{"type":"message","id":"a2","parentId":"a1","timestamp":"2026-11-27T22:16:01.000Z","message":{"role":"user","content":"export API_TOKEN=MARKER-USER","timestamp":2}}
{"type":"message","id":"a3","parentId":"a2","timestamp":"2026-11-27T22:16:02.000Z","message":{"role":"assistant","content":[{"type":"text","text":"MARKER-TEXT"},{"type":"toolCall","id":"c1","name":"bash","arguments":{"command":"echo MARKER-ARG"}}],"provider":"openrouter","model":"moonshotai/kimi-k2.7-code","usage":{"input":100,"output":20,"cacheRead":0,"cacheWrite":0,"totalTokens":120,"cost":{"total":0.002}},"timestamp":3}}
{"type":"message","id":"a4","parentId":"a3","timestamp":"2026-11-27T22:16:03.000Z","message":{"role":"toolResult","toolCallId":"c1","toolName":"bash","content":[{"type":"text","text":"MARKER-OUTPUT"}],"isError":false,"timestamp":4}}
{"type":"model_change","id":"a5","parentId":"a4","timestamp":"2026-11-27T22:17:00.000Z","provider":"openai","modelId":"gpt-5"}
{"type":"session_info","id":"a6","parentId":"a5","timestamp":"2026-11-27T22:18:00.000Z","name":"Restart runner"}
{"type":"usage","id":"a7","parentId":"a6","timestamp":"2026-11-27T22:19:00.000Z","kind":"cache_warm","model":"gpt-5","usage":{"input":5,"output":1,"cost":{"total":0.001}}}
{"type":"compaction","id":"a8","parentId":"a7","timestamp":"2026-11-27T22:20:00.000Z","summary":"MARKER-SUMMARY","firstKeptEntryId":"a8","usage":{"input":10,"output":4,"cost":{"total":0.003}}}
`

func piSessionHome(t *testing.T) (string, piFile) {
	t.Helper()
	home := t.TempDir()
	rel := ".pi/agent/sessions/--root--/2026-11-27T22-15-55-984Z_01a21f14.jsonl"
	writeIn(t, home, rel, sessionFile)
	return home, piFile{User: "root", UID: uint32(os.Getuid()), Home: home, Rel: rel}
}

// Spec pi-sessions: metadata only; the secret in a bash call and every text never leave the host.
func TestParsePiSession(t *testing.T) {
	_, f := piSessionHome(t)
	s, ok := parsePiSession(f)
	if !ok {
		t.Fatal("not parsed")
	}
	want := proto.PiSession{User: "root", ID: "01a21f14-554f-739f-b579-e3dba0b5ddfa", Name: "Restart runner", Cwd: "/root", Created: "2026-11-27T22:15:55Z",
		Last: "2026-11-27T22:20:00Z", Models: []string{"moonshotai/kimi-k2.7-code", "gpt-5"}, Input: 115, Output: 25, Cost: 0.006, Entries: 8, Tools: map[string]int{"bash": 1}}
	s.Cost = float64(int(s.Cost*1e6+0.5)) / 1e6
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got  %+v\nwant %+v", s, want)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "MARKER") {
		t.Fatalf("content left the host: %s", b)
	}
}

func TestParsePiSessionEdges(t *testing.T) {
	home := t.TempDir()
	// a line over the limit is skipped, the record is partial, later lines still count
	long := `{"type":"message","id":"x","timestamp":"2026-11-27T22:16:00Z","message":{"role":"toolResult","content":"` + strings.Repeat("a", piMaxLine) + `"}}`
	writeIn(t, home, "s/a.jsonl", `{"type":"session","id":"s1","timestamp":"2026-11-27T22:00:00Z"}`+"\r\n"+long+"\n"+`{"type":"session_info","id":"y","timestamp":"2026-11-27T23:00:00Z","name":"after"}`)
	s, ok := parsePiSession(piFile{User: "u", UID: uint32(os.Getuid()), Home: home, Rel: "s/a.jsonl"})
	if !ok || !s.Partial || s.Name != "after" || s.Entries != 2 || s.Last != "2026-11-27T23:00:00Z" {
		t.Fatalf("long line: %v %+v", ok, s)
	}
	// no header, bad id, symlink: not a session
	writeIn(t, home, "s/b.jsonl", `{"type":"message","id":"x"}`)
	writeIn(t, home, "s/c.jsonl", `{"type":"session","id":"../../etc"}`)
	outside := writeIn(t, t.TempDir(), "o.jsonl", `{"type":"session","id":"MARKER"}`)
	if err := os.Symlink(outside, filepath.Join(home, "s/d.jsonl")); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"s/b.jsonl", "s/c.jsonl", "s/d.jsonl", "s/missing.jsonl"} {
		if s, ok := parsePiSession(piFile{User: "u", UID: uint32(os.Getuid()), Home: home, Rel: rel}); ok {
			t.Fatalf("%s parsed: %+v", rel, s)
		}
	}
}

// Spec pi-sessions: incremental; a failed post is retried next cycle.
func TestSendPiSessionsIncremental(t *testing.T) {
	var mu sync.Mutex
	var posts [][]proto.PiSession
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req proto.PiSessionsRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if fail || r.URL.Path != "/agent/v1/pi/sessions" {
			http.Error(w, `{"error":"x"}`, 500)
			return
		}
		posts = append(posts, req.Sessions)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	a := &agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), cl: &apiClient{base: srv.URL, hc: srv.Client()}, piSeen: map[string]piStamp{}}
	home, f1 := piSessionHome(t)
	f2rel := ".pi/agent/sessions/--srv--/b.jsonl"
	writeIn(t, home, f2rel, `{"type":"session","id":"s2","timestamp":"2026-11-27T10:00:00Z"}`)
	files := func() []piFile {
		var out []piFile
		for _, rel := range []string{f1.Rel, f2rel} {
			fi, err := os.Stat(filepath.Join(home, rel))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, piFile{User: "root", UID: uint32(os.Getuid()), Home: home, Rel: rel, Mod: fi.ModTime(), Size: fi.Size()})
		}
		return out
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, p := range posts {
			n += len(p)
		}
		return n
	}
	ctx := context.Background()
	a.sendPiSessions(ctx, files())
	if count() != 2 {
		t.Fatalf("first cycle sent %d", count())
	}
	a.sendPiSessions(ctx, files())
	if count() != 2 {
		t.Fatalf("unchanged files sent again: %d", count())
	}
	// a change while the server fails is kept for the next cycle
	writeIn(t, home, f2rel, `{"type":"session","id":"s2","timestamp":"2026-11-27T10:00:00Z"}`+"\n"+`{"type":"session_info","id":"n","timestamp":"2026-11-27T11:00:00Z","name":"x"}`)
	if err := os.Chtimes(filepath.Join(home, f2rel), time.Now(), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	a.sendPiSessions(ctx, files())
	mu.Lock()
	fail = false
	mu.Unlock()
	a.sendPiSessions(ctx, files())
	if count() != 3 || posts[len(posts)-1][0].Name != "x" {
		t.Fatalf("changed file not resent after failure: %d", count())
	}
}

func TestPiHostsSessionsConfig(t *testing.T) {
	c, err := ParseConfig([]byte(goodCfg), envOf(map[string]string{"PISTONE_PI_HOSTS_SESSIONS": "true"}))
	if err != nil || !c.Spec.PiHosts.Sessions || c.Spec.PiHosts.Inventory {
		t.Fatalf("%v %+v", err, c.Spec.PiHosts)
	}
	if d, _ := ParseConfig([]byte(goodCfg), envOf(nil)); d.Spec.PiHosts.Sessions {
		t.Fatal("sessions on by default")
	}
}
