//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// The real pi, an opt-in test: PISTONE_TEST_PI=/path/to/pi (an install of the pinned upstream
// version, which needs Node). pi talks to the relay; a scripted gateway answers like an
// OpenAI-compatible server and asks for host_facts, then answers in text.
func TestRealPiUsesExtensionTools(t *testing.T) {
	bin := os.Getenv("PISTONE_TEST_PI")
	if bin == "" {
		t.Skip("PISTONE_TEST_PI not set")
	}
	ext, err := filepath.Abs("../../pi/extension/index.ts")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var bodies []string
	gw := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		chunk := func(delta, finish string) {
			io.WriteString(w, `data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"good/model","choices":[{"index":0,"delta":`+delta+`,"finish_reason":`+finish+`}]}`+"\n\n")
		}
		if strings.Contains(string(b), `"role":"tool"`) {
			chunk(`{"role":"assistant","content":"The host runs "}`, `null`)
			chunk(`{"content":"testos."}`, `null`)
			chunk(`{}`, `"stop"`)
		} else {
			chunk(`{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"host_facts","arguments":"{}"}}]}`, `null`)
			chunk(`{}`, `"tool_calls"`)
		}
		io.WriteString(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(gw.Close)
	relay, err := NewRelayWith(gw.Client(), gw.URL, "run-real", Local{
		Facts:   func() proto.Facts { return proto.Facts{Hostname: "vm1", OSName: "testos"} },
		Recipes: func(context.Context) ([]byte, error) { return []byte(`{"items":[]}`), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	os.Mkdir(work, 0o700)
	var got recs
	pi, err := StartPi(t.Context(), PiOptions{Bin: bin, Dir: filepath.Join(root, "agentdir"), WorkDir: work, Extension: ext,
		Model: "good/model", Models: []string{"good/model"}, RelayURL: relay.URL(), RelayKey: relay.Key(),
		Env: []string{"PISTONE_LOCAL_API=" + relay.LocalURL(), "PISTONE_LOCAL_KEY=" + relay.Key()}}, got.add)
	if err != nil {
		t.Fatal(err)
	}
	defer pi.Stop()
	if err := pi.Send(map[string]any{"type": "prompt", "message": "what is this host?"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "agent_end", 60*time.Second, func() bool {
		for _, r := range got.get() {
			if strings.Contains(r, `"type":"agent_end"`) {
				return true
			}
		}
		return false
	})
	all := strings.Join(got.get(), "\n")
	for _, want := range []string{`"type":"tool_execution_start"`, "host_facts", "testos", "The host runs ", "vm1"} {
		if !strings.Contains(all, want) {
			t.Errorf("transcript lacks %q", want)
		}
	}
	mu.Lock()
	first := bodies[0]
	mu.Unlock()
	var req struct {
		Tools []struct {
			Function struct{ Name string } `json:"function"`
		} `json:"tools"`
	}
	if err := json.Unmarshal([]byte(first), &req); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range req.Tools {
		names = append(names, tl.Function.Name)
	}
	if strings.Join(names, ",") != "host_facts,recipe_list,run_check,propose_change,proposal_status" {
		t.Errorf("tools offered to the model: %v, want only the pi-stone tools", names)
	}
}

// The real pi calls run_check: the extension posts a proposal through the relay, waits while it is
// pending, and gives the job output back to the model.
func TestRealPiRunCheckWaitsForProposal(t *testing.T) {
	posted, chats, _ := realPiProposal(t, "run_check", `{\"recipe\":\"disk\",\"reason\":\"look at disk\"}`)
	if !strings.Contains(posted, `"phase":"check"`) || !strings.Contains(posted, `"recipe":"disk"`) || !strings.Contains(posted, "look at disk") {
		t.Errorf("proposal posted: %s", posted)
	}
	if strings.Contains(chats[0], `"run_command"`) {
		t.Error("run_command offered without PISTONE_COMMANDS")
	}
}

// ai.commands any: the real pi gets run_command, which proposes the built-in pi.command recipe with the command.
func TestRealPiRunCommand(t *testing.T) {
	posted, chats, _ := realPiProposal(t, "run_command", `{\"command\":\"df -h / | tail -1\",\"reason\":\"look at disk\"}`, "PISTONE_COMMANDS=1")
	if !strings.Contains(posted, `"recipe":"pi.command"`) || !strings.Contains(posted, `"phase":"apply"`) || !strings.Contains(posted, `"COMMAND":"df -h / | tail -1"`) {
		t.Errorf("proposal posted: %s", posted)
	}
	if !strings.Contains(chats[0], `"run_command"`) {
		t.Error("run_command not offered")
	}
}

// realPiProposal has the real pi call tool with args once, answers the proposal as pending and then with a job
// output, and checks that the tool waited and the model got the output flagged as untrusted. It returns the
// proposal body and the model requests.
func realPiProposal(t *testing.T, tool, args string, env ...string) (posted string, chats []string, gets int) {
	t.Helper()
	bin := os.Getenv("PISTONE_TEST_PI")
	if bin == "" {
		t.Skip("PISTONE_TEST_PI not set")
	}
	ext, _ := filepath.Abs("../../pi/extension/index.ts")
	var mu sync.Mutex
	gw := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/agent/v1/runs/run-real/proposals" && r.Method == "POST":
			posted = string(b)
			w.WriteHeader(201)
			io.WriteString(w, `{"id":"prop_1","state":"pending"}`)
		case r.URL.Path == "/agent/v1/runs/run-real/proposals/prop_1":
			gets++
			if gets < 2 {
				io.WriteString(w, `{"id":"prop_1","state":"pending"}`)
				return
			}
			io.WriteString(w, `{"id":"prop_1","state":"approved","job":{"state":"succeeded","status":"succeeded","cells":[{"id":"check","exit_code":0,"output":"DISK-OK 41%"}]}}`)
		case r.URL.Path == relayPath:
			chats = append(chats, string(b))
			w.Header().Set("Content-Type", "text/event-stream")
			chunk := func(delta, finish string) {
				io.WriteString(w, `data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"good/model","choices":[{"index":0,"delta":`+delta+`,"finish_reason":`+finish+`}]}`+"\n\n")
			}
			if strings.Contains(string(b), `"role":"tool"`) {
				chunk(`{"role":"assistant","content":"Disk is fine."}`, `null`)
				chunk(`{}`, `"stop"`)
			} else {
				chunk(`{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"`+tool+`","arguments":"`+args+`"}}]}`, `null`)
				chunk(`{}`, `"tool_calls"`)
			}
			io.WriteString(w, "data: [DONE]\n\n")
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(gw.Close)
	relay, err := NewRelay(gw.Client(), gw.URL, "run-real")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	os.Mkdir(work, 0o700)
	var got recs
	pi, err := StartPi(t.Context(), PiOptions{Bin: bin, Dir: filepath.Join(root, "agentdir"), WorkDir: work, Extension: ext,
		Model: "good/model", Models: []string{"good/model"}, RelayURL: relay.URL(), RelayKey: relay.Key(),
		Env: append([]string{"PISTONE_LOCAL_API=" + relay.LocalURL(), "PISTONE_LOCAL_KEY=" + relay.Key(), "PISTONE_POLL_MS=100"}, env...)}, got.add)
	if err != nil {
		t.Fatal(err)
	}
	defer pi.Stop()
	if err := pi.Send(map[string]any{"type": "prompt", "message": "check the disk"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "agent_end", 60*time.Second, func() bool {
		for _, r := range got.get() {
			if strings.Contains(r, `"type":"agent_end"`) {
				return true
			}
		}
		return false
	})
	mu.Lock()
	defer mu.Unlock()
	if gets < 2 {
		t.Errorf("the tool did not wait while pending: %d polls", gets)
	}
	if len(chats) != 2 || !strings.Contains(chats[1], "DISK-OK 41%") || !strings.Contains(chats[1], "untrusted") {
		t.Fatalf("the model did not get the job output flagged as untrusted: %d requests", len(chats))
	}
	if !strings.Contains(strings.Join(got.get(), "\n"), "Disk is fine.") {
		t.Error("no final answer")
	}
	return posted, chats, gets
}
