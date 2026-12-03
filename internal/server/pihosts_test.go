package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Spec pi-inventory: the host list carries the agent's pi installs as facts.pi, bounded like other facts.
func TestHeartbeatPiInstallsBounded(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	f := linuxFacts("vm1")
	long := strings.Repeat("p", 500)
	f.Pi = []proto.PiInstall{{User: "root", Version: "1.6.0", Providers: []string{"openrouter", "<img src=x onerror=alert(1)>", long}, Sessions: 12,
		LastSession: "2026-11-27T22:15:55+01:00", Warnings: []string{"symlink", "evil"}, AuthFile: true}, {User: ""}}
	for range 70 {
		f.Pi = append(f.Pi, proto.PiInstall{User: "u", Sessions: -5})
	}
	e.mustStatus(a.heartbeat(f), 200)

	r := e.do("GET", "/v1/hosts?limit=10", nil)
	e.mustStatus(r, 200)
	var hs struct{ Items []store.Host }
	if err := json.Unmarshal(r.Body, &hs); err != nil || len(hs.Items) != 1 {
		t.Fatalf("hosts: %v %s", err, r.Body)
	}
	pi := hs.Items[0].Facts.Pi
	if len(pi) != 64 {
		t.Fatalf("installs not capped at 64 (empty user dropped): %d", len(pi))
	}
	p := pi[0]
	if p.User != "root" || p.Version != "1.6.0" || p.Sessions != 12 || !p.AuthFile || p.LastSession != "2026-11-27T21:15:55Z" {
		t.Fatalf("install: %+v", p)
	}
	if len(p.Providers) != 3 || p.Providers[1] != "<img src=x onerror=alert(1)>" || len(p.Providers[2]) != 100 {
		t.Fatalf("providers kept as bounded text: %q", p.Providers)
	}
	if len(p.Warnings) != 1 || p.Warnings[0] != "symlink" {
		t.Fatalf("only known warning codes: %v", p.Warnings)
	}
	if pi[1].Sessions != 0 {
		t.Fatalf("negative session count kept: %d", pi[1].Sessions)
	}

	// A heartbeat without pi clears it: the agent's latest scan wins.
	e.mustStatus(a.heartbeat(linuxFacts("vm1")), 200)
	r = e.do("GET", "/v1/hosts/"+a.HostID, nil)
	var h store.Host
	_ = json.Unmarshal(r.Body, &h)
	if len(h.Facts.Pi) != 0 || strings.Contains(string(r.Body), `"pi"`) {
		t.Fatalf("pi not cleared: %s", r.Body)
	}
}

// Spec pi-sessions: the host posts metadata, operators list it newest first; bad ids are refused; bounded.
func TestPiSessionsAPI(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	ok := []proto.PiSession{
		{User: "root", ID: "s-old", Last: "2026-11-27T10:00:00Z", Input: 5, Tools: map[string]int{"bash": 2}},
		{User: "root", ID: "s-new", Name: "<b>x</b>", Last: "2026-11-27T22:00:00+01:00", Input: -3, Cost: 1e12, Models: []string{"m"}},
	}
	e.mustStatus(a.post("/agent/v1/pi/sessions", proto.PiSessionsRequest{Sessions: ok}), 200)
	for _, bad := range []proto.PiSession{{User: "root", ID: "../x"}, {User: "", ID: "s"}, {User: "root", ID: strings.Repeat("a", 65)}} {
		e.mustStatus(a.post("/agent/v1/pi/sessions", proto.PiSessionsRequest{Sessions: []proto.PiSession{bad}}), 400)
	}
	many := make([]proto.PiSession, 501)
	e.mustStatus(a.post("/agent/v1/pi/sessions", proto.PiSessionsRequest{Sessions: many}), 400)

	r := e.do("GET", "/v1/hosts/"+a.HostID+"/pi/sessions", nil)
	e.mustStatus(r, 200)
	var l struct{ Items []store.PiSession }
	if err := json.Unmarshal(r.Body, &l); err != nil || len(l.Items) != 2 {
		t.Fatalf("%v %s", err, r.Body)
	}
	n := l.Items[0]
	if n.ID != "s-new" || n.Last != "2026-11-27T21:00:00Z" || n.Input != 0 || n.Cost != 1e9 || n.Name != "<b>x</b>" || l.Items[1].Tools["bash"] != 2 {
		t.Fatalf("list: %+v", l.Items)
	}
	e.mustStatus(e.do("GET", "/v1/hosts/nope/pi/sessions", nil), 404)
}

// Spec pi-sessions: transcript fetched; one open per session; unknown session 404; content kept out of the audit.
func TestPiTranscriptFetch(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	b := e.enrollAgent("vm2", nil)
	e.mustStatus(a.post("/agent/v1/pi/sessions", proto.PiSessionsRequest{Sessions: []proto.PiSession{{User: "root", ID: "s1", Last: "2026-11-27T10:00:00Z"},
		{User: "dev", ID: "dup", Last: "2026-11-27T10:00:00Z"}, {User: "root", ID: "dup", Last: "2026-11-27T10:00:00Z"}}}), 200)
	base := "/v1/hosts/" + a.HostID + "/pi/"
	e.mustStatus(e.do("POST", base+"sessions/nope/fetch", map[string]string{}), 404)
	e.mustStatus(e.do("POST", base+"sessions/dup/fetch", map[string]string{}), 400)
	e.mustStatus(e.do("POST", base+"sessions/..%2Fx/fetch", map[string]string{}), 400)
	r := e.do("POST", base+"sessions/s1/fetch", map[string]string{})
	e.mustStatus(r, 201)
	var c struct{ ID, State string }
	_ = json.Unmarshal(r.Body, &c)
	e.mustStatus(e.do("POST", base+"sessions/s1/fetch", map[string]string{"user": "root"}), 409)

	pr, _ := a.poll()
	if len(pr.Fetches) != 1 {
		t.Fatalf("poll: %+v", pr)
	}
	var p proto.PiFetchPayload
	if err := json.Unmarshal(pr.Fetches[0].Payload, &p); err != nil || p.FetchID != c.ID || p.User != "root" || p.SessionID != "s1" || p.HostID != a.HostID || len(pr.Fetches[0].Signature) == 0 {
		t.Fatalf("payload %+v %v", p, err)
	}
	if pr, _ := a.poll(); len(pr.Fetches) != 0 {
		t.Fatal("fetch handed out twice")
	}
	r = e.do("GET", base+"transcripts/"+c.ID, nil)
	e.mustStatus(r, 200)
	if !strings.Contains(string(r.Body), `"state":"sent"`) {
		t.Fatalf("open state %s", r.Body)
	}
	up := proto.PiTranscript{Records: []json.RawMessage{json.RawMessage(`{"type":"session","id":"s1"}`), json.RawMessage(`{"text":"MARKER-CONTENT"}`)}, Redactions: 3}
	e.mustStatus(b.post("/agent/v1/pi/fetches/"+c.ID, up), 404) // another host
	e.mustStatus(a.post("/agent/v1/pi/fetches/"+c.ID, up), 200)
	e.mustStatus(a.post("/agent/v1/pi/fetches/"+c.ID, up), 404) // once
	r = e.do("GET", base+"transcripts/"+c.ID, nil)
	e.mustStatus(r, 200)
	var got struct {
		store.PiTranscript
		State string
	}
	if err := json.Unmarshal(r.Body, &got); err != nil || got.State != "done" || len(got.Records) != 2 || got.Redactions != 3 || got.CreatedBy == "" {
		t.Fatalf("transcript %s", r.Body)
	}
	e.mustStatus(e.do("GET", "/v1/hosts/"+b.HostID+"/pi/transcripts/"+c.ID, nil), 404)
	es := auditEntries(t, e)
	if hasAction(es, "pi_session.fetch") == nil || hasAction(es, "pi_session.fetched") == nil || hasAction(es, "pi_session.read") == nil {
		t.Fatal("fetch not audited")
	}
	if j, _ := json.Marshal(es); strings.Contains(string(j), "MARKER") {
		t.Fatal("transcript content in the audit")
	}
	// a refusal is stored as failed without records
	r = e.do("POST", base+"sessions/s1/fetch", map[string]string{})
	_ = json.Unmarshal(r.Body, &c)
	a.poll()
	e.mustStatus(a.post("/agent/v1/pi/fetches/"+c.ID, proto.PiTranscript{Error: "disabled on host", Records: up.Records}), 200)
	r = e.do("GET", base+"transcripts/"+c.ID, nil)
	if !strings.Contains(string(r.Body), `"state":"failed"`) || strings.Contains(string(r.Body), "MARKER") {
		t.Fatalf("refused %s", r.Body)
	}
}
