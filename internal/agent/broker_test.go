package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
)

type brokerEnv struct {
	dir  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newBrokerEnv(t *testing.T) *brokerEnv {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &brokerEnv{dir: t.TempDir(), pub: pub, priv: priv}
}

func (e *brokerEnv) broker(t *testing.T, pol Policy) *Broker {
	st, err := OpenState(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	seen, err := st.OpenSeen(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { seen.Close() })
	pol.applyDefaults()
	return &Broker{HostID: "host-1", Pub: e.pub, Policy: pol, Seen: seen, Now: time.Now}
}

func (e *brokerEnv) env(p proto.JobPayload) proto.Envelope {
	b, _ := json.Marshal(p)
	return proto.Envelope{Payload: b, Signature: sign.Sign(e.priv, b)}
}

func TestBrokerVerify(t *testing.T) {
	now := time.Now()
	ok := func(id string) proto.JobPayload { return basePayload(id, "host-1", bashCell("c1", "echo hi")) }
	mut := func(f func(p *proto.JobPayload)) proto.JobPayload { p := ok("j"); f(&p); return p }
	badCell := bashCell("c1", "echo hi")
	badCell.Sha256 = sign.CellSHA256("echo other")

	tests := []struct {
		name   string
		pol    Policy
		p      proto.JobPayload
		tamper func(*proto.Envelope)
		want   string // empty = accepted
	}{
		// negative cases first
		{name: "tampered payload", p: ok("j"), tamper: func(e *proto.Envelope) { e.Payload[len(e.Payload)-3] ^= 1 }, want: ReasonBadSignature},
		{name: "empty signature", p: ok("j"), tamper: func(e *proto.Envelope) { e.Signature = nil }, want: ReasonBadSignature},
		{name: "signed by another key", p: ok("j"), tamper: func(e *proto.Envelope) {
			_, other, _ := ed25519.GenerateKey(rand.Reader)
			e.Signature = sign.Sign(other, e.Payload)
		}, want: ReasonBadSignature},
		{name: "wrong host", p: basePayload("j", "host-2", bashCell("c1", "echo hi")), want: ReasonWrongHost},
		{name: "expired", p: mut(func(p *proto.JobPayload) { p.Expires = now.Add(-5 * time.Minute) }), want: ReasonExpired},
		{name: "not yet valid", p: mut(func(p *proto.JobPayload) {
			p.NotBefore = now.Add(5 * time.Minute)
			p.Expires = now.Add(20 * time.Minute)
		}), want: ReasonNotYetValid},
		{name: "cell hash mismatch", p: mut(func(p *proto.JobPayload) { p.Cells = []proto.Cell{badCell} }), want: ReasonHashMismatch},
		{name: "risk reboot above default policy", p: mut(func(p *proto.JobPayload) { p.Risk = "reboot" }), want: ReasonRisk},
		{name: "risk restart above default policy", p: mut(func(p *proto.JobPayload) { p.Risk = "restart" }), want: ReasonRisk},
		{name: "unknown risk", p: mut(func(p *proto.JobPayload) { p.Risk = "whatever" }), want: ReasonRisk},
		{name: "typescript runtime", p: mut(func(p *proto.JobPayload) { p.Cells = []proto.Cell{cell("c1", "typescript", "apply", "x")} }), want: ReasonRuntime},
		{name: "runtime not in allow list", pol: Policy{AllowRuntimes: []string{"bash"}}, p: mut(func(p *proto.JobPayload) { p.Cells = []proto.Cell{cell("c1", "python", "apply", "x")} }), want: ReasonRuntime},
		{name: "bad param name", p: mut(func(p *proto.JobPayload) { p.Params = map[string]string{"A=B": "x"} }), want: ReasonBadParam},
		{name: "dry run required first", pol: Policy{RequireDryRunFirst: true}, p: ok("j"), want: ReasonDryRunFirst},
		// ordering: the earlier check wins
		{name: "order: bad signature before wrong host", p: basePayload("j", "host-2", bashCell("c1", "x")), tamper: func(e *proto.Envelope) { e.Signature = nil }, want: ReasonBadSignature},
		{name: "order: wrong host before expired", p: mut(func(p *proto.JobPayload) { p.HostID = "host-2"; p.Expires = now.Add(-time.Hour) }), want: ReasonWrongHost},
		{name: "order: expired before hash mismatch", p: mut(func(p *proto.JobPayload) { p.Cells = []proto.Cell{badCell}; p.Expires = now.Add(-time.Hour) }), want: ReasonExpired},
		{name: "order: hash mismatch before risk", p: mut(func(p *proto.JobPayload) { p.Cells = []proto.Cell{badCell}; p.Risk = "reboot" }), want: ReasonHashMismatch},
		{name: "order: risk before runtime", p: mut(func(p *proto.JobPayload) {
			p.Risk = "reboot"
			p.Cells = []proto.Cell{cell("c1", "typescript", "apply", "x")}
		}), want: ReasonRisk},
		// accepted
		{name: "valid", p: ok("j")},
		{name: "expired within skew is accepted", p: mut(func(p *proto.JobPayload) { p.Expires = now.Add(-30 * time.Second) })},
		{name: "not_before within skew is accepted", p: mut(func(p *proto.JobPayload) { p.NotBefore = now.Add(30 * time.Second) })},
		{name: "reboot allowed by policy", pol: Policy{AllowRisks: []string{"reboot"}}, p: mut(func(p *proto.JobPayload) { p.Risk = "reboot" })},
		{name: "typescript cell of another phase is not run", p: mut(func(p *proto.JobPayload) {
			p.Cells = append(p.Cells, cell("ts", "typescript", "rollback", "x"))
		})},
		{name: "cell for another os is not run", p: mut(func(p *proto.JobPayload) {
			c := bashCell("w", "x")
			c.Runtime, c.OS = "typescript", []string{"plan9"}
			p.Cells = append(p.Cells, c)
		})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newBrokerEnv(t)
			b := e.broker(t, tc.pol)
			env := e.env(tc.p)
			if tc.tamper != nil {
				tc.tamper(&env)
			}
			got, rej := b.Verify(env)
			if tc.want == "" {
				if rej != nil || got == nil {
					t.Fatalf("want accepted, got %v", rej)
				}
				return
			}
			if rej == nil || rej.Reason != tc.want {
				t.Fatalf("want reason %q, got %v", tc.want, rej)
			}
			if got != nil {
				t.Fatal("rejected job must not return a payload")
			}
		})
	}
}

func TestBrokerRuntimeUnavailableOnHost(t *testing.T) {
	e := newBrokerEnv(t)
	b := e.broker(t, Policy{})
	b.Runtime = func(string) bool { return false }
	_, rej := b.Verify(e.env(basePayload("j", "host-1", bashCell("c", "x"))))
	if rej == nil || rej.Reason != ReasonRuntime {
		t.Fatalf("got %v", rej)
	}
}

func TestBrokerReplay(t *testing.T) {
	e := newBrokerEnv(t)
	env := e.env(basePayload("j1", "host-1", bashCell("c", "echo")))
	b := e.broker(t, Policy{})
	if _, rej := b.Verify(env); rej != nil {
		t.Fatal(rej)
	}
	if _, rej := b.Verify(env); rej == nil || rej.Reason != ReasonReplay {
		t.Fatalf("second delivery: %v", rej)
	}
	// "restart": a new broker over the same state dir must still refuse.
	b2 := e.broker(t, Policy{})
	if _, rej := b2.Verify(env); rej == nil || rej.Reason != ReasonReplay {
		t.Fatalf("after restart: %v", rej)
	}
	// A different job id is fine.
	if _, rej := b2.Verify(e.env(basePayload("j2", "host-1", bashCell("c", "echo")))); rej != nil {
		t.Fatal(rej)
	}
}

func TestBrokerRejectedJobCannotBeReplayedLater(t *testing.T) {
	e := newBrokerEnv(t)
	b := e.broker(t, Policy{})
	bad := bashCell("c", "echo")
	bad.Sha256 = sign.CellSHA256("other")
	env := e.env(basePayload("j1", "host-1", bad))
	if _, rej := b.Verify(env); rej == nil || rej.Reason != ReasonHashMismatch {
		t.Fatal(rej)
	}
	if _, rej := b.Verify(env); rej == nil || rej.Reason != ReasonReplay {
		t.Fatalf("got %v", rej)
	}
}

func TestBrokerDryRunThenApply(t *testing.T) {
	e := newBrokerEnv(t)
	b := e.broker(t, Policy{RequireDryRunFirst: true})
	dry := basePayload("d", "host-1", bashCell("c", "x"))
	dry.DryRun = true
	if _, rej := b.Verify(e.env(dry)); rej != nil {
		t.Fatal(rej)
	}
	if _, rej := b.Verify(e.env(basePayload("a", "host-1", bashCell("c", "x")))); rej != nil {
		t.Fatalf("apply after dry run: %v", rej)
	}
}

func TestRouteID(t *testing.T) {
	for in, want := range map[string]string{`{"job_id":"abc"}`: "abc", `not json`: "", `{}`: ""} {
		if got := RouteID([]byte(in)); got != want {
			t.Errorf("RouteID(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSelectCells(t *testing.T) {
	other := "plan9"
	mk := func(id, phase string, os ...string) proto.Cell {
		c := bashCell(id, id)
		c.Phase, c.OS = phase, os
		return c
	}
	here := runtime.GOOS
	tests := []struct {
		name  string
		phase string
		dry   bool
		cells []proto.Cell
		want  []string
	}{
		{"phase and os filter, order kept", "apply", false, []proto.Cell{mk("a", "apply", here), mk("b", "check", here), mk("c", "apply", other), mk("d", "apply", here)}, []string{"a", "d"}},
		{"empty os means all", "apply", false, []proto.Cell{mk("a", "apply")}, []string{"a"}},
		{"check phase", "check", false, []proto.Cell{mk("a", "apply", here), mk("b", "check", here)}, []string{"b"}},
		{"dry run apply prefers check cells", "apply", true, []proto.Cell{mk("a", "apply", here), mk("b", "check", here)}, []string{"b"}},
		{"dry run apply without check cells runs apply", "apply", true, []proto.Cell{mk("a", "apply", here)}, []string{"a"}},
		{"real apply ignores check cells", "apply", false, []proto.Cell{mk("a", "apply", here), mk("b", "check", here)}, []string{"a"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, c := range SelectCells(&proto.JobPayload{Phase: tc.phase, DryRun: tc.dry, Cells: tc.cells}) {
				got = append(got, c.ID)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v want %v", got, tc.want)
				}
			}
		})
	}
}

func TestSeenStorePrunesOldAndPersists(t *testing.T) {
	st, _ := OpenState(filepath.Join(t.TempDir(), "s"))
	now := time.Now()
	s, _ := st.OpenSeen(now)
	s.Add("old", now.Add(-time.Hour))
	s.Add("live", now.Add(time.Hour))
	s.Close()
	s2, err := st.OpenSeen(now)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if ok, _ := s2.Add("live", now.Add(time.Hour)); ok {
		t.Error("live id must persist")
	}
	if ok, _ := s2.Add("old", now.Add(time.Hour)); !ok {
		t.Error("id expired long ago is pruned")
	}
	if _, err := s2.Add("bad id\n", now); err == nil {
		t.Error("id with whitespace must be refused")
	}
}
