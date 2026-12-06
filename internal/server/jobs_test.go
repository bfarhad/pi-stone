package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

func windowsFacts(host string) proto.Facts {
	return proto.Facts{Hostname: host, OSFamily: "windows", OSName: "Windows Server", OSVersion: "2022", Arch: "amd64",
		Runtimes: map[string]string{"powershell": "5.1"}, AgentVersion: "0.1.0", Fingerprint: "win-2022"}
}

// jobs: One job per host, Signed envelope
func TestJobPerHostAndSignedEnvelope(t *testing.T) {
	e := newEnv(t)
	var agents []*agent
	var ids []string
	for i := 0; i < 3; i++ {
		a := e.enrollAgent(fmt.Sprintf("h%d", i), nil)
		agents = append(agents, a)
		ids = append(ids, a.HostID)
	}
	name, ver := e.verifiedRecipe(recipeYAML("signed", "read", ""))
	r := e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": ids, "phase": "apply", "params": map[string]any{"NAME": "bob"}}), 201)
	jobs := jobIDs(t, r)
	if len(jobs) != 3 || jobs[0] == jobs[1] || jobs[1] == jobs[2] {
		t.Fatalf("jobs %v", jobs)
	}
	nonces := map[string]bool{}
	pub := ed25519.PublicKey(agents[0].Resp.SigningPublicKey)
	for i, a := range agents {
		pr, _ := a.poll()
		if len(pr.Jobs) != 1 {
			t.Fatalf("host %d got %d jobs", i, len(pr.Jobs))
		}
		env := pr.Jobs[0]
		if !sign.Verify(pub, env.Payload, env.Signature) || env.KeyID != a.Resp.SigningKeyID {
			t.Fatal("signature does not verify with the enrollment key")
		}
		tampered := append([]byte(nil), env.Payload...)
		tampered[len(tampered)/2] ^= 1
		if sign.Verify(pub, tampered, env.Signature) {
			t.Fatal("tampered payload verifies")
		}
		p := decodePayload(t, env)
		if p.JobID != jobs[i] || p.HostID != a.HostID || p.Recipe.Name != name || p.Recipe.Version != ver || p.Phase != "apply" || p.DryRun || p.Risk != "read" {
			t.Fatalf("payload %+v", p)
		}
		if p.Params["NAME"] != "bob" || p.Params["COUNT"] != "1" {
			t.Fatalf("params %v", p.Params)
		}
		if len(p.Cells) != 1 || p.Cells[0].Sha256 != sign.CellSHA256(p.Cells[0].Source) || p.Cells[0].Source != "echo hello $PARAMETER_NAME" {
			t.Fatalf("cells %+v", p.Cells)
		}
		if p.Nonce == "" || nonces[p.Nonce] {
			t.Fatal("nonce missing or reused")
		}
		nonces[p.Nonce] = true
		if p.Expires.Sub(p.NotBefore) != 900*time.Second || p.NotBefore.After(e.clk.Now()) {
			t.Fatalf("window %v .. %v", p.NotBefore, p.Expires)
		}
		if e.job(jobs[i])["state"] != "dispatched" {
			t.Fatal("job not dispatched after poll")
		}
	}
	// the signed payload bytes are exactly what was signed (no re-encoding on the way out)
	pr, _ := agents[0].poll()
	if len(pr.Jobs) != 0 {
		t.Fatal("job delivered twice")
	}
}

// jobs: Unknown host / revoked host: nothing created for any host
func TestCreateJobUnknownOrRevokedHost(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	b := e.enrollAgent("b", nil)
	name, _ := e.verifiedRecipe(recipeYAML("x", "read", ""))
	e.mustStatus(e.do("POST", "/v1/hosts/"+b.HostID+"/revoke", nil), 200)
	cases := []struct {
		name  string
		hosts []string
		want  int
	}{
		{"unknown", []string{a.HostID, "h-unknown"}, 404},
		{"revoked", []string{a.HostID, b.HostID}, 409},
		{"empty", []string{}, 422},
	}
	for _, tc := range cases {
		if r := e.createJob(map[string]any{"recipe": name, "hosts": tc.hosts}); r.Status != tc.want {
			t.Errorf("%s: %d, want %d: %s", tc.name, r.Status, tc.want, r.Body)
		}
	}
	if l := e.mustStatus(e.do("GET", "/v1/jobs", nil), 200).JSON(t)["items"].([]any); len(l) != 0 {
		t.Fatalf("jobs were created: %v", l)
	}
	if r := e.createJob(map[string]any{"recipe": "nope", "hosts": []string{a.HostID}}); r.Status != 404 {
		t.Errorf("unknown recipe: %d", r.Status)
	}
	if r := e.createJob(map[string]any{"recipe": name, "version": 99, "hosts": []string{a.HostID}}); r.Status != 404 {
		t.Errorf("unknown version: %d", r.Status)
	}
	// request validation
	for n, body := range map[string]map[string]any{
		"bad phase": {"recipe": name, "hosts": []string{a.HostID}, "phase": "destroy"}, "ttl too big": {"recipe": name, "hosts": []string{a.HostID}, "ttl_seconds": 3601},
		"negative ttl": {"recipe": name, "hosts": []string{a.HostID}, "ttl_seconds": -5}, "no recipe": {"hosts": []string{a.HostID}},
	} {
		if r := e.createJob(body); r.Status != 422 {
			t.Errorf("%s: %d", n, r.Status)
		}
	}
	if r := e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "bogus": 1}); r.Status != 400 {
		t.Errorf("unknown field: %d", r.Status)
	}
}

// jobs: Central gate before signing
func TestCentralGate(t *testing.T) {
	e := newEnv(t)
	normal := e.enrollAgent("normal", nil)
	sandbox := e.enrollAgent("sandbox", map[string]string{"sandbox": "true"})
	win := e.enrollAgentFacts(windowsFacts("win"), nil)
	noRuntime := linuxFacts("bare")
	noRuntime.Runtimes = map[string]string{}
	bare := e.enrollAgentFacts(noRuntime, nil)

	draft, _ := mustPut(e, recipeYAML("draft-r", "read", ""))
	winOnly, _ := mustPut(e, recipeYAML("win-only", "read", "  applies_to: { os.family: [windows] }\n"))
	verified, _ := e.verifiedRecipe(recipeYAML("verified-r", "write", ""))
	approvedName, approvedVer := mustPut(e, recipeYAML("approved-r", "write", ""))
	for _, to := range []string{"candidate", "verified", "approved"} {
		e.mustStatus(e.promote(approvedName, approvedVer, to), 200)
	}

	cases := []struct {
		name   string
		body   map[string]any
		want   int
		reason string
	}{
		{"unverified on normal host", map[string]any{"recipe": draft, "hosts": []string{normal.HostID}, "phase": "apply"}, 409, "recipe not verified"},
		{"unverified on sandbox host", map[string]any{"recipe": draft, "hosts": []string{sandbox.HostID}, "phase": "apply"}, 201, ""},
		{"check on draft", map[string]any{"recipe": draft, "hosts": []string{normal.HostID}, "phase": "check"}, 201, ""},
		{"default phase is check", map[string]any{"recipe": draft, "hosts": []string{normal.HostID}}, 201, ""},
		{"verified apply", map[string]any{"recipe": verified, "hosts": []string{normal.HostID}, "phase": "apply", "ack_risk": true}, 201, ""},
		{"approved apply", map[string]any{"recipe": approvedName, "hosts": []string{normal.HostID}, "phase": "apply", "ack_risk": true}, 201, ""},
		{"os mismatch", map[string]any{"recipe": winOnly, "hosts": []string{normal.HostID}, "phase": "check"}, 409, "os mismatch"},
		{"os mismatch on windows host for linux cells", map[string]any{"recipe": draft, "hosts": []string{win.HostID}, "phase": "check"}, 409, "no cells"},
		{"runtime missing", map[string]any{"recipe": draft, "hosts": []string{bare.HostID}, "phase": "check"}, 409, "runtime missing: bash"},
		{"mixed hosts one fails none created", map[string]any{"recipe": draft, "hosts": []string{sandbox.HostID, normal.HostID}, "phase": "apply"}, 409, "recipe not verified"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := countJobs(t, e)
			r := e.createJob(tc.body)
			if r.Status != tc.want {
				t.Fatalf("status %d, want %d: %s", r.Status, tc.want, r.Body)
			}
			if tc.want == 409 {
				if !strings.Contains(r.ErrMsg(), tc.reason) {
					t.Fatalf("reason %q lacks %q", r.ErrMsg(), tc.reason)
				}
				if countJobs(t, e) != before {
					t.Fatal("a job was created by a refused request")
				}
			}
		})
	}
	// host offline longer than 5 minutes: refused for apply, fine for check
	e.clk.Advance(6 * time.Minute)
	if r := e.createJob(map[string]any{"recipe": verified, "hosts": []string{normal.HostID}, "phase": "apply"}); r.Status != 409 || !strings.Contains(r.ErrMsg(), "host offline") {
		t.Fatalf("offline apply: %d %s", r.Status, r.Body)
	}
	if r := e.createJob(map[string]any{"recipe": draft, "hosts": []string{normal.HostID}, "phase": "check"}); r.Status != 201 {
		t.Fatalf("offline check: %d", r.Status)
	}
	e.mustStatus(normal.heartbeat(linuxFacts("normal")), 200)
	if r := e.createJob(map[string]any{"recipe": verified, "hosts": []string{normal.HostID}, "phase": "apply", "ack_risk": true}); r.Status != 201 {
		t.Fatalf("apply after heartbeat: %d", r.Status)
	}
}

// run-safety: a real apply above risk read needs ack_risk, and the acknowledgement is audited
func TestAckRisk(t *testing.T) {
	e := newEnv(t)
	h := e.enrollAgent("ack", nil)
	writeR, _ := e.verifiedRecipe(recipeYAML("ack-write", "write", ""))
	readR, _ := e.verifiedRecipe(recipeYAML("ack-read", "read", ""))
	apply := func(recipe string, extra map[string]any) resp {
		body := map[string]any{"recipe": recipe, "hosts": []string{h.HostID}, "phase": "apply"}
		for k, val := range extra {
			body[k] = val
		}
		return e.createJob(body)
	}
	cases := []struct {
		name   string
		recipe string
		extra  map[string]any
		want   int
	}{
		{"write apply without ack", writeR, nil, 409},
		{"write apply with ack", writeR, map[string]any{"ack_risk": true, "ack_via": "cli"}, 201},
		{"write dry run needs none", writeR, map[string]any{"dry_run": true}, 201},
		{"read apply needs none", readR, nil, 201},
		{"bad ack_via", writeR, map[string]any{"ack_risk": true, "ack_via": "telepathy"}, 422},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := countJobs(t, e)
			r := apply(tc.recipe, tc.extra)
			if r.Status != tc.want {
				t.Fatalf("status %d, want %d: %s", r.Status, tc.want, r.Body)
			}
			if tc.want == 409 {
				if !strings.Contains(string(r.Body), "ack_required") || !strings.Contains(r.ErrMsg(), "no sandbox") {
					t.Fatalf("body %s", r.Body)
				}
				if countJobs(t, e) != before {
					t.Fatal("a job was created without acknowledgement")
				}
			}
		})
	}
	// the acknowledgement and its source are in the audit chain
	out := e.req("GET", "/v1/audit?limit=200", e.token, "", nil).JSON(t)
	found := false
	for _, it := range out["items"].([]any) {
		en := it.(map[string]any)
		if en["action"] == "job.create" {
			if d, ok := en["detail"].(map[string]any); ok && d["ack_risk"] == true && d["ack_via"] == "cli" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("no job.create audit entry with ack_risk and ack_via=cli")
	}
}

func mustPut(e *env, y string) (string, int) {
	r := e.mustStatus(e.putRecipe(y), 201).JSON(e.t)
	return r["name"].(string), int(r["version"].(float64))
}

func countJobs(t *testing.T, e *env) int {
	js, _ := e.st.ListJobs(context.Background(), store.JobFilter{}, 0, 0)
	return len(js)
}

// jobs: dry run selects check cells; apply cells with dry_run otherwise
func TestPlanThroughAPI(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", map[string]string{"sandbox": "true"})
	withCheck := func(n string) string {
		return recipeYAML(n, "read", "") + "    - { id: check, type: code, runtime: bash, os: linux, phase: check, source: \"echo check\" }\n"
	}
	cases := []struct {
		name, yaml, phase string
		dry               bool
		wantPhase, cell   string
		wantDry           bool
	}{
		{"apply", withCheck("wc1"), "apply", false, "apply", "apply", false},
		{"check phase uses check cells", withCheck("wc2"), "check", false, "check", "check", true},
		{"dry run uses check cells", withCheck("wc3"), "apply", true, "check", "check", true},
		{"check phase without check cells is a dry-run apply", recipeYAML("no-check", "read", ""), "check", false, "apply", "apply", true},
		{"dry run without check cells", recipeYAML("no-check2", "read", ""), "apply", true, "apply", "apply", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			name, _ := mustPut(e, tc.yaml)
			e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": tc.phase, "dry_run": tc.dry}), 201)
			pr, _ := a.poll()
			p := decodePayload(t, pr.Jobs[0])
			if p.Phase != tc.wantPhase || p.DryRun != tc.wantDry || len(p.Cells) != 1 || p.Cells[0].ID != tc.cell {
				t.Fatalf("payload phase=%s dry=%v cells=%+v", p.Phase, p.DryRun, p.Cells)
			}
		})
	}
}

// jobs: State machine
func TestStateMachine(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	name, _ := e.verifiedRecipe(recipeYAML("sm", "read", ""))
	mk := func() string {
		return jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	}
	// cancel queued: never delivered
	q := mk()
	c := e.mustStatus(e.do("POST", "/v1/jobs/"+q+"/cancel", nil), 200).JSON(t)
	if c["state"] != "cancelled" {
		t.Fatalf("cancel: %v", c)
	}
	if pr, _ := a.poll(); len(pr.Jobs) != 0 {
		t.Fatal("cancelled job delivered")
	}
	// cancelled is terminal
	if r := e.do("POST", "/v1/jobs/"+q+"/cancel", nil); r.Status != 409 {
		t.Fatalf("cancel twice: %d", r.Status)
	}
	// succeeded is final
	j := mk()
	a.poll()
	e.mustStatus(a.result(j, proto.Result{Status: "succeeded"}), 200)
	if r := e.do("POST", "/v1/jobs/"+j+"/cancel", nil); r.Status != 409 {
		t.Fatalf("cancel succeeded: %d", r.Status)
	}
	if e.job(j)["state"] != "succeeded" {
		t.Fatal("terminal state changed")
	}
	// cancel dispatched, then a late result is refused
	d := mk()
	a.poll()
	e.mustStatus(e.do("POST", "/v1/jobs/"+d+"/cancel", nil), 200)
	if r := a.result(d, proto.Result{Status: "succeeded"}); r.Status != 409 {
		t.Fatalf("result after cancel: %d", r.Status)
	}
	if e.job(d)["state"] != "cancelled" {
		t.Fatal("cancelled job changed state")
	}
	if r := e.do("POST", "/v1/jobs/nope/cancel", nil); r.Status != 404 {
		t.Fatalf("cancel unknown: %d", r.Status)
	}
	// history records every transition
	h := e.job(j)["history"].([]any)
	var states []string
	for _, x := range h {
		states = append(states, x.(map[string]any)["state"].(string))
	}
	if strings.Join(states, ",") != "queued,dispatched,succeeded" {
		t.Fatalf("history %v", states)
	}
}

// agent-channel: expiry (a job not acknowledged within expires moves to expired)
func TestExpirySweeper(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	name, _ := e.verifiedRecipe(recipeYAML("exp", "read", ""))
	mk := func() string {
		return jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "ttl_seconds": 10}), 201))[0]
	}
	queued, dispatched, fresh := mk(), mk(), mk()
	_ = fresh
	// dispatch only the first job by hand
	e.st.UpdateJob(context.Background(), dispatched, func(j *store.Job) error { e.srv.setState(j, store.JobDispatched); return nil })
	e.clk.Advance(11 * time.Second)
	if err := e.srv.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{queued, fresh} {
		if s := e.job(id)["state"]; s != "expired" {
			t.Errorf("%s: %v", id, s)
		}
	}
	// a dispatched job keeps its result slot: the host may be running it past the expiry
	if s := e.job(dispatched)["state"]; s != "dispatched" {
		t.Fatalf("dispatched job swept inside the grace: %v", s)
	}
	e.mustStatus(a.result(dispatched, proto.Result{Status: "succeeded"}), 200)
	if s := e.job(dispatched)["state"]; s != "succeeded" {
		t.Fatalf("result after expiry lost: %v", s)
	}
	// a job that expired while still queued was never given to the host: no result
	if r := a.result(queued, proto.Result{Status: "succeeded"}); r.Status != 409 || e.job(queued)["state"] != "expired" {
		t.Fatalf("result for a never-dispatched job: %d %v", r.Status, e.job(queued)["state"])
	}
	// past the grace a silent dispatched job expires, and a late result is still stored
	silent := mk()
	e.st.UpdateJob(context.Background(), silent, func(j *store.Job) error { e.srv.setState(j, store.JobDispatched); return nil })
	e.clk.Advance(dispatchGrace + 11*time.Second)
	if err := e.srv.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := e.job(silent)["state"]; s != "expired" {
		t.Fatalf("silent dispatched job: %v", s)
	}
	e.mustStatus(a.result(silent, proto.Result{Status: "failed"}), 200)
	if s := e.job(silent)["state"]; s != "failed" {
		t.Fatalf("late result: %v", s)
	}
	if pr, _ := a.poll(); len(pr.Jobs) != 0 {
		t.Fatal("expired job delivered")
	}
	// a poll expires an overdue queued job itself without waiting for the sweeper
	late := mk()
	e.clk.Advance(11 * time.Second)
	if pr, _ := a.poll(); len(pr.Jobs) != 0 || e.job(late)["state"] != "expired" {
		t.Fatal("overdue queued job was dispatched")
	}
}

// jobs: Recovery after server restart
func TestRecoveryAfterRestart(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	name, _ := e.verifiedRecipe(recipeYAML("rec", "read", ""))
	mk := func(ttl int) string {
		return jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "ttl_seconds": ttl}), 201))[0]
	}
	dispatched := mk(60)
	a.poll()
	queuedShort, queuedLong := mk(60), mk(3000)
	e.clk.Advance(120 * time.Second) // server "down" while the clock runs
	e.restart()
	if s := e.job(dispatched)["state"]; s != "dispatched" {
		t.Errorf("dispatched inside the grace: %v", s)
	}
	if s := e.job(queuedShort)["state"]; s != "expired" {
		t.Errorf("queued past expiry: %v", s)
	}
	if s := e.job(queuedLong)["state"]; s != "queued" {
		t.Errorf("deliverable job must stay queued: %v", s)
	}
}

// recipes: Parameters are typed; Parameter names and values; jobs: secrets
func TestJobParameters(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	y := strings.Replace(recipeYAML("params", "read", ""), "COUNT: { type: int, default: 1 }", "COUNT: { type: int }\n    FLAG: { type: bool, default: false }\n    ITEMS: { type: list, default: [a, b] }", 1)
	name, _ := e.verifiedRecipe(y)
	create := func(p map[string]any) resp {
		return e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "params": p})
	}
	cases := []struct {
		name   string
		params map[string]any
		want   int
	}{
		{"ok", map[string]any{"COUNT": 3}, 201},
		{"wrong type int", map[string]any{"COUNT": "abc"}, 422},
		{"wrong type bool", map[string]any{"COUNT": 1, "FLAG": "perhaps"}, 422},
		{"wrong type list", map[string]any{"COUNT": 1, "ITEMS": "a,b"}, 422},
		{"wrong type string", map[string]any{"COUNT": 1, "NAME": 5}, 422},
		{"required missing", map[string]any{}, 422},
		{"unknown param", map[string]any{"COUNT": 1, "NOPE": "x"}, 422},
		{"nul byte", map[string]any{"COUNT": 1, "NAME": "a\u0000b"}, 422},
		{"larger than 64 KiB", map[string]any{"COUNT": 1, "NAME": strings.Repeat("a", 64<<10+1)}, 422},
		{"exactly 64 KiB", map[string]any{"COUNT": 1, "NAME": strings.Repeat("a", 64<<10)}, 201},
		{"dry run is not a param", map[string]any{"COUNT": 1, "DRY_RUN": true}, 422},
	}
	for _, tc := range cases {
		if r := create(tc.params); r.Status != tc.want {
			t.Errorf("%s: %d, want %d: %.200s", tc.name, r.Status, tc.want, r.Body)
		}
	}
	pr, _ := a.poll()
	p := decodePayload(t, pr.Jobs[0])
	if p.Params["COUNT"] != "3" || p.Params["FLAG"] != "False" || p.Params["ITEMS"] != "a,b" {
		t.Fatalf("payload params %v", p.Params)
	}
}

// recipes: Secret parameters; jobs: Secret values do not rest in the queue
func TestSecretParameters(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	name, _ := e.verifiedRecipe(recipeYAML("secret", "read", ""))
	const secret = "hunter2-very-secret"
	id := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "params": map[string]any{"SECRET": secret, "NAME": "bob"}}), 201))[0]
	// queued: the signed envelope carries the value, the record and the API do not
	stored, _ := e.st.GetJob(context.Background(), id)
	if !strings.Contains(string(stored.Envelope.Payload), secret) {
		t.Fatal("agent must receive the secret in the signed payload")
	}
	if raw, _ := json.Marshal(stored.Params); strings.Contains(string(raw), secret) || stored.Params["SECRET"] != "***" || stored.Params["NAME"] != "bob" {
		t.Fatalf("record params %v", stored.Params)
	}
	if r := e.do("GET", "/v1/jobs/"+id, nil); strings.Contains(string(r.Body), secret) || e.job(id)["params"].(map[string]any)["SECRET"] != "***" {
		t.Fatalf("API leaks secret: %s", r.Body)
	}
	if r := e.do("GET", "/v1/jobs", nil); strings.Contains(string(r.Body), secret) {
		t.Fatal("job list leaks secret")
	}
	// dispatch: the agent gets it, storage no longer has it
	pr, _ := a.poll()
	p := decodePayload(t, pr.Jobs[0])
	if p.Params["SECRET"] != secret || len(p.SecretParams) != 1 || p.SecretParams[0] != "SECRET" {
		t.Fatalf("payload %+v", p)
	}
	stored, _ = e.st.GetJob(context.Background(), id)
	raw, _ := json.Marshal(stored)
	if strings.Contains(string(raw), secret) || stored.Envelope != nil {
		t.Fatalf("secret rests in storage after dispatch: %s", raw)
	}
	// output redaction (also with a cell echoing the value inside a longer line, and in message/reason)
	e.mustStatus(a.result(id, proto.Result{Status: "failed", Reason: "bad " + secret, Message: "m " + secret,
		Cells: []proto.CellResult{{ID: "apply", Output: "line1\nthe password is " + secret + "!\n"}}}), 200)
	j := e.job(id)
	if body, _ := json.Marshal(j); strings.Contains(string(body), secret) {
		t.Fatalf("result leaks secret: %s", body)
	}
	out := j["result"].(map[string]any)["cells"].([]any)[0].(map[string]any)["output"]
	if out != "line1\nthe password is ***!\n" {
		t.Fatalf("output %q", out)
	}
	// nothing in the audit log or logs either
	entries, _ := e.st.ListAudit(context.Background(), 0, 0)
	ab, _ := json.Marshal(entries)
	if strings.Contains(string(ab), secret) || strings.Contains(e.logs.String(), secret) {
		t.Fatal("secret in audit or logs")
	}
}

// jobs: Output limits and untrusted output / Job record and evidence
func TestOutputLimitsAndJobRecord(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	name, ver := e.verifiedRecipe(recipeYAML("out", "read", ""))
	id := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	a.poll()
	big := strings.Repeat("a", 3<<20)
	// a multi-byte character straddling the cap must not leave invalid UTF-8
	straddle := strings.Repeat("a", maxOutputBytes-1) + "é" + "tail"
	now := time.Now().UTC()
	r := e.mustStatus(a.result(id, proto.Result{Status: "failed", Reason: "exit 3", Message: "msg", Cells: []proto.CellResult{
		{ID: "apply", ExitCode: 3, Started: now, Finished: now, Output: big},
		{ID: "two", Output: straddle},
		{ID: "ctl", Output: "\x1b[2J<script>alert(1)</script>"},
	}}), 200)
	_ = r
	j := e.job(id)
	cells := j["result"].(map[string]any)["cells"].([]any)
	c0 := cells[0].(map[string]any)
	if len(c0["output"].(string)) != maxOutputBytes || c0["truncated"] != true || c0["exit_code"].(float64) != 3 {
		t.Fatalf("cell 0: %d bytes truncated=%v", len(c0["output"].(string)), c0["truncated"])
	}
	c1 := cells[1].(map[string]any)
	if o := c1["output"].(string); !utf8.ValidString(o) || c1["truncated"] != true || len(o) > maxOutputBytes {
		t.Fatalf("straddle: valid=%v truncated=%v len=%d", utf8.ValidString(o), c1["truncated"], len(o))
	}
	if cells[2].(map[string]any)["output"] != "\x1b[2J<script>alert(1)</script>" {
		t.Fatal("output must be stored verbatim as data")
	}
	if j["state"] != "failed" || j["created_by"] == "" || !strings.HasPrefix(j["created_by"].(string), "token:") ||
		j["recipe"].(map[string]any)["name"] != name || int(j["recipe"].(map[string]any)["version"].(float64)) != ver ||
		j["result"].(map[string]any)["reason"] != "exit 3" || j["result"].(map[string]any)["message"] != "msg" || j["host_id"] != a.HostID {
		t.Fatalf("job record %v", j)
	}
	// untrusted result shapes
	id2 := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	a.poll()
	many := make([]proto.CellResult, maxResultCells+1)
	if r := a.result(id2, proto.Result{Status: "succeeded", Cells: many}); r.Status != 422 {
		t.Fatalf("too many cells: %d", r.Status)
	}
	if r := a.result(id2, proto.Result{Status: "running"}); r.Status != 422 {
		t.Fatalf("bad status: %d", r.Status)
	}
}

// agent-channel: Job delivered (within 1 s), Empty poll, Wrong host, one active poll per host
func TestPollBehaviour(t *testing.T) {
	e := newEnv(t, withOptions(func(o *Options) { o.PollTimeout = 600 * time.Millisecond }))
	a := e.enrollAgent("a", nil)
	b := e.enrollAgent("b", nil)
	name, _ := e.verifiedRecipe(recipeYAML("poll", "read", ""))

	// empty poll waits for the configured timeout, then returns an empty list
	start := time.Now()
	pr, r := a.poll()
	if r.Status != 200 || len(pr.Jobs) != 0 || time.Since(start) < 500*time.Millisecond {
		t.Fatalf("empty poll: %d %d jobs after %v", r.Status, len(pr.Jobs), time.Since(start))
	}
	if string(r.Body) == "" || strings.Contains(string(r.Body), "null") {
		t.Fatalf("empty list must be [], got %s", r.Body)
	}

	// a job queued while the agent is polling arrives well within 1 s
	type got struct {
		pr  proto.PollResponse
		dur time.Duration
	}
	ch := make(chan got, 1)
	go func() {
		s := time.Now()
		pr, _ := a.poll()
		ch <- got{pr, time.Since(s)}
	}()
	time.Sleep(150 * time.Millisecond)
	queuedAt := time.Now()
	id := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	g := <-ch
	if len(g.pr.Jobs) != 1 || time.Since(queuedAt) > time.Second {
		t.Fatalf("delivery: %d jobs after %v", len(g.pr.Jobs), time.Since(queuedAt))
	}
	if e.job(id)["state"] != "dispatched" {
		t.Fatal("not dispatched")
	}

	// wrong host never gets it
	id2 := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	if pr, _ := b.poll(); len(pr.Jobs) != 0 {
		t.Fatal("host b received a job for host a")
	}
	if r := b.result(id2, proto.Result{Status: "succeeded"}); r.Status != 409 && r.Status != 404 {
		t.Fatalf("host b result for host a job: %d", r.Status)
	}
	if pr, _ := a.poll(); len(pr.Jobs) != 1 {
		t.Fatal("host a did not get its job")
	}
	if r := b.result(id2, proto.Result{Status: "succeeded"}); r.Status != 404 {
		t.Fatalf("host b result for a dispatched job of host a: %d", r.Status)
	}

	// duplicate poll: the older one ends with an empty list, only the newer gets jobs
	first := make(chan got, 1)
	go func() {
		s := time.Now()
		pr, _ := b.poll()
		first <- got{pr, time.Since(s)}
	}()
	time.Sleep(100 * time.Millisecond)
	second := make(chan got, 1)
	go func() {
		pr, _ := b.poll()
		second <- got{pr, 0}
	}()
	f := <-first
	if len(f.pr.Jobs) != 0 || f.dur > 400*time.Millisecond {
		t.Fatalf("older poll: %d jobs after %v (must end early and empty)", len(f.pr.Jobs), f.dur)
	}
	e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{b.HostID}, "phase": "check"}), 201)
	if s := <-second; len(s.pr.Jobs) != 1 {
		t.Fatalf("newer poll got %d jobs", len(s.pr.Jobs))
	}
}

func TestDefaultPollTimeoutIs25s(t *testing.T) {
	e := newEnv(t, withOptions(func(o *Options) { o.PollTimeout = 0 }))
	if e.srv.pollTimeout != 25*time.Second || e.srv.pollInterval != 30*time.Second {
		t.Fatalf("poll timeout %v interval %v", e.srv.pollTimeout, e.srv.pollInterval)
	}
}

// agent-channel: Result reporting (accepted, second result, only the addressed host)
func TestResultReporting(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	name, _ := e.verifiedRecipe(recipeYAML("res", "read", ""))
	id := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	// result for a job that was never dispatched
	if r := a.result(id, proto.Result{Status: "succeeded"}); r.Status != 409 {
		t.Fatalf("queued job result: %d", r.Status)
	}
	a.poll()
	e.mustStatus(a.result(id, proto.Result{Status: "rejected", Reason: "bad signature"}), 200)
	j := e.job(id)
	if j["state"] != "rejected" || j["result"].(map[string]any)["reason"] != "bad signature" {
		t.Fatalf("job %v", j)
	}
	if r := a.result(id, proto.Result{Status: "succeeded"}); r.Status != 409 {
		t.Fatalf("second result: %d", r.Status)
	}
	if e.job(id)["state"] != "rejected" {
		t.Fatal("second result changed the job")
	}
	if r := a.result("job_nope", proto.Result{Status: "succeeded"}); r.Status != 404 {
		t.Fatalf("unknown job: %d", r.Status)
	}
	for _, st := range []string{"succeeded", "failed"} {
		id := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
		a.poll()
		e.mustStatus(a.result(id, proto.Result{Status: st}), 200)
		if e.job(id)["state"] != st {
			t.Fatalf("state %v", e.job(id)["state"])
		}
	}
}

// audit finding 2: secret values live in memory only, so after a restart the output cannot be checked
func TestOutputWithheldAfterRestartWhenSecretsLost(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("a", nil)
	name, _ := e.verifiedRecipe(recipeYAML("lost", "read", ""))
	const secret = "hunter2-very-secret"
	id := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "params": map[string]any{"SECRET": secret}}), 201))[0]
	a.poll()
	e.restart()
	a.rebuild()
	e.mustStatus(a.result(id, proto.Result{Status: "succeeded", Message: "m " + secret, Cells: []proto.CellResult{{ID: "apply", Output: "pw " + secret}}}), 200)
	body, _ := json.Marshal(e.job(id))
	if strings.Contains(string(body), secret) || !strings.Contains(string(body), "output withheld") {
		t.Fatalf("output not withheld: %s", body)
	}
	// a job without secret parameters keeps its output after a restart
	plain := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	a.poll()
	e.restart()
	a.rebuild()
	e.mustStatus(a.result(plain, proto.Result{Status: "succeeded", Cells: []proto.CellResult{{ID: "apply", Output: "hello"}}}), 200)
	if body, _ := json.Marshal(e.job(plain)); !strings.Contains(string(body), "hello") {
		t.Fatalf("plain output lost: %s", body)
	}
}

// A draft is code a person has not read. A person may try its check cells on any host, but an MCP client (recipes_put
// plus jobs_create) and pi may not: that would run their own code with no person in the loop.
func TestDraftCheckOnlyByAPerson(t *testing.T) {
	e := newEnv(t, withEnv("PISTONE_MCP_ENABLED", "true"))
	normal := e.enrollAgent("normal", nil)
	sandbox := e.enrollAgent("sandbox", map[string]string{"sandbox": "true"})
	draft, _ := mustPut(e, recipeYAML("draft-r", "read", ""))
	e.mustStatus(e.createJob(map[string]any{"recipe": draft, "hosts": []string{normal.HostID}}), 201)

	mcp := e.mcpToken()
	for _, tool := range []string{"jobs_create", "jobs_plan"} {
		for _, extra := range []map[string]any{{}, {"phase": "check"}, {"phase": "apply", "dry_run": true}} {
			args := map[string]any{"recipe": draft, "hosts": []string{normal.HostID}}
			for k, v := range extra {
				args[k] = v
			}
			txt, isErr := e.callTool(mcp, tool, args)
			if tool == "jobs_create" && (!isErr || !strings.Contains(txt, "recipe not verified")) {
				t.Fatalf("%s %v on a draft: %v %s", tool, extra, isErr, txt)
			}
			if tool == "jobs_plan" && (isErr || !strings.Contains(txt, "recipe not verified")) {
				t.Fatalf("%s %v on a draft: %v %s", tool, extra, isErr, txt)
			}
		}
	}
	if txt, isErr := e.callTool(mcp, "jobs_create", map[string]any{"recipe": draft, "hosts": []string{sandbox.HostID}}); isErr {
		t.Fatalf("sandbox host: %s", txt)
	}
}

// ai-proposal: pi cannot reach a draft recipe, even a read one that would otherwise run at once
func TestProposalRefusesDraft(t *testing.T) {
	e, a, run := aiRunning(t)
	draft, _ := mustPut(e, recipeYAML("draft-p", "read", ""))
	r := e.propose(a, run, map[string]any{"recipe": draft, "phase": "check", "reason": "try it"})
	if r.Status != 409 || !strings.Contains(string(r.Body), "recipe not verified") {
		t.Fatalf("draft proposal: %d %s", r.Status, r.Body)
	}
}

// audit finding 16: a check or dry run with no check cells executes the apply cells, so the apply gate applies
func TestDryRunWithoutCheckCellsUsesApplyGate(t *testing.T) {
	e := newEnv(t)
	normal := e.enrollAgent("normal", nil)
	sandbox := e.enrollAgent("sandbox", map[string]string{"sandbox": "true"})
	draft, _ := mustPut(e, recipeYAML("draft-w", "write", ""))
	r := e.createJob(map[string]any{"recipe": draft, "hosts": []string{normal.HostID}, "phase": "check"})
	if r.Status != 409 || !strings.Contains(string(r.Body), "recipe not verified") {
		t.Fatalf("draft write recipe dry run on a real host: %d %s", r.Status, r.Body)
	}
	e.mustStatus(e.createJob(map[string]any{"recipe": draft, "hosts": []string{sandbox.HostID}, "phase": "check"}), 201)
	// the same rule for an explicit dry_run of an apply job
	r = e.createJob(map[string]any{"recipe": draft, "hosts": []string{normal.HostID}, "phase": "apply", "dry_run": true})
	if r.Status != 409 {
		t.Fatalf("dry run of a draft: %d %s", r.Status, r.Body)
	}
}
