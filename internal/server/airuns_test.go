package server

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

func decodeRun(t *testing.T, env proto.Envelope) proto.RunPayload {
	t.Helper()
	var p proto.RunPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// ai-run: create, hand to the agent, stream records, finish
func TestAIRunLifecycle(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("vm1", nil)

	for name, c := range map[string]struct {
		body map[string]any
		want int
	}{
		"no host":      {map[string]any{"prompt": "hi"}, 422},
		"no prompt":    {map[string]any{"host_id": a.HostID}, 422},
		"long prompt":  {map[string]any{"host_id": a.HostID, "prompt": strings.Repeat("x", aiPromptMax+1)}, 422},
		"bad model":    {map[string]any{"host_id": a.HostID, "prompt": "hi", "model": "evil/model"}, 422},
		"unknown host": {map[string]any{"host_id": "nope", "prompt": "hi"}, 404},
		"extra field":  {map[string]any{"host_id": a.HostID, "prompt": "hi", "tools": "all"}, 400},
	} {
		if r := e.do("POST", "/v1/ai-runs", c.body); r.Status != c.want && !(c.want == 400 && r.Status == 422) {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	run := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "check disk space"}), 201).JSON(t)
	id := run["id"].(string)
	if run["state"] != "queued" || run["model"] != "good/model" {
		t.Fatalf("run %v", run)
	}
	// one run at a time
	if r := e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "second"}); r.Status != 409 {
		t.Fatalf("second run: %d", r.Status)
	}
	// the agent gets a signed order, once
	pr, _ := a.poll()
	if len(pr.Runs) != 1 || len(pr.Jobs) != 0 {
		t.Fatalf("poll: %+v", pr)
	}
	pub := ed25519.PublicKey(a.Resp.SigningPublicKey)
	if !sign.Verify(pub, pr.Runs[0].Payload, pr.Runs[0].Signature) {
		t.Fatal("run order signature does not verify")
	}
	p := decodeRun(t, pr.Runs[0])
	if p.RunID != id || p.HostID != a.HostID || p.Prompt != "check disk space" || p.Model != "good/model" || !p.Expires.After(p.NotBefore) || p.Nonce == "" {
		t.Fatalf("payload %+v", p)
	}
	if pr2, _ := a.poll(); len(pr2.Runs) != 0 {
		t.Fatalf("order handed out twice: %+v", pr2)
	}
	if got := e.mustStatus(e.do("GET", "/v1/ai-runs/"+id, nil), 200).JSON(t)["state"]; got != "running" {
		t.Fatalf("state after dispatch: %v", got)
	}
	// records
	ev := func(done string, recs ...string) resp {
		var raw []json.RawMessage
		for _, r := range recs {
			raw = append(raw, json.RawMessage(r))
		}
		return a.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{Records: raw, Done: done})
	}
	r := e.mustStatus(ev("", `{"type":"agent_start"}`, `{"type":"message","text":"hello"}`), 200)
	if r.JSON(t)["cancel"] != false {
		t.Fatalf("ack %s", r.Body)
	}
	e.mustStatus(ev("", `{"type":"agent_end"}`), 200)
	items := e.mustStatus(e.do("GET", "/v1/ai-runs/"+id+"/events?after=1", nil), 200).JSON(t)["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["seq"].(float64) != 2 {
		t.Fatalf("events after 1: %v", items)
	}
	e.mustStatus(ev(store.AIRunSucceeded), 200)
	got := e.mustStatus(e.do("GET", "/v1/ai-runs/"+id, nil), 200).JSON(t)
	if got["state"] != "succeeded" || got["events"].(float64) != 3 {
		t.Fatalf("after finish: %v", got)
	}
	// nothing is accepted after the end, and the order is gone
	e.mustStatus(ev("", `{"late":true}`), 200)
	if n := e.mustStatus(e.do("GET", "/v1/ai-runs/"+id, nil), 200).JSON(t)["events"].(float64); n != 3 {
		t.Fatalf("records kept after the end: %v", n)
	}
	if r := e.do("POST", "/v1/ai-runs/"+id+"/cancel", nil); r.Status != 409 {
		t.Fatalf("cancel after the end: %d", r.Status)
	}
	// the audit trail names the run and never the prompt
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	if !strings.Contains(au, "ai_run.create") || !strings.Contains(au, "ai_run.finish") || strings.Contains(au, "check disk space") {
		t.Fatal("audit wrong")
	}
	// a new run may start now
	e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "next"}), 201)
	if l := e.mustStatus(e.do("GET", "/v1/ai-runs?host="+a.HostID, nil), 200).JSON(t)["items"].([]any); len(l) != 2 {
		t.Fatalf("list: %v", l)
	}
}

func TestAIRunCancelAndIsolation(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a, b := e.enrollAgent("vm1", nil), e.enrollAgent("vm2", nil)
	id := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	// a queued run can be cancelled and is then never handed out
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+id+"/cancel", nil), 200)
	if pr, _ := a.poll(); len(pr.Runs) != 0 {
		t.Fatalf("cancelled run handed out: %+v", pr)
	}
	id = e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p2"}), 201).JSON(t)["id"].(string)
	if r := b.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{}); r.Status != 404 {
		t.Fatalf("another host's events post: %d", r.Status)
	}
	if r := a.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{}); r.Status != 409 {
		t.Fatalf("events for a run not handed out: %d", r.Status)
	}
	a.poll()
	// a running run: cancel tells the agent to stop and its records are dropped
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+id+"/cancel", nil), 200)
	r := e.mustStatus(a.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{Records: []json.RawMessage{json.RawMessage(`{"x":1}`)}}), 200)
	if r.JSON(t)["cancel"] != true {
		t.Fatalf("ack after cancel: %s", r.Body)
	}
	if n := e.mustStatus(e.do("GET", "/v1/ai-runs/"+id, nil), 200).JSON(t)["events"].(float64); n != 0 {
		t.Fatalf("records kept after cancel: %v", n)
	}
	if r := e.do("GET", "/v1/ai-runs/nope", nil); r.Status != 404 {
		t.Fatalf("unknown run: %d", r.Status)
	}
	if r := e.doTok("", "POST", "/v1/ai-runs", map[string]any{}); r.Status != 401 {
		t.Fatalf("no token: %d", r.Status)
	}
}

func TestAIRunRules(t *testing.T) {
	// no gateway: refused
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	if r := e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}); r.Status != 409 {
		t.Fatalf("without a gateway: %d %s", r.Status, r.Body)
	}
	up := newUpstream(t, jsonReply)
	e = llmEnv(t, up)
	ok := e.enrollAgent("ok", nil)
	gone := e.enrollAgent("gone", nil)
	e.mustStatus(e.do("POST", "/v1/hosts/"+gone.HostID+"/revoke", nil), 200)
	tok := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"approval": "manual"}), 201).JSON(t)["token"].(string)
	pend := e.enrollAgentTok(tok, linuxFacts("pend"))
	for name, id := range map[string]string{"revoked": gone.HostID, "pending": pend.HostID} {
		if r := e.do("POST", "/v1/ai-runs", map[string]any{"host_id": id, "prompt": "p"}); r.Status != 409 {
			t.Fatalf("%s host: %d", name, r.Status)
		}
	}
	// offline
	e.clk.Advance(time.Hour)
	if r := e.do("POST", "/v1/ai-runs", map[string]any{"host_id": ok.HostID, "prompt": "p"}); r.Status != 409 {
		t.Fatalf("offline host: %d", r.Status)
	}
}

func TestAIRunExpiryAndSweep(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("vm1", nil)
	q := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	e.clk.Advance(aiStartTTL + time.Minute)
	e.mustStatus(a.heartbeat(linuxFacts("vm1")), 200)
	if err := e.srv.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.mustStatus(e.do("GET", "/v1/ai-runs/"+q, nil), 200).JSON(t)["state"]; got != "expired" {
		t.Fatalf("queued run past its window: %v", got)
	}
	// a running run that never ends is failed
	r := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	a.poll()
	e.clk.Advance(aiRunMax + time.Minute)
	if err := e.srv.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := e.mustStatus(e.do("GET", "/v1/ai-runs/"+r, nil), 200).JSON(t)
	if got["state"] != "failed" || !strings.Contains(got["reason"].(string), "agent lost") {
		t.Fatalf("lost run: %v", got)
	}
}

func TestAIRunTranscriptCap(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("vm1", nil)
	id := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	a.poll()
	big := json.RawMessage(`{"data":"` + strings.Repeat("x", 200<<10) + `"}`)
	for i := 0; i < 25; i++ { // 5 MB offered, 4 MB kept
		e.mustStatus(a.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{Records: []json.RawMessage{big}}), 200)
	}
	got := e.mustStatus(e.do("GET", "/v1/ai-runs/"+id, nil), 200).JSON(t)
	if got["truncated"] != true || got["events"].(float64) >= 25 {
		t.Fatalf("cap not applied: %v", got)
	}
	if r := a.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{Records: make([]json.RawMessage, aiEventsPerPos+1)}); r.Status != 422 {
		t.Fatalf("too many records: %d", r.Status)
	}
}

func TestAIRunQueryErrorsAndFinishAuditedOnce(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("vm1", nil)
	id := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	for _, q := range []string{"after=-1", "after=x", "limit=0", "limit=5000", "limit=y"} {
		if r := e.do("GET", "/v1/ai-runs/"+id+"/events?"+q, nil); r.Status != 400 && r.Status != 422 {
			t.Fatalf("%s: %d", q, r.Status)
		}
	}
	for _, q := range []string{"limit=0", "limit=999"} {
		if r := e.do("GET", "/v1/ai-runs?"+q, nil); r.Status != 400 && r.Status != 422 {
			t.Fatalf("list %s: %d", q, r.Status)
		}
	}
	a.poll()
	for i := 0; i < 3; i++ { // a retried end post
		e.mustStatus(a.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{Done: store.AIRunSucceeded}), 200)
	}
	if n := strings.Count(string(e.do("GET", "/v1/audit?limit=200", nil).Body), "ai_run.finish"); n != 1 {
		t.Fatalf("finish audited %d times", n)
	}
}

func TestAIRunRetention(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("vm1", nil)
	id := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	a.poll()
	e.mustStatus(a.post("/agent/v1/runs/"+id+"/events", proto.RunEvents{Records: []json.RawMessage{json.RawMessage(`{"x":1}`)}, Done: store.AIRunSucceeded}), 200)
	e.clk.Advance(aiRetention - time.Hour)
	e.mustStatus(a.heartbeat(linuxFacts("vm1")), 200)
	if err := e.srv.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.mustStatus(e.do("GET", "/v1/ai-runs/"+id, nil), 200)
	e.clk.Advance(2 * time.Hour)
	e.clk.Advance(time.Hour) // past the hourly purge gate too
	if err := e.srv.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if r := e.do("GET", "/v1/ai-runs/"+id, nil); r.Status != 404 {
		t.Fatalf("old run kept: %d", r.Status)
	}
}

func TestAIRunOptions(t *testing.T) {
	o := newEnv(t).do("GET", "/v1/ai-runs/options", nil)
	if o.Status != 200 || !strings.Contains(string(o.Body), `"enabled":false`) || !strings.Contains(string(o.Body), `"models":[]`) {
		t.Fatalf("without a gateway: %d %s", o.Status, o.Body)
	}
	e := llmEnv(t, newUpstream(t, jsonReply))
	o = e.do("GET", "/v1/ai-runs/options", nil)
	if !strings.Contains(string(o.Body), `"enabled":true`) || !strings.Contains(string(o.Body), "good/model") {
		t.Fatalf("with a gateway: %d %s", o.Status, o.Body)
	}
}

func TestAgentRecipes(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	get := func(c *http.Client) resp {
		res, err := c.Get(e.ag.URL + "/agent/v1/recipes")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return resp{res.StatusCode, b, res.Header}
	}
	if r := get(e.newClient(nil)); r.Status != 401 {
		t.Fatalf("without a client certificate: %d", r.Status)
	}
	if r := get(a.client); r.Status != 200 || !strings.Contains(string(r.Body), `"items":[]`) {
		t.Fatalf("empty: %d %s", r.Status, r.Body)
	}
	e.mustStatus(e.putRecipe(recipeYAML("hello", "read", "")), 201)
	r := get(a.client)
	if !strings.Contains(string(r.Body), `"name":"hello"`) || strings.Contains(string(r.Body), "yaml") {
		t.Fatalf("one recipe, no content: %s", r.Body)
	}
}
