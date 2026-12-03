package server

import (
	"crypto/ed25519"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
)

func scaffoldYAML(name string, steps string) string {
	return "apiVersion: pi-stone/v1\nkind: Scaffold\nmetadata: { name: " + name + " }\nspec:\n  cells:\n    - { id: prompt, type: markdown, source: \"a stack\" }\n  steps:\n" + steps
}

// scaffolds: steps run in order per host; a step waits without expiring, is signed again when the step before
// succeeded, and is cancelled when it did not.
func TestScaffoldRunsStepsInOrder(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	e.verifiedRecipe(recipeYAML("sa", "read", ""))
	e.verifiedRecipe(recipeYAML("sb", "write", ""))
	steps := "    - { recipe: sa, params: { NAME: fixed } }\n    - { recipe: sb }\n"
	name, _ := e.verifiedRecipe(scaffoldYAML("stack", steps))

	list := string(e.mustStatus(e.do("GET", "/v1/recipes", nil), 200).Body)
	if !strings.Contains(list, `"name":"stack","latest_version":1,"status":"verified","kind":"Scaffold"`) {
		t.Fatalf("list %s", list)
	}
	if r := e.putRecipe(scaffoldYAML("sa", steps)); r.Status != 409 || !strings.Contains(string(r.Body), "already a recipe") {
		t.Fatalf("scaffold over a recipe name: %d %s", r.Status, r.Body)
	}
	for _, bad := range []string{
		strings.Replace(scaffoldYAML("bad", steps), "spec:\n", "spec:\n  risk: read\n", 1),
		scaffoldYAML("bad", ""),
		scaffoldYAML("bad", "    - { recipe: sa, phase: verify }\n"),
		scaffoldYAML("bad", "    - { recipe: sa, params: { TOKEN: \"token=abcdefgh12345678\" } }\n"),
	} {
		if r := e.putRecipe(bad); r.Status != 422 {
			t.Fatalf("bad scaffold accepted: %d %s\n%s", r.Status, r.Body, bad)
		}
	}

	req := map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "apply", "params": map[string]any{"NAME": "bob"}}
	p := e.mustStatus(e.do("POST", "/v1/jobs/plan", req), 200).JSON(t)
	if p["risk"] != "write" || p["needs_ack"] != true || len(p["steps"].([]any)) != 2 || p["hosts"].([]any)[0].(map[string]any)["will_run"] != true {
		t.Fatalf("plan %v", p)
	}
	if r := e.do("POST", "/v1/jobs/plan", map[string]any{"recipe": name, "hosts": []string{a.HostID}, "params": map[string]any{"ZZZ": 1}}); r.Status != 422 || !strings.Contains(string(r.Body), "COUNT, NAME, SECRET") {
		t.Fatalf("unknown param: %d %s", r.Status, r.Body)
	}
	if r := e.createJob(req); r.Status != 409 || !strings.Contains(string(r.Body), "ack_required") {
		t.Fatalf("no ack: %d %s", r.Status, r.Body)
	}
	req["ack_risk"] = true
	ids := jobIDs(t, e.mustStatus(e.createJob(req), 201))
	if len(ids) != 2 {
		t.Fatalf("jobs %v", ids)
	}
	if j := e.job(ids[1]); j["wait"] != ids[0] || j["scaffold"].(map[string]any)["step"] != 2.0 {
		t.Fatalf("step 2 %v", j)
	}
	pr, _ := a.poll()
	if len(pr.Jobs) != 1 || decodePayload(t, pr.Jobs[0]).JobID != ids[0] || decodePayload(t, pr.Jobs[0]).Params["NAME"] != "fixed" {
		t.Fatalf("first poll %+v", pr.Jobs)
	}
	e.clk.Advance(20 * time.Minute) // past the 15 minute TTL: the waiting step must not expire
	if err := e.srv.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := e.job(ids[1])["state"]; st != "queued" {
		t.Fatalf("waiting step is %v", st)
	}
	e.mustStatus(a.result(ids[0], proto.Result{Status: proto.StatusSucceeded}), 200)
	pr, _ = a.poll()
	if len(pr.Jobs) != 1 {
		t.Fatalf("second poll %+v", pr.Jobs)
	}
	pl := decodePayload(t, pr.Jobs[0])
	if pl.JobID != ids[1] || pl.Params["NAME"] != "bob" || !pl.NotBefore.Equal(e.clk.Now().UTC().Truncate(time.Microsecond)) || pl.Expires.Sub(pl.NotBefore) != 900*time.Second {
		t.Fatalf("step 2 payload %+v", pl)
	}
	if !sign.Verify(ed25519.PublicKey(a.Resp.SigningPublicKey), pr.Jobs[0].Payload, pr.Jobs[0].Signature) {
		t.Fatal("step 2 signed again does not verify")
	}

	// a failed step cancels the rest
	ids = jobIDs(t, e.mustStatus(e.createJob(req), 201))
	pr, _ = a.poll()
	e.mustStatus(a.result(decodePayload(t, pr.Jobs[0]).JobID, proto.Result{Status: proto.StatusFailed}), 200)
	if pr, _ = a.poll(); len(pr.Jobs) != 0 {
		t.Fatalf("step after a failure dispatched: %+v", pr.Jobs)
	}
	if st := e.job(ids[1])["state"]; st != "cancelled" {
		t.Fatalf("step after a failure is %v", st)
	}

	// a draft scaffold applies only on sandbox hosts; scaffolds do not nest; pi does not see them
	e.mustStatus(e.putRecipe(scaffoldYAML("draft", steps)), 201)
	p = e.mustStatus(e.do("POST", "/v1/jobs/plan", map[string]any{"recipe": "draft", "hosts": []string{a.HostID}, "phase": "apply"}), 200).JSON(t)
	if row := p["hosts"].([]any)[0].(map[string]any); row["will_run"] != false || row["reason"] != "scaffold recipe not verified" {
		t.Fatalf("draft plan %v", row)
	}
	e.mustStatus(e.putRecipe(scaffoldYAML("nest", "    - { recipe: stack }\n")), 201)
	if r := e.do("POST", "/v1/jobs/plan", map[string]any{"recipe": "nest", "hosts": []string{a.HostID}}); r.Status != 422 || !strings.Contains(string(r.Body), "step 1 (stack)") {
		t.Fatalf("nested: %d %s", r.Status, r.Body)
	}
	res, err := a.client.Get(e.ag.URL + "/agent/v1/recipes")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if b, _ := io.ReadAll(res.Body); strings.Contains(string(b), "stack") || !strings.Contains(string(b), `"sa"`) {
		t.Fatalf("pi recipe list %s", b)
	}
	// a new draft of a step's recipe does not stop the verified scaffold: the step keeps the newest verified version
	e.mustStatus(e.putRecipe(strings.Replace(recipeYAML("sb", "write", ""), "kind: test", "kind: test2", 1)), 201)
	p = e.mustStatus(e.do("POST", "/v1/jobs/plan", req), 200).JSON(t)
	if st := p["steps"].([]any)[1].(map[string]any); st["version"] != 1.0 || p["hosts"].([]any)[0].(map[string]any)["will_run"] != true {
		t.Fatalf("plan after a new draft %v", p)
	}
	// a step that takes no parameters says so; one run makes at most maxScaffoldJobs jobs
	e.verifiedRecipe(scaffoldYAML("bare", "    - { recipe: sa, params: { NAME: a, SECRET: b, COUNT: 2 } }\n"))
	if r := e.do("POST", "/v1/jobs/plan", map[string]any{"recipe": "bare", "hosts": []string{a.HostID}, "params": map[string]any{"NAME": "x"}}); r.Status != 422 || !strings.Contains(string(r.Body), "take no parameters") {
		t.Fatalf("no params: %d %s", r.Status, r.Body)
	}
	e.verifiedRecipe(scaffoldYAML("five", strings.Repeat("    - { recipe: sa }\n", 5)))
	many := make([]string, maxJobHosts) // 5 steps x 500 hosts is over the cap
	for i := range many {
		many[i] = a.HostID
	}
	if r := e.do("POST", "/v1/jobs/plan", map[string]any{"recipe": "five", "hosts": many}); r.Status != 422 || !strings.Contains(string(r.Body), "fewer hosts") {
		t.Fatalf("job cap: %d %s", r.Status, r.Body)
	}
}
