package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// aiRunning makes a running AI run on a fresh host.
func aiRunning(t *testing.T) (*env, *agent, string) {
	t.Helper()
	e := llmEnv(t, newUpstream(t, jsonReply))
	a := e.enrollAgent("vm1", nil)
	id := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	a.poll()
	return e, a, id
}

func (e *env) propose(a *agent, run string, body map[string]any) resp {
	return a.post("/agent/v1/runs/"+run+"/proposals", body)
}

func (a *agent) getProposal(run, pid string) map[string]any {
	a.e.t.Helper()
	res, err := a.client.Get(a.e.ag.URL + "/agent/v1/runs/" + run + "/proposals/" + pid)
	if err != nil {
		a.e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode != 200 {
		a.e.t.Fatalf("get proposal: %d %v", res.StatusCode, err)
	}
	return out
}

// ai-proposal: a read recipe runs at once as the AI actor and its result comes back to the agent
func TestProposalReadRunsAtOnce(t *testing.T) {
	e, a, run := aiRunning(t)
	name, ver := e.verifiedRecipe(recipeYAML("disk", "read", ""))
	r := e.mustStatus(e.propose(a, run, map[string]any{"recipe": name, "phase": "apply", "reason": "look at disk"}), 201).JSON(t)
	if r["state"] != "approved" || r["auto"] != true || r["job_id"] == "" || int(r["version"].(float64)) != ver {
		t.Fatalf("proposal %v", r)
	}
	jid := r["job_id"].(string)
	if j := e.mustStatus(e.do("GET", "/v1/jobs/"+jid, nil), 200).JSON(t); j["created_by"] != "ai:"+run {
		t.Fatalf("job created_by %v", j["created_by"])
	}
	pr, _ := a.poll()
	if len(pr.Jobs) != 1 {
		t.Fatalf("job not dispatched: %+v", pr)
	}
	e.mustStatus(a.result(jid, proto.Result{Status: proto.StatusSucceeded, Cells: []proto.CellResult{{ID: "apply", Output: "hello world\n"}}}), 200)
	v := a.getProposal(run, r["id"].(string))
	job := v["job"].(map[string]any)
	if job["state"] != "succeeded" || !strings.Contains(fmt.Sprint(job["cells"]), "hello world") {
		t.Fatalf("proposal with result: %v", v)
	}
}

// ai-proposal: anything but a read recipe waits for an operator, whose approval is the acknowledgement
func TestProposalWriteNeedsApproval(t *testing.T) {
	e, a, run := aiRunning(t)
	name, _ := e.verifiedRecipe(recipeYAML("touch", "write", ""))
	p := e.mustStatus(e.propose(a, run, map[string]any{"recipe": name, "phase": "apply", "reason": "fix it", "params": map[string]any{"NAME": "x"}}), 201).JSON(t)
	pid := p["id"].(string)
	if p["state"] != "pending" || p["auto"] != false {
		t.Fatalf("proposal %v", p)
	}
	if pr, _ := a.poll(); len(pr.Jobs) != 0 {
		t.Fatal("a pending proposal ran")
	}
	base := "/v1/ai-runs/" + run + "/proposals/" + pid
	if r := e.do("POST", base+"/approve", map[string]any{}); r.Status != 409 || !strings.Contains(string(r.Body), "ack_required") {
		t.Fatalf("approve without ack: %d %s", r.Status, r.Body)
	}
	if st := a.getProposal(run, pid)["state"]; st != "pending" {
		t.Fatalf("state after a refused approval: %v", st)
	}
	e.mustStatus(e.do("POST", base+"/approve", map[string]any{"ack_risk": true, "ack_via": "dashboard"}), 200)
	if r := e.do("POST", base+"/approve", map[string]any{"ack_risk": true}); r.Status != 409 {
		t.Fatalf("second approval: %d", r.Status)
	}
	got := a.getProposal(run, pid)
	if got["state"] != "approved" || got["job_id"] == "" || !strings.HasPrefix(got["decided_by"].(string), "token:") && !strings.HasPrefix(got["decided_by"].(string), "user:") {
		t.Fatalf("after approval: %v", got)
	}
	j := e.mustStatus(e.do("GET", "/v1/jobs/"+got["job_id"].(string), nil), 200).JSON(t)
	if !strings.HasPrefix(j["created_by"].(string), "ai:"+run+" approved by ") {
		t.Fatalf("created_by %v", j["created_by"])
	}
	if pr, _ := a.poll(); len(pr.Jobs) != 1 {
		t.Fatal("approved job not dispatched")
	}
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	for _, w := range []string{"ai_run.propose", "ai_run.proposal.approve", "job.create"} {
		if !strings.Contains(au, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
}

func TestProposalRejectExpiryAndCancel(t *testing.T) {
	e, a, run := aiRunning(t)
	name, _ := e.verifiedRecipe(recipeYAML("touch", "write", ""))
	mk := func() string {
		return e.mustStatus(e.propose(a, run, map[string]any{"recipe": name, "phase": "apply", "reason": "r"}), 201).JSON(t)["id"].(string)
	}
	p1, p2, p3 := mk(), mk(), mk()
	if r := e.propose(a, run, map[string]any{"recipe": name, "phase": "apply", "reason": "r"}); r.Status != 409 {
		t.Fatalf("fourth open proposal: %d", r.Status)
	}
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/proposals/"+p1+"/reject", nil), 200)
	if st := a.getProposal(run, p1)["state"]; st != "rejected" {
		t.Fatalf("rejected: %v", st)
	}
	if r := e.do("POST", "/v1/ai-runs/"+run+"/proposals/"+p1+"/approve", map[string]any{"ack_risk": true}); r.Status != 409 {
		t.Fatalf("approve after reject: %d", r.Status)
	}
	// time passes: the proposal shows as expired and cannot be approved
	e.clk.Advance(aiProposalTTL + time.Minute)
	e.mustStatus(a.heartbeat(linuxFacts("vm1")), 200)
	if st := a.getProposal(run, p2)["state"]; st != "expired" {
		t.Fatalf("after the window: %v", st)
	}
	if r := e.do("POST", "/v1/ai-runs/"+run+"/proposals/"+p2+"/approve", map[string]any{"ack_risk": true}); r.Status != 409 || !strings.Contains(string(r.Body), "expired") {
		t.Fatalf("approve expired: %d %s", r.Status, r.Body)
	}
	// ending the run cancels what is left
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/cancel", nil), 200)
	if st := a.getProposal(run, p3)["state"]; st != "cancelled" {
		t.Fatalf("after cancel: %v", st)
	}
	if r := e.propose(a, run, map[string]any{"recipe": name, "phase": "apply", "reason": "r"}); r.Status != 409 {
		t.Fatalf("propose on an ended run: %d", r.Status)
	}
}

func TestProposalRefusals(t *testing.T) {
	e, a, run := aiRunning(t)
	other := e.enrollAgent("vm2", nil)
	rd, _ := e.verifiedRecipe(recipeYAML("rd", "read", ""))
	draft, _ := mustPut(e, recipeYAML("dr", "write", ""))
	for name, c := range map[string]struct {
		body map[string]any
		want int
	}{
		"no reason":         {map[string]any{"recipe": rd, "phase": "apply"}, 422},
		"long reason":       {map[string]any{"recipe": rd, "phase": "apply", "reason": strings.Repeat("x", aiReasonMax+1)}, 422},
		"unknown recipe":    {map[string]any{"recipe": "nope", "phase": "apply", "reason": "r"}, 404},
		"bad phase":         {map[string]any{"recipe": rd, "phase": "delete", "reason": "r"}, 422},
		"unverified apply":  {map[string]any{"recipe": draft, "phase": "apply", "reason": "r"}, 409},
		"secret from model": {map[string]any{"recipe": rd, "phase": "apply", "reason": "r", "params": map[string]any{"SECRET": "hunter2"}}, 409},
		"bad param":         {map[string]any{"recipe": rd, "phase": "apply", "reason": "r", "params": map[string]any{"COUNT": "many"}}, 422},
		"big params":        {map[string]any{"recipe": rd, "phase": "apply", "reason": "r", "params": map[string]any{"NAME": strings.Repeat("x", aiParamsMax)}}, 422},
		"extra field":       {map[string]any{"recipe": rd, "reason": "r", "hosts": []string{"x"}}, 422},
	} {
		if r := e.propose(a, run, c.body); r.Status != c.want && !(c.want == 422 && r.Status == 400) {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	// the secret value never reaches the audit log or a job
	if strings.Contains(string(e.do("GET", "/v1/audit?limit=200", nil).Body), "hunter2") {
		t.Error("secret in the audit log")
	}
	// another host cannot use or read this run's proposals
	if r := e.propose(other, run, map[string]any{"recipe": rd, "phase": "apply", "reason": "r"}); r.Status != 404 {
		t.Errorf("proposal on another host's run: %d", r.Status)
	}
	ok := e.mustStatus(e.propose(a, run, map[string]any{"recipe": rd, "phase": "apply", "reason": "r"}), 201).JSON(t)
	res, _ := other.client.Get(e.ag.URL + "/agent/v1/runs/" + run + "/proposals/" + ok["id"].(string))
	if res.StatusCode != 404 {
		t.Errorf("another host reads the proposal: %d", res.StatusCode)
	}
	// the operator side needs a token
	if r := e.doTok("", "POST", "/v1/ai-runs/"+run+"/proposals/"+ok["id"].(string)+"/approve", map[string]any{}); r.Status != 401 {
		t.Errorf("approve without a token: %d", r.Status)
	}
}

// the run view lists proposals for the dashboard
func TestRunViewHasProposals(t *testing.T) {
	e, a, run := aiRunning(t)
	name, _ := e.verifiedRecipe(recipeYAML("touch", "write", ""))
	e.mustStatus(e.propose(a, run, map[string]any{"recipe": name, "phase": "apply", "reason": "because"}), 201)
	v := e.mustStatus(e.do("GET", "/v1/ai-runs/"+run, nil), 200).JSON(t)["proposals"].([]any)
	if len(v) != 1 || v[0].(map[string]any)["reason"] != "because" || v[0].(map[string]any)["state"] != "pending" {
		t.Fatalf("proposals %v", v)
	}
}

// two operators approving at the same moment make one job
func TestProposalConcurrentApprove(t *testing.T) {
	e, a, run := aiRunning(t)
	name, _ := e.verifiedRecipe(recipeYAML("touch", "write", ""))
	pid := e.mustStatus(e.propose(a, run, map[string]any{"recipe": name, "phase": "apply", "reason": "r"}), 201).JSON(t)["id"].(string)
	codes := make(chan int, 6)
	for i := 0; i < 6; i++ {
		go func() {
			codes <- e.do("POST", "/v1/ai-runs/"+run+"/proposals/"+pid+"/approve", map[string]any{"ack_risk": true}).Status
		}()
	}
	won := 0
	for i := 0; i < 6; i++ {
		if <-codes == 200 {
			won++
		}
	}
	if won != 1 || countJobs(t, e) != 1 {
		t.Fatalf("approvals that won: %d, jobs: %d", won, countJobs(t, e))
	}
}

// ai-proposal: approve all answers what waits now and every later proposal of the run, with the acknowledgement
func TestProposalApproveAll(t *testing.T) {
	e, a, run := aiRunning(t)
	name, _ := e.verifiedRecipe(recipeYAML("touch", "write", ""))
	body := map[string]any{"recipe": name, "phase": "apply", "reason": "fix it", "params": map[string]any{"NAME": "x"}}
	p := e.mustStatus(e.propose(a, run, body), 201).JSON(t)
	if p["state"] != "pending" {
		t.Fatalf("proposal %v", p)
	}
	if r := e.do("POST", "/v1/ai-runs/"+run+"/approve-all", map[string]any{}); r.Status != 409 || !strings.Contains(string(r.Body), "ack_required") {
		t.Fatalf("without ack: %d %s", r.Status, r.Body)
	}
	r := e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/approve-all", map[string]any{"ack_risk": true}), 200).JSON(t)
	if r["approved"].(float64) != 1 || r["run"].(map[string]any)["free"] != true {
		t.Fatalf("approve all %v", r)
	}
	if pr, _ := a.poll(); len(pr.Jobs) != 1 {
		t.Fatalf("waiting proposal not run: %+v", pr)
	}
	next := e.mustStatus(e.propose(a, run, body), 201).JSON(t)
	if next["state"] != "approved" || next["auto"] != true || next["job_id"] == "" {
		t.Fatalf("later proposal %v", next)
	}
	if au := string(e.do("GET", "/v1/audit?limit=200", nil).Body); !strings.Contains(au, "ai_run.approve_all") {
		t.Fatal("approve all not audited")
	}
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/cancel", nil), 200)
	if r := e.do("POST", "/v1/ai-runs/"+run+"/approve-all", map[string]any{"ack_risk": true}); r.Status != 409 {
		t.Fatalf("after the end: %d", r.Status)
	}
}
