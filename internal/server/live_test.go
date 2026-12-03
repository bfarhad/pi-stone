package server

import (
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// Live output: the running cell's output shows in GET /v1/jobs/{id} until the result arrives; only the host
// that runs the job may post it.
func TestJobLiveOutput(t *testing.T) {
	e := newEnv(t)
	a, other := e.enrollAgent("h1", nil), e.enrollAgent("h2", nil)
	name, _ := e.verifiedRecipe(recipeYAML("live", "read", ""))
	id := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "apply"}), 201))[0]
	path := "/agent/v1/jobs/" + id + "/progress"
	e.mustStatus(a.post(path, proto.JobProgress{Cell: "c1", Output: "early"}), 409) // not dispatched yet
	if pr, _ := a.poll(); len(pr.Jobs) != 1 {
		t.Fatal("job not dispatched")
	}
	e.mustStatus(other.post(path, proto.JobProgress{Cell: "c1", Output: "x"}), 404)
	e.mustStatus(a.post(path, proto.JobProgress{Cell: "c1", Output: strings.Repeat("a", 70<<10) + "Listing..."}), 204)
	j := e.mustStatus(e.do("GET", "/v1/jobs/"+id, nil), 200).JSON(t)
	live, _ := j["live"].(map[string]any)
	if live == nil || live["cell"] != "c1" || !strings.HasSuffix(live["output"].(string), "Listing...") || len(live["output"].(string)) > liveOutputMax {
		t.Fatalf("live %v", j["live"] != nil)
	}
	e.mustStatus(a.result(id, proto.Result{Status: proto.StatusSucceeded, Cells: []proto.CellResult{}}), 200)
	if j := e.mustStatus(e.do("GET", "/v1/jobs/"+id, nil), 200).JSON(t); j["live"] != nil {
		t.Fatal("live output kept after the result")
	}
	e.mustStatus(a.post(path, proto.JobProgress{Cell: "c1", Output: "late"}), 409)
}

// Agent warnings and errors come with the heartbeat; the host drawer lists them newest first. Other levels
// are dropped and text is bounded.
func TestAgentLog(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	now := e.clk.Now()
	e.mustStatus(a.post("/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: linuxFacts("h1"), Log: []proto.LogLine{
		{Time: now.Add(-2 * time.Second), Level: "WARN", Msg: "poll failed", Attrs: "error=refused"},
		{Time: now.Add(-time.Second), Level: "INFO", Msg: "noise"},
		{Time: now, Level: "ERROR", Msg: "result not delivered\x1b[31m" + strings.Repeat("x", 500)},
	}}), 200)
	items := e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID+"/agent-log", nil), 200).JSON(t)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items %d", len(items))
	}
	first := items[0].(map[string]any)
	if first["level"] != "ERROR" || len(first["msg"].(string)) > 300 || strings.Contains(first["msg"].(string), "\x1b") {
		t.Fatalf("first %v", first["level"])
	}
	if items[1].(map[string]any)["attrs"] != "error=refused" {
		t.Fatal("attrs lost")
	}
	e.mustStatus(e.do("GET", "/v1/hosts/nope/agent-log", nil), 404)
}

// Host resources: the latest reading is on the host, bounded; the history keeps one point per 5 minutes for 24 hours.
func TestHostUsage(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	cpu, bad := 42.0, 250.0
	send := func(u proto.Usage) {
		e.mustStatus(e.postAgent(a.client, "/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: linuxFacts("h1"), Usage: &u}), 200)
	}
	send(proto.Usage{CPUPercent: &bad, CPUs: 2, Load1: -1, MemTotal: 100, MemUsed: 300, DiskTotal: 50, DiskUsed: 20})
	h := e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID, nil), 200).JSON(t)["usage"].(map[string]any)
	if h["cpu_percent"] != 100.0 || h["load1"] != 0.0 || h["mem_used"] != 100.0 || h["disk_used"] != 20.0 {
		t.Fatalf("not bounded: %v", h)
	}
	e.clk.Advance(time.Minute) // same 5-minute step: replaces the point
	send(proto.Usage{CPUPercent: &cpu, MemTotal: 100, MemUsed: 10})
	for i := 0; i < 300; i++ { // 25 hours: the oldest fall out
		e.clk.Advance(usageStep)
		send(proto.Usage{CPUPercent: &cpu, MemTotal: 100, MemUsed: 10})
	}
	r := e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID+"/usage", nil), 200).JSON(t)
	items := r["items"].([]any)
	if n := len(items); n < 280 || n > 290 || r["step_seconds"] != 300.0 {
		t.Fatalf("%d points, step %v", n, r["step_seconds"])
	}
	e.mustStatus(e.do("GET", "/v1/hosts/nope/usage", nil), 404)
	send2 := proto.HeartbeatRequest{Facts: linuxFacts("h1")} // an older agent without usage keeps the last reading
	e.mustStatus(e.postAgent(a.client, "/agent/v1/heartbeat", send2), 200)
	if e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID, nil), 200).JSON(t)["usage"] == nil {
		t.Fatal("usage dropped by a heartbeat without it")
	}
}
