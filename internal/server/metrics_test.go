package server

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Overview spec: fleet metrics count jobs per range and bucket, applied changes, success rate and top recipes,
// across more jobs than one store page.
func TestFleetMetrics(t *testing.T) {
	e := newEnv(t)
	now := time.Now().UTC()
	job := func(id, recipe, phase, state string, dry bool, age time.Duration) store.Job {
		c := now.Add(-age)
		j := store.Job{ID: id, HostID: "h1", Recipe: proto.RecipeRef{Name: recipe, Version: 2}, Phase: phase, State: state, DryRun: dry, Created: c, Expires: c.Add(time.Hour)}
		if state == store.JobSucceeded || state == store.JobFailed {
			j.Result = &proto.Result{Status: state, Cells: []proto.CellResult{{ID: "a", Started: c, Finished: c.Add(10 * time.Second)}}}
		}
		return j
	}
	jobs := []store.Job{job("old", "fill", "check", store.JobSucceeded, false, 40*24*time.Hour)}
	for i := 0; i < 1000; i++ {
		jobs = append(jobs, job(fmt.Sprintf("f%04d", i), "fill", "check", store.JobSucceeded, false, 48*time.Hour))
	}
	jobs = append(jobs,
		job("apply", "apt.os-update", "apply", store.JobSucceeded, false, 3*time.Hour),
		job("dry", "apt.os-update", "apply", store.JobSucceeded, true, 2*time.Hour),
		job("check", "apt.os-update", "check", store.JobSucceeded, false, 2*time.Hour),
		job("bad", "apt.os-update", "apply", store.JobFailed, false, time.Hour),
		job("queued", "apt.os-update", "apply", store.JobQueued, false, 0))
	get := func(rg string) map[string]any {
		return e.mustStatus(e.do("GET", "/v1/metrics?range="+rg, nil), 200).JSON(t)
	}
	// no jobs at all: every list the Overview reads must be a list, not null
	empty := get("24h")
	for _, k := range []string{"buckets", "recipes", "changes", "latest_jobs"} {
		if _, ok := empty[k].([]any); !ok {
			t.Fatalf("empty fleet: %s is %v, want a list", k, empty[k])
		}
	}
	if _, err := e.st.CreateJobs(context.Background(), jobs); err != nil {
		t.Fatal(err)
	}

	m := get("24h")
	j := m["jobs"].(map[string]any)
	if j["runs"] != 5.0 || j["succeeded"] != 3.0 || j["failed"] != 1.0 || j["other"] != 1.0 || j["applied"] != 1.0 {
		t.Fatalf("24h jobs %v", j)
	}
	if m["success_rate"] != 0.75 || m["hosts_changed"] != 1.0 || len(m["buckets"].([]any)) != 24 {
		t.Fatalf("24h %v %v %d", m["success_rate"], m["hosts_changed"], len(m["buckets"].([]any)))
	}
	if ch := m["changes"].([]any); len(ch) != 1 || ch[0].(map[string]any)["job_id"] != "apply" || ch[0].(map[string]any)["recipe"] != "apt.os-update@2" {
		t.Fatalf("changes %v", ch)
	}
	if d := m["duration_seconds"].(map[string]any); d["p50"] != 10.0 {
		t.Fatalf("durations %v", d)
	}
	var inBuckets float64
	for _, b := range m["buckets"].([]any) {
		inBuckets += b.(map[string]any)["runs"].(float64)
	}
	if inBuckets != 5 {
		t.Fatalf("buckets hold %v jobs", inBuckets)
	}
	if lj := m["latest_jobs"].([]any); len(lj) != 8 || lj[0].(map[string]any)["id"] != "queued" {
		t.Fatalf("latest jobs not newest first: %v", lj[0])
	}

	m = get("7d")
	if j := m["jobs"].(map[string]any); j["runs"] != 1005.0 || len(m["buckets"].([]any)) != 28 {
		t.Fatalf("7d jobs %v", j)
	}
	if r := m["recipes"].([]any)[0].(map[string]any); r["name"] != "fill" || r["runs"] != 1000.0 {
		t.Fatalf("top recipe %v", r)
	}
	if m = get("30d"); len(m["buckets"].([]any)) != 30 || m["jobs"].(map[string]any)["runs"] != 1005.0 {
		t.Fatal("30d")
	}
	if r := e.do("GET", "/v1/metrics?range=1y", nil); r.Status/100 != 4 {
		t.Fatalf("bad range %d", r.Status)
	}
}
