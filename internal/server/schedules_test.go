package server

import (
	"strings"
	"testing"
	"time"
)

func (e *env) schedule(body map[string]any) resp { return e.do("POST", "/v1/schedules", body) }

func (e *env) sweep() {
	e.t.Helper()
	if err := e.srv.Sweep(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) jobCount() int {
	e.t.Helper()
	return len(e.mustStatus(e.do("GET", "/v1/jobs?limit=200", nil), 200).JSON(e.t)["items"].([]any))
}

func (e *env) schedules() []any {
	e.t.Helper()
	return e.mustStatus(e.do("GET", "/v1/schedules", nil), 200).JSON(e.t)["items"].([]any)
}

func at(e *env, d time.Duration) string { return e.clk.Now().Add(d).UTC().Format(time.RFC3339) }

// schedules: a one-off schedule makes its jobs when due, once, through the normal job path
func TestScheduleOnce(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	name, ver := e.verifiedRecipe(recipeYAML("sched-once", "read", ""))
	r := e.mustStatus(e.schedule(map[string]any{"name": "nightly", "recipe": name, "hosts": []string{a.HostID}, "phase": "check", "at": at(e, 10*time.Minute)}), 201).JSON(t)
	if r["enabled"] != true || int(r["version"].(float64)) != ver || r["done"] != false {
		t.Fatalf("created %v", r)
	}
	e.sweep()
	if e.jobCount() != 0 {
		t.Fatal("job made before the time")
	}
	e.clk.Advance(11 * time.Minute)
	e.sweep()
	e.sweep() // a second sweep must not run it again
	if e.jobCount() != 1 {
		t.Fatalf("%d jobs after the time", e.jobCount())
	}
	s := e.schedules()[0].(map[string]any)
	if s["done"] != true || s["enabled"] != false || s["runs"].(float64) != 1 || len(s["last_jobs"].([]any)) != 1 || s["last_error"] != nil {
		t.Fatalf("after run %v", s)
	}
	j := e.mustStatus(e.do("GET", "/v1/jobs?limit=5", nil), 200).JSON(t)["items"].([]any)[0].(map[string]any)
	if !strings.HasPrefix(j["created_by"].(string), "schedule:sch_") {
		t.Fatalf("created_by %v", j["created_by"])
	}
	e.mustStatus(e.do("PATCH", "/v1/schedules/"+s["id"].(string), map[string]any{"enabled": true}), 409)        // a done one-off cannot be resumed
	e.mustStatus(e.do("PATCH", "/v1/schedules/"+s["id"].(string), map[string]any{"at": at(e, time.Hour)}), 409) // nor given a new time
	e.mustStatus(e.do("PATCH", "/v1/schedules/"+s["id"].(string), map[string]any{"name": "renamed"}), 200)      // a name is fine
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	for _, w := range []string{"schedule.create", "schedule.run"} {
		if !strings.Contains(au, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
}

// schedules: a repeating schedule skips the runs it missed instead of making them all, then goes on
func TestScheduleRepeatSkipsMissed(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	name, _ := e.verifiedRecipe(recipeYAML("sched-rep", "read", ""))
	id := e.mustStatus(e.schedule(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "at": at(e, time.Minute), "every_minutes": 60}), 201).JSON(t)["id"].(string)
	e.clk.Advance(3*time.Hour + 30*time.Minute) // the server "was down" for three runs
	e.sweep()
	if e.jobCount() != 1 {
		t.Fatalf("%d jobs: missed runs must be skipped", e.jobCount())
	}
	s := e.schedules()[0].(map[string]any)
	next, _ := time.Parse(time.RFC3339, s["next"].(string))
	if s["enabled"] != true || !next.After(e.clk.Now()) || next.Sub(e.clk.Now()) > time.Hour {
		t.Fatalf("next %v now %v", s["next"], e.clk.Now())
	}
	e.clk.Advance(time.Hour)
	e.sweep()
	if e.jobCount() != 2 {
		t.Fatalf("%d jobs after the next hour", e.jobCount())
	}
	// paused: nothing runs; resumed: it moves on to a future time without a catch-up run
	e.mustStatus(e.do("PATCH", "/v1/schedules/"+id, map[string]any{"enabled": false}), 200)
	e.clk.Advance(5 * time.Hour)
	e.sweep()
	if e.jobCount() != 2 {
		t.Fatal("a paused schedule ran")
	}
	r := e.mustStatus(e.do("PATCH", "/v1/schedules/"+id, map[string]any{"enabled": true}), 200).JSON(t)
	if n, _ := time.Parse(time.RFC3339, r["next"].(string)); !n.After(e.clk.Now()) {
		t.Fatalf("resumed next %v", r["next"])
	}
	e.sweep()
	if e.jobCount() != 2 {
		t.Fatal("resume ran the missed time")
	}
	e.mustStatus(e.do("DELETE", "/v1/schedules/"+id, nil), 200)
	e.mustStatus(e.do("DELETE", "/v1/schedules/"+id, nil), 404)
}

// schedules: bad input is refused, risk needs the acknowledgement now, secrets cannot be stored
func TestScheduleValidation(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	rd, _ := e.verifiedRecipe(recipeYAML("sched-read", "read", ""))
	wr, _ := e.verifiedRecipe(recipeYAML("sched-write", "write", ""))
	base := func(m map[string]any) map[string]any {
		b := map[string]any{"recipe": rd, "hosts": []string{a.HostID}, "phase": "check", "at": at(e, time.Hour)}
		for k, v := range m {
			b[k] = v
		}
		return b
	}
	for name, b := range map[string]map[string]any{
		"past":        base(map[string]any{"at": at(e, -time.Hour)}),
		"no time":     base(map[string]any{"at": ""}),
		"too often":   base(map[string]any{"every_minutes": 1}),
		"too rare":    base(map[string]any{"every_minutes": 600000}),
		"bad name":    base(map[string]any{"name": "a\nb"}),
		"secret":      base(map[string]any{"params": map[string]any{"SECRET": "hunter2"}}),
		"no hosts":    base(map[string]any{"hosts": []string{}}),
		"bad phase":   base(map[string]any{"phase": "wipe"}),
		"unknown key": base(map[string]any{"cron": "* * * * *"}),
	} {
		if r := e.schedule(b); r.Status != 422 && r.Status != 400 {
			t.Errorf("%s: status %d %s", name, r.Status, r.Body)
		}
	}
	if r := e.schedule(base(map[string]any{"params": map[string]any{"SECRET": "hunter2"}})); !strings.Contains(string(r.Body), "secret") || strings.Contains(string(r.Body), "hunter2") {
		t.Fatalf("secret refusal: %s", r.Body)
	}
	e.mustStatus(e.schedule(base(map[string]any{"hosts": []string{"h-nope"}})), 404)
	e.mustStatus(e.schedule(base(map[string]any{"recipe": "nope"})), 404)
	w := base(map[string]any{"recipe": wr, "phase": "apply"})
	if r := e.schedule(w); r.Status != 409 || !strings.Contains(string(r.Body), "ack_required") {
		t.Fatalf("risk without ack: %d %s", r.Status, r.Body)
	}
	w["ack_risk"], w["ack_via"] = true, "dashboard"
	e.mustStatus(e.schedule(w), 201)
	if n := len(e.schedules()); n != 1 {
		t.Fatalf("%d schedules stored", n)
	}
}

// schedules: a failure at run time (host revoked meanwhile) is kept on the schedule, not hidden, and makes no job
func TestScheduleFailureIsShown(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	name, _ := e.verifiedRecipe(recipeYAML("sched-fail", "read", ""))
	e.mustStatus(e.schedule(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "at": at(e, time.Minute)}), 201)
	e.mustStatus(e.do("POST", "/v1/hosts/"+a.HostID+"/revoke", nil), 200)
	e.clk.Advance(2 * time.Minute)
	e.sweep()
	s := e.schedules()[0].(map[string]any)
	if e.jobCount() != 0 || s["last_error"] == nil || !strings.Contains(s["last_error"].(string), "revoked") {
		t.Fatalf("job count %d schedule %v", e.jobCount(), s)
	}
}

// schedules: a secret parameter that only has a default in the recipe can be scheduled; a typed secret value cannot
func TestScheduleSecretDefault(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	name, _ := e.verifiedRecipe(recipeYAML("sched-secret", "read", "    TOKEN: { type: string, secret: true, default: abc }\n"))
	b := map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "at": at(e, time.Minute)}
	e.mustStatus(e.schedule(b), 201)
	b["params"] = map[string]any{"TOKEN": "typed"}
	if r := e.schedule(b); r.Status != 422 || strings.Contains(string(r.Body), "typed") {
		t.Fatalf("typed secret: %d %s", r.Status, r.Body)
	}
	e.clk.Advance(2 * time.Minute)
	e.sweep()
	if e.jobCount() != 1 {
		t.Fatalf("%d jobs: the default secret must resolve at run time", e.jobCount())
	}
}

// schedules: a schedule can be edited (name, time, repeat) and run by hand without moving its next run
func TestScheduleEditAndRunNow(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	name, _ := e.verifiedRecipe(recipeYAML("sched-edit", "read", ""))
	id := e.mustStatus(e.schedule(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "at": at(e, time.Hour)}), 201).JSON(t)["id"].(string)
	p := "/v1/schedules/" + id
	e.mustStatus(e.do("PATCH", p, map[string]any{}), 422)
	e.mustStatus(e.do("PATCH", p, map[string]any{"every_minutes": 2}), 422)
	e.mustStatus(e.do("PATCH", p, map[string]any{"at": at(e, -time.Hour)}), 422)
	s := e.mustStatus(e.do("PATCH", p, map[string]any{"name": "renamed", "every_minutes": 30, "at": at(e, 2*time.Hour)}), 200).JSON(t)
	if s["name"] != "renamed" || s["every_minutes"].(float64) != 30 || s["next"] != at(e, 2*time.Hour) {
		t.Fatalf("after edit %v", s)
	}
	r := e.mustStatus(e.do("POST", p+"/run", nil), 200).JSON(t)
	if len(r["jobs"].([]any)) != 1 || e.jobCount() != 1 {
		t.Fatalf("run now %v, %d jobs", r, e.jobCount())
	}
	s = e.schedules()[0].(map[string]any)
	if s["next"] != at(e, 2*time.Hour) || s["runs"].(float64) != 0 || len(s["last_jobs"].([]any)) != 1 {
		t.Fatalf("run now moved the plan: %v", s)
	}
	// a paused schedule runs by hand too; a revoked host is an error the caller sees and the schedule keeps
	e.mustStatus(e.do("PATCH", p, map[string]any{"enabled": false}), 200)
	e.mustStatus(e.do("POST", p+"/run", nil), 200)
	e.mustStatus(e.do("POST", "/v1/hosts/"+a.HostID+"/revoke", nil), 200)
	e.mustStatus(e.do("POST", p+"/run", nil), 409)
	if s = e.schedules()[0].(map[string]any); s["last_error"] == nil || s["enabled"] != false {
		t.Fatalf("offline run %v", s)
	}
	e.mustStatus(e.do("POST", "/v1/schedules/sch_nope/run", nil), 404)
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	for _, w := range []string{"schedule.update", `"manual":true`, "schedule.pause"} {
		if !strings.Contains(au, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
}
