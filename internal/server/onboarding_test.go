package server

import (
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// host-onboarding: Operators edit a host
func TestHostEdit(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("web-1", map[string]string{"env": "prod"})
	url := "/v1/hosts/" + a.HostID
	p := e.mustStatus(e.do("PATCH", url, map[string]any{"name": "  front-1 "}), 200).JSON(t)
	if p["name"] != "front-1" || p["labels"].(map[string]any)["env"] != "prod" {
		t.Fatalf("rename changed more than the name: %v", p)
	}
	p = e.mustStatus(e.do("PATCH", url, map[string]any{"notes": "rack 4", "labels": map[string]string{}}), 200).JSON(t)
	if p["notes"] != "rack 4" || len(p["labels"].(map[string]any)) != 0 || p["name"] != "front-1" {
		t.Fatalf("notes and labels: %v", p)
	}
	for _, bad := range []map[string]any{{}, {"name": ""}, {"name": "a\nb"}, {"name": strings.Repeat("x", 101)}, {"notes": strings.Repeat("x", 2001)}, {"nope": 1}} {
		if r := e.do("PATCH", url, bad); r.Status != 422 && r.Status != 400 {
			t.Errorf("bad body %v: %d", bad, r.Status)
		}
	}
	if r := e.do("PATCH", "/v1/hosts/nope", map[string]any{"name": "x"}); r.Status != 404 {
		t.Fatalf("unknown host: %d", r.Status)
	}
	// a heartbeat with another hostname must not undo the rename
	e.mustStatus(a.heartbeat(linuxFacts("other-name")), 200)
	h := e.mustStatus(e.do("GET", url, nil), 200).JSON(t)
	if h["name"] != "front-1" {
		t.Fatalf("heartbeat renamed the host: %v", h["name"])
	}
	if hasAction(auditEntries(t, e), "host.update") == nil {
		t.Fatal("no host.update audit entry")
	}
}

// host-onboarding: Only revoked hosts are deleted
func TestHostDelete(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("web-1", nil)
	url := "/v1/hosts/" + a.HostID
	if r := e.do("DELETE", url, nil); r.Status != 409 {
		t.Fatalf("delete active host: %d", r.Status)
	}
	e.mustStatus(e.do("POST", url+"/revoke", nil), 200)
	e.mustStatus(e.do("DELETE", url, nil), 204)
	if r := e.do("GET", url, nil); r.Status != 404 {
		t.Fatalf("get after delete: %d", r.Status)
	}
	if r := e.do("DELETE", url, nil); r.Status != 404 {
		t.Fatalf("second delete: %d", r.Status)
	}
	if hasAction(auditEntries(t, e), "host.delete") == nil {
		t.Fatal("no host.delete audit entry")
	}
}

// host-onboarding: A host records how it enrolled; Enroll tokens are listed and removed
func TestEnrollTokenList(t *testing.T) {
	e := newEnv(t)
	c := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"uses": 1}), 201).JSON(t)
	id, val := c["id"].(string), c["token"].(string)
	l := e.mustStatus(e.do("GET", "/v1/enroll-tokens", nil), 200)
	if strings.Contains(string(l.Body), val) || strings.Contains(string(l.Body), "hash") {
		t.Fatalf("list leaks the token: %s", l.Body)
	}
	it := l.JSON(t)["items"].([]any)[0].(map[string]any)
	if it["id"] != id || it["status"] != "active" {
		t.Fatalf("list: %v", it)
	}
	key, csr := newCSR(t, nil)
	_ = key
	r := e.postAgent(e.newClient(nil), "/agent/v1/enroll", proto.EnrollRequest{Token: val, CSRPEM: csr, Facts: linuxFacts("n1")})
	e.mustStatus(r, 200)
	hosts := e.mustStatus(e.do("GET", "/v1/hosts", nil), 200).JSON(t)["items"].([]any)
	if hosts[0].(map[string]any)["enrolled_via"] != id {
		t.Fatalf("enrolled_via: %v", hosts[0])
	}
	if l := e.mustStatus(e.do("GET", "/v1/hosts?enrolled_via="+id, nil), 200).JSON(t)["items"].([]any); len(l) != 1 {
		t.Fatalf("filter by link: %v", l)
	}
	if l := e.mustStatus(e.do("GET", "/v1/hosts?enrolled_via=nope", nil), 200).JSON(t)["items"].([]any); len(l) != 0 {
		t.Fatalf("filter by other link: %v", l)
	}
	if got := e.mustStatus(e.do("GET", "/v1/enroll-tokens", nil), 200).JSON(t)["items"].([]any)[0].(map[string]any)["status"]; got != "used" {
		t.Fatalf("status after use: %v", got)
	}
	// a removed token cannot enroll
	c2 := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"uses": 1}), 201).JSON(t)
	e.mustStatus(e.do("DELETE", "/v1/enroll-tokens/"+c2["id"].(string), nil), 204)
	_, csr2 := newCSR(t, nil)
	if r := e.postAgent(e.newClient(nil), "/agent/v1/enroll", proto.EnrollRequest{Token: c2["token"].(string), CSRPEM: csr2, Facts: linuxFacts("n2")}); r.Status != 401 {
		t.Fatalf("enroll with removed token: %d", r.Status)
	}
	if r := e.do("DELETE", "/v1/enroll-tokens/nope", nil); r.Status != 404 {
		t.Fatalf("unknown token: %d", r.Status)
	}
	e.clk.Advance(2 * 3600 * 1e9)
	c3 := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"ttl_seconds": 60}), 201).JSON(t)
	e.clk.Advance(120 * 1e9)
	for _, x := range e.mustStatus(e.do("GET", "/v1/enroll-tokens", nil), 200).JSON(t)["items"].([]any) {
		m := x.(map[string]any)
		if m["id"] == c3["id"] && m["status"] != "expired" {
			t.Fatalf("expired token shows %v", m["status"])
		}
	}
	if r := e.doTok("", "GET", "/v1/enroll-tokens", nil); r.Status != 401 {
		t.Fatalf("list without a token: %d", r.Status)
	}
}

// job-launch: Preview before creating
func TestJobPlan(t *testing.T) {
	e := newEnv(t)
	ok := e.enrollAgent("ok-host", nil)
	sb := e.enrollAgent("sandbox-host", map[string]string{"sandbox": "true"})
	gone := e.enrollAgent("gone-host", nil)
	e.mustStatus(e.do("POST", "/v1/hosts/"+gone.HostID+"/revoke", nil), 200)
	name, v := mustPut(e, recipeYAML("plan", "write", ""))
	before := countJobs(t, e)
	plan := func(body map[string]any) map[string]any {
		return e.mustStatus(e.do("POST", "/v1/jobs/plan", body), 200).JSON(t)
	}
	rows := func(p map[string]any) map[string]map[string]any {
		m := map[string]map[string]any{}
		for _, r := range p["hosts"].([]any) {
			r := r.(map[string]any)
			m[r["host_id"].(string)] = r
		}
		return m
	}
	// an unverified draft may only apply on a sandbox host
	p := plan(map[string]any{"recipe": name, "version": v, "phase": "apply", "hosts": []string{ok.HostID, sb.HostID, gone.HostID, "nope", ok.HostID}})
	r := rows(p)
	if len(r) != 4 || p["needs_ack"] != true || p["risk"] != "write" {
		t.Fatalf("plan: %v", p)
	}
	if r[ok.HostID]["will_run"] != false || r[ok.HostID]["reason"] != "recipe not verified" {
		t.Fatalf("unverified draft on a normal host: %v", r[ok.HostID])
	}
	if r[sb.HostID]["will_run"] != true || r[sb.HostID]["cells"].(float64) != 1 || r[sb.HostID]["name"] != "sandbox-host" {
		t.Fatalf("sandbox host: %v", r[sb.HostID])
	}
	if r[gone.HostID]["reason"] != "host revoked" || r["nope"]["reason"] != "unknown host" {
		t.Fatalf("revoked and unknown: %v %v", r[gone.HostID], r["nope"])
	}
	// a dry run needs no acknowledgement
	if p := plan(map[string]any{"recipe": name, "version": v, "phase": "apply", "dry_run": true, "hosts": []string{sb.HostID}}); p["needs_ack"] != false {
		t.Fatalf("dry run needs ack: %v", p)
	}
	// the plan agrees with creation: a host the plan accepts is accepted, one it refuses is refused
	e.mustStatus(e.createJob(map[string]any{"recipe": name, "version": v, "phase": "apply", "ack_risk": true, "hosts": []string{sb.HostID}}), 201)
	if st := e.createJob(map[string]any{"recipe": name, "version": v, "phase": "apply", "ack_risk": true, "hosts": []string{ok.HostID}}).Status; st != 409 {
		t.Fatalf("creation for a host the plan refused: %d", st)
	}
	if got := countJobs(t, e); got != before+1 {
		t.Fatalf("plan created jobs: %d -> %d", before, got)
	}
	if hasAction(auditEntries(t, e), "job.plan") != nil {
		t.Fatal("plan wrote an audit entry")
	}
	for _, bad := range []map[string]any{{}, {"recipe": name, "hosts": []string{}}, {"recipe": "nope", "hosts": []string{ok.HostID}}, {"recipe": name, "phase": "weird", "hosts": []string{ok.HostID}}} {
		if st := e.do("POST", "/v1/jobs/plan", bad).Status; st < 400 {
			t.Errorf("bad plan %v accepted: %d", bad, st)
		}
	}
	if st := e.doTok("", "POST", "/v1/jobs/plan", map[string]any{}).Status; st != 401 {
		t.Fatalf("plan without a token: %d", st)
	}
}

// pending-approval
func TestPendingApproval(t *testing.T) {
	e := newEnv(t)
	if r := e.do("POST", "/v1/enroll-tokens", map[string]any{"approval": "sometimes"}); r.Status != 422 {
		t.Fatalf("bad approval value: %d", r.Status)
	}
	c := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"approval": "manual"}), 201).JSON(t)
	l := e.mustStatus(e.do("GET", "/v1/enroll-tokens", nil), 200).JSON(t)["items"].([]any)
	if l[0].(map[string]any)["approval"] != "manual" {
		t.Fatalf("token list: %v", l[0])
	}
	a := e.enrollAgentTok(c["token"].(string), linuxFacts("new-vm"))
	url := "/v1/hosts/" + a.HostID
	h := e.mustStatus(e.do("GET", url, nil), 200).JSON(t)
	if h["status"] != "pending" {
		t.Fatalf("manual token host status = %v", h["status"])
	}
	name, v := mustPut(e, recipeYAML("pend", "read", ""))
	body := map[string]any{"recipe": name, "version": v, "phase": "check", "hosts": []string{a.HostID}}
	if r := e.createJob(body); r.Status != 409 || !strings.Contains(string(r.Body), "pending") {
		t.Fatalf("job for a pending host: %d %s", r.Status, r.Body)
	}
	pl := e.mustStatus(e.do("POST", "/v1/jobs/plan", body), 200).JSON(t)["hosts"].([]any)[0].(map[string]any)
	if pl["will_run"] != false || pl["reason"] != "host pending approval" {
		t.Fatalf("plan: %v", pl)
	}
	// a pending host still talks to the server
	e.mustStatus(a.heartbeat(linuxFacts("new-vm")), 200)
	if got := e.mustStatus(e.do("GET", url, nil), 200).JSON(t)["status"]; got != "pending" {
		t.Fatalf("heartbeat changed the status: %v", got)
	}
	// approve
	if r := e.do("POST", "/v1/hosts/nope/approve", nil); r.Status != 404 {
		t.Fatalf("approve unknown: %d", r.Status)
	}
	e.mustStatus(e.do("POST", url+"/approve", nil), 200)
	if got := e.mustStatus(e.do("GET", url, nil), 200).JSON(t)["status"]; got != "online" {
		t.Fatalf("after approval: %v", got)
	}
	if r := e.do("POST", url+"/approve", nil); r.Status != 409 {
		t.Fatalf("approve twice: %d", r.Status)
	}
	e.mustStatus(e.createJob(body), 201)
	if hasAction(auditEntries(t, e), "host.approve") == nil {
		t.Fatal("no host.approve audit entry")
	}
	// reject is revoke, and a revoked host cannot be approved
	c2 := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"approval": "manual"}), 201).JSON(t)
	b := e.enrollAgentTok(c2["token"].(string), linuxFacts("other-vm"))
	e.mustStatus(e.do("POST", "/v1/hosts/"+b.HostID+"/revoke", nil), 200)
	if r := e.do("POST", "/v1/hosts/"+b.HostID+"/approve", nil); r.Status != 409 {
		t.Fatalf("approve revoked: %d", r.Status)
	}
	if got := e.mustStatus(e.do("GET", "/v1/hosts/"+b.HostID, nil), 200).JSON(t)["status"]; got != "offline" {
		t.Fatalf("rejected host status: %v", got)
	}
	// an install link takes the same setting
	writeDist(t, e, "pi-stone-agent-linux-amd64")
	e.mustStatus(e.do("POST", "/v1/install-links", map[string]any{"approval": "manual"}), 201)
	if r := e.do("POST", "/v1/install-links", map[string]any{"approval": "x"}); r.Status != 422 {
		t.Fatalf("install link bad approval: %d", r.Status)
	}
	if got := e.mustStatus(e.do("GET", "/v1/enroll-tokens", nil), 200).JSON(t)["items"].([]any)[0].(map[string]any)["approval"]; got != "manual" {
		t.Fatalf("link approval in the list: %v", got)
	}
	// automatic stays the default
	d := e.enrollAgent("plain", nil)
	if got := e.mustStatus(e.do("GET", "/v1/hosts/"+d.HostID, nil), 200).JSON(t)["status"]; got != "online" {
		t.Fatalf("default host status: %v", got)
	}
}
