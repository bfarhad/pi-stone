package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/audit"
	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

func auditEntries(t *testing.T, e *env) []store.AuditEntry {
	t.Helper()
	es, err := e.st.ListAudit(context.Background(), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func hasAction(es []store.AuditEntry, action string) *store.AuditEntry {
	for i := range es {
		if es[i].Action == action {
			return &es[i]
		}
	}
	return nil
}

// audit: Chain links, Actions that are audited, Job created, Token create, Verification
func TestAuditTrail(t *testing.T) {
	e := newEnv(t)
	tok := e.mustStatus(e.do("POST", "/v1/tokens", map[string]string{"name": "ci"}), 201).JSON(t)
	e.mustStatus(e.do("DELETE", "/v1/tokens/"+tok["id"].(string), nil), 204)
	a := e.enrollAgent("a", map[string]string{"sandbox": "true"})
	name, v := mustPut(e, recipeYAML("aud", "read", ""))
	e.mustStatus(e.promote(name, v, "candidate"), 200)
	j := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "params": map[string]any{"SECRET": "s3cr3t-value"}}), 201))[0]
	j2 := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201))[0]
	e.mustStatus(e.do("POST", "/v1/jobs/"+j2+"/cancel", nil), 200)
	a.poll()
	e.mustStatus(a.result(j, proto.Result{Status: "succeeded"}), 200)
	e.mustStatus(a.post("/agent/v1/renew", proto.RenewRequest{CSRPEM: func() string { _, c := newCSR(t, nil); return c }()}), 200)
	e.mustStatus(e.do("PATCH", "/v1/hosts/"+a.HostID, map[string]any{"labels": map[string]string{"x": "y"}}), 200)
	e.mustStatus(e.do("POST", "/v1/hosts/"+a.HostID+"/revoke", nil), 200)

	es := auditEntries(t, e)
	for i, en := range es {
		if en.Seq != int64(i+1) || (i > 0 && en.PrevHash != es[i-1].Hash) || en.Hash == "" {
			t.Fatalf("chain broken at %d: %+v", i, en)
		}
	}
	for _, action := range []string{"token.bootstrap", "token.create", "token.revoke", "enroll_token.create", "enroll_token.use", "host.enroll", "host.renew", "host.revoke", "host.update",
		"recipe.submit", "recipe.promote", "job.create", "job.cancel", "job.complete"} {
		if hasAction(es, action) == nil {
			t.Errorf("no audit entry %s", action)
		}
	}
	jc := hasAction(es, "job.create")
	if !strings.HasPrefix(jc.Actor, "token:") || !strings.Contains(string(jc.Detail), j) {
		t.Fatalf("job.create %+v", jc)
	}
	if done := hasAction(es, "job.complete"); done.Actor != "host:"+a.HostID || !strings.Contains(string(done.Detail), "succeeded") {
		t.Fatalf("job.complete %+v", done)
	}
	tc := hasAction(es, "token.create")
	var d map[string]any
	_ = json.Unmarshal(tc.Detail, &d)
	if len(d) != 2 || d["id"] != tok["id"] || d["name"] != "ci" {
		t.Fatalf("token.create detail must be id and name only: %s", tc.Detail)
	}
	all, _ := json.Marshal(es)
	for _, secret := range []string{tok["token"].(string), e.token, "s3cr3t-value"} {
		if strings.Contains(string(all), secret) {
			t.Fatalf("secret in audit: %.12s", secret)
		}
	}
	// API: list with cursor, verify
	l := e.mustStatus(e.do("GET", "/v1/audit?limit=5", nil), 200).JSON(t)
	if len(l["items"].([]any)) != 5 || l["next_cursor"] == nil {
		t.Fatalf("audit page %v", l)
	}
	first := l["items"].([]any)[0].(map[string]any)
	for _, k := range []string{"seq", "time", "actor", "action", "target", "detail", "prev_hash", "hash"} {
		if _, ok := first[k]; !ok {
			t.Errorf("entry lacks %s", k)
		}
	}
	v1 := e.mustStatus(e.do("GET", "/v1/audit/verify", nil), 200).JSON(t)
	if v1["ok"] != true || int(v1["entries"].(float64)) != len(es) || v1["first_bad_seq"].(float64) != 0 {
		t.Fatalf("verify %v", v1)
	}
}

// audit: Tampered row
func TestAuditVerifyDetectsTamper(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 6; i++ {
		e.mustStatus(e.do("POST", "/v1/tokens", map[string]string{"name": "t"}), 201)
	}
	e.st.TamperAudit(4, json.RawMessage(`{"id":"x","name":"evil"}`))
	v := e.mustStatus(e.do("GET", "/v1/audit/verify", nil), 200).JSON(t)
	if v["ok"] != false || v["first_bad_seq"].(float64) != 4 {
		t.Fatalf("verify %v", v)
	}
	if r, _ := audit.Verify(context.Background(), e.st); r.OK {
		t.Fatal("verify")
	}
}

// audit: Parallel appends through the API keep the chain valid
func TestAuditParallelThroughAPI(t *testing.T) {
	e := newEnv(t)
	done := make(chan struct{})
	const n = 40
	for i := 0; i < n; i++ {
		go func() {
			e.do("POST", "/v1/tokens", map[string]string{"name": "p"})
			done <- struct{}{}
		}()
	}
	for i := 0; i < n; i++ {
		<-done
	}
	v := e.mustStatus(e.do("GET", "/v1/audit/verify", nil), 200).JSON(t)
	if v["ok"] != true || int(v["entries"].(float64)) != n+2 { // +2: bootstrap token and bootstrap admin
		t.Fatalf("verify %v", v)
	}
}
