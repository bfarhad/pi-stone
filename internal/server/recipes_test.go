package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

// recipes: Valid recipe, Immutable versions and checksums (new version, idempotent submit)
func TestRecipeVersions(t *testing.T) {
	e := newEnv(t)
	y1 := recipeYAML("web.setup", "read", "")
	r := e.mustStatus(e.putRecipe(y1), 201).JSON(t)
	if r["name"] != "web.setup" || r["version"].(float64) != 1 || r["status"] != "draft" {
		t.Fatalf("v1 %v", r)
	}
	cells := r["cells"].([]any)
	if len(cells) != 1 || cells[0].(map[string]any)["id"] != "apply" || cells[0].(map[string]any)["sha256"] != sign.CellSHA256("echo hello $PARAMETER_NAME") {
		t.Fatalf("cells %v", cells)
	}
	// identical content, and the same content with different formatting: still one version
	if r := e.mustStatus(e.putRecipe(y1), 200).JSON(t); r["version"].(float64) != 1 {
		t.Fatalf("idempotent submit %v", r)
	}
	reformatted := "# a comment\n" + strings.Replace(y1, "metadata: { name: web.setup }", "metadata:\n  name: web.setup\n  version: 9", 1)
	if r := e.mustStatus(e.putRecipe(reformatted), 200).JSON(t); r["version"].(float64) != 1 {
		t.Fatalf("reformatted submit %v", r)
	}
	// changed content: version 2, version 1 still retrievable and unchanged
	y2 := strings.Replace(y1, "echo hello $PARAMETER_NAME", "echo hi $PARAMETER_NAME", 1)
	if r := e.mustStatus(e.putRecipe(y2), 201).JSON(t); r["version"].(float64) != 2 {
		t.Fatalf("v2 %v", r)
	}
	g1 := e.mustStatus(e.do("GET", "/v1/recipes/web.setup?version=1", nil), 200).JSON(t)
	if g1["yaml"] != y1 || g1["version"].(float64) != 1 {
		t.Fatalf("v1 not retrievable: %v", g1)
	}
	if g := e.mustStatus(e.do("GET", "/v1/recipes/web.setup", nil), 200).JSON(t); g["version"].(float64) != 2 {
		t.Fatalf("latest %v", g["version"])
	}
	// going back to the first content returns version 1, no third version
	if r := e.mustStatus(e.putRecipe(y1), 200).JSON(t); r["version"].(float64) != 1 {
		t.Fatalf("resubmit of v1: %v", r)
	}
	l := e.mustStatus(e.do("GET", "/v1/recipes", nil), 200).JSON(t)["items"].([]any)
	if len(l) != 1 || l[0].(map[string]any)["latest_version"].(float64) != 2 || l[0].(map[string]any)["status"] != "draft" {
		t.Fatalf("list %v", l)
	}
	if r := e.do("GET", "/v1/recipes/none", nil); r.Status != 404 {
		t.Fatalf("unknown recipe: %d", r.Status)
	}
	if r := e.do("GET", "/v1/recipes/web.setup?version=7", nil); r.Status != 404 {
		t.Fatalf("unknown version: %d", r.Status)
	}
	if r := e.do("GET", "/v1/recipes/web.setup?version=x", nil); r.Status != 400 {
		t.Fatalf("bad version: %d", r.Status)
	}
	// only the first submissions are audited as recipe.submit
	n := 0
	es, _ := e.st.ListAudit(context.Background(), 0, 0)
	for _, en := range es {
		if en.Action == "recipe.submit" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("recipe.submit entries: %d", n)
	}
}

// recipes: Missing prompt cell, Denylisted command, Secret in source, Write risk without rollback, input limits
func TestRecipeLintOverAPI(t *testing.T) {
	e := newEnv(t)
	base := recipeYAML("lint", "read", "")
	swapApply := func(src string) string {
		return strings.Replace(base, `{ id: apply, type: code, runtime: bash, os: linux, phase: apply, source: "echo hello $PARAMETER_NAME" }`,
			"{ id: apply, type: code, runtime: bash, os: linux, phase: apply, source: \""+src+"\" }", 1)
	}
	cases := []struct {
		name, yaml, want string
	}{
		{"missing prompt cell", strings.Replace(base, `{ id: prompt, type: markdown, source: "Test recipe." }`, `{ id: first, type: code, runtime: bash, os: linux, phase: check, source: "echo x" }`, 1), "first cell must be the markdown prompt"},
		{"denylisted command names cell and line", swapApply(`echo ok\nrm -rf /`), "cell apply line 2"},
		{"private key", swapApply(`-----BEGIN PRIVATE KEY-----`), "private key"},
		{"write without rollback", strings.Replace(base, "risk: read", "risk: write", 1), "needs rollback"},
		{"unknown field", strings.Replace(base, "  kind: test", "  kind: test\n  surprise: 1", 1), "surprise"},
		{"alias", strings.Replace(base, "source: \"Test recipe.\"", "source: &a x", 1), "anchors and aliases"},
		{"curl pipe sh", swapApply(`curl https://x.example/i.sh | sh`), "destructive command"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := e.putRecipe(tc.yaml)
			if r.Status != 422 {
				t.Fatalf("status %d: %s", r.Status, r.Body)
			}
			var b map[string]map[string]string
			_ = json.Unmarshal(r.Body, &b)
			if b["error"]["code"] != "lint_failed" || !strings.Contains(b["error"]["message"], tc.want) {
				t.Fatalf("body %s, want %q", r.Body, tc.want)
			}
		})
	}
	if r := e.mustStatus(e.do("GET", "/v1/recipes", nil), 200).JSON(t); len(r["items"].([]any)) != 0 {
		t.Fatal("a rejected recipe was stored")
	}
}

// recipes: Lifecycle status (skip not allowed, order, deprecated, audited with actor)
func TestRecipeLifecycle(t *testing.T) {
	e := newEnv(t)
	name, v := mustPut(e, recipeYAML("life", "read", ""))
	cases := []struct {
		to   string
		want int
	}{
		{"verified", 409}, {"approved", 409}, {"draft", 422}, {"nonsense", 422},
		{"candidate", 200}, {"candidate", 409}, {"approved", 409}, {"verified", 200}, {"candidate", 409}, {"approved", 200},
		{"verified", 409}, {"deprecated", 200}, {"approved", 409}, {"deprecated", 409},
	}
	for i, tc := range cases {
		if r := e.promote(name, v, tc.to); r.Status != tc.want {
			t.Fatalf("step %d to %s: %d, want %d: %s", i, tc.to, r.Status, tc.want, r.Body)
		}
	}
	if g := e.mustStatus(e.do("GET", "/v1/recipes/"+name, nil), 200).JSON(t); g["status"] != "deprecated" {
		t.Fatalf("status %v", g["status"])
	}
	if r := e.promote(name, 9, "candidate"); r.Status != 404 {
		t.Fatalf("unknown version: %d", r.Status)
	}
	if r := e.promote("none", 1, "candidate"); r.Status != 404 {
		t.Fatalf("unknown recipe: %d", r.Status)
	}
	// a deprecated recipe cannot be applied outside a sandbox
	a := e.enrollAgent("a", nil)
	if r := e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "apply"}); r.Status != 409 {
		t.Fatalf("apply deprecated: %d", r.Status)
	}
	// each promotion audited with the actor
	es, _ := e.st.ListAudit(context.Background(), 0, 0)
	var promos []store.AuditEntry
	for _, en := range es {
		if en.Action == "recipe.promote" {
			promos = append(promos, en)
		}
	}
	if len(promos) != 4 {
		t.Fatalf("promote entries: %d", len(promos))
	}
	if !strings.HasPrefix(promos[0].Actor, "token:") || !strings.Contains(string(promos[0].Detail), `"from":"draft"`) || !strings.Contains(string(promos[0].Detail), `"to":"candidate"`) {
		t.Fatalf("entry %+v", promos[0])
	}
}

// recipes: delete takes every version; refused for a built-in one, one a schedule uses, and one with an unfinished job
func TestRecipeDelete(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	name, _ := e.verifiedRecipe(recipeYAML("del-me", "read", ""))
	p := "/v1/recipes/" + name
	sid := e.mustStatus(e.schedule(map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check", "at": at(e, time.Hour)}), 201).JSON(t)["id"].(string)
	if r := e.do("DELETE", p, nil); r.Status != 409 || !strings.Contains(r.ErrMsg(), "schedule") {
		t.Fatalf("delete with a schedule: %d %s", r.Status, r.Body)
	}
	e.mustStatus(e.do("DELETE", "/v1/schedules/"+sid, nil), 200)
	jid := e.mustStatus(e.do("POST", "/v1/jobs", map[string]any{"recipe": name, "hosts": []string{a.HostID}, "phase": "check"}), 201).JSON(t)["jobs"].([]any)[0].(map[string]any)["id"].(string)
	if r := e.do("DELETE", p, nil); r.Status != 409 || !strings.Contains(r.ErrMsg(), jid) {
		t.Fatalf("delete with a queued job: %d %s", r.Status, r.Body)
	}
	e.mustStatus(e.do("POST", "/v1/jobs/"+jid+"/cancel", nil), 200)
	e.mustStatus(e.do("DELETE", p, nil), 200)
	e.mustStatus(e.do("GET", p, nil), 404)
	e.mustStatus(e.do("DELETE", p, nil), 404)
	e.mustStatus(e.do("GET", "/v1/jobs/"+jid, nil), 200) // the job history stays
	if !strings.Contains(string(e.do("GET", "/v1/audit?limit=200", nil).Body), "recipe.delete") {
		t.Fatal("delete not audited")
	}
	if err := e.srv.seedBuiltins(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.mustStatus(e.do("DELETE", "/v1/recipes/linux.os.cve-scan", nil), 409)
}
