package server

import (
	"fmt"
	"strings"
	"testing"
)

// aiRunningDrafts is aiRunning for a run the operator allowed to make drafts.
func aiRunningDrafts(t *testing.T) (*env, *agent, string) {
	t.Helper()
	e := llmEnv(t, newUpstream(t, jsonReply))
	a := e.enrollAgent("vm1", nil)
	id := e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p", "recipe_draft": true}), 201).JSON(t)["id"].(string)
	a.poll()
	return e, a, id
}

func (e *env) draft(a *agent, run string, yaml string) resp {
	return a.post("/agent/v1/runs/"+run+"/drafts", map[string]any{"yaml": yaml, "reason": "repeatable check"})
}

func runDrafts(t *testing.T, e *env, run string) []any {
	t.Helper()
	return e.mustStatus(e.do("GET", "/v1/ai-runs/"+run, nil), 200).JSON(t)["drafts"].([]any)
}

// ai-recipe-draft: a draft is stored on the run, nothing runs and no recipe exists until an operator saves it
func TestDraftStoredThenSavedAsDraftRecipe(t *testing.T) {
	e, a, run := aiRunningDrafts(t)
	d := e.mustStatus(e.draft(a, run, recipeYAML("ai-made", "read", "")), 201).JSON(t)
	did := d["id"].(string)
	if d["state"] != "pending" || d["name"] != "ai-made" {
		t.Fatalf("draft %v", d)
	}
	if r := e.do("GET", "/v1/recipes/ai-made", nil); r.Status != 404 {
		t.Fatalf("the draft created a recipe: %d", r.Status)
	}
	if pr, _ := a.poll(); len(pr.Jobs) != 0 {
		t.Fatal("a draft ran")
	}
	ds := runDrafts(t, e, run)
	if len(ds) != 1 || !strings.Contains(ds[0].(map[string]any)["yaml"].(string), "ai-made") {
		t.Fatalf("run drafts %v", ds)
	}
	// the list does not carry the YAML
	li := e.mustStatus(e.do("GET", "/v1/ai-runs?limit=5", nil), 200).JSON(t)["items"].([]any)
	if y := li[0].(map[string]any)["drafts"].([]any)[0].(map[string]any)["yaml"]; y != nil {
		t.Fatalf("list carries the yaml: %v", y)
	}

	s := e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/drafts/"+did+"/save", nil), 200).JSON(t)
	if s["status"] != "draft" || s["recipe"] != "ai-made" || int(s["version"].(float64)) != 1 {
		t.Fatalf("saved %v", s)
	}
	if r := e.mustStatus(e.do("GET", "/v1/recipes/ai-made", nil), 200).JSON(t); r["status"] != "draft" {
		t.Fatalf("recipe status %v: an AI recipe must start as draft", r["status"])
	}
	sd := runDrafts(t, e, run)[0].(map[string]any)
	if sd["state"] != "saved" || int(sd["saved_version"].(float64)) != 1 || !strings.HasPrefix(sd["decided_by"].(string), "token:") {
		t.Fatalf("saved draft %v", sd)
	}
	// saving again is refused and makes no second version
	if r := e.do("POST", "/v1/ai-runs/"+run+"/drafts/"+did+"/save", nil); r.Status != 409 {
		t.Fatalf("second save %d", r.Status)
	}
	if r := e.do("POST", "/v1/ai-runs/"+run+"/drafts/"+did+"/discard", nil); r.Status != 409 {
		t.Fatalf("discard after save %d", r.Status)
	}
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	for _, w := range []string{"ai_run.draft", "recipe.submit", "from_ai_run", "from_draft"} {
		if !strings.Contains(au, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
	// it must not be runnable until a person promotes it
	if r := e.do("POST", "/v1/jobs", map[string]any{"recipe": "ai-made", "hosts": []string{a.HostID}, "phase": "apply"}); r.Status != 409 {
		t.Fatalf("a draft recipe ran: %d %s", r.Status, r.Body)
	}
}

func TestDraftDiscard(t *testing.T) {
	e, a, run := aiRunningDrafts(t)
	did := e.mustStatus(e.draft(a, run, recipeYAML("not-wanted", "read", "")), 201).JSON(t)["id"].(string)
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/drafts/"+did+"/discard", nil), 200)
	if r := e.do("POST", "/v1/ai-runs/"+run+"/drafts/"+did+"/save", nil); r.Status != 409 {
		t.Fatalf("save after discard %d", r.Status)
	}
	if r := e.do("GET", "/v1/recipes/not-wanted", nil); r.Status != 404 {
		t.Fatalf("recipe exists after discard: %d", r.Status)
	}
	if r := e.do("POST", "/v1/ai-runs/"+run+"/drafts/draft_nope/save", nil); r.Status != 404 {
		t.Fatalf("unknown draft %d", r.Status)
	}
}

// ai-recipe-draft: refusals store nothing
func TestDraftRefusals(t *testing.T) {
	e, a, run := aiRunningDrafts(t)
	if r := e.draft(a, run, "not: [a recipe"); r.Status != 422 {
		t.Fatalf("bad yaml %d %s", r.Status, r.Body)
	}
	if r := e.draft(a, run, strings.Replace(recipeYAML("x", "read", ""), "kind: Recipe", "kind: Other", 1)); r.Status != 422 {
		t.Fatalf("wrong kind %d", r.Status)
	}
	if r := e.draft(a, run, recipeYAML("big", "read", "")+"# "+strings.Repeat("a", aiDraftYAMLMax)); r.Status != 413 {
		t.Fatalf("too big %d", r.Status)
	}
	if r := a.post("/agent/v1/runs/"+run+"/drafts", map[string]any{"yaml": recipeYAML("noreason", "read", ""), "reason": ""}); r.Status != 422 {
		t.Fatalf("no reason %d", r.Status)
	}
	if r := a.post("/agent/v1/runs/"+run+"/drafts", map[string]any{"yaml": recipeYAML("extra", "read", ""), "reason": "r", "save": true}); r.Status != 400 && r.Status != 422 {
		t.Fatalf("unknown field %d", r.Status)
	}
	if n := len(runDrafts(t, e, run)); n != 0 {
		t.Fatalf("%d drafts stored by refused requests", n)
	}
	// another host cannot add to this run
	b := e.enrollAgent("vm2", nil)
	if r := e.draft(b, run, recipeYAML("other", "read", "")); r.Status != 404 {
		t.Fatalf("other host %d", r.Status)
	}
	// the cap
	for i := 0; i < aiDraftsMax; i++ {
		e.mustStatus(e.draft(a, run, recipeYAML(fmt.Sprintf("many-%d", i), "read", "")), 201)
	}
	if r := e.draft(a, run, recipeYAML("one-more", "read", "")); r.Status != 409 {
		t.Fatalf("over the cap %d", r.Status)
	}
	// an ended run takes no drafts, but its drafts can still be saved
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/cancel", nil), 200)
	if r := e.draft(a, run, recipeYAML("late", "read", "")); r.Status != 409 {
		t.Fatalf("after the run ended %d", r.Status)
	}
	did := runDrafts(t, e, run)[0].(map[string]any)["id"].(string)
	e.mustStatus(e.do("POST", "/v1/ai-runs/"+run+"/drafts/"+did+"/save", nil), 200)
}

// ai-recipe-draft: a refused draft carries the recipe format, and after five refusals the model is told to stop
func TestRefusedDraftsTeachTheFormatThenStop(t *testing.T) {
	e, a, run := aiRunningDrafts(t)
	bad := "apiVersion: pi-stone/v1\nkind: Recipe\nmetadata: {name: x}\nspec:\n  risk: read\n  cells:\n    - {id: a, script: \"echo\"}\n"
	for i := 0; i < aiRejectedMax; i++ {
		r := e.draft(a, run, bad)
		if r.Status != 422 || !strings.Contains(string(r.Body), "Working example") || !strings.Contains(string(r.Body), "phase: apply") {
			t.Fatalf("refusal %d: %d %s", i, r.Status, r.Body)
		}
	}
	r := e.draft(a, run, recipeYAML("ai-made", "read", ""))
	if r.Status != 429 || !strings.Contains(string(r.Body), "plain text") {
		t.Fatalf("after five refusals: %d %s", r.Status, r.Body)
	}
	if n := len(runDrafts(t, e, run)); n != 0 {
		t.Fatalf("%d drafts stored", n)
	}
}

// ai-recipe-draft: a run the operator did not allow drafts for gets 403 and stores nothing; the order says so
func TestDraftsOffByDefault(t *testing.T) {
	e, a, run := aiRunning(t)
	r := e.draft(a, run, recipeYAML("ai-made", "read", ""))
	if r.Status != 403 || !strings.Contains(string(r.Body), "answer in text") {
		t.Fatalf("draft without the option: %d %s", r.Status, r.Body)
	}
	if v := e.mustStatus(e.do("GET", "/v1/ai-runs/"+run, nil), 200).JSON(t); v["recipe_draft"] != false || len(v["drafts"].([]any)) != 0 {
		t.Fatalf("run view %v", v)
	}
}
