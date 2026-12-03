package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// ai-commands: pi's own shell commands (pi.command) only with ai.commands any; free mode runs them without asking,
// needs the setting, the risk acknowledgement and a person.
func TestPiCommandsAndFreeMode(t *testing.T) {
	e := llmEnv(t, newUpstream(t, jsonReply))
	if err := e.srv.seedBuiltins(context.Background()); err != nil {
		t.Fatal(err)
	}
	a := e.enrollAgent("vm1", nil)
	cmd := map[string]any{"recipe": "pi.command", "phase": "apply", "reason": "look", "params": map[string]any{"COMMAND": "df -h /"}}
	start := func(body map[string]any) string {
		t.Helper()
		body["host_id"], body["prompt"] = a.HostID, "p"
		r := e.mustStatus(e.do("POST", "/v1/ai-runs", body), 201).JSON(t)
		pr, _ := a.poll()
		if len(pr.Runs) != 1 || decodeRun(t, pr.Runs[0]).Commands != e.srv.aiAny.Load() {
			t.Fatalf("run order %+v", pr)
		}
		return r["id"].(string)
	}
	finish := func(id string) { e.mustStatus(e.do("POST", "/v1/ai-runs/"+id+"/cancel", nil), 200) }

	// recipes (default): pi.command is refused, and so is free mode
	run := start(map[string]any{})
	if r := e.propose(a, run, cmd); r.Status != 409 || !strings.Contains(string(r.Body), "ai.commands is recipes") {
		t.Fatalf("command with recipes: %d %s", r.Status, r.Body)
	}
	finish(run)
	if r := e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p", "free": true, "ack_risk": true}); r.Status != 409 {
		t.Fatalf("free with recipes: %d %s", r.Status, r.Body)
	}

	recipes := func() string {
		res, err := a.client.Get(a.e.ag.URL + "/agent/v1/recipes")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if strings.Contains(recipes(), "pi.command") {
		t.Fatal("pi is offered pi.command while ai.commands is recipes")
	}
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"ai.commands": "any", "mcp.enabled": true}), 200)
	if !strings.Contains(recipes(), "pi.command") {
		t.Fatal("pi.command not offered with ai.commands any")
	}
	if !e.srv.aiAny.Load() {
		t.Fatal("ai.commands is live")
	}
	// any: a command waits for an operator
	run = start(map[string]any{})
	p := e.mustStatus(e.propose(a, run, cmd), 201).JSON(t)
	if p["state"] != "pending" || p["auto"] != false {
		t.Fatalf("command proposal %v", p)
	}
	finish(run)

	// free mode: needs the acknowledgement, and an MCP client cannot turn it on
	if r := e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p", "free": true}); r.Status != 409 || !strings.Contains(string(r.Body), "own risk") {
		t.Fatalf("free without ack: %d %s", r.Status, r.Body)
	}
	// an MCP client follows the same setting as a person: free mode with the acknowledgement
	tok := e.mcpToken()
	if txt, isErr := e.callTool(tok, "ai_runs_create", map[string]any{"host_id": a.HostID, "prompt": "p", "free": true}); !isErr || !strings.Contains(txt, "own risk") {
		t.Fatalf("MCP free run without ack: %s", txt)
	}
	if txt, isErr := e.callTool(tok, "ai_runs_create", map[string]any{"host_id": a.HostID, "prompt": "p", "free": true, "ack_risk": true}); isErr || !strings.Contains(txt, `"free":true`) || !strings.Contains(txt, `"created_by":"mcp:`) {
		t.Fatalf("MCP free run: %s", txt)
	}
	for _, it := range e.mustStatus(e.do("GET", "/v1/ai-runs", nil), 200).JSON(t)["items"].([]any) {
		if r := it.(map[string]any); r["state"] == "queued" || r["state"] == "running" {
			finish(r["id"].(string))
		}
	}
	run = start(map[string]any{"free": true, "ack_risk": true})
	p = e.mustStatus(e.propose(a, run, cmd), 201).JSON(t)
	if p["state"] != "approved" || p["auto"] != true || p["job_id"] == "" || !strings.HasPrefix(p["decided_by"].(string), "auto: free mode by ") {
		t.Fatalf("free command %v", p)
	}
	pr, _ := a.poll()
	if len(pr.Jobs) != 1 {
		t.Fatalf("free command not dispatched: %+v", pr)
	}
	// turned back to recipes during the run: the next command is refused
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"ai.commands": "recipes"}), 200)
	if r := e.propose(a, run, cmd); r.Status != 409 {
		t.Fatalf("command after switching back: %d", r.Status)
	}
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	if !strings.Contains(au, `"free":true`) {
		t.Fatal("audit does not name free mode")
	}
}

// MCP drives pi like the terminal: start a run, read its records, approve or reject what it proposes. ai.commands
// decides for MCP as for a person: recipes only, or also pi's own shell commands.
func TestMCPDrivesPi(t *testing.T) {
	e := llmEnv(t, newUpstream(t, jsonReply))
	if err := e.srv.seedBuiltins(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"mcp.enabled": true}), 200)
	a := e.enrollAgent("vm1", nil)
	e.verifiedRecipe(recipeYAML("mw", "write", ""))
	tok := e.mcpToken()
	call := func(tool string, args map[string]any) map[string]any {
		t.Helper()
		txt, isErr := e.callTool(tok, tool, args)
		var out map[string]any
		if json.Unmarshal([]byte(txt), &out); isErr {
			t.Fatalf("%s: %s", tool, txt)
		}
		return out
	}
	run := call("ai_runs_create", map[string]any{"host_id": a.HostID, "prompt": "fix it"})["id"].(string)
	a.poll()
	e.mustStatus(a.post("/agent/v1/runs/"+run+"/events", proto.RunEvents{Records: []json.RawMessage{json.RawMessage(`{"type":"message","text":"I will run mw"}`)}}), 200)
	if ev := call("ai_runs_events", map[string]any{"id": run, "after": "0"}); !strings.Contains(fmt.Sprint(ev["items"]), "I will run mw") {
		t.Fatalf("events %v", ev)
	}

	// a long stream: pages stay under the cap, deltas lose the repeated message, next walks every record
	partial := strings.Repeat("p", 1000)
	var recs []json.RawMessage
	for i := range 400 {
		recs = append(recs, json.RawMessage(fmt.Sprintf(`{"type":"message_update","message":{"content":%q},"assistantMessageEvent":{"type":"text_delta","delta":"d%d","partial":{"content":%q}}}`, partial, i, partial)))
	}
	e.mustStatus(a.post("/agent/v1/runs/"+run+"/events", proto.RunEvents{Records: recs}), 200)
	big := json.RawMessage(`{"type":"tool_execution_end","result":` + fmt.Sprintf("%q", strings.Repeat("r", 300<<10)) + `}`) // over the MCP result limit
	e.mustStatus(a.post("/agent/v1/runs/"+run+"/events", proto.RunEvents{Records: []json.RawMessage{big}}), 200)
	seen, after, pages, cut := 0, "1", 0, false
	for more := true; more; pages++ {
		txt, isErr := e.callTool(tok, "ai_runs_events", map[string]any{"id": run, "after": after, "limit": 1000})
		if isErr || len(txt) > mcpEventsPage+2048 || strings.Contains(txt, `"partial"`) || strings.Contains(txt, `"message":`) || strings.Contains(txt, "truncated") {
			t.Fatalf("events page %d (%d bytes): %.300s", pages, len(txt), txt)
		}
		var pg struct {
			Items []json.RawMessage `json:"items"`
			Next  int               `json:"next"`
			More  bool              `json:"more"`
		}
		json.Unmarshal([]byte(txt), &pg)
		seen, after, more = seen+len(pg.Items), strconv.Itoa(pg.Next), pg.More
		cut = cut || strings.Contains(txt, `"cut_bytes":`)
	}
	if seen != 401 || pages < 2 || !cut {
		t.Fatalf("paged %d records in %d pages, want 401 in 2 or more with the big one cut (%v)", seen, pages, cut)
	}

	// recipes: a write recipe needs the acknowledgement, then it is a job acknowledged via mcp
	pid := e.mustStatus(e.propose(a, run, map[string]any{"recipe": "mw", "phase": "apply", "reason": "fix"}), 201).JSON(t)["id"].(string)
	if txt, isErr := e.callTool(tok, "ai_runs_approve", map[string]any{"id": run, "pid": pid}); !isErr || !strings.Contains(txt, "ack_required") {
		t.Fatalf("approve without ack: %s", txt)
	}
	call("ai_runs_approve", map[string]any{"id": run, "pid": pid, "ack_risk": true})
	if pr, _ := a.poll(); len(pr.Jobs) != 1 {
		t.Fatalf("approved proposal not dispatched: %+v", pr)
	}
	pid = e.mustStatus(e.propose(a, run, map[string]any{"recipe": "mw", "phase": "apply", "reason": "again"}), 201).JSON(t)["id"].(string)
	if p := call("ai_runs_reject", map[string]any{"id": run, "pid": pid}); !strings.Contains(fmt.Sprint(p["proposals"]), "rejected") {
		t.Fatalf("reject %v", p)
	}
	cmd := map[string]any{"recipe": "pi.command", "phase": "apply", "reason": "look", "params": map[string]any{"COMMAND": "df -h /"}}
	if r := e.propose(a, run, cmd); r.Status != 409 {
		t.Fatalf("command with ai.commands recipes: %d", r.Status)
	}
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	if !strings.Contains(au, `"ack_via":"mcp"`) || !strings.Contains(au, `"ai_run.proposal.approve"`) {
		t.Fatal("audit does not name the MCP acknowledgement")
	}

	// any: pi's commands too; one that waits when the setting goes back to recipes can no longer be approved
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"ai.commands": "any"}), 200)
	pid = e.mustStatus(e.propose(a, run, cmd), 201).JSON(t)["id"].(string)
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"ai.commands": "recipes"}), 200)
	if txt, isErr := e.callTool(tok, "ai_runs_approve", map[string]any{"id": run, "pid": pid, "ack_risk": true}); !isErr || !strings.Contains(txt, "ai.commands") {
		t.Fatalf("command approved after the setting went back to recipes: %s", txt)
	}
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"ai.commands": "any"}), 200)
	// approve all on a run a person started: the jobs it makes name the MCP client as the one who accepted the risk
	call("ai_runs_cancel", map[string]any{"id": run})
	run = e.mustStatus(e.do("POST", "/v1/ai-runs", map[string]any{"host_id": a.HostID, "prompt": "p"}), 201).JSON(t)["id"].(string)
	a.poll()
	pid = e.mustStatus(e.propose(a, run, cmd), 201).JSON(t)["id"].(string)
	if txt, isErr := e.callTool(tok, "ai_runs_approve_all", map[string]any{"id": run}); !isErr || !strings.Contains(txt, "own risk") {
		t.Fatalf("approve all without ack: %s", txt)
	}
	if r := call("ai_runs_approve_all", map[string]any{"id": run, "ack_risk": true}); r["approved"] != 1.0 {
		t.Fatalf("approve all %v", r)
	}
	if p := e.mustStatus(e.propose(a, run, cmd), 201).JSON(t); p["state"] != "approved" || p["auto"] != true || !strings.HasPrefix(p["decided_by"].(string), "auto: free mode by mcp:") {
		t.Fatalf("command after approve all %v", p)
	}
	// the setting stays the person's: MCP cannot change it
	if txt, isErr := e.callTool(e.mcpToken(scopeAdmin), "settings_update", map[string]any{"ai.commands": "recipes"}); !isErr {
		t.Fatalf("MCP changed ai.commands: %s", txt)
	}
}
