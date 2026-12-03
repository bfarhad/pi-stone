package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func (e *env) rpc(token, method string, params any) map[string]any {
	e.t.Helper()
	r := e.mustStatus(e.doTok(token, "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}), 200).JSON(e.t)
	if r["error"] != nil {
		e.t.Fatalf("%s: %v", method, r["error"])
	}
	return r["result"].(map[string]any)
}

func (e *env) callTool(token, name string, args map[string]any) (text string, isErr bool) {
	e.t.Helper()
	res := e.rpc(token, "tools/call", map[string]any{"name": name, "arguments": args})
	c := res["content"].([]any)
	return c[len(c)-1].(map[string]any)["text"].(string), res["isError"].(bool)
}

func (e *env) mcpToken(scopes ...string) string {
	e.t.Helper()
	var body any
	if len(scopes) > 0 {
		body = map[string]any{"scopes": scopes}
	}
	r := e.mustStatus(e.do("POST", "/v1/mcp/tokens", body), 201).JSON(e.t)
	return r["token"].(string)
}

// Spec mcp-server: off by default; the endpoint and the token route say so.
func TestMCPDisabled(t *testing.T) {
	e := newEnv(t)
	e.mustStatus(e.do("POST", "/mcp", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}), 404)
	e.mustStatus(e.do("POST", "/v1/mcp/tokens", nil), 409)
}

// Spec mcp-server: token mcp-<owner>-<date>, bearer only, MCP tokens stay off the REST API.
func TestMCPAuthAndTokens(t *testing.T) {
	e := newEnv(t, withEnv("PISTONE_MCP_ENABLED", "true"))
	r := e.mustStatus(e.do("POST", "/v1/mcp/tokens", nil), 201).JSON(t)
	if want := "mcp-bootstrap-" + e.clk.Now().UTC().Format("20060102"); r["name"] != want || len(r["scopes"].([]any)) != 3 || r["path"] != "/mcp" {
		t.Fatalf("token %v, want name %s and 3 scopes", r, want)
	}
	tok := r["token"].(string)
	e.mustStatus(e.do("POST", "/v1/mcp/tokens", map[string]any{"scopes": []string{"admin"}}), 422)

	init := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"}
	if res := e.doTok("", "POST", "/mcp", init); res.Status != 401 || res.Header.Get("WWW-Authenticate") == "" {
		t.Fatalf("no token: %d", res.Status)
	}
	e.mustStatus(e.doTok(e.token, "POST", "/mcp", init), 401) // an operator token has no mcp scope
	e.mustStatus(e.doTok(tok, "GET", "/v1/hosts", nil), 403)
	e.mustStatus(e.doTok(tok, "POST", "/v1/tokens", map[string]string{"name": "x"}), 403)
	e.mustStatus(e.doTok(tok, "GET", "/mcp", nil), 405)

	res := e.rpc(tok, "initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]string{"name": "t"}})
	if res["protocolVersion"] != "2025-06-18" || res["serverInfo"].(map[string]any)["name"] != "pi-stone" {
		t.Fatalf("initialize: %v", res)
	}
	if res := e.rpc(tok, "initialize", map[string]any{"protocolVersion": "1999-01-01"}); res["protocolVersion"] != mcpProtocol {
		t.Fatalf("unknown version not answered with ours: %v", res)
	}
	// a newer client probes with its own version first: 400 with a JSON-RPC error, so it falls back to initialize
	rq, _ := http.NewRequest("POST", e.op.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"p","method":"server/discover"}`))
	rq.Header.Set("Authorization", "Bearer "+tok)
	rq.Header.Set("MCP-Protocol-Version", "2026-07-28")
	if res, err := http.DefaultClient.Do(rq); err != nil || res.StatusCode != 400 {
		t.Fatalf("newer protocol: %v %v", res, err)
	} else {
		var b map[string]any
		_ = json.NewDecoder(res.Body).Decode(&b)
		res.Body.Close()
		if b["jsonrpc"] != "2.0" || b["error"].(map[string]any)["code"] != -32600.0 {
			t.Fatalf("newer protocol body %v", b)
		}
	}
	if n := e.doTok(tok, "POST", "/mcp", map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); n.Status != 202 {
		t.Fatalf("notification: %d", n.Status)
	}
	if r := e.req("POST", "/mcp", tok, "application/json", strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`)).JSON(t); r["error"] == nil {
		t.Fatal("batch accepted")
	}
	// the token list shows the scopes; revoking ends MCP access
	l := e.mustStatus(e.do("GET", "/v1/tokens", nil), 200).JSON(t)["items"].([]any)
	id := ""
	for _, it := range l {
		if m := it.(map[string]any); m["scopes"] != nil {
			id = m["id"].(string)
		}
	}
	e.mustStatus(e.do("DELETE", "/v1/tokens/"+id, nil), 204)
	e.mustStatus(e.doTok(tok, "POST", "/mcp", init), 401)
}

// Spec mcp-server: tools follow scopes, nothing on the deny list exists, calls are audited and limited.
func TestMCPToolsScopesAudit(t *testing.T) {
	e := newEnv(t, withEnv("PISTONE_MCP_ENABLED", "true"))
	read, full := e.mcpToken(scopeRead), e.mcpToken()

	names := func(tok string) []string {
		var out []string
		for _, x := range e.rpc(tok, "tools/list", nil)["tools"].([]any) {
			out = append(out, x.(map[string]any)["name"].(string))
		}
		return out
	}
	for _, n := range names(read) {
		if i := indexTool(n); i < 0 || mcpTools[i].scope != scopeRead {
			t.Fatalf("read token sees %s", n)
		}
	}
	all, admin := names(full), 0
	for _, x := range mcpTools {
		if x.scope == scopeAdmin {
			admin++
		}
	}
	if admin == 0 || len(all) != len(mcpTools)-admin {
		t.Fatalf("default token sees %d of %d tools; admin tools must need mcp:admin", len(all), len(mcpTools))
	}
	for _, n := range all {
		for _, bad := range []string{"approve", "promote", "token", "user", "revoke", "secret", "policy", "identity", "delete", "provider"} {
			if strings.Contains(n, bad) && !strings.HasPrefix(n, "ai_runs_approve") { // only pi's proposals, like the terminal
				t.Fatalf("denied tool exposed: %s", n)
			}
		}
	}

	// body tools say their field types, so a client sends hosts as a list
	for _, x := range e.rpc(full, "tools/list", nil)["tools"].([]any) {
		if x := x.(map[string]any); x["name"] == "jobs_plan" {
			sc := x["inputSchema"].(map[string]any)
			if h := sc["properties"].(map[string]any)["hosts"].(map[string]any); h["type"] != "array" || sc["additionalProperties"] != false {
				t.Fatalf("jobs_plan schema %v", sc)
			}
		}
	}
	// read token proposing: refused, nothing stored
	y := recipeYAML("mcp-r", "read", "")
	if txt, isErr := e.callTool(read, "recipes_put", map[string]any{"yaml": y}); !isErr || !strings.Contains(txt, scopePropose) {
		t.Fatalf("read token stored a recipe: %s", txt)
	}
	e.mustStatus(e.do("GET", "/v1/recipes/mcp-r", nil), 404)
	txt, isErr := e.callTool(full, "recipes_put", map[string]any{"yaml": y})
	var put map[string]any
	if json.Unmarshal([]byte(txt), &put); isErr || put["status"] != "draft" {
		t.Fatalf("draft: %v %s", isErr, txt)
	}
	if txt, isErr := e.callTool(full, "recipes_get", map[string]any{"name": "mcp-r"}); isErr || !strings.Contains(txt, "mcp-r") {
		t.Fatalf("get: %s", txt)
	}
	if _, isErr := e.callTool(full, "hosts_get", map[string]any{"id": "../tokens"}); !isErr {
		t.Fatal("path argument with a slash accepted")
	}
	if _, isErr := e.callTool(read, "pi_transcript_get", map[string]any{"id": "h", "fid": "f"}); !isErr {
		t.Fatal("read token reads transcripts")
	}
	if _, isErr := e.callTool(full, "recipes_put", map[string]any{"yaml": y, "yml": y}); !isErr {
		t.Fatal("extra recipes_put argument accepted")
	}
	if _, isErr := e.callTool(full, "hosts_list", map[string]any{"bogus": 1}); !isErr {
		t.Fatal("unknown argument accepted")
	}

	// an install link from MCP always waits for a person, whatever the client sends
	writeDist(t, e, "pi-stone-agent-linux-amd64")
	if txt, isErr := e.callTool(full, "install_links_create", map[string]any{"approval": "auto"}); isErr {
		t.Fatalf("install link: %s", txt)
	}
	for _, it := range e.mustStatus(e.do("GET", "/v1/enroll-tokens", nil), 200).JSON(t)["items"].([]any) {
		if a := it.(map[string]any)["approval"]; a != "manual" {
			t.Fatalf("install link approval %v", a)
		}
	}

	// every call is audited with actor mcp:<token id>, never the arguments
	au := string(e.mustStatus(e.do("GET", "/v1/audit?limit=200", nil), 200).Body)
	if !strings.Contains(au, `"mcp.call"`) || !strings.Contains(au, `"mcp:tok_`) || strings.Contains(au, "echo hello") {
		t.Fatalf("audit: %s", truncStr(au, 600))
	}

	// rate limit per token: the 61st call in a minute is refused
	lim := e.mcpToken(scopeRead)
	for i := 0; i < mcpCallsPerMin; i++ {
		if txt, isErr := e.callTool(lim, "audit_verify", nil); isErr {
			t.Fatalf("call %d: %s", i, txt)
		}
	}
	if txt, isErr := e.callTool(lim, "audit_verify", nil); !isErr || !strings.Contains(txt, "rate limit") {
		t.Fatalf("61st call: %s", txt)
	}
}

func indexTool(n string) int {
	for i, t := range mcpTools {
		if t.name == n {
			return i
		}
	}
	return -1
}
