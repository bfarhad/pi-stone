package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testToken = "tok-SECRET-123"

type seen struct {
	method, path, query, auth, ctype, body string
}

// fake serves one canned response and records the request.
func fake(t *testing.T, status int, resp string) (*httptest.Server, *seen) {
	t.Helper()
	s := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*s = seen{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, resp)
	}))
	t.Cleanup(srv.Close)
	return srv, s
}

func ctlRun(t *testing.T, srv *httptest.Server, stdin string, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	env := map[string]string{"PISTONE_SERVER": srv.URL, "PISTONE_TOKEN": testToken}
	code = run(args, strings.NewReader(stdin), &o, &e, func(k string) string { return env[k] })
	if strings.Contains(o.String()+e.String(), testToken) {
		t.Errorf("token leaked into output: %q %q", o.String(), e.String())
	}
	return code, o.String(), e.String()
}

func TestCommands(t *testing.T) {
	recipeFile := filepath.Join(t.TempDir(), "r.yaml")
	os.WriteFile(recipeFile, []byte("kind: Recipe\n"), 0o600)

	tests := []struct {
		name       string
		args       []string
		stdin      string
		status     int
		resp       string
		method     string
		path       string
		query      string // exact raw query
		ctype      string
		body       string // exact request body, "" = none
		wantOut    []string
		wantStatus int // unused
	}{
		{name: "host list", args: []string{"host", "list", "--limit", "5", "--label", "sandbox=true"}, status: 200,
			resp:   `{"items":[{"id":"h1","name":"vm1","labels":{"sandbox":"true"},"status":"online","last_seen":"2026-01-01T00:00:00Z"}],"next_cursor":"c2"}`,
			method: "GET", path: "/v1/hosts", query: "label=sandbox%3Dtrue&limit=5",
			wantOut: []string{"ID", "h1", "vm1", "online", "next_cursor: c2"}},
		{name: "host get", args: []string{"host", "get", "h1"}, status: 200, resp: `{"id":"h1","name":"vm1"}`,
			method: "GET", path: "/v1/hosts/h1", wantOut: []string{"vm1"}},
		{name: "host revoke", args: []string{"host", "revoke", "h1"}, status: 200, resp: `{"id":"h1","revoked":true}`,
			method: "POST", path: "/v1/hosts/h1/revoke", wantOut: []string{"true"}},
		{name: "host update", args: []string{"host", "update", "h1", "--name", "web-1", "--label", "a=b", "--notes", ""}, status: 200, resp: `{"id":"h1","name":"web-1"}`,
			method: "PATCH", path: "/v1/hosts/h1", ctype: "application/json", body: `{"labels":{"a":"b"},"name":"web-1","notes":""}`, wantOut: []string{"web-1"}},
		{name: "host approve", args: []string{"host", "approve", "h1"}, status: 200, resp: `{"id":"h1","status":"online"}`,
			method: "POST", path: "/v1/hosts/h1/approve", wantOut: []string{"online"}},
		{name: "install-link approval", args: []string{"install-link", "create", "--approval", "manual"}, status: 201,
			resp:   `{"id":"e1","url":"u","command":"curl x","expires":"x"}`,
			method: "POST", path: "/v1/install-links", ctype: "application/json", body: `{"approval":"manual"}`, wantOut: []string{"curl x"}},
		{name: "host delete", args: []string{"host", "delete", "h1"}, status: 204, method: "DELETE", path: "/v1/hosts/h1"},
		{name: "enroll-token list", args: []string{"enroll-token", "list"}, status: 200,
			resp:   `{"items":[{"id":"e1","status":"active","uses_left":1,"expires":"x","labels":{}}]}`,
			method: "GET", path: "/v1/enroll-tokens", wantOut: []string{"e1", "active"}},
		{name: "enroll-token delete", args: []string{"enroll-token", "delete", "e1"}, status: 204, method: "DELETE", path: "/v1/enroll-tokens/e1"},
		{name: "job plan", args: []string{"job", "create", "--plan", "--recipe", "r", "--host", "h1", "--phase", "apply"}, status: 200,
			resp:   `{"recipe":"r","hosts":[{"host_id":"h1","will_run":false,"reason":"host offline"}]}`,
			method: "POST", path: "/v1/jobs/plan", ctype: "application/json", body: `{"recipe":"r","hosts":["h1"],"phase":"apply","dry_run":false}`, wantOut: []string{"host offline"}},
		{name: "enroll-token create", args: []string{"enroll-token", "create", "--ttl", "30m", "--uses", "2", "--label", "a=b"}, status: 201,
			resp:   `{"id":"e1","token":"enroll-value","expires":"x"}`,
			method: "POST", path: "/v1/enroll-tokens", ctype: "application/json",
			body: `{"ttl_seconds":1800,"uses":2,"labels":{"a":"b"}}`, wantOut: []string{"enroll-value"}},
		{name: "install-link create", args: []string{"install-link", "create", "--ttl", "30m", "--label", "role=vps"}, status: 201,
			resp:   `{"id":"e1","url":"https://s:8443/install/ist_x","command":"curl -fsSL install","expires":"x"}`,
			method: "POST", path: "/v1/install-links", ctype: "application/json",
			body: `{"ttl_seconds":1800,"labels":{"role":"vps"}}`, wantOut: []string{"curl -fsSL install"}},
		{name: "install-link create with pi", args: []string{"install-link", "create", "--with-pi"}, status: 201,
			resp:   `{"id":"e1","url":"https://s:8443/install/ist_x","command":"curl install | sudo PISTONE_WITH_PI=1 sh","expires":"x"}`,
			method: "POST", path: "/v1/install-links", ctype: "application/json",
			body: `{"with_pi":true}`, wantOut: []string{"PISTONE_WITH_PI=1"}},
		{name: "enroll-info", args: []string{"enroll-info"}, status: 200,
			resp:   `{"ca_sha256":"abc","ca_pem":"-----BEGIN CERTIFICATE-----\nX\n","agent_url":"https://pi-stone:8443"}`,
			method: "GET", path: "/v1/enroll-info", wantOut: []string{"abc", "https://pi-stone:8443", "BEGIN CERTIFICATE"}},
		{name: "recipe apply file", args: []string{"recipe", "apply", "-f", recipeFile}, status: 201,
			resp:   `{"name":"hello","version":1,"status":"draft"}`,
			method: "PUT", path: "/v1/recipes", ctype: "application/yaml", body: "kind: Recipe\n", wantOut: []string{"hello", "draft"}},
		{name: "recipe apply stdin", args: []string{"recipe", "apply", "-f", "-"}, stdin: "kind: X\n", status: 200,
			resp:   `{"name":"hello","version":1,"status":"draft"}`,
			method: "PUT", path: "/v1/recipes", ctype: "application/yaml", body: "kind: X\n", wantOut: []string{"hello"}},
		{name: "recipe list", args: []string{"recipe", "list"}, status: 200,
			resp:   `{"items":[{"name":"hello","latest_version":2,"status":"draft"}]}`,
			method: "GET", path: "/v1/recipes", wantOut: []string{"LATEST_VERSION", "hello", "2"}},
		{name: "recipe get", args: []string{"recipe", "get", "hello", "--version", "2"}, status: 200,
			resp:   `{"name":"hello","version":2,"status":"draft","yaml":"kind: Recipe\n"}`,
			method: "GET", path: "/v1/recipes/hello", query: "version=2", wantOut: []string{"hello", "yaml:", "kind: Recipe"}},
		{name: "recipe export", args: []string{"recipe", "export", "hello", "--version", "2"}, status: 200,
			resp:   `{"name":"hello","version":2,"status":"draft","yaml":"kind: Recipe\nmetadata: {name: hello}\n"}`,
			method: "GET", path: "/v1/recipes/hello", query: "version=2", wantOut: []string{"kind: Recipe\nmetadata: {name: hello}\n"}},
		{name: "recipe promote", args: []string{"recipe", "promote", "hello", "--version", "2", "--to", "candidate"}, status: 200,
			resp:   `{"name":"hello","version":2,"status":"candidate"}`,
			method: "POST", path: "/v1/recipes/hello/versions/2/promote", ctype: "application/json", body: `{"to":"candidate"}`, wantOut: []string{"candidate"}},
		{name: "job create", args: []string{"job", "create", "--recipe", "hello", "--host", "h1", "--host", "h2", "--phase", "apply",
			"--param", "NAME=world", "--param", "X=a=b", "--dry-run", "--ttl", "10m", "--version", "3"}, status: 201,
			resp:   `{"jobs":[{"id":"j1","host_id":"h1","state":"queued"},{"id":"j2","host_id":"h2","state":"queued"}]}`,
			method: "POST", path: "/v1/jobs", ctype: "application/json",
			body:    `{"recipe":"hello","version":3,"hosts":["h1","h2"],"phase":"apply","params":{"NAME":"world","X":"a=b"},"dry_run":true,"ttl_seconds":600}`,
			wantOut: []string{"j1", "j2", "queued"}},
		{name: "job create defaults to check", args: []string{"job", "create", "--recipe", "hello", "--host", "h1"}, status: 201,
			resp:   `{"jobs":[{"id":"j1","host_id":"h1","state":"queued"}]}`,
			method: "POST", path: "/v1/jobs", ctype: "application/json", body: `{"recipe":"hello","hosts":["h1"],"phase":"check","dry_run":false}`, wantOut: []string{"j1"}},
		{name: "job create --yes sends the acknowledgement", args: []string{"job", "create", "--recipe", "touch", "--host", "h1", "--phase", "apply", "--yes"}, status: 201,
			resp:   `{"jobs":[{"id":"j1","host_id":"h1","state":"queued"}]}`,
			method: "POST", path: "/v1/jobs", ctype: "application/json",
			body:    `{"recipe":"touch","hosts":["h1"],"phase":"apply","dry_run":false,"ack_risk":true,"ack_via":"cli"}`,
			wantOut: []string{"j1"}},
		{name: "job get", args: []string{"job", "get", "j1"}, status: 200, resp: `{"id":"j1","state":"succeeded","result":{"status":"succeeded"}}`,
			method: "GET", path: "/v1/jobs/j1", wantOut: []string{"succeeded"}},
		{name: "job list", args: []string{"job", "list", "--host", "h1", "--state", "queued", "--limit", "2", "--cursor", "c"}, status: 200,
			resp:   `{"items":[{"id":"j1","host_id":"h1","recipe":{"name":"hello","version":1},"phase":"check","state":"queued","created":"t"}]}`,
			method: "GET", path: "/v1/jobs", query: "cursor=c&host=h1&limit=2&state=queued", wantOut: []string{"RECIPE", "hello", "queued"}},
		{name: "job create --at --every", args: []string{"job", "create", "--recipe", "hello", "--host", "h1", "--at", "2030-01-02T03:04:05Z", "--every", "24h", "--name", "nightly"}, status: 201,
			resp:   `{"id":"sch_1","name":"nightly","recipe":"hello","next":"2030-01-02T03:04:05Z","every_minutes":1440,"enabled":true}`,
			method: "POST", path: "/v1/schedules", ctype: "application/json", body: `{"recipe":"hello","hosts":["h1"],"phase":"check","dry_run":false,"name":"nightly","at":"2030-01-02T03:04:05Z","every_minutes":1440}`, wantOut: []string{"sch_1", "nightly"}},
		{name: "schedule list", args: []string{"schedule", "list"}, status: 200, resp: `{"items":[{"id":"sch_1","name":"nightly","recipe":"hello","phase":"check","next":"t","every_minutes":1440,"enabled":true,"runs":0}]}`,
			method: "GET", path: "/v1/schedules", wantOut: []string{"sch_1"}},
		{name: "schedule pause", args: []string{"schedule", "pause", "sch_1"}, status: 200, resp: `{"id":"sch_1","enabled":false}`,
			method: "PATCH", path: "/v1/schedules/sch_1", ctype: "application/json", body: `{"enabled":false}`, wantOut: []string{"sch_1"}},
		{name: "schedule delete", args: []string{"schedule", "delete", "sch_1"}, status: 200, resp: `{"deleted":"sch_1"}`,
			method: "DELETE", path: "/v1/schedules/sch_1", wantOut: []string{"sch_1"}},
		{name: "job cancel", args: []string{"job", "cancel", "j1"}, status: 200, resp: `{"id":"j1","state":"cancelled"}`,
			method: "POST", path: "/v1/jobs/j1/cancel", wantOut: []string{"cancelled"}},
		{name: "ai run", args: []string{"ai", "run", "--host", "h1", "--prompt", "check disk", "--model", "m/x"}, status: 201, resp: `{"id":"run_1","host_id":"h1","model":"m/x","state":"queued"}`,
			method: "POST", path: "/v1/ai-runs", ctype: "application/json", body: `{"host_id":"h1","model":"m/x","prompt":"check disk"}`, wantOut: []string{"run_1", "queued"}},
		{name: "ai run --recipe", args: []string{"ai", "run", "--host", "h1", "--prompt", "check disk", "--model", "m/x", "--recipe"}, status: 201, resp: `{"id":"run_1","state":"queued"}`,
			method: "POST", path: "/v1/ai-runs", ctype: "application/json", body: `{"host_id":"h1","model":"m/x","prompt":"check disk","recipe_draft":true}`, wantOut: []string{"run_1"}},
		{name: "ai run prompt from stdin", args: []string{"ai", "run", "--host", "h1", "--prompt-file", "-"}, stdin: "why slow?\n", status: 201, resp: `{"id":"run_1","state":"queued"}`,
			method: "POST", path: "/v1/ai-runs", ctype: "application/json", body: `{"host_id":"h1","model":"","prompt":"why slow?\n"}`, wantOut: []string{"run_1"}},
		{name: "ai list", args: []string{"ai", "list", "--host", "h1", "--state", "running", "--limit", "5"}, status: 200, resp: `{"items":[{"id":"run_1","host_id":"h1","model":"m","state":"running","events":3,"created":"t"}]}`,
			method: "GET", path: "/v1/ai-runs", query: "host=h1&limit=5&state=running", wantOut: []string{"EVENTS", "run_1"}},
		{name: "ai get", args: []string{"ai", "get", "run_1"}, status: 200, resp: `{"id":"run_1","state":"succeeded"}`, method: "GET", path: "/v1/ai-runs/run_1", wantOut: []string{"succeeded"}},
		{name: "ai events", args: []string{"ai", "events", "run_1", "--after", "2"}, status: 200, resp: `{"items":[{"seq":3,"time":"t","record":{"type":"agent_end"}}]}`,
			method: "GET", path: "/v1/ai-runs/run_1/events", query: "after=2", wantOut: []string{"SEQ", "agent_end"}},
		{name: "ai approve --yes", args: []string{"ai", "approve", "run_1", "prop_1", "--yes"}, status: 200, resp: `{"id":"run_1","state":"running"}`,
			method: "POST", path: "/v1/ai-runs/run_1/proposals/prop_1/approve", ctype: "application/json", body: `{"ack_risk":true,"ack_via":"cli"}`, wantOut: []string{"running"}},
		{name: "ai draft save", args: []string{"ai", "draft", "save", "run_1", "draft_1"}, status: 200, resp: `{"recipe":"disk-check","version":1,"status":"draft","draft":{"id":"draft_1"}}`,
			method: "POST", path: "/v1/ai-runs/run_1/drafts/draft_1/save", wantOut: []string{"disk-check", "draft"}},
		{name: "ai draft discard", args: []string{"ai", "draft", "discard", "run_1", "draft_1"}, status: 200, resp: `{"id":"draft_1","name":"disk-check","state":"discarded"}`,
			method: "POST", path: "/v1/ai-runs/run_1/drafts/draft_1/discard", wantOut: []string{"discarded"}},
		{name: "ai reject", args: []string{"ai", "reject", "run_1", "prop_1"}, status: 200, resp: `{"id":"run_1","state":"running"}`,
			method: "POST", path: "/v1/ai-runs/run_1/proposals/prop_1/reject", wantOut: []string{"running"}},
		{name: "llm show", args: []string{"llm", "show"}, status: 200, resp: `{"configured":true,"source":"settings","preset":"openrouter","base_url":"https://openrouter.ai/api/v1","models":["a/b"],"key_last4":"4321"}`,
			method: "GET", path: "/v1/llm/provider", wantOut: []string{"4321", "settings"}},
		{name: "llm test", args: []string{"llm", "test"}, status: 200, resp: `{"ok":true,"status":200,"message":"the provider accepted the key"}`, method: "POST", path: "/v1/llm/provider/test", wantOut: []string{"accepted"}},
		{name: "llm remove", args: []string{"llm", "remove"}, status: 200, resp: `{"configured":false,"source":"none"}`, method: "DELETE", path: "/v1/llm/provider", wantOut: []string{"none"}},
		{name: "ai cancel", args: []string{"ai", "cancel", "run_1"}, status: 200, resp: `{"id":"run_1","state":"cancelled"}`, method: "POST", path: "/v1/ai-runs/run_1/cancel", wantOut: []string{"cancelled"}},
		{name: "audit verify", args: []string{"audit", "verify"}, status: 200, resp: `{"ok":true,"entries":7,"first_bad_seq":0}`,
			method: "GET", path: "/v1/audit/verify", wantOut: []string{"entries", "7"}},
		{name: "token rename", args: []string{"token", "rename", "t1", "deploy"}, status: 200, resp: `{"id":"t1","name":"deploy"}`,
			method: "PATCH", path: "/v1/tokens/t1", ctype: "application/json", body: `{"name":"deploy"}`, wantOut: []string{"deploy"}},
		{name: "user list", args: []string{"user", "list"}, status: 200, resp: `{"items":[{"id":"u1","name":"admin","created":"x"}]}`,
			method: "GET", path: "/v1/users", wantOut: []string{"u1", "admin"}},
		{name: "user rename", args: []string{"user", "rename", "u1", "bob"}, status: 200, resp: `{"id":"u1","name":"bob"}`,
			method: "PATCH", path: "/v1/users/u1", ctype: "application/json", body: `{"name":"bob"}`, wantOut: []string{"bob"}},
		{name: "user delete", args: []string{"user", "delete", "u1"}, status: 200, resp: `{"status":"ok"}`, method: "DELETE", path: "/v1/users/u1", wantOut: []string{"ok"}},
		{name: "token create", args: []string{"token", "create", "--name", "ci"}, status: 201, resp: `{"id":"t1","name":"ci","token":"new-value"}`,
			method: "POST", path: "/v1/tokens", ctype: "application/json", body: `{"name":"ci"}`, wantOut: []string{"new-value"}},
		{name: "token list", args: []string{"token", "list"}, status: 200, resp: `{"items":[{"id":"t1","name":"ci","created":"t"}]}`,
			method: "GET", path: "/v1/tokens", wantOut: []string{"CREATED", "ci"}},
		{name: "token revoke", args: []string{"token", "revoke", "t1"}, status: 204, resp: ``,
			method: "DELETE", path: "/v1/tokens/t1", wantOut: []string{"ok"}},
		{name: "flags after command", args: []string{"host", "get", "h1", "-o", "json"}, status: 200, resp: `{"id":"h1"}`,
			method: "GET", path: "/v1/hosts/h1", wantOut: []string{`"id": "h1"`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, s := fake(t, tc.status, tc.resp)
			code, out, errOut := ctlRun(t, srv, tc.stdin, tc.args...)
			if code != 0 {
				t.Fatalf("exit %d, stderr %q", code, errOut)
			}
			if s.method != tc.method || s.path != tc.path || s.query != tc.query || s.ctype != tc.ctype || s.body != tc.body {
				t.Errorf("request = %+v\nwant %s %s ?%s %s %q", *s, tc.method, tc.path, tc.query, tc.ctype, tc.body)
			}
			if s.auth != "Bearer "+testToken {
				t.Errorf("Authorization = %q", s.auth)
			}
			for _, w := range tc.wantOut {
				if !strings.Contains(out, w) {
					t.Errorf("stdout lacks %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestErrors(t *testing.T) {
	cmds := [][]string{
		{"host", "list"}, {"host", "get", "h1"}, {"host", "revoke", "h1"}, {"host", "update", "h1", "--name", "x"}, {"host", "delete", "h1"}, {"enroll-token", "list"}, {"enroll-token", "delete", "e1"},
		{"enroll-token", "create"}, {"install-link", "create"}, {"enroll-info"},
		{"recipe", "list"}, {"recipe", "get", "r"}, {"recipe", "promote", "r", "--version", "1", "--to", "verified"},
		{"job", "create", "--recipe", "r", "--host", "h"}, {"job", "get", "j"}, {"job", "list"}, {"job", "cancel", "j"},
		{"audit", "verify"}, {"token", "create", "--name", "n"}, {"token", "list"}, {"token", "revoke", "t"},
	}
	cases := []struct {
		status int
		resp   string
		want   []string
	}{
		{401, `{"error":{"code":"unauthorized","message":"invalid token"}}`, []string{"401", "invalid token", "--token-file"}},
		{409, `{"error":{"code":"conflict","message":"recipe not verified"}}`, []string{"409", "conflict", "recipe not verified"}},
		{422, `{"error":{"code":"invalid_param","message":"param N must be int"}}`, []string{"422", "param N must be int"}},
		{500, "boom\nstack", []string{"500", "boom"}},
	}
	for _, cc := range cases {
		for _, args := range cmds {
			t.Run(strings.Join(args, "_")+"_"+http.StatusText(cc.status), func(t *testing.T) {
				srv, _ := fake(t, cc.status, cc.resp)
				code, out, errOut := ctlRun(t, srv, "", args...)
				if code != 1 {
					t.Fatalf("exit = %d, want 1", code)
				}
				if out != "" {
					t.Errorf("stdout not empty on error: %q", out)
				}
				for _, w := range cc.want {
					if !strings.Contains(errOut, w) {
						t.Errorf("stderr lacks %q: %q", w, errOut)
					}
				}
			})
		}
	}
}

func TestAuditVerifyBroken(t *testing.T) {
	srv, _ := fake(t, 200, `{"ok":false,"entries":9,"first_bad_seq":4}`)
	code, out, errOut := ctlRun(t, srv, "", "audit", "verify", "-o", "json")
	if code != 1 || !strings.Contains(errOut, "first bad seq 4") || !strings.Contains(out, `"ok": false`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestOutputFormats(t *testing.T) {
	srv, _ := fake(t, 200, `{"items":[{"id":"h1","name":"vm1","status":"online","labels":{"a":"b"}}]}`)
	_, out, _ := ctlRun(t, srv, "", "host", "list", "-o", "yaml")
	if !strings.Contains(out, "items:") || !strings.Contains(out, "id: h1") {
		t.Errorf("yaml: %q", out)
	}
	_, out, _ = ctlRun(t, srv, "", "-o", "json", "host", "list")
	if !strings.Contains(out, "\n  \"items\": [") {
		t.Errorf("json: %q", out)
	}
	code, _, errOut := ctlRun(t, srv, "", "host", "list", "-o", "xml")
	if code != 2 || !strings.Contains(errOut, "-o must be") {
		t.Errorf("bad -o: code=%d %q", code, errOut)
	}
}

func TestUsageErrors(t *testing.T) {
	srv, s := fake(t, 200, `{}`)
	for _, args := range [][]string{
		{}, {"host"}, {"bogus", "x"}, {"host", "get"}, {"host", "get", "a", "b"},
		{"job", "create", "--recipe", "r"}, {"job", "create", "--host", "h"},
		{"job", "create", "--recipe", "r", "--host", "h", "--param", "novalue"},
		{"recipe", "apply"}, {"recipe", "promote", "r"}, {"token", "create"},
		{"host", "list", "--nope"},
	} {
		code, _, _ := ctlRun(t, srv, "", args...)
		if code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if s.method != "" {
		t.Errorf("usage error still called the API: %+v", *s)
	}
}

func TestTokenFileAndMissingToken(t *testing.T) {
	srv, s := fake(t, 200, `{"items":[]}`)
	dir := t.TempDir()
	tf := filepath.Join(dir, "tok")
	os.WriteFile(tf, []byte("from-file\n"), 0o600)
	var o, e bytes.Buffer
	env := map[string]string{"PISTONE_SERVER": srv.URL}
	get := func(k string) string { return env[k] }
	if code := run([]string{"--token-file", tf, "token", "list"}, nil, &o, &e, get); code != 0 || s.auth != "Bearer from-file" {
		t.Fatalf("token file: code=%d auth=%q err=%q", code, s.auth, e.String())
	}
	env["PISTONE_TOKEN_FILE"] = tf
	if code := run([]string{"token", "list"}, nil, &o, &e, get); code != 0 {
		t.Fatalf("env token file: %d", code)
	}
	delete(env, "PISTONE_TOKEN_FILE")
	e.Reset()
	if code := run([]string{"token", "list"}, nil, &o, &e, get); code != 2 || !strings.Contains(e.String(), "no token") {
		t.Fatalf("missing token: code=%d %q", code, e.String())
	}
}

func TestVersion(t *testing.T) {
	var o bytes.Buffer
	if code := run([]string{"--version"}, nil, &o, io.Discard, func(string) string { return "" }); code != 0 || !strings.HasPrefix(o.String(), "pi-stonectl ") {
		t.Fatalf("code=%d out=%q", code, o.String())
	}
}

func TestCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"items":[]}`) }))
	defer srv.Close()
	var o, e bytes.Buffer
	env := func(k string) string {
		return map[string]string{"PISTONE_SERVER": srv.URL, "PISTONE_TOKEN": testToken}[k]
	}
	if code := run([]string{"token", "list"}, nil, &o, &e, env); code != 1 {
		t.Fatalf("untrusted CA should fail, got %d", code)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pemOf(srv)
	os.WriteFile(ca, pemBytes, 0o600)
	if code := run([]string{"--ca-file", ca, "token", "list"}, nil, &o, &e, env); code != 0 {
		t.Fatalf("with --ca-file: %d %q", code, e.String())
	}
	if code := run([]string{"--ca-file", "/nonexistent", "token", "list"}, nil, &o, &e, env); code != 1 {
		t.Fatalf("missing ca file: %d", code)
	}
}

// run-safety: without --yes a script (no terminal) gets the server's refusal and a hint, and nothing runs.
func TestJobCreateNeedsAck(t *testing.T) {
	srv, s := fake(t, 409, `{"error":{"code":"ack_required","message":"no sandbox in the free edition"}}`)
	code, out, errOut := ctlRun(t, srv, "yes\n", "job", "create", "--recipe", "touch", "--host", "h1", "--phase", "apply")
	if code != 1 || out != "" {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
	for _, w := range []string{"ack_required", "--yes"} {
		if !strings.Contains(errOut, w) {
			t.Errorf("stderr lacks %q: %q", w, errOut)
		}
	}
	if strings.Contains(s.body, "ack_risk") {
		t.Errorf("acknowledged without --yes or a terminal: %s", s.body)
	}
}

// Passwords come from a file or stdin, never from the command line.
func TestUserPasswordFromFile(t *testing.T) {
	srv, s := fake(t, 200, `{"status":"ok"}`)
	if code, _, _ := ctlRun(t, srv, "new-long-password-1\n", "user", "password", "u1", "--password-file", "-"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if s.method != "POST" || s.path != "/v1/users/u1/password" || s.body != `{"password":"new-long-password-1"}` {
		t.Fatalf("request %+v", *s)
	}
	f := filepath.Join(t.TempDir(), "pw")
	os.WriteFile(f, []byte("from-a-file-pass-2\r\n"), 0o600)
	if code, _, _ := ctlRun(t, srv, "", "user", "create", "bob", "--password-file", f); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if s.path != "/v1/users" || s.body != `{"name":"bob","password":"from-a-file-pass-2"}` {
		t.Fatalf("request %+v", *s)
	}
	if code, _, errOut := ctlRun(t, srv, "", "user", "create", "bob"); code != 2 || !strings.Contains(errOut, "--password-file") {
		t.Fatalf("missing file: %d %q", code, errOut)
	}
	if code, _, _ := ctlRun(t, srv, "", "user", "create", "bob", "--password", "x"); code != 2 {
		t.Fatalf("a password flag on the command line was accepted: %d", code)
	}
}

func TestAIApproveNeedsAck(t *testing.T) {
	srv, s := fake(t, 409, `{"error":{"code":"ack_required","message":"no sandbox in the free edition"}}`)
	code, _, errOut := ctlRun(t, srv, "yes\n", "ai", "approve", "run_1", "prop_1")
	if code != 1 || !strings.Contains(errOut, "--yes") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if strings.Contains(s.body, "ack_risk") {
		t.Errorf("acknowledged without --yes or a terminal: %s", s.body)
	}
}

// llm set reads the key from a file or stdin, never from a flag, and does not print it
func TestLLMSetKeyFromStdin(t *testing.T) {
	srv, s := fake(t, 200, `{"configured":true,"source":"settings","preset":"custom","base_url":"http://127.0.0.1:1/v1","models":["a/b"],"key_last4":"4321"}`)
	code, out, errOut := ctlRun(t, srv, "sk-or-the-secret-4321\n", "llm", "set", "--preset", "custom", "--base-url", "http://127.0.0.1:1/v1", "--models", "a/b, c/d", "--key-file", "-")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, w := range []string{`"api_key":"sk-or-the-secret-4321"`, `"models":["a/b","c/d"]`, `"preset":"custom"`} {
		if !strings.Contains(s.body, w) {
			t.Errorf("request lacks %s: %s", w, s.body)
		}
	}
	if strings.Contains(out+errOut, "secret") {
		t.Errorf("the key was printed: %q %q", out, errOut)
	}
	if code, _, e := ctlRun(t, srv, "", "llm", "set", "--key-file", "-"); code != 2 || !strings.Contains(e, "--models") {
		t.Errorf("missing models: %d %q", code, e)
	}
}

// recipe export --all follows the list cursor and writes every recipe's YAML in one file, split by --- lines.
func TestRecipeExportAll(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/recipes" && r.URL.Query().Get("cursor") == "":
			io.WriteString(w, `{"items":[{"name":"a"}],"next_cursor":"a"}`)
		case r.URL.Path == "/v1/recipes":
			io.WriteString(w, `{"items":[{"name":"b"}]}`)
		default:
			n := strings.TrimPrefix(r.URL.Path, "/v1/recipes/")
			io.WriteString(w, `{"yaml":"kind: Recipe\nmetadata: {name: `+n+`}\n\n"}`)
		}
	}))
	t.Cleanup(srv.Close)
	code, out, errOut := ctlRun(t, srv, "", "recipe", "export", "--all")
	if want := "kind: Recipe\nmetadata: {name: a}\n---\nkind: Recipe\nmetadata: {name: b}\n"; code != 0 || out != want {
		t.Fatalf("code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, _ := ctlRun(t, srv, "", "recipe", "export", "--all", "--version", "2"); code == 0 {
		t.Fatal("--all with --version accepted")
	}
	if code, _, _ := ctlRun(t, srv, "", "recipe", "export", "--all=false"); code == 0 {
		t.Fatal("--all=false without a name accepted")
	}
}
