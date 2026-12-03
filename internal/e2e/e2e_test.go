// Package e2e runs the real server and the real agent in one process: enrollment with a
// CA pin, signed jobs over mutual TLS, the bash executor, the gate, redaction, revoke and audit.
// It uses the memory store and loopback listeners only. It needs bash on the machine.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/agent"
	"github.com/bfarhad/pi-stone/internal/config"
	"github.com/bfarhad/pi-stone/internal/server"
	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/kvstore"
	"github.com/bfarhad/pi-stone/internal/store/memstore"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type rig struct {
	t     *testing.T
	srv   *server.Server
	op    *httptest.Server
	ag    *httptest.Server
	token string
	logs  *syncBuf
}

func newRig(t *testing.T) *rig {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not found")
	}
	cfg, err := config.Load("", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Spec.DataDir = t.TempDir()
	logs := &syncBuf{}
	var st store.Store = memstore.New()
	if os.Getenv("PISTONE_E2E_STORE") == "kv" { // run the same flow on the embedded engine
		kv, err := kvstore.Open(filepath.Join(t.TempDir(), "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { kv.Close() })
		st = kv
	}
	srv, err := server.New(cfg, st, server.Options{
		Logger:        slog.New(slog.NewJSONHandler(logs, nil)),
		PollTimeout:   300 * time.Millisecond,
		SweepInterval: time.Hour,
		ThrottleMax:   10000,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, srv: srv, logs: logs}
	r.op = httptest.NewServer(srv.OperatorHandler())
	r.ag = httptest.NewUnstartedServer(srv.AgentHandler())
	r.ag.TLS = srv.AgentTLSConfig()
	r.ag.StartTLS()
	t.Cleanup(func() { r.ag.Close(); r.op.Close(); srv.Close() })
	b, err := os.ReadFile(srv.BootstrapTokenPath())
	if err != nil {
		t.Fatal(err)
	}
	r.token = strings.TrimSpace(string(b))
	return r
}

// call sends a JSON (or raw YAML when body is a string) request and returns status and decoded JSON.
func (r *rig) call(method, path string, body any) (int, map[string]any) {
	r.t.Helper()
	var rd io.Reader
	ct := ""
	switch b := body.(type) {
	case nil:
	case string:
		rd, ct = strings.NewReader(b), "application/yaml"
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			r.t.Fatal(err)
		}
		rd, ct = bytes.NewReader(raw), "application/json"
	}
	req, err := http.NewRequest(method, r.op.URL+path, rd)
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (r *rig) enrollToken() string {
	r.t.Helper()
	st, m := r.call("POST", "/v1/enroll-tokens", map[string]any{"ttl_seconds": 600, "uses": 1})
	if st != 201 {
		r.t.Fatalf("enroll-token: %d %v", st, m)
	}
	return m["token"].(string)
}

func (r *rig) enroll(token, stateDir string) (string, error) {
	return agent.Enroll(context.Background(), agent.EnrollOptions{
		Server:   r.ag.URL,
		Token:    token,
		CAPin:    "sha256:" + r.srv.CAFingerprint(),
		StateDir: stateDir,
		Log:      slog.New(slog.NewJSONHandler(r.logs, nil)),
	})
}

func (r *rig) runAgent(stateDir string) (stop func() error) {
	r.t.Helper()
	cfg, err := agent.ParseConfig([]byte(fmt.Sprintf(
		"apiVersion: pi-stone/v1\nkind: AgentConfig\nspec:\n  server: %s\n  state_dir: %s\n  heartbeat_seconds: 1\n  policy: {max_cell_seconds: 20}\n",
		r.ag.URL, stateDir)), func(string) string { return "" })
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agent.Run(ctx, cfg, slog.New(slog.NewJSONHandler(r.logs, nil))) }()
	return func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(8 * time.Second):
			return fmt.Errorf("agent did not stop within 8s")
		}
	}
}

func (r *rig) waitHostOnline(id string) map[string]any {
	r.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if st, m := r.call("GET", "/v1/hosts/"+id, nil); st == 200 && m["status"] == "online" {
			return m
		}
		time.Sleep(100 * time.Millisecond)
	}
	r.t.Fatalf("host %s never became online", id)
	return nil
}

func (r *rig) createJob(recipe, phase string, host string, params map[string]any, dry bool) (int, map[string]any) {
	return r.call("POST", "/v1/jobs", map[string]any{
		"recipe": recipe, "hosts": []string{host}, "phase": phase, "params": params, "dry_run": dry, "ttl_seconds": 120,
	})
}

func jobID(r *rig, m map[string]any) string {
	r.t.Helper()
	jobs, _ := m["jobs"].([]any)
	if len(jobs) != 1 {
		r.t.Fatalf("expected 1 job, got %v", m)
	}
	return jobs[0].(map[string]any)["id"].(string)
}

func (r *rig) waitJob(id string) map[string]any {
	r.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		st, m := r.call("GET", "/v1/jobs/"+id, nil)
		if st == 200 {
			switch m["state"] {
			case "succeeded", "failed", "rejected", "expired", "cancelled":
				return m
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	r.t.Fatalf("job %s did not finish", id)
	return nil
}

func jobOutput(m map[string]any) string {
	var sb strings.Builder
	res, _ := m["result"].(map[string]any)
	cells, _ := res["cells"].([]any)
	for _, c := range cells {
		sb.WriteString(fmt.Sprint(c.(map[string]any)["output"]))
	}
	if msg, ok := res["message"]; ok {
		sb.WriteString(fmt.Sprint(msg))
	}
	return sb.String()
}

// recipe builds a YAML recipe whose bash cell runs on this machine (linux and darwin).
func recipe(name, risk, params, body string) string {
	if params == "" {
		params = "{}"
	}
	return fmt.Sprintf(`apiVersion: pi-stone/v1
kind: Recipe
metadata: { name: %s }
spec:
  kind: test.e2e
  risk: %s
  idempotent: true
  params: %s
  cells:
    - id: prompt
      type: markdown
      source: |
        End to end test recipe. Do not use anywhere else.
    - id: run
      type: code
      runtime: bash
      os: [linux, darwin]
      phase: apply
      source: |
%s
`, name, risk, params, indent(body, "        "))
}

func indent(s, p string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = p + l
	}
	return strings.Join(lines, "\n")
}

func TestEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash recipes: not run on Windows")
	}
	r := newRig(t)
	state := t.TempDir()

	// Enrollment: token is single use, the CA is pinned.
	tok := r.enrollToken()
	hostID, err := r.enroll(tok, state)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, err := r.enroll(tok, t.TempDir()); err == nil {
		t.Fatal("a used enrollment token must be rejected")
	}
	if _, err := agent.Enroll(context.Background(), agent.EnrollOptions{Server: r.ag.URL, Token: r.enrollToken(), CAPin: "sha256:" + strings.Repeat("0", 64), StateDir: t.TempDir()}); err == nil {
		t.Fatal("a wrong CA pin must be rejected")
	}

	stop := r.runAgent(state)
	host := r.waitHostOnline(hostID)
	if facts, _ := host["facts"].(map[string]any); facts["hostname"] == nil || facts["os_family"] == nil {
		t.Fatalf("facts not stored: %v", host)
	}

	// Recipes: hello (read), a draft is fine for a check job.
	hello := recipe("hello", "read", "{ NAME: { type: string, default: world } }",
		`: "${PARAMETER_DRY_RUN:=False}"
echo "hello ${PARAMETER_NAME}"
echo "dry_run=${PARAMETER_DRY_RUN}"`)
	if st, m := r.call("PUT", "/v1/recipes", hello); st != 201 && st != 200 {
		t.Fatalf("recipe: %d %v", st, m)
	}
	st, m := r.createJob("hello", "check", hostID, map[string]any{"NAME": "e2e"}, false)
	if st != 201 {
		t.Fatalf("check job on a draft: %d %v", st, m)
	}
	j := r.waitJob(jobID(r, m))
	if j["state"] != "succeeded" || !strings.Contains(jobOutput(j), "hello e2e") {
		t.Fatalf("check job: %v", j)
	}

	// Gate: apply of a draft recipe on a normal host is refused.
	if st, m := r.createJob("hello", "apply", hostID, nil, false); st != 409 {
		t.Fatalf("apply of a draft must be 409, got %d %v", st, m)
	}
	// A sandbox host may apply a draft. Dry run reaches the cell as PARAMETER_DRY_RUN=True.
	if st, m := r.call("PATCH", "/v1/hosts/"+hostID, map[string]any{"labels": map[string]string{"sandbox": "true"}}); st != 200 {
		t.Fatalf("label: %d %v", st, m)
	}
	st, m = r.createJob("hello", "apply", hostID, nil, true)
	if st != 201 {
		t.Fatalf("sandbox dry run: %d %v", st, m)
	}
	if j := r.waitJob(jobID(r, m)); j["state"] != "succeeded" || !strings.Contains(jobOutput(j), "dry_run=True") {
		t.Fatalf("dry run job: %v", j)
	}
	// Normal host again, promote draft > candidate > verified, then apply runs for real.
	r.call("PATCH", "/v1/hosts/"+hostID, map[string]any{"labels": map[string]string{}})
	if st, _ := r.call("POST", "/v1/recipes/hello/versions/1/promote", map[string]any{"to": "verified"}); st != 409 {
		t.Fatalf("promote must not skip candidate, got %d", st)
	}
	for _, to := range []string{"candidate", "verified"} {
		if st, m := r.call("POST", "/v1/recipes/hello/versions/1/promote", map[string]any{"to": to}); st != 200 {
			t.Fatalf("promote %s: %d %v", to, st, m)
		}
	}
	st, m = r.createJob("hello", "apply", hostID, nil, false)
	if st != 201 {
		t.Fatalf("apply of a verified recipe: %d %v", st, m)
	}
	if j := r.waitJob(jobID(r, m)); j["state"] != "succeeded" || !strings.Contains(jobOutput(j), "dry_run=False") {
		t.Fatalf("apply job: %v", j)
	}

	// Failure is reported with the exit code and the job is failed.
	r.call("PUT", "/v1/recipes", recipe("boom", "read", "", `echo "about to fail"
exit 3`))
	st, m = r.createJob("boom", "check", hostID, nil, false)
	if st != 201 {
		t.Fatalf("boom: %d %v", st, m)
	}
	if j := r.waitJob(jobID(r, m)); j["state"] != "failed" || !strings.Contains(jobOutput(j), "about to fail") {
		t.Fatalf("failing job: %v", j)
	}

	// Secret parameters never come back in output, job record or logs.
	const secret = "hunter2-hunter2-9f3a"
	r.call("PUT", "/v1/recipes", recipe("leak", "read", "{ SECRET_X: { type: string, secret: true } }",
		`echo "value=${PARAMETER_SECRET_X}"`))
	st, m = r.createJob("leak", "check", hostID, map[string]any{"SECRET_X": secret}, false)
	if st != 201 {
		t.Fatalf("leak: %d %v", st, m)
	}
	id := jobID(r, m)
	j = r.waitJob(id)
	raw, _ := json.Marshal(j)
	if strings.Contains(string(raw), secret) || !strings.Contains(jobOutput(j), "value=***") {
		t.Fatalf("secret leaked or not redacted: %s", raw)
	}

	// Audit chain verifies and covers the work above.
	if st, a := r.call("GET", "/v1/audit/verify", nil); st != 200 || a["ok"] != true || a["entries"].(float64) < 10 {
		t.Fatalf("audit verify: %d %v", st, a)
	}

	// Revoke: new jobs for the host are refused and the agent keeps running without crashing.
	if st, m := r.call("POST", "/v1/hosts/"+hostID+"/revoke", nil); st != 200 {
		t.Fatalf("revoke: %d %v", st, m)
	}
	if st, _ := r.createJob("hello", "check", hostID, nil, false); st != 409 && st != 404 {
		t.Fatalf("job for a revoked host must be refused, got %d", st)
	}
	time.Sleep(1500 * time.Millisecond)
	if err := stop(); err != nil {
		t.Fatalf("agent stop: %v", err)
	}

	// No secret in any log line of either side.
	if strings.Contains(r.logs.String(), secret) {
		t.Fatal("secret parameter value found in logs")
	}
	if strings.Contains(r.logs.String(), r.token) {
		t.Fatal("operator token found in logs")
	}
}
