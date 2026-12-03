package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/memstore"
)

// operator-api: Bearer token authentication
func TestBearerAuth(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		name, token string
	}{
		{"no token", ""},
		{"garbage token", "isk_nope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := e.req("GET", "/v1/hosts", tc.token, "", nil)
			if r.Status != 401 {
				t.Fatalf("status %d", r.Status)
			}
			if r.JSON(t)["error"].(map[string]any)["code"] != "unauthorized" {
				t.Fatalf("body %s", r.Body)
			}
		})
	}
	// every /v1 endpoint needs the token, including unknown paths
	for _, p := range []string{"/v1/hosts", "/v1/jobs", "/v1/audit", "/v1/recipes", "/v1/tokens", "/v1/enroll-info", "/v1/nope"} {
		if r := e.req("GET", p, "", "", nil); r.Status != 401 {
			t.Errorf("%s without token: %d", p, r.Status)
		}
	}
	if r := e.do("GET", "/v1/hosts", nil); r.Status != 200 {
		t.Fatalf("bootstrap token rejected: %d", r.Status)
	}
	// revoked token
	tok := e.mustStatus(e.do("POST", "/v1/tokens", map[string]string{"name": "ci"}), 201).JSON(t)
	val, id := tok["token"].(string), tok["id"].(string)
	if r := e.doTok(val, "GET", "/v1/hosts", nil); r.Status != 200 {
		t.Fatalf("new token: %d", r.Status)
	}
	e.mustStatus(e.do("DELETE", "/v1/tokens/"+id, nil), 204)
	if r := e.doTok(val, "GET", "/v1/hosts", nil); r.Status != 401 {
		t.Fatalf("revoked token: %d", r.Status)
	}
	if r := e.do("DELETE", "/v1/tokens/"+id, nil); r.Status != 404 {
		t.Fatalf("double revoke: %d", r.Status)
	}
	// health endpoints need no token
	for _, p := range []string{"/healthz", "/readyz"} {
		if r := e.req("GET", p, "", "", nil); r.Status != 200 {
			t.Errorf("%s: %d", p, r.Status)
		}
	}
}

// operator-api: Bootstrap
func TestBootstrapToken(t *testing.T) {
	e := newEnv(t)
	st, err := os.Stat(e.srv.BootstrapTokenPath())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	if !strings.HasSuffix(e.srv.BootstrapTokenPath(), "/bootstrap-token") || e.token == "" {
		t.Fatal("token file missing or empty")
	}
	if strings.Contains(e.logs.String(), e.token) {
		t.Fatal("bootstrap token value was logged")
	}
	if !strings.Contains(e.logs.String(), "bootstrap-token") {
		t.Fatal("log should name the token file")
	}
	// the token is stored only as a hash
	if _, err := e.st.TokenByHash(context.Background(), hashSecret(e.token)); err != nil {
		t.Fatal(err)
	}
	// restart with tokens present: no new token, same file
	before := e.token
	e.restart()
	if n, _ := e.st.CountTokens(context.Background()); n != 1 || e.token != before {
		t.Fatalf("restart created a token: %d", n)
	}
	// empty database again: a new token is created
	e2 := newEnv(t, withDir(t.TempDir()))
	if e2.token == "" || e2.token == before {
		t.Fatal("fresh start must bootstrap a new token")
	}
}

// operator-api: Token management
func TestTokenManagement(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"", strings.Repeat("a", 65), "bad\nname"} {
		if r := e.do("POST", "/v1/tokens", map[string]string{"name": name}); r.Status != 422 {
			t.Errorf("name %q: %d", name, r.Status)
		}
	}
	if r := e.do("POST", "/v1/tokens", map[string]any{"name": "x", "admin": true}); r.Status != 400 {
		t.Errorf("unknown field: %d", r.Status)
	}
	created := e.mustStatus(e.do("POST", "/v1/tokens", map[string]string{"name": "ci"}), 201).JSON(t)
	list := e.mustStatus(e.do("GET", "/v1/tokens", nil), 200)
	if strings.Contains(string(list.Body), created["token"].(string)) || strings.Contains(string(list.Body), hashSecret(created["token"].(string))) {
		t.Fatal("list leaks value or hash")
	}
	found := false
	for _, it := range list.JSON(t)["items"].([]any) {
		m := it.(map[string]any)
		if m["id"] == created["id"] {
			found = true
			if m["name"] != "ci" || m["created"] == nil || m["token"] != nil || m["hash"] != nil {
				t.Fatalf("item %v", m)
			}
		}
	}
	if !found {
		t.Fatal("created token not listed")
	}
	if strings.Contains(e.logs.String(), created["token"].(string)) {
		t.Fatal("token value logged")
	}
}

// operator-api: Hosts / online status; agent-channel: Facts stored
func TestHostStatusAndFacts(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("web-1", map[string]string{"env": "prod"})
	h := e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID, nil), 200).JSON(t)
	if h["status"] != "online" || h["name"] != "web-1" || h["labels"].(map[string]any)["env"] != "prod" {
		t.Fatalf("host %v", h)
	}
	e.clk.Advance(100 * time.Second) // beyond 3 poll intervals of 30 s
	h = e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID, nil), 200).JSON(t)
	if h["status"] != "offline" {
		t.Fatalf("want offline: %v", h["status"])
	}
	f := linuxFacts("web-1-renamed")
	f.Kernel = "6.9-new"
	f.Runtimes["powershell"] = "7.4"
	e.mustStatus(a.heartbeat(f), 200)
	h = e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID, nil), 200).JSON(t)
	facts := h["facts"].(map[string]any)
	if h["status"] != "online" || facts["kernel"] != "6.9-new" || facts["fingerprint"] != "debian-12-amd64" || facts["runtimes"].(map[string]any)["powershell"] != "7.4" {
		t.Fatalf("facts not stored: %v", h)
	}
	if r := e.do("GET", "/v1/hosts/nope", nil); r.Status != 404 {
		t.Fatalf("unknown host: %d", r.Status)
	}
	// PATCH labels
	p := e.mustStatus(e.do("PATCH", "/v1/hosts/"+a.HostID, map[string]any{"labels": map[string]string{"sandbox": "true"}}), 200).JSON(t)
	if p["labels"].(map[string]any)["sandbox"] != "true" || len(p["labels"].(map[string]any)) != 1 {
		t.Fatalf("patch %v", p)
	}
	for _, bad := range []map[string]any{{"labels": map[string]string{"bad key!": "x"}}, {}, {"labels": map[string]string{"k": "bad value!"}}} {
		if r := e.do("PATCH", "/v1/hosts/"+a.HostID, bad); r.Status != 422 {
			t.Errorf("bad labels %v: %d", bad, r.Status)
		}
	}
	// label filter
	b := e.enrollAgent("web-2", nil)
	_ = b
	l := e.mustStatus(e.do("GET", "/v1/hosts?label=sandbox%3Dtrue", nil), 200).JSON(t)["items"].([]any)
	if len(l) != 1 || l[0].(map[string]any)["id"] != a.HostID {
		t.Fatalf("label filter %v", l)
	}
	if l := e.mustStatus(e.do("GET", "/v1/hosts?label=sandbox", nil), 200).JSON(t)["items"].([]any); len(l) != 1 {
		t.Fatalf("label key filter %v", l)
	}
}

// operator-api: Error format and input validation
func TestErrorFormatAndSizeLimits(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/v1/jobs/none", nil)
	m := r.JSON(t)["error"].(map[string]any)
	if r.Status != 404 || m["code"] != "not_found" || m["message"] == "" {
		t.Fatalf("error format: %d %s", r.Status, r.Body)
	}
	if ct := r.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q", ct)
	}
	// JSON body over 1 MiB
	big := `{"name":"` + strings.Repeat("a", 1<<20+10) + `"}`
	if r := e.req("POST", "/v1/tokens", e.token, "application/json", strings.NewReader(big)); r.Status != 413 {
		t.Fatalf("oversized json: %d", r.Status)
	}
	// recipe over 4 MiB, and a recipe between 1 and 4 MiB is not a 413 (it fails lint instead)
	if r := e.req("PUT", "/v1/recipes", e.token, "application/yaml", strings.NewReader("#"+strings.Repeat("a", 4<<20+10))); r.Status != 413 {
		t.Fatalf("oversized recipe: %d", r.Status)
	}
	if r := e.req("PUT", "/v1/recipes", e.token, "application/yaml", strings.NewReader("#"+strings.Repeat("a", 2<<20))); r.Status != 422 {
		t.Fatalf("2 MiB recipe: %d", r.Status)
	}
	if r := e.req("POST", "/v1/tokens", e.token, "application/json", strings.NewReader("{not json")); r.Status != 400 {
		t.Fatalf("malformed json: %d", r.Status)
	}
	if r := e.req("PUT", "/v1/recipes", e.token, "application/json", strings.NewReader("{}")); r.Status != 415 {
		t.Fatalf("wrong media type: %d", r.Status)
	}
	// agent endpoint body limit
	a := e.enrollAgent("h", nil)
	huge := linuxFacts(strings.Repeat("x", 1<<20+10))
	if r := a.heartbeat(huge); r.Status != 413 {
		t.Fatalf("oversized heartbeat: %d", r.Status)
	}
}

// operator-api: Pagination
func TestPagination(t *testing.T) {
	e := newEnv(t)
	jobs := make([]store.Job, 120)
	now := time.Now().UTC()
	for i := range jobs {
		jobs[i] = store.Job{ID: fmt.Sprintf("job_%03d", i), HostID: "h1", State: store.JobSucceeded, Created: now, Expires: now}
	}
	if _, err := e.st.CreateJobs(context.Background(), jobs); err != nil {
		t.Fatal(err)
	}
	r := e.mustStatus(e.do("GET", "/v1/jobs?limit=50", nil), 200).JSON(t)
	if len(r["items"].([]any)) != 50 || r["next_cursor"] == nil {
		t.Fatalf("page 1: %d items, cursor %v", len(r["items"].([]any)), r["next_cursor"])
	}
	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		r = e.mustStatus(e.do("GET", "/v1/jobs?limit=50&cursor="+cursor, nil), 200).JSON(t)
		for _, it := range r["items"].([]any) {
			id := it.(map[string]any)["id"].(string)
			if seen[id] {
				t.Fatalf("duplicate %s", id)
			}
			seen[id] = true
		}
		pages++
		c, ok := r["next_cursor"].(string)
		if !ok {
			break
		}
		cursor = c
	}
	if len(seen) != 120 || pages != 3 {
		t.Fatalf("seen %d in %d pages", len(seen), pages)
	}
	if r := e.mustStatus(e.do("GET", "/v1/jobs", nil), 200).JSON(t); len(r["items"].([]any)) != 50 {
		t.Fatal("default limit is 50")
	}
	if r := e.mustStatus(e.do("GET", "/v1/jobs?limit=200", nil), 200).JSON(t); len(r["items"].([]any)) != 120 || r["next_cursor"] != nil {
		t.Fatal("limit 200 returns all, no cursor")
	}
	// newest first: the cursor walks to older jobs
	r = e.mustStatus(e.do("GET", "/v1/jobs?order=desc&limit=100", nil), 200).JSON(t)
	if it := r["items"].([]any); it[0].(map[string]any)["id"] != "job_119" || r["next_cursor"] == nil {
		t.Fatalf("desc page 1 starts %v", it[0])
	}
	r = e.mustStatus(e.do("GET", "/v1/jobs?order=desc&limit=100&cursor="+r["next_cursor"].(string), nil), 200).JSON(t)
	if it := r["items"].([]any); len(it) != 20 || it[19].(map[string]any)["id"] != "job_000" || r["next_cursor"] != nil {
		t.Fatalf("desc page 2: %d items", len(it))
	}
	for _, q := range []string{"limit=201", "limit=0", "limit=x", "cursor=abc", "cursor=-1", "order=newest"} {
		if r := e.do("GET", "/v1/jobs?"+q, nil); r.Status != 400 {
			t.Errorf("%s: %d", q, r.Status)
		}
	}
	// filters
	if r := e.mustStatus(e.do("GET", "/v1/jobs?state=queued", nil), 200).JSON(t); len(r["items"].([]any)) != 0 {
		t.Fatal("state filter")
	}
	// hosts paginate too
	for i := 0; i < 5; i++ {
		e.enrollAgent(fmt.Sprintf("h%d", i), nil)
	}
	hr := e.mustStatus(e.do("GET", "/v1/hosts?limit=2", nil), 200).JSON(t)
	if len(hr["items"].([]any)) != 2 || hr["next_cursor"] == nil {
		t.Fatalf("hosts page %v", hr)
	}
}

// operator-api: Throttle enrollment and failed authentication
func TestThrottleEnrollment(t *testing.T) {
	e := newEnv(t, throttle10)
	good := e.enrollToken(1, nil)
	_, csr := newCSR(t, nil)
	c := e.newClient(nil)
	try := func(token string) int {
		return e.postAgent(c, "/agent/v1/enroll", map[string]any{"token": token, "csr_pem": csr, "facts": linuxFacts("x")}).Status
	}
	for i := 1; i <= 10; i++ {
		if s := try(fmt.Sprintf("ist_wrong%d", i)); s != 401 {
			t.Fatalf("attempt %d: %d", i, s)
		}
	}
	if s := try("ist_wrong11"); s != 429 {
		t.Fatalf("11th attempt: %d", s)
	}
	if s := try(good); s != 429 {
		t.Fatalf("valid token while throttled: %d", s)
	}
	e.clk.Advance(61 * time.Second)
	if s := try(good); s != 200 {
		t.Fatalf("valid token after the window: %d (it must not have been consumed)", s)
	}
}

func throttle10(e *env) { e.opts.ThrottleMax = 10 }

func TestThrottleFailedAuth(t *testing.T) {
	e := newEnv(t, throttle10)
	for i := 1; i <= 10; i++ {
		if r := e.req("GET", "/v1/hosts", "isk_wrong", "", nil); r.Status != 401 {
			t.Fatalf("attempt %d: %d", i, r.Status)
		}
	}
	if r := e.req("GET", "/v1/hosts", "isk_wrong", "", nil); r.Status != 429 {
		t.Fatalf("11th: %d", r.Status)
	}
	if r := e.do("GET", "/v1/hosts", nil); r.Status != 429 {
		t.Fatalf("valid token while throttled: %d", r.Status)
	}
	e.clk.Advance(61 * time.Second)
	if r := e.do("GET", "/v1/hosts", nil); r.Status != 200 {
		t.Fatalf("after the window: %d", r.Status)
	}
	// successful requests never count
	e2 := newEnv(t, throttle10)
	for i := 0; i < 30; i++ {
		if r := e2.do("GET", "/v1/hosts", nil); r.Status != 200 {
			t.Fatalf("success %d: %d", i, r.Status)
		}
	}
}

// runtime: Health endpoints
type pingFails struct{ store.Store }

func (pingFails) Ping(context.Context) error { return errors.New("database down") }

func TestHealthAndReadiness(t *testing.T) {
	e := newEnv(t)
	e.mustStatus(e.req("GET", "/healthz", "", "", nil), 200)
	e.mustStatus(e.req("GET", "/readyz", "", "", nil), 200)
	// database down: healthz 200, readyz 503
	dir := t.TempDir()
	cfg := *e.cfg
	cfg.Spec.DataDir = dir
	srv, err := New(&cfg, &pingFails{memstore.New()}, Options{Logger: e.opts.Logger})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/healthz": 200, "/readyz": 503} {
		rec := doHandler(srv.OperatorHandler(), "GET", path)
		if rec != want {
			t.Errorf("%s: %d, want %d", path, rec, want)
		}
	}
}

func doHandler(h http.Handler, method, path string) int {
	rec := &recorder{header: http.Header{}, code: 200}
	req, _ := http.NewRequest(method, path, nil)
	h.ServeHTTP(rec, req)
	return rec.code
}

type recorder struct {
	header http.Header
	code   int
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(c int)           { r.code = c }

// runtime: Graceful shutdown, Foreground start over real listeners
func TestServeAndGracefulShutdown(t *testing.T) {
	e := newEnv(t)
	opLn, _ := net.Listen("tcp", "127.0.0.1:0")
	agLn, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.srv.Serve(ctx, opLn, agLn) }()
	url := "http://" + opLn.Addr().String()
	var ok bool
	for i := 0; i < 50 && !ok; i++ {
		if r, err := http.Get(url + "/readyz"); err == nil {
			ok = r.StatusCode == 200
			r.Body.Close()
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if !ok {
		t.Fatal("server did not become ready")
	}
	// the agent listener speaks TLS only
	if r, err := http.Get("http://" + agLn.Addr().String() + "/healthz"); err == nil {
		r.Body.Close()
		if r.StatusCode == 200 {
			t.Fatal("agent listener answered plain HTTP")
		}
	}
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown took more than 5 s")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("slow shutdown")
	}
	if _, err := http.Get(url + "/healthz"); err == nil {
		t.Fatal("still listening after shutdown")
	}
}

// Logs never carry tokens or keys.
func TestNoSecretsInLogs(t *testing.T) {
	e := newEnv(t)
	tok := e.mustStatus(e.do("POST", "/v1/tokens", map[string]string{"name": "ci"}), 201).JSON(t)["token"].(string)
	et := e.enrollToken(1, nil)
	a := e.enrollAgent("h", nil)
	e.req("GET", "/v1/hosts", "isk_bad", "", nil)
	logs := e.logs.String()
	for _, secret := range []string{tok, et, e.token, "isk_bad", a.certPEM, string(e.srv.signPriv.Seed())} {
		if secret != "" && strings.Contains(logs, secret) {
			t.Errorf("log contains a secret: %.20s", secret)
		}
	}
	if strings.Contains(logs, "PRIVATE KEY") {
		t.Error("log contains a key")
	}
}

// GET /v1/version needs a token and reports the build the dashboard shows.
func TestVersionEndpoint(t *testing.T) {
	e := newEnv(t, withOptions(func(o *Options) { o.Version, o.Commit = "0.2.0-test", "abc1234" }))
	if r := e.doTok("", "GET", "/v1/version", nil); r.Status != 401 {
		t.Fatalf("no token: %d", r.Status)
	}
	m := e.mustStatus(e.do("GET", "/v1/version", nil), 200).JSON(t)
	if m["version"] != "0.2.0-test" || m["commit"] != "abc1234" || m["refresh_seconds"] != 60.0 {
		t.Fatalf("got %v", m)
	}
	// ui.refresh_seconds is live: the dashboard picks it up from here at its next version check
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"ui.refresh_seconds": -1}), 200)
	if m = e.mustStatus(e.do("GET", "/v1/version", nil), 200).JSON(t); m["refresh_seconds"] != -1.0 {
		t.Fatalf("after put: %v", m)
	}
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"ui.refresh_seconds": 2}), 422)
	d := newEnv(t) // unset options fall back to placeholders, never an empty string
	m = d.mustStatus(d.do("GET", "/v1/version", nil), 200).JSON(t)
	if m["version"] != "dev" || m["commit"] != "unknown" {
		t.Fatalf("defaults: %v", m)
	}
}
