package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/config"
	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/memstore"
)

// ---- fake clock

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// ---- environment

type env struct {
	t     *testing.T
	srv   *Server
	st    *memstore.Store
	clk   *clock
	logs  *syncBuf
	op    *httptest.Server
	ag    *httptest.Server
	token string // bootstrap operator token
	dir   string
	cfg   *config.ServerConfig
	opts  Options
	envv  map[string]string // PISTONE_* overrides for config.Load
	cmods []func(*config.ServerConfig)
}

type envOpt func(*env)

func withStore(st *memstore.Store) envOpt { return func(e *env) { e.st = st } }
func withDir(d string) envOpt             { return func(e *env) { e.dir = d } }
func withEnv(k, v string) envOpt {
	return func(e *env) {
		if e.envv == nil {
			e.envv = map[string]string{}
		}
		e.envv[k] = v
	}
}
func withConfig(f func(*config.ServerConfig)) envOpt {
	return func(e *env) { e.cmods = append(e.cmods, f) }
}
func withOptions(f func(*Options)) envOpt { return func(e *env) { f(&e.opts) } }

func newEnv(t *testing.T, mods ...envOpt) *env {
	t.Helper()
	e := &env{t: t, st: nil, clk: &clock{t: time.Now().UTC()}, logs: &syncBuf{}}
	e.opts = Options{PasswordRounds: 1000, PollTimeout: 400 * time.Millisecond, SweepInterval: time.Hour, ThrottleMax: 10000}
	for _, m := range mods {
		m(e)
	}
	if e.st == nil {
		e.st = memstore.New()
	}
	if e.dir == "" {
		e.dir = t.TempDir()
	}
	e.start()
	return e
}

func (e *env) start() {
	t := e.t
	cfg, err := config.Load("", func(k string) string { return e.envv[k] })
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range e.cmods {
		m(cfg)
	}
	cfg.Spec.DataDir = e.dir
	e.cfg = cfg
	e.opts.Now = e.clk.Now
	e.opts.Logger = slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := New(cfg, e.st, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv
	e.op = httptest.NewServer(srv.OperatorHandler())
	e.ag = httptest.NewUnstartedServer(srv.AgentHandler())
	e.ag.TLS = srv.AgentTLSConfig()
	e.ag.StartTLS()
	t.Cleanup(func() { e.stop() })
	if b, err := os.ReadFile(srv.BootstrapTokenPath()); err == nil {
		e.token = strings.TrimSpace(string(b))
	}
}

func (e *env) stop() {
	if e.srv != nil {
		e.srv.Close()
	}
	if e.op != nil {
		e.op.Close()
	}
	if e.ag != nil {
		e.ag.Close()
	}
	e.op, e.ag, e.srv = nil, nil, nil
}

// restart builds a new Server on the same store and data dir.
func (e *env) restart() {
	e.stop()
	e.start()
}

// ---- operator client

type resp struct {
	Status int
	Body   []byte
	Header http.Header
}

func (r resp) JSON(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("body is not JSON object: %v: %s", err, truncStr(string(r.Body), 300))
	}
	return m
}

func (r resp) ErrMsg() string {
	var b proto.ErrorBody
	_ = json.Unmarshal(r.Body, &b)
	return b.Error.Message
}

func (e *env) req(method, path, token, ctype string, body io.Reader) resp {
	e.t.Helper()
	rq, err := http.NewRequest(method, e.op.URL+path, body)
	if err != nil {
		e.t.Fatal(err)
	}
	if token != "" {
		rq.Header.Set("Authorization", "Bearer "+token)
	}
	if ctype != "" {
		rq.Header.Set("Content-Type", ctype)
	}
	res, err := http.DefaultClient.Do(rq)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, b, res.Header}
}

// do sends JSON with the bootstrap token.
func (e *env) do(method, path string, body any) resp {
	e.t.Helper()
	return e.doTok(e.token, method, path, body)
}

func (e *env) doTok(token, method, path string, body any) resp {
	e.t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	return e.req(method, path, token, "application/json", r)
}

func (e *env) putRecipe(y string) resp {
	e.t.Helper()
	return e.req("PUT", "/v1/recipes", e.token, "application/yaml", strings.NewReader(y))
}

func (e *env) mustStatus(r resp, want int) resp {
	e.t.Helper()
	if r.Status != want {
		e.t.Fatalf("status %d, want %d: %s", r.Status, want, truncStr(string(r.Body), 400))
	}
	return r
}

func (e *env) promote(name string, v int, to string) resp {
	return e.do("POST", "/v1/recipes/"+name+"/versions/"+itoa(v)+"/promote", map[string]string{"to": to})
}

// verifiedRecipe stores a recipe and promotes it to verified.
func (e *env) verifiedRecipe(y string) (name string, ver int) {
	e.t.Helper()
	r := e.mustStatus(e.putRecipe(y), 201).JSON(e.t)
	name, ver = r["name"].(string), int(r["version"].(float64))
	for _, to := range []string{"candidate", "verified"} {
		e.mustStatus(e.promote(name, ver, to), 200)
	}
	return
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// ---- agent client

type agent struct {
	e       *env
	HostID  string
	Resp    proto.EnrollResponse
	key     *ecdsa.PrivateKey
	certPEM string
	client  *http.Client
}

func (e *env) caPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(e.srv.CAPEM())
	return p
}

func newCSR(t *testing.T, mod func(*x509.CertificateRequest)) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.CertificateRequest{}
	if mod != nil {
		mod(tpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func linuxFacts(host string) proto.Facts {
	return proto.Facts{Hostname: host, OSFamily: "debian", OSName: "Debian", OSVersion: "12", Arch: "amd64", Kernel: "6.1",
		PackageManager: "apt", InitSystem: "systemd", Runtimes: map[string]string{"bash": "5.2", "python3": "3.11"}, AgentVersion: "0.1.0", Fingerprint: "debian-12-amd64"}
}

func (e *env) newClient(cert *tls.Certificate) *http.Client {
	tc := &tls.Config{RootCAs: e.caPool(), MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc}, Timeout: 20 * time.Second}
}

func (e *env) enrollToken(uses int, labels map[string]string) string {
	e.t.Helper()
	r := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"uses": uses, "labels": labels}), 201).JSON(e.t)
	return r["token"].(string)
}

func (e *env) postAgent(c *http.Client, path string, body any) resp {
	e.t.Helper()
	b, _ := json.Marshal(body)
	res, err := c.Post(e.ag.URL+path, "application/json", bytes.NewReader(b))
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, rb, res.Header}
}

// enrollAgent enrolls a fresh host with the given facts (hostname) and labels.
func (e *env) enrollAgent(host string, labels map[string]string) *agent {
	e.t.Helper()
	return e.enrollAgentFacts(linuxFacts(host), labels)
}

func (e *env) enrollAgentFacts(f proto.Facts, labels map[string]string) *agent {
	e.t.Helper()
	return e.enrollAgentTok(e.enrollToken(1, labels), f)
}

// enrollAgentTok enrolls a fresh host with a token the caller made.
func (e *env) enrollAgentTok(tok string, f proto.Facts) *agent {
	e.t.Helper()
	key, csr := newCSR(e.t, nil)
	r := e.postAgent(e.newClient(nil), "/agent/v1/enroll", proto.EnrollRequest{Token: tok, CSRPEM: csr, Facts: f})
	e.mustStatus(r, 200)
	var er proto.EnrollResponse
	if err := json.Unmarshal(r.Body, &er); err != nil {
		e.t.Fatal(err)
	}
	a := &agent{e: e, HostID: er.HostID, Resp: er, key: key, certPEM: er.ClientCertPEM}
	a.rebuild()
	return a
}

func (a *agent) rebuild() {
	kd, _ := x509.MarshalECPrivateKey(a.key)
	kp, err := tls.X509KeyPair([]byte(a.certPEM), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
	if err != nil {
		a.e.t.Fatal(err)
	}
	a.client = a.e.newClient(&kp)
}

func (a *agent) post(path string, body any) resp { return a.e.postAgent(a.client, path, body) }

func (a *agent) heartbeat(f proto.Facts) resp {
	return a.post("/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: f})
}

func (a *agent) poll() (proto.PollResponse, resp) {
	r := a.post("/agent/v1/poll", struct{}{})
	var pr proto.PollResponse
	_ = json.Unmarshal(r.Body, &pr)
	return pr, r
}

func (a *agent) result(jobID string, res proto.Result) resp {
	return a.post("/agent/v1/jobs/"+jobID+"/result", res)
}

func decodePayload(t *testing.T, env proto.Envelope) proto.JobPayload {
	t.Helper()
	var p proto.JobPayload
	if err := json.Unmarshal(env.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *env) job(id string) map[string]any {
	e.t.Helper()
	return e.mustStatus(e.do("GET", "/v1/jobs/"+id, nil), 200).JSON(e.t)
}

func (e *env) createJob(body map[string]any) resp { return e.do("POST", "/v1/jobs", body) }

func jobIDs(t *testing.T, r resp) []string {
	t.Helper()
	var out []string
	for _, j := range r.JSON(t)["jobs"].([]any) {
		out = append(out, j.(map[string]any)["id"].(string))
	}
	return out
}

// recipe fixtures

func recipeYAML(name, risk string, extra string) string {
	rb, applySrc := "", `"echo hello $PARAMETER_NAME"`
	if risk != "read" { // a recipe that can change the host must honour a dry run when it has no check cell
		rb = "  rollback: { none: \"test\" }\n"
		applySrc = `'echo hello $PARAMETER_NAME $PARAMETER_DRY_RUN'`
	}
	return `apiVersion: pi-stone/v1
kind: Recipe
metadata: { name: ` + name + ` }
spec:
  kind: test
  risk: ` + risk + `
` + rb + `  params:
    NAME: { type: string, default: world }
    SECRET: { type: string, secret: true, default: "" }
    COUNT: { type: int, default: 1 }
` + extra + `  cells:
    - { id: prompt, type: markdown, source: "Test recipe." }
    - { id: apply, type: code, runtime: bash, os: linux, phase: apply, source: ` + applySrc + ` }
`
}

var _ = context.Background
var _ = filepath.Join
var _ store.Store
