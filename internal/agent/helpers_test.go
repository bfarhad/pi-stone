package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
)

func init() {
	emptyPollPause = 10 * time.Millisecond
	resultRetryDelay = 20 * time.Millisecond
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func testLogger() (*slog.Logger, *syncBuf) {
	b := &syncBuf{}
	return slog.New(slog.NewJSONHandler(b, nil)), b
}

func needBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not installed")
	}
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

// cell builds a cell for the current OS with a correct hash.
func cell(id, rt, phase, src string) proto.Cell {
	return proto.Cell{ID: id, Runtime: rt, OS: []string{runtime.GOOS}, Phase: phase, Source: src, Sha256: sign.CellSHA256(src)}
}

func bashCell(id, src string) proto.Cell { return cell(id, "bash", "apply", src) }

func basePayload(id, host string, cells ...proto.Cell) proto.JobPayload {
	now := time.Now()
	return proto.JobPayload{
		JobID: id, HostID: host, Recipe: proto.RecipeRef{Name: "r", Version: 1}, Phase: "apply", Risk: "read",
		Params: map[string]string{}, Cells: cells, NotBefore: now.Add(-time.Minute), Expires: now.Add(10 * time.Minute), Nonce: "n-" + id,
	}
}

// ---- fake server -------------------------------------------------------------------------

type fakeServer struct {
	t      *testing.T
	srv    *httptest.Server
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  string
	caDER  []byte
	pin    string
	sigPub ed25519.PublicKey
	sigPri ed25519.PrivateKey

	mu           sync.Mutex
	sendCA       bool // include the CA in the TLS chain
	certLife     time.Duration
	renewLife    time.Duration
	enrolls      int
	renews       int
	heartbeats   int
	polls        int
	enrollReqs   []proto.EnrollRequest
	facts        []proto.Facts
	queue        []proto.Envelope
	posts        map[string][]proto.Result
	pollFail     int
	pollEmpty    int
	pollSerials  []string
	mutateEnroll func(*proto.EnrollResponse)
	runQ         []proto.Envelope
	runPosts     map[string][]proto.RunEvents
	cancelRuns   bool   // answer every run post with cancel
	askRenew     bool   // poll answers ask for a renewal (CA rotation)
	bundle       string // CA bundle sent with renewals
	pollCASums   []string
	binary       []byte // agent build served for self-update; nil: 404
	binVersion   string // X-Pistone-Version
	binSum       string // X-Pistone-Sha256; "" = the real sum
}

func newCA(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return k, c, der
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	f := &fakeServer{t: t, sendCA: true, certLife: 24 * time.Hour, renewLife: 24 * time.Hour, posts: map[string][]proto.Result{}}
	f.caKey, f.caCert, f.caDER = newCA(t)
	f.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caDER}))
	h := sha256.Sum256(f.caDER)
	f.pin = "sha256:" + hex.EncodeToString(h[:])
	f.sigPub, f.sigPri, _ = ed25519.GenerateKey(rand.Reader)

	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "pi-stone"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, f.caCert, &sk.PublicKey, f.caKey)
	chain := [][]byte{der}
	// The chain is built once; sendCA must be set with setSendCA before the first connection.
	f.srv = httptest.NewUnstartedServer(f.handler())
	pool := x509.NewCertPool()
	pool.AddCert(f.caCert)
	// httptest installs its own certificate when Certificates is empty, so the chain is chosen per
	// connection through GetConfigForClient (sendCA may change after start).
	f.srv.TLS = &tls.Config{}
	f.srv.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		c := chain
		if f.sendCA {
			c = [][]byte{der, f.caDER}
		}
		return &tls.Config{
			ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool, NextProtos: []string{"http/1.1"},
			Certificates: []tls.Certificate{{Certificate: c, PrivateKey: sk}},
		}, nil
	}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) url() string { return f.srv.URL }

func (f *fakeServer) issue(csrPEM, cn string, life time.Duration) (string, error) {
	blk, _ := pem.Decode([]byte(csrPEM))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	nb := time.Now().Add(-time.Second)
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, NotBefore: nb, NotAfter: nb.Add(life),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (f *fakeServer) handler() http.Handler {
	mux := http.NewServeMux()
	authed := func(h func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if len(r.TLS.PeerCertificates) == 0 {
				writeJSON(w, 401, map[string]any{"error": map[string]string{"code": "unauthorized", "message": "client certificate required"}})
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("POST /agent/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req proto.EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.enrolls++
		f.enrollReqs = append(f.enrollReqs, req)
		life, mut := f.certLife, f.mutateEnroll
		f.mu.Unlock()
		if req.Token != "good-token" {
			writeJSON(w, 401, map[string]any{"error": map[string]string{"code": "unauthorized", "message": "bad token"}})
			return
		}
		cert, err := f.issue(req.CSRPEM, "host-1", life)
		if err != nil {
			writeJSON(w, 400, nil)
			return
		}
		resp := proto.EnrollResponse{HostID: "host-1", ClientCertPEM: cert, CAPEM: f.caPEM,
			SigningKeyID: sign.KeyID(f.sigPub), SigningPublicKey: f.sigPub, PollIntervalSecond: 1}
		if mut != nil {
			mut(&resp)
		}
		writeJSON(w, 200, resp)
	})
	mux.HandleFunc("POST /agent/v1/renew", authed(func(w http.ResponseWriter, r *http.Request) {
		var req proto.RenewRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.renews++
		life := f.renewLife
		f.mu.Unlock()
		cert, err := f.issue(req.CSRPEM, r.TLS.PeerCertificates[0].Subject.CommonName, life)
		if err != nil {
			writeJSON(w, 400, nil)
			return
		}
		f.mu.Lock()
		bundle := f.bundle
		f.mu.Unlock()
		writeJSON(w, 200, proto.RenewResponse{ClientCertPEM: cert, CABundlePEM: bundle})
	}))
	mux.HandleFunc("POST /agent/v1/heartbeat", authed(func(w http.ResponseWriter, r *http.Request) {
		var req proto.HeartbeatRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.heartbeats++
		f.facts = append(f.facts, req.Facts)
		f.mu.Unlock()
		writeJSON(w, 200, map[string]string{"status": "ok"})
	}))
	mux.HandleFunc("GET /agent/v1/agent-binary", authed(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		b, v, s := f.binary, f.binVersion, f.binSum
		f.mu.Unlock()
		switch {
		case b == nil:
			writeJSON(w, 404, map[string]any{"error": map[string]string{"code": "not_found", "message": "agent build not found"}})
		case r.URL.Query().Get("have") == v:
			w.WriteHeader(204)
		default:
			if s == "" {
				sum := sha256.Sum256(b)
				s = hex.EncodeToString(sum[:])
			}
			w.Header().Set("X-Pistone-Version", v)
			w.Header().Set("X-Pistone-Sha256", s)
			w.Write(b)
		}
	}))
	mux.HandleFunc("POST /agent/v1/poll", authed(func(w http.ResponseWriter, r *http.Request) {
		var req proto.PollRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.pollCASums = append(f.pollCASums, req.CASHA256)
		if f.askRenew {
			f.askRenew = false // once, like the server after the agent renewed
			f.mu.Unlock()
			writeJSON(w, 200, proto.PollResponse{Jobs: []proto.Envelope{}, RenewCert: true})
			return
		}
		f.polls++
		f.pollSerials = append(f.pollSerials, r.TLS.PeerCertificates[0].SerialNumber.String())
		if f.pollFail > 0 {
			f.pollFail--
			f.mu.Unlock()
			writeJSON(w, 500, map[string]any{"error": map[string]string{"code": "boom", "message": "down"}})
			return
		}
		if f.pollEmpty > 0 {
			f.pollEmpty--
			f.mu.Unlock()
			writeJSON(w, 200, proto.PollResponse{Jobs: []proto.Envelope{}})
			return
		}
		f.mu.Unlock()
		for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end) && r.Context().Err() == nil; time.Sleep(10 * time.Millisecond) {
			f.mu.Lock()
			if len(f.queue) > 0 || len(f.runQ) > 0 {
				jobs, runs := f.queue, f.runQ
				f.queue, f.runQ = nil, nil
				f.mu.Unlock()
				if jobs == nil {
					jobs = []proto.Envelope{}
				}
				writeJSON(w, 200, proto.PollResponse{Jobs: jobs, Runs: runs})
				return
			}
			f.mu.Unlock()
		}
		writeJSON(w, 200, proto.PollResponse{Jobs: []proto.Envelope{}})
	}))
	mux.HandleFunc("POST /agent/v1/jobs/{id}/result", authed(func(w http.ResponseWriter, r *http.Request) {
		var res proto.Result
		json.NewDecoder(r.Body).Decode(&res)
		id := r.PathValue("id")
		f.mu.Lock()
		f.posts[id] = append(f.posts[id], res)
		dup := len(f.posts[id]) > 1
		f.mu.Unlock()
		if dup {
			writeJSON(w, 409, map[string]any{"error": map[string]string{"code": "conflict", "message": "already reported"}})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
	}))
	mux.HandleFunc("POST /agent/v1/runs/{id}/events", authed(func(w http.ResponseWriter, r *http.Request) {
		var ev proto.RunEvents
		json.NewDecoder(r.Body).Decode(&ev)
		f.mu.Lock()
		if f.runPosts == nil {
			f.runPosts = map[string][]proto.RunEvents{}
		}
		f.runPosts[r.PathValue("id")] = append(f.runPosts[r.PathValue("id")], ev)
		c := f.cancelRuns
		f.mu.Unlock()
		writeJSON(w, 200, proto.RunAck{Cancel: c})
	}))
	return mux
}

// runOrder signs a run order like the server does.
func (f *fakeServer) runOrder(p proto.RunPayload) proto.Envelope {
	b, _ := json.Marshal(p)
	return proto.Envelope{Payload: b, Signature: sign.Sign(f.sigPri, b), KeyID: sign.KeyID(f.sigPub)}
}

// runSummary folds the posts of a run: all records in order and the last end seen.
func (f *fakeServer) runSummary(id string) (recs []string, done, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ev := range f.runPosts[id] {
		for _, r := range ev.Records {
			recs = append(recs, string(r))
		}
		if ev.Done != "" {
			done, reason = ev.Done, ev.Reason
		}
	}
	return
}

// envelope signs a payload like the server does.
func (f *fakeServer) envelope(p proto.JobPayload) proto.Envelope {
	b, _ := json.Marshal(p)
	return proto.Envelope{Payload: b, Signature: sign.Sign(f.sigPri, b), KeyID: sign.KeyID(f.sigPub)}
}

func (f *fakeServer) enqueue(envs ...proto.Envelope) {
	f.mu.Lock()
	f.queue = append(f.queue, envs...)
	f.mu.Unlock()
}

// results returns the posts for a job (first post is the accepted one).
func (f *fakeServer) results(id string) []proto.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]proto.Result(nil), f.posts[id]...)
}

func (f *fakeServer) waitResult(id string) proto.Result {
	f.t.Helper()
	waitFor(f.t, "result of "+id, 15*time.Second, func() bool { return len(f.results(id)) > 0 })
	return f.results(id)[0]
}

func (f *fakeServer) count(p *int) int { f.mu.Lock(); defer f.mu.Unlock(); return *p }

// ---- agent harness -----------------------------------------------------------------------

func enrollAgent(t *testing.T, f *fakeServer, stateDir string) {
	t.Helper()
	lg, _ := testLogger()
	if _, err := Enroll(context.Background(), EnrollOptions{Server: f.url(), Token: "good-token", CAPin: f.pin, StateDir: stateDir, Log: lg}); err != nil {
		t.Fatal("enroll:", err)
	}
}

type running struct {
	stop func() error
	wait func() error // waits for Run to return on its own, without cancelling
	log  *syncBuf
}

// startAgent runs agent.Run in-process. stop() cancels and waits (fails the test if Run is stuck).
func startAgent(t *testing.T, f *fakeServer, stateDir string, tweak func(*Config)) *running {
	t.Helper()
	cfg := &Config{APIVersion: "pi-stone/v1", Kind: "AgentConfig", Spec: Spec{Server: f.url(), StateDir: stateDir, HeartbeatSeconds: 1, BackoffMaxSecond: 1}}
	cfg.Spec.Policy.applyDefaults()
	if tweak != nil {
		tweak(cfg)
	}
	lg, buf := testLogger()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, lg) }()
	var once sync.Once
	var res error
	wait := func() error {
		once.Do(func() {
			select {
			case res = <-done:
			case <-time.After(15 * time.Second):
				t.Error("agent.Run did not return")
			}
		})
		return res
	}
	stop := func() error {
		cancel()
		return wait()
	}
	t.Cleanup(func() { stop() })
	return &running{stop: stop, wait: wait, log: buf}
}

func hasSub(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
