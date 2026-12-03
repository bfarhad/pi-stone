package server

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/bfarhad/pi-stone/internal/ca"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

func parseCert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode([]byte(p))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// enrollment: Internal certificate authority (fingerprint available)
func TestEnrollInfo(t *testing.T) {
	e := newEnv(t)
	r := e.mustStatus(e.do("GET", "/v1/enroll-info", nil), 200).JSON(t)
	blk, _ := pem.Decode([]byte(r["ca_pem"].(string)))
	if blk == nil {
		t.Fatal("ca_pem is not PEM")
	}
	sum := sha256.Sum256(blk.Bytes)
	if r["ca_sha256"] != hex.EncodeToString(sum[:]) || r["ca_sha256"] != e.srv.CAFingerprint() {
		t.Fatalf("fingerprint %v", r["ca_sha256"])
	}
	if r["agent_url"] != "https://127.0.0.1:8443" {
		t.Fatalf("agent_url %v", r["agent_url"])
	}
	// CA key is 0600 in the data dir
	st, err := os.Stat(filepath.Join(e.dir, "ca.key"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("ca.key: %v %v", st, err)
	}
	// stable across restart
	fp := e.srv.CAFingerprint()
	e.restart()
	if e.srv.CAFingerprint() != fp {
		t.Fatal("CA changed on restart")
	}
}

// The agent listener sends leaf + CA, so an agent can match its pin against the chain.
func TestServerCertChainCarriesCA(t *testing.T) {
	e := newEnv(t)
	conn, err := tls.Dial("tcp", e.ag.Listener.Addr().String(), &tls.Config{RootCAs: e.caPool(), ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	chain := conn.ConnectionState().PeerCertificates
	if len(chain) != 2 {
		t.Fatalf("chain length %d, want leaf + CA", len(chain))
	}
	sum := sha256.Sum256(chain[1].Raw)
	if hex.EncodeToString(sum[:]) != e.srv.CAFingerprint() {
		t.Fatal("second certificate is not the CA")
	}
}

func TestServerCertSANsFromConfig(t *testing.T) {
	e := newEnv(t)
	e.cfg.Spec.ServerCertSANs = []string{"pi-stone"}
	e.cfg.Spec.Agent.PublicURL = "https://pi-stone.internal:8443"
	srv, err := New(e.cfg, e.st, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	leaf := srv.tr().server.Leaf
	have := strings.Join(leaf.DNSNames, ",")
	if !strings.Contains(have, "pi-stone") || !strings.Contains(have, "pi-stone.internal") {
		t.Fatalf("DNS SANs %s", have)
	}
}

// enrollment: Enrollment exchange / Successful enrollment / CSR with extra SAN
func TestEnrollmentExchange(t *testing.T) {
	e := newEnv(t)
	tok := e.enrollToken(1, map[string]string{"env": "dev"})
	_, csr := newCSR(t, func(r *x509.CertificateRequest) {
		r.Subject = pkix.Name{CommonName: "i-am-admin"}
		r.DNSNames = []string{"evil.example.com"}
		r.IPAddresses = []net.IP{net.ParseIP("10.1.1.1")}
	})
	r := e.mustStatus(e.postAgent(e.newClient(nil), "/agent/v1/enroll", proto.EnrollRequest{Token: tok, CSRPEM: csr, Facts: linuxFacts("db-1")}), 200)
	var er proto.EnrollResponse
	if err := json.Unmarshal(r.Body, &er); err != nil {
		t.Fatal(err)
	}
	cert := parseCert(t, er.ClientCertPEM)
	if cert.Subject.CommonName != er.HostID || !strings.HasPrefix(er.HostID, "h-") {
		t.Fatalf("CN %q host %q", cert.Subject.CommonName, er.HostID)
	}
	if len(cert.DNSNames)+len(cert.IPAddresses) != 0 {
		t.Fatal("CSR SANs leaked into the certificate")
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("EKU %v", cert.ExtKeyUsage)
	}
	if cert.NotAfter.Sub(cert.NotBefore) != ca.ClientCertLifetime {
		t.Fatalf("lifetime %v", cert.NotAfter.Sub(cert.NotBefore))
	}
	if er.CAPEM != string(e.srv.CAPEM()) || er.SigningKeyID != sign.KeyID(e.srv.SigningPublicKey()) || len(er.SigningPublicKey) != 32 || er.PollIntervalSecond != 30 {
		t.Fatalf("response fields: %+v", er)
	}
	// the host appears in the list with the facts and the token labels
	hosts := e.mustStatus(e.do("GET", "/v1/hosts", nil), 200).JSON(t)["items"].([]any)
	if len(hosts) != 1 {
		t.Fatalf("hosts %v", hosts)
	}
	h := hosts[0].(map[string]any)
	if h["id"] != er.HostID || h["name"] != "db-1" || h["labels"].(map[string]any)["env"] != "dev" || h["status"] != "online" {
		t.Fatalf("host %v", h)
	}
	// signing key file is 0600 and persisted
	if st, err := os.Stat(filepath.Join(e.dir, "signing.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("signing.key %v %v", st, err)
	}
}

func TestEnrollRequestValidation(t *testing.T) {
	e := newEnv(t)
	tok := e.enrollToken(1, nil)
	_, csr := newCSR(t, nil)
	c := e.newClient(nil)
	cases := []struct {
		name string
		req  proto.EnrollRequest
		want int
	}{
		{"missing csr", proto.EnrollRequest{Token: tok}, 400},
		{"missing token", proto.EnrollRequest{CSRPEM: csr}, 400},
		{"bad csr does not burn the token", proto.EnrollRequest{Token: tok, CSRPEM: "garbage"}, 400},
		{"unknown token", proto.EnrollRequest{Token: "ist_x", CSRPEM: csr}, 401},
		{"valid after bad csr", proto.EnrollRequest{Token: tok, CSRPEM: csr, Facts: linuxFacts("a")}, 200},
	}
	for _, tc := range cases {
		if r := e.postAgent(c, "/agent/v1/enroll", tc.req); r.Status != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, r.Status, tc.want)
		}
	}
}

// enrollment: One-time enrollment tokens (single use, expired, ttl rules, uses)
func TestEnrollTokens(t *testing.T) {
	e := newEnv(t)
	_, csr := newCSR(t, nil)
	c := e.newClient(nil)
	enroll := func(tok string) int {
		return e.postAgent(c, "/agent/v1/enroll", proto.EnrollRequest{Token: tok, CSRPEM: csr, Facts: linuxFacts("x")}).Status
	}
	// single use
	tok := e.enrollToken(1, nil)
	if s := enroll(tok); s != 200 {
		t.Fatalf("first use: %d", s)
	}
	if s := enroll(tok); s != 401 {
		t.Fatalf("second use: %d", s)
	}
	// two uses
	tok2 := e.enrollToken(2, nil)
	if enroll(tok2) != 200 || enroll(tok2) != 200 || enroll(tok2) != 401 {
		t.Fatal("uses:2 must allow exactly two enrollments")
	}
	// expired
	r := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"ttl_seconds": 60}), 201).JSON(t)
	e.clk.Advance(61 * time.Second)
	if s := enroll(r["token"].(string)); s != 401 {
		t.Fatalf("expired token: %d", s)
	}
	// default ttl 1 h, max 24 h
	d := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{}), 201).JSON(t)
	exp, _ := time.Parse(time.RFC3339Nano, d["expires"].(string))
	if got := exp.Sub(e.clk.Now()); got < 59*time.Minute || got > 61*time.Minute {
		t.Fatalf("default ttl %v", got)
	}
	for name, body := range map[string]map[string]any{
		"ttl too long": {"ttl_seconds": 86401}, "negative ttl": {"ttl_seconds": -1}, "too many uses": {"uses": 1001},
		"negative uses": {"uses": -1}, "bad label": {"labels": map[string]string{"a b": "c"}},
	} {
		if r := e.do("POST", "/v1/enroll-tokens", body); r.Status != 422 {
			t.Errorf("%s: %d", name, r.Status)
		}
	}
	if r := e.do("POST", "/v1/enroll-tokens", map[string]any{"ttl_seconds": 86400}); r.Status != 201 {
		t.Errorf("24 h ttl: %d", r.Status)
	}
	// stored hashed
	for _, et := range []string{tok, tok2} {
		if _, err := e.st.ConsumeEnrollToken(t.Context(), et, e.clk.Now()); err == nil {
			t.Fatal("store must hold only hashes")
		}
	}
}

// agent-channel: No client cert; wrong CA
func TestAgentEndpointsNeedClientCertificate(t *testing.T) {
	e := newEnv(t)
	c := e.newClient(nil)
	for _, p := range []string{"/agent/v1/poll", "/agent/v1/heartbeat", "/agent/v1/renew", "/agent/v1/jobs/x/result"} {
		if r := e.postAgent(c, p, struct{}{}); r.Status != 401 {
			t.Errorf("%s without certificate: %d", p, r.Status)
		}
	}
	// a certificate from another CA fails the handshake
	other := newEnv(t)
	oa := other.enrollAgent("o", nil)
	kp, _ := tls.X509KeyPair([]byte(oa.certPEM), mustKeyPEM(t, oa))
	bad := e.newClient(&kp)
	if res, err := bad.Post(e.ag.URL+"/agent/v1/poll", "application/json", strings.NewReader("{}")); err == nil {
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Fatal("foreign certificate accepted")
		}
	}
}

// enrollment: Certificate renewal, Revoked host
func TestRenewAndRevokedHost(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h", nil)
	key2, csr2 := newCSR(t, func(r *x509.CertificateRequest) { r.DNSNames = []string{"x.example.com"} })
	r := e.mustStatus(a.post("/agent/v1/renew", proto.RenewRequest{CSRPEM: csr2}), 200)
	var rr proto.RenewResponse
	_ = json.Unmarshal(r.Body, &rr)
	cert := parseCert(t, rr.ClientCertPEM)
	if cert.Subject.CommonName != a.HostID || len(cert.DNSNames) != 0 || len(cert.ExtKeyUsage) != 1 {
		t.Fatalf("renewed cert %v", cert.Subject)
	}
	// continue with the new certificate, no re-enroll
	a.key, a.certPEM = key2, rr.ClientCertPEM
	a.rebuild()
	e.mustStatus(a.heartbeat(linuxFacts("h")), 200)
	if r := a.post("/agent/v1/renew", proto.RenewRequest{CSRPEM: "junk"}); r.Status != 400 {
		t.Fatalf("bad csr: %d", r.Status)
	}
	// revoke: renew, poll, heartbeat, result all 403
	e.mustStatus(e.do("POST", "/v1/hosts/"+a.HostID+"/revoke", nil), 200)
	for _, p := range []string{"/agent/v1/renew", "/agent/v1/poll", "/agent/v1/heartbeat", "/agent/v1/jobs/x/result"} {
		if r := a.post(p, map[string]any{"csr_pem": csr2}); r.Status != 403 {
			t.Errorf("%s after revoke: %d", p, r.Status)
		}
	}
	h := e.mustStatus(e.do("GET", "/v1/hosts/"+a.HostID, nil), 200).JSON(t)
	if h["revoked"] != true || h["status"] != "offline" {
		t.Fatalf("host %v", h)
	}
	if r := e.do("POST", "/v1/hosts/nope/revoke", nil); r.Status != 404 {
		t.Fatalf("revoke unknown: %d", r.Status)
	}
}

// enrollment: Revoke with queued job
func TestRevokeCancelsJobs(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h", map[string]string{"sandbox": "true"})
	b := e.enrollAgent("other", nil)
	name, _ := e.verifiedRecipe(recipeYAML("rev", "read", ""))
	queued := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID, b.HostID}, "phase": "check"}), 201))
	// a second job for host a is dispatched
	pr, _ := a.poll()
	if len(pr.Jobs) != 1 {
		t.Fatalf("poll %v", pr)
	}
	more := jobIDs(t, e.mustStatus(e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}}), 201))
	e.mustStatus(e.do("POST", "/v1/hosts/"+a.HostID+"/revoke", nil), 200)
	for _, id := range []string{queued[0], more[0]} {
		if s := e.job(id)["state"]; s != "cancelled" {
			t.Errorf("job %s on revoked host: %v", id, s)
		}
	}
	if s := e.job(queued[1])["state"]; s != "queued" {
		t.Errorf("other host job: %v", s)
	}
	// revoked host cannot receive new jobs
	if r := e.createJob(map[string]any{"recipe": name, "hosts": []string{a.HostID}}); r.Status != 409 {
		t.Fatalf("job for revoked host: %d", r.Status)
	}
	_ = store.JobQueued
}

func mustKeyPEM(t *testing.T, a *agent) []byte {
	t.Helper()
	kd, err := x509.MarshalECPrivateKey(a.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}
