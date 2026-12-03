package server

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/ca"
	"github.com/bfarhad/pi-stone/internal/proto"
)

// caAgent is a test agent that keeps its trusted CAs, like pi-stone-agent 0.8.31.
type caAgent struct {
	*agent
	bundle string
}

func (c *caAgent) client() *http.Client {
	kd, _ := x509.MarshalECPrivateKey(c.key)
	kp, err := tls.X509KeyPair([]byte(c.certPEM), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}))
	if err != nil {
		c.e.t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AppendCertsFromPEM([]byte(c.bundle))
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: p, Certificates: []tls.Certificate{kp}}}, Timeout: 20 * time.Second}
}

// poll reports the agent's CAs and returns whether the server asks for a renewal.
func (c *caAgent) poll() bool {
	c.e.t.Helper()
	sum, _, err := ca.SetSum([]byte(c.bundle))
	if err != nil {
		c.e.t.Fatal(err)
	}
	r := c.e.mustStatus(c.e.postAgent(c.client(), "/agent/v1/poll", proto.PollRequest{CASHA256: sum}), 200)
	var pr proto.PollResponse
	_ = json.Unmarshal(r.Body, &pr)
	return pr.RenewCert
}

// renew takes the new certificate and CA bundle, like the agent does.
func (c *caAgent) renew() {
	c.e.t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, c.key)
	if err != nil {
		c.e.t.Fatal(err)
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	r := c.e.mustStatus(c.e.postAgent(c.client(), "/agent/v1/renew", proto.RenewRequest{CSRPEM: csr}), 200)
	var rr proto.RenewResponse
	if err := json.Unmarshal(r.Body, &rr); err != nil || rr.CABundlePEM == "" {
		c.e.t.Fatalf("renew: %v %s", err, r.Body)
	}
	c.certPEM, c.bundle = rr.ClientCertPEM, rr.CABundlePEM
}

// issuedBy reports whether the CA with fingerprint fp, one the server trusts now, signed certPEM.
func (e *env) issuedBy(certPEM string, fp string) bool {
	e.t.Helper()
	blk, _ := pem.Decode([]byte(certPEM))
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		e.t.Fatal(err)
	}
	t := e.srv.tr()
	for _, c := range []*ca.CA{t.active, t.next, t.old} {
		if c != nil && c.Fingerprint() == fp {
			return leaf.CheckSignatureFrom(c.Cert()) == nil
		}
	}
	return false
}

// Certificates spec: staged CA rotation without enrolling hosts again. Each step is refused while a host is
// not ready, unless forced; an agent that reports its CAs is asked to renew until it trusts and uses the new CA.
func TestCARotation(t *testing.T) {
	e := newEnv(t)
	a1 := &caAgent{agent: e.enrollAgent("h1", nil)}
	a1.bundle = a1.Resp.CAPEM
	legacy := e.enrollAgent("h2", nil) // an agent before 0.8.31: polls with {}, never reports its CAs
	oldFP := e.srv.CAFingerprint()
	get := func() map[string]any { return e.mustStatus(e.do("GET", "/v1/certificates", nil), 200).JSON(t) }
	step := func(s string, force bool) resp {
		return e.do("POST", "/v1/certificates/rotation", map[string]any{"step": s, "force": force})
	}
	if g := get(); g["stage"] != "idle" || g["active"].(map[string]any)["fingerprint"] != oldFP {
		t.Fatalf("status %v", g)
	}
	if a1.poll() {
		t.Fatal("renewal asked while idle")
	}
	if _, r := legacy.poll(); r.Status != 200 {
		t.Fatalf("legacy poll %d", r.Status)
	}

	// reissue: a new listener certificate from the same CA with the saved names, no restart; agents keep working
	srvFP := get()["server"].(map[string]any)["fingerprint"]
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"server_cert_sans": []string{"pi.example.test"}}), 200)
	g0 := e.mustStatus(e.do("POST", "/v1/certificates/server/reissue", nil), 200).JSON(t)["server"].(map[string]any)
	if g0["fingerprint"] == srvFP || !strings.Contains(strings.Join(strAny(g0["sans"]), ","), "pi.example.test") {
		t.Fatalf("server certificate not reissued with the saved names: %v", g0)
	}
	a1.poll()

	// start: the server trusts both CAs, enrollment still pins the old one, the agent is asked to renew
	e.mustStatus(step("switch", false), 409)
	g := e.mustStatus(step("start", false), 200).JSON(t)
	newFP := g["next"].(map[string]any)["fingerprint"].(string)
	if g["stage"] != "staged" || e.srv.CAFingerprint() != oldFP {
		t.Fatalf("after start: %v", g)
	}
	e.mustStatus(step("start", false), 409)
	if !a1.poll() {
		t.Fatal("agent with the old CAs not asked to renew")
	}
	a1.renew()
	if a1.poll() {
		t.Fatal("renewed agent asked again")
	}
	if !e.issuedBy(a1.certPEM, newFP) {
		t.Fatal("renewed certificate not from the new CA")
	}
	if r := step("switch", false); r.Status != 409 || !strings.Contains(r.ErrMsg(), "1 hosts") {
		t.Fatalf("switch with a legacy host: %d %s", r.Status, r.Body)
	}

	// switch (forced past the legacy host): the server certificate comes from the new CA
	g = e.mustStatus(step("switch", true), 200).JSON(t)
	if g["stage"] != "switched" || e.srv.CAFingerprint() != newFP || g["server"].(map[string]any)["issuer"] != newFP {
		t.Fatalf("after switch: %v", g)
	}
	if a1.poll() {
		t.Fatal("agent on the new CA asked to renew after switch")
	}
	au := string(e.mustStatus(e.do("GET", "/v1/audit?limit=50", nil), 200).Body)
	if !strings.Contains(au, `"ca.rotate"`) || !strings.Contains(au, legacy.HostID) {
		t.Fatal("forced switch not audited with the host")
	}
	// a host enrolled now pins and gets the new CA
	a3 := &caAgent{agent: e.enrollAgent("h3", nil)}
	a3.bundle = a3.Resp.CAPEM
	if first, _ := pem.Decode([]byte(a3.bundle)); first == nil || string(first.Bytes) != string(e.srv.tr().active.Cert().Raw) {
		t.Fatal("enrollment bundle does not start with the active CA")
	}
	if a3.poll() || !e.issuedBy(a3.certPEM, newFP) {
		t.Fatal("new host not on the new CA")
	}

	// retire: refused while the legacy host still counts, then the old CA is gone
	e.mustStatus(step("retire", false), 409)
	e.mustStatus(e.do("POST", "/v1/hosts/"+legacy.HostID+"/revoke", nil), 200)
	g = e.mustStatus(step("retire", false), 200).JSON(t)
	if g["stage"] != "idle" || g["old"] != nil || fileExists(filepath.Join(e.dir, "ca-old.key")) {
		t.Fatalf("after retire: %v", g)
	}
	if !a1.poll() { // it still trusts the old CA too: renew to drop it
		t.Fatal("agent with a stale bundle not asked to renew")
	}
	a1.renew()
	if n := strings.Count(a1.bundle, "BEGIN CERTIFICATE"); n != 1 || a1.poll() {
		t.Fatalf("bundle after retire has %d CAs", n)
	}

	// the state is the files: a restart keeps the new CA
	e.restart()
	if e.srv.CAFingerprint() != newFP || e.srv.tr().stage() != "idle" {
		t.Fatal("restart lost the rotation")
	}
	a1.poll()
}

// Certificates spec: a step cut short by a crash is finished or undone at the next start.
func TestLoadTrustRecovery(t *testing.T) {
	now := time.Now()
	sans := []string{"localhost"}
	mk := func(t *testing.T) (dir, oldFP, newFP string) {
		dir = t.TempDir()
		o, err := ca.Create(dir, "ca", now)
		if err != nil {
			t.Fatal(err)
		}
		n, err := ca.Create(dir, "ca-next", now)
		if err != nil {
			t.Fatal(err)
		}
		return dir, o.Fingerprint(), n.Fingerprint()
	}
	cp := func(t *testing.T, dir, from, to string) {
		b, err := os.ReadFile(filepath.Join(dir, from))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, to), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mv := func(t *testing.T, dir, from, to string) {
		if err := os.Rename(filepath.Join(dir, from), filepath.Join(dir, to)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(t *testing.T, dir, stage, activeFP string) {
		t.Helper()
		tr, err := loadTrust(dir, sans, now)
		if err != nil {
			t.Fatal(err)
		}
		if tr.stage() != stage || tr.active.Fingerprint() != activeFP {
			t.Fatalf("stage %s active %s, want %s %s", tr.stage(), tr.active.Fingerprint()[:8], stage, activeFP[:8])
		}
	}
	t.Run("start cut short", func(t *testing.T) {
		dir, oldFP, _ := mk(t)
		os.Remove(filepath.Join(dir, "ca-next.pem"))
		check(t, dir, "idle", oldFP)
	})
	t.Run("switch cut while copying", func(t *testing.T) {
		dir, oldFP, _ := mk(t)
		cp(t, dir, "ca.key", "ca-old.key")
		check(t, dir, "staged", oldFP)
	})
	t.Run("switch cut after copying", func(t *testing.T) {
		dir, _, newFP := mk(t)
		cp(t, dir, "ca.key", "ca-old.key")
		cp(t, dir, "ca.pem", "ca-old.pem")
		check(t, dir, "switched", newFP)
	})
	t.Run("switch cut between the moves", func(t *testing.T) {
		dir, oldFP, newFP := mk(t)
		cp(t, dir, "ca.key", "ca-old.key")
		cp(t, dir, "ca.pem", "ca-old.pem")
		mv(t, dir, "ca-next.pem", "ca.pem")
		check(t, dir, "switched", newFP)
		tr, _ := loadTrust(dir, sans, now)
		if tr.old.Fingerprint() != oldFP {
			t.Fatal("old CA lost")
		}
	})
}

func strAny(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}
