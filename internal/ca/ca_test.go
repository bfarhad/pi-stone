package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func csr(t *testing.T, mod func(*x509.CertificateRequest)) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "attacker"}}
	if mod != nil {
		mod(tpl)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func parse(t *testing.T, p []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(p)
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCAFilesAndFingerprint(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	c, err := LoadOrCreate(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, "ca.key"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %o", st.Mode().Perm())
	}
	if len(c.Fingerprint()) != 64 {
		t.Fatalf("fingerprint %q", c.Fingerprint())
	}
	ca := parse(t, c.PEM())
	if !ca.IsCA || ca.PublicKey.(*ecdsa.PublicKey).Curve != elliptic.P256() {
		t.Fatal("CA must be ECDSA P-256 CA")
	}
	c2, err := LoadOrCreate(dir, now)
	if err != nil || c2.Fingerprint() != c.Fingerprint() {
		t.Fatalf("reload: %v", err)
	}
	if err := os.Chmod(filepath.Join(dir, "ca.key"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, now); err == nil {
		t.Fatal("loose key permissions must be refused")
	}
}

func TestIssueClient(t *testing.T) {
	c, _ := LoadOrCreate(t.TempDir(), time.Now())
	now := time.Now()
	cases := []struct {
		name string
		mod  func(*x509.CertificateRequest)
	}{
		{"plain", nil},
		{"csr with dns and ip san", func(r *x509.CertificateRequest) {
			r.DNSNames = []string{"evil.example.com"}
			r.IPAddresses = []net.IP{net.ParseIP("10.0.0.1")}
			r.EmailAddresses = []string{"a@b.c"}
		}},
		{"csr with other CN", func(r *x509.CertificateRequest) {
			r.Subject = pkix.Name{CommonName: "admin", Organization: []string{"x"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, na, err := c.IssueClient(csr(t, tc.mod), "host-123", now)
			if err != nil {
				t.Fatal(err)
			}
			cert := parse(t, p)
			if cert.Subject.CommonName != "host-123" || len(cert.Subject.Organization) != 0 {
				t.Fatalf("subject %v", cert.Subject)
			}
			if len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses)+len(cert.URIs) != 0 {
				t.Fatal("CSR SANs leaked into the certificate")
			}
			if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
				t.Fatalf("EKU %v", cert.ExtKeyUsage)
			}
			if cert.NotAfter.Sub(cert.NotBefore) != ClientCertLifetime || !na.Equal(cert.NotAfter) {
				t.Fatalf("lifetime %v", cert.NotAfter.Sub(cert.NotBefore))
			}
			if cert.IsCA {
				t.Fatal("client cert must not be a CA")
			}
			// verifies under the CA for client auth, not for server auth
			if _, err := cert.Verify(x509.VerifyOptions{Roots: c.Pool(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
				t.Fatal(err)
			}
			if _, err := cert.Verify(x509.VerifyOptions{Roots: c.Pool(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err == nil {
				t.Fatal("client cert must not verify for server auth")
			}
		})
	}
}

func TestIssueClientRejectsBadCSR(t *testing.T) {
	c, _ := LoadOrCreate(t.TempDir(), time.Now())
	good := csr(t, nil)
	blk, _ := pem.Decode(good)
	blk.Bytes[len(blk.Bytes)-3] ^= 0xff // break the signature
	for name, in := range map[string][]byte{
		"empty":     nil,
		"not pem":   []byte("hello"),
		"wrong typ": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}),
		"bad sig":   pem.EncodeToMemory(blk),
	} {
		if _, _, err := c.IssueClient(in, "h", time.Now()); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestServerCert(t *testing.T) {
	c, _ := LoadOrCreate(t.TempDir(), time.Now())
	now := time.Now()
	sans := []string{"localhost", "127.0.0.1"}
	a, err := c.ServerCert(sans, now)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := c.ServerCert(sans, now)
	if string(a.Certificate[0]) != string(b.Certificate[0]) {
		t.Fatal("cert should be reused")
	}
	d, _ := c.ServerCert(append(sans, "pi-stone.example.com"), now)
	if string(a.Certificate[0]) == string(d.Certificate[0]) {
		t.Fatal("cert should be reissued when SANs change")
	}
	leaf, _ := x509.ParseCertificate(d.Certificate[0])
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: c.Pool(), DNSName: "pi-stone.example.com"}); err != nil {
		t.Fatal(err)
	}
	var _ = tls.Certificate{}
}
