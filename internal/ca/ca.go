// Package ca is the internal certificate authority: ECDSA P-256, a server certificate for the agent
// listener, and short-lived client certificates for agents.
package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"crypto/ed25519"
)

const (
	ClientCertLifetime = 30 * 24 * time.Hour
	serverCertLifetime = 365 * 24 * time.Hour
	caLifetime         = 10 * 365 * 24 * time.Hour
	backdate           = time.Minute // tolerate small clock differences on the agent side
)

type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	dir     string
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// LoadOrCreate loads the CA from dir (ca.pem, ca.key) or creates it on first start.
func LoadOrCreate(dir string, now time.Time) (*CA, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if Exists(dir, "ca") {
		return Load(dir, "ca")
	}
	return Create(dir, "ca", now)
}

// Exists reports whether dir holds the key <name>.key.
func Exists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name+".key"))
	return err == nil
}

// Load reads the CA <name>.pem and <name>.key from dir.
func Load(dir, name string) (*CA, error) {
	key, err := readKey(filepath.Join(dir, name+".key"))
	if err != nil {
		return nil, err
	}
	cb, err := os.ReadFile(filepath.Join(dir, name+".pem"))
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	blk, _ := pem.Decode(cb)
	if blk == nil {
		return nil, fmt.Errorf("ca: %s.pem is not PEM", name)
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, err
	}
	if pk, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pk.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("ca: %s.pem and %s.key do not match", name, name)
	}
	return &CA{cert: cert, key: key, certPEM: cb, dir: dir}, nil
}

// Create makes a new CA and writes <name>.pem and <name>.key in dir.
func Create(dir, name string, now time.Time) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "Pi-Stone internal CA", SerialNumber: now.UTC().Format("20060102T150405Z")},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	cpem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeKey(filepath.Join(dir, name+".key"), key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".pem"), cpem, 0o644); err != nil {
		return nil, err
	}
	return &CA{cert: cert, key: key, certPEM: cpem, dir: dir}, nil
}

// Move renames the CA files <from>.* to <to>.* in dir, key last: a key without its certificate is
// never left under the new name.
func Move(dir, from, to string) error {
	if err := os.Rename(filepath.Join(dir, from+".pem"), filepath.Join(dir, to+".pem")); err != nil {
		return err
	}
	return os.Rename(filepath.Join(dir, from+".key"), filepath.Join(dir, to+".key"))
}

// Remove deletes the CA files <name>.pem and <name>.key.
func Remove(dir, name string) error {
	if err := os.Remove(filepath.Join(dir, name+".key")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(filepath.Join(dir, name+".pem")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func writeKey(path string, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("ca: %s must be mode 0600, is %o", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("ca: %s is not PEM", path)
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

// PEM returns the CA certificate.
func (c *CA) PEM() []byte { return c.certPEM }

// Fingerprint is the lowercase hex SHA-256 of the CA certificate DER (the value for --ca-pin sha256:<hex>).
func (c *CA) Fingerprint() string {
	h := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(h[:])
}

// Cert is the CA certificate.
func (c *CA) Cert() *x509.Certificate { return c.cert }

// SetSum names a set of CA certificates whatever their order or PEM layout: the SHA-256 over the sorted
// SHA-256 of each certificate. Agents report it, so the server sees which CAs a host trusts. It returns the
// certificates and refuses PEM that holds anything but CA certificates.
func SetSum(pemBytes []byte) (string, []*x509.Certificate, error) {
	var sums []string
	var certs []*x509.Certificate
	for rest := pemBytes; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return "", nil, errors.New("ca bundle: not a certificate: " + blk.Type)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return "", nil, err
		}
		if !c.IsCA {
			return "", nil, errors.New("ca bundle: certificate is not a CA")
		}
		h := sha256.Sum256(c.Raw)
		sums = append(sums, hex.EncodeToString(h[:]))
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return "", nil, errors.New("ca bundle: no certificate")
	}
	sort.Strings(sums)
	h := sha256.Sum256([]byte(strings.Join(sums, ",")))
	return hex.EncodeToString(h[:]), certs, nil
}

func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

// ServerCert returns the listener certificate, issuing it when absent, expiring within 30 days, signed
// by another CA (after a rotation), or when the SAN set changed. Files: server.pem, server.key in the CA directory.
func (c *CA) ServerCert(sans []string, now time.Time) (tls.Certificate, error) {
	certPath, keyPath := filepath.Join(c.dir, "server.pem"), filepath.Join(c.dir, "server.key")
	if kp, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if leaf, err := x509.ParseCertificate(kp.Certificate[0]); err == nil &&
			leaf.NotAfter.After(now.Add(30*24*time.Hour)) && sameSANs(leaf, sans) && leaf.CheckSignatureFrom(c.cert) == nil {
			if _, err := readKey(keyPath); err == nil {
				kp.Leaf = leaf
				kp.Certificate = [][]byte{kp.Certificate[0], c.cert.Raw} // leaf + CA: agents match their pin against the chain
				return kp, nil
			}
		}
	}
	return c.IssueServer(sans, now)
}

// IssueServer issues a new listener certificate for sans and replaces server.pem and server.key.
func (c *CA) IssueServer(sans []string, now time.Time) (tls.Certificate, error) {
	certPath, keyPath := filepath.Join(c.dir, "server.pem"), filepath.Join(c.dir, "server.key")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	sn, err := serial()
	if err != nil {
		return tls.Certificate{}, err
	}
	tpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: "pi-stone"},
		NotBefore:    now.Add(-backdate),
		NotAfter:     now.Add(serverCertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, s)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeKey(keyPath, key); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

func sameSANs(leaf *x509.Certificate, sans []string) bool {
	var have []string
	have = append(have, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		have = append(have, ip.String())
	}
	var want []string
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			s = ip.String()
		}
		want = append(want, s)
	}
	sort.Strings(have)
	sort.Strings(want)
	if len(have) != len(want) {
		return false
	}
	for i := range have {
		if have[i] != want[i] {
			return false
		}
	}
	return true
}

// IssueClient signs a client certificate for hostID from a CSR. Only the CSR public key is used:
// subject, SANs and extensions in the CSR are ignored. The certificate has CN=hostID, no SANs,
// the ClientAuth EKU only and a 24 hour lifetime.
func (c *CA) IssueClient(csrPEM []byte, hostID string, now time.Time) (certPEM []byte, notAfter time.Time, err error) {
	blk, _ := pem.Decode(csrPEM)
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return nil, time.Time{}, errors.New("csr is not a PEM CERTIFICATE REQUEST")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("bad csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, time.Time{}, fmt.Errorf("bad csr signature: %w", err)
	}
	switch pk := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pk.Curve != elliptic.P256() && pk.Curve != elliptic.P384() {
			return nil, time.Time{}, errors.New("csr key curve not allowed")
		}
	case ed25519.PublicKey:
	case *rsa.PublicKey:
		if pk.N.BitLen() < 2048 {
			return nil, time.Time{}, errors.New("csr rsa key too small")
		}
	default:
		return nil, time.Time{}, errors.New("csr key type not allowed")
	}
	sn, err := serial()
	if err != nil {
		return nil, time.Time{}, err
	}
	nb := now.Add(-backdate).UTC().Truncate(time.Second) // X.509 times have second precision
	tpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: hostID},
		NotBefore:    nb,
		NotAfter:     nb.Add(ClientCertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, csr.PublicKey, c.key)
	if err != nil {
		return nil, time.Time{}, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), tpl.NotAfter, nil
}
