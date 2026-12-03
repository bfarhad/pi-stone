package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const maxResponse = 16 << 20

// httpError is a non-2xx answer from the server.
type httpError struct {
	Status int
	Msg    string
}

func (e *httpError) Error() string { return fmt.Sprintf("server answered %d: %s", e.Status, e.Msg) }

type apiClient struct {
	base string
	hc   *http.Client
}

func parseServerURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("server URL must be https://host:port, got %q", s)
	}
	return u, nil
}

// post sends in as JSON and decodes a 2xx answer into out (out may be nil). It never logs bodies.
func (c *apiClient) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, bytes.NewReader(body), out)
}

// get decodes a 2xx answer into out.
func (c *apiClient) get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c *apiClient) do(ctx context.Context, method, path string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var eb proto.ErrorBody
		msg := strings.TrimSpace(string(b))
		if json.Unmarshal(b, &eb) == nil && eb.Error.Message != "" {
			msg = eb.Error.Code + ": " + eb.Error.Message
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return &httpError{resp.StatusCode, msg}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

func newCSR(key *ecdsa.PrivateKey, cn string) (string, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn}, SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P256(), rand.Reader) }

// ParsePin parses "sha256:<hex>" (colons inside the hex are tolerated).
func ParsePin(s string) ([]byte, error) {
	h, ok := strings.CutPrefix(strings.TrimSpace(s), "sha256:")
	if !ok {
		return nil, errors.New("pin must look like sha256:<64 hex chars>")
	}
	b, err := hex.DecodeString(strings.ReplaceAll(h, ":", ""))
	if err != nil || len(b) != sha256.Size {
		return nil, errors.New("pin must look like sha256:<64 hex chars>")
	}
	return b, nil
}

// pinnedTLS builds a TLS config that accepts the server only if its chain verifies against a
// CA whose DER SHA-256 equals pin. The CA is taken from caPEM when given, otherwise it must be
// sent by the server in the handshake chain.
func pinnedTLS(host string, pin []byte, caPEM []byte) (*tls.Config, error) {
	var anchor *x509.Certificate
	if caPEM != nil {
		blk, _ := pem.Decode(caPEM)
		if blk == nil {
			return nil, errors.New("CA file is not PEM")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		if h := sha256.Sum256(c.Raw); !bytes.Equal(h[:], pin) {
			return nil, errors.New("CA file does not match the pin")
		}
		anchor = c
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the full check below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			var certs []*x509.Certificate
			for _, r := range raw {
				c, err := x509.ParseCertificate(r)
				if err != nil {
					return err
				}
				certs = append(certs, c)
				if h := sha256.Sum256(c.Raw); anchor == nil && bytes.Equal(h[:], pin) {
					anchor = c
				}
			}
			if len(certs) == 0 || anchor == nil {
				return errors.New("server did not present a CA matching the pin")
			}
			roots, inter := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(anchor)
			for _, c := range certs[1:] {
				inter.AddCert(c)
			}
			_, err := certs[0].Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: inter, DNSName: host,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		},
	}, nil
}

// EnrollOptions are the inputs of `pi-stone-agent enroll`.
type EnrollOptions struct {
	Server               string
	Token                string // single-use secret; never logged or stored
	CAPin                string // sha256:<hex>
	CAFile               string // optional PEM of the CA; its hash must equal CAPin
	InsecureFirstContact bool
	StateDir             string
	Log                  *slog.Logger
}

// Enroll generates a key and CSR, exchanges the token for a certificate and stores the identity.
func Enroll(ctx context.Context, o EnrollOptions) (string, error) {
	log := orDiscard(o.Log)
	if o.Token == "" {
		return "", errors.New("enroll: token is required")
	}
	if o.CAPin == "" && !o.InsecureFirstContact {
		return "", errors.New("enroll: refusing to trust the server without --ca-pin sha256:<hex> (or pass --insecure-first-contact to accept the risk of a man-in-the-middle at first contact)")
	}
	u, err := parseServerURL(o.Server)
	if err != nil {
		return "", err
	}
	st, err := OpenState(o.StateDir)
	if err != nil {
		return "", err
	}
	if st.Enrolled() {
		return "", fmt.Errorf("enroll: %s is already enrolled; remove it to enroll again", o.StateDir)
	}
	var tc *tls.Config
	var pin []byte
	if o.CAPin != "" {
		if pin, err = ParsePin(o.CAPin); err != nil {
			return "", err
		}
		var caPEM []byte
		if o.CAFile != "" {
			if caPEM, err = os.ReadFile(o.CAFile); err != nil {
				return "", err
			}
		}
		if tc, err = pinnedTLS(u.Hostname(), pin, caPEM); err != nil {
			return "", err
		}
	} else {
		log.Warn("insecure first contact: the server certificate is NOT verified; the CA it returns becomes the pinned CA")
		tc = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	}
	key, err := newKey()
	if err != nil {
		return "", err
	}
	facts := CollectFacts(detectRuntimes())
	csr, err := newCSR(key, facts.Hostname)
	if err != nil {
		return "", err
	}
	cl := &apiClient{base: strings.TrimRight(u.String(), "/"), hc: &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil},
	}}
	defer cl.hc.CloseIdleConnections()
	var resp proto.EnrollResponse
	if err := cl.post(ctx, "/agent/v1/enroll", proto.EnrollRequest{Token: o.Token, CSRPEM: csr, Facts: facts}, &resp); err != nil {
		return "", fmt.Errorf("enroll: %w", err)
	}
	if err := checkEnrollResponse(&resp, key, pin); err != nil {
		return "", fmt.Errorf("enroll: bad server answer: %w", err)
	}
	err = st.SaveIdentity(key, []byte(resp.ClientCertPEM), []byte(resp.CAPEM), Enrollment{
		HostID: resp.HostID, ServerURL: cl.base, SigningKeyID: resp.SigningKeyID,
		SigningPublicKey: resp.SigningPublicKey, PollInterval: resp.PollIntervalSecond,
	})
	if err != nil {
		return "", err
	}
	log.Info("enrolled", "host_id", resp.HostID, "state_dir", o.StateDir)
	return resp.HostID, nil
}

// checkEnrollResponse validates what the server returned before anything is stored.
func checkEnrollResponse(r *proto.EnrollResponse, key *ecdsa.PrivateKey, pin []byte) error {
	caBlk, _ := pem.Decode([]byte(r.CAPEM))
	certBlk, _ := pem.Decode([]byte(r.ClientCertPEM))
	if caBlk == nil || certBlk == nil {
		return errors.New("missing certificate")
	}
	ca, err := x509.ParseCertificate(caBlk.Bytes)
	if err != nil {
		return err
	}
	if h := sha256.Sum256(ca.Raw); pin != nil && !bytes.Equal(h[:], pin) {
		return errors.New("returned CA does not match the pin")
	}
	leaf, err := x509.ParseCertificate(certBlk.Bytes)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("client certificate: %w", err)
	}
	if pk, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pk.Equal(&key.PublicKey) {
		return errors.New("client certificate is for a different key")
	}
	if r.HostID == "" || leaf.Subject.CommonName != r.HostID {
		return errors.New("certificate CN does not match host id")
	}
	if len(r.SigningPublicKey) != 32 {
		return errors.New("bad signing public key")
	}
	return nil
}
