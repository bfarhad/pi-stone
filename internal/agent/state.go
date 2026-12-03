package agent

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/ca"
)

const (
	fileKey   = "key.pem"
	fileCert  = "cert.pem"
	fileCA    = "ca.pem"
	fileEnrol = "enrollment.json"
	fileSeen  = "seen.log"
)

// Enrollment is the non-key identity data kept in the state dir (mode 0600).
type Enrollment struct {
	HostID           string `json:"host_id"`
	ServerURL        string `json:"server_url"`
	SigningKeyID     string `json:"signing_key_id"`
	SigningPublicKey []byte `json:"signing_public_key"`
	PollInterval     int    `json:"poll_interval_seconds"`
}

// State is the agent's private directory: key, certificate, pinned CA, signing key, seen job ids.
type State struct{ Dir string }

// OpenState creates the directory with mode 0700 (and tightens an existing one).
func OpenState(dir string) (*State, error) {
	if dir == "" {
		return nil, errors.New("state dir is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return &State{Dir: dir}, nil
}

func (s *State) path(n string) string { return filepath.Join(s.Dir, n) }

// writeFile writes atomically with mode 0600.
func (s *State) writeFile(name string, data []byte) error {
	f, err := os.CreateTemp(s.Dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path(name))
}

func (s *State) Enrolled() bool {
	_, err := os.Stat(s.path(fileEnrol))
	return err == nil
}

func (s *State) SaveIdentity(key *ecdsa.PrivateKey, certPEM, caPEM []byte, e Enrollment) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	j, _ := json.Marshal(e)
	for _, w := range []struct {
		n string
		d []byte
	}{
		{fileKey, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})},
		{fileCert, certPEM},
		{fileCA, caPEM},
		{fileEnrol, j}, // last: its presence marks "enrolled"
	} {
		if err := s.writeFile(w.n, w.d); err != nil {
			return err
		}
	}
	return nil
}

func (s *State) SaveCert(certPEM []byte) error { return s.writeFile(fileCert, certPEM) }

func (s *State) LoadEnrollment() (*Enrollment, error) {
	b, err := os.ReadFile(s.path(fileEnrol))
	if err != nil {
		return nil, fmt.Errorf("not enrolled (run `pi-stone-agent enroll`): %w", err)
	}
	var e Enrollment
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	if len(e.SigningPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("state: bad signing public key")
	}
	return &e, nil
}

func (s *State) LoadKey() (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(s.path(fileKey))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("state: bad key.pem")
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

// LoadCA returns the CAs the agent trusts for the server and their ca.SetSum.
func (s *State) LoadCA() (*x509.CertPool, string, error) {
	b, err := os.ReadFile(s.path(fileCA))
	if err != nil {
		return nil, "", err
	}
	sum, certs, err := ca.SetSum(b)
	if err != nil {
		return nil, "", fmt.Errorf("state: ca.pem: %w", err)
	}
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p, sum, nil
}

// SaveCA replaces the trusted CAs (after a CA rotation step).
func (s *State) SaveCA(bundlePEM []byte) error { return s.writeFile(fileCA, bundlePEM) }

// LoadTLSCert returns the client certificate with its leaf parsed.
func (s *State) LoadTLSCert() (*tls.Certificate, error) {
	k, err := os.ReadFile(s.path(fileKey))
	if err != nil {
		return nil, err
	}
	c, err := os.ReadFile(s.path(fileCert))
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(c, k)
	if err != nil {
		return nil, err
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	return &pair, err
}

// SeenStore persists job ids so a replayed job is refused even after a restart.
// Line format: "<job_id> <expires_unix>". Entries more than 2 minutes past expiry are
// dropped on load: such a job is refused as expired anyway.
type SeenStore struct {
	mu   sync.Mutex
	f    *os.File
	seen map[string]bool
}

func (s *State) OpenSeen(now time.Time) (*SeenStore, error) {
	p := s.path(fileSeen)
	st := &SeenStore{seen: map[string]bool{}}
	var keep []string
	if f, err := os.Open(p); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			id, exp, ok := strings.Cut(sc.Text(), " ")
			n, err := strconv.ParseInt(exp, 10, 64)
			if !ok || err != nil || time.Unix(n, 0).Add(2*time.Minute).Before(now) {
				continue
			}
			st.seen[id] = true
			keep = append(keep, sc.Text())
		}
		f.Close()
		if err := s.writeFile(fileSeen, []byte(strings.Join(append(keep, ""), "\n"))); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	st.f = f
	return st, nil
}

// Add records id; it returns false if the id was already seen. The line is synced before return.
func (st *SeenStore) Add(id string, expires time.Time) (bool, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.seen[id] {
		return false, nil
	}
	if strings.ContainsAny(id, " \n\r") {
		return false, errors.New("bad job id")
	}
	if _, err := fmt.Fprintf(st.f, "%s %d\n", id, expires.Unix()); err != nil {
		return false, err
	}
	if err := st.f.Sync(); err != nil {
		return false, err
	}
	st.seen[id] = true
	return true, nil
}

func (st *SeenStore) Close() error { return st.f.Close() }
