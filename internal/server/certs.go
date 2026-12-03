package server

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/bfarhad/pi-stone/internal/ca"
	"github.com/bfarhad/pi-stone/internal/config"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Certificates: the internal CA signs the agent listener certificate and every agent client certificate.
// A rotation replaces it without enrolling hosts again. Its state is the set of CA files in the data
// directory, so it survives a restart:
//
//	idle      ca.*                    one CA
//	staged    ca.* + ca-next.*        new CA made; the server trusts both; renewed client certs come from the new CA
//	switched  ca.* (new) + ca-old.*   the server certificate comes from the new CA; old client certs still work
//
// Retire deletes ca-old.* and goes back to idle. Agents get the trusted CAs when they renew (ca_bundle_pem)
// and report them on every poll (ca_sha256), so the dashboard shows per host whether the next step is safe.

type trust struct {
	active *ca.CA // signs the server certificate and enrollment certificates; its fingerprint is the install pin
	next   *ca.CA // staged only
	old    *ca.CA // switched only
	server tls.Certificate
	bundle []byte // PEM of every trusted CA, active first (enrollment checks the pin against the first)
	sum    string // ca.SetSum of bundle
	pool   *x509.CertPool
}

func (t *trust) stage() string {
	switch {
	case t.next != nil:
		return "staged"
	case t.old != nil:
		return "switched"
	}
	return "idle"
}

// issuer signs renewed client certificates: the newest CA.
func (t *trust) issuer() *ca.CA {
	if t.next != nil {
		return t.next
	}
	return t.active
}

func newTrust(active, next, old *ca.CA, server tls.Certificate) (*trust, error) {
	t := &trust{active: active, next: next, old: old, server: server, pool: x509.NewCertPool()}
	for _, c := range []*ca.CA{active, next, old} {
		if c != nil {
			t.bundle = append(t.bundle, c.PEM()...)
			t.pool.AddCert(c.Cert())
		}
	}
	var err error
	t.sum, _, err = ca.SetSum(t.bundle)
	return t, err
}

func (s *Server) tr() *trust { return s.trust.Load() }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// loadTrust reads the CA files. A step that stopped half way (crash, full disk) is finished or undone first:
// every file operation of a step leaves a state this function recognises.
func loadTrust(dir string, sans []string, now time.Time) (*trust, error) {
	has := func(name string) (all, any bool) {
		p, k := fileExists(filepath.Join(dir, name+".pem")), fileExists(filepath.Join(dir, name+".key"))
		return p && k, p || k
	}
	nextAll, nextAny := has("ca-next")
	oldAll, oldAny := has("ca-old")
	switch {
	case nextAny && oldAll: // switch stopped after the old CA was copied: move the new CA in
		for _, ext := range []string{".pem", ".key"} {
			if src := filepath.Join(dir, "ca-next"+ext); fileExists(src) {
				if err := os.Rename(src, filepath.Join(dir, "ca"+ext)); err != nil {
					return nil, err
				}
			}
		}
	case nextAny && !nextAll: // start stopped while writing the new CA: no host has seen it
		if err := ca.Remove(dir, "ca-next"); err != nil {
			return nil, err
		}
	}
	if oldAny && !oldAll { // switch stopped while copying, or retire while deleting
		if err := ca.Remove(dir, "ca-old"); err != nil {
			return nil, err
		}
	}
	active, err := ca.LoadOrCreate(dir, now)
	if err != nil {
		return nil, err
	}
	var next, old *ca.CA
	if ca.Exists(dir, "ca-next") {
		if next, err = ca.Load(dir, "ca-next"); err != nil {
			return nil, err
		}
	}
	if ca.Exists(dir, "ca-old") {
		if old, err = ca.Load(dir, "ca-old"); err != nil {
			return nil, err
		}
	}
	server, err := active.ServerCert(sans, now)
	if err != nil {
		return nil, err
	}
	return newTrust(active, next, old, server)
}

// ---- per-host progress

type caSeen struct {
	sum  string // ca.SetSum the agent reported; "" from agents older than 0.8.31
	root string // fingerprint of the CA that verified its client certificate
	at   time.Time
}

// noteCA records what a poll shows and says whether the agent should renew now: it trusts other CAs than the
// server or holds a certificate from an older CA. Agents that do not report (older builds) are never asked.
func (s *Server) noteCA(hostID, sum string, r *http.Request) bool {
	root := ""
	if ch := r.TLS.VerifiedChains; len(ch) > 0 && len(ch[0]) > 0 { // agentAuth checked a verified chain exists
		h := sha256.Sum256(ch[0][len(ch[0])-1].Raw)
		root = hex.EncodeToString(h[:])
	}
	s.caSeenMu.Lock()
	s.caSeen[hostID] = caSeen{sum: sum, root: root, at: s.now()}
	s.caSeenMu.Unlock()
	t := s.tr()
	return sum != "" && (sum != t.sum || root != t.issuer().Fingerprint())
}

type hostCA struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Agent     string    `json:"agent_version"`
	LastSeen  time.Time `json:"last_seen"`
	Reported  bool      `json:"reported"`    // polled since the server started
	Reports   bool      `json:"reports_ca"`  // the agent reports its CAs (0.8.31 or newer)
	TrustsAll bool      `json:"trusts_all"`  // trusts every CA the server trusts now
	CertOnNew bool      `json:"cert_on_new"` // client certificate from the newest CA
}

// hostsCA lists every host that is not revoked with its rotation progress.
func (s *Server) hostsCA(r *http.Request, t *trust) ([]hostCA, error) {
	newest := t.issuer().Fingerprint()
	var out []hostCA
	var after int64
	for {
		hs, err := s.st.ListHosts(r.Context(), store.HostFilter{}, after, 500)
		if err != nil {
			return nil, err
		}
		s.caSeenMu.Lock()
		for _, h := range hs {
			after = h.Seq
			if h.Revoked {
				continue
			}
			v, ok := s.caSeen[h.ID]
			out = append(out, hostCA{ID: h.ID, Name: h.Name, Agent: h.Facts.AgentVersion, LastSeen: h.LastSeen, Reported: ok,
				Reports: v.sum != "", TrustsAll: v.sum == t.sum, CertOnNew: ok && v.root == newest})
		}
		s.caSeenMu.Unlock()
		if len(hs) < 500 {
			return out, nil
		}
	}
}

// ---- API

// nextSANs are the certificate names with the saved settings, which the server uses at its next start, so a
// reissue after a change of server_cert_sans or agent.public_url needs no restart.
func (s *Server) nextSANs() []string {
	if ov, err := config.ReadOverrides(s.overridesPath()); err == nil {
		if c, err := s.cfg.Candidate(ov); err == nil {
			return certSANs(&c.Spec)
		}
	}
	return s.serverSANs()
}

func caInfo(c *ca.CA) map[string]any {
	if c == nil {
		return nil
	}
	x := c.Cert()
	return map[string]any{"fingerprint": c.Fingerprint(), "subject": x.Subject.String(), "not_before": x.NotBefore, "not_after": x.NotAfter}
}

func (s *Server) certificatesView(r *http.Request) (map[string]any, error) {
	t := s.tr()
	leaf := t.server.Leaf
	if leaf == nil {
		var err error
		if leaf, err = x509.ParseCertificate(t.server.Certificate[0]); err != nil {
			return nil, err
		}
	}
	sans := append([]string{}, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	h := sha256.Sum256(leaf.Raw)
	issuer := sha256.Sum256(t.server.Certificate[len(t.server.Certificate)-1])
	hosts, err := s.hostsCA(r, t)
	if err != nil {
		return nil, err
	}
	switchReady, retireReady := 0, 0
	for _, h := range hosts {
		if h.TrustsAll {
			switchReady++
			if h.CertOnNew {
				retireReady++
			}
		}
	}
	res := map[string]any{"stage": t.stage(), "active": caInfo(t.active), "next": caInfo(t.next), "old": caInfo(t.old),
		"server": map[string]any{"fingerprint": hex.EncodeToString(h[:]), "not_after": leaf.NotAfter, "sans": sans,
			"issuer": hex.EncodeToString(issuer[:]), "configured_sans": s.nextSANs()},
		"hosts": hosts, "switch_ready": switchReady, "retire_ready": retireReady}
	return res, nil
}

func (s *Server) getCertificates(w http.ResponseWriter, r *http.Request, a actor) error {
	v, err := s.certificatesView(r)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}

// reissueServerCert issues a new agent listener certificate from the active CA with the names of the saved settings.
// New connections use it at once; agents check it against the CAs they trust, which did not change.
func (s *Server) reissueServerCert(w http.ResponseWriter, r *http.Request, a actor) error {
	s.caMu.Lock()
	defer s.caMu.Unlock()
	t := s.tr()
	sans := s.nextSANs()
	server, err := t.active.IssueServer(sans, s.now())
	if err != nil {
		return err
	}
	nt, err := newTrust(t.active, t.next, t.old, server)
	if err != nil {
		return err
	}
	s.trust.Store(nt)
	if err := s.record(r.Context(), a, "certificate.reissue", "certificate:server", map[string]any{"sans": sans}); err != nil {
		return err
	}
	return s.getCertificates(w, r, a)
}

// rotateCA runs one rotation step: start, switch or retire. switch and retire refuse while a host is not
// ready, unless force is set: such a host can no longer connect and must be enrolled again.
func (s *Server) rotateCA(w http.ResponseWriter, r *http.Request, a actor) error {
	if a.MCP {
		return errf(http.StatusForbidden, "forbidden", "CA rotation steps are taken only in the dashboard")
	}
	var req struct {
		Step  string `json:"step"`
		Force bool   `json:"force"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	s.caMu.Lock()
	defer s.caMu.Unlock()
	t, dir, now := s.tr(), s.cfg.Spec.DataDir, s.now()
	notReady := func(ok func(hostCA) bool) ([]string, error) {
		hs, err := s.hostsCA(r, t)
		if err != nil {
			return nil, err
		}
		var ids []string
		for _, h := range hs {
			if !ok(h) {
				ids = append(ids, h.ID)
			}
		}
		return ids, nil
	}
	var nt *trust
	var waiting []string
	var err error
	switch req.Step {
	case "start":
		if t.stage() != "idle" {
			return conflict("a rotation is under way (" + t.stage() + ")")
		}
		next, err := ca.Create(dir, "ca-next", now)
		if err != nil {
			return err
		}
		nt, err = newTrust(t.active, next, nil, t.server)
		if err != nil {
			return err
		}
	case "switch":
		if t.stage() != "staged" {
			return conflict("switch needs a started rotation (stage is " + t.stage() + ")")
		}
		if waiting, err = notReady(func(h hostCA) bool { return h.TrustsAll }); err != nil {
			return err
		}
		if len(waiting) > 0 && !req.Force {
			return conflict(strconv.Itoa(len(waiting)) + " hosts do not trust the new CA yet: wait until they poll and renew, or force it (they must enroll again)")
		}
		if nt, err = s.switchCA(t, dir, now); err != nil {
			return err
		}
	case "retire":
		if t.stage() != "switched" {
			return conflict("retire needs a switched rotation (stage is " + t.stage() + ")")
		}
		if waiting, err = notReady(func(h hostCA) bool { return h.TrustsAll && h.CertOnNew }); err != nil {
			return err
		}
		if len(waiting) > 0 && !req.Force {
			return conflict(strconv.Itoa(len(waiting)) + " hosts still use a certificate from the old CA: wait until they renew, or force it (they must enroll again)")
		}
		if err := ca.Remove(dir, "ca-old"); err != nil {
			return err
		}
		if nt, err = newTrust(t.active, nil, nil, t.server); err != nil {
			return err
		}
	default:
		return invalid("step must be start, switch or retire")
	}
	s.trust.Store(nt)
	detail := map[string]any{"step": req.Step, "active": nt.active.Fingerprint()}
	if nt.next != nil {
		detail["next"] = nt.next.Fingerprint()
	}
	if len(waiting) > 0 {
		detail["forced_hosts"] = waiting
	}
	if err := s.record(r.Context(), a, "ca.rotate", "certificate:ca", detail); err != nil {
		return err
	}
	return s.getCertificates(w, r, a)
}

// switchCA makes the staged CA the active one. Order: copy ca.* to ca-old.*, then move ca-next.* over ca.*,
// then issue the server certificate from the new CA. loadTrust finishes the step after a crash at any point.
func (s *Server) switchCA(t *trust, dir string, now time.Time) (*trust, error) {
	for _, ext := range []string{".key", ".pem"} { // key first: a lone ca-old.pem is cleaned up as half done
		b, err := os.ReadFile(filepath.Join(dir, "ca"+ext))
		if err != nil {
			return nil, err
		}
		if err := writeAtomic(filepath.Join(dir, "ca-old"+ext), b); err != nil {
			return nil, err
		}
	}
	for _, ext := range []string{".pem", ".key"} {
		if err := os.Rename(filepath.Join(dir, "ca-next"+ext), filepath.Join(dir, "ca"+ext)); err != nil {
			return nil, err
		}
	}
	active, err := ca.Load(dir, "ca")
	if err != nil {
		return nil, err
	}
	old, err := ca.Load(dir, "ca-old")
	if err != nil {
		return nil, err
	}
	if active.Fingerprint() != t.next.Fingerprint() {
		return nil, errors.New("ca switch: the active CA is not the staged one")
	}
	server, err := active.IssueServer(s.nextSANs(), now)
	if err != nil {
		return nil, err
	}
	return newTrust(active, nil, old, server)
}
