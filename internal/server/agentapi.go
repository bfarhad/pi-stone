package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

const (
	agentBodyLimit = 256 << 10
	// heartbeatBodyLimit fits a package inventory (up to 6000 packages) next to the pending list.
	heartbeatBodyLimit = 1 << 20
	pollRecheck        = 5 * time.Second // safety net; normal wake-ups come from the hub
)

type agentHandler func(w http.ResponseWriter, r *http.Request, h store.Host) error

func (s *Server) agentMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /agent/v1/enroll", func(w http.ResponseWriter, r *http.Request) {
		if err := s.enroll(w, r); err != nil {
			s.fail(w, err)
		}
	})
	h := func(pattern string, fn agentHandler) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			host, err := s.agentAuth(r)
			if err == nil {
				err = fn(w, r, host)
			}
			if err != nil {
				s.fail(w, err)
			}
		})
	}
	h("POST /agent/v1/renew", s.renew)
	h("POST /agent/v1/heartbeat", s.heartbeat)
	h("POST /agent/v1/pi/sessions", s.piSessions)
	h("POST /agent/v1/pi/fetches/{id}", s.piFetchUpload)
	h("POST /agent/v1/poll", s.poll)
	h("POST /agent/v1/jobs/{id}/result", s.result)
	h("POST /agent/v1/jobs/{id}/progress", s.jobProgress)
	h("POST /agent/v1/runs/{id}/events", s.runEvents)
	h("GET /agent/v1/recipes", s.agentRecipes)
	h("GET /agent/v1/agent-binary", s.agentBinary)
	h("POST /agent/v1/runs/{id}/proposals", s.proposeRun)
	h("GET /agent/v1/runs/{id}/proposals/{pid}", s.getProposal)
	h("POST /agent/v1/runs/{id}/drafts", s.draftRun)
	mux.HandleFunc("GET /install/{token}", s.installScript)
	mux.HandleFunc("GET /install/bin/{name}", s.installBinary)
	h("POST /agent/v1/llm/chat/completions", s.llmChat)
	h("GET /agent/v1/llm/models", s.llmModels)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	return mux
}

// agentAuth identifies the host from the verified client certificate (CN = host id). A request
// without a certificate is 401; a known but revoked host is 403.
func (s *Server) agentAuth(r *http.Request) (store.Host, error) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return store.Host{}, errUnauthorized
	}
	h, err := s.st.GetHost(r.Context(), r.TLS.PeerCertificates[0].Subject.CommonName)
	if err != nil {
		if err == store.ErrNotFound {
			return store.Host{}, errUnauthorized
		}
		return store.Host{}, err
	}
	if h.Revoked {
		return store.Host{}, errf(http.StatusForbidden, "forbidden", "host is revoked")
	}
	return h, nil
}

func cleanStr(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s)
	out, _ := cutUTF8(s, max)
	return out
}

// sanitizeFacts bounds and cleans agent-supplied facts. They are untrusted display data, but they
// also feed the central gate (os family, runtimes), so shapes are restricted.
func sanitizeFacts(f proto.Facts) proto.Facts {
	switch f.OSFamily {
	case "debian", "rhel", "suse", "alpine", "darwin", "windows", "freebsd", "other":
	default:
		f.OSFamily = "other"
	}
	out := proto.Facts{
		Hostname: cleanStr(f.Hostname, 253), OSFamily: f.OSFamily, OSName: cleanStr(f.OSName, 128), OSVersion: cleanStr(f.OSVersion, 64),
		Arch: cleanStr(f.Arch, 32), Kernel: cleanStr(f.Kernel, 128), PackageManager: cleanStr(f.PackageManager, 32),
		InitSystem: cleanStr(f.InitSystem, 32), AgentVersion: cleanStr(f.AgentVersion, 64), Fingerprint: cleanStr(f.Fingerprint, 512),
		Runtimes: map[string]string{},
	}
	for k, v := range f.Runtimes {
		if len(out.Runtimes) >= 16 {
			break
		}
		if k = cleanStr(k, 32); k != "" {
			out.Runtimes[k] = cleanStr(v, 64)
		}
	}
	for _, p := range f.Pi {
		if len(out.Pi) >= 64 {
			break
		}
		if p.User = cleanStr(p.User, 32); p.User != "" {
			out.Pi = append(out.Pi, sanitizePi(p))
		}
	}
	return out
}

var piWarnings = map[string]bool{"symlink": true, "type": true, "owner": true, "size": true, "parse": true, "limit": true, "timeout": true}

// sanitizePi bounds one reported pi install. Names are display data from users' home directories.
func sanitizePi(p proto.PiInstall) proto.PiInstall {
	list := func(xs []string, n int) []string {
		var out []string
		for _, x := range xs {
			if len(out) >= 32 {
				break
			}
			if x = cleanStr(x, n); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	out := proto.PiInstall{User: p.User, Version: cleanStr(p.Version, 64), Drift: p.Drift, Providers: list(p.Providers, 100),
		AuthFile: p.AuthFile, Packages: list(p.Packages, 256), Sessions: max(0, min(p.Sessions, 10000)), Managed: p.Managed}
	if t, err := time.Parse(time.RFC3339, p.LastSession); err == nil {
		out.LastSession = t.UTC().Format(time.RFC3339)
	}
	for _, w := range p.Warnings {
		if piWarnings[w] && len(out.Warnings) < len(piWarnings) {
			out.Warnings = append(out.Warnings, w)
		}
	}
	return out
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) error {
	ip := clientIP(r)
	if s.enrollTh.blocked(ip) {
		return errThrottled
	}
	var req proto.EnrollRequest
	if e := decodeJSON(w, r, agentBodyLimit, false, &req); e != nil {
		return e
	}
	if req.Token == "" || req.CSRPEM == "" {
		return errf(http.StatusBadRequest, "bad_request", "token and csr_pem are required")
	}
	ctx := r.Context()
	now := s.now()
	// Validate the CSR and sign before consuming the token, so a malformed CSR does not burn it.
	hostID := newID("h-", 10)
	t := s.tr()
	certPEM, _, err := t.active.IssueClient([]byte(req.CSRPEM), hostID, now) // pinned enrollment trusts the active CA
	if err != nil {
		return errf(http.StatusBadRequest, "bad_request", err.Error())
	}
	et, err := s.st.ConsumeEnrollToken(ctx, hashSecret(req.Token), now)
	if err != nil {
		if err == store.ErrNotFound {
			s.enrollTh.fail(ip)
			return errUnauthorized
		}
		return err
	}
	facts := sanitizeFacts(req.Facts)
	labels := map[string]string{}
	for k, v := range et.Labels {
		labels[k] = v
	}
	name := facts.Hostname
	if name == "" {
		name = hostID
	}
	ts := now.UTC().Truncate(time.Microsecond)
	host, err := s.st.CreateHost(ctx, store.Host{ID: hostID, Name: name, Labels: labels, Facts: facts, LastSeen: ts, Enrolled: ts, EnrolledVia: et.ID, Pending: et.Approval == "manual"})
	if err != nil {
		return err
	}
	tokenActor := "enroll_token:" + et.ID
	if _, err := s.audit.Append(ctx, tokenActor, "enroll_token.use", "enroll_token:"+et.ID, map[string]any{"id": et.ID, "uses_left": et.UsesLeft}); err != nil {
		return err
	}
	if _, err := s.audit.Append(ctx, tokenActor, "host.enroll", "host:"+hostID, map[string]any{"id": hostID, "name": name, "pending": et.Approval == "manual"}); err != nil {
		return err
	}
	if !host.Pending {
		s.factsJob(ctx, host) // a pending host gets it when approved
	}
	writeJSON(w, http.StatusOK, proto.EnrollResponse{
		HostID: hostID, ClientCertPEM: string(certPEM), CAPEM: string(t.bundle), // active CA first: the pin checks it
		SigningKeyID: s.keyID, SigningPublicKey: []byte(s.signPub), PollIntervalSecond: int(s.pollInterval / time.Second),
	})
	return nil
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var req proto.RenewRequest
	if e := decodeJSON(w, r, agentBodyLimit, false, &req); e != nil {
		return e
	}
	t := s.tr()
	certPEM, _, err := t.issuer().IssueClient([]byte(req.CSRPEM), h.ID, s.now())
	if err != nil {
		return errf(http.StatusBadRequest, "bad_request", err.Error())
	}
	if _, err := s.audit.Append(r.Context(), "host:"+h.ID, "host.renew", "host:"+h.ID, map[string]any{"id": h.ID}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, proto.RenewResponse{ClientCertPEM: string(certPEM), CABundlePEM: string(t.bundle)})
	return nil
}

func (s *Server) heartbeat(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var req proto.HeartbeatRequest
	if e := decodeJSON(w, r, heartbeatBodyLimit, false, &req); e != nil {
		return e
	}
	facts := sanitizeFacts(req.Facts)
	s.live.addLog(h.ID, cleanLog(req.Log, s.now().UTC()))
	_, err := s.st.UpdateHost(r.Context(), h.ID, func(h *store.Host) error {
		h.Facts = facts
		h.LastSeen = s.now().UTC().Truncate(time.Microsecond)
		if req.Updates != nil {
			h.Updates = cleanUpdates(req.Updates, h.LastSeen)
		}
		if u := cleanUsage(req.Usage); u != nil {
			h.Usage = u
			s.live.addUsage(h.ID, h.LastSeen, *u)
		}
		return nil
	})
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

// poll blocks up to the poll timeout for queued jobs. A host has one open poll: a newer one ends
// the older with an empty list.
func (s *Server) poll(w http.ResponseWriter, r *http.Request, h store.Host) error {
	ctx := r.Context()
	var req proto.PollRequest
	if e := decodeJSON(w, r, agentBodyLimit, false, &req); e != nil {
		return e
	}
	renew := s.noteCA(h.ID, req.CASHA256, r)
	e := s.hub.register(h.ID)
	defer s.hub.unregister(h.ID, e)
	if _, err := s.st.UpdateHost(ctx, h.ID, func(h *store.Host) error {
		h.LastSeen = s.now().UTC().Truncate(time.Microsecond)
		return nil
	}); err != nil {
		return err
	}
	timeout := time.NewTimer(s.pollTimeout)
	defer timeout.Stop()
	recheck := time.NewTicker(pollRecheck)
	defer recheck.Stop()
	for {
		envs, err := s.dispatchFor(ctx, h.ID)
		if err != nil {
			return err
		}
		runs, err := s.dispatchRunsFor(ctx, h.ID)
		if err != nil {
			return err
		}
		fetches := s.dispatchPiFetchesFor(h.ID)
		if len(envs) > 0 || len(runs) > 0 || len(fetches) > 0 {
			if envs == nil {
				envs = []proto.Envelope{}
			}
			writeJSON(w, 200, proto.PollResponse{Jobs: envs, Runs: runs, Fetches: fetches, RenewCert: renew})
			return nil
		}
		select {
		case <-e.wake:
		case <-recheck.C:
		case <-e.superseded:
			return s.emptyPoll(w, renew)
		case <-timeout.C:
			return s.emptyPoll(w, renew)
		case <-s.closing:
			return s.emptyPoll(w, renew)
		case <-ctx.Done():
			return nil
		}
	}
}

func (s *Server) result(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var res proto.Result
	if e := decodeJSON(w, r, resultBodyLimit, false, &res); e != nil {
		return e
	}
	if err := s.completeJob(r.Context(), h.ID, r.PathValue("id"), res); err != nil {
		if err == store.ErrNotFound {
			return notFound("job")
		}
		return err
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) emptyPoll(w http.ResponseWriter, renew bool) error {
	writeJSON(w, 200, proto.PollResponse{Jobs: []proto.Envelope{}, RenewCert: renew})
	return nil
}
