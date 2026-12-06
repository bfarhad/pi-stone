package server

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/audit"
	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/recipe"
	"github.com/bfarhad/pi-stone/internal/store"
)

// actor is who made a request: an API token, or a signed-in user (User set, Session is the cookie hash).
type actor struct {
	ID, Name string
	User     bool
	MCP      bool // a scoped token calling through /mcp
	Session  string
}

func (a actor) String() string {
	if a.ID == systemActorID { // pi-stone itself (built-in recipes); token ids start with tok_
		return systemActorID
	}
	if a.User {
		return "user:" + a.Name
	}
	if a.MCP {
		return "mcp:" + a.ID
	}
	return "token:" + a.ID
}

// via names where an acknowledgement came from, for the audit: an MCP client or the dashboard.
func (a actor) via() string {
	if a.MCP {
		return "mcp"
	}
	return "dashboard"
}

type opHandler func(w http.ResponseWriter, r *http.Request, a actor) error

func (s *Server) operatorMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", s.handleReady)
	h := func(pattern string, fn opHandler) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			a, err := s.authenticate(r)
			if err == nil {
				err = fn(w, r, a)
			}
			if err != nil {
				s.fail(w, err)
			}
		})
	}
	mux.Handle("GET /ui/", uiHandler())
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui/", http.StatusFound) })
	mux.HandleFunc("POST /v1/login", func(w http.ResponseWriter, r *http.Request) {
		if err := s.login(w, r); err != nil {
			s.fail(w, err)
		}
	})
	mux.HandleFunc("POST /v1/logout", func(w http.ResponseWriter, r *http.Request) {
		if err := s.logout(w, r); err != nil {
			s.fail(w, err)
		}
	})
	h("GET /v1/me", s.me)
	h("POST /v1/me/password", s.changePassword)
	h("POST /v1/users", s.createUser)
	h("GET /v1/users", s.listUsers)
	h("PATCH /v1/users/{id}", s.renameUser)
	h("POST /v1/users/{id}/password", s.resetPassword)
	h("DELETE /v1/users/{id}", s.deleteUser)
	h("POST /v1/tokens", s.createToken)
	h("GET /v1/tokens", s.listTokens)
	h("PATCH /v1/tokens/{id}", s.renameToken)
	h("DELETE /v1/tokens/{id}", s.revokeToken)
	h("POST /v1/mcp/tokens", s.createMCPToken)
	h("GET /v1/settings", s.getSettings)
	h("PUT /v1/settings", s.putSettings)
	h("PUT /v1/settings/tunnel-token", s.putTunnelToken)
	h("GET /v1/certificates", s.getCertificates)
	h("POST /v1/certificates/server/reissue", s.reissueServerCert)
	h("POST /v1/certificates/rotation", s.rotateCA)
	h("POST /v1/server/restart", s.restartServer)
	mux.HandleFunc("/mcp", s.handleMCP)
	// Install links also work here, so an edge proxy or tunnel needs only the operator listener.
	mux.HandleFunc("GET /install/{token}", s.installScript)
	mux.HandleFunc("GET /install/bin/{name}", s.installBinary)
	h("GET /v1/version", s.getVersion)
	h("GET /v1/enroll-info", s.enrollInfo)
	h("POST /v1/install-links", s.createInstallLink)
	h("POST /v1/enroll-tokens", s.createEnrollToken)
	h("GET /v1/enroll-tokens", s.listEnrollTokens)
	h("DELETE /v1/enroll-tokens/{id}", s.deleteEnrollToken)
	h("GET /v1/hosts", s.listHosts)
	h("GET /v1/hosts/{id}", s.getHost)
	h("GET /v1/hosts/{id}/pi/sessions", s.listPiSessions)
	h("POST /v1/hosts/{id}/pi/sessions/{sid}/fetch", s.createPiFetch)
	h("GET /v1/hosts/{id}/pi/transcripts/{fid}", s.getPiTranscript)
	h("PATCH /v1/hosts/{id}", s.patchHost)
	h("DELETE /v1/hosts/{id}", s.deleteHost)
	h("POST /v1/hosts/{id}/approve", s.approveHost)
	h("POST /v1/hosts/{id}/revoke", s.revokeHostHandler)
	h("GET /v1/hosts/{id}/agent-log", s.getAgentLog)
	h("GET /v1/hosts/{id}/usage", s.getHostUsage)
	h("PUT /v1/recipes", s.putRecipe)
	h("GET /v1/recipes", s.listRecipes)
	h("GET /v1/recipes/{name}", s.getRecipe)
	h("POST /v1/recipes/{name}/versions/{v}/promote", s.promoteRecipe)
	h("DELETE /v1/recipes/{name}", s.deleteRecipe)
	h("POST /v1/jobs", s.createJobsHandler)
	h("POST /v1/jobs/plan", s.planJobsHandler)
	h("GET /v1/jobs", s.listJobs)
	h("GET /v1/jobs/{id}", s.getJob)
	h("GET /v1/metrics", s.getMetrics)
	h("GET /v1/patching", s.getPatching)
	h("POST /v1/jobs/{id}/cancel", s.cancelJobHandler)
	h("POST /v1/schedules", s.createSchedule)
	h("GET /v1/schedules", s.listSchedules)
	h("PATCH /v1/schedules/{id}", s.patchSchedule)
	h("DELETE /v1/schedules/{id}", s.deleteSchedule)
	h("POST /v1/schedules/{id}/run", s.runScheduleNow)
	h("POST /v1/ai-runs", s.createAIRun)
	h("GET /v1/ai-runs", s.listAIRuns)
	h("GET /v1/ai-runs/options", s.aiRunOptions)
	h("GET /v1/ai-runs/{id}", s.getAIRun)
	h("GET /v1/ai-runs/{id}/events", s.aiRunEvents)
	h("POST /v1/ai-runs/{id}/cancel", s.cancelAIRun)
	h("GET /v1/llm/provider", s.getProvider)
	h("PUT /v1/llm/provider", s.putProvider)
	h("DELETE /v1/llm/provider", s.deleteProvider)
	h("POST /v1/llm/provider/test", s.testProvider)
	h("POST /v1/llm/provider/models", s.addModel)
	h("PATCH /v1/llm/provider/models", s.renameModel)
	h("DELETE /v1/llm/provider/models", s.removeModel)
	h("POST /v1/llm/provider/models/test", s.testModel)
	h("POST /v1/ai-runs/{id}/proposals/{pid}/approve", s.approveProposal)
	h("POST /v1/ai-runs/{id}/approve-all", s.approveAll)
	h("POST /v1/ai-runs/{id}/proposals/{pid}/reject", s.rejectProposal)
	h("POST /v1/ai-runs/{id}/drafts/{did}/save", s.saveDraft)
	h("POST /v1/ai-runs/{id}/drafts/{did}/discard", s.discardDraft)
	h("GET /v1/usage", s.listUsage)
	h("GET /v1/audit", s.listAudit)
	h("GET /v1/audit/verify", s.verifyAudit)
	// Unknown /v1 paths still need a token so the API does not reveal its shape.
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.authenticate(r); err != nil {
			s.fail(w, err)
			return
		}
		s.fail(w, notFound("endpoint"))
	})
	return mux
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.st.Ping(ctx); err != nil {
		s.log.Warn("not ready", "err", err.Error())
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

const usedEvery = time.Minute

// touchUsed stamps "last used" on a token or user, at most once a minute each, so a busy client is not a write per request.
// It is a convenience for the dashboard: a failure is logged and never fails the request.
func (s *Server) touchUsed(ctx context.Context, kind, id string) {
	now := s.now()
	key := kind + ":" + id
	s.usedMu.Lock()
	if s.used == nil {
		s.used = map[string]time.Time{}
	}
	if last, ok := s.used[key]; ok && now.Sub(last) < usedEvery {
		s.usedMu.Unlock()
		return
	}
	s.used[key] = now
	s.usedMu.Unlock()
	at := now.UTC().Truncate(time.Microsecond)
	var err error
	if kind == "token" {
		err = s.st.TouchToken(ctx, id, at)
	} else {
		_, err = s.st.UpdateUser(ctx, id, func(u *store.User) error { u.LastUsed = at; return nil })
	}
	if err != nil && !errors.Is(err, store.ErrUnsupported) && !errors.Is(err, store.ErrNotFound) {
		s.log.Warn("last-used stamp not stored", "kind", kind, "err", err.Error())
	}
}

// authenticate checks the bearer token, then the session cookie. Failures are counted per source address and throttled.
func (s *Server) authenticate(r *http.Request) (actor, error) {
	ip := clientIP(r)
	if s.authTh.blocked(ip) {
		return actor{}, errThrottled
	}
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		if t, err := s.st.TokenByHash(r.Context(), hashSecret(strings.TrimSpace(h[len(prefix):]))); err == nil {
			if len(t.Scopes) > 0 {
				return actor{}, errf(http.StatusForbidden, "forbidden", "this token is for /mcp only")
			}
			s.touchUsed(r.Context(), "token", t.ID)
			return actor{ID: t.ID, Name: t.Name}, nil
		} else if err != store.ErrNotFound {
			return actor{}, err
		}
	}
	if a, ok, err := s.sessionActor(r); err != nil {
		return actor{}, err
	} else if ok {
		// A browser sends the cookie on its own, so a state change needs a header a cross-site form cannot set.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) == "" {
			return actor{}, errf(http.StatusForbidden, "forbidden", "missing "+csrfHeader+" header")
		}
		s.touchUsed(r.Context(), "user", a.ID)
		return a, nil
	}
	s.authTh.fail(ip)
	return actor{}, errUnauthorized
}

func (s *Server) record(ctx context.Context, a actor, action, target string, detail any) error {
	_, err := s.audit.Append(ctx, a.String(), action, target, detail)
	return err
}

// ---- tokens

func validName(n string) bool {
	return n != "" && len(n) <= 64 && !strings.ContainsFunc(n, func(r rune) bool { return r < 32 || r == 127 })
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Name string `json:"name"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	if !validName(req.Name) {
		return invalid("name is required (1 to 64 printable characters)")
	}
	val := newSecret("isk_")
	t := store.Token{ID: newID("tok_", 8), Name: req.Name, Hash: hashSecret(val), Created: s.now().UTC().Truncate(time.Microsecond)}
	if err := s.st.CreateToken(r.Context(), t); err != nil {
		return err
	}
	// Audit detail: id and name only, never the value.
	if err := s.record(r.Context(), a, "token.create", "token:"+t.ID, map[string]any{"id": t.ID, "name": t.Name}); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": t.ID, "name": t.Name, "token": val})
	return nil
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, _ actor) error {
	ts, err := s.st.ListTokens(r.Context())
	if err != nil {
		return err
	}
	type item struct {
		ID       string    `json:"id"`
		Name     string    `json:"name"`
		Created  time.Time `json:"created"`
		LastUsed time.Time `json:"last_used"`
		Scopes   []string  `json:"scopes,omitempty"`
	}
	items := make([]item, len(ts))
	for i, t := range ts {
		items[i] = item{t.ID, t.Name, t.Created, t.LastUsed, t.Scopes}
	}
	writeJSON(w, 200, map[string]any{"items": items})
	return nil
}

func (s *Server) renameToken(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Name string `json:"name"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	if !validName(req.Name) {
		return invalid("name is required (1 to 64 printable characters)")
	}
	id := r.PathValue("id")
	if err := s.st.RenameToken(r.Context(), id, req.Name); err != nil {
		if err == store.ErrNotFound {
			return notFound("token")
		}
		return err
	}
	if err := s.record(r.Context(), a, "token.rename", "token:"+id, map[string]any{"id": id, "name": req.Name}); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"id": id, "name": req.Name})
	return nil
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.PathValue("id")
	if err := s.st.RevokeToken(r.Context(), id); err != nil {
		if err == store.ErrNotFound {
			return notFound("token")
		}
		return err
	}
	if err := s.record(r.Context(), a, "token.revoke", "token:"+id, map[string]any{"id": id}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// getVersion reports the build the server runs; the dashboard shows it in the header.
func (s *Server) getVersion(w http.ResponseWriter, r *http.Request, _ actor) error {
	v, c := s.opts.Version, s.opts.Commit
	if v == "" {
		v = "dev"
	}
	if c == "" {
		c = "unknown"
	}
	writeJSON(w, 200, map[string]any{"version": v, "commit": c, "refresh_seconds": s.uiRefresh.Load()})
	return nil
}

// ---- enrollment

func (s *Server) enrollInfo(w http.ResponseWriter, r *http.Request, _ actor) error {
	rt := s.cfg.Spec.Routing
	t := s.tr()
	out := map[string]any{"ca_sha256": t.active.Fingerprint(), "ca_pem": string(t.bundle), "agent_url": s.cfg.Spec.AgentURL(),
		"routing": map[string]any{"mode": rt.Mode, "public_url": rt.PublicURL}}
	if rt.Mode == "tunnel" {
		out["routing"].(map[string]any)["tunnel"] = s.tunnel.snapshot()
	}
	writeJSON(w, 200, out)
	return nil
}

var labelRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._/-]{0,62}[A-Za-z0-9])?$`)

func validLabels(l map[string]string) *apiError {
	if len(l) > 50 {
		return invalid("at most 50 labels")
	}
	for k, v := range l {
		if !labelRe.MatchString(k) {
			return invalid("invalid label key " + strconv.Quote(truncStr(k, 40)))
		}
		if v != "" && !labelRe.MatchString(v) {
			return invalid("invalid label value for " + k)
		}
	}
	return nil
}

func (s *Server) createEnrollToken(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		TTLSeconds int               `json:"ttl_seconds"`
		Uses       int               `json:"uses"`
		Labels     map[string]string `json:"labels"`
		Approval   string            `json:"approval"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = 3600
	}
	if req.TTLSeconds < 1 || req.TTLSeconds > 86400 {
		return invalid("ttl_seconds must be 1 to 86400")
	}
	if req.Uses == 0 {
		req.Uses = 1
	}
	if req.Uses < 1 || req.Uses > 1000 {
		return invalid("uses must be 1 to 1000")
	}
	if e := validLabels(req.Labels); e != nil {
		return e
	}
	approval, e := validApproval(req.Approval)
	if e != nil {
		return e
	}
	t, val, err := s.newEnrollToken(r.Context(), a, "enroll_token.create", req.TTLSeconds, req.Uses, req.Labels, approval)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": t.ID, "token": val, "expires": t.Expires})
	return nil
}

// newEnrollToken stores a hashed enrollment token and audits it. The value is returned once.
// validApproval accepts "", "auto" and "manual"; it returns the value to store ("" means automatic).
func validApproval(v string) (string, *apiError) {
	switch v {
	case "", "auto":
		return "", nil
	case "manual":
		return "manual", nil
	}
	return "", invalid(`approval must be "auto" or "manual"`)
}

func (s *Server) newEnrollToken(ctx context.Context, a actor, action string, ttlSeconds, uses int, labels map[string]string, approval string) (store.EnrollToken, string, error) {
	now := s.now().UTC().Truncate(time.Microsecond)
	val := newSecret("ist_")
	t := store.EnrollToken{ID: newID("enr_", 8), Hash: hashSecret(val), Created: now, Expires: now.Add(time.Duration(ttlSeconds) * time.Second), UsesLeft: uses, Labels: labels, Approval: approval}
	if t.Labels == nil {
		t.Labels = map[string]string{}
	}
	if err := s.st.CreateEnrollToken(ctx, t); err != nil {
		return t, "", err
	}
	err := s.record(ctx, a, action, "enroll_token:"+t.ID,
		map[string]any{"id": t.ID, "uses": uses, "ttl_seconds": ttlSeconds, "labels": t.Labels, "approval": approvalName(approval)})
	return t, val, err
}

// ---- hosts

func approvalName(a string) string {
	if a == "" {
		return "auto"
	}
	return a
}

type hostView struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Labels   map[string]string `json:"labels"`
	Status   string            `json:"status"`
	Revoked  bool              `json:"revoked"`
	LastSeen time.Time         `json:"last_seen"`
	Facts    proto.Facts       `json:"facts"`
	Notes    string            `json:"notes"`
	// EnrolledVia is the enroll token or install link the host used.
	EnrolledVia string `json:"enrolled_via"`
	// Usage is the latest resource reading; as old as last_seen.
	Usage *proto.Usage `json:"usage,omitempty"`
}

func (s *Server) hostView(h store.Host) hostView {
	status := "offline"
	switch {
	case h.Pending && !h.Revoked:
		status = "pending"
	case !h.Revoked && s.now().Sub(h.LastSeen) <= 3*s.pollInterval:
		status = "online"
	}
	if h.Labels == nil {
		h.Labels = map[string]string{}
	}
	return hostView{h.ID, h.Name, h.Labels, status, h.Revoked, h.LastSeen, h.Facts, h.Notes, h.EnrolledVia, h.Usage}
}

func (s *Server) listHosts(w http.ResponseWriter, r *http.Request, _ actor) error {
	limit, after, e := page(r)
	if e != nil {
		return e
	}
	var f store.HostFilter
	if l := r.URL.Query().Get("label"); l != "" {
		k, v, has := strings.Cut(l, "=")
		f = store.HostFilter{LabelKey: k, LabelValue: v, HasValue: has}
	}
	f.EnrolledVia = r.URL.Query().Get("enrolled_via")
	hs, err := s.st.ListHosts(r.Context(), f, after, limit+1)
	if err != nil {
		return err
	}
	resp := map[string]any{}
	if len(hs) > limit {
		hs = hs[:limit]
		resp["next_cursor"] = strconv.FormatInt(hs[limit-1].Seq, 10)
	}
	items := make([]hostView, len(hs))
	for i, h := range hs {
		items[i] = s.hostView(h)
	}
	resp["items"] = items
	writeJSON(w, 200, resp)
	return nil
}

func (s *Server) getHost(w http.ResponseWriter, r *http.Request, _ actor) error {
	h, err := s.st.GetHost(r.Context(), r.PathValue("id"))
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	writeJSON(w, 200, s.hostView(h))
	return nil
}

var nameRe = regexp.MustCompile(`^[^\x00-\x1f\x7f]{1,100}$`)

const notesMax = 2000

func (s *Server) patchHost(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Name   *string            `json:"name"`
		Labels *map[string]string `json:"labels"`
		Notes  *string            `json:"notes"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	if req.Name == nil && req.Labels == nil && req.Notes == nil {
		return invalid("send at least one of name, labels, notes")
	}
	if req.Name != nil {
		*req.Name = strings.TrimSpace(*req.Name)
		if !nameRe.MatchString(*req.Name) {
			return invalid("name must be 1 to 100 printable characters")
		}
	}
	if req.Labels != nil {
		if *req.Labels == nil {
			*req.Labels = map[string]string{}
		}
		if e := validLabels(*req.Labels); e != nil {
			return e
		}
	}
	if req.Notes != nil && (len(*req.Notes) > notesMax || !utf8.ValidString(*req.Notes)) {
		return invalid("notes must be valid text of at most 2000 bytes")
	}
	id := r.PathValue("id")
	changed := []string{}
	h, err := s.st.UpdateHost(r.Context(), id, func(h *store.Host) error {
		if req.Name != nil {
			h.Name = *req.Name
			changed = append(changed, "name")
		}
		if req.Labels != nil {
			h.Labels = *req.Labels
			changed = append(changed, "labels")
		}
		if req.Notes != nil {
			h.Notes = *req.Notes
			changed = append(changed, "notes")
		}
		return nil
	})
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	detail := map[string]any{"id": id, "changed": changed}
	if req.Name != nil {
		detail["name"] = h.Name
	}
	if req.Labels != nil {
		detail["labels"] = h.Labels
	}
	if err := s.record(r.Context(), a, "host.update", "host:"+id, detail); err != nil {
		return err
	}
	writeJSON(w, 200, s.hostView(h))
	return nil
}

// deleteHost removes a revoked host. Its jobs and audit entries keep the id.
func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.PathValue("id")
	h, err := s.st.GetHost(r.Context(), id)
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	if !h.Revoked {
		return conflict("revoke the host before deleting it")
	}
	if err := s.st.DeleteHost(r.Context(), id); err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	if err := s.record(r.Context(), a, "host.delete", "host:"+id, map[string]any{"id": id, "name": h.Name}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type enrollTokenView struct {
	ID       string            `json:"id"`
	Created  time.Time         `json:"created"`
	Expires  time.Time         `json:"expires"`
	UsesLeft int               `json:"uses_left"`
	Labels   map[string]string `json:"labels"`
	Status   string            `json:"status"` // active, used or expired
	Approval string            `json:"approval"`
}

// listEnrollTokens never returns a token value or its hash.
func (s *Server) listEnrollTokens(w http.ResponseWriter, r *http.Request, _ actor) error {
	ts, err := s.st.ListEnrollTokens(r.Context())
	if err != nil {
		return err
	}
	now := s.now()
	items := make([]enrollTokenView, len(ts))
	for i, t := range ts {
		st := "active"
		switch {
		case t.UsesLeft <= 0:
			st = "used"
		case !now.Before(t.Expires):
			st = "expired"
		}
		if t.Labels == nil {
			t.Labels = map[string]string{}
		}
		items[i] = enrollTokenView{t.ID, t.Created, t.Expires, t.UsesLeft, t.Labels, st, approvalName(t.Approval)}
	}
	writeJSON(w, 200, map[string]any{"items": items})
	return nil
}

func (s *Server) deleteEnrollToken(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.PathValue("id")
	if err := s.st.DeleteEnrollToken(r.Context(), id); err != nil {
		if err == store.ErrNotFound {
			return notFound("enroll token")
		}
		return err
	}
	if err := s.record(r.Context(), a, "enroll_token.delete", "enroll_token:"+id, map[string]any{"id": id}); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// approveHost lets a pending host receive jobs. Rejecting a pending host is the normal revoke.
func (s *Server) approveHost(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.PathValue("id")
	h, err := s.st.UpdateHost(r.Context(), id, func(h *store.Host) error {
		if h.Revoked {
			return conflict("host is revoked")
		}
		if !h.Pending {
			return conflict("host is not waiting for approval")
		}
		h.Pending = false
		return nil
	})
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	if err := s.record(r.Context(), a, "host.approve", "host:"+id, map[string]any{"id": id, "name": h.Name}); err != nil {
		return err
	}
	s.factsJob(r.Context(), h)
	s.hub.notify(id)
	writeJSON(w, 200, s.hostView(h))
	return nil
}

func (s *Server) revokeHostHandler(w http.ResponseWriter, r *http.Request, a actor) error {
	h, err := s.revokeHost(r.Context(), a.String(), r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, s.hostView(h))
	return nil
}

// ---- recipes

var yamlTypes = map[string]bool{"application/yaml": true, "text/yaml": true, "application/x-yaml": true, "text/x-yaml": true, "text/plain": true, "": true}

// addRecipe lints the YAML and stores it as a new draft version, audited as recipe.submit. extra goes into the audit detail.
func (s *Server) addRecipe(ctx context.Context, a actor, body []byte, extra map[string]any) (store.RecipeVersion, bool, error) {
	c, fs := recipe.Compile(body)
	if len(fs) > 0 {
		msg, _ := cutUTF8(recipe.JoinFindings(fs), 8192)
		return store.RecipeVersion{}, false, errf(http.StatusUnprocessableEntity, "lint_failed", msg)
	}
	kind := ""
	if c.Recipe.Kind == recipe.KindScaffold {
		kind = recipe.KindScaffold
	}
	switch old, err := s.st.GetRecipeVersion(ctx, c.Recipe.Metadata.Name, 0); {
	case err == nil && old.Kind != kind:
		return store.RecipeVersion{}, false, conflict(old.Name + " is already a " + kindName(old.Kind) + ": give the " + kindName(kind) + " another name")
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return store.RecipeVersion{}, false, err
	}
	cells := make([]store.CellSum, len(c.Cells))
	for i, cs := range c.Cells {
		cells[i] = store.CellSum{ID: cs.ID, Sha256: cs.Sha256}
	}
	rv, created, err := s.st.AddRecipeVersion(ctx, store.RecipeVersion{
		Name: c.Recipe.Metadata.Name, Kind: kind, Status: store.RecipeDraft, Checksum: c.Checksum, YAML: string(body), Cells: cells,
		Created: s.now().UTC().Truncate(time.Microsecond),
	})
	if err != nil {
		return rv, false, err
	}
	if created {
		d := map[string]any{"name": rv.Name, "version": rv.Version, "checksum": rv.Checksum}
		for k, v := range extra {
			d[k] = v
		}
		if err := s.record(ctx, a, "recipe.submit", "recipe:"+rv.Name, d); err != nil {
			return rv, created, err
		}
	}
	return rv, created, nil
}

func kindName(k string) string {
	if k == recipe.KindScaffold {
		return "scaffold"
	}
	return "recipe"
}

func (s *Server) putRecipe(w http.ResponseWriter, r *http.Request, a actor) error {
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]))
	if !yamlTypes[ct] {
		return errf(http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/yaml")
	}
	r.Body = http.MaxBytesReader(w, r.Body, recipeBodyLimit)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return bodyErr(err)
	}
	rv, created, err := s.addRecipe(r.Context(), a, body, nil)
	if err != nil {
		return err
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]any{"name": rv.Name, "version": rv.Version, "status": rv.Status, "cells": rv.Cells})
	return nil
}

func (s *Server) listRecipes(w http.ResponseWriter, r *http.Request, _ actor) error {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return errf(http.StatusBadRequest, "bad_request", "limit must be 1 to 200")
		}
		limit = n
	}
	rs, err := s.st.ListRecipes(r.Context(), r.URL.Query().Get("cursor"), limit+1) // cursor: last recipe name
	if err != nil {
		return err
	}
	resp := map[string]any{}
	if len(rs) > limit {
		rs = rs[:limit]
		resp["next_cursor"] = rs[limit-1].Name
	}
	if rs == nil {
		rs = []store.RecipeSummary{}
	}
	resp["items"] = rs
	writeJSON(w, 200, resp)
	return nil
}

func (s *Server) getRecipe(w http.ResponseWriter, r *http.Request, _ actor) error {
	ver := 0
	if v := r.URL.Query().Get("version"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return errf(http.StatusBadRequest, "bad_request", "invalid version")
		}
		ver = n
	}
	rv, err := s.st.GetRecipeVersion(r.Context(), r.PathValue("name"), ver)
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("recipe")
		}
		return err
	}
	writeJSON(w, 200, map[string]any{"name": rv.Name, "version": rv.Version, "status": rv.Status, "yaml": rv.YAML, "cells": rv.Cells})
	return nil
}

// deleteRecipe is DELETE /v1/recipes/{name}: every version goes. Refused for a built-in recipe (it comes back at the next
// start), one a schedule uses, and one with jobs not finished. Old jobs keep their name@version label; a new recipe with the
// same name starts at version 1 again.
func (s *Server) deleteRecipe(w http.ResponseWriter, r *http.Request, a actor) error {
	ctx, name := r.Context(), r.PathValue("name")
	rv, err := s.st.GetRecipeVersion(ctx, name, 0)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("recipe")
		}
		return err
	}
	if _, err := fs.Stat(builtinFS, "builtin/"+name+".recipe.yaml"); err == nil {
		return conflict("a built-in recipe cannot be deleted: deprecate it, or pause or delete its schedule")
	}
	scs, err := s.st.ListSchedules(ctx)
	if err != nil && !errors.Is(err, store.ErrUnsupported) {
		return err
	}
	for _, sc := range scs {
		if sc.Recipe == name {
			return conflict("schedule " + sc.Name + " uses this recipe: delete the schedule first")
		}
	}
	for _, st := range []string{store.JobQueued, store.JobDispatched, store.JobRunning} {
		js, err := s.st.ListJobs(ctx, store.JobFilter{State: st}, 0, 0) // shortcut: reads every unfinished job; fine while they are few
		if err != nil {
			return err
		}
		for _, j := range js {
			if j.Recipe.Name == name {
				return conflict("job " + j.ID + " of this recipe is " + st + ": wait for it or cancel it")
			}
		}
	}
	if err := s.st.DeleteRecipe(ctx, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("recipe")
		}
		return err
	}
	if err := s.record(ctx, a, "recipe.delete", "recipe:"+name, map[string]any{"name": name, "versions": rv.Version, "status": rv.Status}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": name})
	return nil
}

var nextStatus = map[string]string{store.RecipeDraft: store.RecipeCandidate, store.RecipeCandidate: store.RecipeVerified, store.RecipeVerified: store.RecipeApproved}

func (s *Server) promoteRecipe(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		To string `json:"to"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	switch req.To {
	case store.RecipeCandidate, store.RecipeVerified, store.RecipeApproved, store.RecipeDeprecated:
	default:
		return invalid("to must be candidate, verified, approved or deprecated")
	}
	ver, err := strconv.Atoi(r.PathValue("v"))
	if err != nil || ver < 1 {
		return errf(http.StatusBadRequest, "bad_request", "invalid version")
	}
	var from string
	rv, err := s.st.UpdateRecipeStatus(r.Context(), r.PathValue("name"), ver, func(rv *store.RecipeVersion) error {
		from = rv.Status
		ok := req.To == store.RecipeDeprecated && rv.Status != store.RecipeDeprecated || nextStatus[rv.Status] == req.To
		if !ok {
			return conflict("cannot promote " + rv.Status + " to " + req.To)
		}
		rv.Status = req.To
		return nil
	})
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("recipe version")
		}
		return err
	}
	if err := s.record(r.Context(), a, "recipe.promote", "recipe:"+rv.Name, map[string]any{"name": rv.Name, "version": rv.Version, "from": from, "to": rv.Status}); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"name": rv.Name, "version": rv.Version, "status": rv.Status})
	return nil
}

// ---- jobs

type jobView struct {
	ID        string             `json:"id"`
	HostID    string             `json:"host_id"`
	Recipe    proto.RecipeRef    `json:"recipe"`
	Phase     string             `json:"phase"`
	State     string             `json:"state"`
	DryRun    bool               `json:"dry_run"`
	Params    map[string]string  `json:"params"`
	CreatedBy string             `json:"created_by"`
	Created   time.Time          `json:"created"`
	History   []store.Transition `json:"history"`
	Result    *proto.Result      `json:"result,omitempty"`
	Wait      string             `json:"wait,omitempty"`
	Scaffold  *store.ScaffoldRef `json:"scaffold,omitempty"`
	Live      *liveOut           `json:"live,omitempty"` // output so far of the running cell (GET /v1/jobs/{id} only)
}

func viewJob(j store.Job) jobView {
	if j.Params == nil {
		j.Params = map[string]string{}
	}
	return jobView{ID: j.ID, HostID: j.HostID, Recipe: j.Recipe, Phase: j.Phase, State: j.State, DryRun: j.DryRun, Params: j.Params,
		CreatedBy: j.CreatedBy, Created: j.Created, History: j.History, Result: j.Result, Wait: j.Wait, Scaffold: j.Scaffold}
}

func (s *Server) createJobsHandler(w http.ResponseWriter, r *http.Request, a actor) error {
	var req createJobRequest
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	if a.MCP {
		req.AckVia = "mcp" // the audit names the MCP client, whatever it sent
	}
	req.verifiedOnly = a.MCP
	jobs, err := s.createJobs(r.Context(), a.String(), req)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"jobs": jobs})
	return nil
}

func (s *Server) planJobsHandler(w http.ResponseWriter, r *http.Request, a actor) error {
	var req createJobRequest
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	req.verifiedOnly = a.MCP
	plan, err := s.planJobs(r.Context(), req)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, plan)
	return nil
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request, _ actor) error {
	limit, after, e := page(r)
	if e != nil {
		return e
	}
	q := r.URL.Query()
	if o := q.Get("order"); o != "" && o != "asc" && o != "desc" {
		return errf(http.StatusBadRequest, "bad_request", "order must be asc or desc")
	}
	f := store.JobFilter{HostID: q.Get("host"), State: q.Get("state"), Desc: q.Get("order") == "desc"}
	js, err := s.st.ListJobs(r.Context(), f, after, limit+1)
	if err != nil {
		return err
	}
	resp := map[string]any{}
	if len(js) > limit {
		js = js[:limit]
		resp["next_cursor"] = strconv.FormatInt(js[limit-1].Seq, 10)
	}
	items := make([]jobView, len(js))
	for i, j := range js {
		items[i] = viewJob(j)
	}
	resp["items"] = items
	writeJSON(w, 200, resp)
	return nil
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request, _ actor) error {
	j, err := s.st.GetJob(r.Context(), r.PathValue("id"))
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("job")
		}
		return err
	}
	v := viewJob(j)
	if o, ok := s.live.job(j.ID); ok && j.State == "dispatched" {
		v.Live = &o
	}
	writeJSON(w, 200, v)
	return nil
}

func (s *Server) cancelJobHandler(w http.ResponseWriter, r *http.Request, a actor) error {
	j, err := s.cancelJob(r.Context(), a.String(), r.PathValue("id"), "")
	if err != nil {
		return err
	}
	writeJSON(w, 200, viewJob(j))
	return nil
}

// ---- audit

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, _ actor) error {
	limit, after, e := page(r)
	if e != nil {
		return e
	}
	es, err := s.st.ListAudit(r.Context(), after, limit+1)
	if err != nil {
		return err
	}
	resp := map[string]any{}
	if len(es) > limit {
		es = es[:limit]
		resp["next_cursor"] = strconv.FormatInt(es[limit-1].Seq, 10)
	}
	if es == nil {
		es = []store.AuditEntry{}
	}
	resp["items"] = es
	writeJSON(w, 200, resp)
	return nil
}

func (s *Server) verifyAudit(w http.ResponseWriter, r *http.Request, _ actor) error {
	res, err := audit.Verify(r.Context(), s.st)
	if err != nil {
		return err
	}
	writeJSON(w, 200, res)
	return nil
}
