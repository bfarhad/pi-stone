package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

const (
	piFetchTTL       = 10 * time.Minute    // the agent must start the fetch within this time
	piFetchGrace     = 2 * time.Minute     // an upload is still taken this long after the order expired
	piFetchMaxOpen   = 100                 // open fetches per server
	piTranscriptKeep = 30 * 24 * time.Hour // stored transcripts are deleted after this
	piTranscriptBody = 5 << 20             // upload limit; the agent stops at 4 MiB of records
)

// piFetch is an open transcript fetch. Open fetches live in memory only.
// shortcut: a server restart ends open fetches (GET answers 404), fine while a fetch lasts minutes; move to the store if that hurts.
type piFetch struct {
	store.PiTranscript // ids and who asked; no records yet
	State              string
	Expires            time.Time
	env                *proto.Envelope // handed to the agent once
}

type piFetches struct {
	mu   sync.Mutex
	open map[string]*piFetch
}

// prune drops fetches past their upload deadline. The caller holds mu.
func (p *piFetches) prune(now time.Time) {
	for id, f := range p.open {
		if now.After(f.Expires.Add(piFetchGrace)) {
			delete(p.open, id)
		}
	}
}

// createPiFetch is POST /v1/hosts/{id}/pi/sessions/{sid}/fetch with the body {"user": "..."} (user optional).
func (s *Server) createPiFetch(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		User string `json:"user"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &req); e != nil {
		return e
	}
	ctx := r.Context()
	sid := r.PathValue("sid")
	if !piSessionID.MatchString(sid) {
		return errf(http.StatusBadRequest, "bad_request", "bad session id")
	}
	h, err := s.st.GetHost(ctx, r.PathValue("id"))
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	switch {
	case h.Revoked:
		return conflict("host revoked")
	case h.Pending:
		return conflict("host pending approval")
	case hostOffline(h, now):
		return conflict("host offline")
	}
	ss, err := s.st.ListPiSessions(ctx, h.ID)
	if err != nil {
		return err
	}
	var match []store.PiSession
	for _, x := range ss {
		if x.ID == sid && (req.User == "" || x.User == req.User) {
			match = append(match, x)
		}
	}
	switch {
	case len(match) == 0:
		return notFound("pi session")
	case len(match) > 1:
		return errf(http.StatusBadRequest, "bad_request", "two accounts hold this session id: name the user")
	}
	user := match[0].User
	id := newID("pt_", 12)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	payload := proto.PiFetchPayload{FetchID: id, HostID: h.ID, User: user, SessionID: sid, NotBefore: now, Expires: now.Add(piFetchTTL), Nonce: hex.EncodeToString(nonce)}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	f := &piFetch{PiTranscript: store.PiTranscript{ID: id, HostID: h.ID, User: user, SessionID: sid, CreatedBy: a.String(), Created: now},
		State: "queued", Expires: payload.Expires, env: &proto.Envelope{Payload: raw, Signature: sign.Sign(s.signPriv, raw), KeyID: s.keyID}}
	if err := s.addPiFetch(f, now); err != nil {
		return err
	}
	// The audit holds ids only; the transcript never enters it.
	if err := s.record(ctx, a, "pi_session.fetch", "host:"+h.ID, map[string]any{"id": id, "host_id": h.ID, "user": user, "session_id": sid}); err != nil {
		return err
	}
	s.hub.notify(h.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "state": f.State})
	return nil
}

func (s *Server) addPiFetch(f *piFetch, now time.Time) error {
	p := &s.piFetch
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open == nil {
		p.open = map[string]*piFetch{}
	}
	p.prune(now)
	if len(p.open) >= piFetchMaxOpen {
		return errf(http.StatusTooManyRequests, "throttled", "too many open transcript fetches")
	}
	for _, o := range p.open {
		if o.HostID == f.HostID && o.User == f.User && o.SessionID == f.SessionID {
			return conflict("a fetch of this session is open (" + o.ID + ")")
		}
	}
	p.open[f.ID] = f
	return nil
}

// dispatchPiFetchesFor hands queued fetch orders of the host to its poll, each once.
func (s *Server) dispatchPiFetchesFor(hostID string) []proto.Envelope {
	p := &s.piFetch
	p.mu.Lock()
	defer p.mu.Unlock()
	now := s.now()
	var out []proto.Envelope
	for _, f := range p.open {
		if f.HostID == hostID && f.State == "queued" && now.Before(f.Expires) {
			out = append(out, *f.env)
			f.State, f.env = "sent", nil
		}
	}
	return out
}

// piFetchUpload is POST /agent/v1/pi/fetches/{id}: the redacted transcript, or why the host refused.
func (s *Server) piFetchUpload(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var t proto.PiTranscript
	if e := decodeJSON(w, r, piTranscriptBody, false, &t); e != nil {
		return e
	}
	id := r.PathValue("id")
	p := &s.piFetch
	p.mu.Lock()
	f, ok := p.open[id]
	var rec store.PiTranscript
	if ok {
		rec = f.PiTranscript
	}
	p.mu.Unlock()
	if !ok || rec.HostID != h.ID {
		return notFound("fetch")
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	rec.Done = now
	rec.Records, rec.Truncated, rec.Redactions, rec.Error = t.Records, t.Truncated, max(0, t.Redactions), cleanStr(t.Error, 200)
	if rec.Error != "" {
		rec.Records = nil
	}
	if err := s.st.PutPiTranscript(r.Context(), rec, now.Add(-piTranscriptKeep)); err != nil {
		return err
	}
	p.mu.Lock()
	delete(p.open, id)
	p.mu.Unlock()
	size := 0
	for _, x := range rec.Records {
		size += len(x)
	}
	if _, err := s.audit.Append(r.Context(), "host:"+h.ID, "pi_session.fetched", "host:"+h.ID, map[string]any{"id": id, "host_id": h.ID, "user": rec.User,
		"session_id": rec.SessionID, "records": len(rec.Records), "bytes": size, "redactions": rec.Redactions, "truncated": rec.Truncated, "error": rec.Error}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

// getPiTranscript is GET /v1/hosts/{id}/pi/transcripts/{fid}: state queued, sent, done or failed, with the records when done.
func (s *Server) getPiTranscript(w http.ResponseWriter, r *http.Request, a actor) error {
	hostID, id := r.PathValue("id"), r.PathValue("fid")
	p := &s.piFetch
	p.mu.Lock()
	p.prune(s.now())
	if f, ok := p.open[id]; ok && f.HostID == hostID {
		out := map[string]any{"id": f.ID, "host_id": f.HostID, "user": f.User, "session_id": f.SessionID, "created": f.Created, "state": f.State}
		p.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
		return nil
	}
	p.mu.Unlock()
	t, err := s.st.GetPiTranscript(r.Context(), hostID, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && s.now().Sub(t.Created) > piTranscriptKeep) {
		return notFound("transcript")
	}
	if err != nil {
		return err
	}
	state := "done"
	if t.Error != "" {
		state = "failed"
	}
	if err := s.record(r.Context(), a, "pi_session.read", "host:"+hostID, map[string]any{"id": id, "host_id": hostID, "user": t.User, "session_id": t.SessionID}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, struct {
		store.PiTranscript
		State string `json:"state"`
	}{t, state})
	return nil
}
