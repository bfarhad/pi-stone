package server

import (
	"net/http"
	"regexp"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

const piSessionsPerHost = 5000

var piSessionID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// piSessions is POST /agent/v1/pi/sessions: metadata of interactive pi sessions on the calling host.
// Untrusted display data: bounded here, never message content.
func (s *Server) piSessions(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var req proto.PiSessionsRequest
	if e := decodeJSON(w, r, agentBodyLimit, false, &req); e != nil {
		return e
	}
	if len(req.Sessions) > 500 {
		return errf(http.StatusBadRequest, "bad_request", "at most 500 sessions per request")
	}
	out := make([]proto.PiSession, 0, len(req.Sessions))
	for _, p := range req.Sessions {
		if p.User = cleanStr(p.User, 32); p.User == "" || !piSessionID.MatchString(p.ID) {
			return errf(http.StatusBadRequest, "bad_request", "each session needs a user and an id of 1 to 64 of A-Z a-z 0-9 . _ -")
		}
		out = append(out, sanitizePiSession(p))
	}
	if err := s.st.PutPiSessions(r.Context(), h.ID, out, piSessionsPerHost); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]int{"stored": len(out)})
	return nil
}

func sanitizePiSession(p proto.PiSession) proto.PiSession {
	ts := func(v string) string {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
		return ""
	}
	out := proto.PiSession{User: p.User, ID: p.ID, Name: cleanStr(p.Name, 200), Cwd: cleanStr(p.Cwd, 512), Created: ts(p.Created), Last: ts(p.Last),
		Input: max(0, p.Input), Output: max(0, p.Output), Cost: min(max(0, p.Cost), 1e9), Entries: max(0, p.Entries), Partial: p.Partial}
	for _, m := range p.Models {
		if m = cleanStr(m, 100); m != "" && len(out.Models) < 8 {
			out.Models = append(out.Models, m)
		}
	}
	for k, v := range p.Tools {
		if k = cleanStr(k, 64); k != "" && len(out.Tools) < 33 && v > 0 {
			if out.Tools == nil {
				out.Tools = map[string]int{}
			}
			out.Tools[k] = v
		}
	}
	return out
}

// listPiSessions is GET /v1/hosts/{id}/pi/sessions, newest first.
func (s *Server) listPiSessions(w http.ResponseWriter, r *http.Request, _ actor) error {
	id := r.PathValue("id")
	if _, err := s.st.GetHost(r.Context(), id); err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	l, err := s.st.ListPiSessions(r.Context(), id)
	if err != nil {
		return err
	}
	if l == nil {
		l = []store.PiSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": l})
	return nil
}
