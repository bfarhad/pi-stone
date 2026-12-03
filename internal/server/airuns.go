package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

// AI runs: an operator asks one host to run pi with a prompt. The order is signed like a job; the
// agent runs pi against the LLM gateway and posts the pi records back, which are kept as the
// transcript. One run at a time per host.
const (
	aiPromptMax    = 8000
	aiStartTTL     = 10 * time.Minute // a queued run not taken in this time expires
	aiRunMax       = 30 * time.Minute // a running run with no end after this is failed (agent lost)
	aiEventsMax    = 4 << 20          // stored transcript bytes per run
	aiEventsBody   = 1 << 20          // one events post
	aiEventsPerPos = 500
	aiRetention    = 30 * 24 * time.Hour // ended runs and their transcripts are deleted after this
)

type aiRunView struct {
	ID          string         `json:"id"`
	HostID      string         `json:"host_id"`
	Prompt      string         `json:"prompt"`
	Model       string         `json:"model"`
	State       string         `json:"state"`
	Reason      string         `json:"reason,omitempty"`
	CreatedBy   string         `json:"created_by"`
	Created     time.Time      `json:"created"`
	Started     time.Time      `json:"started"`
	Ended       time.Time      `json:"ended"`
	Events      int            `json:"events"`
	Truncated   bool           `json:"truncated"`
	Proposals   []proposalView `json:"proposals"`
	Drafts      []draftView    `json:"drafts"`
	RecipeDraft bool           `json:"recipe_draft"`
	Free        bool           `json:"free"`
}

func viewAIRun(r store.AIRun) aiRunView {
	return aiRunView{r.ID, r.HostID, r.Prompt, r.Model, r.State, r.Reason, r.CreatedBy, r.Created, r.Started, r.Ended, r.Events, r.Truncated, viewProposals(r.Proposals), viewDrafts(r.Drafts, true), r.DraftOK, r.Free}
}

// freeWarning is the answer to a free-mode run without ack_risk.
const freeWarning = "Free mode: pi runs the shell commands it writes and the recipes it picks on this host as root, without asking you first. " +
	"There is no sandbox. You run them at your own risk. Send ack_risk true to accept."

func aiTerminal(state string) bool {
	return state == store.AIRunSucceeded || state == store.AIRunFailed || state == store.AIRunCancelled || state == store.AIRunExpired
}

func (s *Server) createAIRun(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		HostID      string `json:"host_id"`
		Prompt      string `json:"prompt"`
		Model       string `json:"model"`
		RecipeDraft bool   `json:"recipe_draft"` // let the model hand over a recipe; off by default
		Free        bool   `json:"free"`         // pi's proposals and commands run without asking; needs ai.commands any
		AckRisk     bool   `json:"ack_risk"`     // the person accepted the free-mode warning
	}
	if e := decodeJSON(w, r, 64<<10, true, &req); e != nil {
		return e
	}
	llm := s.llmEff()
	if !llm.Enabled() {
		return conflict("the LLM gateway is not configured on this server")
	}
	if req.HostID == "" {
		return invalid("host_id is required")
	}
	if req.Prompt == "" || len(req.Prompt) > aiPromptMax || !utf8.ValidString(req.Prompt) {
		return invalid(fmt.Sprintf("prompt must be valid text of 1 to %d bytes", aiPromptMax))
	}
	if req.Model == "" && len(llm.Models) > 0 {
		req.Model = llm.Models[0]
	}
	ok := false
	for _, m := range llm.Models {
		ok = ok || m == req.Model
	}
	if !ok {
		return invalid("model must be one of the models the gateway offers")
	}
	if req.Free {
		switch {
		case !s.aiAny.Load():
			return conflict("free mode needs the ai.commands setting to be any")
		case !req.AckRisk:
			return errf(http.StatusConflict, "ack_required", freeWarning)
		}
	}
	ctx := r.Context()
	h, err := s.st.GetHost(ctx, req.HostID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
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
	s.runMu.Lock() // one run per host: the check and the create must not interleave
	defer s.runMu.Unlock()
	active, err := s.st.AIRunsByState(ctx, h.ID, store.AIRunQueued, store.AIRunRunning)
	if err != nil {
		return err
	}
	if len(active) > 0 {
		return conflict("this host already has an AI run (" + active[0].ID + ")")
	}
	id := newID("run_", 12)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	payload := proto.RunPayload{RunID: id, HostID: h.ID, Prompt: req.Prompt, Model: req.Model, RecipeDraft: req.RecipeDraft, Commands: s.aiAny.Load(), NotBefore: now, Expires: now.Add(aiStartTTL), Nonce: hex.EncodeToString(nonce)}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	run := store.AIRun{ID: id, HostID: h.ID, Prompt: req.Prompt, Model: req.Model, DraftOK: req.RecipeDraft, Free: req.Free, FreeBy: map[bool]string{true: a.String()}[req.Free], State: store.AIRunQueued, CreatedBy: a.String(), Created: now, Expires: payload.Expires,
		Envelope: &proto.Envelope{Payload: raw, Signature: sign.Sign(s.signPriv, raw), KeyID: s.keyID}}
	if err := s.st.CreateAIRun(ctx, run); err != nil {
		return err
	}
	// The audit entry holds ids, the model and the prompt size: the prompt itself stays in the run.
	if err := s.record(ctx, a, "ai_run.create", "ai_run:"+id, map[string]any{"id": id, "host_id": h.ID, "model": req.Model, "prompt_bytes": len(req.Prompt), "recipe_draft": req.RecipeDraft, "free": req.Free}); err != nil {
		return err
	}
	s.hub.notify(h.ID)
	writeJSON(w, http.StatusCreated, viewAIRun(run))
	return nil
}

// aiRunOptions tells clients whether runs can be ordered and with which models.
func (s *Server) aiRunOptions(w http.ResponseWriter, _ *http.Request, _ actor) error {
	llm := s.llmEff()
	models := llm.Models
	if models == nil {
		models = []string{}
	}
	names := map[string]string{} // display names of models, where given
	for k, v := range llm.Aliases {
		names[k] = v
	}
	writeJSON(w, 200, map[string]any{"enabled": llm.Enabled(), "models": models, "names": names, "prompt_max": aiPromptMax})
	return nil
}

func (s *Server) listAIRuns(w http.ResponseWriter, r *http.Request, _ actor) error {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return errf(http.StatusBadRequest, "bad_request", "limit must be 1 to 200")
		}
		limit = n
	}
	rs, err := s.st.ListAIRuns(r.Context(), store.AIRunFilter{HostID: r.URL.Query().Get("host"), State: r.URL.Query().Get("state")}, limit)
	if err != nil {
		return err
	}
	items := make([]aiRunView, len(rs))
	for i, x := range rs {
		items[i] = viewAIRun(x)
		items[i].Drafts = viewDrafts(x.Drafts, false) // the list does not carry the YAML
	}
	writeJSON(w, 200, map[string]any{"items": items})
	return nil
}

func (s *Server) getAIRun(w http.ResponseWriter, r *http.Request, _ actor) error {
	run, err := s.st.GetAIRun(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	writeJSON(w, 200, viewAIRun(run))
	return nil
}

// mcpEventsPage caps one ai_runs_events answer, so it fits an MCP client's tool result (Claude Code: 25k tokens).
const mcpEventsPage = 40 << 10

// aiRunEvents returns the transcript records after `after`. They are model and VM output: untrusted text.
// For an MCP client each record is slimmed and a page stops near mcpEventsPage; `next` is the `after` of the next page.
func (s *Server) aiRunEvents(w http.ResponseWriter, r *http.Request, a actor) error {
	after, limit := 0, 200
	for name, dst := range map[string]*int{"after": &after, "limit": &limit} {
		if v := r.URL.Query().Get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || (name == "limit" && (n < 1 || n > 1000)) {
				return errf(http.StatusBadRequest, "bad_request", "invalid "+name)
			}
			*dst = n
		}
	}
	evs, err := s.st.RunEvents(r.Context(), r.PathValue("id"), after, limit)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	if evs == nil {
		evs = []store.RunEvent{}
	}
	if !a.MCP {
		writeJSON(w, 200, map[string]any{"items": evs})
		return nil
	}
	out, size := []store.RunEvent{}, 0
	for _, e := range evs {
		e.Record = slimRecord(e.Record)
		if n := len(e.Record); n > mcpEventsPage/2 { // one big record (a long tool output) must not hide `next`
			var t struct {
				Type string `json:"type"`
			}
			json.Unmarshal(e.Record, &t)
			head, _ := cutUTF8(string(e.Record), 4<<10)
			e.Record, _ = json.Marshal(map[string]any{"type": t.Type, "cut_bytes": n, "head": head})
		}
		if size += len(e.Record) + 64; size > mcpEventsPage && len(out) > 0 { // 64: seq, time and JSON around a record
			break
		}
		out = append(out, e)
	}
	next := after
	if len(out) > 0 {
		next = out[len(out)-1].Seq
	}
	writeJSON(w, 200, map[string]any{"items": out, "next": next, "more": len(out) < len(evs) || len(evs) == limit})
	return nil
}

// slimRecord drops what a pi message_update repeats on every delta: the whole message so far ("message" and
// "assistantMessageEvent.partial"). The delta itself stays. Other records, and records that do not parse, pass as they are.
func slimRecord(rec json.RawMessage) json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(rec, &m) != nil || string(m["type"]) != `"message_update"` {
		return rec
	}
	delete(m, "message")
	var ev map[string]json.RawMessage
	if json.Unmarshal(m["assistantMessageEvent"], &ev) == nil && ev != nil {
		delete(ev, "partial")
		m["assistantMessageEvent"], _ = json.Marshal(ev)
	}
	b, err := json.Marshal(m)
	if err != nil {
		return rec
	}
	return b
}

func (s *Server) cancelAIRun(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.PathValue("id")
	run, err := s.st.UpdateAIRun(r.Context(), id, func(x *store.AIRun) error {
		if aiTerminal(x.State) {
			return conflict("the run already ended (" + x.State + ")")
		}
		x.State, x.Reason, x.Envelope = store.AIRunCancelled, "cancelled by "+a.String(), nil
		x.Ended = s.now().UTC().Truncate(time.Microsecond)
		closeProposals(x, x.Ended)
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	if err := s.record(r.Context(), a, "ai_run.cancel", "ai_run:"+id, map[string]any{"id": id}); err != nil {
		return err
	}
	writeJSON(w, 200, viewAIRun(run))
	return nil
}

// dispatchRunsFor hands the host its oldest queued run, if it has none running. Runs past their
// start window become expired instead.
func (s *Server) dispatchRunsFor(ctx context.Context, hostID string) ([]proto.Envelope, error) {
	runs, err := s.st.AIRunsByState(ctx, hostID, store.AIRunQueued, store.AIRunRunning)
	if err != nil {
		if errors.Is(err, store.ErrUnsupported) {
			return nil, nil
		}
		return nil, err
	}
	for _, q := range runs {
		if q.State == store.AIRunRunning {
			return nil, nil // one at a time
		}
	}
	for _, q := range runs {
		var env proto.Envelope
		got, expired := false, false
		_, err := s.st.UpdateAIRun(ctx, q.ID, func(x *store.AIRun) error {
			if x.State != store.AIRunQueued || x.Envelope == nil {
				return errSkip
			}
			now := s.now().UTC().Truncate(time.Microsecond)
			if !now.Before(x.Expires) {
				x.State, x.Reason, x.Envelope, x.Ended = store.AIRunExpired, "not taken by the agent in time", nil, now
				expired = true
				return nil
			}
			env, got = *x.Envelope, true
			x.State, x.Started, x.Envelope = store.AIRunRunning, now, nil
			return nil
		})
		if err != nil && !errors.Is(err, errSkip) {
			return nil, err
		}
		if expired {
			s.auditSystem(ctx, "ai_run.expire", q.ID, map[string]any{"id": q.ID})
		}
		if got {
			return []proto.Envelope{env}, nil
		}
	}
	return nil, nil
}

// runEvents is POST /agent/v1/runs/{id}/events: the agent posts pi records and, once, the end.
func (s *Server) runEvents(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var req proto.RunEvents
	if e := decodeJSON(w, r, aiEventsBody, false, &req); e != nil {
		return e
	}
	if len(req.Records) > aiEventsPerPos {
		return invalid(fmt.Sprintf("at most %d records per post", aiEventsPerPos))
	}
	switch req.Done {
	case "", store.AIRunSucceeded, store.AIRunFailed:
	default:
		return invalid("done must be succeeded or failed")
	}
	ctx, id := r.Context(), r.PathValue("id")
	run, err := s.st.GetAIRun(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil || run.HostID != h.ID {
		return notFound("ai run") // another host's run looks like no run
	}
	if run.State == store.AIRunQueued || run.State == store.AIRunExpired {
		return conflict("the run was not handed to this agent")
	}
	if run.State == store.AIRunCancelled { // keep nothing, tell the agent to stop
		writeJSON(w, 200, proto.RunAck{Cancel: true})
		return nil
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if len(req.Records) > 0 && !aiTerminal(run.State) {
		if _, err := s.st.AppendRunEvents(ctx, id, now, req.Records, aiEventsMax); err != nil {
			return err
		}
	}
	cancel := false
	if req.Done != "" {
		changed := false
		fin, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
			if x.State == store.AIRunCancelled {
				cancel = true
				return errSkip
			}
			if aiTerminal(x.State) {
				return errSkip
			}
			x.State, x.Ended = req.Done, now
			closeProposals(x, now)
			x.Reason, _ = cutUTF8(req.Reason, 500)
			changed = true
			return nil
		})
		if err != nil && !errors.Is(err, errSkip) {
			return err
		}
		if changed {
			s.auditSystem(ctx, "ai_run.finish", id, map[string]any{"id": id, "state": req.Done, "events": fin.Events})
		}
	} else if again, err := s.st.GetAIRun(ctx, id); err == nil {
		cancel = again.State == store.AIRunCancelled
	}
	writeJSON(w, 200, proto.RunAck{Cancel: cancel})
	return nil
}

// sweepAIRuns expires queued runs nobody took, fails running runs that never ended, and, at most
// once an hour, deletes runs that ended more than aiRetention ago.
func (s *Server) sweepAIRuns(ctx context.Context) error {
	rs, err := s.st.AIRunsByState(ctx, "", store.AIRunQueued, store.AIRunRunning)
	if err != nil {
		if errors.Is(err, store.ErrUnsupported) {
			return nil
		}
		return err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	for _, q := range rs {
		if (q.State == store.AIRunQueued && now.Before(q.Expires)) || (q.State == store.AIRunRunning && now.Before(q.Started.Add(aiRunMax))) {
			continue
		}
		state, reason, act := store.AIRunExpired, "not taken by the agent in time", "expire"
		if q.State == store.AIRunRunning {
			state, reason, act = store.AIRunFailed, "agent lost: no end reported", "lost"
		}
		changed := false
		if _, err := s.st.UpdateAIRun(ctx, q.ID, func(x *store.AIRun) error {
			if x.State != q.State {
				return errSkip
			}
			x.State, x.Reason, x.Envelope, x.Ended = state, reason, nil, now
			closeProposals(x, now)
			changed = true
			return nil
		}); err != nil && !errors.Is(err, errSkip) {
			return err
		}
		if changed {
			s.auditSystem(ctx, "ai_run."+act, q.ID, map[string]any{"id": q.ID})
		}
	}
	if now.Sub(s.lastRunPurge) >= time.Hour {
		s.lastRunPurge = now
		if n, err := s.st.PurgeAIRuns(ctx, now.Add(-aiRetention)); err != nil && !errors.Is(err, store.ErrUnsupported) {
			return err
		} else if n > 0 {
			s.auditSystem(ctx, "ai_run.purge", "", map[string]any{"deleted": n})
		}
	}
	return nil
}

// agentRecipes is GET /agent/v1/recipes: names, latest versions and statuses, for the pi extension's
// recipe_list tool. No recipe content leaves through it.
func (s *Server) agentRecipes(w http.ResponseWriter, r *http.Request, _ store.Host) error {
	rs, err := s.st.ListRecipes(r.Context(), "", 200)
	if err != nil {
		return err
	}
	if rs == nil {
		rs = []store.RecipeSummary{}
	}
	cmds := s.aiAny.Load()
	rs = slices.DeleteFunc(rs, func(x store.RecipeSummary) bool { // pi may not use these: do not offer them
		return x.Kind != "" || (!cmds && x.Name == builtinCommand)
	})
	writeJSON(w, 200, map[string]any{"items": rs})
	return nil
}
