package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"fmt"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

// AI proposals: pi asks (through the extension and the agent) to run a recipe on its own host.
// A recipe of risk read runs at once; anything else waits for an operator, whose approval is the
// no-sandbox acknowledgement. Jobs are created by the normal path (createJobs), so every gate of a
// job applies. The model never sees or sets secret parameters.
const (
	aiProposalsMax   = 10
	aiProposalsFree  = 50 // a free-mode run works through many small commands
	aiProposalsOpen  = 3  // pending proposals per run
	aiProposalTTL    = 15 * time.Minute
	aiParamsMax      = 4 << 10
	aiReasonMax      = 500
	aiProposalOutMax = 8 << 10 // output of one cell given back to the model
)

type proposalView struct {
	ID        string         `json:"id"`
	Recipe    string         `json:"recipe"`
	Version   int            `json:"version"`
	Phase     string         `json:"phase"`
	DryRun    bool           `json:"dry_run"`
	Params    map[string]any `json:"params,omitempty"`
	Reason    string         `json:"reason"`
	Status    string         `json:"status"`
	State     string         `json:"state"`
	Auto      bool           `json:"auto"`
	JobID     string         `json:"job_id,omitempty"`
	DecidedBy string         `json:"decided_by,omitempty"`
	Created   time.Time      `json:"created"`
	Decided   time.Time      `json:"decided"`
	Expires   time.Time      `json:"expires"`
	Job       *proposalJob   `json:"job,omitempty"` // agent view only
}

type proposalJob struct {
	State  string        `json:"state"`
	Status string        `json:"status,omitempty"`
	Reason string        `json:"reason,omitempty"`
	Cells  []proposalOut `json:"cells,omitempty"`
}

type proposalOut struct {
	ID        string `json:"id"`
	ExitCode  int    `json:"exit_code"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated,omitempty"`
}

func viewProposal(p store.AIProposal) proposalView {
	return proposalView{p.ID, p.Recipe, p.Version, p.Phase, p.DryRun, p.Params, p.Reason, p.Status, p.State, p.Auto, p.JobID, p.DecidedBy, p.Created, p.Decided, p.Expires, nil}
}

func viewProposals(ps []store.AIProposal) []proposalView {
	out := make([]proposalView, len(ps))
	for i, p := range ps {
		out[i] = viewProposal(p)
	}
	return out
}

// closeProposals cancels what is still pending when the run ends.
func closeProposals(x *store.AIRun, now time.Time) {
	for i := range x.Proposals {
		if x.Proposals[i].State == store.ProposalPending {
			x.Proposals[i].State, x.Proposals[i].Decided = store.ProposalCancelled, now
		}
	}
}

func findProposal(x *store.AIRun, id string) *store.AIProposal {
	for i := range x.Proposals {
		if x.Proposals[i].ID == id {
			return &x.Proposals[i]
		}
	}
	return nil
}

func (s *Server) jobRequest(hostID string, p store.AIProposal) createJobRequest {
	return createJobRequest{Recipe: p.Recipe, Version: p.Version, Hosts: []string{hostID}, Phase: p.Phase, DryRun: p.DryRun, Params: p.Params, verifiedOnly: true}
}

// proposeRun is POST /agent/v1/runs/{id}/proposals.
func (s *Server) proposeRun(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var b struct {
		Recipe  string         `json:"recipe"`
		Version int            `json:"version"`
		Phase   string         `json:"phase"`
		DryRun  bool           `json:"dry_run"`
		Params  map[string]any `json:"params"`
		Reason  string         `json:"reason"`
	}
	if e := decodeJSON(w, r, 32<<10, true, &b); e != nil {
		return e
	}
	ctx, id := r.Context(), r.PathValue("id")
	run, err := s.st.GetAIRun(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil || run.HostID != h.ID {
		return notFound("ai run")
	}
	if run.State != store.AIRunRunning {
		return conflict("the run is not running (" + run.State + ")")
	}
	if b.Reason == "" || len(b.Reason) > aiReasonMax || !utf8.ValidString(b.Reason) {
		return invalid(fmt.Sprintf("reason must be valid text of 1 to %d bytes", aiReasonMax))
	}
	if raw, _ := json.Marshal(b.Params); len(raw) > aiParamsMax {
		return invalid("params are too large")
	}
	req := createJobRequest{Recipe: b.Recipe, Version: b.Version, Hosts: []string{h.ID}, Phase: b.Phase, DryRun: b.DryRun, Params: b.Params, verifiedOnly: true}
	prep, err := s.prepareJob(ctx, &req)
	if err != nil {
		return err
	}
	if prep.steps != nil {
		return invalid(prep.rv.Name + " is a scaffold: pi proposes recipes, an operator runs scaffolds from Jobs")
	}
	cmdsOK := s.aiAny.Load()
	if prep.rv.Name == builtinCommand && !cmdsOK {
		return conflict("ai.commands is recipes: pi may run only recipes on this server")
	}
	for _, n := range prep.secretNames { // the model neither sets nor sees secrets
		if prep.params[n] != "" {
			return conflict("parameter " + n + " is a secret: ask an operator to run this recipe")
		}
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if reason := hostFit(prep.comp, prep.rv, req, h, now); reason != "" {
		return conflict(reason)
	}
	p := store.AIProposal{ID: newID("prop_", 8), Recipe: prep.rv.Name, Version: prep.rv.Version, Phase: req.Phase, DryRun: req.DryRun, Params: b.Params,
		Reason: b.Reason, Status: prep.rv.Status, State: store.ProposalPending, Created: now, Expires: now.Add(aiProposalTTL)}
	read, free := prep.comp.Recipe.Spec.Risk == "read", false
	if _, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		// decided here, on the stored run: approve all may have switched it since it was read above. pi.command was
		// refused above when ai.commands is recipes.
		free = x.Free
		p.Auto = read || free
		open := 0
		for _, q := range x.Proposals {
			if q.State == store.ProposalPending && now.Before(q.Expires) {
				open++
			}
		}
		switch {
		case x.State != store.AIRunRunning:
			return conflict("the run is not running (" + x.State + ")")
		case len(x.Proposals) >= aiProposalsMax && !x.Free || len(x.Proposals) >= aiProposalsFree:
			return conflict(fmt.Sprintf("this run already made %d proposals", len(x.Proposals)))
		case open >= aiProposalsOpen:
			return conflict("too many proposals wait for an operator")
		}
		x.Proposals = append(x.Proposals, p)
		return nil
	}); err != nil {
		return err
	}
	if p.Auto {
		jr := s.jobRequest(h.ID, p)
		by := "auto: read recipe"
		if free {
			freeBy := cmp.Or(run.FreeBy, run.CreatedBy)                                 // runs from before free_by: the creator
			jr.AckRisk, jr.AckVia, by = true, "dashboard", "auto: free mode by "+freeBy // accepted when free mode was turned on
			if strings.HasPrefix(freeBy, "mcp:") {
				jr.AckVia = "mcp"
			}
		}
		jobs, err := s.createJobs(ctx, "ai:"+id, jr)
		state, jobID := store.ProposalApproved, ""
		if err != nil {
			state = store.ProposalRejected
		} else {
			jobID = jobs[0].ID
		}
		if _, uerr := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
			if q := findProposal(x, p.ID); q != nil {
				q.State, q.JobID, q.Decided, q.DecidedBy = state, jobID, now, by
			}
			return nil
		}); uerr != nil {
			return uerr
		}
		if err != nil {
			return err
		}
		p.State, p.JobID, p.Decided, p.DecidedBy = state, jobID, now, by
	}
	if _, err := s.audit.Append(ctx, "ai:"+id, "ai_run.propose", "ai_run:"+id, map[string]any{"run": id, "proposal": p.ID, "recipe": p.Recipe, "version": p.Version, "phase": p.Phase, "auto": p.Auto, "free": free}); err != nil {
		s.log.Error("audit append failed", "action", "ai_run.propose", "err", err.Error())
	}
	writeJSON(w, http.StatusCreated, viewProposal(p))
	return nil
}

// getProposal is GET /agent/v1/runs/{id}/proposals/{pid}: the state and, once a job exists, its result.
func (s *Server) getProposal(w http.ResponseWriter, r *http.Request, h store.Host) error {
	ctx := r.Context()
	run, err := s.st.GetAIRun(ctx, r.PathValue("id"))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil || run.HostID != h.ID {
		return notFound("ai run")
	}
	p := findProposal(&run, r.PathValue("pid"))
	if p == nil {
		return notFound("proposal")
	}
	v := viewProposal(*p)
	if v.State == store.ProposalPending && !s.now().Before(v.Expires) {
		v.State = "expired"
	}
	if p.JobID != "" {
		j, err := s.st.GetJob(ctx, p.JobID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err == nil {
			pj := &proposalJob{State: j.State}
			if j.Result != nil {
				pj.Status, pj.Reason = j.Result.Status, j.Result.Reason
				for _, c := range j.Result.Cells {
					out, cut := cutUTF8(c.Output, aiProposalOutMax)
					pj.Cells = append(pj.Cells, proposalOut{c.ID, c.ExitCode, out, cut || c.Truncated})
				}
			}
			v.Job = pj
		}
	}
	writeJSON(w, 200, v)
	return nil
}

// approveProposal is POST /v1/ai-runs/{id}/proposals/{pid}/approve. For a recipe that changes the
// host it needs ack_risk, like a job from the dashboard: the operator's approval is the acknowledgement.
func (s *Server) approveProposal(w http.ResponseWriter, r *http.Request, a actor) error {
	var b struct {
		AckRisk bool   `json:"ack_risk"`
		AckVia  string `json:"ack_via"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &b); e != nil {
		return e
	}
	ctx, id, pid := r.Context(), r.PathValue("id"), r.PathValue("pid")
	run, err := s.st.GetAIRun(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	if a.MCP {
		b.AckVia = "mcp"
	}
	out, err := s.approveOne(ctx, a, run, pid, b.AckRisk, b.AckVia)
	if err != nil {
		return err
	}
	writeJSON(w, 200, viewAIRun(out))
	return nil
}

// approveAll is POST /v1/ai-runs/{id}/approve-all: the proposals waiting now and every later one of this run are
// approved without asking, until the run ends (free mode from now on). Needs ack_risk; an MCP client may give it, like
// a person (the ai.commands setting decides what pi may propose, for both).
func (s *Server) approveAll(w http.ResponseWriter, r *http.Request, a actor) error {
	var b struct {
		AckRisk bool `json:"ack_risk"`
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &b); e != nil {
		return e
	}
	if !b.AckRisk {
		return errf(http.StatusConflict, "ack_required", freeWarning)
	}
	ctx, id := r.Context(), r.PathValue("id")
	run, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		if x.State != store.AIRunRunning {
			return conflict("the run is not running (" + x.State + ")")
		}
		x.Free, x.FreeBy = true, a.String()
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	if err := s.record(ctx, a, "ai_run.approve_all", "ai_run:"+id, map[string]any{"run": id}); err != nil {
		return err
	}
	approved, errs := 0, []string{}
	now := s.now()
	for _, q := range run.Proposals {
		if q.State != store.ProposalPending || !now.Before(q.Expires) {
			continue
		}
		if _, err := s.approveOne(ctx, a, run, q.ID, true, a.via()); err != nil {
			errs = append(errs, q.Recipe+": "+err.Error())
		} else {
			approved++
		}
	}
	out, err := s.st.GetAIRun(ctx, id)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"run": viewAIRun(out), "approved": approved, "errors": errs})
	return nil
}

// approveOne approves one waiting proposal of run and makes its job. ackRisk is the no-sandbox acknowledgement a
// change needs.
func (s *Server) approveOne(ctx context.Context, a actor, run store.AIRun, pid string, ackRisk bool, ackVia string) (store.AIRun, error) {
	id := run.ID
	p := findProposal(&run, pid)
	if p == nil {
		return store.AIRun{}, notFound("proposal")
	}
	if p.Recipe == builtinCommand && !s.aiAny.Load() { // the setting changed while the command waited
		return store.AIRun{}, conflict("pi's own commands are off: the ai.commands setting is recipes")
	}
	req := s.jobRequest(run.HostID, *p)
	req.AckRisk, req.AckVia = ackRisk, ackVia
	prep, err := s.prepareJob(ctx, &req)
	if err != nil {
		return store.AIRun{}, err
	}
	if needsAck(req, prep.comp) && !req.AckRisk {
		return store.AIRun{}, errf(http.StatusConflict, "ack_required", ackWarning)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	expired := false
	// Claim the proposal first, so two operators cannot make two jobs.
	if _, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		q := findProposal(x, pid)
		switch {
		case q == nil:
			return notFound("proposal")
		case x.State != store.AIRunRunning:
			return conflict("the run is not running (" + x.State + ")")
		case q.State != store.ProposalPending:
			return conflict("the proposal is already " + q.State)
		case !now.Before(q.Expires):
			expired = true
			return errSkip
		}
		q.State, q.Decided, q.DecidedBy = store.ProposalApproved, now, a.String()
		return nil
	}); err != nil {
		if errors.Is(err, errSkip) && expired {
			return store.AIRun{}, conflict("the proposal expired")
		}
		return store.AIRun{}, err
	}
	jobs, err := s.createJobs(ctx, "ai:"+id+" approved by "+a.String(), req)
	if err != nil { // the proposal can be approved again once the cause is gone
		_, _ = s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
			if q := findProposal(x, pid); q != nil && q.JobID == "" {
				q.State, q.Decided, q.DecidedBy = store.ProposalPending, time.Time{}, ""
			}
			return nil
		})
		return store.AIRun{}, err
	}
	out, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		if q := findProposal(x, pid); q != nil {
			q.JobID = jobs[0].ID
		}
		return nil
	})
	if err != nil {
		return store.AIRun{}, err
	}
	if err := s.record(ctx, a, "ai_run.proposal.approve", "ai_run:"+id, map[string]any{"run": id, "proposal": pid, "job": jobs[0].ID}); err != nil {
		return store.AIRun{}, err
	}
	return out, nil
}

// rejectProposal is POST /v1/ai-runs/{id}/proposals/{pid}/reject.
func (s *Server) rejectProposal(w http.ResponseWriter, r *http.Request, a actor) error {
	ctx, id, pid := r.Context(), r.PathValue("id"), r.PathValue("pid")
	now := s.now().UTC().Truncate(time.Microsecond)
	out, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		q := findProposal(x, pid)
		switch {
		case q == nil:
			return notFound("proposal")
		case q.State != store.ProposalPending:
			return conflict("the proposal is already " + q.State)
		}
		q.State, q.Decided, q.DecidedBy = store.ProposalRejected, now, a.String()
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	if err := s.record(ctx, a, "ai_run.proposal.reject", "ai_run:"+id, map[string]any{"run": id, "proposal": pid}); err != nil {
		return err
	}
	writeJSON(w, 200, viewAIRun(out))
	return nil
}
