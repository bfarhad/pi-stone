package server

import (
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/recipe"
	"github.com/bfarhad/pi-stone/internal/store"
)

// AI recipe drafts: the model hands the operator a recipe it wrote. A draft never runs and creates nothing by
// itself. An operator reads it and saves it as a recipe version in status draft, which still needs the normal
// promotion by a person, or discards it.
const (
	aiDraftsMax    = 5
	aiDraftYAMLMax = 16 << 10
	aiRejectedMax  = 5 // refused drafts per run, then the model is told to answer in text
)

type draftView struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	YAML         string `json:"yaml,omitempty"`
	Reason       string `json:"reason"`
	State        string `json:"state"`
	SavedVersion int    `json:"saved_version,omitempty"`
	DecidedBy    string `json:"decided_by,omitempty"`
	Created      string `json:"created"`
	Decided      string `json:"decided,omitempty"`
}

func viewDrafts(ds []store.AIDraft, withYAML bool) []draftView {
	out := make([]draftView, len(ds))
	for i, d := range ds {
		v := draftView{ID: d.ID, Name: d.Name, Reason: d.Reason, State: d.State, SavedVersion: d.SavedVersion, DecidedBy: d.DecidedBy, Created: d.Created.Format("2006-01-02T15:04:05.999999Z07:00")}
		if !d.Decided.IsZero() {
			v.Decided = d.Decided.Format("2006-01-02T15:04:05.999999Z07:00")
		}
		if withYAML {
			v.YAML = d.YAML
		}
		out[i] = v
	}
	return out
}

func findDraft(x *store.AIRun, id string) *store.AIDraft {
	for i := range x.Drafts {
		if x.Drafts[i].ID == id {
			return &x.Drafts[i]
		}
	}
	return nil
}

// draftRun is POST /agent/v1/runs/{id}/drafts.
func (s *Server) draftRun(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var b struct {
		YAML   string `json:"yaml"`
		Reason string `json:"reason"`
	}
	if e := decodeJSON(w, r, 2*aiDraftYAMLMax, true, &b); e != nil {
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
	if !run.DraftOK {
		return errf(http.StatusForbidden, "drafts_off", "the operator did not allow recipe drafts for this run: answer in text")
	}
	if b.Reason == "" || len(b.Reason) > aiReasonMax || !utf8.ValidString(b.Reason) {
		return invalid(fmt.Sprintf("reason must be valid text of 1 to %d bytes", aiReasonMax))
	}
	if len(b.YAML) > aiDraftYAMLMax || !utf8.ValidString(b.YAML) {
		return errf(http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("the recipe must be valid text of at most %d bytes", aiDraftYAMLMax))
	}
	if run.Rejected >= aiRejectedMax {
		return errf(http.StatusTooManyRequests, "too_many_drafts", fmt.Sprintf("%d drafts of this run were refused. Do not call recipe_draft again: tell the operator in plain text what the recipe should do.", aiRejectedMax))
	}
	name, ferr := lintRecipe([]byte(b.YAML)) // the model gets the findings and can fix them
	if ferr != nil {
		if _, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error { x.Rejected++; return nil }); err != nil {
			s.log.Warn("refused draft not counted", "run", id, "err", err.Error())
		}
		ferr.Msg += "\n" + recipe.Guide
		return ferr
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	d := store.AIDraft{ID: newID("draft_", 8), Name: name, YAML: b.YAML, Reason: b.Reason, State: store.DraftPending, Created: now}
	if _, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		switch {
		case x.State != store.AIRunRunning:
			return conflict("the run is not running (" + x.State + ")")
		case len(x.Drafts) >= aiDraftsMax:
			return conflict(fmt.Sprintf("this run already made %d drafts", aiDraftsMax))
		}
		x.Drafts = append(x.Drafts, d)
		return nil
	}); err != nil {
		return err
	}
	if _, err := s.audit.Append(ctx, "ai:"+id, "ai_run.draft", "ai_run:"+id, map[string]any{"run": id, "draft": d.ID, "recipe": name}); err != nil {
		s.log.Error("audit append failed", "action", "ai_run.draft", "err", err.Error())
	}
	v := viewDrafts([]store.AIDraft{d}, false)[0]
	writeJSON(w, http.StatusCreated, v)
	return nil
}

// saveDraft is POST /v1/ai-runs/{id}/drafts/{did}/save.
func (s *Server) saveDraft(w http.ResponseWriter, r *http.Request, a actor) error {
	ctx, id, did := r.Context(), r.PathValue("id"), r.PathValue("did")
	run, err := s.st.GetAIRun(ctx, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	d := findDraft(&run, did)
	if d == nil {
		return notFound("draft")
	}
	if d.State != store.DraftPending {
		return conflict("the draft is already " + d.State)
	}
	// Same checksum gives the same version, so two operators saving at once make one recipe version.
	rv, _, err := s.addRecipe(ctx, a, []byte(d.YAML), map[string]any{"from_ai_run": id, "from_draft": did})
	if err != nil {
		return err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	nrun, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		q := findDraft(x, did)
		switch {
		case q == nil:
			return notFound("draft")
		case q.State == store.DraftSaved && q.SavedVersion == rv.Version:
			return errSkip
		case q.State != store.DraftPending:
			return conflict("the draft is already " + q.State)
		}
		q.State, q.SavedVersion, q.DecidedBy, q.Decided = store.DraftSaved, rv.Version, a.String(), now
		return nil
	})
	if err != nil && !errors.Is(err, errSkip) {
		return err
	}
	if errors.Is(err, errSkip) {
		if nrun, err = s.st.GetAIRun(ctx, id); err != nil {
			return err
		}
	}
	q := findDraft(&nrun, did)
	writeJSON(w, 200, map[string]any{"draft": viewDrafts([]store.AIDraft{*q}, false)[0], "recipe": rv.Name, "version": rv.Version, "status": rv.Status})
	return nil
}

// discardDraft is POST /v1/ai-runs/{id}/drafts/{did}/discard.
func (s *Server) discardDraft(w http.ResponseWriter, r *http.Request, a actor) error {
	ctx, id, did := r.Context(), r.PathValue("id"), r.PathValue("did")
	now := s.now().UTC().Truncate(time.Microsecond)
	nrun, err := s.st.UpdateAIRun(ctx, id, func(x *store.AIRun) error {
		q := findDraft(x, did)
		switch {
		case q == nil:
			return notFound("draft")
		case q.State != store.DraftPending:
			return conflict("the draft is already " + q.State)
		}
		q.State, q.DecidedBy, q.Decided = store.DraftDiscarded, a.String(), now
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("ai run")
		}
		return err
	}
	if err := s.record(ctx, a, "ai_run.draft_discard", "ai_run:"+id, map[string]any{"run": id, "draft": did}); err != nil {
		return err
	}
	writeJSON(w, 200, viewDrafts([]store.AIDraft{*findDraft(&nrun, did)}, false)[0])
	return nil
}

// lintRecipe compiles recipe YAML like PUT /v1/recipes and returns the recipe name, or the findings as a 422.
func lintRecipe(body []byte) (string, *apiError) {
	c, fs := recipe.Compile(body)
	if len(fs) > 0 {
		msg, _ := cutUTF8(recipe.JoinFindings(fs), 8192)
		return "", errf(http.StatusUnprocessableEntity, "lint_failed", msg)
	}
	return c.Recipe.Metadata.Name, nil
}
