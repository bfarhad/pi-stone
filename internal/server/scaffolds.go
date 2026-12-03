package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/recipe"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Scaffolds: a stored recipe of kind Scaffold lists recipes (steps) to run one after another. A run makes one job per
// step and host; each step's job waits for the step before on the same host (store.Job.Wait), runs when that one
// succeeded and is cancelled when it did not. Steps on different hosts do not wait for each other.

// stepPrep is one scaffold step: its own job request (recipe, version, phase, parameters) and the prepared recipe.
type stepPrep struct {
	req  createJobRequest
	prep jobPrep
}

var riskOrder = []string{"read", "write", "restart", "reboot"}

// maxScaffoldJobs caps hosts x steps of one run: every job is stored at once and every waiting one is looked at by Sweep.
const maxScaffoldJobs = 2000

// prepareScaffold prepares each step like a job. The run's parameters go to every step whose recipe declares them,
// unless the step fixes the value; a parameter no step takes is an error.
func (s *Server) prepareScaffold(ctx context.Context, req createJobRequest, rv store.RecipeVersion, comp *recipe.Compiled) (jobPrep, error) {
	p := jobPrep{rv: rv, comp: comp}
	if n := len(comp.Recipe.Spec.Steps) * len(req.Hosts); n > maxScaffoldJobs {
		return p, invalid(fmt.Sprintf("%d steps on %d hosts is %d jobs, more than %d: run the scaffold on fewer hosts at a time", len(comp.Recipe.Spec.Steps), len(req.Hosts), n, maxScaffoldJobs))
	}
	used := map[string]bool{}
	var takes []string
	for i, st := range comp.Recipe.Spec.Steps {
		sreq := req
		sreq.Recipe, sreq.Version, sreq.Params, sreq.shared, sreq.step = st.Recipe, st.Version, st.Params, req.Params, true
		if sreq.Params == nil {
			sreq.Params = map[string]any{}
		}
		if st.Phase == "check" {
			sreq.Phase = "check"
		}
		if st.Version == 0 {
			v, err := s.newestRunnable(ctx, st.Recipe)
			if err != nil {
				return p, err
			}
			sreq.Version = v
		}
		sp, err := s.prepareJob(ctx, &sreq)
		if err != nil {
			var ae *apiError
			if errors.As(err, &ae) {
				return p, errf(ae.Status, ae.Code, fmt.Sprintf("step %d (%s): %s", i+1, st.Recipe, ae.Msg))
			}
			return p, err
		}
		for k := range sp.comp.Recipe.Spec.Params {
			if _, fixed := st.Params[k]; !fixed {
				used[k] = true
				takes = append(takes, k)
			}
		}
		for _, n := range sp.secretNames {
			if !slices.Contains(p.secretNames, n) {
				p.secretNames = append(p.secretNames, n)
			}
		}
		p.steps = append(p.steps, stepPrep{sreq, sp})
	}
	for k := range req.Params {
		if !used[k] {
			sort.Strings(takes)
			what := "take no parameters"
			if len(takes) > 0 {
				what = "take " + strings.Join(slices.Compact(takes), ", ")
			}
			return p, invalid(fmt.Sprintf("unknown parameter %q (the steps of this scaffold %s)", k, what))
		}
	}
	return p, nil
}

// newestRunnable is the version a step without one runs: the newest verified or approved version, so a new draft of
// the recipe does not stop a verified scaffold. With none, 0 (the latest, which the gates then judge).
func (s *Server) newestRunnable(ctx context.Context, name string) (int, error) {
	rv, err := s.st.GetRecipeVersion(ctx, name, 0)
	for err == nil {
		if rv.Status == store.RecipeVerified || rv.Status == store.RecipeApproved {
			return rv.Version, nil
		}
		if rv.Version <= 1 {
			return 0, nil
		}
		rv, err = s.st.GetRecipeVersion(ctx, name, rv.Version-1)
	}
	if errors.Is(err, store.ErrNotFound) {
		return 0, nil // prepareJob names the missing recipe
	}
	return 0, err
}

// scaffoldFit returns why the scaffold cannot run on h ("" when it can) and the number of cells all steps run there.
func scaffoldFit(p jobPrep, req createJobRequest, h store.Host, now time.Time) (string, int) {
	if h.Revoked {
		return "host revoked", 0
	}
	if h.Pending {
		return "host pending approval", 0
	}
	if reason := gate(p.comp.Recipe, p.rv, req.Phase, h, now); reason != "" {
		return "scaffold " + reason, 0
	}
	cells := 0
	for i, st := range p.steps {
		if reason := hostFit(st.prep.comp, st.prep.rv, st.req, h, now); reason != "" {
			return fmt.Sprintf("step %d (%s): %s", i+1, st.prep.rv.Name, reason), 0
		}
		_, _, cs := recipe.Plan(st.prep.comp.Recipe, st.req.Phase, st.req.DryRun, recipe.HostOS(h.Facts))
		cells += len(cs)
	}
	return "", cells
}

func scaffoldRisk(p jobPrep) (risk string, ack bool) {
	for _, st := range p.steps {
		if r := st.prep.comp.Recipe.Spec.Risk; slices.Index(riskOrder, r) > slices.Index(riskOrder, risk) {
			risk = r
		}
		ack = ack || needsAck(st.req, st.prep.comp)
	}
	return risk, ack
}

type planStep struct {
	Recipe  string `json:"recipe"`
	Version int    `json:"version"`
	Status  string `json:"status"`
	Risk    string `json:"risk"`
	Phase   string `json:"phase"`
}

func (s *Server) createScaffoldJobs(ctx context.Context, actor string, req createJobRequest, p jobPrep) ([]createdJob, error) {
	hosts, err := s.jobHosts(ctx, req.Hosts, false)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	var jobs []store.Job
	secrets := map[string][]string{}
	for _, h := range hosts {
		if reason, _ := scaffoldFit(p, req, h, now); reason != "" {
			return nil, conflict(reason + " (host " + h.ID + ")")
		}
		prev := ""
		for i, st := range p.steps {
			j, err := s.signJob(st.prep, st.req, h, now, actor)
			if err != nil {
				return nil, err
			}
			j.Wait, prev = prev, j.ID
			j.Scaffold = &store.ScaffoldRef{Name: p.rv.Name, Version: p.rv.Version, Step: i + 1, Steps: len(p.steps)}
			secrets[j.ID] = st.prep.secretVals
			jobs = append(jobs, j)
		}
	}
	if _, ack := scaffoldRisk(p); ack && !req.AckRisk {
		return nil, errf(http.StatusConflict, "ack_required", ackWarning)
	}
	steps := make([]string, len(p.steps))
	for i, st := range p.steps {
		steps[i] = fmt.Sprintf("%s@%d", st.prep.rv.Name, st.prep.rv.Version)
	}
	return s.storeJobs(ctx, actor, req, p.rv, jobs, secrets, map[string]any{"scaffold": true, "steps": steps})
}

// settleWait looks at the job a waiting step waits for. When it succeeded, the step is signed again with a fresh
// expiry and true is returned; when it ended otherwise, the step is cancelled. While it runs, nothing changes.
func (s *Server) settleWait(ctx context.Context, q store.Job) (bool, error) {
	prev, err := s.st.GetJob(ctx, q.Wait)
	if errors.Is(err, store.ErrNotFound) {
		prev.State = store.JobCancelled
	} else if err != nil {
		return false, err
	}
	if !terminal(prev.State) {
		return false, nil
	}
	ok := prev.State == store.JobSucceeded
	_, err = s.st.UpdateJob(ctx, q.ID, func(j *store.Job) error {
		if j.State != store.JobQueued || j.Wait != q.Wait || j.Envelope == nil {
			return errSkip
		}
		if !ok {
			s.setState(j, store.JobCancelled)
			return nil
		}
		return s.rearm(j)
	})
	if errors.Is(err, errSkip) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !ok {
		s.vault.drop(q.ID)
		s.auditSystem(ctx, "job.cancel", q.ID, map[string]any{"id": q.ID, "reason": "the step before (" + q.Wait + ") ended " + prev.State})
	}
	return ok, nil
}

// rearm signs a waiting job again: the same payload with a fresh validity window of its original length.
func (s *Server) rearm(j *store.Job) error {
	var p proto.JobPayload
	if err := json.Unmarshal(j.Envelope.Payload, &p); err != nil {
		return err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	p.Expires, p.NotBefore = now.Add(p.Expires.Sub(p.NotBefore)), now
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	j.Envelope = &proto.Envelope{Payload: raw, Signature: sign.Sign(s.signPriv, raw), KeyID: s.keyID}
	j.Expires, j.Wait = p.Expires, ""
	return nil
}
