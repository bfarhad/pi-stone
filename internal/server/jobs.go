package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/recipe"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

const (
	redacted     = "***"
	offlineApply = 5 * time.Minute
	maxJobHosts  = 500
	defaultTTL   = 900
	maxTTL       = 3600
	// A dispatched job keeps its result slot this long past its expiry: the host may still be
	// running it and the agent enforces the expiry before it starts a job.
	dispatchGrace  = time.Hour
	withheld       = "[output withheld: the server restarted and cannot check it for secret values]"
	maxResultCells = 256
	maxTextBytes   = 4096
)

// ---- hub: wake-ups and one-poll-per-host

type pollEntry struct {
	wake       chan struct{}
	superseded chan struct{}
}

type hub struct {
	mu sync.Mutex
	m  map[string]*pollEntry
}

func newHub() *hub { return &hub{m: map[string]*pollEntry{}} }

// register makes e the host's only open poll; an older one is told to end with an empty list.
func (h *hub) register(host string) *pollEntry {
	h.mu.Lock()
	defer h.mu.Unlock()
	e := &pollEntry{wake: make(chan struct{}, 1), superseded: make(chan struct{})}
	if old, ok := h.m[host]; ok {
		close(old.superseded)
	}
	h.m[host] = e
	return e
}

func (h *hub) unregister(host string, e *pollEntry) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m[host] == e {
		delete(h.m, host)
	}
}

func (h *hub) notify(host string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e, ok := h.m[host]; ok {
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
}

// vault keeps secret parameter values in memory only, until the job ends, to redact output.
type vault struct {
	mu sync.Mutex
	m  map[string][]string
}

func newVault() *vault { return &vault{m: map[string][]string{}} }

func (v *vault) put(job string, vals []string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.m[job] = vals
}
func (v *vault) get(job string) []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.m[job]
}
func (v *vault) has(job string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	_, ok := v.m[job]
	return ok
}
func (v *vault) drop(job string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.m, job)
}

func redact(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, redacted)
		}
	}
	return s
}

// secretValues expands list secrets into their elements too, longest first.
func secretValues(vals []string) []string {
	set := map[string]bool{}
	for _, v := range vals {
		set[v] = true
		for _, p := range strings.Split(v, ",") {
			set[p] = true
		}
	}
	var out []string
	for v := range set {
		if v != "" {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// ---- state machine

func terminal(state string) bool {
	switch state {
	case store.JobSucceeded, store.JobFailed, store.JobRejected, store.JobExpired, store.JobCancelled:
		return true
	}
	return false
}

func (s *Server) setState(j *store.Job, state string) {
	j.State = state
	j.History = append(j.History, store.Transition{State: state, Time: s.now().UTC().Truncate(time.Microsecond)})
	if terminal(state) {
		j.Envelope = nil // nothing left to deliver, and no secret values at rest
	}
}

// ---- create

type createJobRequest struct {
	Recipe     string         `json:"recipe"`
	Version    int            `json:"version"`
	Hosts      []string       `json:"hosts"`
	Phase      string         `json:"phase"`
	Params     map[string]any `json:"params"`
	DryRun     bool           `json:"dry_run"`
	TTLSeconds int            `json:"ttl_seconds"`
	// AckRisk confirms the user read the no-sandbox warning. Required for a real apply above risk read.
	AckRisk bool   `json:"ack_risk"`
	AckVia  string `json:"ack_via"` // dashboard, cli, api or mcp; recorded in the audit entry
	// shared are the scaffold run's parameters: a step takes those its recipe declares and the scaffold does not fix.
	shared map[string]any
	step   bool // a scaffold step: a scaffold here is refused (no nesting)
	// verifiedOnly is set for an MCP client and for pi: a draft needs a person, even for its check cells. A person
	// at the dashboard or CLI may still try a draft's check on any host.
	verifiedOnly bool
}

// ackWarning is the text the dashboard and pi-stonectl show before a real run (run-safety spec).
const ackWarning = "This script runs directly on the host. There is no sandbox in the free edition. It may change or damage the system. Test it on a non-production host first. Send ack_risk=true to confirm."

type createdJob struct {
	ID     string `json:"id"`
	HostID string `json:"host_id"`
	State  string `json:"state"`
}

func hostOffline(h store.Host, now time.Time) bool { return now.Sub(h.LastSeen) > offlineApply }

// gate is the central check before signing. It returns the reason a job must not be created.
func gate(r *recipe.Recipe, rv store.RecipeVersion, phase string, h store.Host, now time.Time) string {
	if !recipe.AppliesToHost(r, h.Facts) {
		return "os mismatch"
	}
	if phase == "apply" && rv.Status != store.RecipeVerified && rv.Status != store.RecipeApproved && h.Labels["sandbox"] != "true" {
		return "recipe not verified"
	}
	if phase == "apply" && hostOffline(h, now) {
		return "host offline"
	}
	return ""
}

// jobPrep is a validated request with its recipe loaded and its parameters resolved.
type jobPrep struct {
	rv          store.RecipeVersion
	comp        *recipe.Compiled
	params      map[string]string
	shown       map[string]string // params with secret values replaced by the mark
	secretNames []string
	secretVals  []string
	steps       []stepPrep // a scaffold: its steps in order, each prepared like a job
}

// prepareJob validates req (and fills its defaults), loads the recipe and resolves the parameters.
func (s *Server) prepareJob(ctx context.Context, req *createJobRequest) (jobPrep, error) {
	var p jobPrep
	if req.Recipe == "" {
		return p, invalid("recipe is required")
	}
	if len(req.Hosts) == 0 || len(req.Hosts) > maxJobHosts {
		return p, invalid(fmt.Sprintf("hosts must list 1 to %d host ids", maxJobHosts))
	}
	switch req.Phase {
	case "":
		req.Phase = "check"
	case "check", "apply":
	default:
		return p, invalid("phase must be check or apply")
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = defaultTTL
	}
	if req.TTLSeconds < 1 || req.TTLSeconds > maxTTL {
		return p, invalid(fmt.Sprintf("ttl_seconds must be 1 to %d", maxTTL))
	}
	if req.Version < 0 {
		return p, invalid("version must not be negative")
	}
	switch req.AckVia {
	case "", "dashboard", "cli", "api", "mcp":
	default:
		return p, invalid("ack_via must be dashboard, cli, api or mcp")
	}
	rv, err := s.st.GetRecipeVersion(ctx, req.Recipe, req.Version)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return p, notFound("recipe")
		}
		return p, err
	}
	comp, fs := recipe.Compile([]byte(rv.YAML))
	if len(fs) > 0 { // stored YAML passed lint when accepted; lint rules may have grown since
		return p, conflict("stored recipe fails lint: " + recipe.JoinFindings(fs))
	}
	if comp.Recipe.Kind == recipe.KindScaffold {
		if req.step {
			return p, invalid(rv.Name + " is a scaffold: a scaffold step must be a recipe")
		}
		return s.prepareScaffold(ctx, *req, rv, comp)
	}
	given := req.Params
	if req.shared != nil {
		given = maps.Clone(req.Params)
		for k, v := range req.shared {
			if _, ok := comp.Recipe.Spec.Params[k]; ok {
				if _, fixed := given[k]; !fixed {
					given[k] = v
				}
			}
		}
	}
	params, secretNames, perr := recipe.ResolveParams(comp.Recipe, given)
	if perr != nil {
		return p, invalid(perr.Error())
	}
	shown := map[string]string{}
	for k, v := range params {
		shown[k] = v
	}
	var secretVals []string
	for _, n := range secretNames {
		secretVals = append(secretVals, params[n])
		if params[n] != "" { // an empty secret hides nothing; the mark also tells completeJob a value is held
			shown[n] = redacted
		}
	}
	return jobPrep{rv, comp, params, shown, secretNames, secretVals, nil}, nil
}

// hostFit returns why a job cannot run on h, or "" when it can.
func hostFit(comp *recipe.Compiled, rv store.RecipeVersion, req createJobRequest, h store.Host, now time.Time) string {
	if h.Revoked {
		return "host revoked"
	}
	if h.Pending {
		return "host pending approval"
	}
	if req.verifiedOnly && rv.Status != store.RecipeVerified && rv.Status != store.RecipeApproved && h.Labels["sandbox"] != "true" {
		return "recipe not verified"
	}
	if reason := gate(comp.Recipe, rv, req.Phase, h, now); reason != "" {
		return reason
	}
	phase, _, cells := recipe.Plan(comp.Recipe, req.Phase, req.DryRun, recipe.HostOS(h.Facts))
	if phase == "apply" && req.Phase != "apply" && comp.Recipe.Spec.Risk != "read" {
		// No check cells: the dry run executes the apply cells of a recipe that can change the host,
		// so the apply gate decides. A read recipe cannot change anything, so a draft may check.
		if reason := gate(comp.Recipe, rv, "apply", h, now); reason != "" {
			return reason
		}
	}
	if len(cells) == 0 {
		return "no cells for this host os and phase"
	}
	if miss := recipe.MissingRuntimes(comp.Recipe, cells, h.Facts); len(miss) > 0 {
		return "runtime missing: " + strings.Join(miss, ", ")
	}
	return ""
}

func needsAck(req createJobRequest, comp *recipe.Compiled) bool {
	return req.Phase == "apply" && !req.DryRun && comp.Recipe.Spec.Risk != "read"
}

type planRow struct {
	HostID  string `json:"host_id"`
	Name    string `json:"name"`
	WillRun bool   `json:"will_run"`
	Reason  string `json:"reason,omitempty"`
	Phase   string `json:"phase,omitempty"`
	DryRun  bool   `json:"dry_run"`
	Cells   int    `json:"cells"`
}

type jobPlan struct {
	Recipe   string     `json:"recipe"`
	Version  int        `json:"version"`
	Status   string     `json:"status"`
	Risk     string     `json:"risk"`
	NeedsAck bool       `json:"needs_ack"`
	Hosts    []planRow  `json:"hosts"`
	Steps    []planStep `json:"steps,omitempty"` // a scaffold's recipes in order
}

// planJobs says per host whether createJobs would accept it. It stores nothing and audits nothing.
func (s *Server) planJobs(ctx context.Context, req createJobRequest) (jobPlan, error) {
	p, err := s.prepareJob(ctx, &req)
	if err != nil {
		return jobPlan{}, err
	}
	hosts, err := s.jobHosts(ctx, req.Hosts, true)
	if err != nil {
		return jobPlan{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	out := jobPlan{Recipe: p.rv.Name, Version: p.rv.Version, Status: p.rv.Status, Risk: p.comp.Recipe.Spec.Risk, NeedsAck: needsAck(req, p.comp), Hosts: []planRow{}}
	if p.steps != nil {
		out.Risk, out.NeedsAck = scaffoldRisk(p)
		for _, st := range p.steps {
			out.Steps = append(out.Steps, planStep{st.prep.rv.Name, st.prep.rv.Version, st.prep.rv.Status, st.prep.comp.Recipe.Spec.Risk, st.req.Phase})
		}
	}
	for _, h := range hosts {
		if h.ID == "" {
			out.Hosts = append(out.Hosts, planRow{HostID: h.Name, Reason: "unknown host"})
			continue
		}
		row := planRow{HostID: h.ID, Name: h.Name}
		if p.steps != nil {
			if row.Reason, row.Cells = scaffoldFit(p, req, h, now); row.Reason == "" {
				row.WillRun, row.Phase, row.DryRun = true, req.Phase, req.DryRun
			}
		} else if row.Reason = hostFit(p.comp, p.rv, req, h, now); row.Reason == "" {
			phase, dry, cells := recipe.Plan(p.comp.Recipe, req.Phase, req.DryRun, recipe.HostOS(h.Facts))
			row.WillRun, row.Phase, row.DryRun, row.Cells = true, phase, dry, len(cells)
		}
		out.Hosts = append(out.Hosts, row)
	}
	return out, nil
}

func (s *Server) createJobs(ctx context.Context, actor string, req createJobRequest) ([]createdJob, error) {
	p, err := s.prepareJob(ctx, &req)
	if err != nil {
		return nil, err
	}
	if p.steps != nil {
		return s.createScaffoldJobs(ctx, actor, req, p)
	}
	hosts, err := s.jobHosts(ctx, req.Hosts, false)
	if err != nil {
		return nil, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	var jobs []store.Job
	for _, h := range hosts {
		if reason := hostFit(p.comp, p.rv, req, h, now); reason != "" {
			return nil, conflict(reason + " (host " + h.ID + ")")
		}
		j, err := s.signJob(p, req, h, now, actor)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	if needsAck(req, p.comp) && !req.AckRisk {
		return nil, errf(http.StatusConflict, "ack_required", ackWarning)
	}
	secrets := map[string][]string{}
	for _, j := range jobs {
		secrets[j.ID] = p.secretVals
	}
	return s.storeJobs(ctx, actor, req, p.rv, jobs, secrets, nil)
}

// jobHosts loads the request's hosts once each, in order. An unknown host is an error, or with keepUnknown a
// host with no ID and the asked-for id as its name (a plan row).
func (s *Server) jobHosts(ctx context.Context, ids []string, keepUnknown bool) ([]store.Host, error) {
	seen := map[string]bool{}
	var out []store.Host
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		h, err := s.st.GetHost(ctx, id)
		switch {
		case errors.Is(err, store.ErrNotFound) && keepUnknown:
			h = store.Host{Name: truncStr(id, 64)}
		case errors.Is(err, store.ErrNotFound):
			return nil, notFound("host " + truncStr(id, 64))
		case err != nil:
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// signJob makes the queued job for one host with its signed envelope. The caller checked hostFit.
func (s *Server) signJob(p jobPrep, req createJobRequest, h store.Host, now time.Time, actor string) (store.Job, error) {
	phase, dry, cells := recipe.Plan(p.comp.Recipe, req.Phase, req.DryRun, recipe.HostOS(h.Facts))
	jobID := newID("job_", 12)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	payload := proto.JobPayload{
		JobID: jobID, HostID: h.ID, Recipe: proto.RecipeRef{Name: p.rv.Name, Version: p.rv.Version},
		Phase: phase, Risk: p.comp.Recipe.Spec.Risk, DryRun: dry, Params: p.params, SecretParams: p.secretNames,
		Cells: cells, NotBefore: now, Expires: now.Add(time.Duration(req.TTLSeconds) * time.Second),
		Nonce: hex.EncodeToString(nonce),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return store.Job{}, err
	}
	return store.Job{
		ID: jobID, HostID: h.ID, Recipe: payload.Recipe, Phase: req.Phase, State: store.JobQueued, DryRun: req.DryRun,
		Params: p.shown, CreatedBy: actor, Created: now, Expires: payload.Expires,
		History:  []store.Transition{{State: store.JobQueued, Time: now}},
		Envelope: &proto.Envelope{Payload: raw, Signature: sign.Sign(s.signPriv, raw), KeyID: s.keyID},
	}, nil
}

// storeJobs stores the jobs, keeps their secret values in the vault, audits job.create and wakes the hosts.
func (s *Server) storeJobs(ctx context.Context, actor string, req createJobRequest, rv store.RecipeVersion, jobs []store.Job, secrets map[string][]string, extra map[string]any) ([]createdJob, error) {
	created, err := s.st.CreateJobs(ctx, jobs)
	if err != nil {
		return nil, err
	}
	out := make([]createdJob, len(created))
	ids := make([]string, len(created))
	for i, j := range created {
		out[i] = createdJob{j.ID, j.HostID, j.State}
		ids[i] = j.ID
		if len(secrets[j.ID]) > 0 {
			s.vault.put(j.ID, secretValues(secrets[j.ID]))
		}
	}
	// The audit detail holds ids and the recipe only: never parameter values.
	detail := map[string]any{"jobs": ids, "recipe": rv.Name, "version": rv.Version, "phase": req.Phase, "dry_run": req.DryRun}
	if req.AckRisk {
		detail["ack_risk"] = true
		detail["ack_via"] = req.AckVia
	}
	maps.Copy(detail, extra)
	if _, err := s.audit.Append(ctx, actor, "job.create", "recipe:"+rv.Name, detail); err != nil {
		return nil, err
	}
	for _, j := range created {
		s.hub.notify(j.HostID)
	}
	return out, nil
}

func truncStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- dispatch

var errSkip = errors.New("skip")

// dispatchFor moves the host's queued jobs to dispatched and returns their envelopes. Jobs past
// their expiry become expired instead. Secret values are wiped from storage at dispatch.
func (s *Server) dispatchFor(ctx context.Context, hostID string) ([]proto.Envelope, error) {
	queued, err := s.st.JobsByState(ctx, hostID, store.JobQueued)
	if err != nil {
		return nil, err
	}
	var out []proto.Envelope
	for _, q := range queued {
		if q.Wait != "" {
			ready, err := s.settleWait(ctx, q)
			if err != nil {
				return nil, err
			}
			if !ready {
				continue
			}
		}
		var env proto.Envelope
		got, expired := false, false
		_, err := s.st.UpdateJob(ctx, q.ID, func(j *store.Job) error {
			if j.State != store.JobQueued || j.Envelope == nil || j.Wait != "" {
				return errSkip // cancelled or taken meanwhile
			}
			if !s.now().Before(j.Expires) {
				s.setState(j, store.JobExpired)
				expired = true
				return nil
			}
			env = *j.Envelope
			got = true
			s.setState(j, store.JobDispatched)
			j.Envelope = nil // wipe secret parameter values from storage at dispatch
			return nil
		})
		if err != nil && !errors.Is(err, errSkip) {
			return nil, err
		}
		if expired {
			s.auditSystem(ctx, "job.expire", q.ID, map[string]any{"id": q.ID})
		}
		if got {
			out = append(out, env)
		}
	}
	return out, nil
}

func (s *Server) auditSystem(ctx context.Context, action, jobID string, detail map[string]any) {
	if _, err := s.audit.Append(ctx, "system", action, "job:"+jobID, detail); err != nil {
		s.log.Error("audit append failed", "action", action, "err", err.Error())
	}
}

// ---- result

func cutUTF8(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	s = s[:max]
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s, true
}

// completeJob stores a result reported by the addressed host. Everything in res is untrusted.
func (s *Server) completeJob(ctx context.Context, hostID, jobID string, res proto.Result) error {
	switch res.Status {
	case proto.StatusSucceeded, proto.StatusFailed, proto.StatusRejected:
	default:
		return invalid("status must be succeeded, failed or rejected")
	}
	if len(res.Cells) > maxResultCells {
		return invalid("too many cell results")
	}
	defer s.live.endJob(jobID)
	_, err := s.st.UpdateJob(ctx, jobID, func(j *store.Job) error {
		if j.HostID != hostID {
			return notFound("job")
		}
		// An expired job still takes a late result, but only from a host that was given the job.
		if j.State != store.JobDispatched && j.State != store.JobRunning && !(j.State == store.JobExpired && wasDispatched(*j)) {
			return conflict("job is " + j.State + ", no result expected")
		}
		j.Result = s.cleanResult(j, jobID, res)
		s.setState(j, res.Status)
		return nil
	})
	if err != nil {
		return err
	}
	s.vault.drop(jobID)
	s.hub.notify(hostID) // the next scaffold step may be ready
	_, err = s.audit.Append(ctx, "host:"+hostID, "job.complete", "job:"+jobID, map[string]any{"id": jobID, "status": res.Status})
	return err
}

// cleanResult cuts and redacts what the host reported. A job with secret parameters whose values the
// server no longer holds (restart, expiry) gets its output withheld: the agent redacts too, but the
// host is not trusted to be the only check.
func (s *Server) cleanResult(j *store.Job, jobID string, res proto.Result) *proto.Result {
	secrets := s.vault.get(jobID)
	lost := !s.vault.has(jobID) && hasRedacted(j.Params)
	text := func(v string, max int) string {
		if lost {
			return withheld
		}
		out, _ := cutUTF8(redact(v, secrets), max)
		return out
	}
	clean := proto.Result{Status: res.Status, Cells: make([]proto.CellResult, 0, len(res.Cells))}
	clean.Reason = text(res.Reason, maxTextBytes)
	clean.Message = text(res.Message, maxOutputBytes)
	for _, c := range res.Cells {
		c.ID, _ = cutUTF8(c.ID, 64)
		if lost {
			c.Output = withheld
		} else {
			out, cut := cutUTF8(c.Output, maxOutputBytes)
			c.Output = redact(out, secrets)
			c.Truncated = c.Truncated || cut
		}
		clean.Cells = append(clean.Cells, c)
	}
	return &clean
}

func wasDispatched(j store.Job) bool {
	for _, t := range j.History {
		if t.State == store.JobDispatched {
			return true
		}
	}
	return false
}

func hasRedacted(p map[string]string) bool {
	for _, v := range p {
		if v == redacted {
			return true
		}
	}
	return false
}

// ---- cancel, expire, revoke

func (s *Server) cancelJob(ctx context.Context, actor, jobID, reason string) (store.Job, error) {
	j, err := s.st.UpdateJob(ctx, jobID, func(j *store.Job) error {
		if j.State != store.JobQueued && j.State != store.JobDispatched {
			return conflict("job is " + j.State + " and cannot be cancelled")
		}
		s.setState(j, store.JobCancelled)
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return j, notFound("job")
		}
		return j, err
	}
	s.vault.drop(jobID)
	detail := map[string]any{"id": jobID}
	if reason != "" {
		detail["reason"] = reason
	}
	_, err = s.audit.Append(ctx, actor, "job.cancel", "job:"+jobID, detail)
	return j, err
}

// sweepAt is when Sweep may expire the job: its expiry for a queued job, plus dispatchGrace once a host has it.
func sweepAt(j store.Job) time.Time {
	if j.State == store.JobDispatched {
		return j.Expires.Add(dispatchGrace)
	}
	return j.Expires
}

// Sweep expires queued jobs whose expiry has passed and dispatched jobs a grace period after it.
func (s *Server) Sweep(ctx context.Context) error {
	if err := s.st.PurgeSessions(ctx, s.now()); err != nil && !errors.Is(err, store.ErrUnsupported) {
		return err
	}
	if err := s.sweepAIRuns(ctx); err != nil {
		return err
	}
	if err := s.runSchedules(ctx); err != nil { // a schedule problem must not stop job expiry
		s.log.Error("run schedules failed", "err", err.Error())
	}
	jobs, err := s.st.JobsByState(ctx, "", store.JobQueued, store.JobDispatched)
	if err != nil {
		return err
	}
	for _, q := range jobs {
		if q.Wait != "" { // a waiting step does not expire: it runs or is cancelled with the step before
			if _, err := s.settleWait(ctx, q); err != nil {
				return err
			}
			continue
		}
		if s.now().Before(sweepAt(q)) {
			continue
		}
		expired := false
		_, err := s.st.UpdateJob(ctx, q.ID, func(j *store.Job) error {
			if (j.State != store.JobQueued && j.State != store.JobDispatched) || s.now().Before(sweepAt(*j)) {
				return errSkip
			}
			s.setState(j, store.JobExpired)
			expired = true
			return nil
		})
		if err != nil && !errors.Is(err, errSkip) {
			return err
		}
		if expired {
			s.vault.drop(q.ID)
			s.auditSystem(ctx, "job.expire", q.ID, map[string]any{"id": q.ID})
		}
	}
	return nil
}

// revokeHost marks the host revoked and cancels its queued and dispatched jobs.
func (s *Server) revokeHost(ctx context.Context, actor, hostID string) (store.Host, error) {
	h, err := s.st.UpdateHost(ctx, hostID, func(h *store.Host) error { h.Revoked = true; return nil })
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return h, notFound("host")
		}
		return h, err
	}
	active, err := s.st.JobsByState(ctx, hostID, store.JobQueued, store.JobDispatched)
	if err != nil {
		return h, err
	}
	var cancelled []string
	for _, j := range active {
		if _, err := s.cancelJob(ctx, actor, j.ID, "host revoked"); err == nil {
			cancelled = append(cancelled, j.ID)
		} else if ae := (*apiError)(nil); !errors.As(err, &ae) || ae.Status != http.StatusConflict {
			return h, err
		}
	}
	_, err = s.audit.Append(ctx, actor, "host.revoke", "host:"+hostID, map[string]any{"id": hostID, "jobs_cancelled": cancelled})
	return h, err
}
