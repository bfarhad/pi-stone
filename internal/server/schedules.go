package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

// Schedules run a recipe on hosts later, once or repeating. When a schedule is due the sweeper creates its jobs through
// createJobs, like POST /v1/jobs, so the verification gate, the host checks and the audit all apply at that moment.
// The recipe version is pinned and the risk acknowledgement is given when the schedule is made. A schedule never holds
// secret parameter values (the vault that keeps them is in memory only).
const (
	schedulesMax    = 100
	scheduleMinStep = 5           // minutes between repeats
	scheduleMaxStep = 525600      // one year
	scheduleSlack   = time.Minute // "at" may be this far in the past (clock drift between browser and server)
)

type scheduleView struct {
	store.Schedule
	Done bool `json:"done"` // a one-off schedule that has run
}

func viewSchedule(sc store.Schedule) scheduleView {
	return scheduleView{sc, sc.EveryMinutes == 0 && sc.Runs > 0}
}

// nextAfter returns the first time t + k*step (k >= 0) that is after now, so a server that was down does not run a missed
// repeat many times.
func nextAfter(t time.Time, stepMin int, now time.Time) time.Time {
	step := time.Duration(stepMin) * time.Minute
	if t.After(now) || step <= 0 {
		return t
	}
	k := now.Sub(t)/step + 1
	return t.Add(k * step)
}

// createSchedule is POST /v1/schedules.
func (s *Server) createSchedule(w http.ResponseWriter, r *http.Request, a actor) error {
	var b struct {
		createJobRequest
		Name         string `json:"name"`
		At           string `json:"at"`
		EveryMinutes int    `json:"every_minutes"`
	}
	if e := decodeJSON(w, r, 64<<10, true, &b); e != nil {
		return e
	}
	if b.Name != "" && !validName(b.Name) {
		return invalid("name must be 1 to 64 characters without control characters")
	}
	at, err := time.Parse(time.RFC3339, b.At)
	if err != nil {
		return invalid("at must be a time like 2026-12-01T03:00:00Z")
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	if at.Before(now.Add(-scheduleSlack)) {
		return invalid("at is in the past")
	}
	if b.EveryMinutes != 0 && (b.EveryMinutes < scheduleMinStep || b.EveryMinutes > scheduleMaxStep) {
		return invalid(fmt.Sprintf("every_minutes must be 0 (once) or %d to %d", scheduleMinStep, scheduleMaxStep))
	}
	ctx := r.Context()
	req := b.createJobRequest
	p, err := s.prepareJob(ctx, &req)
	if err != nil {
		return err
	}
	for _, n := range p.secretNames { // only values the operator typed: a default stays in the recipe and is resolved at run time
		if v, ok := req.Params[n]; ok && fmt.Sprint(v) != "" {
			return invalid("a schedule cannot hold secret parameter values: run the job by hand or use a default in the recipe")
		}
	}
	for _, id := range req.Hosts {
		h, err := s.st.GetHost(ctx, id)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return notFound("host " + truncStr(id, 64))
			}
			return err
		}
		if h.Revoked || h.Pending {
			return conflict("host " + h.Name + " is not approved")
		}
	}
	if needsAck(req, p.comp) && !req.AckRisk {
		return errf(http.StatusConflict, "ack_required", ackWarning)
	}
	existing, err := s.st.ListSchedules(ctx)
	if err != nil {
		return err
	}
	if len(existing) >= schedulesMax {
		return conflict(fmt.Sprintf("at most %d schedules: delete one first", schedulesMax))
	}
	name := b.Name
	if name == "" {
		name = p.rv.Name
	}
	sc := store.Schedule{ID: newID("sch_", 8), Name: name, Recipe: p.rv.Name, Version: p.rv.Version, Hosts: dedupe(req.Hosts), Phase: req.Phase,
		Params: req.Params, DryRun: req.DryRun, TTLSeconds: req.TTLSeconds, AckRisk: req.AckRisk, AckVia: req.AckVia, EveryMinutes: b.EveryMinutes, Enabled: true,
		Next: at.UTC().Truncate(time.Microsecond), CreatedBy: a.String(), Created: now}
	if err := s.st.CreateSchedule(ctx, sc); err != nil {
		return err
	}
	detail := map[string]any{"id": sc.ID, "recipe": sc.Recipe, "version": sc.Version, "phase": sc.Phase, "hosts": len(sc.Hosts), "next": sc.Next, "every_minutes": sc.EveryMinutes, "dry_run": sc.DryRun}
	if sc.AckRisk {
		detail["ack_risk"], detail["ack_via"] = true, req.AckVia
	}
	if err := s.record(ctx, a, "schedule.create", "schedule:"+sc.ID, detail); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, viewSchedule(sc))
	return nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request, _ actor) error {
	l, err := s.st.ListSchedules(r.Context())
	if err != nil {
		return err
	}
	items := make([]scheduleView, len(l))
	for i, sc := range l {
		items[i] = viewSchedule(sc)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// patchSchedule is PATCH /v1/schedules/{id} {enabled, name, at, every_minutes}: pause, resume or edit.
// at sets the next run; every_minutes 0 makes it a one-off. The recipe, hosts and phase stay: make a new schedule for those.
func (s *Server) patchSchedule(w http.ResponseWriter, r *http.Request, a actor) error {
	var b struct {
		Enabled      *bool   `json:"enabled"`
		Name         *string `json:"name"`
		At           *string `json:"at"`
		EveryMinutes *int    `json:"every_minutes"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &b); e != nil {
		return e
	}
	if b.Enabled == nil && b.Name == nil && b.At == nil && b.EveryMinutes == nil {
		return invalid("give enabled, name, at or every_minutes")
	}
	if b.Name != nil && !validName(*b.Name) {
		return invalid("name must be 1 to 64 characters without control characters")
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	var at time.Time
	if b.At != nil {
		t, err := time.Parse(time.RFC3339, *b.At)
		if err != nil {
			return invalid("at must be a time like 2026-12-01T03:00:00Z")
		}
		if t.Before(now.Add(-scheduleSlack)) {
			return invalid("at is in the past")
		}
		at = t.UTC().Truncate(time.Microsecond)
	}
	if e := b.EveryMinutes; e != nil && *e != 0 && (*e < scheduleMinStep || *e > scheduleMaxStep) {
		return invalid(fmt.Sprintf("every_minutes must be 0 (once) or %d to %d", scheduleMinStep, scheduleMaxStep))
	}
	id := r.PathValue("id")
	sc, err := s.st.UpdateSchedule(r.Context(), id, func(x *store.Schedule) error {
		if b.At != nil && x.EveryMinutes == 0 && x.Runs > 0 && (b.EveryMinutes == nil || *b.EveryMinutes == 0) {
			return conflict("a one-off schedule has run: make a new one")
		}
		if b.Name != nil {
			x.Name = *b.Name
		}
		if b.EveryMinutes != nil {
			x.EveryMinutes = *b.EveryMinutes
		}
		if b.At != nil {
			x.Next = at
		}
		enable := x.Enabled
		if b.Enabled != nil {
			enable = *b.Enabled
		}
		if enable && (!x.Enabled || b.At != nil || b.EveryMinutes != nil) {
			switch {
			case x.EveryMinutes == 0 && x.Runs > 0:
				return conflict("a one-off schedule has run: make a new one")
			case x.EveryMinutes == 0 && x.Next.Before(now):
				return conflict("the time has passed: set a new time")
			}
			x.Next = nextAfter(x.Next, x.EveryMinutes, now)
		}
		x.Enabled = enable
		return nil
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("schedule")
		}
		return err
	}
	action, detail := "schedule.update", map[string]any{"id": id}
	switch {
	case b.Name != nil || b.At != nil || b.EveryMinutes != nil:
		detail["name"], detail["next"], detail["every_minutes"], detail["enabled"] = sc.Name, sc.Next, sc.EveryMinutes, sc.Enabled
	case sc.Enabled:
		action = "schedule.resume"
	default:
		action = "schedule.pause"
	}
	if err := s.record(r.Context(), a, action, "schedule:"+id, detail); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, viewSchedule(sc))
	return nil
}

// runScheduleNow is POST /v1/schedules/{id}/run: create the schedule's jobs now, with the acknowledgement given when it
// was made. The next planned run stays; a paused schedule can run too. Errors go back to the caller and onto the schedule.
func (s *Server) runScheduleNow(w http.ResponseWriter, r *http.Request, a actor) error {
	ctx, id := r.Context(), r.PathValue("id")
	now := s.now().UTC().Truncate(time.Microsecond)
	sc, err := s.st.UpdateSchedule(ctx, id, func(x *store.Schedule) error { x.LastRun = now; return nil })
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("schedule")
		}
		return err
	}
	ids, jerr := s.fireSchedule(ctx, sc)
	detail := map[string]any{"schedule": id, "jobs": ids, "manual": true}
	if jerr != nil {
		detail["error"], _ = cutUTF8(jerr.Error(), 300)
	}
	if err := s.record(ctx, a, "schedule.run", "schedule:"+id, detail); err != nil {
		return err
	}
	if errors.Is(jerr, errStore) {
		return jerr
	}
	if errors.Is(jerr, errNoHost) {
		return conflict(jerr.Error())
	}
	if jerr != nil {
		return jerr
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedule": id, "jobs": ids})
	return nil
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.PathValue("id")
	if err := s.st.DeleteSchedule(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("schedule")
		}
		return err
	}
	if err := s.record(r.Context(), a, "schedule.delete", "schedule:"+id, map[string]any{"id": id}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
	return nil
}

// runSchedules creates the jobs of every schedule that is due. It runs in the sweep. A due schedule is claimed first
// (its next time moves on, a one-off one is switched off), then the jobs are created: a crash in between skips one run
// and never runs it twice. A failure (host offline, recipe no longer verified) is kept on the schedule and shown.
func (s *Server) runSchedules(ctx context.Context) error {
	l, err := s.st.ListSchedules(ctx)
	if err != nil {
		if errors.Is(err, store.ErrUnsupported) {
			return nil
		}
		return err
	}
	for _, c := range l {
		now := s.now().UTC().Truncate(time.Microsecond)
		if !c.Enabled || c.Next.After(now) {
			continue
		}
		var due bool
		sc, err := s.st.UpdateSchedule(ctx, c.ID, func(x *store.Schedule) error {
			if !x.Enabled || x.Next.After(now) {
				return errSkip
			}
			due = true
			x.Runs++
			x.LastRun = now
			if x.EveryMinutes == 0 {
				x.Enabled = false
			} else {
				x.Next = nextAfter(x.Next, x.EveryMinutes, now)
			}
			return nil
		})
		if errors.Is(err, errSkip) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if !due {
			continue
		}
		ids, jerr := s.fireSchedule(ctx, sc)
		if errors.Is(jerr, errStore) {
			return jerr
		}
		detail := map[string]any{"schedule": sc.ID, "jobs": ids}
		if jerr != nil {
			detail["error"], _ = cutUTF8(jerr.Error(), 300)
		}
		if _, err := s.audit.Append(ctx, "system", "schedule.run", "schedule:"+sc.ID, detail); err != nil {
			s.log.Error("audit append failed", "action", "schedule.run", "err", err.Error())
		}
	}
	return nil
}

// errNoHost: no host fits the schedule at run time.
var errNoHost = errors.New("no host can run it now")

// errStore wraps a failure to save the run's outcome on the schedule.
var errStore = errors.New("store")

// fireSchedule creates the jobs of one schedule and keeps their ids, or the error, on it.
func (s *Server) fireSchedule(ctx context.Context, sc store.Schedule) ([]string, error) {
	hosts, jerr := s.scheduleHosts(ctx, sc)
	var jobs []createdJob
	if jerr == nil && len(hosts) == 0 {
		jerr = errNoHost
	} else if jerr == nil {
		jobs, jerr = s.createJobs(ctx, "schedule:"+sc.ID, createJobRequest{Recipe: sc.Recipe, Version: sc.Version, Hosts: hosts, Phase: sc.Phase,
			Params: sc.Params, DryRun: sc.DryRun, TTLSeconds: sc.TTLSeconds, AckRisk: sc.AckRisk, AckVia: sc.AckVia})
	}
	var ids []string
	for _, j := range jobs {
		ids = append(ids, j.ID)
	}
	msg := ""
	if jerr != nil {
		msg, _ = cutUTF8(jerr.Error(), 300)
		s.log.Warn("scheduled run failed", "schedule", sc.ID, "err", msg)
	}
	if _, err := s.st.UpdateSchedule(ctx, sc.ID, func(x *store.Schedule) error { x.LastJobs, x.LastError = ids, msg; return nil }); err != nil && !errors.Is(err, store.ErrNotFound) {
		return ids, fmt.Errorf("%w: %w", errStore, err)
	}
	return ids, jerr
}
