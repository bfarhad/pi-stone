package server

import (
	"context"
	"embed"
	"errors"
	"time"

	"github.com/bfarhad/pi-stone/internal/recipe"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Recipes shipped with pi-stone. They are stored as verified versions at start (a reviewed build ships them), and the
// first time a CVE scan (linux.os.cve-scan, freebsd.os.cve-scan) is stored a daily schedule on all hosts is made for
// it; the hosts of the other OS are left out of its runs. <os>.os.get-facts runs once on each new host. The others
// get no schedule.
// Names are <os>.<area>.<action>; pi.command keeps its name because the pi extension on hosts proposes it by name.

//go:embed builtin/*.recipe.yaml
var builtinFS embed.FS

const (
	builtinScan      = "linux.os.cve-scan"
	builtinFacts     = ".os.get-facts" // after the host OS: linux.os.get-facts, freebsd.os.get-facts
	builtinCommand   = "pi.command"    // a shell command pi wrote (ai.commands any)
	builtinScanEvery = 24 * 60         // minutes
	systemActorID    = "system"
)

var systemActor = actor{ID: systemActorID, Name: systemActorID}

// builtinScans are the CVE scans with a daily built-in schedule, and the schedule's name.
var builtinScans = map[string]string{builtinScan: "Daily CVE scan", "freebsd.os.cve-scan": "Daily CVE scan (FreeBSD)"}

// renamedBuiltins maps the names built-ins had before 0.8.49 to their names now.
var renamedBuiltins = map[string]string{"os.cve-scan": builtinScan, "os.upgrade": "linux.os.upgrade", "os.patch-cves": "linux.os.patch-cves"}

// seedBuiltins stores each built-in recipe whose text is new (an unchanged one is a no-op, matched by checksum) and keeps
// the built-in schedule on the newest built-in linux.os.cve-scan version.
func (s *Server) seedBuiltins(ctx context.Context) error {
	files, err := builtinFS.ReadDir("builtin")
	if err != nil {
		return err
	}
	for _, f := range files {
		body, err := builtinFS.ReadFile("builtin/" + f.Name())
		if err != nil {
			return err
		}
		rv, created, err := s.addRecipe(ctx, systemActor, body, map[string]any{"builtin": true})
		if err != nil {
			return err
		}
		if !created && rv.Status != store.RecipeDraft {
			continue // stored before; a draft is a start cut short, so it is promoted now
		}
		if _, err := s.st.UpdateRecipeStatus(ctx, rv.Name, rv.Version, func(x *store.RecipeVersion) error { x.Status = store.RecipeVerified; return nil }); err != nil {
			return err
		}
		if err := s.record(ctx, systemActor, "recipe.promote", "recipe:"+rv.Name, map[string]any{"name": rv.Name, "version": rv.Version, "from": store.RecipeDraft, "to": store.RecipeVerified, "builtin": true}); err != nil {
			return err
		}
		if _, scan := builtinScans[rv.Name]; created && scan {
			if err := s.seedScanSchedule(ctx, rv.Name, rv.Version); err != nil && !errors.Is(err, store.ErrUnsupported) {
				return err
			}
		}
	}
	return s.retireRenamed(ctx)
}

// retireRenamed moves the schedules of a built-in's old name to its new name and deprecates the old versions that
// could still run: the old name stays in the job history but no longer runs. Drafts an operator saved stay.
func (s *Server) retireRenamed(ctx context.Context) error {
	scs, err := s.st.ListSchedules(ctx)
	if err != nil && !errors.Is(err, store.ErrUnsupported) {
		return err
	}
	for old, name := range renamedBuiltins {
		last, err := s.st.GetRecipeVersion(ctx, old, 0)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		cur, err := s.st.GetRecipeVersion(ctx, name, 0)
		if err != nil {
			return err
		}
		for _, sc := range scs {
			if sc.Recipe != old {
				continue
			}
			if _, err := s.st.UpdateSchedule(ctx, sc.ID, func(x *store.Schedule) error { x.Recipe, x.Version = name, cur.Version; return nil }); err != nil {
				return err
			}
			if err := s.record(ctx, systemActor, "schedule.update", "schedule:"+sc.ID, map[string]any{"id": sc.ID, "recipe": name, "version": cur.Version, "renamed_from": old}); err != nil {
				return err
			}
		}
		for v := last.Version; v >= 1; v-- {
			rv, err := s.st.GetRecipeVersion(ctx, old, v)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if rv.Status != store.RecipeVerified && rv.Status != store.RecipeApproved {
				continue
			}
			if _, err := s.st.UpdateRecipeStatus(ctx, old, v, func(x *store.RecipeVersion) error { x.Status = store.RecipeDeprecated; return nil }); err != nil {
				return err
			}
			if err := s.record(ctx, systemActor, "recipe.promote", "recipe:"+old, map[string]any{"name": old, "version": v, "from": rv.Status, "to": store.RecipeDeprecated, "renamed_to": name}); err != nil {
				return err
			}
		}
	}
	return nil
}

// seedScanSchedule makes the daily schedule of a built-in scan with version 1, and moves an existing built-in schedule
// to a newer built-in version. A schedule the operator deleted is not made again.
func (s *Server) seedScanSchedule(ctx context.Context, name string, version int) error {
	l, err := s.st.ListSchedules(ctx)
	if err != nil {
		return err
	}
	for _, sc := range l {
		if sc.CreatedBy == systemActorID && (sc.Recipe == name || renamedBuiltins[sc.Recipe] == name) {
			_, err := s.st.UpdateSchedule(ctx, sc.ID, func(x *store.Schedule) error { x.Recipe, x.Version = name, version; return nil })
			return err
		}
	}
	if version != 1 {
		return nil
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	sc := store.Schedule{ID: newID("sch_", 8), Name: builtinScans[name], Recipe: name, Version: version, Hosts: []string{}, AllHosts: true, Phase: "apply",
		AckRisk: true, EveryMinutes: builtinScanEvery, Enabled: true, Next: now.Add(10 * time.Minute), CreatedBy: systemActorID, Created: now}
	if err := s.st.CreateSchedule(ctx, sc); err != nil {
		return err
	}
	return s.record(ctx, systemActor, "schedule.create", "schedule:"+sc.ID, map[string]any{"id": sc.ID, "recipe": sc.Recipe, "version": sc.Version,
		"phase": sc.Phase, "all_hosts": true, "next": sc.Next, "every_minutes": sc.EveryMinutes, "builtin": true})
}

// scheduleHosts is every approved host that can run the schedule now, for a schedule on all hosts; the listed hosts
// otherwise. Hosts that cannot run it (offline, other OS) are left out instead of failing the run.
func (s *Server) scheduleHosts(ctx context.Context, sc store.Schedule) ([]string, error) {
	if !sc.AllHosts {
		return sc.Hosts, nil
	}
	hs, err := s.allHosts(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, h := range hs {
		if !h.Pending && len(ids) < maxJobHosts { // shortcut: at most maxJobHosts hosts per run; split the fleet past that
			ids = append(ids, h.ID)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	plan, err := s.planJobs(ctx, createJobRequest{Recipe: sc.Recipe, Version: sc.Version, Hosts: ids, Phase: sc.Phase, DryRun: sc.DryRun})
	if err != nil {
		return nil, err
	}
	ids = ids[:0]
	for _, row := range plan.Hosts {
		if row.WillRun {
			ids = append(ids, row.HostID)
		}
	}
	return ids, nil
}

// factsJob queues <os>.os.get-facts on a host that was just enrolled or approved, so its first report is there without
// a click. A host whose OS has none (macOS, Windows), or that cannot run it, gets no job; a failure is only logged.
func (s *Server) factsJob(ctx context.Context, h store.Host) {
	name := recipe.HostOS(h.Facts) + builtinFacts
	if _, err := s.st.GetRecipeVersion(ctx, name, 0); err != nil {
		return
	}
	jobs, err := s.createJobs(ctx, systemActorID, createJobRequest{Recipe: name, Hosts: []string{h.ID}, Phase: "apply"})
	if err != nil {
		s.log.Info("no facts job for the new host", "host", h.ID, "recipe", name, "reason", err.Error())
		return
	}
	s.log.Info("facts job queued for the new host", "host", h.ID, "job", jobs[0].ID)
}
