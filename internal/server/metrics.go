package server

import (
	"net/http"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

// metricsRanges are the Overview ranges and their bucket size.
var metricsRanges = map[string]struct{ span, step time.Duration }{
	"24h": {24 * time.Hour, time.Hour},
	"7d":  {7 * 24 * time.Hour, 6 * time.Hour},
	"30d": {30 * 24 * time.Hour, 24 * time.Hour},
}

// jobCounts counts jobs by outcome. Applied: apply phase, not a dry run, succeeded: the job changed the host.
type jobCounts struct {
	Runs      int `json:"runs"`
	Succeeded int `json:"succeeded"`
	Failed    int `json:"failed"` // failed or rejected
	Other     int `json:"other"`  // queued, running, expired, cancelled
	Applied   int `json:"applied"`
}

func (c *jobCounts) add(j store.Job) {
	c.Runs++
	switch j.State {
	case store.JobSucceeded:
		c.Succeeded++
		if j.Phase == "apply" && !j.DryRun {
			c.Applied++
		}
	case store.JobFailed, store.JobRejected:
		c.Failed++
	default:
		c.Other++
	}
}

type metricsBucket struct {
	Start time.Time `json:"start"`
	jobCounts
}

type recipeMetrics struct {
	Name string `json:"name"`
	jobCounts
}

type changeView struct {
	JobID    string    `json:"job_id"`
	HostID   string    `json:"host_id"`
	Recipe   string    `json:"recipe"`
	Finished time.Time `json:"finished"`
}

// getMetrics is GET /v1/metrics?range=24h|7d|30d: fleet activity from the job history.
func (s *Server) getMetrics(w http.ResponseWriter, r *http.Request, _ actor) error {
	rg := r.URL.Query().Get("range")
	if rg == "" {
		rg = "24h"
	}
	m, ok := metricsRanges[rg]
	if !ok {
		return invalid("range must be 24h, 7d or 30d")
	}
	n := int(m.span / m.step)
	end := s.now().UTC().Truncate(m.step).Add(m.step) // whole steps, so buckets do not shift on each refresh
	since := end.Add(-m.span)
	buckets := make([]metricsBucket, n)
	for i := range buckets {
		buckets[i].Start = since.Add(time.Duration(i) * m.step)
	}
	var total jobCounts
	recipes := map[string]*recipeMetrics{}
	changed := map[string]bool{}
	var durs []float64
	changes := []changeView{} // never null in JSON: the Overview reads its length
	var latest []store.Job
	// shortcut: reads every job on each call (jobs are kept, no time index); add a created-time index past ~100k jobs.
	for after := int64(0); ; {
		js, err := s.st.ListJobs(r.Context(), store.JobFilter{}, after, 1000)
		if err != nil {
			return err
		}
		for _, j := range js {
			if latest = append(latest, j); len(latest) > 8 {
				latest = latest[1:]
			}
			if j.Created.Before(since) {
				continue
			}
			i := min(int(j.Created.Sub(since)/m.step), n-1)
			buckets[i].add(j)
			total.add(j)
			rm := recipes[j.Recipe.Name]
			if rm == nil {
				rm = &recipeMetrics{Name: j.Recipe.Name}
				recipes[j.Recipe.Name] = rm
			}
			rm.add(j)
			start, stop := jobSpan(j)
			if !start.IsZero() {
				durs = append(durs, stop.Sub(start).Seconds())
			}
			if j.State == store.JobSucceeded && j.Phase == "apply" && !j.DryRun {
				if stop.IsZero() {
					stop = j.Created
				}
				changed[j.HostID] = true
				changes = append(changes, changeView{JobID: j.ID, HostID: j.HostID, Recipe: j.Recipe.Name + "@" + strconv.Itoa(j.Recipe.Version), Finished: stop})
			}
		}
		if len(js) < 1000 {
			break
		}
		after = js[len(js)-1].Seq
	}
	top := make([]recipeMetrics, 0, len(recipes))
	for _, rm := range recipes {
		top = append(top, *rm)
	}
	sort.Slice(top, func(i, j int) bool {
		return top[i].Runs > top[j].Runs || top[i].Runs == top[j].Runs && top[i].Name < top[j].Name
	})
	slices.Reverse(changes)
	slices.Reverse(latest)
	views := make([]jobView, len(latest))
	for i, j := range latest {
		views[i] = viewJob(j)
	}
	resp := map[string]any{
		"range": rg, "since": since, "bucket_seconds": int(m.step.Seconds()), "buckets": buckets, "jobs": total,
		"hosts_changed": len(changed), "recipes": top[:min(len(top), 10)], "changes": changes[:min(len(changes), 10)],
		"latest_jobs": views, "success_rate": nil, "duration_seconds": nil,
	}
	if d := total.Succeeded + total.Failed; d > 0 {
		resp["success_rate"] = float64(total.Succeeded) / float64(d)
	}
	if len(durs) > 0 {
		sort.Float64s(durs)
		resp["duration_seconds"] = map[string]float64{"p50": durs[len(durs)/2], "p95": durs[len(durs)*95/100]}
	}
	// shortcut: counts AI runs among the newest 1000 only.
	if runs, err := s.st.ListAIRuns(r.Context(), store.AIRunFilter{}, 1000); err == nil {
		c := 0
		for _, ar := range runs {
			if !ar.Created.Before(since) {
				c++
			}
		}
		resp["ai_runs"] = c
	}
	writeJSON(w, http.StatusOK, resp)
	return nil
}

// jobSpan is when the job's first cell started and its last one finished; zero without cells.
func jobSpan(j store.Job) (start, stop time.Time) {
	if j.Result == nil || len(j.Result.Cells) == 0 {
		return
	}
	c := j.Result.Cells
	return c[0].Started, c[len(c)-1].Finished
}
