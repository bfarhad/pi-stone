package server

import (
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Live job output and agent warnings. Both are kept in memory: they help while a job runs or a host
// misbehaves, the job result and the audit log are the record.
// shortcut: memory only, lost on restart and per server node; persist when PostgreSQL runs several nodes.

const (
	liveOutputMax   = 64 << 10 // what an agent sends: the tail of the running cell
	agentLogPerHost = 100
)

type liveOut struct {
	Cell    string    `json:"cell"`
	Output  string    `json:"output"`
	Updated time.Time `json:"updated"`
	host    string
}

type liveState struct {
	mu    sync.Mutex
	jobs  map[string]liveOut         // job id -> output of the running cell
	logs  map[string][]proto.LogLine // host id -> newest agent warnings and errors
	usage map[string][]usagePoint    // host id -> resource use, one point per usageStep, oldest first
}

// Resource history: the last reading of each usageStep for usageKeep. shortcut: memory only like the rest here, so a
// restart starts the charts empty; persist when people need longer history.
const (
	usageStep = 5 * time.Minute
	usageKeep = 24 * time.Hour
)

type usagePoint struct {
	Time time.Time `json:"time"`
	proto.Usage
}

func (l *liveState) addUsage(host string, t time.Time, u proto.Usage) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.usage == nil {
		l.usage = map[string][]usagePoint{}
	}
	ps := l.usage[host]
	if n := len(ps); n > 0 && ps[n-1].Time.Truncate(usageStep).Equal(t.Truncate(usageStep)) {
		ps[n-1] = usagePoint{t, u}
	} else {
		ps = append(ps, usagePoint{t, u})
	}
	i := 0
	for i < len(ps) && t.Sub(ps[i].Time) > usageKeep {
		i++
	}
	l.usage[host] = ps[i:]
}

func (l *liveState) usageOf(host string) []usagePoint {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]usagePoint{}, l.usage[host]...)
}

// cleanUsage bounds what an agent reports; nil stays nil.
func cleanUsage(u *proto.Usage) *proto.Usage {
	if u == nil {
		return nil
	}
	x := *u
	if p := x.CPUPercent; p != nil {
		v := min(max(*p, 0), 100)
		if *p != *p { // NaN
			x.CPUPercent = nil
		} else {
			x.CPUPercent = &v
		}
	}
	x.CPUs = min(max(x.CPUs, 0), 1<<16)
	if x.Load1 < 0 || x.Load1 != x.Load1 || x.Load1 > 1e6 {
		x.Load1 = 0
	}
	x.MemUsed, x.DiskUsed, x.Uptime = min(x.MemUsed, x.MemTotal), min(x.DiskUsed, x.DiskTotal), max(x.Uptime, 0)
	return &x
}

// getHostUsage is GET /v1/hosts/{id}/usage: the host's resource use of the last 24 hours, one point per 5 minutes.
func (s *Server) getHostUsage(w http.ResponseWriter, r *http.Request, _ actor) error {
	h, err := s.st.GetHost(r.Context(), r.PathValue("id"))
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"step_seconds": int(usageStep.Seconds()), "items": s.live.usageOf(h.ID)})
	return nil
}

func (l *liveState) setJob(id string, o liveOut) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.jobs == nil {
		l.jobs = map[string]liveOut{}
	}
	for k, v := range l.jobs { // jobs that never finished (agent gone): drop after an hour
		if o.Updated.Sub(v.Updated) > time.Hour {
			delete(l.jobs, k)
		}
	}
	l.jobs[id] = o
}

func (l *liveState) job(id string) (liveOut, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	o, ok := l.jobs[id]
	return o, ok
}

func (l *liveState) endJob(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.jobs, id)
}

func (l *liveState) addLog(host string, lines []proto.LogLine) {
	if len(lines) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.logs == nil {
		l.logs = map[string][]proto.LogLine{}
	}
	all := append(l.logs[host], lines...)
	if len(all) > agentLogPerHost {
		all = all[len(all)-agentLogPerHost:]
	}
	l.logs[host] = all
}

func (l *liveState) log(host string) []proto.LogLine {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]proto.LogLine, 0, len(l.logs[host]))
	for i := len(l.logs[host]) - 1; i >= 0; i-- { // newest first
		out = append(out, l.logs[host][i])
	}
	return out
}

// cleanLog keeps at most 20 lines of a heartbeat, with known levels and bounded text.
func cleanLog(in []proto.LogLine, now time.Time) []proto.LogLine {
	if len(in) > 20 {
		in = in[len(in)-20:]
	}
	var out []proto.LogLine
	for _, l := range in {
		if l.Level != "WARN" && l.Level != "ERROR" {
			continue
		}
		if l.Time.IsZero() || l.Time.After(now.Add(time.Minute)) {
			l.Time = now // a host clock ahead of ours must not sort lines into the future
		}
		out = append(out, proto.LogLine{Time: l.Time.UTC(), Level: l.Level, Msg: cleanStr(l.Msg, 300), Attrs: cleanStr(l.Attrs, 1000)})
	}
	return out
}

// jobProgress takes the output so far of the running cell of a job of this host.
func (s *Server) jobProgress(w http.ResponseWriter, r *http.Request, h store.Host) error {
	var req proto.JobProgress
	if e := decodeJSON(w, r, 6*liveOutputMax+4<<10, false, &req); e != nil { // JSON escapes a control byte as 6 bytes
		return e
	}
	j, err := s.st.GetJob(r.Context(), r.PathValue("id"))
	if err != nil || j.HostID != h.ID {
		return notFound("job")
	}
	if j.State != "dispatched" {
		return conflict("job is " + j.State)
	}
	out := req.Output
	if len(out) > liveOutputMax {
		out = out[len(out)-liveOutputMax:]
	}
	s.live.setJob(j.ID, liveOut{Cell: cleanStr(req.Cell, 100), Output: strings.ToValidUTF8(out, string(utf8.RuneError)), Updated: s.now().UTC(), host: h.ID})
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (s *Server) getAgentLog(w http.ResponseWriter, r *http.Request, _ actor) error {
	h, err := s.st.GetHost(r.Context(), r.PathValue("id"))
	if err != nil {
		if err == store.ErrNotFound {
			return notFound("host")
		}
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": s.live.log(h.ID)})
	return nil
}
