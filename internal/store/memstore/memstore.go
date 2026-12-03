// Package memstore is the in-memory Store used by tests and `pi-stone serve --dev`. Never a production mode.
package memstore

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

type Store struct {
	mu       sync.Mutex
	tokens   map[string]store.Token // by id
	enrolls  map[string]store.EnrollToken
	hosts    map[string]store.Host
	recipes  map[string][]store.RecipeVersion // by name, index = version-1
	jobs     map[string]store.Job
	airuns   map[string]store.AIRun
	runev    map[string][]store.RunEvent
	audit    []store.AuditEntry
	usage    []store.Usage
	users    map[string]store.User                 // by id
	scheds   map[string]store.Schedule             // by id
	piSess   map[string]map[string]store.PiSession // host id -> user 0x00 session id -> record
	piTrans  map[string]store.PiTranscript         // host id 0x00 id -> transcript
	sessions map[string]store.Session              // by hash
	hostSeq  int64
	jobSeq   int64
	closed   bool
}

func New() *Store {
	return &Store{
		tokens:   map[string]store.Token{},
		enrolls:  map[string]store.EnrollToken{},
		hosts:    map[string]store.Host{},
		recipes:  map[string][]store.RecipeVersion{},
		jobs:     map[string]store.Job{},
		airuns:   map[string]store.AIRun{},
		runev:    map[string][]store.RunEvent{},
		users:    map[string]store.User{},
		scheds:   map[string]store.Schedule{},
		piSess:   map[string]map[string]store.PiSession{},
		piTrans:  map[string]store.PiTranscript{},
		sessions: map[string]store.Session{},
	}
}

var _ store.Store = (*Store)(nil)

func (s *Store) Close() error               { return nil }
func (s *Store) Ping(context.Context) error { return nil }

func (s *Store) CreateToken(_ context.Context, t store.Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[t.ID] = store.Clone(t)
	return nil
}

func (s *Store) TokenByHash(_ context.Context, hash string) (store.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.Hash == hash && !t.Revoked {
			return t, nil
		}
	}
	return store.Token{}, store.ErrNotFound
}

func (s *Store) ListTokens(context.Context) ([]store.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Token
	for _, t := range s.tokens {
		if !t.Revoked {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created.Equal(out[j].Created) {
			return out[i].ID < out[j].ID
		}
		return out[i].Created.Before(out[j].Created)
	})
	return out, nil
}

func (s *Store) RevokeToken(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok || t.Revoked {
		return store.ErrNotFound
	}
	t.Revoked = true
	s.tokens[id] = t
	return nil
}

func (s *Store) RenameToken(_ context.Context, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok || t.Revoked {
		return store.ErrNotFound
	}
	t.Name = name
	s.tokens[id] = t
	return nil
}

func (s *Store) TouchToken(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[id]
	if !ok || t.Revoked {
		return store.ErrNotFound
	}
	t.LastUsed = at
	s.tokens[id] = t
	return nil
}

func (s *Store) CountTokens(ctx context.Context) (int, error) {
	l, _ := s.ListTokens(ctx)
	return len(l), nil
}

func (s *Store) CreateEnrollToken(_ context.Context, t store.EnrollToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.enrolls[t.ID] = store.Clone(t)
	return nil
}

func (s *Store) ConsumeEnrollToken(_ context.Context, hash string, now time.Time) (store.EnrollToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, t := range s.enrolls {
		if t.Hash == hash {
			if t.UsesLeft <= 0 || !now.Before(t.Expires) {
				return store.EnrollToken{}, store.ErrNotFound
			}
			t.UsesLeft--
			s.enrolls[id] = t
			return store.Clone(t), nil
		}
	}
	return store.EnrollToken{}, store.ErrNotFound
}

func (s *Store) ListEnrollTokens(context.Context) ([]store.EnrollToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.EnrollToken, 0, len(s.enrolls))
	for _, t := range s.enrolls {
		out = append(out, store.Clone(t))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

func (s *Store) DeleteEnrollToken(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.enrolls[id]; !ok {
		return store.ErrNotFound
	}
	delete(s.enrolls, id)
	return nil
}

func (s *Store) DeleteHost(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.hosts[id]; !ok {
		return store.ErrNotFound
	}
	delete(s.hosts, id)
	delete(s.piSess, id)
	for k, t := range s.piTrans {
		if t.HostID == id {
			delete(s.piTrans, k)
		}
	}
	return nil
}

func (s *Store) CreateHost(_ context.Context, h store.Host) (store.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.hosts[h.ID]; ok {
		return store.Host{}, store.ErrConflict
	}
	s.hostSeq++
	h.Seq = s.hostSeq
	s.hosts[h.ID] = store.Clone(h)
	return store.Clone(h), nil
}

func (s *Store) GetHost(_ context.Context, id string) (store.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.Host{}, store.ErrNotFound
	}
	return store.Clone(h), nil
}

func (s *Store) ListHosts(_ context.Context, f store.HostFilter, after int64, limit int) ([]store.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []store.Host
	for _, h := range s.hosts {
		if h.Seq <= after {
			continue
		}
		if f.LabelKey != "" {
			v, ok := h.Labels[f.LabelKey]
			if !ok || (f.HasValue && v != f.LabelValue) {
				continue
			}
		}
		if f.EnrolledVia != "" && h.EnrolledVia != f.EnrolledVia {
			continue
		}
		all = append(all, h)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Seq < all[j].Seq })
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return store.Clone(all), nil
}

func (s *Store) UpdateHost(_ context.Context, id string, fn func(*store.Host) error) (store.Host, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h, ok := s.hosts[id]
	if !ok {
		return store.Host{}, store.ErrNotFound
	}
	h = store.Clone(h)
	if err := fn(&h); err != nil {
		return store.Host{}, err
	}
	s.hosts[id] = h
	return store.Clone(h), nil
}

func (s *Store) AddRecipeVersion(_ context.Context, rv store.RecipeVersion) (store.RecipeVersion, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, v := range s.recipes[rv.Name] {
		if v.Checksum == rv.Checksum {
			return store.Clone(v), false, nil
		}
	}
	rv.Version = len(s.recipes[rv.Name]) + 1
	s.recipes[rv.Name] = append(s.recipes[rv.Name], store.Clone(rv))
	return store.Clone(rv), true, nil
}

func (s *Store) GetRecipeVersion(_ context.Context, name string, version int) (store.RecipeVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vs := s.recipes[name]
	if len(vs) == 0 || version < 0 || version > len(vs) {
		return store.RecipeVersion{}, store.ErrNotFound
	}
	if version == 0 {
		version = len(vs)
	}
	return store.Clone(vs[version-1]), nil
}

func (s *Store) DeleteRecipe(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recipes[name]) == 0 {
		return store.ErrNotFound
	}
	delete(s.recipes, name)
	return nil
}

func (s *Store) ListRecipes(_ context.Context, after string, limit int) ([]store.RecipeSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.RecipeSummary
	for name, vs := range s.recipes {
		if name > after {
			l := vs[len(vs)-1]
			out = append(out, store.RecipeSummary{Name: name, LatestVersion: l.Version, Status: l.Status, Kind: l.Kind})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) UpdateRecipeStatus(_ context.Context, name string, version int, fn func(*store.RecipeVersion) error) (store.RecipeVersion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vs := s.recipes[name]
	if version < 1 || version > len(vs) {
		return store.RecipeVersion{}, store.ErrNotFound
	}
	rv := store.Clone(vs[version-1])
	if err := fn(&rv); err != nil {
		return store.RecipeVersion{}, err
	}
	vs[version-1] = rv
	return store.Clone(rv), nil
}

func (s *Store) CreateJobs(_ context.Context, jobs []store.Job) ([]store.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inBatch := map[string]bool{}
	for _, j := range jobs {
		if _, ok := s.jobs[j.ID]; ok || inBatch[j.ID] {
			return nil, store.ErrConflict
		}
		inBatch[j.ID] = true
	}
	out := make([]store.Job, 0, len(jobs))
	for _, j := range jobs {
		s.jobSeq++
		j.Seq = s.jobSeq
		s.jobs[j.ID] = store.Clone(j)
		out = append(out, store.Clone(j))
	}
	return out, nil
}

func (s *Store) GetJob(_ context.Context, id string) (store.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return store.Job{}, store.ErrNotFound
	}
	return store.Clone(j), nil
}

func (s *Store) ListJobs(_ context.Context, f store.JobFilter, after int64, limit int) ([]store.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []store.Job
	for _, j := range s.jobs {
		inRange := j.Seq > after
		if f.Desc {
			inRange = after == 0 || j.Seq < after
		}
		if inRange && (f.HostID == "" || j.HostID == f.HostID) && (f.State == "" || j.State == f.State) {
			all = append(all, j)
		}
	}
	sort.Slice(all, func(i, j int) bool { return (all[i].Seq < all[j].Seq) != f.Desc })
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return store.Clone(all), nil
}

func (s *Store) JobsByState(_ context.Context, hostID string, states ...string) ([]store.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []store.Job
	for _, j := range s.jobs {
		if hostID != "" && j.HostID != hostID {
			continue
		}
		for _, st := range states {
			if j.State == st {
				all = append(all, j)
				break
			}
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Seq < all[j].Seq })
	return store.Clone(all), nil
}

func (s *Store) UpdateJob(_ context.Context, id string, fn func(*store.Job) error) (store.Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return store.Job{}, store.ErrNotFound
	}
	j = store.Clone(j)
	if err := fn(&j); err != nil {
		return store.Job{}, err
	}
	s.jobs[id] = j
	return store.Clone(j), nil
}

func (s *Store) AppendAudit(_ context.Context, build func(*store.AuditEntry) (store.AuditEntry, error)) (store.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var last *store.AuditEntry
	if n := len(s.audit); n > 0 {
		l := store.Clone(s.audit[n-1])
		last = &l
	}
	e, err := build(last)
	if err != nil {
		return store.AuditEntry{}, err
	}
	s.audit = append(s.audit, store.Clone(e))
	return e, nil
}

func (s *Store) ListAudit(_ context.Context, after int64, limit int) ([]store.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.AuditEntry
	for _, e := range s.audit {
		if e.Seq > after {
			out = append(out, store.Clone(e))
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// TamperAudit rewrites the detail of one entry, for tests that exercise audit verification.
func (s *Store) TamperAudit(seq int64, detail json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.audit {
		if s.audit[i].Seq == seq {
			s.audit[i].Detail = detail
		}
	}
}

// DeleteAudit removes one entry, for tests that exercise audit verification.
func (s *Store) DeleteAudit(seq int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.audit {
		if s.audit[i].Seq == seq {
			s.audit = append(s.audit[:i], s.audit[i+1:]...)
			return
		}
	}
}

func (s *Store) AddUsage(_ context.Context, u store.Usage) (store.Usage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u.Seq = int64(len(s.usage) + 1)
	s.usage = append(s.usage, u)
	return u, nil
}

func (s *Store) ListUsage(_ context.Context, after int64, limit int) ([]store.Usage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Usage
	for _, u := range s.usage {
		if u.Seq > after {
			out = append(out, u)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

// ---- users and sessions

func (s *Store) CreateUser(_ context.Context, u store.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, o := range s.users {
		if strings.EqualFold(o.Name, u.Name) {
			return store.ErrConflict
		}
	}
	s.users[u.ID] = u
	return nil
}

func (s *Store) UserByName(_ context.Context, name string) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if strings.EqualFold(u.Name, name) {
			return u, nil
		}
	}
	return store.User{}, store.ErrNotFound
}

func (s *Store) GetUser(_ context.Context, id string) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	return u, nil
}

func (s *Store) ListUsers(context.Context) ([]store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created.Before(out[j].Created) || (out[i].Created.Equal(out[j].Created) && out[i].ID < out[j].ID)
	})
	return out, nil
}

func (s *Store) UpdateUser(_ context.Context, id string, fn func(*store.User) error) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	if err := fn(&u); err != nil {
		return store.User{}, err
	}
	s.users[id] = u
	return u, nil
}

func (s *Store) RenameUser(_ context.Context, id, name string) (store.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return store.User{}, store.ErrNotFound
	}
	for _, o := range s.users {
		if o.ID != id && strings.EqualFold(o.Name, name) {
			return store.User{}, store.ErrConflict
		}
	}
	u.Name = name
	s.users[id] = u
	return u, nil
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[id]; !ok {
		return store.ErrNotFound
	}
	delete(s.users, id)
	for h, se := range s.sessions {
		if se.UserID == id {
			delete(s.sessions, h)
		}
	}
	return nil
}

func (s *Store) CountUsers(context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users), nil
}

func (s *Store) CreateSession(_ context.Context, se store.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[se.Hash] = se
	return nil
}

func (s *Store) SessionByHash(_ context.Context, hash string, now time.Time) (store.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	se, ok := s.sessions[hash]
	if !ok || !now.Before(se.Expires) {
		return store.Session{}, store.ErrNotFound
	}
	return se, nil
}

func (s *Store) DeleteSession(_ context.Context, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, hash)
	return nil
}

func (s *Store) DeleteUserSessions(_ context.Context, userID, keep string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, se := range s.sessions {
		if se.UserID == userID && h != keep {
			delete(s.sessions, h)
		}
	}
	return nil
}

func (s *Store) PurgeSessions(_ context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, se := range s.sessions {
		if !now.Before(se.Expires) {
			delete(s.sessions, h)
		}
	}
	return nil
}

// ---- AI runs

func cloneRun(r store.AIRun) store.AIRun {
	if r.Envelope != nil {
		e := *r.Envelope
		r.Envelope = &e
	}
	r.Proposals = append([]store.AIProposal(nil), r.Proposals...) // the mutator edits elements in place
	r.Drafts = append([]store.AIDraft(nil), r.Drafts...)
	return r
}

func (s *Store) CreateAIRun(_ context.Context, r store.AIRun) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.airuns[r.ID]; ok {
		return store.ErrConflict
	}
	s.airuns[r.ID] = cloneRun(r)
	return nil
}

func (s *Store) GetAIRun(_ context.Context, id string) (store.AIRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.airuns[id]
	if !ok {
		return store.AIRun{}, store.ErrNotFound
	}
	return cloneRun(r), nil
}

func (s *Store) ListAIRuns(_ context.Context, f store.AIRunFilter, limit int) ([]store.AIRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.AIRun
	for _, r := range s.airuns {
		if (f.HostID == "" || r.HostID == f.HostID) && (f.State == "" || r.State == f.State) {
			out = append(out, cloneRun(r))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created.After(out[j].Created) || (out[i].Created.Equal(out[j].Created) && out[i].ID > out[j].ID)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) AIRunsByState(_ context.Context, hostID string, states ...string) ([]store.AIRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.AIRun
	for _, r := range s.airuns {
		if hostID != "" && r.HostID != hostID {
			continue
		}
		for _, st := range states {
			if r.State == st {
				out = append(out, cloneRun(r))
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}

func (s *Store) UpdateAIRun(_ context.Context, id string, fn func(*store.AIRun) error) (store.AIRun, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.airuns[id]
	if !ok {
		return store.AIRun{}, store.ErrNotFound
	}
	r = cloneRun(r)
	if err := fn(&r); err != nil {
		return store.AIRun{}, err
	}
	s.airuns[id] = cloneRun(r)
	return r, nil
}

func (s *Store) AppendRunEvents(_ context.Context, id string, now time.Time, recs []json.RawMessage, maxBytes int) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.airuns[id]
	if !ok {
		return 0, store.ErrNotFound
	}
	n := 0
	for _, rec := range recs {
		if r.Bytes+len(rec) > maxBytes {
			r.Truncated = true
			break
		}
		r.Events++
		r.Bytes += len(rec)
		s.runev[id] = append(s.runev[id], store.RunEvent{Seq: r.Events, Time: now, Record: append(json.RawMessage(nil), rec...)})
		n++
	}
	s.airuns[id] = r
	return n, nil
}

func (s *Store) RunEvents(_ context.Context, id string, after, limit int) ([]store.RunEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.airuns[id]; !ok {
		return nil, store.ErrNotFound
	}
	var out []store.RunEvent
	for _, e := range s.runev[id] {
		if e.Seq > after {
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *Store) PurgeAIRuns(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, r := range s.airuns {
		if !r.Ended.IsZero() && r.Ended.Before(before) {
			delete(s.airuns, id)
			delete(s.runev, id)
			n++
		}
	}
	return n, nil
}

func (s *Store) CreateSchedule(_ context.Context, sc store.Schedule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scheds[sc.ID] = sc
	return nil
}

func (s *Store) GetSchedule(_ context.Context, id string) (store.Schedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scheds[id]
	if !ok {
		return store.Schedule{}, store.ErrNotFound
	}
	return sc, nil
}

func (s *Store) ListSchedules(context.Context) ([]store.Schedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.Schedule, 0, len(s.scheds))
	for _, sc := range s.scheds {
		out = append(out, sc)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created.Before(out[j].Created) || (out[i].Created.Equal(out[j].Created) && out[i].ID < out[j].ID)
	})
	return out, nil
}

func (s *Store) UpdateSchedule(_ context.Context, id string, fn func(*store.Schedule) error) (store.Schedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.scheds[id]
	if !ok {
		return store.Schedule{}, store.ErrNotFound
	}
	if err := fn(&sc); err != nil {
		return store.Schedule{}, err
	}
	s.scheds[id] = sc
	return sc, nil
}

func (s *Store) DeleteSchedule(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.scheds[id]; !ok {
		return store.ErrNotFound
	}
	delete(s.scheds, id)
	return nil
}

func (s *Store) PutPiSessions(_ context.Context, hostID string, ss []proto.PiSession, max int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.piSess[hostID]
	if m == nil {
		m = map[string]store.PiSession{}
		s.piSess[hostID] = m
	}
	for _, p := range ss {
		m[p.User+"\x00"+p.ID] = store.PiSession{HostID: hostID, PiSession: p}
	}
	if len(m) > max {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		sort.Slice(ks, func(i, j int) bool { return m[ks[i]].Last > m[ks[j]].Last })
		for _, k := range ks[max:] {
			delete(m, k)
		}
	}
	return nil
}

func (s *Store) PutPiTranscript(_ context.Context, t store.PiTranscript, purgeBefore time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, x := range s.piTrans {
		if x.Created.Before(purgeBefore) {
			delete(s.piTrans, k)
		}
	}
	s.piTrans[t.HostID+"\x00"+t.ID] = t
	return nil
}

func (s *Store) GetPiTranscript(_ context.Context, hostID, id string) (store.PiTranscript, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.piTrans[hostID+"\x00"+id]
	if !ok {
		return t, store.ErrNotFound
	}
	return t, nil
}

func (s *Store) ListPiSessions(_ context.Context, hostID string) ([]store.PiSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.PiSession, 0, len(s.piSess[hostID]))
	for _, p := range s.piSess[hostID] {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Last != out[j].Last {
			return out[i].Last > out[j].Last
		}
		return out[i].User+out[i].ID < out[j].User+out[j].ID
	})
	return out, nil
}
