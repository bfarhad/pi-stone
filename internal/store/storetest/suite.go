// Package storetest is a conformance suite run against every store.Store implementation.
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Run executes the suite; mk must return a fresh, empty store.
func Run(t *testing.T, mk func(t *testing.T) store.Store) {
	t.Run("tokens", func(t *testing.T) { tokens(t, mk(t)) })
	t.Run("enroll tokens", func(t *testing.T) { enroll(t, mk(t)) })
	t.Run("hosts", func(t *testing.T) { hosts(t, mk(t)) })
	t.Run("recipes", func(t *testing.T) { recipes(t, mk(t)) })
	t.Run("jobs", func(t *testing.T) { jobs(t, mk(t)) })
	t.Run("audit", func(t *testing.T) { audit(t, mk(t)) })
	t.Run("usage", func(t *testing.T) { usage(t, mk(t)) })
	t.Run("onboarding", func(t *testing.T) { onboarding(t, mk(t)) })
	t.Run("rename", func(t *testing.T) { rename(t, mk(t)) })
	t.Run("airuns", func(t *testing.T) { airuns(t, mk(t)) })
	t.Run("users", func(t *testing.T) { users(t, mk(t)) })
	t.Run("pi sessions", func(t *testing.T) { piSessions(t, mk(t)) })
	t.Run("pi transcripts", func(t *testing.T) { piTranscripts(t, mk(t)) })
}

var ctx = context.Background()

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func tokens(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	must(t, s.CreateToken(ctx, store.Token{ID: "t1", Name: "a", Hash: "h1", Created: now}))
	must(t, s.CreateToken(ctx, store.Token{ID: "t2", Name: "b", Hash: "h2", Created: now.Add(time.Second)}))
	if n, _ := s.CountTokens(ctx); n != 2 {
		t.Fatalf("count %d", n)
	}
	if tok, err := s.TokenByHash(ctx, "h1"); err != nil || tok.ID != "t1" {
		t.Fatalf("by hash: %v %v", tok, err)
	}
	must(t, s.RevokeToken(ctx, "t1"))
	if _, err := s.TokenByHash(ctx, "h1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoked token found: %v", err)
	}
	if err := s.RevokeToken(ctx, "t1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("double revoke: %v", err)
	}
	l, _ := s.ListTokens(ctx)
	if len(l) != 1 || l[0].ID != "t2" {
		t.Fatalf("list %v", l)
	}
	// a scoped token keeps its scopes through a rename; a store that cannot keep them refuses it
	err := s.CreateToken(ctx, store.Token{ID: "t3", Name: "mcp", Hash: "h3", Created: now, Scopes: []string{"mcp:read"}})
	if errors.Is(err, store.ErrUnsupported) {
		return
	}
	must(t, err)
	must(t, s.RenameToken(ctx, "t3", "other"))
	if tok, err := s.TokenByHash(ctx, "h3"); err != nil || len(tok.Scopes) != 1 || tok.Scopes[0] != "mcp:read" {
		t.Fatalf("scopes lost: %+v %v", tok, err)
	}
}

func enroll(t *testing.T, s store.Store) {
	now := time.Now().UTC()
	must(t, s.CreateEnrollToken(ctx, store.EnrollToken{ID: "e1", Hash: "eh", Expires: now.Add(time.Hour), Created: now, UsesLeft: 2, Labels: map[string]string{"a": "b"}}))
	for i := 0; i < 2; i++ {
		et, err := s.ConsumeEnrollToken(ctx, "eh", now)
		if err != nil || et.Labels["a"] != "b" {
			t.Fatalf("consume %d: %v %v", i, et, err)
		}
	}
	if _, err := s.ConsumeEnrollToken(ctx, "eh", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("used up: %v", err)
	}
	must(t, s.CreateEnrollToken(ctx, store.EnrollToken{ID: "e2", Hash: "old", Expires: now.Add(-time.Second), Created: now, UsesLeft: 1}))
	if _, err := s.ConsumeEnrollToken(ctx, "old", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := s.ConsumeEnrollToken(ctx, "nope", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	// concurrent single use: exactly one winner
	must(t, s.CreateEnrollToken(ctx, store.EnrollToken{ID: "e3", Hash: "race", Expires: now.Add(time.Hour), Created: now, UsesLeft: 1}))
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.ConsumeEnrollToken(ctx, "race", now); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("wins = %d", wins)
	}
}

func hosts(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	for i := 0; i < 5; i++ {
		lbl := map[string]string{"env": "prod"}
		if i%2 == 0 {
			lbl["env"] = "dev"
		}
		h, err := s.CreateHost(ctx, store.Host{ID: fmt.Sprintf("h%d", i), Name: "n", Labels: lbl, LastSeen: now, Enrolled: now, Facts: proto.Facts{Hostname: "x", Runtimes: map[string]string{"bash": "5"}}})
		must(t, err)
		if h.Seq != int64(i+1) {
			t.Fatalf("seq %d", h.Seq)
		}
	}
	if _, err := s.CreateHost(ctx, store.Host{ID: "h0"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("dup: %v", err)
	}
	l, _ := s.ListHosts(ctx, store.HostFilter{}, 0, 2)
	if len(l) != 2 || l[0].ID != "h0" {
		t.Fatalf("page1 %v", l)
	}
	l, _ = s.ListHosts(ctx, store.HostFilter{}, l[1].Seq, 10)
	if len(l) != 3 {
		t.Fatalf("page2 %d", len(l))
	}
	l, _ = s.ListHosts(ctx, store.HostFilter{LabelKey: "env", LabelValue: "dev", HasValue: true}, 0, 10)
	if len(l) != 3 {
		t.Fatalf("label filter %d", len(l))
	}
	l, _ = s.ListHosts(ctx, store.HostFilter{LabelKey: "env"}, 0, 10)
	if len(l) != 5 {
		t.Fatalf("label key filter %d", len(l))
	}
	h, err := s.UpdateHost(ctx, "h1", func(h *store.Host) error { h.Revoked = true; return nil })
	if err != nil || !h.Revoked || h.Seq != 2 {
		t.Fatalf("update %v %v", h, err)
	}
	boom := errors.New("boom")
	if _, err := s.UpdateHost(ctx, "h1", func(h *store.Host) error { h.Name = "zzz"; return boom }); err != boom {
		t.Fatalf("err %v", err)
	}
	if g, _ := s.GetHost(ctx, "h1"); g.Name == "zzz" {
		t.Fatal("failed update was persisted")
	}
	if _, err := s.GetHost(ctx, "none"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

func recipes(t *testing.T, s store.Store) {
	rv := store.RecipeVersion{Name: "r", Status: store.RecipeDraft, Checksum: "c1", YAML: "y1", Cells: []store.CellSum{{ID: "a", Sha256: "s"}}, Created: time.Now().UTC()}
	a, created, err := s.AddRecipeVersion(ctx, rv)
	if err != nil || !created || a.Version != 1 {
		t.Fatalf("v1 %v %v %v", a, created, err)
	}
	b, created, _ := s.AddRecipeVersion(ctx, rv)
	if created || b.Version != 1 {
		t.Fatalf("idempotent %v %v", b, created)
	}
	rv.Checksum, rv.YAML = "c2", "y2"
	c, created, _ := s.AddRecipeVersion(ctx, rv)
	if !created || c.Version != 2 {
		t.Fatalf("v2 %v", c)
	}
	if g, err := s.GetRecipeVersion(ctx, "r", 1); err != nil || g.YAML != "y1" || len(g.Cells) != 1 {
		t.Fatalf("get v1 %v %v", g, err)
	}
	if g, _ := s.GetRecipeVersion(ctx, "r", 0); g.Version != 2 {
		t.Fatalf("latest %v", g)
	}
	if _, err := s.GetRecipeVersion(ctx, "r", 3); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := s.UpdateRecipeStatus(ctx, "r", 2, func(r *store.RecipeVersion) error { r.Status = store.RecipeCandidate; return nil }); err != nil {
		t.Fatal(err)
	}
	rv.Name, rv.Checksum, rv.Kind = "a-first", "c9", "Scaffold"
	s.AddRecipeVersion(ctx, rv)
	rv.Kind = ""
	l, _ := s.ListRecipes(ctx, "", 10)
	if len(l) != 2 || l[0].Name != "a-first" || l[0].Kind != "Scaffold" || l[1].Kind != "" || l[1].LatestVersion != 2 || l[1].Status != store.RecipeCandidate {
		t.Fatalf("list %v", l)
	}
	l, _ = s.ListRecipes(ctx, "a-first", 10)
	if len(l) != 1 || l[0].Name != "r" {
		t.Fatalf("after %v", l)
	}
	// delete takes every version and its checksums; the other recipe stays; adding again starts at version 1
	if err := s.DeleteRecipe(ctx, "r"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRecipe(ctx, "r"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	if _, err := s.GetRecipeVersion(ctx, "r", 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get after delete: %v", err)
	}
	if l, _ = s.ListRecipes(ctx, "", 10); len(l) != 1 || l[0].Name != "a-first" {
		t.Fatalf("list after delete %v", l)
	}
	rv.Name, rv.Checksum = "r", "c1"
	if d, created, err := s.AddRecipeVersion(ctx, rv); err != nil || !created || d.Version != 1 {
		t.Fatalf("add after delete %v %v %v", d, created, err)
	}
}

func jobs(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	mk := func(id, host string) store.Job {
		return store.Job{ID: id, HostID: host, State: store.JobQueued, Created: now, Expires: now.Add(time.Hour),
			Params: map[string]string{"A": "1"}, History: []store.Transition{{State: store.JobQueued, Time: now}},
			Envelope: &proto.Envelope{Payload: []byte("payload"), Signature: []byte("sig"), KeyID: "k"}}
	}
	out, err := s.CreateJobs(ctx, []store.Job{mk("j1", "h1"), mk("j2", "h2"), mk("j3", "h1")})
	if err != nil || out[2].Seq != 3 {
		t.Fatalf("create %v %v", out, err)
	}
	if _, err := s.CreateJobs(ctx, []store.Job{mk("j9", "h1"), mk("j1", "h1")}); err == nil {
		t.Fatal("duplicate id must fail")
	}
	if _, err := s.GetJob(ctx, "j9"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("create is not all or none")
	}
	// the same id twice inside one batch is a conflict too, and nothing is created
	if _, err := s.CreateJobs(ctx, []store.Job{mk("dup", "h1"), mk("dup", "h2")}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate id inside a batch: %v", err)
	}
	if _, err := s.GetJob(ctx, "dup"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a batch with a duplicate id created a job")
	}
	j, err := s.GetJob(ctx, "j1")
	if err != nil || string(j.Envelope.Payload) != "payload" || j.Params["A"] != "1" {
		t.Fatalf("get %v %v", j, err)
	}
	q, _ := s.JobsByState(ctx, "h1", store.JobQueued)
	if len(q) != 2 || q[0].ID != "j1" {
		t.Fatalf("by state %v", q)
	}
	_, err = s.UpdateJob(ctx, "j1", func(j *store.Job) error { j.State = store.JobDispatched; j.Envelope = nil; return nil })
	must(t, err)
	if g, _ := s.GetJob(ctx, "j1"); g.State != store.JobDispatched || g.Envelope != nil {
		t.Fatalf("update %v", g)
	}
	q, _ = s.JobsByState(ctx, "", store.JobQueued, store.JobDispatched)
	if len(q) != 3 {
		t.Fatalf("by states %d", len(q))
	}
	l, _ := s.ListJobs(ctx, store.JobFilter{HostID: "h1"}, 0, 1)
	if len(l) != 1 || l[0].ID != "j1" {
		t.Fatalf("list %v", l)
	}
	l, _ = s.ListJobs(ctx, store.JobFilter{HostID: "h1"}, l[0].Seq, 10)
	if len(l) != 1 || l[0].ID != "j3" {
		t.Fatalf("list after %v", l)
	}
	l, _ = s.ListJobs(ctx, store.JobFilter{HostID: "h1", Desc: true}, 0, 1)
	if len(l) != 1 || l[0].ID != "j3" {
		t.Fatalf("newest first %v", l)
	}
	l, _ = s.ListJobs(ctx, store.JobFilter{HostID: "h1", Desc: true}, l[0].Seq, 10)
	if len(l) != 1 || l[0].ID != "j1" {
		t.Fatalf("newest first after %v", l)
	}
	if l, _ = s.ListJobs(ctx, store.JobFilter{Desc: true}, 0, 0); len(l) < 3 || l[0].Seq < l[1].Seq || l[1].Seq < l[2].Seq {
		t.Fatalf("all newest first %v", l)
	}
	l, _ = s.ListJobs(ctx, store.JobFilter{State: store.JobDispatched}, 0, 10)
	if len(l) != 1 {
		t.Fatalf("state filter %v", l)
	}
	// concurrent updates are serialized
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.UpdateJob(ctx, "j2", func(j *store.Job) error {
				j.History = append(j.History, store.Transition{State: "x", Time: now})
				return nil
			})
		}()
	}
	wg.Wait()
	if g, _ := s.GetJob(ctx, "j2"); len(g.History) != 21 {
		t.Fatalf("history %d", len(g.History))
	}
}

func audit(t *testing.T, s store.Store) {
	add := func(i int) {
		_, err := s.AppendAudit(ctx, func(last *store.AuditEntry) (store.AuditEntry, error) {
			e := store.AuditEntry{Seq: 1, Time: time.Now().UTC().Truncate(time.Microsecond), Actor: "a", Action: "x", Target: "t", Detail: []byte(`{"i":1}`)}
			if last != nil {
				e.Seq, e.PrevHash = last.Seq+1, last.Hash
			}
			e.Hash = fmt.Sprintf("h%d", e.Seq)
			return e, nil
		})
		must(t, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); add(i) }(i)
	}
	wg.Wait()
	l, _ := s.ListAudit(ctx, 0, 0)
	if len(l) != 30 {
		t.Fatalf("len %d", len(l))
	}
	for i, e := range l {
		if e.Seq != int64(i+1) || (i > 0 && e.PrevHash != l[i-1].Hash) {
			t.Fatalf("gap or broken link at %d: %+v", i, e)
		}
	}
	l, _ = s.ListAudit(ctx, 10, 5)
	if len(l) != 5 || l[0].Seq != 11 {
		t.Fatalf("page %v", l)
	}
	if string(l[0].Detail) == "" {
		t.Fatal("detail lost")
	}
}

func usage(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	u, err := s.AddUsage(ctx, store.Usage{Time: now, HostID: "h1", Model: "m", InputTokens: 3})
	if errors.Is(err, store.ErrUnsupported) {
		t.Skip("store does not keep usage")
	}
	must(t, err)
	if u.Seq != 1 {
		t.Fatalf("seq %d", u.Seq)
	}
	for i := 0; i < 4; i++ {
		_, err := s.AddUsage(ctx, store.Usage{Time: now, HostID: "h2", RunID: "r", Model: "m", OutputTokens: int64(i), Status: 200})
		must(t, err)
	}
	all, err := s.ListUsage(ctx, 0, 0)
	must(t, err)
	if len(all) != 5 || all[0].InputTokens != 3 || all[4].Seq != 5 {
		t.Fatalf("all %+v", all)
	}
	pg, _ := s.ListUsage(ctx, 2, 2)
	if len(pg) != 2 || pg[0].Seq != 3 || pg[0].RunID != "r" {
		t.Fatalf("page %+v", pg)
	}
}

func users(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	err := s.CreateUser(ctx, store.User{ID: "u1", Name: "Alice", Hash: "h1", Created: now})
	if errors.Is(err, store.ErrUnsupported) {
		t.Skip("store does not keep users")
	}
	must(t, err)
	if err := s.CreateUser(ctx, store.User{ID: "u2", Name: "ALICE", Hash: "x", Created: now}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate name ignoring case: %v", err)
	}
	must(t, s.CreateUser(ctx, store.User{ID: "u2", Name: "bob", Hash: "h2", Created: now.Add(time.Second)}))
	if u, err := s.UserByName(ctx, "aLiCe"); err != nil || u.ID != "u1" || u.Name != "Alice" {
		t.Fatalf("by name: %+v %v", u, err)
	}
	if _, err := s.UserByName(ctx, "nobody"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if n, _ := s.CountUsers(ctx); n != 2 {
		t.Fatalf("count %d", n)
	}
	if l, _ := s.ListUsers(ctx); len(l) != 2 || l[0].ID != "u1" {
		t.Fatalf("list %+v", l)
	}
	u, err := s.UpdateUser(ctx, "u1", func(u *store.User) error { u.Hash = "new"; return nil })
	if err != nil || u.Hash != "new" {
		t.Fatalf("update %+v %v", u, err)
	}
	if g, _ := s.GetUser(ctx, "u1"); g.Hash != "new" {
		t.Fatalf("update not stored %+v", g)
	}
	boom := errors.New("boom")
	if _, err := s.UpdateUser(ctx, "u1", func(u *store.User) error { u.Hash = "lost"; return boom }); !errors.Is(err, boom) {
		t.Fatalf("fn error: %v", err)
	}
	if g, _ := s.GetUser(ctx, "u1"); g.Hash != "new" {
		t.Fatalf("failed update was stored: %+v", g)
	}

	// sessions: expiry, delete, delete-all-but-one, purge, and delete with the user
	for _, se := range []store.Session{
		{Hash: "s1", UserID: "u1", Created: now, Expires: now.Add(time.Hour)},
		{Hash: "s2", UserID: "u1", Created: now, Expires: now.Add(time.Hour)},
		{Hash: "s3", UserID: "u2", Created: now, Expires: now.Add(time.Hour)},
		{Hash: "old", UserID: "u2", Created: now, Expires: now.Add(-time.Hour)},
	} {
		must(t, s.CreateSession(ctx, se))
	}
	if _, err := s.SessionByHash(ctx, "s1", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByHash(ctx, "old", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := s.SessionByHash(ctx, "s1", now.Add(2*time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired later: %v", err)
	}
	must(t, s.DeleteUserSessions(ctx, "u1", "s2"))
	if _, err := s.SessionByHash(ctx, "s1", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("s1 should be gone: %v", err)
	}
	if _, err := s.SessionByHash(ctx, "s2", now); err != nil {
		t.Fatalf("s2 must stay: %v", err)
	}
	must(t, s.PurgeSessions(ctx, now))
	must(t, s.DeleteSession(ctx, "s3"))
	must(t, s.DeleteSession(ctx, "s3")) // no error when already gone
	must(t, s.DeleteUser(ctx, "u1"))
	if _, err := s.SessionByHash(ctx, "s2", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleting a user must end their sessions: %v", err)
	}
	if err := s.DeleteUser(ctx, "u1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("double delete: %v", err)
	}
	must(t, s.CreateUser(ctx, store.User{ID: "u3", Name: "alice", Hash: "h3", Created: now})) // name is free again
	if n, _ := s.CountUsers(ctx); n != 2 {
		t.Fatalf("count after %d", n)
	}
}

func onboarding(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	_, err := s.ListEnrollTokens(ctx)
	if errors.Is(err, store.ErrUnsupported) {
		t.Skip("store does not list enroll tokens")
	}
	must(t, err)
	must(t, s.CreateEnrollToken(ctx, store.EnrollToken{ID: "e1", Hash: "h1", Created: now, Expires: now.Add(time.Hour), UsesLeft: 1}))
	must(t, s.CreateEnrollToken(ctx, store.EnrollToken{ID: "e2", Hash: "h2", Created: now.Add(time.Second), Expires: now.Add(time.Hour), UsesLeft: 1, Approval: "manual"}))
	l, err := s.ListEnrollTokens(ctx)
	must(t, err)
	if len(l) != 2 || l[0].ID != "e2" || l[0].Approval != "manual" || l[1].Approval != "" {
		t.Fatalf("list = %+v, want e2 then e1", l)
	}
	must(t, s.DeleteEnrollToken(ctx, "e1"))
	if err := s.DeleteEnrollToken(ctx, "e1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete = %v, want ErrNotFound", err)
	}
	if _, err := s.ConsumeEnrollToken(ctx, "h1", now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("deleted token still consumable: %v", err)
	}
	if _, err := s.ConsumeEnrollToken(ctx, "h2", now); err != nil {
		t.Fatalf("other token broken: %v", err)
	}

	_, err = s.CreateHost(ctx, store.Host{ID: "hx", Name: "x", EnrolledVia: "e2", Notes: "n", Pending: true, Enrolled: now})
	must(t, err)
	h, err := s.GetHost(ctx, "hx")
	must(t, err)
	if h.EnrolledVia != "e2" || h.Notes != "n" || !h.Pending {
		t.Fatalf("host fields lost: %+v", h)
	}
	if hs, err := s.ListHosts(ctx, store.HostFilter{EnrolledVia: "e2"}, 0, 10); err != nil || len(hs) != 1 {
		t.Fatalf("filter by link = %v %v", hs, err)
	}
	if hs, err := s.ListHosts(ctx, store.HostFilter{EnrolledVia: "zz"}, 0, 10); err != nil || len(hs) != 0 {
		t.Fatalf("filter by other link = %v %v", hs, err)
	}
	must(t, s.DeleteHost(ctx, "hx"))
	if _, err := s.GetHost(ctx, "hx"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get after delete = %v", err)
	}
	if err := s.DeleteHost(ctx, "hx"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
	if hs, err := s.ListHosts(ctx, store.HostFilter{}, 0, 10); err != nil || len(hs) != 0 {
		t.Fatalf("list after delete = %v %v", hs, err)
	}
}

func rename(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	must(t, s.CreateToken(ctx, store.Token{ID: "t1", Name: "old", Hash: "th1", Created: now}))
	must(t, s.RenameToken(ctx, "t1", "new"))
	l, err := s.ListTokens(ctx)
	must(t, err)
	if len(l) != 1 || l[0].Name != "new" {
		t.Fatalf("token name after rename: %+v", l)
	}
	if err := s.RenameToken(ctx, "nope", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rename unknown token = %v", err)
	}
	must(t, s.RevokeToken(ctx, "t1"))
	if err := s.RenameToken(ctx, "t1", "again"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rename revoked token = %v", err)
	}

	err = s.CreateUser(ctx, store.User{ID: "u1", Name: "Alice", Hash: "h", Created: now})
	if errors.Is(err, store.ErrUnsupported) {
		t.Skip("store does not keep users")
	}
	must(t, err)
	must(t, s.CreateUser(ctx, store.User{ID: "u2", Name: "Bob", Hash: "h", Created: now}))
	if _, err := s.RenameUser(ctx, "u1", "bob"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("rename onto another user (case differs) = %v", err)
	}
	if _, err := s.RenameUser(ctx, "nope", "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("rename unknown user = %v", err)
	}
	u, err := s.RenameUser(ctx, "u1", "ALICE")
	must(t, err) // a case change of the own name is allowed
	if u.Name != "ALICE" {
		t.Fatalf("name = %q", u.Name)
	}
	if _, err := s.RenameUser(ctx, "u1", "carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UserByName(ctx, "alice"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old name still resolves: %v", err)
	}
	if got, err := s.UserByName(ctx, "Carol"); err != nil || got.ID != "u1" {
		t.Fatalf("new name lookup = %+v %v", got, err)
	}
	must(t, s.CreateUser(ctx, store.User{ID: "u3", Name: "alice", Hash: "h", Created: now})) // the freed name is usable
}

func airuns(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	err := s.CreateAIRun(ctx, store.AIRun{ID: "r1", HostID: "h1", Prompt: "p1", Model: "m", State: store.AIRunQueued, Created: now, Envelope: &proto.Envelope{Payload: []byte("x")}})
	if errors.Is(err, store.ErrUnsupported) {
		t.Skip("store does not keep AI runs")
	}
	must(t, err)
	must(t, s.CreateAIRun(ctx, store.AIRun{ID: "r2", HostID: "h1", Prompt: "p2", State: store.AIRunRunning, Created: now.Add(time.Second)}))
	must(t, s.CreateAIRun(ctx, store.AIRun{ID: "r3", HostID: "h2", Prompt: "p3", State: store.AIRunQueued, Created: now.Add(2 * time.Second)}))
	if err := s.CreateAIRun(ctx, store.AIRun{ID: "r1"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate id = %v", err)
	}
	r, err := s.GetAIRun(ctx, "r1")
	must(t, err)
	if r.Prompt != "p1" || r.Envelope == nil || string(r.Envelope.Payload) != "x" {
		t.Fatalf("get = %+v", r)
	}
	if _, err := s.GetAIRun(ctx, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("get unknown = %v", err)
	}
	l, err := s.ListAIRuns(ctx, store.AIRunFilter{}, 0)
	must(t, err)
	if len(l) != 3 || l[0].ID != "r3" || l[2].ID != "r1" {
		t.Fatalf("list not newest first: %+v", l)
	}
	if l, _ := s.ListAIRuns(ctx, store.AIRunFilter{HostID: "h1"}, 1); len(l) != 1 || l[0].ID != "r2" {
		t.Fatalf("host filter and limit: %+v", l)
	}
	if l, _ := s.ListAIRuns(ctx, store.AIRunFilter{State: store.AIRunQueued}, 0); len(l) != 2 {
		t.Fatalf("state filter: %+v", l)
	}
	by, err := s.AIRunsByState(ctx, "h1", store.AIRunQueued, store.AIRunRunning)
	must(t, err)
	if len(by) != 2 || by[0].ID != "r1" {
		t.Fatalf("by state, oldest first: %+v", by)
	}
	u, err := s.UpdateAIRun(ctx, "r1", func(r *store.AIRun) error { r.State = store.AIRunRunning; r.Envelope = nil; return nil })
	must(t, err)
	if u.State != store.AIRunRunning || u.Envelope != nil {
		t.Fatalf("update = %+v", u)
	}
	if g, _ := s.GetAIRun(ctx, "r1"); g.Envelope != nil {
		t.Fatalf("update not stored: %+v", g)
	}
	if _, err := s.UpdateAIRun(ctx, "nope", func(*store.AIRun) error { return nil }); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update unknown = %v", err)
	}

	rec := func(s string) json.RawMessage { return json.RawMessage(`{"t":"` + s + `"}`) }
	n, err := s.AppendRunEvents(ctx, "r1", now, []json.RawMessage{rec("a"), rec("b")}, 1000)
	must(t, err)
	n2, err := s.AppendRunEvents(ctx, "r1", now, []json.RawMessage{rec("c")}, 1000)
	must(t, err)
	if n != 2 || n2 != 1 {
		t.Fatalf("stored %d and %d", n, n2)
	}
	ev, err := s.RunEvents(ctx, "r1", 0, 0)
	must(t, err)
	if len(ev) != 3 || ev[0].Seq != 1 || ev[2].Seq != 3 || string(ev[2].Record) != `{"t":"c"}` {
		t.Fatalf("events = %+v", ev)
	}
	if ev, _ := s.RunEvents(ctx, "r1", 1, 1); len(ev) != 1 || ev[0].Seq != 2 {
		t.Fatalf("after and limit: %+v", ev)
	}
	if ev, _ := s.RunEvents(ctx, "r2", 0, 0); len(ev) != 0 {
		t.Fatalf("another run's events leaked: %+v", ev)
	}
	g, _ := s.GetAIRun(ctx, "r1")
	if g.Events != 3 || g.Bytes != 3*len(rec("a")) || g.Truncated {
		t.Fatalf("counters: %+v", g)
	}
	// the size cap drops the rest and marks the run
	room := g.Bytes + len(rec("d")) // exactly one more fits
	n, err = s.AppendRunEvents(ctx, "r1", now, []json.RawMessage{rec("d"), rec("e")}, room)
	must(t, err)
	if g, _ := s.GetAIRun(ctx, "r1"); n != 1 || !g.Truncated || g.Events != 4 {
		t.Fatalf("cap: stored %d, run %+v", n, g)
	}
	if _, err := s.AppendRunEvents(ctx, "nope", now, nil, 10); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("append to unknown run = %v", err)
	}

	// open runs of every host, and the index follows state changes
	all, err := s.AIRunsByState(ctx, "", store.AIRunQueued, store.AIRunRunning)
	must(t, err)
	if len(all) != 3 || all[0].ID != "r1" || all[2].ID != "r3" {
		t.Fatalf("all hosts, oldest first: %+v", all)
	}
	_, err = s.UpdateAIRun(ctx, "r1", func(r *store.AIRun) error { r.State, r.Ended = store.AIRunSucceeded, now; return nil })
	must(t, err)
	if o, _ := s.AIRunsByState(ctx, "h1", store.AIRunQueued, store.AIRunRunning); len(o) != 1 || o[0].ID != "r2" {
		t.Fatalf("ended run still open: %+v", o)
	}
	if o, _ := s.AIRunsByState(ctx, "", store.AIRunSucceeded); len(o) != 1 || o[0].ID != "r1" {
		t.Fatalf("by closed state: %+v", o)
	}
	// purge deletes ended runs and their records only
	if n, err := s.PurgeAIRuns(ctx, now.Add(-time.Hour)); err != nil || n != 0 {
		t.Fatalf("purge too early = %d, %v", n, err)
	}
	n, err = s.PurgeAIRuns(ctx, now.Add(time.Hour))
	must(t, err)
	if n != 1 {
		t.Fatalf("purged %d, want 1", n)
	}
	if _, err := s.GetAIRun(ctx, "r1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("purged run still there: %v", err)
	}
	if _, err := s.RunEvents(ctx, "r1", 0, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("purged records still there: %v", err)
	}
	if _, err := s.GetAIRun(ctx, "r2"); err != nil {
		t.Fatalf("open run purged: %v", err)
	}
}

// pi-sessions spec: one record per host, user and id; the newest max are kept; deleted with the host.
func piSessions(t *testing.T, s store.Store) {
	ps := func(user, id, last string, in int64) proto.PiSession {
		return proto.PiSession{User: user, ID: id, Last: last, Input: in, Tools: map[string]int{"bash": 1}}
	}
	err := s.PutPiSessions(ctx, "h1", []proto.PiSession{ps("root", "a", "2026-11-27T10:00:00Z", 1), ps("root", "b", "2026-11-27T11:00:00Z", 2)}, 3)
	if errors.Is(err, store.ErrUnsupported) {
		t.Skip("store does not keep pi sessions")
	}
	must(t, err)
	must(t, s.PutPiSessions(ctx, "h2", []proto.PiSession{ps("root", "a", "2026-11-27T09:00:00Z", 9)}, 3))
	// replace a, add two more: four for h1, cap 3 drops the oldest
	must(t, s.PutPiSessions(ctx, "h1", []proto.PiSession{ps("root", "a", "2026-11-27T12:00:00Z", 5), ps("dev", "a", "2026-11-27T08:00:00Z", 3), ps("dev", "c", "2026-11-27T13:00:00Z", 4)}, 3))
	l, err := s.ListPiSessions(ctx, "h1")
	must(t, err)
	var got []string
	for _, p := range l {
		got = append(got, p.User+"/"+p.ID)
	}
	if strings.Join(got, ",") != "dev/c,root/a,root/b" || l[1].Input != 5 || l[1].HostID != "h1" || l[1].Tools["bash"] != 1 {
		t.Fatalf("list = %v %+v", got, l)
	}
	if l, _ := s.ListPiSessions(ctx, "h2"); len(l) != 1 {
		t.Fatalf("other host = %+v", l)
	}
	now := time.Now().UTC()
	_, err = s.CreateHost(ctx, store.Host{ID: "h1", Name: "h1", Enrolled: now, LastSeen: now})
	must(t, err)
	must(t, s.DeleteHost(ctx, "h1"))
	if l, _ := s.ListPiSessions(ctx, "h1"); len(l) != 0 {
		t.Fatalf("kept after host delete: %+v", l)
	}
}

func piTranscripts(t *testing.T, s store.Store) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	tr := func(host, id string, created time.Time) store.PiTranscript {
		return store.PiTranscript{ID: id, HostID: host, User: "root", SessionID: "s1", Created: created,
			PiTranscript: proto.PiTranscript{Records: []json.RawMessage{json.RawMessage(`{"type":"session"}`)}, Redactions: 2}}
	}
	err := s.PutPiTranscript(ctx, tr("h1", "old", now.Add(-31*24*time.Hour)), time.Time{})
	if errors.Is(err, store.ErrUnsupported) {
		t.Skip("store does not keep pi transcripts")
	}
	must(t, err)
	must(t, s.PutPiTranscript(ctx, tr("h2", "x", now), time.Time{}))
	must(t, s.PutPiTranscript(ctx, tr("h1", "new", now), now.Add(-30*24*time.Hour)))
	if _, err := s.GetPiTranscript(ctx, "h1", "old"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old transcript kept: %v", err)
	}
	got, err := s.GetPiTranscript(ctx, "h1", "new")
	if err != nil || got.Redactions != 2 || len(got.Records) != 1 || got.User != "root" || !got.Created.Equal(now) {
		t.Fatalf("get = %+v %v", got, err)
	}
	if _, err := s.GetPiTranscript(ctx, "h2", "new"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("found under another host: %v", err)
	}
	_, err = s.CreateHost(ctx, store.Host{ID: "h1", Name: "h1", Enrolled: now, LastSeen: now})
	must(t, err)
	must(t, s.DeleteHost(ctx, "h1"))
	if _, err := s.GetPiTranscript(ctx, "h1", "new"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("kept after host delete: %v", err)
	}
	if _, err := s.GetPiTranscript(ctx, "h2", "x"); err != nil {
		t.Fatalf("other host lost: %v", err)
	}
}
