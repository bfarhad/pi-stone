package kvstore

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/storetest"
)

func open(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// storage: the kv engine behaves like every other store
func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store {
		s := open(t, filepath.Join(t.TempDir(), "state.db"))
		t.Cleanup(func() { s.Close() })
		return s
	})
}

// storage: restart keeps state and sequence numbers keep counting
func TestRestartKeepsState(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	s := open(t, path)
	now := time.Now().UTC().Truncate(time.Microsecond)
	h1, err := s.CreateHost(ctx, store.Host{ID: "h1", Name: "a", Enrolled: now, LastSeen: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.AddRecipeVersion(ctx, store.RecipeVersion{Name: "r", Checksum: "c1", Status: store.RecipeDraft}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateJobs(ctx, []store.Job{{ID: "j1", HostID: "h1", State: store.JobQueued}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = open(t, path)
	defer s.Close()
	if h, err := s.GetHost(ctx, "h1"); err != nil || h.Seq != h1.Seq {
		t.Fatalf("host after restart: %+v %v", h, err)
	}
	if rv, err := s.GetRecipeVersion(ctx, "r", 0); err != nil || rv.Version != 1 {
		t.Fatalf("recipe after restart: %+v %v", rv, err)
	}
	if q, _ := s.JobsByState(ctx, "h1", store.JobQueued); len(q) != 1 {
		t.Fatalf("queued jobs after restart: %d", len(q))
	}
	h2, err := s.CreateHost(ctx, store.Host{ID: "h2", Name: "b"})
	if err != nil || h2.Seq != h1.Seq+1 {
		t.Fatalf("sequence did not continue: %+v %v", h2, err)
	}
}

// storage: a second process on the same file fails fast with a clear message
func TestSecondOpenFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	s := open(t, path)
	defer s.Close()
	start := time.Now()
	_, err := Open(path)
	if err == nil || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("second open: %v", err)
	}
	if time.Since(start) > 8*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
}

// the state index follows UpdateJob, so JobsByState never returns a job in its old state
func TestStateIndexFollowsUpdate(t *testing.T) {
	ctx := context.Background()
	s := open(t, filepath.Join(t.TempDir(), "state.db"))
	defer s.Close()
	if _, err := s.CreateJobs(ctx, []store.Job{{ID: "j1", HostID: "h", State: store.JobQueued}, {ID: "j2", HostID: "h", State: store.JobQueued}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateJob(ctx, "j1", func(j *store.Job) error { j.State = store.JobDispatched; return nil }); err != nil {
		t.Fatal(err)
	}
	q, _ := s.JobsByState(ctx, "", store.JobQueued)
	d, _ := s.JobsByState(ctx, "", store.JobDispatched)
	if len(q) != 1 || q[0].ID != "j2" || len(d) != 1 || d[0].ID != "j1" {
		t.Fatalf("queued %v dispatched %v", q, d)
	}
	if l, _ := s.ListJobs(ctx, store.JobFilter{State: store.JobQueued}, 0, 10); len(l) != 1 || l[0].ID != "j2" {
		t.Fatalf("ListJobs by state: %v", l)
	}
}
