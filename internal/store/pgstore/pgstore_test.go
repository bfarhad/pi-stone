package pgstore

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/storetest"
)

// Runs only when PISTONE_TEST_PG_DSN points at a throwaway PostgreSQL (for example a postgres:16 container).
// A security setting the table cannot hold is refused, never dropped.
func TestManualApprovalRefused(t *testing.T) {
	err := (&Store{}).CreateEnrollToken(context.Background(), store.EnrollToken{ID: "e", Approval: "manual"})
	if err != store.ErrUnsupported {
		t.Fatalf("manual approval on PostgreSQL = %v, want ErrUnsupported", err)
	}
}

func TestConformancePostgres(t *testing.T) {
	dsn := os.Getenv("PISTONE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("PISTONE_TEST_PG_DSN not set")
	}
	n := 0
	storetest.Run(t, func(t *testing.T) store.Store {
		n++
		ctx := context.Background()
		root, err := Open(dsn)
		if err != nil {
			t.Fatal(err)
		}
		db := fmt.Sprintf("steamtest_%d_%d", time.Now().UnixNano(), n)
		if _, err := root.db.ExecContext(ctx, "CREATE DATABASE "+db); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.db.ExecContext(ctx, "DROP DATABASE "+db+" WITH (FORCE)"); root.Close() })
		s, err := Open(replaceDB(dsn, db))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		if err := s.Ping(ctx); err == nil {
			t.Fatal("Ping must fail before migrate")
		}
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		if err := s.Migrate(ctx); err != nil { // idempotent
			t.Fatal(err)
		}
		if err := s.Ping(ctx); err != nil {
			t.Fatal(err)
		}
		return s
	})
}

// replaceDB swaps the database name in a postgres:// URL.
func replaceDB(dsn, db string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		panic(err)
	}
	u.Path = "/" + db
	return u.String()
}
