package audit

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/bfarhad/pi-stone/internal/store/memstore"
)

var ctx = context.Background()

func TestChainLinks(t *testing.T) {
	st := memstore.New()
	l := New(st)
	a, err := l.Append(ctx, "token:1", "job.create", "job:1", map[string]any{"hosts": 2})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := l.Append(ctx, "token:1", "job.cancel", "job:1", nil)
	if a.Seq != 1 || b.Seq != 2 || a.PrevHash != "" || b.PrevHash != a.Hash {
		t.Fatalf("chain: %+v %+v", a, b)
	}
	if r, _ := Verify(ctx, st); !r.OK || r.Entries != 2 {
		t.Fatalf("verify: %+v", r)
	}
}

func TestTamperedRow(t *testing.T) {
	st := memstore.New()
	l := New(st)
	for i := 0; i < 5; i++ {
		l.Append(ctx, "a", "x", "t", map[string]any{"i": i})
	}
	st.TamperAudit(3, json.RawMessage(`{"i":99}`))
	r, err := Verify(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	if r.OK || r.FirstBadSeq != 3 {
		t.Fatalf("verify: %+v", r)
	}
}

func TestDeletedRow(t *testing.T) {
	st := memstore.New()
	l := New(st)
	for i := 0; i < 5; i++ {
		l.Append(ctx, "a", "x", "t", nil)
	}
	st.DeleteAudit(2)
	if r, _ := Verify(ctx, st); r.OK || r.FirstBadSeq != 2 {
		t.Fatalf("verify: %+v", r)
	}
}

func TestParallelAppends(t *testing.T) {
	st := memstore.New()
	l := New(st)
	for i := 0; i < 3; i++ {
		l.Append(ctx, "a", "x", "t", nil)
	}
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := l.Append(ctx, "a", "x", "t", map[string]any{"i": i}); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	if r, _ := Verify(ctx, st); !r.OK || r.Entries != 103 {
		t.Fatalf("verify: %+v", r)
	}
}

func TestNoSecretsInDetail(t *testing.T) {
	l := New(memstore.New())
	for name, d := range map[string]any{
		"token":       map[string]any{"token": "isk_abc"},
		"nested":      map[string]any{"a": map[string]any{"Password": "x"}},
		"in list":     map[string]any{"a": []any{map[string]any{"secret": "x"}}},
		"params":      map[string]any{"params": map[string]string{"P": "v"}},
		"private key": map[string]any{"private_key": "x"},
	} {
		if _, err := l.Append(ctx, "a", "x", "t", d); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	e, err := l.Append(ctx, "a", "token.create", "token:1", map[string]any{"id": "1", "name": "ci"})
	if err != nil || strings.Contains(string(e.Detail), "isk_") {
		t.Fatalf("%v %s", err, e.Detail)
	}
}
