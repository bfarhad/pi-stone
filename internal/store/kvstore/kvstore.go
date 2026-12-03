// Package kvstore is the embedded Store for small installs: one bbolt file in the data directory,
// one process, no other service. Records are JSON; secondary indexes are separate buckets that are
// updated in the same transaction as the record. Meant for up to about 500 hosts (concept 15a);
// above that, or for several customers or HA, use pgstore.
//
// shortcut: every write is its own transaction (one fsync each). Job waves are one transaction,
// and heartbeats must be batched by the server. Use bbolt's db.Batch for group commit if a
// measured write rate needs it.
package kvstore

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

const schemaVersion = 1

var (
	bMeta        = []byte("meta")
	bTokens      = []byte("tokens")         // id -> Token
	bTokenHash   = []byte("tokens_hash")    // hash -> id
	bEnroll      = []byte("enroll")         // id -> EnrollToken
	bEnrollHash  = []byte("enroll_hash")    // hash -> id
	bHosts       = []byte("hosts")          // seq -> Host
	bHostID      = []byte("hosts_id")       // id -> seq
	bRecipes     = []byte("recipes")        // name 0x00 version(4) -> RecipeVersion
	bRecipeSum   = []byte("recipes_sum")    // name 0x00 checksum -> version(4)
	bJobs        = []byte("jobs")           // seq -> Job
	bJobID       = []byte("jobs_id")        // id -> seq
	bJobState    = []byte("jobs_state")     // state 0x00 seq -> host id
	bJobHost     = []byte("jobs_host")      // host id 0x00 seq -> nil
	bAudit       = []byte("audit")          // seq -> AuditEntry
	bUsage       = []byte("usage")          // seq -> Usage
	bUsers       = []byte("users")          // id -> User
	bSchedules   = []byte("schedules")      // id -> Schedule
	bPiSessions  = []byte("pi_sessions")    // host id 0x00 user 0x00 session id -> PiSession
	bPiTrans     = []byte("pi_transcripts") // host id 0x00 id -> PiTranscript
	bUserName    = []byte("users_name")     // lower-case name -> id
	bSessions    = []byte("sessions")       // hash -> Session
	bAIRuns      = []byte("airuns")         // id -> AIRun
	bRunEvents   = []byte("runevents")      // run id 0x00 seq(4) -> RunEvent
	bRunOpen     = []byte("airuns_open")    // host id 0x00 run id -> nil, for queued and running runs
	allBuckets   = [][]byte{bMeta, bTokens, bTokenHash, bEnroll, bEnrollHash, bHosts, bHostID, bRecipes, bRecipeSum, bJobs, bJobID, bJobState, bJobHost, bAudit, bUsage, bUsers, bUserName, bSessions, bAIRuns, bRunEvents, bRunOpen, bSchedules, bPiSessions, bPiTrans}
	errInUse     = errors.New("kvstore: the database file is in use by another process")
	keySchemaVer = []byte("schema")
)

type Store struct{ db *bolt.DB }

var _ store.Store = (*Store)(nil)

// Open opens or creates the database file. A second process opening the same file fails after 5 s.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		if errors.Is(err, bolt.ErrTimeout) {
			return nil, errInUse
		}
		return nil, fmt.Errorf("kvstore: open %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range allBuckets {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		m := tx.Bucket(bMeta)
		if v := m.Get(keySchemaVer); v != nil {
			if n := binary.BigEndian.Uint32(v); n > schemaVersion {
				return fmt.Errorf("kvstore: file has schema %d, this build understands %d: upgrade pi-stone", n, schemaVersion)
			}
			return nil
		}
		return m.Put(keySchemaVer, u32(schemaVersion))
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(context.Context) error { return s.db.View(func(*bolt.Tx) error { return nil }) }

// ---- helpers

func u32(n uint32) []byte  { b := make([]byte, 4); binary.BigEndian.PutUint32(b, n); return b }
func u64(n uint64) []byte  { b := make([]byte, 8); binary.BigEndian.PutUint64(b, n); return b }
func seqOf(b []byte) int64 { return int64(binary.BigEndian.Uint64(b)) }

func put(b *bolt.Bucket, k []byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(k, raw)
}

func get[T any](b *bolt.Bucket, k []byte) (T, error) {
	var out T
	raw := b.Get(k)
	if raw == nil {
		return out, store.ErrNotFound
	}
	err := json.Unmarshal(raw, &out)
	return out, err
}

func idx(parts ...[]byte) []byte { return bytes.Join(parts, []byte{0}) }

// ---- tokens

func (s *Store) CreateToken(_ context.Context, t store.Token) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := put(tx.Bucket(bTokens), []byte(t.ID), t); err != nil {
			return err
		}
		return tx.Bucket(bTokenHash).Put([]byte(t.Hash), []byte(t.ID))
	})
}

func (s *Store) TokenByHash(_ context.Context, hash string) (t store.Token, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		id := tx.Bucket(bTokenHash).Get([]byte(hash))
		if id == nil {
			return store.ErrNotFound
		}
		t, err = get[store.Token](tx.Bucket(bTokens), id)
		if err == nil && t.Revoked {
			err = store.ErrNotFound
		}
		return err
	})
	return
}

func (s *Store) ListTokens(context.Context) (out []store.Token, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bTokens).ForEach(func(_, v []byte) error {
			var t store.Token
			if err := json.Unmarshal(v, &t); err != nil {
				return err
			}
			if !t.Revoked {
				out = append(out, t)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created.Equal(out[j].Created) {
			return out[i].ID < out[j].ID
		}
		return out[i].Created.Before(out[j].Created)
	})
	return
}

func (s *Store) RevokeToken(_ context.Context, id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bTokens)
		t, err := get[store.Token](b, []byte(id))
		if err != nil || t.Revoked {
			return store.ErrNotFound
		}
		t.Revoked = true
		return put(b, []byte(id), t)
	})
}

func (s *Store) RenameToken(_ context.Context, id, name string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bTokens)
		t, err := get[store.Token](b, []byte(id))
		if err != nil || t.Revoked {
			return store.ErrNotFound
		}
		t.Name = name
		return put(b, []byte(id), t)
	})
}

func (s *Store) TouchToken(_ context.Context, id string, at time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bTokens)
		t, err := get[store.Token](b, []byte(id))
		if err != nil || t.Revoked {
			return store.ErrNotFound
		}
		t.LastUsed = at
		return put(b, []byte(id), t)
	})
}

func (s *Store) CountTokens(ctx context.Context) (int, error) {
	l, err := s.ListTokens(ctx)
	return len(l), err
}

// ---- enrollment tokens

func (s *Store) CreateEnrollToken(_ context.Context, t store.EnrollToken) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := put(tx.Bucket(bEnroll), []byte(t.ID), t); err != nil {
			return err
		}
		return tx.Bucket(bEnrollHash).Put([]byte(t.Hash), []byte(t.ID))
	})
}

func (s *Store) ConsumeEnrollToken(_ context.Context, hash string, now time.Time) (out store.EnrollToken, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		id := tx.Bucket(bEnrollHash).Get([]byte(hash))
		if id == nil {
			return store.ErrNotFound
		}
		b := tx.Bucket(bEnroll)
		t, err := get[store.EnrollToken](b, id)
		if err != nil {
			return err
		}
		if t.UsesLeft <= 0 || !now.Before(t.Expires) {
			return store.ErrNotFound
		}
		t.UsesLeft--
		out = t
		return put(b, id, t)
	})
	return
}

func (s *Store) ListEnrollTokens(context.Context) (out []store.EnrollToken, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bEnroll).ForEach(func(_, v []byte) error {
			var t store.EnrollToken
			if err := json.Unmarshal(v, &t); err != nil {
				return err
			}
			out = append(out, t)
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return
}

func (s *Store) DeleteEnrollToken(_ context.Context, id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bEnroll)
		t, err := get[store.EnrollToken](b, []byte(id))
		if err != nil {
			return err
		}
		if err := tx.Bucket(bEnrollHash).Delete([]byte(t.Hash)); err != nil {
			return err
		}
		return b.Delete([]byte(id))
	})
}

// ---- hosts

func (s *Store) DeleteHost(_ context.Context, id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		k, _, err := hostBySeqID(tx, id)
		if err != nil {
			return err
		}
		if err := tx.Bucket(bHosts).Delete(k); err != nil {
			return err
		}
		if err := deletePrefix(tx.Bucket(bPiSessions), []byte(id+"\x00")); err != nil {
			return err
		}
		if err := deletePrefix(tx.Bucket(bPiTrans), []byte(id+"\x00")); err != nil {
			return err
		}
		return tx.Bucket(bHostID).Delete([]byte(id))
	})
}

func (s *Store) CreateHost(_ context.Context, h store.Host) (out store.Host, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		ids := tx.Bucket(bHostID)
		if ids.Get([]byte(h.ID)) != nil {
			return store.ErrConflict
		}
		b := tx.Bucket(bHosts)
		n, err := b.NextSequence()
		if err != nil {
			return err
		}
		h.Seq = int64(n)
		if err := put(b, u64(n), h); err != nil {
			return err
		}
		out = h
		return ids.Put([]byte(h.ID), u64(n))
	})
	return
}

func hostBySeqID(tx *bolt.Tx, id string) ([]byte, store.Host, error) {
	k := tx.Bucket(bHostID).Get([]byte(id))
	if k == nil {
		return nil, store.Host{}, store.ErrNotFound
	}
	k = append([]byte(nil), k...)
	h, err := get[store.Host](tx.Bucket(bHosts), k)
	return k, h, err
}

func (s *Store) GetHost(_ context.Context, id string) (h store.Host, err error) {
	err = s.db.View(func(tx *bolt.Tx) (e error) { _, h, e = hostBySeqID(tx, id); return })
	return
}

func (s *Store) ListHosts(_ context.Context, f store.HostFilter, after int64, limit int) (out []store.Host, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bHosts).Cursor()
		for k, v := c.Seek(u64(uint64(after) + 1)); k != nil; k, v = c.Next() {
			var h store.Host
			if err := json.Unmarshal(v, &h); err != nil {
				return err
			}
			if f.LabelKey != "" {
				val, ok := h.Labels[f.LabelKey]
				if !ok || (f.HasValue && val != f.LabelValue) {
					continue
				}
			}
			if f.EnrolledVia != "" && h.EnrolledVia != f.EnrolledVia {
				continue
			}
			out = append(out, h)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return nil
	})
	return
}

func (s *Store) UpdateHost(_ context.Context, id string, fn func(*store.Host) error) (out store.Host, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		k, h, err := hostBySeqID(tx, id)
		if err != nil {
			return err
		}
		if err := fn(&h); err != nil {
			return err
		}
		out = h
		return put(tx.Bucket(bHosts), k, h)
	})
	return
}

// ---- recipes

func recipeKey(name string, version int) []byte { return idx([]byte(name), u32(uint32(version))) }

// lastVersion returns the highest version stored for name, 0 when there is none.
func lastVersion(b *bolt.Bucket, name string) int {
	c := b.Cursor()
	// 0x01 sorts after every "name 0x00 version" key and before any longer name (names hold no control bytes).
	c.Seek(append([]byte(name), 1))
	k, _ := c.Prev()
	if k == nil || !bytes.HasPrefix(k, append([]byte(name), 0)) {
		return 0
	}
	return int(binary.BigEndian.Uint32(k[len(name)+1:]))
}

func (s *Store) AddRecipeVersion(_ context.Context, rv store.RecipeVersion) (out store.RecipeVersion, created bool, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b, sums := tx.Bucket(bRecipes), tx.Bucket(bRecipeSum)
		if v := sums.Get(idx([]byte(rv.Name), []byte(rv.Checksum))); v != nil {
			out, err = get[store.RecipeVersion](b, recipeKey(rv.Name, int(binary.BigEndian.Uint32(v))))
			return err
		}
		rv.Version = lastVersion(b, rv.Name) + 1
		if err := put(b, recipeKey(rv.Name, rv.Version), rv); err != nil {
			return err
		}
		out, created = rv, true
		return sums.Put(idx([]byte(rv.Name), []byte(rv.Checksum)), u32(uint32(rv.Version)))
	})
	return
}

func (s *Store) GetRecipeVersion(_ context.Context, name string, version int) (rv store.RecipeVersion, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bRecipes)
		last := lastVersion(b, name)
		if last == 0 || version < 0 || version > last {
			return store.ErrNotFound
		}
		if version == 0 {
			version = last
		}
		rv, err = get[store.RecipeVersion](b, recipeKey(name, version))
		return err
	})
	return
}

func (s *Store) DeleteRecipe(_ context.Context, name string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bRecipes)
		if lastVersion(b, name) == 0 {
			return store.ErrNotFound
		}
		p := append([]byte(name), 0)
		if err := deletePrefix(b, p); err != nil {
			return err
		}
		return deletePrefix(tx.Bucket(bRecipeSum), p)
	})
}

func (s *Store) ListRecipes(_ context.Context, after string, limit int) (out []store.RecipeSummary, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bRecipes).Cursor()
		for k, _ := c.Seek(append([]byte(after), 1)); k != nil; {
			name := string(k[:bytes.IndexByte(k, 0)])
			// the group's last key is the latest version
			c.Seek(append([]byte(name), 1))
			_, lv := c.Prev()
			var rv store.RecipeVersion
			if err := json.Unmarshal(lv, &rv); err != nil {
				return err
			}
			out = append(out, store.RecipeSummary{Name: name, LatestVersion: rv.Version, Status: rv.Status, Kind: rv.Kind})
			if limit > 0 && len(out) >= limit {
				break
			}
			k, _ = c.Seek(append([]byte(name), 1))
		}
		return nil
	})
	return
}

func (s *Store) UpdateRecipeStatus(_ context.Context, name string, version int, fn func(*store.RecipeVersion) error) (out store.RecipeVersion, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bRecipes)
		if version < 1 || version > lastVersion(b, name) {
			return store.ErrNotFound
		}
		rv, err := get[store.RecipeVersion](b, recipeKey(name, version))
		if err != nil {
			return err
		}
		if err := fn(&rv); err != nil {
			return err
		}
		out = rv
		return put(b, recipeKey(name, version), rv)
	})
	return
}

// ---- jobs

func (s *Store) CreateJobs(_ context.Context, jobs []store.Job) (out []store.Job, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		ids, b := tx.Bucket(bJobID), tx.Bucket(bJobs)
		inBatch := map[string]bool{}
		for _, j := range jobs {
			if ids.Get([]byte(j.ID)) != nil || inBatch[j.ID] {
				return store.ErrConflict
			}
			inBatch[j.ID] = true
		}
		out = make([]store.Job, 0, len(jobs))
		for _, j := range jobs {
			n, err := b.NextSequence()
			if err != nil {
				return err
			}
			j.Seq = int64(n)
			if err := put(b, u64(n), j); err != nil {
				return err
			}
			if err := ids.Put([]byte(j.ID), u64(n)); err != nil {
				return err
			}
			if err := tx.Bucket(bJobState).Put(idx([]byte(j.State), u64(n)), []byte(j.HostID)); err != nil {
				return err
			}
			if err := tx.Bucket(bJobHost).Put(idx([]byte(j.HostID), u64(n)), nil); err != nil {
				return err
			}
			out = append(out, j)
		}
		return nil
	})
	return
}

func jobBySeq(tx *bolt.Tx, seq []byte) (store.Job, error) {
	return get[store.Job](tx.Bucket(bJobs), seq)
}

func (s *Store) GetJob(_ context.Context, id string) (j store.Job, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		k := tx.Bucket(bJobID).Get([]byte(id))
		if k == nil {
			return store.ErrNotFound
		}
		j, err = jobBySeq(tx, k)
		return err
	})
	return
}

func (s *Store) ListJobs(_ context.Context, f store.JobFilter, after int64, limit int) (out []store.Job, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		// walk the narrowest index: host, else state, else all jobs
		var c *bolt.Cursor
		var prefix []byte
		switch {
		case f.HostID != "":
			c, prefix = tx.Bucket(bJobHost).Cursor(), append([]byte(f.HostID), 0)
		case f.State != "":
			c, prefix = tx.Bucket(bJobState).Cursor(), append([]byte(f.State), 0)
		default:
			c = tx.Bucket(bJobs).Cursor()
		}
		start, step := u64(uint64(after)+1), c.Next
		if f.Desc {
			start, step = u64(uint64(after)), c.Prev
			if after == 0 {
				start = u64(math.MaxUint64)
			}
		}
		if prefix != nil {
			start = append(append([]byte(nil), prefix...), start...)
		}
		k, v := c.Seek(start)
		if f.Desc { // Seek lands on the first key >= start; newest first wants the one before it
			if k == nil {
				k, v = c.Last()
			} else {
				k, v = c.Prev()
			}
		}
		for ; k != nil && bytes.HasPrefix(k, prefix); k, v = step() {
			var j store.Job
			if prefix == nil {
				if err := json.Unmarshal(v, &j); err != nil {
					return err
				}
			} else {
				var e error
				if j, e = jobBySeq(tx, k[len(prefix):]); e != nil {
					return e
				}
			}
			if (f.HostID != "" && j.HostID != f.HostID) || (f.State != "" && j.State != f.State) {
				continue
			}
			out = append(out, j)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return nil
	})
	return
}

func (s *Store) JobsByState(_ context.Context, hostID string, states ...string) (out []store.Job, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bJobState).Cursor()
		for _, st := range states {
			prefix := append([]byte(st), 0)
			for k, v := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = c.Next() {
				if hostID != "" && string(v) != hostID {
					continue
				}
				j, err := jobBySeq(tx, k[len(prefix):])
				if err != nil {
					return err
				}
				out = append(out, j)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return
}

func (s *Store) UpdateJob(_ context.Context, id string, fn func(*store.Job) error) (out store.Job, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		k := tx.Bucket(bJobID).Get([]byte(id))
		if k == nil {
			return store.ErrNotFound
		}
		seq := append([]byte(nil), k...)
		j, err := jobBySeq(tx, seq)
		if err != nil {
			return err
		}
		oldState := j.State
		if err := fn(&j); err != nil {
			return err
		}
		if j.State != oldState { // keep the state index in step
			st := tx.Bucket(bJobState)
			if err := st.Delete(idx([]byte(oldState), seq)); err != nil {
				return err
			}
			if err := st.Put(idx([]byte(j.State), seq), []byte(j.HostID)); err != nil {
				return err
			}
		}
		out = j
		return put(tx.Bucket(bJobs), seq, j)
	})
	return
}

// ---- audit

func (s *Store) AppendAudit(_ context.Context, build func(last *store.AuditEntry) (store.AuditEntry, error)) (out store.AuditEntry, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAudit)
		var last *store.AuditEntry
		if k, v := b.Cursor().Last(); k != nil {
			var l store.AuditEntry
			if err := json.Unmarshal(v, &l); err != nil {
				return err
			}
			last = &l
		}
		e, err := build(last)
		if err != nil {
			return err
		}
		if err := put(b, u64(uint64(e.Seq)), e); err != nil {
			return err
		}
		out = e
		return nil
	})
	return
}

func (s *Store) ListAudit(_ context.Context, after int64, limit int) (out []store.AuditEntry, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bAudit).Cursor()
		for k, v := c.Seek(u64(uint64(after) + 1)); k != nil; k, v = c.Next() {
			var e store.AuditEntry
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return nil
	})
	return
}

// ---- usage

func (s *Store) AddUsage(_ context.Context, u store.Usage) (out store.Usage, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bUsage)
		n, err := b.NextSequence()
		if err != nil {
			return err
		}
		u.Seq = int64(n)
		out = u
		return put(b, u64(n), u)
	})
	return
}

func (s *Store) ListUsage(_ context.Context, after int64, limit int) (out []store.Usage, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bUsage).Cursor()
		for k, v := c.Seek(u64(uint64(after) + 1)); k != nil; k, v = c.Next() {
			var u store.Usage
			if err := json.Unmarshal(v, &u); err != nil {
				return err
			}
			out = append(out, u)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return nil
	})
	return
}

// ---- users and sessions

func nameKey(n string) []byte { return []byte(strings.ToLower(n)) }

func (s *Store) CreateUser(_ context.Context, u store.User) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		names := tx.Bucket(bUserName)
		if names.Get(nameKey(u.Name)) != nil {
			return store.ErrConflict
		}
		if err := put(tx.Bucket(bUsers), []byte(u.ID), u); err != nil {
			return err
		}
		return names.Put(nameKey(u.Name), []byte(u.ID))
	})
}

func (s *Store) UserByName(_ context.Context, name string) (out store.User, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		id := tx.Bucket(bUserName).Get(nameKey(name))
		if id == nil {
			return store.ErrNotFound
		}
		out, err = get[store.User](tx.Bucket(bUsers), id)
		return err
	})
	return
}

func (s *Store) GetUser(_ context.Context, id string) (out store.User, err error) {
	err = s.db.View(func(tx *bolt.Tx) (e error) {
		out, e = get[store.User](tx.Bucket(bUsers), []byte(id))
		return
	})
	return
}

func (s *Store) ListUsers(_ context.Context) (out []store.User, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bUsers).ForEach(func(_, v []byte) error {
			var u store.User
			if err := json.Unmarshal(v, &u); err != nil {
				return err
			}
			out = append(out, u)
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created.Equal(out[j].Created) {
			return out[i].ID < out[j].ID
		}
		return out[i].Created.Before(out[j].Created)
	})
	return
}

func (s *Store) UpdateUser(_ context.Context, id string, fn func(*store.User) error) (out store.User, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bUsers)
		u, err := get[store.User](b, []byte(id))
		if err != nil {
			return err
		}
		if err := fn(&u); err != nil {
			return err
		}
		out = u
		return put(b, []byte(id), u)
	})
	return
}

func (s *Store) RenameUser(_ context.Context, id, name string) (out store.User, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b, names := tx.Bucket(bUsers), tx.Bucket(bUserName)
		u, err := get[store.User](b, []byte(id))
		if err != nil {
			return err
		}
		if owner := names.Get(nameKey(name)); owner != nil && string(owner) != id {
			return store.ErrConflict
		}
		if err := names.Delete(nameKey(u.Name)); err != nil {
			return err
		}
		if err := names.Put(nameKey(name), []byte(id)); err != nil {
			return err
		}
		u.Name = name
		out = u
		return put(b, []byte(id), u)
	})
	return
}

func delSessions(tx *bolt.Tx, match func(store.Session) bool) error {
	b := tx.Bucket(bSessions)
	var drop [][]byte
	if err := b.ForEach(func(k, v []byte) error {
		var se store.Session
		if err := json.Unmarshal(v, &se); err != nil {
			return err
		}
		if match(se) {
			drop = append(drop, append([]byte(nil), k...))
		}
		return nil
	}); err != nil {
		return err
	}
	for _, k := range drop {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) DeleteUser(_ context.Context, id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bUsers)
		u, err := get[store.User](b, []byte(id))
		if err != nil {
			return err
		}
		if err := b.Delete([]byte(id)); err != nil {
			return err
		}
		if err := tx.Bucket(bUserName).Delete(nameKey(u.Name)); err != nil {
			return err
		}
		return delSessions(tx, func(se store.Session) bool { return se.UserID == id })
	})
}

func (s *Store) CountUsers(_ context.Context) (n int, err error) {
	err = s.db.View(func(tx *bolt.Tx) error { n = tx.Bucket(bUsers).Stats().KeyN; return nil })
	return
}

func (s *Store) CreateSession(_ context.Context, se store.Session) error {
	return s.db.Update(func(tx *bolt.Tx) error { return put(tx.Bucket(bSessions), []byte(se.Hash), se) })
}

func (s *Store) SessionByHash(_ context.Context, hash string, now time.Time) (out store.Session, err error) {
	err = s.db.View(func(tx *bolt.Tx) (e error) {
		out, e = get[store.Session](tx.Bucket(bSessions), []byte(hash))
		if e == nil && !now.Before(out.Expires) {
			return store.ErrNotFound
		}
		return
	})
	return
}

func (s *Store) DeleteSession(_ context.Context, hash string) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bSessions).Delete([]byte(hash)) })
}

func (s *Store) DeleteUserSessions(_ context.Context, userID, keep string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return delSessions(tx, func(se store.Session) bool { return se.UserID == userID && se.Hash != keep })
	})
}

func (s *Store) PurgeSessions(_ context.Context, now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		return delSessions(tx, func(se store.Session) bool { return !now.Before(se.Expires) })
	})
}

// ---- AI runs

func (s *Store) CreateAIRun(_ context.Context, r store.AIRun) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAIRuns)
		if b.Get([]byte(r.ID)) != nil {
			return store.ErrConflict
		}
		if err := openIndex(tx, r); err != nil {
			return err
		}
		return put(b, []byte(r.ID), r)
	})
}

// openIndex keeps bRunOpen in step with the run's state.
func openIndex(tx *bolt.Tx, r store.AIRun) error {
	k := idx([]byte(r.HostID), []byte(r.ID))
	if r.State == store.AIRunQueued || r.State == store.AIRunRunning {
		return tx.Bucket(bRunOpen).Put(k, nil)
	}
	return tx.Bucket(bRunOpen).Delete(k)
}

func (s *Store) GetAIRun(_ context.Context, id string) (r store.AIRun, err error) {
	err = s.db.View(func(tx *bolt.Tx) (e error) { r, e = get[store.AIRun](tx.Bucket(bAIRuns), []byte(id)); return })
	return
}

// scanRuns lists the runs that match, newest first. Runs are few; this is a scan of the bucket.
func (s *Store) scanRuns(match func(store.AIRun) bool) (out []store.AIRun, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bAIRuns).ForEach(func(_, v []byte) error {
			var r store.AIRun
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if match(r) {
				out = append(out, r)
			}
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created.After(out[j].Created) || (out[i].Created.Equal(out[j].Created) && out[i].ID > out[j].ID)
	})
	return
}

func (s *Store) ListAIRuns(_ context.Context, f store.AIRunFilter, limit int) ([]store.AIRun, error) {
	out, err := s.scanRuns(func(r store.AIRun) bool {
		return (f.HostID == "" || r.HostID == f.HostID) && (f.State == "" || r.State == f.State)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, err
}

func (s *Store) AIRunsByState(_ context.Context, hostID string, states ...string) (out []store.AIRun, err error) {
	closed := slices.ContainsFunc(states, func(st string) bool { return st != store.AIRunQueued && st != store.AIRunRunning })
	if closed { // a closed state is not indexed: scan
		out, err = s.scanRuns(func(r store.AIRun) bool {
			return (hostID == "" || r.HostID == hostID) && slices.Contains(states, r.State)
		})
		slices.Reverse(out)
		return out, err
	}
	err = s.db.View(func(tx *bolt.Tx) error {
		runs := tx.Bucket(bAIRuns)
		c := tx.Bucket(bRunOpen).Cursor()
		k, _ := c.First()
		if hostID != "" {
			k, _ = c.Seek(idx([]byte(hostID), nil))
		}
		for ; k != nil; k, _ = c.Next() {
			h, id, _ := bytes.Cut(k, []byte{0})
			if hostID != "" && string(h) != hostID {
				break
			}
			r, err := get[store.AIRun](runs, id)
			if err != nil {
				return err
			}
			if slices.Contains(states, r.State) {
				out = append(out, r)
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created.Before(out[j].Created) || (out[i].Created.Equal(out[j].Created) && out[i].ID < out[j].ID)
	})
	return
}

func (s *Store) PurgeAIRuns(_ context.Context, before time.Time) (n int, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b, ev := tx.Bucket(bAIRuns), tx.Bucket(bRunEvents)
		var ids [][]byte
		if err := b.ForEach(func(k, v []byte) error {
			var r store.AIRun
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			if !r.Ended.IsZero() && r.Ended.Before(before) {
				ids = append(ids, bytes.Clone(k))
			}
			return nil
		}); err != nil {
			return err
		}
		for _, id := range ids {
			c := ev.Cursor()
			pre := append(bytes.Clone(id), 0)
			for k, _ := c.Seek(pre); k != nil && bytes.HasPrefix(k, pre); k, _ = c.Seek(pre) {
				if err := c.Delete(); err != nil {
					return err
				}
			}
			if err := b.Delete(id); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return
}

func (s *Store) UpdateAIRun(_ context.Context, id string, fn func(*store.AIRun) error) (out store.AIRun, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAIRuns)
		r, err := get[store.AIRun](b, []byte(id))
		if err != nil {
			return err
		}
		if err := fn(&r); err != nil {
			return err
		}
		out = r
		if err := openIndex(tx, r); err != nil {
			return err
		}
		return put(b, []byte(id), r)
	})
	return
}

func runEventKey(id string, seq int) []byte { return idx([]byte(id), u32(uint32(seq))) }

func (s *Store) AppendRunEvents(_ context.Context, id string, now time.Time, recs []json.RawMessage, maxBytes int) (n int, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bAIRuns)
		r, err := get[store.AIRun](b, []byte(id))
		if err != nil {
			return err
		}
		ev := tx.Bucket(bRunEvents)
		for _, rec := range recs {
			if r.Bytes+len(rec) > maxBytes {
				r.Truncated = true
				break
			}
			r.Events++
			r.Bytes += len(rec)
			if err := put(ev, runEventKey(id, r.Events), store.RunEvent{Seq: r.Events, Time: now, Record: rec}); err != nil {
				return err
			}
			n++
		}
		return put(b, []byte(id), r)
	})
	return
}

func (s *Store) RunEvents(_ context.Context, id string, after, limit int) (out []store.RunEvent, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(bAIRuns).Get([]byte(id)) == nil {
			return store.ErrNotFound
		}
		c := tx.Bucket(bRunEvents).Cursor()
		for k, v := c.Seek(runEventKey(id, after+1)); k != nil && bytes.HasPrefix(k, append([]byte(id), 0)); k, v = c.Next() {
			var e store.RunEvent
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			out = append(out, e)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return nil
	})
	return
}

func (s *Store) CreateSchedule(_ context.Context, sc store.Schedule) error {
	return s.db.Update(func(tx *bolt.Tx) error { return put(tx.Bucket(bSchedules), []byte(sc.ID), sc) })
}

func (s *Store) GetSchedule(_ context.Context, id string) (out store.Schedule, err error) {
	err = s.db.View(func(tx *bolt.Tx) (e error) { out, e = get[store.Schedule](tx.Bucket(bSchedules), []byte(id)); return })
	return
}

func (s *Store) ListSchedules(_ context.Context) (out []store.Schedule, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bSchedules).ForEach(func(_, v []byte) error {
			var sc store.Schedule
			if err := json.Unmarshal(v, &sc); err != nil {
				return err
			}
			out = append(out, sc)
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool {
		return out[i].Created.Before(out[j].Created) || (out[i].Created.Equal(out[j].Created) && out[i].ID < out[j].ID)
	})
	return
}

func (s *Store) UpdateSchedule(_ context.Context, id string, fn func(*store.Schedule) error) (out store.Schedule, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bSchedules)
		sc, err := get[store.Schedule](b, []byte(id))
		if err != nil {
			return err
		}
		if err := fn(&sc); err != nil {
			return err
		}
		out = sc
		return put(b, []byte(id), sc)
	})
	return
}

func (s *Store) DeleteSchedule(_ context.Context, id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bSchedules)
		if _, err := get[store.Schedule](b, []byte(id)); err != nil {
			return err
		}
		return b.Delete([]byte(id))
	})
}

func deletePrefix(b *bolt.Bucket, p []byte) error {
	var ks [][]byte
	c := b.Cursor()
	for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
		ks = append(ks, append([]byte(nil), k...))
	}
	for _, k := range ks {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) PutPiSessions(_ context.Context, hostID string, ss []proto.PiSession, max int) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bPiSessions)
		for _, p := range ss {
			if err := put(b, []byte(hostID+"\x00"+p.User+"\x00"+p.ID), store.PiSession{HostID: hostID, PiSession: p}); err != nil {
				return err
			}
		}
		type kl struct {
			k    []byte
			last string
		}
		var all []kl
		pre := []byte(hostID + "\x00")
		c := b.Cursor()
		for k, v := c.Seek(pre); k != nil && bytes.HasPrefix(k, pre); k, v = c.Next() {
			var p store.PiSession
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			all = append(all, kl{append([]byte(nil), k...), p.Last})
		}
		if len(all) <= max {
			return nil
		}
		sort.Slice(all, func(i, j int) bool { return all[i].last > all[j].last }) // RFC 3339 UTC sorts as text
		for _, x := range all[max:] {
			if err := b.Delete(x.k); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) PutPiTranscript(_ context.Context, t store.PiTranscript, purgeBefore time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bPiTrans)
		var old [][]byte
		err := b.ForEach(func(k, v []byte) error {
			var x struct{ Created time.Time }
			if err := json.Unmarshal(v, &x); err != nil {
				return err
			}
			if x.Created.Before(purgeBefore) {
				old = append(old, append([]byte(nil), k...))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, k := range old {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return put(b, []byte(t.HostID+"\x00"+t.ID), t)
	})
}

func (s *Store) GetPiTranscript(_ context.Context, hostID, id string) (t store.PiTranscript, err error) {
	err = s.db.View(func(tx *bolt.Tx) (e error) {
		t, e = get[store.PiTranscript](tx.Bucket(bPiTrans), []byte(hostID+"\x00"+id))
		return
	})
	return
}

func (s *Store) ListPiSessions(_ context.Context, hostID string) (out []store.PiSession, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		pre := []byte(hostID + "\x00")
		c := tx.Bucket(bPiSessions).Cursor()
		for k, v := c.Seek(pre); k != nil && bytes.HasPrefix(k, pre); k, v = c.Next() {
			var p store.PiSession
			if err := json.Unmarshal(v, &p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	return out, err
}
