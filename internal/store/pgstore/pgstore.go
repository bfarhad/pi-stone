// Package pgstore implements store.Store on PostgreSQL through pgx's database/sql driver.
package pgstore

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

const (
	lockMigrate = 7000
	lockAudit   = 7001
)

type Store struct{ db *sql.DB }

var _ store.Store = (*Store)(nil)

// Open connects. Call Migrate before use.
func Open(dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(20)
	db.SetConnMaxLifetime(30 * time.Minute)
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

type migration struct {
	version int
	sql     string
}

func migrations() ([]migration, error) {
	ents, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return nil, err
	}
	var out []migration
	for _, e := range ents {
		n, err := strconv.Atoi(strings.SplitN(e.Name(), "_", 2)[0])
		if err != nil {
			return nil, fmt.Errorf("bad migration name %s", e.Name())
		}
		b, err := migrationsFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		out = append(out, migration{n, string(b)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// Migrate applies pending embedded migrations in one transaction under an advisory lock.
func (s *Store) Migrate(ctx context.Context) error {
	ms, err := migrations()
	if err != nil {
		return err
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockMigrate); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version integer PRIMARY KEY, applied timestamptz NOT NULL DEFAULT now())`); err != nil {
			return err
		}
		var cur int
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(version),0) FROM schema_migrations`).Scan(&cur); err != nil {
			return err
		}
		for _, m := range ms {
			if m.version <= cur {
				continue
			}
			if _, err := tx.ExecContext(ctx, m.sql); err != nil {
				return fmt.Errorf("migration %d: %w", m.version, err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations(version) VALUES ($1)`, m.version); err != nil {
				return err
			}
		}
		return nil
	})
}

// Ping: database reachable and all migrations applied.
func (s *Store) Ping(ctx context.Context) error {
	ms, err := migrations()
	if err != nil {
		return err
	}
	var cur int
	if err := s.db.QueryRowContext(ctx, `SELECT coalesce(max(version),0) FROM schema_migrations`).Scan(&cur); err != nil {
		return err
	}
	if cur != ms[len(ms)-1].version {
		return fmt.Errorf("migrations not applied: at %d, want %d", cur, ms[len(ms)-1].version)
	}
	return nil
}

func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func js(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// ---- tokens

func (s *Store) CreateToken(ctx context.Context, t store.Token) error {
	if len(t.Scopes) > 0 {
		return store.ErrUnsupported // the tokens table has no scopes column: a scoped token would become an operator token
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO tokens(id,name,hash,created,revoked) VALUES ($1,$2,$3,$4,$5)`, t.ID, t.Name, t.Hash, t.Created, t.Revoked)
	return err
}

func scanToken(r interface{ Scan(...any) error }) (store.Token, error) {
	var t store.Token
	err := r.Scan(&t.ID, &t.Name, &t.Hash, &t.Created, &t.Revoked)
	t.Created = t.Created.UTC()
	return t, err
}

func (s *Store) TokenByHash(ctx context.Context, hash string) (store.Token, error) {
	t, err := scanToken(s.db.QueryRowContext(ctx, `SELECT id,name,hash,created,revoked FROM tokens WHERE hash=$1 AND NOT revoked`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return t, store.ErrNotFound
	}
	return t, err
}

func (s *Store) ListTokens(ctx context.Context) ([]store.Token, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,name,hash,created,revoked FROM tokens WHERE NOT revoked ORDER BY created, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) RevokeToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tokens SET revoked=true WHERE id=$1 AND NOT revoked`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// TouchToken: the tokens table has no last_used column yet, so PostgreSQL shows no last use.
func (s *Store) TouchToken(context.Context, string, time.Time) error { return store.ErrUnsupported }

func (s *Store) RenameToken(ctx context.Context, id, name string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE tokens SET name=$2 WHERE id=$1 AND NOT revoked`, id, name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) CountTokens(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens WHERE NOT revoked`).Scan(&n)
	return n, err
}

// ---- enroll tokens

func (s *Store) CreateEnrollToken(ctx context.Context, t store.EnrollToken) error {
	if t.Approval != "" { // the table has no column for it: refuse instead of dropping a security setting
		return store.ErrUnsupported
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO enroll_tokens(id,hash,expires,created,uses_left,labels) VALUES ($1,$2,$3,$4,$5,$6::jsonb)`,
		t.ID, t.Hash, t.Expires, t.Created, t.UsesLeft, js(orEmpty(t.Labels)))
	return err
}

func orEmpty(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func (s *Store) ConsumeEnrollToken(ctx context.Context, hash string, now time.Time) (store.EnrollToken, error) {
	var t store.EnrollToken
	var labels []byte
	err := s.db.QueryRowContext(ctx, `UPDATE enroll_tokens SET uses_left = uses_left - 1
		WHERE hash=$1 AND uses_left > 0 AND expires > $2
		RETURNING id, hash, expires, created, uses_left, labels`, hash, now).Scan(&t.ID, &t.Hash, &t.Expires, &t.Created, &t.UsesLeft, &labels)
	if errors.Is(err, sql.ErrNoRows) {
		return t, store.ErrNotFound
	}
	if err != nil {
		return t, err
	}
	t.Expires, t.Created = t.Expires.UTC(), t.Created.UTC()
	return t, json.Unmarshal(labels, &t.Labels)
}

// ---- hosts

func (s *Store) CreateHost(ctx context.Context, h store.Host) (store.Host, error) {
	err := s.db.QueryRowContext(ctx, `INSERT INTO hosts(id,data) VALUES ($1,$2::jsonb) RETURNING seq`, h.ID, js(h)).Scan(&h.Seq)
	if isUnique(err) {
		return store.Host{}, store.ErrConflict
	}
	return h, err
}

func decodeHost(seq int64, data []byte) (store.Host, error) {
	var h store.Host
	if err := json.Unmarshal(data, &h); err != nil {
		return h, err
	}
	h.Seq = seq
	return h, nil
}

func (s *Store) GetHost(ctx context.Context, id string) (store.Host, error) {
	var seq int64
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT seq,data FROM hosts WHERE id=$1`, id).Scan(&seq, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Host{}, store.ErrNotFound
	}
	if err != nil {
		return store.Host{}, err
	}
	return decodeHost(seq, data)
}

func (s *Store) ListHosts(ctx context.Context, f store.HostFilter, after int64, limit int) ([]store.Host, error) {
	q := `SELECT seq,data FROM hosts WHERE seq > $1`
	args := []any{after}
	if f.LabelKey != "" {
		if f.HasValue {
			args = append(args, js(map[string]string{f.LabelKey: f.LabelValue}))
			q += fmt.Sprintf(` AND data->'labels' @> $%d::jsonb`, len(args))
		} else {
			args = append(args, f.LabelKey)
			q += fmt.Sprintf(` AND jsonb_exists(data->'labels', $%d)`, len(args))
		}
	}
	if f.EnrolledVia != "" {
		args = append(args, f.EnrolledVia)
		q += fmt.Sprintf(` AND data->>'enrolled_via' = $%d`, len(args))
	}
	q += ` ORDER BY seq`
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(args))
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Host
	for rows.Next() {
		var seq int64
		var data []byte
		if err := rows.Scan(&seq, &data); err != nil {
			return nil, err
		}
		h, err := decodeHost(seq, data)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (s *Store) UpdateHost(ctx context.Context, id string, fn func(*store.Host) error) (store.Host, error) {
	var out store.Host
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var seq int64
		var data []byte
		err := tx.QueryRowContext(ctx, `SELECT seq,data FROM hosts WHERE id=$1 FOR UPDATE`, id).Scan(&seq, &data)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		h, err := decodeHost(seq, data)
		if err != nil {
			return err
		}
		if err := fn(&h); err != nil {
			return err
		}
		out = h
		_, err = tx.ExecContext(ctx, `UPDATE hosts SET data=$2::jsonb WHERE id=$1`, id, js(h))
		return err
	})
	return out, err
}

// ---- recipes

func decodeRecipe(data []byte, name string, version int) (store.RecipeVersion, error) {
	var rv store.RecipeVersion
	if err := json.Unmarshal(data, &rv); err != nil {
		return rv, err
	}
	rv.Name, rv.Version = name, version
	return rv, nil
}

func (s *Store) AddRecipeVersion(ctx context.Context, rv store.RecipeVersion) (store.RecipeVersion, bool, error) {
	created := false
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "recipe:"+rv.Name); err != nil {
			return err
		}
		var data []byte
		var ver int
		err := tx.QueryRowContext(ctx, `SELECT version,data FROM recipes WHERE name=$1 AND checksum=$2`, rv.Name, rv.Checksum).Scan(&ver, &data)
		if err == nil {
			rv, err = decodeRecipe(data, rv.Name, ver)
			return err
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(version),0)+1 FROM recipes WHERE name=$1`, rv.Name).Scan(&rv.Version); err != nil {
			return err
		}
		created = true
		_, err = tx.ExecContext(ctx, `INSERT INTO recipes(name,version,checksum,data) VALUES ($1,$2,$3,$4::jsonb)`, rv.Name, rv.Version, rv.Checksum, js(rv))
		return err
	})
	return rv, created, err
}

func (s *Store) GetRecipeVersion(ctx context.Context, name string, version int) (store.RecipeVersion, error) {
	q := `SELECT version,data FROM recipes WHERE name=$1 AND version=$2`
	args := []any{name, version}
	if version == 0 {
		q = `SELECT version,data FROM recipes WHERE name=$1 ORDER BY version DESC LIMIT 1`
		args = args[:1]
	}
	var data []byte
	var ver int
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&ver, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return store.RecipeVersion{}, store.ErrNotFound
	}
	if err != nil {
		return store.RecipeVersion{}, err
	}
	return decodeRecipe(data, name, ver)
}

func (s *Store) DeleteRecipe(ctx context.Context, name string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM recipes WHERE name=$1`, name)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		err = store.ErrNotFound
	}
	return err
}

func (s *Store) ListRecipes(ctx context.Context, after string, limit int) ([]store.RecipeSummary, error) {
	if limit <= 0 {
		limit = 1 << 30
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT ON (name) name, version, data->>'status', coalesce(data->>'kind','') FROM recipes WHERE name > $1 ORDER BY name, version DESC LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.RecipeSummary
	for rows.Next() {
		var r store.RecipeSummary
		if err := rows.Scan(&r.Name, &r.LatestVersion, &r.Status, &r.Kind); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateRecipeStatus(ctx context.Context, name string, version int, fn func(*store.RecipeVersion) error) (store.RecipeVersion, error) {
	var out store.RecipeVersion
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var data []byte
		err := tx.QueryRowContext(ctx, `SELECT data FROM recipes WHERE name=$1 AND version=$2 FOR UPDATE`, name, version).Scan(&data)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		rv, err := decodeRecipe(data, name, version)
		if err != nil {
			return err
		}
		if err := fn(&rv); err != nil {
			return err
		}
		out = rv
		_, err = tx.ExecContext(ctx, `UPDATE recipes SET data=$3::jsonb WHERE name=$1 AND version=$2`, name, version, js(rv))
		return err
	})
	return out, err
}

// ---- jobs

func decodeJob(seq int64, data []byte) (store.Job, error) {
	var j store.Job
	if err := json.Unmarshal(data, &j); err != nil {
		return j, err
	}
	j.Seq = seq
	return j, nil
}

func (s *Store) CreateJobs(ctx context.Context, jobs []store.Job) ([]store.Job, error) {
	out := make([]store.Job, len(jobs))
	err := s.tx(ctx, func(tx *sql.Tx) error {
		for i, j := range jobs {
			if err := tx.QueryRowContext(ctx, `INSERT INTO jobs(id,host_id,state,data) VALUES ($1,$2,$3,$4::jsonb) RETURNING seq`,
				j.ID, j.HostID, j.State, js(j)).Scan(&j.Seq); err != nil {
				if isUnique(err) {
					return store.ErrConflict
				}
				return err
			}
			out[i] = j
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Store) GetJob(ctx context.Context, id string) (store.Job, error) {
	var seq int64
	var data []byte
	err := s.db.QueryRowContext(ctx, `SELECT seq,data FROM jobs WHERE id=$1`, id).Scan(&seq, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Job{}, store.ErrNotFound
	}
	if err != nil {
		return store.Job{}, err
	}
	return decodeJob(seq, data)
}

func (s *Store) queryJobs(ctx context.Context, q string, args ...any) ([]store.Job, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Job
	for rows.Next() {
		var seq int64
		var data []byte
		if err := rows.Scan(&seq, &data); err != nil {
			return nil, err
		}
		j, err := decodeJob(seq, data)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) ListJobs(ctx context.Context, f store.JobFilter, after int64, limit int) ([]store.Job, error) {
	q, order := `SELECT seq,data FROM jobs WHERE seq > $1`, ` ORDER BY seq`
	if f.Desc {
		if after == 0 {
			after = math.MaxInt64
		}
		q, order = `SELECT seq,data FROM jobs WHERE seq < $1`, ` ORDER BY seq DESC`
	}
	args := []any{after}
	if f.HostID != "" {
		args = append(args, f.HostID)
		q += fmt.Sprintf(` AND host_id=$%d`, len(args))
	}
	if f.State != "" {
		args = append(args, f.State)
		q += fmt.Sprintf(` AND state=$%d`, len(args))
	}
	q += order
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(args))
	}
	return s.queryJobs(ctx, q, args...)
}

func (s *Store) JobsByState(ctx context.Context, hostID string, states ...string) ([]store.Job, error) {
	q := `SELECT seq,data FROM jobs WHERE state = ANY($1)`
	args := []any{states}
	if hostID != "" {
		args = append(args, hostID)
		q += ` AND host_id=$2`
	}
	return s.queryJobs(ctx, q+` ORDER BY seq`, args...)
}

func (s *Store) UpdateJob(ctx context.Context, id string, fn func(*store.Job) error) (store.Job, error) {
	var out store.Job
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var seq int64
		var data []byte
		err := tx.QueryRowContext(ctx, `SELECT seq,data FROM jobs WHERE id=$1 FOR UPDATE`, id).Scan(&seq, &data)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		j, err := decodeJob(seq, data)
		if err != nil {
			return err
		}
		if err := fn(&j); err != nil {
			return err
		}
		out = j
		_, err = tx.ExecContext(ctx, `UPDATE jobs SET state=$2, data=$3::jsonb WHERE id=$1`, id, j.State, js(j))
		return err
	})
	return out, err
}

// ---- audit

func (s *Store) AppendAudit(ctx context.Context, build func(*store.AuditEntry) (store.AuditEntry, error)) (store.AuditEntry, error) {
	var out store.AuditEntry
	err := s.tx(ctx, func(tx *sql.Tx) error {
		// One writer at a time keeps seq gapless and the chain linear, across server instances too.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, lockAudit); err != nil {
			return err
		}
		var last *store.AuditEntry
		l, err := scanAudit(tx.QueryRowContext(ctx, `SELECT seq,time,actor,action,target,detail,prev_hash,hash FROM audit ORDER BY seq DESC LIMIT 1`))
		if err == nil {
			last = &l
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		e, err := build(last)
		if err != nil {
			return err
		}
		out = e
		_, err = tx.ExecContext(ctx, `INSERT INTO audit(seq,time,actor,action,target,detail,prev_hash,hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			e.Seq, e.Time, e.Actor, e.Action, e.Target, string(e.Detail), e.PrevHash, e.Hash)
		return err
	})
	return out, err
}

func scanAudit(r interface{ Scan(...any) error }) (store.AuditEntry, error) {
	var e store.AuditEntry
	var detail string
	err := r.Scan(&e.Seq, &e.Time, &e.Actor, &e.Action, &e.Target, &detail, &e.PrevHash, &e.Hash)
	e.Time = e.Time.UTC()
	e.Detail = json.RawMessage(detail)
	return e, err
}

func (s *Store) ListAudit(ctx context.Context, after int64, limit int) ([]store.AuditEntry, error) {
	if limit <= 0 {
		limit = 1 << 30
	}
	rows, err := s.db.QueryContext(ctx, `SELECT seq,time,actor,action,target,detail,prev_hash,hash FROM audit WHERE seq > $1 ORDER BY seq LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.AuditEntry
	for rows.Next() {
		e, err := scanAudit(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// Usage metering is kv-only for now.
func (s *Store) AddUsage(context.Context, store.Usage) (store.Usage, error) {
	return store.Usage{}, store.ErrUnsupported
}

func (s *Store) ListUsage(context.Context, int64, int) ([]store.Usage, error) {
	return nil, store.ErrUnsupported
}

// Users and sessions are kv-only for now.
func (s *Store) ListEnrollTokens(context.Context) ([]store.EnrollToken, error) {
	return nil, store.ErrUnsupported
}
func (s *Store) DeleteEnrollToken(context.Context, string) error { return store.ErrUnsupported }
func (s *Store) DeleteHost(context.Context, string) error        { return store.ErrUnsupported }
func (s *Store) RenameUser(context.Context, string, string) (store.User, error) {
	return store.User{}, store.ErrUnsupported
}
func (s *Store) CreateUser(context.Context, store.User) error { return store.ErrUnsupported }
func (s *Store) UserByName(context.Context, string) (store.User, error) {
	return store.User{}, store.ErrUnsupported
}
func (s *Store) GetUser(context.Context, string) (store.User, error) {
	return store.User{}, store.ErrUnsupported
}
func (s *Store) ListUsers(context.Context) ([]store.User, error) { return nil, store.ErrUnsupported }
func (s *Store) UpdateUser(context.Context, string, func(*store.User) error) (store.User, error) {
	return store.User{}, store.ErrUnsupported
}
func (s *Store) DeleteUser(context.Context, string) error { return store.ErrUnsupported }
func (s *Store) CountUsers(context.Context) (int, error)  { return 0, store.ErrUnsupported }
func (s *Store) CreateSession(context.Context, store.Session) error {
	return store.ErrUnsupported
}
func (s *Store) SessionByHash(context.Context, string, time.Time) (store.Session, error) {
	return store.Session{}, store.ErrUnsupported
}
func (s *Store) DeleteSession(context.Context, string) error { return store.ErrUnsupported }
func (s *Store) DeleteUserSessions(context.Context, string, string) error {
	return store.ErrUnsupported
}
func (s *Store) PurgeSessions(context.Context, time.Time) error { return store.ErrUnsupported }

// AI runs are not kept in PostgreSQL yet.
func (s *Store) CreateAIRun(context.Context, store.AIRun) error { return store.ErrUnsupported }
func (s *Store) GetAIRun(context.Context, string) (store.AIRun, error) {
	return store.AIRun{}, store.ErrUnsupported
}
func (s *Store) ListAIRuns(context.Context, store.AIRunFilter, int) ([]store.AIRun, error) {
	return nil, store.ErrUnsupported
}
func (s *Store) AIRunsByState(context.Context, string, ...string) ([]store.AIRun, error) {
	return nil, store.ErrUnsupported
}
func (s *Store) UpdateAIRun(context.Context, string, func(*store.AIRun) error) (store.AIRun, error) {
	return store.AIRun{}, store.ErrUnsupported
}
func (s *Store) AppendRunEvents(context.Context, string, time.Time, []json.RawMessage, int) (int, error) {
	return 0, store.ErrUnsupported
}
func (s *Store) RunEvents(context.Context, string, int, int) ([]store.RunEvent, error) {
	return nil, store.ErrUnsupported
}
func (s *Store) PurgeAIRuns(context.Context, time.Time) (int, error) { return 0, store.ErrUnsupported }

// pi sessions are kv-only for now.
func (s *Store) PutPiSessions(context.Context, string, []proto.PiSession, int) error {
	return store.ErrUnsupported
}
func (s *Store) ListPiSessions(context.Context, string) ([]store.PiSession, error) {
	return nil, store.ErrUnsupported
}
func (s *Store) PutPiTranscript(context.Context, store.PiTranscript, time.Time) error {
	return store.ErrUnsupported
}
func (s *Store) GetPiTranscript(context.Context, string, string) (store.PiTranscript, error) {
	return store.PiTranscript{}, store.ErrUnsupported
}

// Schedules are kv-only for now.
func (s *Store) CreateSchedule(context.Context, store.Schedule) error { return store.ErrUnsupported }
func (s *Store) GetSchedule(context.Context, string) (store.Schedule, error) {
	return store.Schedule{}, store.ErrUnsupported
}
func (s *Store) ListSchedules(context.Context) ([]store.Schedule, error) {
	return nil, store.ErrUnsupported
}
func (s *Store) UpdateSchedule(context.Context, string, func(*store.Schedule) error) (store.Schedule, error) {
	return store.Schedule{}, store.ErrUnsupported
}
func (s *Store) DeleteSchedule(context.Context, string) error { return store.ErrUnsupported }
