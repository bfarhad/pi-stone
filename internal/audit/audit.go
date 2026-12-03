// Package audit is the append-only hash-chained audit log.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

type Log struct {
	st  store.Store
	Now func() time.Time
}

func New(st store.Store) *Log { return &Log{st: st, Now: time.Now} }

// forbidden detail keys: defence in depth so token values, keys and secret parameters never land in the log.
var forbidden = map[string]bool{"token": true, "password": true, "secret": true, "private_key": true, "signature": true, "params": true}

func checkDetail(v any) error {
	switch x := v.(type) {
	case map[string]any:
		for k, vv := range x {
			if forbidden[strings.ToLower(k)] {
				return fmt.Errorf("audit: detail key %q is not allowed", k)
			}
			if err := checkDetail(vv); err != nil {
				return err
			}
		}
	case []any:
		for _, vv := range x {
			if err := checkDetail(vv); err != nil {
				return err
			}
		}
	}
	return nil
}

// canonical re-encodes JSON with sorted keys so the hash does not depend on storage formatting.
func canonical(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

// Hash is SHA-256(prev_hash || canonical(seq, time, actor, action, target, detail)), hex encoded.
func Hash(e store.AuditEntry) (string, error) {
	d, err := canonical(e.Detail)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(struct {
		Seq    int64           `json:"seq"`
		Time   string          `json:"time"`
		Actor  string          `json:"actor"`
		Action string          `json:"action"`
		Target string          `json:"target"`
		Detail json.RawMessage `json:"detail"`
	}{e.Seq, e.Time.UTC().Format(time.RFC3339Nano), e.Actor, e.Action, e.Target, d})
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(c)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Append adds an entry. The store serializes concurrent appends, so seq is gapless.
func (l *Log) Append(ctx context.Context, actor, action, target string, detail any) (store.AuditEntry, error) {
	if detail == nil {
		detail = map[string]any{}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return store.AuditEntry{}, err
	}
	canon, err := canonical(raw)
	if err != nil {
		return store.AuditEntry{}, err
	}
	var generic any
	_ = json.Unmarshal(canon, &generic)
	if err := checkDetail(generic); err != nil {
		return store.AuditEntry{}, err
	}
	return l.st.AppendAudit(ctx, func(last *store.AuditEntry) (store.AuditEntry, error) {
		e := store.AuditEntry{Seq: 1, Time: l.Now().UTC().Truncate(time.Microsecond), Actor: actor, Action: action, Target: target, Detail: canon}
		if last != nil {
			e.Seq, e.PrevHash = last.Seq+1, last.Hash
		}
		e.Hash, err = Hash(e)
		return e, err
	})
}

type Result struct {
	OK          bool  `json:"ok"`
	Entries     int   `json:"entries"`
	FirstBadSeq int64 `json:"first_bad_seq"` // 0 when ok
}

// Verify recomputes the whole chain.
func Verify(ctx context.Context, st store.Store) (Result, error) {
	res := Result{OK: true}
	var prev string
	var want int64 = 1
	var after int64
	for {
		page, err := st.ListAudit(ctx, after, 500)
		if err != nil {
			return res, err
		}
		if len(page) == 0 {
			return res, nil
		}
		for _, e := range page {
			h, herr := Hash(e)
			if e.Seq != want || e.PrevHash != prev || herr != nil || h != e.Hash {
				bad := e.Seq
				if e.Seq != want {
					bad = want // a gap: the first missing sequence number
				}
				return Result{OK: false, Entries: res.Entries, FirstBadSeq: bad}, nil
			}
			res.Entries++
			prev, want, after = e.Hash, want+1, e.Seq
		}
	}
}
