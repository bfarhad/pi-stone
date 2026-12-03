package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The models of the provider as a list: each can get a display name, be tested and be removed. A test is a tiny chat
// request (max 8 output tokens) sent with the provider key; it shows whether the model answers and how fast. The
// server repeats it every probe_minutes (default 10) for every model, so the latency on the page is recent. Probes are
// the server's own requests: they count against no host and no daily cap, but the provider bills the few tokens.
const (
	modelNameMax    = 64
	probeBody       = 64 << 10
	probeWait       = 30 * time.Second
	probeModelsMax  = 20 // models probed per round
	probeFirstDelay = 5 * time.Second
	probeMessageMax = 120
)

type probeResult struct {
	OK        bool      `json:"ok"`
	Status    int       `json:"status"`
	LatencyMS int64     `json:"latency_ms"`
	Tested    time.Time `json:"tested"`
	Message   string    `json:"message"`
}

type probeStore struct {
	mu sync.Mutex
	m  map[string]probeResult // model id -> last result
}

func (p *probeStore) get(id string) (probeResult, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.m[id]
	return r, ok
}

func (p *probeStore) set(id string, r probeResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]probeResult{}
	}
	p.m[id] = r
}

// keep forgets results of models that are not in the list any more.
func (p *probeStore) keep(ids []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for id := range p.m {
		if !want[id] {
			delete(p.m, id)
		}
	}
}

type modelView struct {
	ID    string       `json:"id"`
	Name  string       `json:"name"`
	Probe *probeResult `json:"probe,omitempty"`
}

func (s *Server) modelViews(e llmEffective) []modelView {
	out := make([]modelView, 0, len(e.Models))
	for _, m := range e.Models {
		v := modelView{ID: m, Name: e.Aliases[m]}
		if r, ok := s.probes.get(m); ok {
			v.Probe = &r
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) probeEvery() int { return s.cfg.Spec.LLM.ProbeMinutes }

func validModelName(n string) bool {
	return utf8.ValidString(n) && len(n) <= modelNameMax && !strings.ContainsFunc(n, func(r rune) bool { return r < 32 || r == 127 })
}

// editProvider runs fn on a copy of the settings (never on spec.llm) and commits the result.
func (s *Server) editProvider(r *http.Request, a actor, action string, detail map[string]any, fn func(*providerState) error) error {
	s.provMu.Lock()
	defer s.provMu.Unlock()
	old := s.prov.Load()
	if old == nil {
		return conflict("models can be changed when the provider is set in the dashboard, not in the server config")
	}
	cp := *old
	cp.Models = append([]string(nil), old.Models...)
	cp.Aliases = map[string]string{}
	for k, v := range old.Aliases {
		cp.Aliases[k] = v
	}
	if err := fn(&cp); err != nil {
		return err
	}
	if len(cp.Aliases) == 0 {
		cp.Aliases = nil
	}
	cp.Updated, cp.UpdatedBy = s.now().UTC().Truncate(time.Second), a.String()
	if err := s.commitProvider(r.Context(), a, &cp, action, detail); err != nil {
		return err
	}
	s.probes.keep(cp.Models)
	return nil
}

func hasModel(p *providerState, id string) bool {
	for _, m := range p.Models {
		if m == id {
			return true
		}
	}
	return false
}

// addModel is POST /v1/llm/provider/models {id, name}.
func (s *Server) addModel(w http.ResponseWriter, r *http.Request, a actor) error {
	var b struct{ ID, Name string }
	var raw struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &raw); e != nil {
		return e
	}
	b.ID, b.Name = raw.ID, raw.Name
	if !providerModelRe.MatchString(b.ID) {
		return invalid("id: 1 to 100 of A-Z a-z 0-9 . _ : / @ + -")
	}
	if !validModelName(b.Name) {
		return invalid(fmt.Sprintf("name: valid text of at most %d bytes", modelNameMax))
	}
	if err := s.editProvider(r, a, "llm_provider.model_add", map[string]any{"model": b.ID, "name": b.Name}, func(p *providerState) error {
		switch {
		case hasModel(p, b.ID):
			return conflict("the model is already in the list")
		case len(p.Models) >= providerModelsMax:
			return conflict(fmt.Sprintf("a provider holds at most %d models", providerModelsMax))
		}
		p.Models = append(p.Models, b.ID)
		if b.Name != "" {
			p.Aliases[b.ID] = b.Name
		}
		return nil
	}); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, s.providerView())
	return nil
}

// renameModel is PATCH /v1/llm/provider/models {id, name}. An empty name removes the display name.
func (s *Server) renameModel(w http.ResponseWriter, r *http.Request, a actor) error {
	var b struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &b); e != nil {
		return e
	}
	if !validModelName(b.Name) {
		return invalid(fmt.Sprintf("name: valid text of at most %d bytes", modelNameMax))
	}
	if err := s.editProvider(r, a, "llm_provider.model_rename", map[string]any{"model": b.ID, "name": b.Name}, func(p *providerState) error {
		if !hasModel(p, b.ID) {
			return notFound("model")
		}
		if b.Name == "" {
			delete(p.Aliases, b.ID)
		} else {
			p.Aliases[b.ID] = b.Name
		}
		return nil
	}); err != nil {
		return err
	}
	writeJSON(w, 200, s.providerView())
	return nil
}

// removeModel is DELETE /v1/llm/provider/models?id=...
func (s *Server) removeModel(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.URL.Query().Get("id")
	if err := s.editProvider(r, a, "llm_provider.model_remove", map[string]any{"model": id}, func(p *providerState) error {
		if !hasModel(p, id) {
			return notFound("model")
		}
		if len(p.Models) == 1 {
			return conflict("a provider needs at least one model: remove the provider instead")
		}
		out := p.Models[:0]
		for _, m := range p.Models {
			if m != id {
				out = append(out, m)
			}
		}
		p.Models = out
		delete(p.Aliases, id)
		return nil
	}); err != nil {
		return err
	}
	writeJSON(w, 200, s.providerView())
	return nil
}

// testModel is POST /v1/llm/provider/models/test {id}: one probe now.
func (s *Server) testModel(w http.ResponseWriter, r *http.Request, _ actor) error {
	var b struct {
		ID string `json:"id"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &b); e != nil {
		return e
	}
	e := s.llmEff()
	if !e.Enabled() {
		return conflict("no provider is configured")
	}
	known := false
	for _, m := range e.Models {
		known = known || m == b.ID
	}
	if !known {
		return notFound("model")
	}
	res := s.probeModel(r.Context(), e, b.ID)
	s.probes.set(b.ID, res)
	writeJSON(w, 200, res)
	return nil
}

// probeModel sends one tiny chat request and times it. The result carries a status and a short generic message, never
// the upstream body, which could echo request data.
func (s *Server) probeModel(ctx context.Context, e llmEffective, model string) probeResult {
	body, _ := json.Marshal(map[string]any{"model": model, "messages": []map[string]string{{"role": "user", "content": "Reply with the word ok."}}, "max_tokens": 8, "stream": false})
	ctx, cancel := context.WithTimeout(ctx, probeWait)
	defer cancel()
	res := probeResult{Tested: s.now().UTC().Truncate(time.Second)}
	rq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(e.BaseURL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		res.Message = "bad provider URL"
		return res
	}
	rq.Header.Set("Content-Type", "application/json")
	setAuth(rq.Header, e.Key)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	start := time.Now()
	resp, err := c.Do(rq)
	if err != nil {
		res.Message = "the provider could not be reached"
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, probeBody))
	res.LatencyMS = time.Since(start).Milliseconds()
	res.Status = resp.StatusCode
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		res.OK, res.Message = true, "answered"
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		res.Message = "the provider rejected the key"
	case resp.StatusCode == 404:
		res.Message = "the provider does not know this model"
	case resp.StatusCode == 429:
		res.Message = "the provider is rate limiting"
	default:
		res.Message = fmt.Sprintf("the provider answered %d", resp.StatusCode)
	}
	return res
}

// prober tests every model of the provider in use, first soon after start, then every probe_minutes. A negative
// interval switches it off.
func (s *Server) prober(ctx context.Context) {
	if s.probeEvery() < 0 {
		return
	}
	wait := probeFirstDelay
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.closing:
			return
		case <-time.After(wait):
		}
		wait = time.Duration(s.probeEvery()) * time.Minute
		e := s.llmEff()
		if !e.Enabled() {
			continue
		}
		for i, m := range e.Models {
			if i >= probeModelsMax || ctx.Err() != nil {
				break
			}
			s.probes.set(m, s.probeModel(ctx, e, m))
		}
	}
}
