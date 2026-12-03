package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	stdos "os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// LLM provider settings made in the dashboard, with pi-stonectl or over the API. They win over spec.llm and apply at
// once. The key is written to a file of mode 0600 in the data directory, like the signing key.
// shortcut: a file in the data directory, not a secret manager; move the key to OpenBao or a cloud secret manager with the
// zone work, the API stays the same.
const (
	openRouterURL     = "https://openrouter.ai/api/v1"
	ollamaURL         = "http://localhost:11434/v1"
	providerFile      = "llm-provider.json"
	providerKeyFile   = "llm-provider.key"
	providerModelsMax = 50
	providerKeyMin    = 8
	providerKeyMax    = 512
	providerTestWait  = 10 * time.Second
)

var providerModelRe = regexp.MustCompile(`^[A-Za-z0-9._:/@+-]{1,100}$`)

type providerRecord struct {
	Preset             string            `json:"preset"`
	BaseURL            string            `json:"base_url"`
	Models             []string          `json:"models"`
	MaxOutputTokens    int               `json:"max_output_tokens"`
	DailyTokensPerHost int64             `json:"daily_tokens_per_host"`
	KeyLast4           string            `json:"key_last4"`
	Aliases            map[string]string `json:"aliases,omitempty"` // model id -> display name
	Updated            time.Time         `json:"updated"`
	UpdatedBy          string            `json:"updated_by"`
}

type providerState struct {
	providerRecord
	key string
}

// llmEffective is what the gateway and the AI run options use: the dashboard settings, else spec.llm.
type llmEffective struct {
	Source   string // settings, config or none
	BaseURL  string
	Preset   string
	Key      string
	Models   []string
	MaxOut   int
	Daily    int64
	KeyLast4 string
	Aliases  map[string]string
}

// Enabled: a key is set, or the provider is Ollama, which takes none.
func (e llmEffective) Enabled() bool { return e.Key != "" || e.Preset == "ollama" }

// setAuth sends the key, when there is one: Ollama gets no Authorization header.
func setAuth(h http.Header, key string) {
	if key != "" {
		h.Set("Authorization", "Bearer "+key)
	}
}

func (s *Server) llmEff() llmEffective {
	if p := s.prov.Load(); p != nil {
		return llmEffective{"settings", p.BaseURL, p.Preset, p.key, p.Models, p.MaxOutputTokens, p.DailyTokensPerHost, p.KeyLast4, p.Aliases}
	}
	c := s.cfg.Spec.LLM
	if !c.Enabled() {
		return llmEffective{Source: "none", BaseURL: c.BaseURL, MaxOut: c.MaxOutputTokens, Daily: c.DailyTokensPerHost}
	}
	return llmEffective{"config", c.BaseURL, "custom", c.Key(), c.Models, c.MaxOutputTokens, c.DailyTokensPerHost, last4(c.Key()), nil}
}

func last4(k string) string {
	if len(k) <= 4 {
		return ""
	}
	return k[len(k)-4:]
}

// loadProvider reads the saved settings. No file is no provider; a damaged file is an error, so a restart cannot
// silently drop to another key.
func loadProvider(dir string) (*providerState, error) {
	b, err := stdos.ReadFile(filepath.Join(dir, providerFile))
	if errors.Is(err, stdos.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec providerRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("%s: %w", providerFile, err)
	}
	k, err := stdos.ReadFile(filepath.Join(dir, providerKeyFile))
	if err != nil {
		return nil, fmt.Errorf("%s exists but its key cannot be read: %w", providerFile, err)
	}
	key := strings.TrimSpace(string(k))
	if key == "" && rec.Preset == "ollama" {
		return &providerState{rec, ""}, nil
	}
	if err := checkKey(key); err != nil {
		return nil, fmt.Errorf("%s: %w", providerKeyFile, err)
	}
	return &providerState{rec, key}, nil
}

func writeAtomic(path string, data []byte) error {
	tmp, err := stdos.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer stdos.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return stdos.Rename(tmp.Name(), path)
}

func checkKey(k string) error {
	if len(k) < providerKeyMin || len(k) > providerKeyMax {
		return fmt.Errorf("api_key must be %d to %d characters", providerKeyMin, providerKeyMax)
	}
	for _, r := range k {
		if r <= ' ' || r > '~' {
			return errors.New("api_key must be printable ASCII without spaces")
		}
	}
	return nil
}

func isLoopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// checkBaseURL: https for the internet; plain http only to this machine (a local model server), so the key never
// crosses a network in clear text. Without a key (Ollama) http may also go to a private address on the local network,
// given as an IP address: there is no key to leak.
func checkBaseURL(raw string, keyless bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("base_url must be an http(s) URL without credentials, query or fragment")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
	case u.Scheme == "http" && keyless && isPrivateIP(u.Hostname()):
	case keyless:
		return nil, errors.New("base_url must be https, or http to localhost or a private IP address (10.x, 172.16-31.x, 192.168.x, fd00::/8)")
	default:
		return nil, errors.New("base_url must be https (http only for localhost or a loopback address)")
	}
	return u, nil
}

func isPrivateIP(h string) bool {
	ip := net.ParseIP(h)
	return ip != nil && ip.IsPrivate()
}

type providerView struct {
	Configured         bool        `json:"configured"`
	Source             string      `json:"source"`
	Preset             string      `json:"preset,omitempty"`
	BaseURL            string      `json:"base_url"`
	Models             []string    `json:"models"`
	MaxOutputTokens    int         `json:"max_output_tokens"`
	DailyTokensPerHost int64       `json:"daily_tokens_per_host"`
	KeyLast4           string      `json:"key_last4,omitempty"`
	Updated            time.Time   `json:"updated"`
	UpdatedBy          string      `json:"updated_by,omitempty"`
	Editable           bool        `json:"editable"` // models can be added, renamed and removed (settings made here, not spec.llm)
	ProbeMinutes       int         `json:"probe_minutes"`
	ModelItems         []modelView `json:"model_items"`
}

func (s *Server) providerView() providerView {
	e := s.llmEff()
	v := providerView{Configured: e.Enabled(), Source: e.Source, Preset: e.Preset, BaseURL: e.BaseURL, Models: e.Models,
		MaxOutputTokens: e.MaxOut, DailyTokensPerHost: e.Daily, KeyLast4: e.KeyLast4}
	if v.Models == nil {
		v.Models = []string{}
	}
	v.Editable, v.ProbeMinutes, v.ModelItems = e.Source == "settings", s.probeEvery(), s.modelViews(e)
	if p := s.prov.Load(); p != nil {
		v.Updated, v.UpdatedBy = p.Updated, p.UpdatedBy
	}
	return v
}

func (s *Server) getProvider(w http.ResponseWriter, _ *http.Request, _ actor) error {
	writeJSON(w, 200, s.providerView())
	return nil
}

func (s *Server) putProvider(w http.ResponseWriter, r *http.Request, a actor) error {
	var b struct {
		Preset             string   `json:"preset"`
		BaseURL            string   `json:"base_url"`
		APIKey             string   `json:"api_key"`
		Models             []string `json:"models"`
		MaxOutputTokens    int      `json:"max_output_tokens"`
		DailyTokensPerHost int64    `json:"daily_tokens_per_host"`
	}
	if e := decodeJSON(w, r, 16<<10, true, &b); e != nil {
		return e
	}
	s.provMu.Lock()
	defer s.provMu.Unlock()
	old := s.prov.Load()

	rec := providerRecord{Preset: b.Preset, BaseURL: strings.TrimRight(b.BaseURL, "/"), Models: b.Models,
		MaxOutputTokens: b.MaxOutputTokens, DailyTokensPerHost: b.DailyTokensPerHost}
	switch rec.Preset {
	case "openrouter":
		if rec.BaseURL == "" {
			rec.BaseURL = openRouterURL
		}
	case "custom":
		if rec.BaseURL == "" {
			return invalid("base_url is required for a custom provider")
		}
	case "ollama":
		if rec.BaseURL == "" {
			rec.BaseURL = ollamaURL
		}
		if u, err := url.Parse(rec.BaseURL); err == nil && (u.Path == "" || u.Path == "/") {
			rec.BaseURL = strings.TrimRight(rec.BaseURL, "/") + "/v1" // Ollama's OpenAI-compatible API
		}
	default:
		return invalid(`preset must be "openrouter", "custom" or "ollama"`)
	}
	if len(rec.Models) < 1 || len(rec.Models) > providerModelsMax {
		return invalid(fmt.Sprintf("models: give 1 to %d model names", providerModelsMax))
	}
	seen := map[string]bool{}
	for _, m := range rec.Models {
		if !providerModelRe.MatchString(m) || seen[m] {
			return invalid("models: each name must be unique, 1 to 100 of A-Z a-z 0-9 . _ : / @ + -")
		}
		seen[m] = true
	}
	if rec.MaxOutputTokens == 0 {
		rec.MaxOutputTokens = 4096
	}
	if rec.DailyTokensPerHost == 0 {
		rec.DailyTokensPerHost = 200000
	}
	if rec.MaxOutputTokens < 1 || rec.MaxOutputTokens > 1<<20 || rec.DailyTokensPerHost < 1 {
		return invalid("max_output_tokens must be 1 to 1048576 and daily_tokens_per_host at least 1")
	}
	key := b.APIKey
	switch {
	case key != "":
		if err := checkKey(key); err != nil {
			return invalid(err.Error())
		}
	case rec.Preset == "ollama" && (old == nil || old.Preset != "ollama" || old.key == ""):
		// Ollama takes no key, and the key of another provider never goes to it
	case old != nil:
		// the stored key may only go to the server it was entered for, or a PUT could send it to any host
		if hostOf(old.BaseURL) != hostOf(rec.BaseURL) || strings.HasPrefix(old.BaseURL, "https:") != strings.HasPrefix(rec.BaseURL, "https:") {
			return invalid("a new api_key is required when the provider server changes")
		}
		key = old.key // no new key: keep the stored one
	default:
		return invalid("api_key is required the first time")
	}
	if key == "" && rec.Preset != "ollama" {
		return invalid("api_key is required for this provider")
	}
	if _, err := checkBaseURL(rec.BaseURL, key == ""); err != nil {
		return invalid(err.Error())
	}
	rec.KeyLast4, rec.Updated, rec.UpdatedBy = last4(key), s.now().UTC().Truncate(time.Second), a.String()

	if old != nil { // names given to models that stay in the list are kept
		for _, m := range rec.Models {
			if n, ok := old.Aliases[m]; ok {
				if rec.Aliases == nil {
					rec.Aliases = map[string]string{}
				}
				rec.Aliases[m] = n
			}
		}
	}
	if err := s.commitProvider(r.Context(), a, &providerState{rec, key}, "llm_provider.set", map[string]any{
		"preset": rec.Preset, "host": hostOf(rec.BaseURL), "models": rec.Models, "key_last4": rec.KeyLast4, "key_changed": b.APIKey != ""}); err != nil {
		return err
	}
	writeJSON(w, 200, s.providerView())
	return nil
}

// commitProvider makes next the provider: builds the gateway first (so a bad setting changes nothing), writes the key and
// the settings, swaps both in and audits. The caller holds provMu.
func (s *Server) commitProvider(ctx context.Context, a actor, next *providerState, action string, detail map[string]any) error {
	g, err := newLLMGateway(s, effectiveOf(next))
	if err != nil {
		return invalid("provider: " + err.Error())
	}
	raw, _ := json.MarshalIndent(next.providerRecord, "", "  ")
	dir := s.cfg.Spec.DataDir
	if err := writeAtomic(filepath.Join(dir, providerKeyFile), []byte(next.key+"\n")); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, providerFile), raw); err != nil {
		return err
	}
	s.prov.Store(next)
	s.llm.Store(g)
	return s.record(ctx, a, action, "llm_provider", detail)
}

func effectiveOf(p *providerState) llmEffective {
	return llmEffective{"settings", p.BaseURL, p.Preset, p.key, p.Models, p.MaxOutputTokens, p.DailyTokensPerHost, p.KeyLast4, p.Aliases}
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return ""
}

func (s *Server) deleteProvider(w http.ResponseWriter, r *http.Request, a actor) error {
	s.provMu.Lock()
	defer s.provMu.Unlock()
	if s.prov.Load() == nil {
		return notFound("provider settings")
	}
	g, err := newLLMGateway(s, s.configEff())
	if err != nil {
		return err
	}
	dir := s.cfg.Spec.DataDir
	for _, f := range []string{providerFile, providerKeyFile} {
		if err := stdos.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, stdos.ErrNotExist) {
			return err
		}
	}
	s.prov.Store(nil)
	s.llm.Store(g)
	if err := s.record(r.Context(), a, "llm_provider.remove", "llm_provider", map[string]any{"falls_back_to": s.llmEff().Source}); err != nil {
		return err
	}
	writeJSON(w, 200, s.providerView())
	return nil
}

// configEff is spec.llm alone.
func (s *Server) configEff() llmEffective {
	c := s.cfg.Spec.LLM
	if !c.Enabled() {
		return llmEffective{Source: "none", BaseURL: c.BaseURL, MaxOut: c.MaxOutputTokens, Daily: c.DailyTokensPerHost}
	}
	return llmEffective{"config", c.BaseURL, "custom", c.Key(), c.Models, c.MaxOutputTokens, c.DailyTokensPerHost, last4(c.Key()), nil}
}

// testProvider asks the upstream whether it accepts the saved key. OpenRouter has a key endpoint; other servers are
// asked for their model list. The reply says yes or no and the HTTP status, never the key or the upstream body.
func (s *Server) testProvider(w http.ResponseWriter, r *http.Request, _ actor) error {
	e := s.llmEff()
	if !e.Enabled() {
		return conflict("no provider is configured")
	}
	if e.Preset == "ollama" {
		return s.testOllama(w, r, e)
	}
	path := "/models"
	if e.Preset == "openrouter" {
		path = "/auth/key"
	}
	ctx, cancel := context.WithTimeout(r.Context(), providerTestWait)
	defer cancel()
	rq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(e.BaseURL, "/")+path, nil)
	if err != nil {
		return err
	}
	setAuth(rq.Header, e.Key)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(rq)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "message": "the provider could not be reached"})
		return nil
	}
	res.Body.Close()
	msg := "the provider accepted the key"
	switch {
	case res.StatusCode == 401 || res.StatusCode == 403:
		msg = "the provider rejected the key"
	case res.StatusCode >= 300:
		msg = fmt.Sprintf("the provider answered %d", res.StatusCode)
	}
	writeJSON(w, 200, map[string]any{"ok": res.StatusCode < 300, "status": res.StatusCode, "message": msg})
	return nil
}

// testOllama asks Ollama for its models (GET /models) and says which of the configured ones it has not pulled.
func (s *Server) testOllama(w http.ResponseWriter, r *http.Request, e llmEffective) error {
	ctx, cancel := context.WithTimeout(r.Context(), providerTestWait)
	defer cancel()
	rq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(e.BaseURL, "/")+"/models", nil)
	if err != nil {
		return err
	}
	setAuth(rq.Header, e.Key)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(rq)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "message": "Ollama could not be reached"})
		return nil
	}
	defer res.Body.Close()
	var list struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&list) != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "status": res.StatusCode, "message": fmt.Sprintf("Ollama answered %d without a model list", res.StatusCode)})
		return nil
	}
	have := map[string]bool{}
	for _, m := range list.Data {
		have[m.ID] = true
	}
	var missing []string
	for _, m := range e.Models {
		if !have[m] {
			missing = append(missing, m)
		}
	}
	msg := fmt.Sprintf("Ollama answered with %d models; all configured models are there", len(list.Data))
	if len(missing) > 0 {
		msg = fmt.Sprintf("Ollama answered with %d models but has not pulled: %s (ollama pull NAME)", len(list.Data), strings.Join(missing, ", "))
	}
	writeJSON(w, 200, map[string]any{"ok": len(missing) == 0, "status": 200, "message": msg})
	return nil
}
