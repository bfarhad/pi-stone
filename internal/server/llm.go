package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

const (
	llmBodyLimit    = 4 << 20
	llmMaxLine      = 1 << 20 // longest SSE line or JSON reply scanned for usage
	llmRunHeader    = "X-Pistone-Run"
	llmPiUserHeader = "X-Pistone-Pi-User" // set by the agent's host relay: the Unix account of an interactive pi
	llmUpstreamWait = 120 * time.Second
	llmRequestMax   = 10 * time.Minute
	llmMaxInflight  = 4 // per host: the daily cap is charged after a request, so parallel calls could overshoot it
)

var (
	runIDRe  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	piUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// llmGateway forwards chat requests from enrolled hosts to the configured upstream with the server's
// key. The key lives only here and is never logged, stored or sent to a host.
type llmGateway struct {
	endpoint string
	key      string
	models   map[string]bool
	maxOut   int64
	daily    int64
	piDaily  int64 // per host and pi account
	client   *http.Client

	mu   sync.Mutex
	day  string
	used map[string]int64 // host id, or host id 0x00 "pi:<account>" -> tokens today (UTC)
	busy map[string]int   // host id -> requests in flight
}

func newLLMGateway(s *Server, c llmEffective) (*llmGateway, error) {
	if !c.Enabled() {
		return nil, nil
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	g := &llmGateway{
		endpoint: strings.TrimRight(u.String(), "/") + "/chat/completions",
		key:      c.Key,
		models:   map[string]bool{},
		maxOut:   int64(c.MaxOut),
		daily:    c.Daily,
		piDaily:  max(s.cfg.Spec.LLM.DailyTokensPerPiUser, 1),
		used:     map[string]int64{},
		busy:     map[string]int{},
		client: &http.Client{
			Transport:     &http.Transport{ResponseHeaderTimeout: llmUpstreamWait, Proxy: http.ProxyFromEnvironment},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // the key must not follow a redirect
		},
	}
	for _, m := range c.Models {
		g.models[m] = true
	}
	// shortcut: seeding scans every usage record once at start, move to a per-day index when the table is large.
	us, err := s.st.ListUsage(context.Background(), 0, 0)
	switch {
	case errors.Is(err, store.ErrUnsupported):
		s.log.Warn("llm gateway: store keeps no usage, daily caps start from zero after a restart and nothing is metered")
	case err != nil:
		return nil, err
	default:
		today := dayOf(s.now())
		g.day = today
		for _, u := range us {
			if dayOf(u.Time) == today {
				g.used[u.HostID] += u.InputTokens + u.OutputTokens
				if strings.HasPrefix(u.User, "pi:") {
					g.used[u.HostID+"\x00"+u.User] += u.InputTokens + u.OutputTokens
				}
			}
		}
	}
	return g, nil
}

func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

// overCap reports whether the host, or the pi account on it (user "pi:<account>", else ""), used up its tokens today.
func (g *llmGateway) overCap(host, user string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.roll(now)
	return g.used[host] >= g.daily || (user != "" && g.used[host+"\x00"+user] >= g.piDaily)
}

func (g *llmGateway) acquire(host string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy[host] >= llmMaxInflight {
		return false
	}
	g.busy[host]++
	return true
}

func (g *llmGateway) release(host string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy[host]--; g.busy[host] <= 0 {
		delete(g.busy, host)
	}
}

func (g *llmGateway) add(host, user string, tokens int64, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.roll(now)
	g.used[host] += tokens
	if user != "" {
		g.used[host+"\x00"+user] += tokens
	}
}

func (g *llmGateway) roll(now time.Time) {
	if d := dayOf(now); d != g.day {
		g.day, g.used = d, map[string]int64{}
	}
}

// prepare validates the body and returns the bytes to send upstream plus the model and stream flag.
// Requests are only checked for what the gateway enforces; the upstream rejects the rest.
func (g *llmGateway) prepare(raw []byte) (out []byte, model string, stream bool, err *apiError) {
	var body map[string]json.RawMessage
	if e := json.Unmarshal(raw, &body); e != nil || body == nil {
		return nil, "", false, errf(http.StatusBadRequest, "bad_request", "body must be a JSON object")
	}
	if e := json.Unmarshal(body["model"], &model); e != nil || !g.models[model] {
		return nil, "", false, invalid("model is not allowed")
	}
	if v, ok := body["stream"]; ok {
		if e := json.Unmarshal(v, &stream); e != nil {
			return nil, "", false, invalid("stream must be a boolean")
		}
	}
	capped := false
	for _, k := range []string{"max_tokens", "max_completion_tokens"} {
		v, ok := body[k]
		if !ok || string(v) == "null" {
			delete(body, k)
			continue
		}
		var n int64
		if e := json.Unmarshal(v, &n); e != nil || n < 1 {
			return nil, "", false, invalid(k + " must be a positive integer")
		}
		if n > g.maxOut {
			n = g.maxOut
		}
		body[k] = json.RawMessage(strconv.FormatInt(n, 10))
		capped = true
	}
	if !capped {
		body["max_tokens"] = json.RawMessage(strconv.FormatInt(g.maxOut, 10))
	}
	if stream {
		so := map[string]json.RawMessage{}
		if v, ok := body["stream_options"]; ok && string(v) != "null" {
			if e := json.Unmarshal(v, &so); e != nil {
				return nil, "", false, invalid("stream_options must be an object")
			}
		}
		so["include_usage"] = json.RawMessage("true")
		b, _ := json.Marshal(so)
		body["stream_options"] = b
	}
	out, e := json.Marshal(body)
	if e != nil {
		return nil, "", false, invalid("body cannot be encoded")
	}
	return out, model, stream, nil
}

// llmModels is GET /agent/v1/llm/models: the models a host relay offers to interactive pi.
func (s *Server) llmModels(w http.ResponseWriter, _ *http.Request, h store.Host) error {
	g := s.llm.Load()
	if g == nil {
		return notFound("endpoint")
	}
	if h.Pending {
		return errf(http.StatusForbidden, "forbidden", "host is waiting for approval")
	}
	ms := make([]string, 0, len(g.models))
	for m := range g.models {
		ms = append(ms, m)
	}
	sort.Strings(ms)
	writeJSON(w, http.StatusOK, map[string]any{"models": ms})
	return nil
}

// llmChat is POST /agent/v1/llm/chat/completions.
func (s *Server) llmChat(w http.ResponseWriter, r *http.Request, h store.Host) error {
	g := s.llm.Load()
	if g == nil {
		return notFound("endpoint")
	}
	if h.Pending { // an unapproved host must not spend the provider key
		return errf(http.StatusForbidden, "forbidden", "host is waiting for approval")
	}
	run := r.Header.Get(llmRunHeader)
	if run != "" && !runIDRe.MatchString(run) {
		return errf(http.StatusBadRequest, "bad_request", llmRunHeader+" must be 1 to 64 of A-Z a-z 0-9 . _ -")
	}
	user := ""
	if v, ok := r.Header[llmPiUserHeader]; ok {
		if len(v) != 1 || !piUserRe.MatchString(v[0]) {
			return errf(http.StatusBadRequest, "bad_request", llmPiUserHeader+" must be 1 to 32 of a-z 0-9 _ -, starting with a-z or _")
		}
		user = "pi:" + v[0]
	}
	r.Body = http.MaxBytesReader(w, r.Body, llmBodyLimit)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return bodyErr(err)
	}
	payload, model, stream, ae := g.prepare(raw)
	if ae != nil {
		return ae
	}
	if g.overCap(h.ID, user, s.now()) {
		return errf(http.StatusTooManyRequests, "daily_cap", "daily token cap for this host or pi account is used up")
	}

	if !g.acquire(h.ID) {
		return errf(http.StatusTooManyRequests, "too_many_requests", "too many LLM requests in flight for this host")
	}
	defer g.release(h.ID)

	rec := store.Usage{Time: s.now().UTC().Truncate(time.Microsecond), HostID: h.ID, RunID: run, User: user, Model: model}
	defer func() { s.recordUsage(rec) }()

	ctx, cancel := context.WithTimeout(r.Context(), llmRequestMax)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	setAuth(req.Header, g.key)
	req.Header.Set("Content-Type", "application/json")
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := g.client.Do(req)
	if err != nil {
		rec.Status = http.StatusBadGateway
		s.log.Warn("llm upstream failed", "host", h.ID, "err", err.Error())
		return errf(http.StatusBadGateway, "upstream_unavailable", "the LLM upstream did not answer")
	}
	defer resp.Body.Close()
	rec.Status = resp.StatusCode

	ct := resp.Header.Get("Content-Type")
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(resp.StatusCode)

	sn := &usageSniffer{sse: strings.HasPrefix(ct, "text/event-stream")}
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			sn.feed(buf[:n])
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			_ = rc.Flush()
		}
		if rerr != nil {
			if rerr != io.EOF {
				s.log.Warn("llm upstream stream ended early", "host", h.ID)
			}
			break
		}
	}
	rec.InputTokens, rec.OutputTokens = sn.tokens()
	if !sn.seen && resp.StatusCode/100 == 2 {
		// The upstream answered but no usage arrived (host hung up, stream cut): charge an estimate
		// so abandoning a request is not free. shortcut: 4 bytes per token, worst-case output.
		rec.InputTokens, rec.OutputTokens = int64(len(payload)/4), g.maxOut
	}
	g.add(h.ID, user, rec.InputTokens+rec.OutputTokens, s.now())
	return nil
}

// recordUsage stores the record even when the host went away mid-stream.
func (s *Server) recordUsage(u store.Usage) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.st.AddUsage(ctx, u); err != nil && !errors.Is(err, store.ErrUnsupported) {
		s.log.Error("llm usage not stored", "host", u.HostID, "err", err.Error())
	}
}

// usageSniffer finds the token counts in a JSON reply or in the last SSE chunk that has them. It
// reads copies of the bytes already sent on, so a parse failure never affects the host.
type usageSniffer struct {
	sse  bool
	body []byte // JSON reply, or the unfinished SSE line
	in   int64
	out  int64
	seen bool // a usage object was parsed
}

type usageDoc struct {
	Usage *struct {
		Prompt     int64 `json:"prompt_tokens"`
		Completion int64 `json:"completion_tokens"`
	} `json:"usage"`
}

func (u *usageSniffer) feed(p []byte) {
	if !u.sse {
		if len(u.body)+len(p) <= llmMaxLine {
			u.body = append(u.body, p...)
		}
		return
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if len(u.body)+len(p) <= llmMaxLine {
				u.body = append(u.body, p...)
			}
			return
		}
		if len(u.body)+i <= llmMaxLine {
			u.body = append(u.body, p[:i]...)
			u.line(u.body)
		}
		u.body, p = u.body[:0], p[i+1:]
	}
}

func (u *usageSniffer) line(l []byte) {
	l = bytes.TrimSpace(l)
	if !bytes.HasPrefix(l, []byte("data:")) || !bytes.Contains(l, []byte(`"usage"`)) {
		return
	}
	u.parse(bytes.TrimSpace(l[5:]))
}

func (u *usageSniffer) parse(b []byte) {
	var d usageDoc
	if json.Unmarshal(b, &d) == nil && d.Usage != nil {
		u.in, u.out, u.seen = max(d.Usage.Prompt, 0), max(d.Usage.Completion, 0), true
	}
}

func (u *usageSniffer) tokens() (in, out int64) {
	if u.sse {
		u.line(u.body) // last line without a trailing newline
	} else {
		u.parse(u.body)
	}
	return u.in, u.out
}

// ---- operator report

type usageTotal struct {
	Requests     int64 `json:"requests"`
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

func (s *Server) listUsage(w http.ResponseWriter, r *http.Request, _ actor) error {
	limit, after, e := page(r)
	if e != nil {
		return e
	}
	ctx := r.Context()
	items, err := s.st.ListUsage(ctx, after, limit+1)
	if errors.Is(err, store.ErrUnsupported) {
		return errf(http.StatusNotImplemented, "not_implemented", "usage is not kept by this database engine yet")
	}
	if err != nil {
		return err
	}
	resp := map[string]any{}
	if len(items) > limit {
		items = items[:limit]
		resp["next_cursor"] = strconv.FormatInt(items[limit-1].Seq, 10)
	}
	if items == nil {
		items = []store.Usage{}
	}
	resp["items"] = items
	// shortcut: totals scan every record per request, add a rollup bucket when usage grows large.
	all, err := s.st.ListUsage(ctx, 0, 0)
	if err != nil {
		return err
	}
	byHost, byModel, byPi := map[string]*usageTotal{}, map[string]*usageTotal{}, map[string]map[string]*usageTotal{}
	sum := func(m map[string]*usageTotal, k string, u store.Usage) {
		t := m[k]
		if t == nil {
			t = &usageTotal{}
			m[k] = t
		}
		t.Requests++
		t.InputTokens += u.InputTokens
		t.OutputTokens += u.OutputTokens
	}
	for _, u := range all {
		sum(byHost, u.HostID, u)
		sum(byModel, u.Model, u)
		if strings.HasPrefix(u.User, "pi:") {
			if byPi[u.HostID] == nil {
				byPi[u.HostID] = map[string]*usageTotal{}
			}
			sum(byPi[u.HostID], u.User, u)
		}
	}
	resp["totals"] = map[string]any{"by_host": byHost, "by_model": byModel, "by_pi_user": byPi}
	writeJSON(w, http.StatusOK, resp)
	return nil
}
