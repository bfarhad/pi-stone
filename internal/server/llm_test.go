package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/config"
)

const llmKey = "sk-test-SECRET-9f3a"

// fakeUpstream records what the gateway sends and answers with fn.
type fakeUpstream struct {
	*httptest.Server
	mu    sync.Mutex
	calls int
	auth  string
	body  map[string]any
}

func newUpstream(t *testing.T, fn func(w http.ResponseWriter, r *http.Request)) *fakeUpstream {
	t.Helper()
	u := &fakeUpstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.calls++
		u.auth = r.Header.Get("Authorization")
		u.body = nil
		_ = json.Unmarshal(b, &u.body)
		u.mu.Unlock()
		fn(w, r)
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *fakeUpstream) Calls() int { u.mu.Lock(); defer u.mu.Unlock(); return u.calls }

func jsonReply(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Upstream-Secret", "must-not-pass")
	_, _ = w.Write([]byte(`{"id":"x","choices":[{"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":11,"completion_tokens":7}}`))
}

func llmEnv(t *testing.T, up *fakeUpstream, mods ...envOpt) *env {
	t.Helper()
	kf := filepath.Join(t.TempDir(), "llm.key")
	if err := os.WriteFile(kf, []byte(llmKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mods = append([]envOpt{
		withEnv("PISTONE_LLM_API_KEY_FILE", kf),
		withEnv("PISTONE_LLM_BASE_URL", up.URL+"/v1"),
		withEnv("PISTONE_LLM_MODELS", "good/model,other/model"),
		withEnv("PISTONE_LLM_MAX_OUTPUT_TOKENS", "100"),
	}, mods...)
	return newEnv(t, mods...)
}

func (a *agent) chat(run string, body any) resp {
	a.e.t.Helper()
	b, _ := json.Marshal(body)
	rq, _ := http.NewRequest("POST", a.e.ag.URL+"/agent/v1/llm/chat/completions", bytes.NewReader(b))
	rq.Header.Set("Content-Type", "application/json")
	if run != "" {
		rq.Header.Set(llmRunHeader, run)
	}
	res, err := a.client.Do(rq)
	if err != nil {
		a.e.t.Fatal(err)
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, rb, res.Header}
}

func msgs() []map[string]string { return []map[string]string{{"role": "user", "content": "hello"}} }

// llm-gateway: off unless configured
func TestLLMDisabled(t *testing.T) {
	e := newEnv(t)
	a := e.enrollAgent("h1", nil)
	e.mustStatus(a.chat("", map[string]any{"model": "x", "messages": msgs()}), 404)
}

// llm-gateway: only enrolled hosts
func TestLLMNeedsHostIdentity(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	r, err := e.newClient(nil).Post(e.ag.URL+"/agent/v1/llm/chat/completions", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 401 || up.Calls() != 0 {
		t.Fatalf("status %d calls %d", r.StatusCode, up.Calls())
	}
}

// llm-gateway: forwarding without leaking, output cap, usage recorded, operator report
func TestLLMChatForwardsCapsAndMeters(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("h1", nil)

	r := e.mustStatus(a.chat("run-1", map[string]any{"model": "good/model", "messages": msgs(), "max_tokens": 99999}), 200)
	if up.auth != "Bearer "+llmKey {
		t.Fatalf("upstream auth %q", up.auth)
	}
	if up.body["max_tokens"].(float64) != 100 {
		t.Fatalf("cap not applied: %v", up.body["max_tokens"])
	}
	if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Upstream-Secret") != "" {
		t.Fatalf("headers: %v", r.Header)
	}
	if strings.Contains(string(r.Body), llmKey) || strings.Contains(e.logs.String(), llmKey) {
		t.Fatal("key leaked")
	}

	// absent cap is set; max_completion_tokens is capped too
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 200)
	if up.body["max_tokens"].(float64) != 100 {
		t.Fatalf("default cap: %v", up.body)
	}
	e.mustStatus(a.chat("", map[string]any{"model": "other/model", "messages": msgs(), "max_completion_tokens": 50}), 200)
	if up.body["max_completion_tokens"].(float64) != 50 || up.body["max_tokens"] != nil {
		t.Fatalf("completion cap: %v", up.body)
	}

	u := e.mustStatus(e.do("GET", "/v1/usage", nil), 200).JSON(t)
	items := u["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("items %v", items)
	}
	first := items[0].(map[string]any)
	if first["host_id"] != a.HostID || first["run_id"] != "run-1" || first["model"] != "good/model" ||
		first["input_tokens"].(float64) != 11 || first["output_tokens"].(float64) != 7 || first["status"].(float64) != 200 {
		t.Fatalf("record %v", first)
	}
	byHost := u["totals"].(map[string]any)["by_host"].(map[string]any)[a.HostID].(map[string]any)
	if byHost["requests"].(float64) != 3 || byHost["input_tokens"].(float64) != 33 {
		t.Fatalf("totals %v", byHost)
	}
	if strings.Contains(string(e.do("GET", "/v1/usage", nil).Body), llmKey) {
		t.Fatal("key in usage report")
	}
	if e.req("GET", "/v1/usage", "", "", nil).Status != 401 {
		t.Fatal("usage needs a token")
	}
}

// llm-gateway: stream with flushing, include_usage forced, usage from the last chunk
func TestLLMStream(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		for _, c := range []string{
			": PROCESSING\n\n",
			`data: {"choices":[{"delta":{"content":"he"}}]}` + "\n\n",
			`data: {"choices":[{"delta":{"content":"llo"}}]}` + "\n\n",
			`data: {"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":3}}` + "\n\n",
			"data: [DONE]\n\n",
		} {
			_, _ = w.Write([]byte(c))
			fl.Flush()
		}
	})
	e := llmEnv(t, up)
	a := e.enrollAgent("h1", nil)
	r := e.mustStatus(a.chat("s1", map[string]any{"model": "good/model", "messages": msgs(), "stream": true, "stream_options": map[string]any{"include_usage": false, "x": 1}}), 200)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") || !strings.Contains(string(r.Body), "[DONE]") || !strings.Contains(string(r.Body), `"llo"`) {
		t.Fatalf("stream lost: %s", r.Body)
	}
	so := up.body["stream_options"].(map[string]any)
	if so["include_usage"] != true || so["x"].(float64) != 1 {
		t.Fatalf("stream_options %v", so)
	}
	it := e.mustStatus(e.do("GET", "/v1/usage", nil), 200).JSON(t)["items"].([]any)[0].(map[string]any)
	if it["input_tokens"].(float64) != 5 || it["output_tokens"].(float64) != 3 {
		t.Fatalf("usage %v", it)
	}
}

// llm-gateway: model allowlist and request validation
func TestLLMRejectsBadRequests(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("h1", nil)
	for name, body := range map[string]any{
		"model not allowed": map[string]any{"model": "evil/model", "messages": msgs()},
		"no model":          map[string]any{"messages": msgs()},
		"model not string":  map[string]any{"model": 5},
		"bad max_tokens":    map[string]any{"model": "good/model", "max_tokens": "lots"},
		"zero max_tokens":   map[string]any{"model": "good/model", "max_tokens": 0},
		"bad stream":        map[string]any{"model": "good/model", "stream": "yes"},
	} {
		if r := a.chat("", body); r.Status != 422 {
			t.Errorf("%s: status %d %s", name, r.Status, r.Body)
		}
	}
	if r := a.chat("", []string{"x"}); r.Status != 400 {
		t.Errorf("array body: %d", r.Status)
	}
	if r := a.chat("bad run!", map[string]any{"model": "good/model"}); r.Status != 400 {
		t.Errorf("bad run id: %d", r.Status)
	}
	if r := a.chat(strings.Repeat("a", 65), map[string]any{"model": "good/model"}); r.Status != 400 {
		t.Errorf("long run id: %d", r.Status)
	}
	big := map[string]any{"model": "good/model", "messages": strings.Repeat("x", 5<<20)}
	if r := a.chat("", big); r.Status != 413 {
		t.Errorf("big body: %d", r.Status)
	}
	if up.Calls() != 0 {
		t.Fatalf("upstream was called %d times", up.Calls())
	}
}

// llm-gateway: revoked host
func TestLLMRevokedHost(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	a := e.enrollAgent("h1", nil)
	e.mustStatus(e.do("POST", "/v1/hosts/"+a.HostID+"/revoke", nil), 200)
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 403)
	if up.Calls() != 0 {
		t.Fatal("upstream was called")
	}
}

// llm-gateway: a host that waits for approval cannot spend the provider key, or list the models
func TestLLMPendingHost(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up)
	tok := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"approval": "manual"}), 201).JSON(t)["token"].(string)
	pend := e.enrollAgentTok(tok, linuxFacts("pend"))
	e.mustStatus(pend.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 403)
	res, err := pend.client.Get(e.ag.URL + "/agent/v1/llm/models")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("models for a pending host: %d", res.StatusCode)
	}
	if up.Calls() != 0 {
		t.Fatal("upstream was called")
	}
	e.mustStatus(e.do("POST", "/v1/hosts/"+pend.HostID+"/approve", nil), 200)
	e.mustStatus(pend.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 200)
}

// llm-gateway: failed upstream calls are recorded with 0 tokens and the status
func TestLLMUpstreamError(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"error":"boom"}`))
	})
	e := llmEnv(t, up)
	a := e.enrollAgent("h1", nil)
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 500)
	up.Close() // transport failure
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 502)
	items := e.mustStatus(e.do("GET", "/v1/usage", nil), 200).JSON(t)["items"].([]any)
	if len(items) != 2 || items[0].(map[string]any)["status"].(float64) != 500 || items[1].(map[string]any)["status"].(float64) != 502 ||
		items[0].(map[string]any)["input_tokens"].(float64) != 0 {
		t.Fatalf("items %v", items)
	}
}

// llm-gateway: daily cap per host, rebuilt from the store after a restart
func TestLLMDailyCap(t *testing.T) {
	up := newUpstream(t, jsonReply) // 18 tokens per call
	e := llmEnv(t, up, withConfig(func(c *config.ServerConfig) { c.Spec.LLM.DailyTokensPerHost = 30 }))
	a, b := e.enrollAgent("h1", nil), e.enrollAgent("h2", nil)
	body := map[string]any{"model": "good/model", "messages": msgs()}
	e.mustStatus(a.chat("", body), 200)
	e.mustStatus(a.chat("", body), 200) // 18 < 30 before this call, 36 after
	calls := up.Calls()
	e.mustStatus(a.chat("", body), 429)
	if up.Calls() != calls {
		t.Fatal("upstream called over the cap")
	}
	e.mustStatus(b.chat("", body), 200) // another host is unaffected

	e.restart() // same store and data dir, new server: the counter is rebuilt from stored usage
	a.rebuild()
	b.rebuild()
	e.mustStatus(a.chat("", body), 429)
	e.mustStatus(b.chat("", body), 200)
}

// llm-gateway: the daily counter starts again on the next UTC day
func TestLLMDailyCapRollsOver(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := llmEnv(t, up, withConfig(func(c *config.ServerConfig) { c.Spec.LLM.DailyTokensPerHost = 10 }))
	a := e.enrollAgent("h1", nil)
	body := map[string]any{"model": "good/model", "messages": msgs()}
	e.mustStatus(a.chat("", body), 200)
	e.mustStatus(a.chat("", body), 429)
	e.clk.Advance(25 * time.Hour)
	e.mustStatus(a.chat("", body), 200)
}

// usage parsing across arbitrary chunk boundaries and for bad input
func TestUsageSniffer(t *testing.T) {
	stream := ": c\n\ndata: {\"choices\":[]}\n\ndata: {\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":9}}\n\ndata: [DONE]\n"
	for step := 1; step <= len(stream); step++ {
		sn := &usageSniffer{sse: true}
		for i := 0; i < len(stream); i += step {
			sn.feed([]byte(stream[i:min(i+step, len(stream))]))
		}
		if in, out := sn.tokens(); in != 4 || out != 9 {
			t.Fatalf("step %d: %d %d", step, in, out)
		}
	}
	sn := &usageSniffer{sse: true}
	sn.feed([]byte(`data: {"usage":{"prompt_tokens":1,"completion_tokens":2}}`)) // no trailing newline
	if in, out := sn.tokens(); in != 1 || out != 2 {
		t.Fatalf("no newline: %d %d", in, out)
	}
	for _, bad := range []string{"", "not json", `{"usage":null}`, `{"usage":{"prompt_tokens":-5,"completion_tokens":"x"}}`} {
		sn := &usageSniffer{}
		sn.feed([]byte(bad))
		if in, out := sn.tokens(); in != 0 || out != 0 {
			t.Fatalf("%q: %d %d", bad, in, out)
		}
	}
}

// llm-gateway: parallel requests cannot get around the daily cap
func TestLLMInflightLimit(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 16)
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		jsonReply(w, r)
	})
	e := llmEnv(t, up)
	a := e.enrollAgent("h1", nil)
	body := map[string]any{"model": "good/model", "messages": msgs()}
	var wg sync.WaitGroup
	for i := 0; i < llmMaxInflight; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); a.chat("", body) }()
	}
	for i := 0; i < llmMaxInflight; i++ {
		<-started
	}
	e.mustStatus(a.chat("", body), 429)
	close(release)
	wg.Wait()
	e.mustStatus(a.chat("", body), 200) // slots are given back
}

// llm-gateway: an answer without usage is charged an estimate, so hanging up is not free
func TestLLMNoUsageIsEstimated(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[]}\n\n")) // stream ends with no usage chunk
	})
	e := llmEnv(t, up)
	a := e.enrollAgent("h1", nil)
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs(), "stream": true}), 200)
	it := e.mustStatus(e.do("GET", "/v1/usage", nil), 200).JSON(t)["items"].([]any)[0].(map[string]any)
	if it["output_tokens"].(float64) != 100 || it["input_tokens"].(float64) == 0 {
		t.Fatalf("estimate %v", it)
	}
}

func (a *agent) piChat(user string, body any) resp {
	a.e.t.Helper()
	b, _ := json.Marshal(body)
	rq, _ := http.NewRequest("POST", a.e.ag.URL+"/agent/v1/llm/chat/completions", bytes.NewReader(b))
	rq.Header.Set(llmPiUserHeader, user)
	res, err := a.client.Do(rq)
	if err != nil {
		a.e.t.Fatal(err)
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, rb, res.Header}
}

// pi-host-relay: usage per host and Unix user; per-user cap; models for the host relay
func TestLLMPiUserCapAndUsage(t *testing.T) {
	up := newUpstream(t, jsonReply) // 18 tokens per call
	e := llmEnv(t, up, withConfig(func(c *config.ServerConfig) { c.Spec.LLM.DailyTokensPerPiUser = 20 }))
	a := e.enrollAgent("h1", nil)
	body := map[string]any{"model": "good/model", "messages": msgs()}
	for _, bad := range []string{"", "Root", "../x", strings.Repeat("a", 33), "1abc"} {
		e.mustStatus(a.piChat(bad, body), 400)
	}
	e.mustStatus(a.piChat("deploy", body), 200)
	e.mustStatus(a.piChat("deploy", body), 200) // 18 < 20 before, 36 after
	e.mustStatus(a.piChat("deploy", body), 429)
	e.mustStatus(a.piChat("root", body), 200) // another account is unaffected
	e.mustStatus(a.chat("", body), 200)       // nor the host's own runs

	r := e.do("GET", "/v1/usage", nil)
	e.mustStatus(r, 200)
	var u struct {
		Totals struct {
			ByPiUser map[string]map[string]usageTotal `json:"by_pi_user"`
		}
	}
	if err := json.Unmarshal(r.Body, &u); err != nil {
		t.Fatal(err)
	}
	pi := u.Totals.ByPiUser[a.HostID]
	if pi["pi:deploy"].Requests != 2 || pi["pi:root"].Requests != 1 || len(pi) != 2 {
		t.Fatalf("totals %+v", u.Totals.ByPiUser)
	}
	res, err := a.client.Get(e.ag.URL + "/agent/v1/llm/models")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	mb, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || strings.TrimSpace(string(mb)) != `{"models":["good/model","other/model"]}` {
		t.Fatalf("models %d %s", res.StatusCode, mb)
	}
}
