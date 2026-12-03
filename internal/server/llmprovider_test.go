package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const provKey = "sk-or-v1-PROVIDER-SECRET-4321"

func provBody(up *fakeUpstream, extra map[string]any) map[string]any {
	b := map[string]any{"preset": "custom", "base_url": up.URL + "/v1", "api_key": provKey, "models": []string{"good/model", "other/model"}, "max_output_tokens": 100}
	for k, v := range extra {
		b[k] = v
	}
	return b
}

// llm-provider: set it in the app, use it at once, key is write-only
func TestProviderSetUseAndWriteOnly(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	if v := e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200).JSON(t); v["configured"] != false || v["source"] != "none" {
		t.Fatalf("before: %v", v)
	}
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 404)
	if o := e.mustStatus(e.do("GET", "/v1/ai-runs/options", nil), 200).JSON(t); o["enabled"] != false {
		t.Fatalf("options before: %v", o)
	}

	r := e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, nil)), 200)
	v := r.JSON(t)
	if v["configured"] != true || v["source"] != "settings" || v["key_last4"] != "4321" || v["preset"] != "custom" {
		t.Fatalf("after set: %v", v)
	}
	if strings.Contains(string(r.Body), provKey) || strings.Contains(string(r.Body), "SECRET") {
		t.Fatal("the key is in the PUT reply")
	}
	if g := e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200); strings.Contains(string(g.Body), "SECRET") {
		t.Fatal("the key is in the GET reply")
	}
	if o := e.mustStatus(e.do("GET", "/v1/ai-runs/options", nil), 200).JSON(t); o["enabled"] != true {
		t.Fatalf("options after: %v", o)
	}

	// no restart: the gateway uses the new provider and key
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 200)
	if up.auth != "Bearer "+provKey {
		t.Fatalf("upstream got %q", up.auth)
	}

	// files: key 0600, settings 0600, and the key is in no audit entry
	for _, f := range []string{providerKeyFile, providerFile} {
		fi, err := os.Stat(filepath.Join(e.dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(e.dir, providerFile))
	if strings.Contains(string(raw), "SECRET") {
		t.Fatal("the key is in the settings file")
	}
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	if !strings.Contains(au, "llm_provider.set") || strings.Contains(au, "SECRET") {
		t.Fatalf("audit: set missing or key present")
	}

	// a PUT without api_key keeps the stored key; a new key replaces it
	b := provBody(up, map[string]any{"models": []string{"good/model"}})
	delete(b, "api_key")
	e.mustStatus(e.do("PUT", "/v1/llm/provider", b), 200)
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 200)
	if up.auth != "Bearer "+provKey {
		t.Fatalf("key lost when omitted: %q", up.auth)
	}
	// the stored key cannot be pointed at another server without entering a key again
	nb := provBody(up, map[string]any{"base_url": "https://attacker.example/v1", "models": []string{"good/model"}})
	delete(nb, "api_key")
	if r := e.do("PUT", "/v1/llm/provider", nb); r.Status != 422 && r.Status != 400 {
		t.Fatalf("key redirect not refused: %d %s", r.Status, r.Body)
	}
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, map[string]any{"api_key": "sk-the-second-key-9999"})), 200)
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 200)
	if up.auth != "Bearer sk-the-second-key-9999" {
		t.Fatalf("new key not used: %q", up.auth)
	}
	e.mustStatus(a.chat("", map[string]any{"model": "gone/model", "messages": msgs()}), 422) // not in the list any more? other/model stays, gone never was

	// the operator side needs a token
	if r := e.doTok("", "PUT", "/v1/llm/provider", provBody(up, nil)); r.Status != 401 {
		t.Fatalf("without a token: %d", r.Status)
	}
}

func TestProviderRefusals(t *testing.T) {
	up := newUpstream(t, jsonReply)
	e := newEnv(t)
	good := func() map[string]any { return provBody(up, nil) }
	for name, c := range map[string]struct {
		mod  func(map[string]any)
		want int
	}{
		"http to a remote host":   {func(b map[string]any) { b["base_url"] = "http://example.com/v1" }, 422},
		"url with credentials":    {func(b map[string]any) { b["base_url"] = "https://u:p@example.com/v1" }, 422},
		"url with query":          {func(b map[string]any) { b["base_url"] = "https://example.com/v1?x=1" }, 422},
		"ftp":                     {func(b map[string]any) { b["base_url"] = "ftp://example.com" }, 422},
		"custom without base_url": {func(b map[string]any) { delete(b, "base_url") }, 422},
		"unknown preset":          {func(b map[string]any) { b["preset"] = "azure" }, 422},
		"no key the first time":   {func(b map[string]any) { delete(b, "api_key") }, 422},
		"key with a space":        {func(b map[string]any) { b["api_key"] = "sk-has a-space-1" }, 422},
		"key with a newline":      {func(b map[string]any) { b["api_key"] = "sk-line\nbreak-123" }, 422},
		"key too short":           {func(b map[string]any) { b["api_key"] = "short" }, 422},
		"no models":               {func(b map[string]any) { b["models"] = []string{} }, 422},
		"bad model name":          {func(b map[string]any) { b["models"] = []string{"a b"} }, 422},
		"duplicate model":         {func(b map[string]any) { b["models"] = []string{"a/b", "a/b"} }, 422},
		"too many models": {func(b map[string]any) {
			m := []string{}
			for i := 0; i < providerModelsMax+1; i++ {
				m = append(m, "m/"+string(rune('a'+i%26))+string(rune('a'+i/26)))
			}
			b["models"] = m
		}, 422},
		"negative max tokens": {func(b map[string]any) { b["max_output_tokens"] = -1 }, 422},
		"unknown field":       {func(b map[string]any) { b["api_key_file"] = "/etc/passwd" }, 422},
	} {
		b := good()
		c.mod(b)
		if r := e.do("PUT", "/v1/llm/provider", b); r.Status != c.want && !(c.want == 422 && r.Status == 400) {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	if _, err := os.Stat(filepath.Join(e.dir, providerFile)); err == nil {
		t.Error("a refused PUT left settings behind")
	}
	// loopback http is fine (a local model), https needs no loopback
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, map[string]any{"base_url": "http://localhost:11434/v1"})), 200)
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, map[string]any{"preset": "openrouter", "base_url": ""})), 200)
	if v := e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200).JSON(t); v["base_url"] != openRouterURL {
		t.Fatalf("openrouter preset url: %v", v["base_url"])
	}
}

// llm-provider: test asks the upstream, remove falls back, a restart keeps the settings
func TestProviderTestRemoveAndRestart(t *testing.T) {
	var status = 200
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("test hit %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"echo ` + r.Header.Get("Authorization") + `"}`))
	})
	e := newEnv(t)
	e.mustStatus(e.do("POST", "/v1/llm/provider/test", nil), 409)
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, nil)), 200)

	r := e.mustStatus(e.do("POST", "/v1/llm/provider/test", nil), 200)
	if v := r.JSON(t); v["ok"] != true {
		t.Fatalf("test ok: %v", v)
	}
	status = 401
	r = e.mustStatus(e.do("POST", "/v1/llm/provider/test", nil), 200)
	if v := r.JSON(t); v["ok"] != false || !strings.Contains(v["message"].(string), "rejected") || strings.Contains(string(r.Body), "SECRET") {
		t.Fatalf("test rejected: %s", r.Body)
	}

	// settings survive a restart
	p, err := loadProvider(e.dir)
	if err != nil || p == nil || p.key != provKey || p.KeyLast4 != "4321" || len(p.Models) != 2 {
		t.Fatalf("loadProvider: %v %v", p, err)
	}
	// a damaged settings file stops the start instead of dropping to another key
	if err := os.WriteFile(filepath.Join(e.dir, providerFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProvider(e.dir); err == nil {
		t.Fatal("a damaged file must be an error")
	}
	if err := os.WriteFile(filepath.Join(e.dir, providerFile), mustMarshal(t, p.providerRecord), 0o600); err != nil {
		t.Fatal(err)
	}

	e.mustStatus(e.do("DELETE", "/v1/llm/provider", nil), 200)
	if v := e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200).JSON(t); v["configured"] != false {
		t.Fatalf("after remove: %v", v)
	}
	for _, f := range []string{providerFile, providerKeyFile} {
		if _, err := os.Stat(filepath.Join(e.dir, f)); err == nil {
			t.Errorf("%s left behind", f)
		}
	}
	e.mustStatus(e.do("DELETE", "/v1/llm/provider", nil), 404)
	if au := string(e.do("GET", "/v1/audit?limit=200", nil).Body); !strings.Contains(au, "llm_provider.remove") {
		t.Error("remove not audited")
	}
}

// settings win over spec.llm, remove goes back to it
func TestProviderOverridesConfig(t *testing.T) {
	cfgUp := newUpstream(t, jsonReply)
	setUp := newUpstream(t, jsonReply)
	e := llmEnv(t, cfgUp)
	a := e.enrollAgent("vm1", nil)
	if v := e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200).JSON(t); v["source"] != "config" {
		t.Fatalf("source: %v", v["source"])
	}
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(setUp, nil)), 200)
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 200)
	if setUp.Calls() != 1 || cfgUp.Calls() != 0 {
		t.Fatalf("calls: settings %d, config %d", setUp.Calls(), cfgUp.Calls())
	}
	e.mustStatus(e.do("DELETE", "/v1/llm/provider", nil), 200)
	e.mustStatus(a.chat("", map[string]any{"model": "good/model", "messages": msgs()}), 200)
	if cfgUp.Calls() != 1 {
		t.Fatalf("after remove the config upstream got %d calls", cfgUp.Calls())
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// llm-provider: models as a list: add, rename, remove, test with latency
func TestProviderModelList(t *testing.T) {
	status := 200
	var paths []string
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":"echo ` + r.Header.Get("Authorization") + `"}`))
	})
	e := newEnv(t)
	e.mustStatus(e.do("POST", "/v1/llm/provider/models", map[string]any{"id": "a/b"}), 409) // no provider yet
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, nil)), 200)

	v := e.mustStatus(e.do("POST", "/v1/llm/provider/models", map[string]any{"id": "third/model", "name": "Third"}), 201).JSON(t)
	items := v["model_items"].([]any)
	if v["editable"] != true || len(items) != 3 || items[2].(map[string]any)["name"] != "Third" {
		t.Fatalf("after add: %v", v)
	}
	e.mustStatus(e.do("POST", "/v1/llm/provider/models", map[string]any{"id": "third/model"}), 409) // twice
	e.mustStatus(e.do("POST", "/v1/llm/provider/models", map[string]any{"id": "bad id"}), 422)
	e.mustStatus(e.do("POST", "/v1/llm/provider/models", map[string]any{"id": "x/y", "name": "bad\nname"}), 422)

	e.mustStatus(e.do("PATCH", "/v1/llm/provider/models", map[string]any{"id": "good/model", "name": "Fast one"}), 200)
	e.mustStatus(e.do("PATCH", "/v1/llm/provider/models", map[string]any{"id": "nope/none", "name": "x"}), 404)
	// the name survives a PUT that keeps the model
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, nil)), 200)
	v = e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200).JSON(t)
	if n := v["model_items"].([]any)[0].(map[string]any)["name"]; n != "Fast one" {
		t.Fatalf("name lost on PUT: %v", v["model_items"])
	}

	// a test hits chat/completions with the key, answers with status and latency, never the upstream body
	r := e.mustStatus(e.do("POST", "/v1/llm/provider/models/test", map[string]any{"id": "good/model"}), 200)
	res := r.JSON(t)
	if res["ok"] != true || res["status"].(float64) != 200 || strings.Contains(string(r.Body), "SECRET") {
		t.Fatalf("test result %s", r.Body)
	}
	if len(paths) == 0 || paths[len(paths)-1] != "/v1/chat/completions" || up.auth != "Bearer "+provKey {
		t.Fatalf("probe request %v %q", paths, up.auth)
	}
	status = 401
	r = e.mustStatus(e.do("POST", "/v1/llm/provider/models/test", map[string]any{"id": "good/model"}), 200)
	if res = r.JSON(t); res["ok"] != false || !strings.Contains(res["message"].(string), "rejected") || strings.Contains(string(r.Body), "SECRET") {
		t.Fatalf("rejected result %s", r.Body)
	}
	e.mustStatus(e.do("POST", "/v1/llm/provider/models/test", map[string]any{"id": "unknown/model"}), 404)
	// the last result is in the list
	v = e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200).JSON(t)
	if p := v["model_items"].([]any)[0].(map[string]any)["probe"]; p == nil || p.(map[string]any)["ok"] != false {
		t.Fatalf("probe in list: %v", v["model_items"])
	}

	e.mustStatus(e.do("POST", "/v1/llm/provider/models", map[string]any{"id": "third/model"}), 201) // the PUT above dropped it
	e.mustStatus(e.do("DELETE", "/v1/llm/provider/models?id=third/model", nil), 200)
	e.mustStatus(e.do("DELETE", "/v1/llm/provider/models?id=third/model", nil), 404)
	e.mustStatus(e.do("DELETE", "/v1/llm/provider/models?id=other/model", nil), 200)
	e.mustStatus(e.do("DELETE", "/v1/llm/provider/models?id=good/model", nil), 409) // the last one stays
	// AI runs see the change at once
	if o := e.mustStatus(e.do("GET", "/v1/ai-runs/options", nil), 200).JSON(t)["models"].([]any); len(o) != 1 || o[0] != "good/model" {
		t.Fatalf("options %v", o)
	}
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	for _, w := range []string{"llm_provider.model_add", "llm_provider.model_rename", "llm_provider.model_remove"} {
		if !strings.Contains(au, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
	if strings.Contains(au, "SECRET") {
		t.Fatal("key in audit")
	}
}

// models from spec.llm are read only
func TestProviderModelsReadOnlyFromConfig(t *testing.T) {
	e := llmEnv(t, newUpstream(t, jsonReply))
	v := e.mustStatus(e.do("GET", "/v1/llm/provider", nil), 200).JSON(t)
	if v["editable"] != false || len(v["model_items"].([]any)) != 2 {
		t.Fatalf("view %v", v)
	}
	e.mustStatus(e.do("POST", "/v1/llm/provider/models", map[string]any{"id": "x/y"}), 409)
	e.mustStatus(e.do("PATCH", "/v1/llm/provider/models", map[string]any{"id": "good/model", "name": "n"}), 409)
	e.mustStatus(e.do("DELETE", "/v1/llm/provider/models?id=good/model", nil), 409)
	e.mustStatus(e.do("POST", "/v1/llm/provider/models/test", map[string]any{"id": "good/model"}), 200) // testing still works
}

// Ollama: no key, /v1 added to a bare URL, no Authorization header upstream, http to a private address only without a
// key, the key of another provider never follows, the test names models that are not pulled, and a restart keeps it.
func TestProviderOllama(t *testing.T) {
	up := newUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Write([]byte(`{"object":"list","data":[{"id":"qwen3.5:4b"},{"id":"llama3.1:8b"}]}`))
			return
		}
		jsonReply(w, r)
	})
	e := newEnv(t)
	a := e.enrollAgent("vm1", nil)
	e.mustStatus(e.do("PUT", "/v1/llm/provider", provBody(up, nil)), 200) // OpenRouter-like provider with a key first

	ol := map[string]any{"preset": "ollama", "base_url": up.URL + "/", "models": []string{"qwen3.5:4b", "gemma3:1b"}} // a trailing slash still gets /v1
	v := e.mustStatus(e.do("PUT", "/v1/llm/provider", ol), 200).JSON(t)
	if v["configured"] != true || v["preset"] != "ollama" || v["base_url"] != up.URL+"/v1" || v["key_last4"] != nil {
		t.Fatalf("ollama: %v", v)
	}
	e.mustStatus(a.chat("", map[string]any{"model": "qwen3.5:4b", "messages": msgs()}), 200)
	if up.auth != "" {
		t.Fatalf("the old key went to Ollama: %q", up.auth)
	}
	tr := e.mustStatus(e.do("POST", "/v1/llm/provider/test", nil), 200).JSON(t)
	if tr["ok"] != false || !strings.Contains(tr["message"].(string), "gemma3:1b") || strings.Contains(tr["message"].(string), "qwen3.5:4b") {
		t.Fatalf("test: %v", tr)
	}
	// back to a keyed provider: a key is needed again
	nb := provBody(up, nil)
	delete(nb, "api_key")
	if r := e.do("PUT", "/v1/llm/provider", nb); r.Status != 422 && r.Status != 400 {
		t.Fatalf("custom without a key after Ollama: %d %s", r.Status, r.Body)
	}
	// a restart reads the empty key file
	p, err := loadProvider(e.dir)
	if err != nil || p == nil || p.Preset != "ollama" || p.key != "" || !effectiveOf(p).Enabled() {
		t.Fatalf("reload: %+v %v", p, err)
	}
	for url, want := range map[string]int{
		"http://192.168.1.20:11434": 200, "http://10.0.0.5:11434/v1": 200, "http://203.0.113.5:11434": 422, "http://ollama.example:11434": 422,
	} {
		b := map[string]any{"preset": "ollama", "base_url": url, "models": []string{"qwen3.5:4b"}}
		if r := e.do("PUT", "/v1/llm/provider", b); r.Status != want && !(want == 422 && r.Status == 400) {
			t.Errorf("%s: %d %s", url, r.Status, r.Body)
		}
	}
	// with a key, http goes only to this machine
	b := map[string]any{"preset": "ollama", "base_url": "http://192.168.1.20:11434", "api_key": "sk-proxy-key-1234", "models": []string{"qwen3.5:4b"}}
	if r := e.do("PUT", "/v1/llm/provider", b); r.Status != 422 && r.Status != 400 {
		t.Fatalf("key over http to the network: %d %s", r.Status, r.Body)
	}
}
