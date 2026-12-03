package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pi-stone.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

const head = "apiVersion: pi-stone/v1\nkind: ServerConfig\n"

func TestEnvironmentOverride(t *testing.T) {
	p := write(t, head+"spec:\n  operator:\n    listen: 127.0.0.1:8080\n")
	c, err := Load(p, env(map[string]string{"PISTONE_OPERATOR_LISTEN": "127.0.0.1:9090"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Spec.Operator.Listen != "127.0.0.1:9090" {
		t.Fatalf("listen = %s", c.Spec.Operator.Listen)
	}
	if c.Spec.MCP.Enabled {
		t.Fatal("mcp on by default")
	}
	if c, err := Load(p, env(map[string]string{"PISTONE_MCP_ENABLED": "true"})); err != nil || !c.Spec.MCP.Enabled {
		t.Fatalf("PISTONE_MCP_ENABLED: %v", err)
	}
	if _, err := Load(p, env(map[string]string{"PISTONE_AGENT_POLL_TIMEOUT_SECONDS": "x"})); err == nil {
		t.Fatal("want error for bad integer")
	}
}

func TestUnknownField(t *testing.T) {
	for name, body := range map[string]string{
		"top":    head + "bogus: 1\n",
		"nested": head + "spec:\n  operator:\n    listn: 127.0.0.1:1\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, body), env(nil))
			if err == nil {
				t.Fatal("want error")
			}
			if !strings.Contains(err.Error(), "bogus") && !strings.Contains(err.Error(), "listn") {
				t.Fatalf("error does not name the field: %v", err)
			}
		})
	}
}

func TestSecretFromFile(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("s3cr3t-pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := write(t, head+"spec:\n  database:\n    host: db\n    name: pi-stone\n    user: pi-stone\n    password_file: "+pw+"\n")
	c, err := Load(p, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.Spec.Database.DSN(), "s3cr3t-pw") {
		t.Fatalf("DSN lacks password: %s", c.Spec.Database.DSN())
	}
	if strings.Contains(c.Spec.Database.String(), "s3cr3t-pw") {
		t.Fatal("String leaks password")
	}
	if _, err := Load(write(t, head+"spec:\n  database:\n    host: db\n    password_file: "+dir+"/missing\n"), env(nil)); err == nil {
		t.Fatal("want error for missing secret file")
	}
	// A password key in YAML is not allowed.
	if _, err := Load(write(t, head+"spec:\n  database:\n    password: x\n"), env(nil)); err == nil {
		t.Fatal("inline password must be an unknown field")
	}
}

func TestBindRules(t *testing.T) {
	cases := []struct {
		name, spec string
		wantErr    string
	}{
		{"loopback ok", "operator: {listen: '127.0.0.1:8080'}", ""},
		{"localhost ok", "operator: {listen: 'localhost:8080'}", ""},
		{"ipv6 loopback ok", "operator: {listen: '[::1]:8080'}", ""},
		{"all interfaces no tls", "operator: {listen: '0.0.0.0:8080'}", "loopback"},
		{"empty host no tls", "operator: {listen: ':8080'}", "loopback"},
		{"lan ip no tls", "operator: {listen: '10.0.0.5:8080'}", "loopback"},
		{"non-loopback with tls", "operator: {listen: '0.0.0.0:8080', tls: {cert_file: a, key_file: b}}", ""},
		{"non-loopback internal ca", "operator: {listen: '0.0.0.0:8080', tls: {internal_ca: true}}", ""},
		{"cert without key", "operator: {tls: {cert_file: a}}", "both"},
		{"same listen", "operator: {listen: '127.0.0.1:1'}\n  agent: {listen: '127.0.0.1:1'}", "differ"},
		{"agent url not https", "agent: {public_url: 'http://x'}", "https"},
		{"bad listen", "operator: {listen: nonsense}", "listen"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(write(t, head+"spec:\n  "+tc.spec+"\n"), env(nil))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want contains %q", err, tc.wantErr)
			}
		})
	}
}

func TestDefaultsAndKind(t *testing.T) {
	c, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.Spec.Operator.Listen != "127.0.0.1:8080" || c.Spec.Agent.PollTimeoutSeconds != 25 || c.Spec.AgentURL() != "https://127.0.0.1:8443" {
		t.Fatalf("defaults: %+v", c.Spec)
	}
	if _, err := Load(write(t, "apiVersion: pi-stone/v1\nkind: AgentConfig\n"), env(nil)); err == nil {
		t.Fatal("wrong kind must fail")
	}
}

// storage: the engine follows the settings, and contradicting ones fail with a clear message
func TestDatabaseEngine(t *testing.T) {
	cases := []struct {
		name, db string
		kv       bool
		err      string
	}{
		{"default is kv", "", true, ""},
		{"host selects postgres", "  database:\n    host: db\n", false, ""},
		{"explicit kv", "  database:\n    engine: kv\n", true, ""},
		{"explicit postgres", "  database:\n    engine: postgres\n    host: db\n", false, ""},
		{"kv with host", "  database:\n    engine: kv\n    host: db\n", false, "remove one of them"},
		{"postgres without host", "  database:\n    engine: postgres\n", false, "no database.host"},
		{"unknown engine", "  database:\n    engine: sqlite\n", false, "kv or postgres"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(write(t, head+"spec:\n"+tc.db), env(nil))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c.Spec.Database.UseKV() != tc.kv {
				t.Fatalf("UseKV = %v, want %v", c.Spec.Database.UseKV(), tc.kv)
			}
		})
	}
}

// llm-gateway: off unless configured, key from file only, allowlist and https rules
func TestLLMConfig(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte("sk-secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(write(t, head), env(nil))
	if err != nil || c.Spec.LLM.Enabled() {
		t.Fatalf("default must be disabled: %v", err)
	}
	c, err = Load(write(t, head+"spec:\n  llm:\n    api_key_file: "+key+"\n    models: [a/b]\n"), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	l := c.Spec.LLM
	if l.Key() != "sk-secret-value" || l.BaseURL != "https://openrouter.ai/api/v1" || l.MaxOutputTokens != 4096 || l.DailyTokensPerHost != 200000 {
		t.Fatalf("llm: %s", l)
	}
	if strings.Contains(l.String(), "sk-secret-value") {
		t.Fatal("String leaks key")
	}
	c, err = Load("", env(map[string]string{"PISTONE_LLM_API_KEY_FILE": key, "PISTONE_LLM_MODELS": "a/b, c/d ,", "PISTONE_LLM_BASE_URL": "http://127.0.0.1:9/v1"}))
	if err != nil || len(c.Spec.LLM.Models) != 2 || c.Spec.LLM.Models[1] != "c/d" {
		t.Fatalf("env: %v %v", err, c)
	}
	for name, body := range map[string]string{
		"no models":    "llm: {api_key_file: " + key + "}",
		"http remote":  "llm: {api_key_file: " + key + ", models: [a], base_url: 'http://example.com/v1'}",
		"missing file": "llm: {api_key_file: " + dir + "/none, models: [a]}",
		"inline key":   "llm: {api_key: x}",
		"url userinfo": "llm: {api_key_file: " + key + ", models: [a], base_url: 'https://u:p@example.com/v1'}",
	} {
		if _, err := Load(write(t, head+"spec:\n  "+body+"\n"), env(nil)); err == nil {
			t.Fatalf("%s: want error", name)
		}
	}
}

// Routing spec: modes, public URL and tunnel token file are checked at start.
func TestRoutingConfig(t *testing.T) {
	tok := write(t, "x")
	c, err := Load("", env(nil))
	if err != nil || c.Spec.Routing.Mode != "standard" || c.Spec.Routing.External() {
		t.Fatalf("default: %v %+v", err, c.Spec.Routing)
	}
	c, err = Load("", env(map[string]string{"PISTONE_ROUTING_MODE": "edge", "PISTONE_ROUTING_PUBLIC_URL": "https://p.example.com"}))
	if err != nil || len(c.Spec.Routing.TrustedProxies) != 2 {
		t.Fatalf("edge defaults to a proxy on this host: %v %+v", err, c.Spec.Routing)
	}
	for _, bad := range []map[string]string{
		{"PISTONE_ROUTING_MODE": "magic"},
		{"PISTONE_ROUTING_MODE": "edge"},
		{"PISTONE_ROUTING_MODE": "edge", "PISTONE_ROUTING_PUBLIC_URL": "http://p.example.com"},
		{"PISTONE_ROUTING_MODE": "edge", "PISTONE_ROUTING_PUBLIC_URL": "https://u:p@p.example.com"},
		{"PISTONE_ROUTING_MODE": "edge", "PISTONE_ROUTING_PUBLIC_URL": "https://p.example.com/x"},
		{"PISTONE_ROUTING_MODE": "edge", "PISTONE_ROUTING_PUBLIC_URL": "https://pänel.example.com"},
		{"PISTONE_ROUTING_MODE": "edge", "PISTONE_ROUTING_PUBLIC_URL": "https://p.example.com", "PISTONE_ROUTING_TRUSTED_PROXIES": "nope"},
		{"PISTONE_ROUTING_MODE": "tunnel", "PISTONE_ROUTING_PUBLIC_URL": "https://p.example.com"},
		{"PISTONE_ROUTING_MODE": "tunnel", "PISTONE_ROUTING_PUBLIC_URL": "https://p.example.com", "PISTONE_ROUTING_TUNNEL_TOKEN_FILE": "/nonexistent"},
	} {
		if _, err := Load("", env(bad)); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, err := Load("", env(map[string]string{"PISTONE_ROUTING_MODE": "tunnel", "PISTONE_ROUTING_PUBLIC_URL": "https://p.example.com", "PISTONE_ROUTING_TUNNEL_TOKEN_FILE": tok})); err != nil {
		t.Fatal(err)
	}
}

// Settings: <data_dir>/settings.yaml wins over the file and loses to the environment; only listed keys load.
func TestOverrides(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"PISTONE_DATA_DIR": dir, "PISTONE_LOG_LEVEL": "warn"}
	get := func(k string) string { return env[k] }
	if err := WriteOverrides(filepath.Join(dir, OverridesFile), map[string]any{"mcp.enabled": true, "log_level": "debug", "llm.probe_minutes": 30, "routing.trusted_proxies": []any{"10.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	c, err := Load("", get)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Spec.MCP.Enabled || c.Spec.LogLevel != "warn" || c.Spec.LLM.ProbeMinutes != 30 || c.Spec.Routing.TrustedProxies[0] != "10.0.0.1/32" {
		t.Fatalf("overrides not applied: %+v", c.Spec)
	}
	if v := c.Spec.Values(); v["mcp.enabled"] != true || v["llm.probe_minutes"] != 30 {
		t.Fatalf("values %v", v)
	}
	if !c.EnvSet("PISTONE_LOG_LEVEL") || c.EnvSet("PISTONE_MCP_ENABLED") {
		t.Fatal("EnvSet")
	}
	if n, err := c.Candidate(map[string]any{"llm.probe_minutes": 0, "llm.daily_tokens_per_pi_user": 0}); err != nil || n.Spec.LLM.ProbeMinutes != 10 || n.Spec.LLM.DailyTokensPerPiUser != 100000 {
		t.Fatalf("stored 0 must mean the default: %v", err) // 0 minutes would probe the upstream in a tight loop
	}
	if n, err := c.Candidate(map[string]any{"ui.refresh_seconds": -1}); err != nil || n.Spec.UI.RefreshSeconds != -1 || c.Spec.UI.RefreshSeconds != 60 {
		t.Fatalf("ui.refresh_seconds: %v %d %d", err, n.Spec.UI.RefreshSeconds, c.Spec.UI.RefreshSeconds)
	}
	for _, bad := range []map[string]any{{"ui.refresh_seconds": 2}, {"ui.refresh_seconds": 4000}, {"data_dir": "/x"}, {"database.password_file": "/x"}, {"llm.probe_minutes": "often"}, {"llm.probe_minutes": 5000}, {"llm.daily_tokens_per_host": -1}} {
		if _, err := c.Candidate(bad); err == nil {
			t.Fatalf("candidate accepted %v", bad)
		}
	}
	// tunnel mode without token_file uses the token saved in the data dir
	if _, err := c.Candidate(map[string]any{"routing.mode": "tunnel", "routing.public_url": "https://p.example.com"}); err == nil {
		t.Fatal("tunnel without a token accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, TunnelTokenFile), []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Candidate(map[string]any{"routing.mode": "tunnel", "routing.public_url": "https://p.example.com"}); err != nil || n.Spec.Routing.Tunnel.TokenFile != filepath.Join(dir, TunnelTokenFile) {
		t.Fatalf("tunnel default token file: %v", err)
	}
}

// ai.commands: recipes by default, any or recipes from the environment, nothing else
func TestAICommands(t *testing.T) {
	c, err := Load("", env(nil))
	if err != nil || c.Spec.AI.Commands != "recipes" {
		t.Fatalf("default: %v %v", c, err)
	}
	if c, err := Load("", env(map[string]string{"PISTONE_AI_COMMANDS": "any"})); err != nil || c.Spec.AI.Commands != "any" {
		t.Fatalf("env any: %v", err)
	}
	if _, err := Load("", env(map[string]string{"PISTONE_AI_COMMANDS": "all"})); err == nil || !strings.Contains(err.Error(), "ai.commands") {
		t.Fatalf("bad value: %v", err)
	}
}
