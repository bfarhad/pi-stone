package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/config"
)

func settingItem(t *testing.T, v map[string]any, key string) map[string]any {
	t.Helper()
	for _, it := range v["items"].([]any) {
		if m := it.(map[string]any); m["key"] == key {
			return m
		}
	}
	t.Fatalf("no setting %s", key)
	return nil
}

// Settings: stored in the data dir, validated like a fresh start, live ones apply at once, secrets and paths refused.
func TestSettings(t *testing.T) {
	e := newEnv(t, withEnv("PISTONE_LOG_LEVEL", "info"))
	e.mustStatus(e.do("POST", "/v1/mcp/tokens", nil), 409)
	v := e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"mcp.enabled": true}), 200).JSON(t)
	if it := settingItem(t, v, "mcp.enabled"); it["value"] != true || it["override"] != true || it["restart"] != nil {
		t.Fatalf("mcp.enabled %v", it)
	}
	e.mustStatus(e.do("POST", "/v1/mcp/tokens", nil), 201) // live: no restart
	fi, err := os.Stat(filepath.Join(e.dir, config.OverridesFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("settings file %v %v", err, fi)
	}

	v = e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"routing.mode": "edge", "routing.public_url": "https://panel.example.com"}), 200).JSON(t)
	if it := settingItem(t, v, "routing.mode"); it["value"] != "standard" || it["restart"] != true || v["restart_needed"] != true {
		t.Fatalf("routing.mode %v", it)
	}
	before, _ := os.ReadFile(filepath.Join(e.dir, config.OverridesFile))
	for body, code := range map[string]int{
		`{"data_dir":"/tmp/x"}`:                    422,
		`{"llm.api_key_file":"/etc/shadow"}`:       422,
		`{"routing.tunnel.cloudflared":"/bin/sh"}`: 422,
		`{"routing.mode":"bogus"}`:                 422,
		`{"agent.poll_interval_seconds":"soon"}`:   422,
		`{"log_level":"debug"}`:                    409, // set by PISTONE_LOG_LEVEL
		`{}`:                                       422,
	} {
		e.mustStatus(e.req("PUT", "/v1/settings", e.token, "application/json", strings.NewReader(body)), code)
	}
	if after, _ := os.ReadFile(filepath.Join(e.dir, config.OverridesFile)); string(after) != string(before) {
		t.Fatalf("refused change was stored:\n%s", after)
	}
	if it := settingItem(t, e.mustStatus(e.do("GET", "/v1/settings", nil), 200).JSON(t), "log_level"); it["env"] != "PISTONE_LOG_LEVEL" {
		t.Fatalf("log_level not env-locked: %v", it)
	}
	v = e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"mcp.enabled": nil}), 200).JSON(t)
	if it := settingItem(t, v, "mcp.enabled"); it["value"] != false || it["override"] != nil {
		t.Fatalf("reset mcp.enabled %v", it)
	}
	if au := string(e.mustStatus(e.do("GET", "/v1/audit?limit=50", nil), 200).Body); !strings.Contains(au, "settings.update") {
		t.Fatal("settings change not audited")
	}
}

// Settings: the tunnel token is write-only, 0600, never in answers, audit or logs; tunnel mode then needs no path.
func TestSettingsTunnelToken(t *testing.T) {
	e := newEnv(t)
	e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"routing.mode": "tunnel", "routing.public_url": "https://panel.example.com"}), 422) // no token yet
	e.mustStatus(e.do("PUT", "/v1/settings/tunnel-token", map[string]any{"token": "short"}), 422)
	e.mustStatus(e.do("PUT", "/v1/settings/tunnel-token", map[string]any{"token": "eyJhIjoi; rm -rf /"}), 422)
	tok := "eyJhIjoiMTIzIiwidCI6IjQ1NiIsInMiOiJTRUNSRVRUVU5ORUwifQ=="
	res := e.mustStatus(e.do("PUT", "/v1/settings/tunnel-token", map[string]any{"token": tok}), 200)
	if res.JSON(t)["tunnel_token_saved"] != true || strings.Contains(string(res.Body), tok) {
		t.Fatalf("token answer %s", res.Body)
	}
	fi, err := os.Stat(filepath.Join(e.dir, config.TunnelTokenFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file %v %v", err, fi)
	}
	v := e.mustStatus(e.do("PUT", "/v1/settings", map[string]any{"routing.mode": "tunnel", "routing.public_url": "https://panel.example.com"}), 200).JSON(t)
	if v["tunnel_token_file"] != filepath.Join(e.dir, config.TunnelTokenFile) {
		t.Fatalf("token file in use %v", v["tunnel_token_file"])
	}
	au := string(e.mustStatus(e.do("GET", "/v1/audit?limit=50", nil), 200).Body)
	if strings.Contains(au, tok) || strings.Contains(e.logs.String(), tok) || !strings.Contains(au, "settings.tunnel_token") {
		t.Fatal("token leaked or save not audited")
	}
}

// Settings: restart only when the binary can start again; it answers first.
func TestServerRestart(t *testing.T) {
	e := newEnv(t)
	e.mustStatus(e.do("POST", "/v1/server/restart", nil), 501)
	called := make(chan struct{})
	e2 := newEnv(t, withOptions(func(o *Options) { o.Restart = func() { close(called) } }))
	e2.mustStatus(e2.do("POST", "/v1/server/restart", nil), 202)
	<-called
}

// Spec mcp-server: settings tools need mcp:admin, which the default token lacks.
func TestMCPAdminSettings(t *testing.T) {
	e := newEnv(t, withEnv("PISTONE_MCP_ENABLED", "true"))
	def, adm := e.mcpToken(), e.mcpToken(scopeRead, scopeAdmin)
	if txt, isErr := e.callTool(def, "settings_update", map[string]any{"llm.probe_minutes": 30}); !isErr || !strings.Contains(txt, scopeAdmin) {
		t.Fatalf("default token changed settings: %s", txt)
	}
	if txt, isErr := e.callTool(adm, "settings_update", map[string]any{"llm.probe_minutes": 30}); isErr || !strings.Contains(txt, `"restart_needed":true`) {
		t.Fatalf("admin settings_update: %s", txt)
	}
	if txt, isErr := e.callTool(adm, "settings_update", map[string]any{"llm.api_key_file": "/etc/shadow"}); !isErr {
		t.Fatalf("secret path accepted: %s", txt)
	}
	for _, k := range mcpLockedSettings { // reach and client address stay with people
		if txt, isErr := e.callTool(adm, "settings_update", map[string]any{k: "0.0.0.0:8080"}); !isErr || !strings.Contains(txt, "only in the dashboard") {
			t.Fatalf("MCP changed %s: %s", k, txt)
		}
	}
	if txt, isErr := e.callTool(adm, "certificates_get", nil); isErr || !strings.Contains(txt, `"stage":"idle"`) {
		t.Fatalf("certificates_get: %s", txt)
	}
	if txt, isErr := e.callTool(adm, "server_cert_reissue", nil); isErr || !strings.Contains(txt, `"server"`) {
		t.Fatalf("server_cert_reissue: %s", txt)
	}
	if _, isErr := e.callTool(def, "certificates_get", nil); !isErr {
		t.Fatal("default token read certificates")
	}
	if _, isErr := e.callTool(adm, "server_restart", nil); !isErr { // no restart hook in tests: 501
		t.Fatal("restart without hook")
	}
}
