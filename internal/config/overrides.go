package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// OverridesFile in the data directory holds the settings changed in the dashboard or over the API. They win over
// pi-stone.yaml and lose to PISTONE_* environment values.
const OverridesFile = "settings.yaml"

// TunnelTokenFile in the data directory holds the cloudflared tunnel token saved in the dashboard. It is used when
// routing.mode is tunnel and routing.tunnel.token_file is not set.
const TunnelTokenFile = "cloudflared-token"

// Setting is one value a person may change at run time. Only these keys exist. Secrets, secret file paths,
// binary paths, data_dir, the database and the LLM upstream are not here: a changed path or upstream could send
// a secret somewhere else or run another program.
type Setting struct {
	Key  string `json:"key"`           // dotted YAML path under spec
	Env  string `json:"env,omitempty"` // PISTONE_* variable that wins over the setting
	Live bool   `json:"live"`          // applies without a restart
	Help string `json:"help"`
}

var Settings = []Setting{
	{"log_level", "PISTONE_LOG_LEVEL", true, "debug, info, warn or error"},
	{"mcp.enabled", "PISTONE_MCP_ENABLED", true, "the /mcp endpoint for AI clients"},
	{"ai.commands", "PISTONE_AI_COMMANDS", true, "what pi may run on a host: recipes (verified recipes only) or any (also shell commands it writes; each needs an approval unless the run is in free mode)"},
	{"ui.refresh_seconds", "PISTONE_UI_REFRESH_SECONDS", true, "how often the dashboard reloads list pages while they are open (5 to 3600 seconds; negative turns it off)"},
	{"cve.osv", "PISTONE_CVE_OSV", false, "Patching: look up CVEs of installed packages at api.osv.dev and the CISA KEV list (sends package names and versions)"},
	{"operator.listen", "PISTONE_OPERATOR_LISTEN", false, "dashboard and API address; a non-loopback address needs TLS"},
	{"operator.tls.internal_ca", "PISTONE_OPERATOR_TLS_INTERNAL_CA", false, "serve the dashboard with a certificate from the internal CA"},
	{"agent.listen", "PISTONE_AGENT_LISTEN", false, "agent API address (mTLS)"},
	{"agent.public_url", "PISTONE_AGENT_PUBLIC_URL", false, "https URL agents use when it differs from agent.listen"},
	{"agent.poll_interval_seconds", "PISTONE_AGENT_POLL_INTERVAL_SECONDS", false, "pause between agent polls"},
	{"agent.poll_timeout_seconds", "PISTONE_AGENT_POLL_TIMEOUT_SECONDS", false, "long poll timeout"},
	{"routing.mode", "PISTONE_ROUTING_MODE", false, "standard, edge or tunnel"},
	{"routing.public_url", "PISTONE_ROUTING_PUBLIC_URL", false, "https base URL people and VMs use (edge, tunnel)"},
	{"routing.trusted_proxies", "PISTONE_ROUTING_TRUSTED_PROXIES", false, "edge proxy addresses or CIDRs trusted for X-Forwarded-For"},
	// routing.tunnel.token_file is a path and stays in pi-stone.yaml; the token itself can be saved in the dashboard.
	{"server_cert_sans", "", false, "extra DNS names or IPs in the server certificate"},
	{"llm.models", "PISTONE_LLM_MODELS", false, "models of the provider from pi-stone.yaml"},
	{"llm.max_output_tokens", "PISTONE_LLM_MAX_OUTPUT_TOKENS", false, "output cap per LLM request"},
	{"llm.daily_tokens_per_host", "", false, "daily LLM token cap per host"},
	{"llm.daily_tokens_per_pi_user", "", false, "daily LLM token cap per Unix account (interactive pi)"},
	{"llm.probe_minutes", "PISTONE_LLM_PROBE_MINUTES", false, "model test interval; negative turns it off"},
}

// SettingByKey finds an editable setting.
func SettingByKey(k string) (Setting, bool) {
	for _, s := range Settings {
		if s.Key == k {
			return s, true
		}
	}
	return Setting{}, false
}

// ReadOverrides reads the overrides file; a missing file is no overrides.
func ReadOverrides(path string) (map[string]any, error) {
	ov := map[string]any{}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ov, nil
	}
	if err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	if err := yaml.Unmarshal(b, &ov); err != nil {
		return nil, fmt.Errorf("settings: %s: %w", path, err)
	}
	if ov == nil {
		ov = map[string]any{}
	}
	return ov, nil
}

// WriteOverrides replaces the overrides file atomically, mode 0600.
func WriteOverrides(path string, ov map[string]any) error {
	b, err := yaml.Marshal(ov)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".settings-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// applyOverrides decodes the flat key -> value map onto the spec, strictly: unknown keys and wrong types are errors.
func (c *ServerConfig) applyOverrides(ov map[string]any) error {
	if len(ov) == 0 {
		return nil
	}
	tree := map[string]any{}
	for k, v := range ov {
		if _, ok := SettingByKey(k); !ok {
			return fmt.Errorf("settings: %s cannot be set here", k)
		}
		parts := strings.Split(k, ".")
		m := tree
		for _, p := range parts[:len(parts)-1] {
			sub, _ := m[p].(map[string]any)
			if sub == nil {
				sub = map[string]any{}
				m[p] = sub
			}
			m = sub
		}
		m[parts[len(parts)-1]] = v
	}
	b, err := yaml.Marshal(tree)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	probe := c.Spec // decode into a copy first, so a type error leaves the spec as it was
	if err := decodeStrict(b, &probe); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	c.Spec = probe
	return nil
}

// Values returns the value of every editable setting, as YAML types (string, int, bool, []any).
func (s Spec) Values() map[string]any {
	b, _ := yaml.Marshal(s)
	var tree map[string]any
	_ = yaml.Unmarshal(b, &tree)
	out := map[string]any{}
	for _, st := range Settings {
		var v any = tree
		for _, p := range strings.Split(st.Key, ".") {
			m, _ := v.(map[string]any)
			v = m[p]
		}
		out[st.Key] = v
	}
	return out
}

// EnvSet reports whether the environment holds name, so it wins over a stored setting.
func (c *ServerConfig) EnvSet(name string) bool {
	return name != "" && c.getenv != nil && c.getenv(name) != ""
}

// Candidate builds and validates the config the server would load at its next start with these overrides.
func (c *ServerConfig) Candidate(ov map[string]any) (*ServerConfig, error) {
	return load(c.path, c.getenv, ov, true, c.Spec.DataDir)
}
