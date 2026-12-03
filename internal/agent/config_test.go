package agent

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

const goodCfg = `apiVersion: pi-stone/v1
kind: AgentConfig
spec:
  server: https://127.0.0.1:8443
  state_dir: /var/lib/pi-stone-agent
`

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestParseConfigErrors(t *testing.T) {
	tests := []struct{ name, yaml, want string }{
		{"unknown top-level field", goodCfg + "bogus: 1\n", "bogus"},
		{"unknown spec field", goodCfg + "  surprise: x\n", "surprise"},
		{"unknown policy field", goodCfg + "  policy:\n    allow_rsks: [read]\n", "allow_rsks"},
		{"wrong kind", strings.Replace(goodCfg, "AgentConfig", "ServerConfig", 1), "AgentConfig"},
		{"wrong apiVersion", strings.Replace(goodCfg, "pi-stone/v1", "pi-stone/v2", 1), "apiVersion"},
		{"no state dir", "apiVersion: pi-stone/v1\nkind: AgentConfig\nspec: {}\n", "state_dir"},
		{"empty file", "", "AgentConfig"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tc.yaml), envOf(nil))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error with %q, got %v", tc.want, err)
			}
		})
	}
}

func TestParseConfigEnvOverridesAndDefaults(t *testing.T) {
	c, err := ParseConfig([]byte(goodCfg), envOf(map[string]string{
		"PISTONE_SERVER":                       "https://other:9443",
		"PISTONE_POLICY_MAX_CELL_SECONDS":      "30",
		"PISTONE_POLICY_ALLOW_RISKS":           "read, write, restart",
		"PISTONE_POLICY_REQUIRE_DRY_RUN_FIRST": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Spec.Server != "https://other:9443" || c.Spec.Policy.MaxCellSeconds != 30 || !c.Spec.Policy.RequireDryRunFirst ||
		!reflect.DeepEqual(c.Spec.Policy.AllowRisks, []string{"read", "write", "restart"}) {
		t.Fatalf("%+v", c.Spec)
	}
	d, _ := ParseConfig([]byte(goodCfg), envOf(nil))
	if !reflect.DeepEqual(d.Spec.Policy.AllowRisks, []string{"read", "write"}) || d.Spec.Policy.MaxCellSeconds != 600 || d.Spec.Policy.RequireDryRunFirst {
		t.Fatalf("defaults: %+v", d.Spec.Policy)
	}
	if _, err := ParseConfig([]byte(goodCfg), envOf(map[string]string{"PISTONE_POLICY_MAX_CELL_SECONDS": "abc"})); err == nil || !strings.Contains(err.Error(), "MAX_CELL_SECONDS") {
		t.Fatalf("bad env value: %v", err)
	}
}

func TestLoadConfigFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.yaml")
	os.WriteFile(p, []byte(goodCfg), 0o600)
	t.Setenv("PISTONE_STATE_DIR", "/tmp/elsewhere")
	c, err := LoadConfig(p)
	if err != nil || c.Spec.StateDir != "/tmp/elsewhere" {
		t.Fatalf("%v %+v", err, c)
	}
}

func TestStateDirPerms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes")
	}
	dir := filepath.Join(t.TempDir(), "state")
	os.MkdirAll(dir, 0o755) // too open on purpose
	st, err := OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
	st.writeFile("x", []byte("1"))
	if fi, _ := os.Stat(filepath.Join(dir, "x")); fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", fi.Mode().Perm())
	}
}

// Spec pi-inventory: off by default; only local config or env turns it on.
func TestPiHostsConfig(t *testing.T) {
	d, err := ParseConfig([]byte(goodCfg), envOf(nil))
	if err != nil || d.Spec.PiHosts.Inventory || d.Spec.PiHosts.PinnedVersion != "" {
		t.Fatalf("default: %v %+v", err, d.Spec.PiHosts)
	}
	c, err := ParseConfig([]byte(goodCfg), envOf(map[string]string{"PISTONE_PI_HOSTS_INVENTORY": "true", "PISTONE_PI_HOSTS_PINNED_VERSION": "1.6.0"}))
	if err != nil || !c.Spec.PiHosts.Inventory || c.Spec.PiHosts.PinnedVersion != "1.6.0" {
		t.Fatalf("env: %v %+v", err, c.Spec.PiHosts)
	}
	y, err := ParseConfig([]byte(goodCfg+"  pi_hosts:\n    inventory: true\n"), envOf(nil))
	if err != nil || !y.Spec.PiHosts.Inventory {
		t.Fatalf("yaml: %v", err)
	}
}

func TestPiHostsGatewayConfig(t *testing.T) {
	c, err := ParseConfig([]byte(goodCfg), envOf(map[string]string{"PISTONE_PI_HOSTS_GATEWAY_USERS": "root,deploy"}))
	if err != nil || len(c.Spec.PiHosts.GatewayUsers) != 2 || c.Spec.PiHosts.RelayPort != 47011 {
		t.Fatalf("%v %+v", err, c.Spec.PiHosts)
	}
	for _, env := range []map[string]string{{"PISTONE_PI_HOSTS_GATEWAY_USERS": "Root"}, {"PISTONE_PI_HOSTS_GATEWAY_USERS": "../x"}, {"PISTONE_PI_HOSTS_RELAY_PORT": "80"}} {
		if _, err := ParseConfig([]byte(goodCfg), envOf(env)); err == nil {
			t.Fatalf("accepted %v", env)
		}
	}
}
