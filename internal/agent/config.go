// Package agent implements the agent: enrollment, heartbeat, long-poll loop,
// policy broker and executor. The agent only dials out and never listens on a port.
package agent

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	pistone "github.com/bfarhad/pi-stone"
)

// Version is the build version (VERSION file); the agent reports it in its facts.
var Version = pistone.Version

// Policy is the local policy. The server cannot override it.
type Policy struct {
	AllowRisks         []string `yaml:"allow_risks"`
	AllowRuntimes      []string `yaml:"allow_runtimes"` // bash, powershell, python
	MaxCellSeconds     int      `yaml:"max_cell_seconds"`
	RequireDryRunFirst bool     `yaml:"require_dry_run_first"`
}

// AI is the local policy for pi runs ordered by the server. Off by default: the server cannot turn it on.
type AI struct {
	Enabled    bool     `yaml:"enabled"`
	PiBin      string   `yaml:"pi_bin"`      // path of the pi binary
	Extension  string   `yaml:"extension"`   // optional pi-stone-ext extension, loaded with -e
	Models     []string `yaml:"models"`      // models a run may use; empty = the one the signed order names
	MaxSeconds int      `yaml:"max_seconds"` // longest run, default 1500
}

// PiHosts is the local policy for interactive pi on this host (installs people use themselves). Off by
// default: the server cannot turn it on, because it reads home directories.
type PiHosts struct {
	Inventory     bool   `yaml:"inventory"`      // report pi installs per Unix account with the facts
	Sessions      bool   `yaml:"sessions"`       // report metadata of pi session files (never their content)
	Transcripts   bool   `yaml:"transcripts"`    // upload one redacted session transcript when an operator asks (needs sessions)
	PinnedVersion string `yaml:"pinned_version"` // optional: installs with another version are marked drift
	// GatewayUsers are the Unix accounts whose pi gets the provider "pi-stone" (the panel LLM gateway through
	// the host relay) in its models.json. Accounts not listed are never changed.
	GatewayUsers []string `yaml:"gateway_users"`
	RelayPort    int      `yaml:"relay_port"` // loopback port of the host relay, default 47011; models.json holds it
}

var unixUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

type Spec struct {
	AI               AI      `yaml:"ai"`
	PiHosts          PiHosts `yaml:"pi_hosts"`
	Server           string  `yaml:"server"`
	StateDir         string  `yaml:"state_dir"`
	Policy           Policy  `yaml:"policy"`
	HeartbeatSeconds int     `yaml:"heartbeat_seconds"`   // default: poll_interval_seconds from enrollment, else 30
	BackoffMaxSecond int     `yaml:"backoff_max_seconds"` // default 60
}

// Config is the agent.yaml document. The agent holds no secrets in it: the enrollment
// token comes from --token-file or PISTONE_ENROLL_TOKEN_FILE and is never stored.
type Config struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Spec       Spec   `yaml:"spec"`
}

func (p *Policy) applyDefaults() {
	if len(p.AllowRisks) == 0 {
		p.AllowRisks = []string{"read", "write"}
	}
	if len(p.AllowRuntimes) == 0 {
		p.AllowRuntimes = []string{"bash", "powershell", "python"}
	}
	if p.MaxCellSeconds <= 0 {
		p.MaxCellSeconds = 600
	}
}

// ParseConfig parses YAML strictly (unknown fields are an error), applies PISTONE_*
// overrides from env, then defaults and validates.
func ParseConfig(data []byte, env func(string) string) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.APIVersion != "pi-stone/v1" || c.Kind != "AgentConfig" {
		return nil, fmt.Errorf("config: want apiVersion pi-stone/v1 and kind AgentConfig, got %q %q", c.APIVersion, c.Kind)
	}
	if err := c.applyEnv(env); err != nil {
		return nil, err
	}
	c.Spec.Policy.applyDefaults()
	if c.Spec.AI.MaxSeconds <= 0 {
		c.Spec.AI.MaxSeconds = 1500
	}
	if c.Spec.AI.Enabled && c.Spec.AI.PiBin == "" {
		return nil, errors.New("config: spec.ai.pi_bin is required when spec.ai.enabled is true")
	}
	if c.Spec.StateDir == "" {
		return nil, errors.New("config: spec.state_dir is required")
	}
	if c.Spec.PiHosts.RelayPort == 0 {
		c.Spec.PiHosts.RelayPort = 47011
	}
	if p := c.Spec.PiHosts.RelayPort; p < 1024 || p > 65535 {
		return nil, errors.New("config: spec.pi_hosts.relay_port must be 1024 to 65535")
	}
	for _, u := range c.Spec.PiHosts.GatewayUsers {
		if !unixUser.MatchString(u) {
			return nil, fmt.Errorf("config: spec.pi_hosts.gateway_users: %q is not a Unix account name", u)
		}
	}
	return &c, nil
}

// LoadConfig reads path and the process environment.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(data, os.Getenv)
}

func (c *Config) applyEnv(env func(string) string) error {
	set := func(name string, f func(v string) error) error {
		if v := env("PISTONE_" + name); v != "" {
			if err := f(v); err != nil {
				return fmt.Errorf("config: PISTONE_%s: %w", name, err)
			}
		}
		return nil
	}
	atoi := func(dst *int) func(string) error {
		return func(v string) (err error) { *dst, err = strconv.Atoi(v); return }
	}
	list := func(dst *[]string) func(string) error {
		return func(v string) error {
			*dst = nil
			for _, s := range strings.Split(v, ",") {
				if s = strings.TrimSpace(s); s != "" {
					*dst = append(*dst, s)
				}
			}
			return nil
		}
	}
	s, p := &c.Spec, &c.Spec.Policy
	for _, e := range []struct {
		n string
		f func(string) error
	}{
		{"SERVER", func(v string) error { s.Server = v; return nil }},
		{"STATE_DIR", func(v string) error { s.StateDir = v; return nil }},
		{"HEARTBEAT_SECONDS", atoi(&s.HeartbeatSeconds)},
		{"BACKOFF_MAX_SECONDS", atoi(&s.BackoffMaxSecond)},
		{"AI_ENABLED", func(v string) (err error) { s.AI.Enabled, err = strconv.ParseBool(v); return }},
		{"AI_PI_BIN", func(v string) error { s.AI.PiBin = v; return nil }},
		{"AI_EXTENSION", func(v string) error { s.AI.Extension = v; return nil }},
		{"AI_MODELS", list(&s.AI.Models)},
		{"PI_HOSTS_INVENTORY", func(v string) (err error) { s.PiHosts.Inventory, err = strconv.ParseBool(v); return }},
		{"PI_HOSTS_SESSIONS", func(v string) (err error) { s.PiHosts.Sessions, err = strconv.ParseBool(v); return }},
		{"PI_HOSTS_TRANSCRIPTS", func(v string) (err error) { s.PiHosts.Transcripts, err = strconv.ParseBool(v); return }},
		{"PI_HOSTS_PINNED_VERSION", func(v string) error { s.PiHosts.PinnedVersion = v; return nil }},
		{"PI_HOSTS_GATEWAY_USERS", list(&s.PiHosts.GatewayUsers)},
		{"PI_HOSTS_RELAY_PORT", func(v string) (err error) { s.PiHosts.RelayPort, err = strconv.Atoi(v); return }},
		{"POLICY_ALLOW_RISKS", list(&p.AllowRisks)},
		{"POLICY_ALLOW_RUNTIMES", list(&p.AllowRuntimes)},
		{"POLICY_MAX_CELL_SECONDS", atoi(&p.MaxCellSeconds)},
		{"POLICY_REQUIRE_DRY_RUN_FIRST", func(v string) (err error) { p.RequireDryRunFirst, err = strconv.ParseBool(v); return }},
	} {
		if err := set(e.n, e.f); err != nil {
			return err
		}
	}
	return nil
}
