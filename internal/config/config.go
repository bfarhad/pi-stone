// Package config loads the pi-stone ServerConfig YAML with PISTONE_* overrides and *_FILE secrets.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	APIVersion = "pi-stone/v1"
	Kind       = "ServerConfig"
)

type ServerConfig struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Spec       Spec   `yaml:"spec"`

	path   string              // the YAML file, for Candidate
	getenv func(string) string // for Candidate and EnvSet
}

type Spec struct {
	DataDir        string   `yaml:"data_dir"`
	LogLevel       string   `yaml:"log_level"`
	Operator       Operator `yaml:"operator"`
	Agent          Agent    `yaml:"agent"`
	Database       Database `yaml:"database"`
	LLM            LLM      `yaml:"llm"`
	MCP            MCP      `yaml:"mcp"`
	CVE            CVE      `yaml:"cve"`
	AI             AI       `yaml:"ai"`
	UI             UI       `yaml:"ui"`
	Routing        Routing  `yaml:"routing"`
	ServerCertSANs []string `yaml:"server_cert_sans"` // extra DNS names or IPs for the server certificate
}

// CVE turns on advisory lookups for the Patching page. Off by default: the server then sends the source package
// names and versions of pending updates, and the OS release, to api.osv.dev, and reads the CISA KEV list.
type CVE struct {
	OSV bool `yaml:"osv"`
}

// AI is what pi may run in AI runs. Commands "recipes" (default): verified recipes only. "any": also shell commands it
// writes, each one a job of the built-in pi.command recipe that an operator approves, or that runs at once in a run
// the operator started in free mode.
type AI struct {
	Commands string `yaml:"commands"`
}

// UI is how the dashboard behaves. RefreshSeconds: how often list pages (Overview, Hosts, Patching, Jobs, AI runs,
// LLM) reload while open; 0 = 60, negative = off.
type UI struct {
	RefreshSeconds int `yaml:"refresh_seconds"`
}

// MCP opens the Model Context Protocol endpoint /mcp on the operator listener. Off by default.
type MCP struct {
	Enabled bool `yaml:"enabled"`
}

// Routing says how people and VMs reach the operator listener (dashboard, /mcp, install links). The agent API
// keeps mTLS and is not routed through an edge or tunnel that ends TLS.
//   - standard: the listener's own address (default)
//   - edge: an edge proxy in front; it is trusted for X-Forwarded-For only from TrustedProxies
//   - tunnel: pi-stone runs cloudflared with the token in TokenFile; the tunnel's public hostname points to
//     the operator listener
type Routing struct {
	Mode           string   `yaml:"mode"`
	PublicURL      string   `yaml:"public_url"` // https base URL people and VMs use; required for edge and tunnel
	TrustedProxies []string `yaml:"trusted_proxies"`
	Tunnel         Tunnel   `yaml:"tunnel"`
}

type Tunnel struct {
	TokenFile   string `yaml:"token_file"`
	Cloudflared string `yaml:"cloudflared"` // path of the cloudflared binary; default "cloudflared" from PATH
}

// External reports whether a proxy or tunnel ends TLS in front of the operator listener.
func (r Routing) External() bool { return r.Mode == "edge" || r.Mode == "tunnel" }

// LLM configures the gateway that forwards agent chat requests to an OpenAI-compatible upstream.
// The key only ever comes from APIKeyFile.
type LLM struct {
	BaseURL            string   `yaml:"base_url"`
	APIKeyFile         string   `yaml:"api_key_file"`
	Models             []string `yaml:"models"`
	MaxOutputTokens    int      `yaml:"max_output_tokens"`
	DailyTokensPerHost int64    `yaml:"daily_tokens_per_host"`
	// DailyTokensPerPiUser caps one Unix account's interactive pi on one host (host relay), on top of the host cap.
	DailyTokensPerPiUser int64 `yaml:"daily_tokens_per_pi_user"`
	ProbeMinutes         int   `yaml:"probe_minutes"` // how often each model gets a tiny test request to show its latency; 0 = 10, negative = off

	key string // loaded from APIKeyFile
}

func (l LLM) Enabled() bool { return l.APIKeyFile != "" }

// Key is the upstream credential. Never log it.
func (l LLM) Key() string { return l.key }

// String never prints the key.
func (l LLM) String() string {
	return fmt.Sprintf("llm{enabled=%t base_url=%s models=%d}", l.Enabled(), l.BaseURL, len(l.Models))
}

type Operator struct {
	Listen string `yaml:"listen"`
	TLS    TLS    `yaml:"tls"`
}

// TLS: either a cert/key pair, or InternalCA to serve with the certificate issued by the internal CA.
type TLS struct {
	CertFile   string `yaml:"cert_file"`
	KeyFile    string `yaml:"key_file"`
	InternalCA bool   `yaml:"internal_ca"`
}

func (t TLS) Enabled() bool { return t.InternalCA || t.CertFile != "" }

type Agent struct {
	Listen              string `yaml:"listen"`
	PublicURL           string `yaml:"public_url"`
	PollIntervalSeconds int    `yaml:"poll_interval_seconds"`
	PollTimeoutSeconds  int    `yaml:"poll_timeout_seconds"`
	DistDir             string `yaml:"dist_dir"` // pi-stone-agent builds served to install links; default <data_dir>/dist
}

// Database holds connection settings. The password only ever comes from PasswordFile; it is never in YAML.
type Database struct {
	// Engine is "kv" (embedded file <data_dir>/state.db) or "postgres". Empty means kv when no
	// connection settings are given, postgres when they are.
	Engine       string `yaml:"engine"`
	URL          string `yaml:"url"`
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	Name         string `yaml:"name"`
	User         string `yaml:"user"`
	PasswordFile string `yaml:"password_file"`
	SSLMode      string `yaml:"sslmode"`

	password string // loaded from PasswordFile
	urlFile  string
}

func (d Database) Configured() bool { return d.URL != "" || d.Host != "" }

// UseKV reports whether the embedded key-value store is the engine. Validate has already rejected
// contradicting settings.
func (d Database) UseKV() bool { return d.Engine == "kv" || (d.Engine == "" && !d.Configured()) }

// DSN builds the connection string. The result contains the password: never log it.
func (d Database) DSN() string {
	if d.URL != "" {
		return d.URL
	}
	u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(d.Host, strconv.Itoa(d.Port)), Path: "/" + d.Name}
	if d.User != "" {
		if d.password != "" {
			u.User = url.UserPassword(d.User, d.password)
		} else {
			u.User = url.User(d.User)
		}
	}
	q := url.Values{}
	q.Set("sslmode", d.SSLMode)
	u.RawQuery = q.Encode()
	return u.String()
}

// String never prints secrets.
func (d Database) String() string {
	return fmt.Sprintf("database{host=%s port=%d name=%s user=%s sslmode=%s}", d.Host, d.Port, d.Name, d.User, d.SSLMode)
}

// Load reads the YAML at path (may be empty to use defaults and env only), then the settings stored in
// <data_dir>/settings.yaml, then applies environment overrides through getenv (nil means os.Getenv), reads secret
// files and validates.
func Load(path string, getenv func(string) string) (*ServerConfig, error) {
	return load(path, getenv, nil, false, "")
}

// load with given=true uses ov instead of the overrides file; a non-empty dataDir replaces spec.data_dir.
func load(path string, getenv func(string) string, ov map[string]any, given bool, dataDir string) (*ServerConfig, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	c := &ServerConfig{path: path, getenv: getenv}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		if err := Parse(b, c); err != nil {
			return nil, err
		}
	} else {
		c.APIVersion, c.Kind = APIVersion, Kind
	}
	c.applyDefaults()
	if !given {
		dir := getenv("PISTONE_DATA_DIR")
		if dir == "" {
			dir = c.Spec.DataDir
		}
		var err error
		if ov, err = ReadOverrides(filepath.Join(dir, OverridesFile)); err != nil {
			return nil, err
		}
	}
	if err := c.applyOverrides(ov); err != nil {
		return nil, err
	}
	c.applyDefaults() // a stored 0 means the default, as in the YAML

	if err := c.applyEnv(getenv); err != nil {
		return nil, err
	}
	if dataDir != "" {
		c.Spec.DataDir = dataDir
	}
	if t := &c.Spec.Routing.Tunnel; c.Spec.Routing.Mode == "tunnel" && t.TokenFile == "" {
		t.TokenFile = filepath.Join(c.Spec.DataDir, TunnelTokenFile) // saved in the dashboard
	}
	if err := c.loadSecrets(); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Parse decodes YAML strictly: unknown fields are an error that names the field.
func Parse(b []byte, c *ServerConfig) error {
	if err := decodeStrict(b, c); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("config: empty document")
		}
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

func decodeStrict(b []byte, v any) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(v)
}

func (c *ServerConfig) applyDefaults() {
	s := &c.Spec
	if s.DataDir == "" {
		s.DataDir = "/var/lib/pi-stone"
	}
	if s.LogLevel == "" {
		s.LogLevel = "info"
	}
	if s.AI.Commands == "" {
		s.AI.Commands = "recipes"
	}
	if s.Operator.Listen == "" {
		s.Operator.Listen = "127.0.0.1:8080"
	}
	if s.Agent.Listen == "" {
		s.Agent.Listen = "127.0.0.1:8443"
	}
	if s.Agent.PollIntervalSeconds == 0 {
		s.Agent.PollIntervalSeconds = 30
	}
	if s.Agent.PollTimeoutSeconds == 0 {
		s.Agent.PollTimeoutSeconds = 25
	}
	if s.LLM.BaseURL == "" {
		s.LLM.BaseURL = "https://openrouter.ai/api/v1"
	}
	if s.LLM.MaxOutputTokens == 0 {
		s.LLM.MaxOutputTokens = 4096
	}
	if s.LLM.ProbeMinutes == 0 {
		s.LLM.ProbeMinutes = 10
	}
	if s.UI.RefreshSeconds == 0 {
		s.UI.RefreshSeconds = 60
	}
	if s.LLM.DailyTokensPerHost == 0 {
		s.LLM.DailyTokensPerHost = 200000
	}
	if s.Routing.Mode == "" {
		s.Routing.Mode = "standard"
	}
	if s.Routing.Tunnel.Cloudflared == "" {
		s.Routing.Tunnel.Cloudflared = "cloudflared"
	}
	if s.LLM.DailyTokensPerPiUser == 0 {
		s.LLM.DailyTokensPerPiUser = 100000
	}
	if s.Database.Port == 0 {
		s.Database.Port = 5432
	}
	if s.Database.SSLMode == "" {
		s.Database.SSLMode = "prefer"
	}
}

func (c *ServerConfig) applyEnv(getenv func(string) string) error {
	s := &c.Spec
	set := func(dst *string, name string) {
		if v := getenv("PISTONE_" + name); v != "" {
			*dst = v
		}
	}
	setInt := func(dst *int, name string) error {
		if v := getenv("PISTONE_" + name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return fmt.Errorf("PISTONE_%s: not an integer", name)
			}
			*dst = n
		}
		return nil
	}
	set(&s.DataDir, "DATA_DIR")
	set(&s.LogLevel, "LOG_LEVEL")
	set(&s.Operator.Listen, "OPERATOR_LISTEN")
	set(&s.Operator.TLS.CertFile, "OPERATOR_TLS_CERT_FILE")
	set(&s.Operator.TLS.KeyFile, "OPERATOR_TLS_KEY_FILE")
	if v := getenv("PISTONE_OPERATOR_TLS_INTERNAL_CA"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("PISTONE_OPERATOR_TLS_INTERNAL_CA: not a boolean")
		}
		s.Operator.TLS.InternalCA = b
	}
	set(&s.Routing.Mode, "ROUTING_MODE")
	set(&s.Routing.PublicURL, "ROUTING_PUBLIC_URL")
	set(&s.AI.Commands, "AI_COMMANDS")
	set(&s.Routing.Tunnel.TokenFile, "ROUTING_TUNNEL_TOKEN_FILE")
	set(&s.Routing.Tunnel.Cloudflared, "ROUTING_TUNNEL_CLOUDFLARED")
	if v := getenv("PISTONE_ROUTING_TRUSTED_PROXIES"); v != "" {
		s.Routing.TrustedProxies = strings.Split(v, ",")
	}
	if v := getenv("PISTONE_MCP_ENABLED"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("PISTONE_MCP_ENABLED: not a boolean")
		}
		s.MCP.Enabled = b
	}
	if v := getenv("PISTONE_CVE_OSV"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errors.New("PISTONE_CVE_OSV: not a boolean")
		}
		s.CVE.OSV = b
	}
	set(&s.Agent.Listen, "AGENT_LISTEN")
	set(&s.Agent.PublicURL, "AGENT_PUBLIC_URL")
	set(&s.LLM.BaseURL, "LLM_BASE_URL")
	set(&s.LLM.APIKeyFile, "LLM_API_KEY_FILE")
	if v := getenv("PISTONE_LLM_MODELS"); v != "" {
		s.LLM.Models = nil
		for _, m := range strings.Split(v, ",") {
			if m = strings.TrimSpace(m); m != "" {
				s.LLM.Models = append(s.LLM.Models, m)
			}
		}
	}
	set(&s.Agent.DistDir, "AGENT_DIST_DIR")
	set(&s.Database.Engine, "DATABASE_ENGINE")
	set(&s.Database.URL, "DATABASE_URL")
	set(&s.Database.urlFile, "DATABASE_URL_FILE")
	set(&s.Database.Host, "DATABASE_HOST")
	set(&s.Database.Name, "DATABASE_NAME")
	set(&s.Database.User, "DATABASE_USER")
	set(&s.Database.SSLMode, "DATABASE_SSLMODE")
	set(&s.Database.PasswordFile, "DATABASE_PASSWORD_FILE")
	for _, e := range []struct {
		dst  *int
		name string
	}{
		{&s.Agent.PollIntervalSeconds, "AGENT_POLL_INTERVAL_SECONDS"},
		{&s.Agent.PollTimeoutSeconds, "AGENT_POLL_TIMEOUT_SECONDS"},
		{&s.Database.Port, "DATABASE_PORT"},
		{&s.LLM.MaxOutputTokens, "LLM_MAX_OUTPUT_TOKENS"},
		{&s.LLM.ProbeMinutes, "LLM_PROBE_MINUTES"},
		{&s.UI.RefreshSeconds, "UI_REFRESH_SECONDS"},
	} {
		if err := setInt(e.dst, e.name); err != nil {
			return err
		}
	}
	return nil
}

func readSecret(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read secret file %s: %w", path, err)
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" {
		return "", fmt.Errorf("secret file %s is empty", path)
	}
	return v, nil
}

func (c *ServerConfig) loadSecrets() error {
	if l := &c.Spec.LLM; l.APIKeyFile != "" {
		k, err := readSecret(l.APIKeyFile)
		if err != nil {
			return err
		}
		l.key = k
	}
	d := &c.Spec.Database
	if d.PasswordFile != "" {
		p, err := readSecret(d.PasswordFile)
		if err != nil {
			return err
		}
		d.password = p
	}
	if d.urlFile != "" {
		u, err := readSecret(d.urlFile)
		if err != nil {
			return err
		}
		d.URL = u
	}
	return nil
}

// IsLoopback reports whether the host part of a listen address is loopback. An empty host
// (":8080") binds every interface and is not loopback.
func IsLoopback(listen string) (bool, error) {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false, fmt.Errorf("invalid listen address %q: %w", listen, err)
	}
	if host == "localhost" {
		return true, nil
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback(), nil
}

func (c *ServerConfig) Validate() error {
	if c.APIVersion != APIVersion {
		return fmt.Errorf("config: apiVersion must be %q, got %q", APIVersion, c.APIVersion)
	}
	if c.Kind != Kind {
		return fmt.Errorf("config: kind must be %q, got %q", Kind, c.Kind)
	}
	s := &c.Spec
	switch s.Database.Engine {
	case "":
	case "kv":
		if s.Database.Configured() {
			return errors.New("config: database.engine is kv but database.host or database.url is set; remove one of them")
		}
	case "postgres":
		if !s.Database.Configured() {
			return errors.New("config: database.engine is postgres but no database.host or database.url is set")
		}
	default:
		return fmt.Errorf("config: database.engine must be kv or postgres, got %q", s.Database.Engine)
	}
	if s.Operator.TLS.InternalCA && (s.Operator.TLS.CertFile != "" || s.Operator.TLS.KeyFile != "") {
		return errors.New("config: operator.tls.internal_ca cannot be combined with cert_file or key_file")
	}
	if (s.Operator.TLS.CertFile == "") != (s.Operator.TLS.KeyFile == "") {
		return errors.New("config: operator.tls needs both cert_file and key_file")
	}
	lo, err := IsLoopback(s.Operator.Listen)
	if err != nil {
		return fmt.Errorf("config: operator.listen: %w", err)
	}
	if !lo && !s.Operator.TLS.Enabled() {
		return fmt.Errorf("config: operator.listen %q is not a loopback address: the operator API binds to localhost unless TLS is configured (set operator.tls) and requires at least one operator token", s.Operator.Listen)
	}
	if _, err := IsLoopback(s.Agent.Listen); err != nil {
		return fmt.Errorf("config: agent.listen: %w", err)
	}
	if s.Agent.Listen == s.Operator.Listen {
		return errors.New("config: operator.listen and agent.listen must differ")
	}
	if u := s.Agent.PublicURL; u != "" {
		pu, err := url.Parse(u)
		if err != nil || pu.Scheme != "https" || pu.Host == "" {
			return errors.New("config: agent.public_url must be an https URL")
		}
	}
	if err := s.Routing.validate(); err != nil {
		return err
	}
	if s.Agent.PollIntervalSeconds < 1 || s.Agent.PollTimeoutSeconds < 1 {
		return errors.New("config: agent poll intervals must be at least 1 second")
	}
	if l := s.LLM; l.Enabled() {
		if len(l.Models) == 0 {
			return errors.New("config: llm.api_key_file is set but llm.models is empty; list the allowed models")
		}
		u, err := url.Parse(l.BaseURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("config: llm.base_url must be an https URL")
		}
		if u.Scheme == "http" {
			if h := u.Hostname(); h != "localhost" && !net.ParseIP(h).IsLoopback() {
				return errors.New("config: llm.base_url must be https unless the host is loopback")
			}
		}
		if u.User != nil {
			return errors.New("config: llm.base_url must not contain credentials; the key comes from llm.api_key_file")
		}
	}
	// also without llm.api_key_file: the limits apply to a provider saved in the dashboard too
	if r := s.UI.RefreshSeconds; r > 3600 || r > 0 && r < 5 {
		return errors.New("config: ui.refresh_seconds must be 5 to 3600, or negative for off")
	}
	if l := s.LLM; l.ProbeMinutes > 1440 {
		return errors.New("config: llm.probe_minutes must be at most 1440")
	}
	if l := s.LLM; l.MaxOutputTokens < 1 || l.DailyTokensPerHost < 1 || l.DailyTokensPerPiUser < 1 {
		return errors.New("config: llm.max_output_tokens, llm.daily_tokens_per_host and llm.daily_tokens_per_pi_user must be positive")
	}
	switch s.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("config: log_level %q must be debug, info, warn or error", s.LogLevel)
	}
	if s.AI.Commands != "recipes" && s.AI.Commands != "any" {
		return fmt.Errorf("config: ai.commands %q must be recipes or any", s.AI.Commands)
	}
	return nil
}

// AgentURL is what enroll-info reports to agents.
func (s Spec) AgentURL() string {
	if s.Agent.PublicURL != "" {
		return strings.TrimRight(s.Agent.PublicURL, "/")
	}
	host, port, err := net.SplitHostPort(s.Agent.Listen)
	if err != nil {
		return "https://" + s.Agent.Listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return "https://" + net.JoinHostPort(host, port)
}

var publicHostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)

func (r *Routing) validate() error {
	switch r.Mode {
	case "standard", "edge", "tunnel":
	default:
		return fmt.Errorf("config: routing.mode %q must be standard, edge or tunnel", r.Mode)
	}
	if r.PublicURL != "" || r.External() {
		u, err := url.Parse(r.PublicURL)
		// ASCII host only (punycode for IDN): install commands put the URL in a shell line.
		if err != nil || u.Scheme != "https" || !publicHostRe.MatchString(u.Host) || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return errors.New("config: routing.public_url must be an https URL without path or credentials (required for edge and tunnel)")
		}
		r.PublicURL = strings.TrimRight(r.PublicURL, "/")
	}
	if r.Mode == "edge" && len(r.TrustedProxies) == 0 {
		r.TrustedProxies = []string{"127.0.0.1/32", "::1/128"} // a proxy on the same host
	}
	for i, p := range r.TrustedProxies {
		p = strings.TrimSpace(p)
		if !strings.Contains(p, "/") {
			if ip := net.ParseIP(p); ip != nil && ip.To4() != nil {
				p += "/32"
			} else {
				p += "/128"
			}
		}
		if _, _, err := net.ParseCIDR(p); err != nil {
			return fmt.Errorf("config: routing.trusted_proxies: %q is not an address or CIDR", r.TrustedProxies[i])
		}
		r.TrustedProxies[i] = p
	}
	if r.Mode == "tunnel" {
		if r.Tunnel.TokenFile == "" {
			return errors.New("config: routing.tunnel.token_file is required for mode tunnel (the cloudflared tunnel token)")
		}
		if fi, err := os.Stat(r.Tunnel.TokenFile); err != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("config: routing.tunnel.token_file %q is not a readable file", r.Tunnel.TokenFile)
		}
	}
	return nil
}
