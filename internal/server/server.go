// Package server is the Pi-Stone control plane: operator API, agent API and job engine.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bfarhad/pi-stone/internal/audit"
	"github.com/bfarhad/pi-stone/internal/config"
	"github.com/bfarhad/pi-stone/internal/sign"
	"github.com/bfarhad/pi-stone/internal/store"
)

// Options are test and wiring hooks. Zero values use production defaults.
type Options struct {
	Logger         *slog.Logger
	Now            func() time.Time
	PollTimeout    time.Duration  // default: config agent.poll_timeout_seconds (25 s)
	SweepInterval  time.Duration  // default 5 s
	ThrottleMax    int            // failed enrollments or auths per address per window, default 10
	ThrottleWindow time.Duration  // default 1 minute
	PasswordRounds int            // PBKDF2 rounds for new passwords, default 600000; tests lower it
	Version        string         // build version shown by GET /v1/version and the dashboard; empty means "dev"
	Commit         string         // git commit of the build; empty means "unknown"
	LogLevel       *slog.LevelVar // the logger's level, so a stored log_level setting applies at once; nil: not live
	Restart        func()         // stops the server so the binary starts again; nil: no restart from the dashboard
}

type Server struct {
	cfg          *config.ServerConfig
	st           store.Store
	lastRunPurge time.Time  // last AI run retention purge
	runMu        sync.Mutex // serialises AI run creation per server
	piFetch      piFetches  // open pi transcript fetches
	log          *slog.Logger
	now          func() time.Time
	opts         Options

	trust    atomic.Pointer[trust] // CAs and server certificate; replaced whole by reissue and rotation steps
	caMu     sync.Mutex            // serialises reissue and rotation steps
	caSeenMu sync.Mutex
	caSeen   map[string]caSeen // host id -> what its last poll showed; rebuilt from polls after a restart
	signPriv ed25519.PrivateKey
	signPub  ed25519.PublicKey
	keyID    string
	audit    *audit.Log

	pollTimeout  time.Duration
	pollInterval time.Duration

	dummy     dummy
	pwRounds  int
	llm       atomic.Pointer[llmGateway] // nil gateway: no provider (settings or spec.llm)
	prov      atomic.Pointer[providerState]
	probes    probeStore
	provMu    sync.Mutex
	hub       *hub
	vault     *vault
	enrollTh  *throttle
	installTh *throttle
	distMu    sync.Mutex
	distSums  map[string]distSum
	authTh    *throttle
	mcpTh     *throttle    // MCP tool calls per token
	mcpOn     atomic.Bool  // mcp.enabled, changeable at run time
	aiAny     atomic.Bool  // ai.commands is any: pi may run shell commands it writes, changeable at run time
	uiRefresh atomic.Int64 // ui.refresh_seconds, changeable at run time; the dashboard reads it from GET /v1/version
	setMu     sync.Mutex   // serialises settings writes
	tunnel    tunnelState
	live      liveState // running job output and agent warnings, in memory
	cve       cveState  // advisories of pending updates (cve.osv)
	usedMu    sync.Mutex
	used      map[string]time.Time // token or user id -> last time its last-used stamp was written

	opHandler http.Handler
	agHandler http.Handler

	closing   chan struct{}
	closeOnce sync.Once
}

// New prepares the data directory (CA, server certificate, signing key, bootstrap token), recovers
// expired jobs and builds the HTTP handlers. It does not listen.
func New(cfg *config.ServerConfig, st store.Store, opts Options) (*Server, error) {
	s := &Server{cfg: cfg, st: st, opts: opts, now: opts.Now, log: opts.Logger, closing: make(chan struct{}),
		hub: newHub(), vault: newVault()}
	s.cve.init()
	if s.now == nil {
		s.now = time.Now
	}
	if s.log == nil {
		s.log = slog.New(slog.NewJSONHandler(os.Stdout, nil))
	}
	if s.pwRounds = opts.PasswordRounds; s.pwRounds == 0 {
		s.pwRounds = pwRounds
	}
	s.pollTimeout = time.Duration(cfg.Spec.Agent.PollTimeoutSeconds) * time.Second
	if opts.PollTimeout > 0 {
		s.pollTimeout = opts.PollTimeout
	}
	s.pollInterval = time.Duration(cfg.Spec.Agent.PollIntervalSeconds) * time.Second
	max, win := opts.ThrottleMax, opts.ThrottleWindow
	if max == 0 {
		max = 10
	}
	if win == 0 {
		win = time.Minute
	}
	s.enrollTh, s.authTh = newThrottle(max, win, s.now), newThrottle(max, win, s.now)
	s.mcpTh = newThrottle(mcpCallsPerMin, time.Minute, s.now)
	s.mcpOn.Store(cfg.Spec.MCP.Enabled)
	s.aiAny.Store(cfg.Spec.AI.Commands == "any")
	s.uiRefresh.Store(int64(cfg.Spec.UI.RefreshSeconds))
	s.installTh = newThrottle(30, time.Minute, s.now) // every install request counts: the endpoints are public
	s.audit = audit.New(st)
	s.audit.Now = s.now

	dir := cfg.Spec.DataDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	t, err := loadTrust(dir, s.serverSANs(), s.now())
	if err != nil {
		return nil, err
	}
	s.trust.Store(t)
	s.caSeen = map[string]caSeen{}
	if s.signPriv, err = loadOrCreateSigningKey(filepath.Join(dir, "signing.key")); err != nil {
		return nil, err
	}
	s.signPub = s.signPriv.Public().(ed25519.PublicKey)
	s.keyID = sign.KeyID(s.signPub)

	ctx := context.Background()
	if err := s.bootstrapToken(ctx); err != nil {
		return nil, err
	}
	if err := s.bootstrapUser(ctx); err != nil {
		return nil, err
	}
	if err := s.Sweep(ctx); err != nil { // recovery: expire jobs that ran out while the server was down
		return nil, err
	}
	p, err := loadProvider(dir)
	if err != nil {
		return nil, fmt.Errorf("llm provider settings: %w", err)
	}
	s.prov.Store(p)
	g, err := newLLMGateway(s, s.llmEff())
	if err != nil {
		return nil, fmt.Errorf("llm gateway: %w", err)
	}
	s.llm.Store(g)
	s.opHandler = s.realClient(s.logging("operator", s.operatorMux()))
	s.agHandler = s.logging("agent", s.agentMux())
	return s, nil
}

func (s *Server) serverSANs() []string { return certSANs(&s.cfg.Spec) }

// certSANs are the names of the agent API certificate for a config.
func certSANs(sp *config.Spec) []string {
	sans := []string{"localhost", "127.0.0.1", "::1"}
	if h, _, err := net.SplitHostPort(sp.Agent.Listen); err == nil && h != "" && h != "0.0.0.0" && h != "::" {
		sans = append(sans, h)
	}
	if u, err := url.Parse(sp.AgentURL()); err == nil && u.Hostname() != "" {
		sans = append(sans, u.Hostname())
	}
	sans = append(sans, sp.ServerCertSANs...)
	var out []string
	seen := map[string]bool{}
	for _, v := range sans {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func loadOrCreateSigningKey(path string) (ed25519.PrivateKey, error) {
	if st, err := os.Stat(path); err == nil {
		if st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("signing key %s must be mode 0600, is %o", path, st.Mode().Perm())
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("signing key %s is not PEM", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		priv, ok := k.(ed25519.PrivateKey)
		if !ok {
			return nil, errors.New("signing key is not ed25519")
		}
		return priv, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

// bootstrapToken creates the first admin token when the database has none and writes it to
// <data_dir>/bootstrap-token (0600). The value is never logged.
func (s *Server) bootstrapToken(ctx context.Context) error {
	n, err := s.st.CountTokens(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	val := newSecret("isk_")
	path := s.BootstrapTokenPath()
	if err := os.WriteFile(path, []byte(val+"\n"), 0o600); err != nil {
		return fmt.Errorf("write bootstrap token: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	t := store.Token{ID: newID("tok_", 8), Name: "bootstrap", Hash: hashSecret(val), Created: s.now().UTC().Truncate(time.Microsecond)}
	if err := s.st.CreateToken(ctx, t); err != nil {
		return err
	}
	if _, err := s.audit.Append(ctx, "system", "token.bootstrap", "token:"+t.ID, map[string]any{"id": t.ID, "name": t.Name}); err != nil {
		return err
	}
	s.log.Info("bootstrap operator token created", "file", path)
	return nil
}

// ---- accessors for wiring and tests

func (s *Server) OperatorHandler() http.Handler { return s.opHandler }
func (s *Server) AgentHandler() http.Handler    { return s.agHandler }
func (s *Server) BootstrapTokenPath() string {
	return filepath.Join(s.cfg.Spec.DataDir, "bootstrap-token")
}
func (s *Server) CAFingerprint() string               { return s.tr().active.Fingerprint() }
func (s *Server) CAPEM() []byte                       { return s.tr().bundle }
func (s *Server) SigningPublicKey() ed25519.PublicKey { return s.signPub }
func (s *Server) SigningKeyID() string                { return s.keyID }

// AgentTLSConfig is the agent listener configuration: server certificate from the internal CA and a
// client certificate verified against the trusted CAs when presented (the enroll endpoint needs none; every
// other agent endpoint rejects a missing certificate with 401). Each handshake uses the current trust, so a
// reissue or rotation step needs no restart.
func (s *Server) AgentTLSConfig() *tls.Config {
	conf := func() *tls.Config {
		t := s.tr()
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{t.server}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: t.pool}
	}
	c := conf()
	c.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return conf(), nil }
	return c
}

func (s *Server) operatorTLSConfig() (*tls.Config, error) {
	t := s.cfg.Spec.Operator.TLS
	switch {
	case t.InternalCA:
		return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &s.tr().server, nil }}, nil
	case t.CertFile != "":
		kp, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("operator tls: %w", err)
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{kp}}, nil
	}
	return nil, nil
}

// Run listens on the configured addresses and serves until ctx is cancelled, then shuts down
// gracefully (in-flight requests get up to 5 seconds, long polls end at once).
func (s *Server) Run(ctx context.Context) error {
	opLn, err := net.Listen("tcp", s.cfg.Spec.Operator.Listen)
	if err != nil {
		return err
	}
	agLn, err := net.Listen("tcp", s.cfg.Spec.Agent.Listen)
	if err != nil {
		opLn.Close()
		return err
	}
	return s.Serve(ctx, opLn, agLn)
}

// Serve is Run on existing listeners (the agent listener is always wrapped in TLS).
func (s *Server) Serve(ctx context.Context, opLn, agLn net.Listener) error {
	if tc, err := s.operatorTLSConfig(); err != nil {
		return err
	} else if tc != nil {
		opLn = tls.NewListener(opLn, tc)
	}
	agLn = tls.NewListener(agLn, s.AgentTLSConfig())
	mk := func(h http.Handler) *http.Server {
		return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	}
	opSrv, agSrv := mk(s.opHandler), mk(s.agHandler)

	errc := make(chan error, 2)
	go func() { errc <- opSrv.Serve(opLn) }()
	go func() { errc <- agSrv.Serve(agLn) }()
	if err := s.seedBuiltins(ctx); err != nil {
		s.log.Error("built-in recipes not stored", "err", err.Error())
	}
	go s.sweeper(ctx)
	go s.prober(ctx)
	go s.cveLoop(ctx)
	if s.cfg.Spec.Routing.Mode == "tunnel" {
		tctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); s.runTunnel(tctx) }()
		defer func() { stop(); <-done }() // never leave cloudflared running after the server
	}
	s.log.Info("pi-stone listening", "operator", opLn.Addr().String(), "agent", agLn.Addr().String(), "ca_sha256", s.CAFingerprint())

	var serr error
	select {
	case <-ctx.Done():
	case serr = <-errc:
	}
	s.Close()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = opSrv.Shutdown(sctx)
	_ = agSrv.Shutdown(sctx)
	if serr != nil && !errors.Is(serr, http.ErrServerClosed) {
		return serr
	}
	return nil
}

// Close ends open long polls. It is called by Serve on shutdown.
func (s *Server) Close() { s.closeOnce.Do(func() { close(s.closing) }) }

func (s *Server) sweeper(ctx context.Context) {
	iv := s.opts.SweepInterval
	if iv == 0 {
		iv = 5 * time.Second
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Sweep(ctx); err != nil {
				s.log.Error("sweep failed", "err", err.Error())
			}
		}
	}
}
