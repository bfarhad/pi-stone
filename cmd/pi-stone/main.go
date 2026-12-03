// Command pi-stone is the Pi-Stone control plane: `pi-stone serve`, `pi-stone healthcheck`, `pi-stone service ...`.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	pistone "github.com/bfarhad/pi-stone"
	"github.com/bfarhad/pi-stone/internal/config"
	"github.com/bfarhad/pi-stone/internal/server"
	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/kvstore"
	"github.com/bfarhad/pi-stone/internal/store/memstore"
	"github.com/bfarhad/pi-stone/internal/store/pgstore"
	"github.com/bfarhad/pi-stone/internal/svc"
)

// version comes from the VERSION file; commit is set at build time: -ldflags "-X main.commit=abc1234".
var (
	version = pistone.Version
	commit  = "unknown"
)

// restartReq is set when the dashboard asks the server to restart: serve stops cleanly, then main starts the
// same binary again in this process.
var restartReq atomic.Bool

func main() {
	code := run(os.Args[1:], os.Stdout, os.Stderr)
	if code == 0 && restartReq.Load() {
		code = reexec()
	}
	os.Exit(code)
}

const usage = `usage: pi-stone <command>

  serve        run the control plane (--config pi-stone.yaml; --dev uses the in-memory store, tests only)
  healthcheck  call /healthz and /readyz of a running server, exit non-zero on failure
  service      install and control the daemon (install|uninstall|start|stop|status)
  --version    print version and build info
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintf(stdout, "pi-stone %s (commit %s, %s %s/%s)\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	case "serve":
		return serve(args[1:], stderr)
	case "healthcheck":
		return healthcheck(args[1:], stdout, stderr)
	case "service":
		return svc.Run(args[1:], "pi-stone")
	}
	fmt.Fprintf(stderr, "pi-stone: unknown command %q\n\n%s", args[0], usage)
	return 2
}

func loadConfig(fs *flag.FlagSet, path *string) (*config.ServerConfig, error) {
	p := *path
	if p == "" {
		p = os.Getenv("PISTONE_CONFIG")
	}
	return config.Load(p, nil)
}

func logger(level string) (*slog.Logger, *slog.LevelVar) {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	lv := new(slog.LevelVar)
	lv.Set(l)
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: lv})), lv
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to pi-stone.yaml (or PISTONE_CONFIG)")
	dev := fs.Bool("dev", false, "use the in-memory store (tests only, state is lost on exit)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadConfig(fs, cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "pi-stone:", err)
		return 1
	}
	log, logLevel := logger(cfg.Spec.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var st store.Store
	switch {
	case *dev:
		log.Warn("--dev: in-memory store, state is lost on exit; not for production")
		st = memstore.New()
	case cfg.Spec.Database.UseKV():
		if err := os.MkdirAll(cfg.Spec.DataDir, 0o700); err != nil {
			fmt.Fprintln(stderr, "pi-stone: data dir:", err)
			return 1
		}
		path := filepath.Join(cfg.Spec.DataDir, "state.db")
		log.Info("using the embedded store", "file", path)
		kv, err := kvstore.Open(path)
		if err != nil {
			fmt.Fprintln(stderr, "pi-stone:", err)
			return 1
		}
		st = kv
	default:
		log.Info("connecting to database", "database", cfg.Spec.Database.String())
		pg, err := openPG(ctx, cfg, log)
		if err != nil {
			fmt.Fprintln(stderr, "pi-stone: database:", err)
			return 1
		}
		st = pg
	}
	defer st.Close()

	srv, err := server.New(cfg, st, server.Options{Logger: log, Version: version, Commit: commit, LogLevel: logLevel,
		Restart: func() { restartReq.Store(true); stop() }})
	if err != nil {
		fmt.Fprintln(stderr, "pi-stone:", err)
		return 1
	}
	if err := srv.Run(ctx); err != nil {
		fmt.Fprintln(stderr, "pi-stone:", err)
		return 1
	}
	if restartReq.Load() {
		log.Info("pi-stone restarting")
		return 0
	}
	log.Info("pi-stone stopped")
	return 0
}

// openPG connects and applies migrations, retrying for up to 30 s so a container can start before its database.
func openPG(ctx context.Context, cfg *config.ServerConfig, log *slog.Logger) (store.Store, error) {
	pg, err := pgstore.Open(cfg.Spec.Database.DSN())
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		mctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = pg.Migrate(mctx)
		cancel()
		if err == nil {
			return pg, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			pg.Close()
			return nil, err
		}
		log.Warn("database not ready, retrying", "err", "migrate failed")
		time.Sleep(2 * time.Second)
	}
}

func healthcheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to pi-stone.yaml (or PISTONE_CONFIG)")
	base := fs.String("url", "", "base URL of the operator listener (default: from config)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *base == "" {
		cfg, err := loadConfig(fs, cfgPath)
		if err != nil {
			fmt.Fprintln(stderr, "pi-stone healthcheck:", err)
			return 1
		}
		host, port, _ := net.SplitHostPort(cfg.Spec.Operator.Listen)
		if host == "" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
		}
		scheme := "http"
		if cfg.Spec.Operator.TLS.Enabled() {
			scheme = "https"
		}
		*base = scheme + "://" + net.JoinHostPort(host, port)
	}
	// Only /healthz and /readyz are called and they carry no secrets, so a self-signed or
	// internal-CA operator certificate is accepted without verification.
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for _, p := range []string{"/healthz", "/readyz"} {
		resp, err := client.Get(*base + p)
		if err != nil {
			fmt.Fprintf(stderr, "pi-stone healthcheck: %s: %v\n", p, err)
			return 1
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(stderr, "pi-stone healthcheck: %s: status %d\n", p, resp.StatusCode)
			return 1
		}
	}
	fmt.Fprintln(stdout, "ok")
	return 0
}
