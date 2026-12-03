// Command pi-stone-agent is the Pi-Stone agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	pistone "github.com/bfarhad/pi-stone"
	"github.com/bfarhad/pi-stone/internal/agent"
	"github.com/bfarhad/pi-stone/internal/svc"
)

// version comes from the VERSION file; commit is set with -ldflags "-X main.commit=...".
var (
	version = pistone.Version
	commit  = "unknown"
)

const usage = `usage:
  pi-stone-agent enroll --server URL (--token T | --token-file F) (--ca-pin sha256:HEX | --insecure-first-contact) --state-dir DIR [--ca-file PEM]
  pi-stone-agent run --config agent.yaml
  pi-stone-agent service ...
  pi-stone-agent --version`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	agent.Version = version
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(stdout, nil))
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintf(stdout, "pi-stone-agent %s (commit %s, %s/%s, %s)\n", version, commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "enroll":
		return cmdEnroll(args[1:], log, stderr)
	case "run":
		return cmdRun(args[1:], log, stderr)
	case "service":
		return svc.Run(args, "pi-stone-agent")
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
}

func cmdEnroll(args []string, log *slog.Logger, stderr io.Writer) int {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := agent.EnrollOptions{Log: log}
	var tokenFile string
	fs.StringVar(&o.Server, "server", "", "agent API URL, https://host:port")
	fs.StringVar(&o.Token, "token", "", "enrollment token (prefer --token-file: arguments show in the process list)")
	fs.StringVar(&tokenFile, "token-file", os.Getenv("PISTONE_ENROLL_TOKEN_FILE"), "file holding the enrollment token")
	fs.StringVar(&o.CAPin, "ca-pin", "", "sha256:<hex> of the server CA certificate (DER)")
	fs.StringVar(&o.CAFile, "ca-file", "", "optional CA PEM, its hash must equal --ca-pin")
	fs.BoolVar(&o.InsecureFirstContact, "insecure-first-contact", false, "do not verify the server at first contact (man-in-the-middle risk)")
	fs.StringVar(&o.StateDir, "state-dir", os.Getenv("PISTONE_STATE_DIR"), "state directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if o.Token == "" && tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			fmt.Fprintln(stderr, "pi-stone-agent enroll:", err)
			return 1
		}
		o.Token = strings.TrimSpace(string(b))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := agent.Enroll(ctx, o); err != nil {
		fmt.Fprintln(stderr, "pi-stone-agent enroll:", err)
		return 1
	}
	return 0
}

func cmdRun(args []string, log *slog.Logger, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "agent.yaml", "agent config file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "pi-stone-agent run:", err)
		return 1
	}
	// The path is taken now: after a self-update it holds the new binary, while /proc/self/exe follows the old one.
	exe, xerr := os.Executable()
	if xerr == nil {
		exe, xerr = filepath.EvalSymlinks(exe)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = agent.Run(ctx, cfg, log)
	if errors.Is(err, agent.ErrRestart) {
		if xerr == nil {
			xerr = agent.Reexec(exe) // returns only on failure
		}
		fmt.Fprintln(stderr, "pi-stone-agent run: restart after self-update failed:", xerr)
		return 1 // a service manager restarts it with the new binary
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "pi-stone-agent run:", err)
		return 1
	}
	return 0
}
