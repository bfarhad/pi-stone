// pi-stonectl is a thin command-line client for the Pi-Stone operator REST API.
// It adds no logic of its own: it builds a request, prints the response, and
// exits non-zero when the API returns an error.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	pistone "github.com/bfarhad/pi-stone"
)

// version comes from the VERSION file; commit is set with -ldflags "-X main.commit=...".
var (
	version = pistone.Version
	commit  = "unknown"
)

const usage = `usage: pi-stonectl [global flags] <command> [args]

global flags (also accepted after the command):
  --server URL        operator API (env PISTONE_SERVER, default http://127.0.0.1:8080)
  --token T           bearer token (env PISTONE_TOKEN); prefer --token-file
  --token-file PATH   file holding the token (env PISTONE_TOKEN_FILE)
  --ca-file PATH      PEM CA bundle to trust for https
  -o json|yaml|table  output format (default table)

commands:
  host list [--limit N] [--cursor C] [--label K=V] | get ID | revoke ID | approve ID | delete ID
  host update ID [--name N] [--label K=V]... [--no-labels] [--notes TEXT]
  enroll-token create [--ttl 1h] [--uses N] [--label K=V]... [--approval manual] | list | delete ID
  enroll-info
  install-link create [--ttl 1h] [--label K=V]... [--approval manual] [--with-pi]
  recipe apply -f FILE | list | get NAME [--version N] | promote NAME --version N --to STATE
  recipe export NAME [--version N] [-f FILE]   the stored YAML, for recipe apply -f on this or another server
  recipe export --all [-f FILE]                every recipe and scaffold (latest version) in one file, split by ---
  job create --recipe R --host ID... [--version N] [--phase check|apply] [--param K=V]... [--dry-run] [--plan] [--yes] [--ttl 15m]
                 [--at TIME|WAIT [--every 24h] [--name N]]   schedule it instead of running now
  schedule list | pause ID | resume ID | delete ID
  job get ID | list [--host ID] [--state S] [--limit N] [--cursor C] | cancel ID
  ai run --host ID (--prompt TEXT | --prompt-file F) [--model M] [--recipe]
  ai list [--host ID] [--state S] [--limit N] | get ID | events ID [--after N] | cancel ID
  ai approve RUN PROPOSAL [--yes] | reject RUN PROPOSAL
  ai draft save RUN DRAFT | discard RUN DRAFT
  llm show | test | remove
  llm set --models M,M [--preset openrouter|custom|ollama] [--base-url URL] [--key-file F|-] [--max-output-tokens N] [--daily-tokens N]
  audit verify
  token create --name NAME | list | revoke ID | rename ID NAME
  user list | create NAME --password-file F | rename ID NAME | password ID --password-file F | delete ID
  --version
`

type usageErr string

// flagErr marks an error the flag package already printed.
type flagErr struct{ error }

func (e flagErr) Unwrap() error { return e.error }

func (e usageErr) Error() string { return string(e) }

type cli struct {
	out, errw io.Writer
	in        io.Reader
	env       func(string) string

	server, token, tokenFile, caFile, output string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}

func run(args []string, in io.Reader, out, errw io.Writer, env func(string) string) int {
	c := &cli{out: out, errw: errw, in: in, env: env}
	c.server = firstNonEmpty(env("PISTONE_SERVER"), "http://127.0.0.1:8080")
	c.token = env("PISTONE_TOKEN")
	c.tokenFile = env("PISTONE_TOKEN_FILE")
	c.output = "table"

	if len(args) > 0 && (args[0] == "--version" || args[0] == "-version" || args[0] == "version") {
		fmt.Fprintf(out, "pi-stonectl %s (commit %s, %s, %s/%s)\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	}
	fs := c.flags("pi-stonectl")
	if err := fs.Parse(args); err != nil {
		return c.fail(flagErr{err})
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprint(errw, usage)
		return 2
	}
	key := rest[0]
	n := 1
	if rest[0] != "enroll-info" {
		if len(rest) < 2 {
			return c.fail(usageErr("missing subcommand for " + rest[0]))
		}
		key, n = rest[0]+" "+rest[1], 2
		if key == "ai draft" && len(rest) > 2 { // the one three-word command
			key, n = key+" "+rest[2], 3
		}
	}
	h, ok := commands[key]
	if !ok {
		return c.fail(usageErr("unknown command: " + strings.Join(rest[:n], " ")))
	}
	return c.fail(h(c, rest[n:]))
}

// fail prints err (if any) and returns the exit code: 0 ok, 2 usage, 1 anything else.
func (c *cli) fail(err error) int {
	var u usageErr
	var f flagErr
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &f):
		return 2
	case errors.As(err, &u):
		fmt.Fprintf(c.errw, "error: %s\nrun 'pi-stonectl' with no arguments for usage\n", err)
		return 2
	}
	fmt.Fprintf(c.errw, "error: %s\n", err)
	return 1
}

// flags returns a FlagSet with the global flags bound to c; current values are the defaults so
// a flag given before the command survives the second parse after it.
func (c *cli) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.errw)
	// The default help prints flag defaults, which would include a token taken from the environment.
	fs.Usage = func() { fmt.Fprint(c.errw, usage) }
	fs.StringVar(&c.server, "server", c.server, "operator API URL")
	fs.StringVar(&c.token, "token", c.token, "bearer token")
	fs.StringVar(&c.tokenFile, "token-file", c.tokenFile, "file holding the bearer token")
	fs.StringVar(&c.caFile, "ca-file", c.caFile, "PEM CA bundle")
	fs.StringVar(&c.output, "o", c.output, "output format: json, yaml or table")
	return fs
}

// parse parses flags that may appear before or after positional arguments and requires
// exactly want positionals.
func parse(fs *flag.FlagSet, args []string, want int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, flagErr{err}
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) != want {
		return nil, usageErr(fmt.Sprintf("%s: want %d argument(s), got %d", fs.Name(), want, len(pos)))
	}
	return pos, nil
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func kv(list []string) (map[string]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	m := make(map[string]string, len(list))
	for _, s := range list {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, usageErr(fmt.Sprintf("want K=V, got %q", s))
		}
		m[k] = v
	}
	return m, nil
}

func seconds(d time.Duration) int { return int(d / time.Second) }

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
