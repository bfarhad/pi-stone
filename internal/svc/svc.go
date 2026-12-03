// Package svc installs and controls pi-stone and pi-stone-agent as daemons: a systemd unit on Linux, a
// launchd job on macOS, an rc.d script on FreeBSD (system-wide only). Text generation is pure (see unit.go); this file does the I/O.
package svc

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

const unsupported = "not supported in v0.1"

// Run handles `<prog> service <args...>`: args are what follows the word "service", that is
// install|uninstall|start|stop|status [--print] [--config PATH] [--user]. It returns the exit code.
func Run(args []string, prog string) int {
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	return (&runner{
		goos: runtime.GOOS, prog: prog, exe: exe, home: home, uid: os.Getuid(),
		out: os.Stdout, errw: os.Stderr, exec: execCmd,
	}).run(args)
}

func execCmd(out, errw io.Writer, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = out, errw
	return c.Run()
}

type runner struct {
	goos, prog, exe, home string
	uid                   int
	out, errw             io.Writer
	exec                  func(out, errw io.Writer, name string, args ...string) error
}

const usage = "usage: %s service install|uninstall|start|stop|status [--print] [--config PATH] [--user]\n"

func (r *runner) run(args []string) int {
	if r.goos != "linux" && r.goos != "darwin" && r.goos != "freebsd" {
		fmt.Fprintln(r.errw, unsupported)
		return 1
	}
	if len(args) > 0 && args[0] == "service" {
		args = args[1:]
	}
	if len(args) == 0 {
		fmt.Fprintf(r.errw, usage, r.prog)
		return 2
	}
	cmd := args[0]
	fs := flag.NewFlagSet("service "+cmd, flag.ContinueOnError)
	fs.SetOutput(r.errw)
	print := fs.Bool("print", false, "print the definition and do nothing else (install only)")
	config := fs.String("config", "", "config file the service starts with")
	user := fs.Bool("user", false, "per-user service instead of system-wide")
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(r.errw, usage, r.prog)
		return 2
	}
	if r.prog != "pi-stone" && r.prog != "pi-stone-agent" {
		fmt.Fprintf(r.errw, "error: unknown program %q\n", r.prog)
		return 2
	}
	if *user && r.goos == "freebsd" {
		fmt.Fprintln(r.errw, "error: --user is not supported on FreeBSD")
		return 2
	}
	if *print && cmd != "install" {
		fmt.Fprintln(r.errw, "error: --print only applies to install")
		return 2
	}
	switch cmd {
	case "install", "uninstall", "start", "stop", "status":
	default:
		fmt.Fprintf(r.errw, "error: unknown service command %q\n", cmd)
		fmt.Fprintf(r.errw, usage, r.prog)
		return 2
	}

	cfg := *config
	if cfg == "" {
		cfg = DefaultConfig(r.prog, *user, r.home)
	} else if abs, err := filepath.Abs(cfg); err == nil {
		cfg = abs
	}
	spec := Spec{Prog: r.prog, Exe: r.exe, Config: cfg, User: *user, Log: r.logPath(*user)}
	path := DefinitionPath(r.goos, r.prog, *user, r.home)

	var err error
	switch {
	case cmd == "install" && *print:
		fmt.Fprint(r.out, r.text(spec))
	case cmd == "install":
		err = r.install(spec, path)
	case cmd == "uninstall":
		err = r.uninstall(path, *user)
	default:
		err = r.control(cmd, path, *user)
	}
	if err != nil {
		fmt.Fprintf(r.errw, "error: %v\n", err)
		return 1
	}
	return 0
}

func (r *runner) text(s Spec) string {
	switch r.goos {
	case "darwin":
		return LaunchdPlist(s)
	case "freebsd":
		return RCScript(s)
	}
	return SystemdUnit(s)
}

// DefaultConfig is the config path used when --config is not given.
func DefaultConfig(prog string, user bool, home string) string {
	if user {
		return filepath.Join(home, ".config", "pi-stone", prog+".yaml")
	}
	return "/etc/pi-stone/" + prog + ".yaml"
}

// DefinitionPath is where the unit or plist is written.
func DefinitionPath(goos, prog string, user bool, home string) string {
	if goos == "darwin" {
		if user {
			return filepath.Join(home, "Library", "LaunchAgents", Label(prog)+".plist")
		}
		return "/Library/LaunchDaemons/" + Label(prog) + ".plist"
	}
	if goos == "freebsd" {
		return "/usr/local/etc/rc.d/" + RCName(prog)
	}
	if user {
		return filepath.Join(home, ".config", "systemd", "user", prog+".service")
	}
	return "/etc/systemd/system/" + prog + ".service"
}

func (r *runner) logPath(user bool) string {
	if user {
		return filepath.Join(r.home, "Library", "Logs", r.prog+".log")
	}
	return "/var/log/" + r.prog + ".log"
}

func (r *runner) unit() string { return r.prog + ".service" }

func (r *runner) domain(user bool) string {
	if user {
		return fmt.Sprintf("gui/%d", r.uid)
	}
	return "system"
}

func (r *runner) sh(name string, args ...string) error {
	fmt.Fprintf(r.errw, "+ %s %v\n", name, args)
	return r.exec(r.out, r.errw, name, args...)
}

func (r *runner) systemctl(user bool, args ...string) error {
	if user {
		args = append([]string{"--user"}, args...)
	}
	return r.sh("systemctl", args...)
}

func (r *runner) install(s Spec, path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if r.goos == "freebsd" {
		mode = 0o755 // rc.d runs the script
	}
	if err := os.WriteFile(path, []byte(r.text(s)), mode); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil { // WriteFile keeps the mode of a file that exists
		return err
	}
	fmt.Fprintf(r.out, "wrote %s\n", path)
	if r.goos == "freebsd" {
		if err := r.sh("sysrc", RCName(r.prog)+"_enable=YES"); err != nil {
			return err
		}
		fmt.Fprintf(r.out, "start it with: %s service start\n", r.prog)
		return nil
	}
	if r.goos == "darwin" {
		fmt.Fprintf(r.out, "start it with: %s service start\n", r.prog)
		return nil
	}
	if err := r.systemctl(s.User, "daemon-reload"); err != nil {
		return err
	}
	if err := r.systemctl(s.User, "enable", r.unit()); err != nil {
		return err
	}
	fmt.Fprintf(r.out, "start it with: %s service start\n", r.prog)
	return nil
}

func (r *runner) uninstall(path string, user bool) error {
	switch r.goos {
	case "darwin":
		_ = r.sh("launchctl", "bootout", r.domain(user)+"/"+Label(r.prog)) // not loaded is fine
	case "freebsd":
		_ = r.sh("service", RCName(r.prog), "stop")
		_ = r.sh("sysrc", "-x", RCName(r.prog)+"_enable")
	default:
		_ = r.systemctl(user, "stop", r.unit())
		_ = r.systemctl(user, "disable", r.unit())
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if r.goos == "linux" {
		return r.systemctl(user, "daemon-reload")
	}
	return nil
}

func (r *runner) control(cmd, path string, user bool) error {
	if r.goos == "freebsd" {
		return r.sh("service", RCName(r.prog), cmd)
	}
	if r.goos == "darwin" {
		target := r.domain(user) + "/" + Label(r.prog)
		switch cmd {
		case "start":
			return r.sh("launchctl", "bootstrap", r.domain(user), path)
		case "stop":
			return r.sh("launchctl", "bootout", target)
		default:
			return r.sh("launchctl", "print", target)
		}
	}
	if cmd == "status" {
		return r.systemctl(user, "status", "--no-pager", r.unit())
	}
	return r.systemctl(user, cmd, r.unit())
}
