package svc

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("%s differs from golden:\n%s", name, got)
	}
}

func TestUnitGolden(t *testing.T) {
	server := Spec{Prog: "pi-stone", Exe: "/usr/local/bin/pi-stone", Config: "/etc/pi-stone/pi-stone.yaml", Log: "/var/log/pi-stone.log"}
	agent := Spec{Prog: "pi-stone-agent", Exe: "/usr/local/bin/pi-stone-agent", Config: "/etc/pi-stone/pi-stone-agent.yaml", Log: "/var/log/pi-stone-agent.log"}
	userAgent := Spec{Prog: "pi-stone-agent", Exe: "/Users/me/My Apps/pi-stone-agent", Config: "/Users/me/.config/pi-stone/pi-stone-agent.yaml", User: true, Log: "/Users/me/Library/Logs/pi-stone-agent.log"}
	userServer := server
	userServer.User = true
	golden(t, "pi-stone.service", SystemdUnit(server))
	golden(t, "pi-stone-agent.service", SystemdUnit(agent))
	golden(t, "pi-stone-user.service", SystemdUnit(userServer))
	golden(t, "pi-stone.plist", LaunchdPlist(server))
	golden(t, "pi-stone-agent-user.plist", LaunchdPlist(userAgent))
	golden(t, "pi_stone_agent.rc", RCScript(agent))
}

// FreeBSD: an rc.d script enabled with sysrc, controlled with service(8); per-user services are refused.
func TestFreeBSD(t *testing.T) {
	r, out, _, calls := newRunner("freebsd", t.TempDir())
	if code := r.run([]string{"install", "--print", "--config", "/etc/pi-stone/a b.yaml"}); code != 0 || !strings.Contains(out.String(), `'/etc/pi-stone/a b.yaml'`) {
		t.Fatalf("print: %d %q", code, out.String())
	}
	if !strings.Contains(out.String(), "_env:=PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin") {
		t.Error("rc script leaves /usr/local/bin off the PATH: bash from pkg is not found")
	}
	if code := r.run([]string{"install", "--user"}); code != 2 {
		t.Fatalf("--user: exit %d", code)
	}
	for _, c := range []string{"start", "stop", "status"} {
		if code := r.run([]string{c}); code != 0 {
			t.Fatalf("%s: exit %d", c, code)
		}
	}
	want := []call{{"service", "pi_stone start"}, {"service", "pi_stone stop"}, {"service", "pi_stone status"}}
	for i, w := range want {
		if i >= len(*calls) || (*calls)[i] != w {
			t.Errorf("calls = %v, want %v", *calls, want)
			break
		}
	}
	if got := DefinitionPath("freebsd", "pi-stone-agent", false, "/h"); got != "/usr/local/etc/rc.d/pi_stone_agent" {
		t.Error(got)
	}
}

// The properties the spec requires, independent of the golden text.
func TestUnitProperties(t *testing.T) {
	u := SystemdUnit(Spec{Prog: "pi-stone", Exe: "/x/pi-stone", Config: "/c.yaml"})
	for _, w := range []string{"Restart=on-failure", "NoNewPrivileges=true", "ProtectSystem=strict", "StateDirectory=pi-stone", "ExecStart=/x/pi-stone serve --config /c.yaml"} {
		if !strings.Contains(u, w) {
			t.Errorf("pi-stone unit lacks %q", w)
		}
	}
	if p := SystemdUnit(Spec{Prog: "pi-stone-agent", Exe: "/x/pi-stone-agent", Config: "/c.yaml"}); strings.Contains(p, "ProtectSystem") || strings.Contains(p, "NoNewPrivileges") || !strings.Contains(p, "PrivateTmp=true") {
		t.Errorf("pi-stone-agent unit hardening wrong (no NoNewPrivileges: it breaks rpm scriptlets under SELinux):\n%s", p)
	}
	if p := SystemdUnit(Spec{Prog: "pi-stone-agent", Exe: "/x/pi-stone-agent", Config: "/c.yaml", User: true}); !strings.Contains(p, "NoNewPrivileges=true") {
		t.Errorf("per-user agent unit lost NoNewPrivileges:\n%s", p)
	}
	if !strings.Contains(SystemdUnit(Spec{Prog: "pi-stone-agent", Exe: "/x y/pi-stone-agent", Config: "/c.yaml"}), `ExecStart="/x y/pi-stone-agent" run`) {
		t.Error("systemd unit does not quote a path with a space")
	}
	if !strings.Contains(LaunchdPlist(Spec{Prog: "pi-stone", Exe: "/x/a&b", Config: "/c"}), "/x/a&amp;b") {
		t.Error("plist does not escape XML")
	}
}

type call struct{ name, args string }

func newRunner(goos string, home string) (*runner, *bytes.Buffer, *bytes.Buffer, *[]call) {
	var out, errw bytes.Buffer
	var calls []call
	r := &runner{
		goos: goos, prog: "pi-stone", exe: "/usr/local/bin/pi-stone", home: home, uid: 501,
		out: &out, errw: &errw,
		exec: func(_, _ io.Writer, name string, args ...string) error {
			calls = append(calls, call{name, strings.Join(args, " ")})
			return nil
		},
	}
	return r, &out, &errw, &calls
}

func TestUnsupportedOS(t *testing.T) {
	for _, goos := range []string{"windows", "openbsd"} {
		r, out, errw, calls := newRunner(goos, t.TempDir())
		if code := r.run([]string{"install"}); code == 0 {
			t.Errorf("%s: exit 0", goos)
		}
		if strings.TrimSpace(errw.String()) != "not supported in v0.1" || out.Len() != 0 || len(*calls) != 0 {
			t.Errorf("%s: err=%q out=%q calls=%v", goos, errw.String(), out.String(), *calls)
		}
	}
}

func TestPrintWritesNothing(t *testing.T) {
	home := t.TempDir()
	for _, goos := range []string{"linux", "darwin"} {
		r, out, _, calls := newRunner(goos, home)
		if code := r.run([]string{"install", "--print", "--config", "/etc/pi-stone/pi-stone.yaml"}); code != 0 {
			t.Fatalf("%s: exit %d", goos, code)
		}
		if !strings.Contains(out.String(), "/etc/pi-stone/pi-stone.yaml") || len(*calls) != 0 {
			t.Errorf("%s: out=%q calls=%v", goos, out.String(), *calls)
		}
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Errorf("--print wrote files: %v", entries)
	}
}

func TestInstallUserLinux(t *testing.T) {
	home := t.TempDir()
	r, _, _, calls := newRunner("linux", home)
	if code := r.run([]string{"install", "--user", "--config", "/tmp/s.yaml"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, err := os.ReadFile(filepath.Join(home, ".config/systemd/user/pi-stone.service"))
	if err != nil || !strings.Contains(string(b), "ExecStart=/usr/local/bin/pi-stone serve --config /tmp/s.yaml") {
		t.Fatalf("unit: %v %q", err, b)
	}
	want := []call{{"systemctl", "--user daemon-reload"}, {"systemctl", "--user enable pi-stone.service"}}
	if len(*calls) != 2 || (*calls)[0] != want[0] || (*calls)[1] != want[1] {
		t.Errorf("calls = %v", *calls)
	}
}

func TestInstallUserDarwinThenControl(t *testing.T) {
	home := t.TempDir()
	r, _, _, calls := newRunner("darwin", home)
	if code := r.run([]string{"service", "install", "--user", "--config", "/tmp/s.yaml"}); code != 0 {
		t.Fatalf("install exit %d", code)
	}
	plist := filepath.Join(home, "Library/LaunchAgents/com.pi-stone.pi-stone.plist")
	if _, err := os.Stat(plist); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"start", "stop", "status"} {
		r.run([]string{c, "--user"})
	}
	want := []call{
		{"launchctl", "bootstrap gui/501 " + plist},
		{"launchctl", "bootout gui/501/com.pi-stone.pi-stone"},
		{"launchctl", "print gui/501/com.pi-stone.pi-stone"},
	}
	for i, w := range want {
		if i >= len(*calls) || (*calls)[i] != w {
			t.Errorf("call %d = %v, want %v", i, *calls, w)
		}
	}
	if code := r.run([]string{"uninstall", "--user"}); code != 0 {
		t.Fatalf("uninstall exit %d", code)
	}
	if _, err := os.Stat(plist); !os.IsNotExist(err) {
		t.Error("plist not removed")
	}
}

func TestSystemControlLinux(t *testing.T) {
	r, _, _, calls := newRunner("linux", t.TempDir())
	for _, c := range []string{"start", "stop", "status"} {
		if code := r.run([]string{c}); code != 0 {
			t.Fatalf("%s: exit %d", c, code)
		}
	}
	want := []call{
		{"systemctl", "start pi-stone.service"},
		{"systemctl", "stop pi-stone.service"},
		{"systemctl", "status --no-pager pi-stone.service"},
	}
	for i, w := range want {
		if (*calls)[i] != w {
			t.Errorf("call %d = %v, want %v", i, (*calls)[i], w)
		}
	}
}

func TestBadUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"install", "extra"}, {"start", "--print"}, {"install", "--nope"}} {
		r, _, _, calls := newRunner("linux", t.TempDir())
		if code := r.run(args); code != 2 || len(*calls) != 0 {
			t.Errorf("%v: exit %d calls %v", args, code, *calls)
		}
	}
}

func TestPaths(t *testing.T) {
	if got := DefinitionPath("linux", "pi-stone-agent", false, "/h"); got != "/etc/systemd/system/pi-stone-agent.service" {
		t.Error(got)
	}
	if got := DefinitionPath("darwin", "pi-stone", false, "/h"); got != "/Library/LaunchDaemons/com.pi-stone.pi-stone.plist" {
		t.Error(got)
	}
}
