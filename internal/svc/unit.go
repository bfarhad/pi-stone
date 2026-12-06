package svc

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

// runArg is the subcommand that starts each program in the foreground.
// pi-stone-agent's name is an assumption: change it here if cmd/pi-stone-agent differs.
var runArg = map[string]string{"pi-stone": "serve", "pi-stone-agent": "run"}

// Spec describes one service definition. All fields are plain values so the text is a pure function.
type Spec struct {
	Prog   string // pi-stone or pi-stone-agent
	Exe    string // absolute path to the binary
	Config string // absolute path to the YAML config
	User   bool   // per-user service instead of system-wide
	Log    string // launchd only: log file path
}

func (s Spec) args() []string { return []string{s.Exe, runArg[s.Prog], "--config", s.Config} }

// SystemdUnit returns the text of a systemd unit.
// pi-stone gets the full sandbox. pi-stone-agent gets a private /tmp only: its recipes change the host
// (packages, services, files), so ProtectSystem=strict would break them. The system-wide agent also gets no
// NoNewPrivileges: with SELinux enforcing it blocks the domain transition of rpm scriptlets, so every
// dnf update on Rocky, RHEL or Fedora fails with "failed to exec scriptlet interpreter /bin/sh".
func SystemdUnit(s Spec) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("[Unit]")
	w("Description=Pi-Stone %s", s.Prog)
	w("After=network-online.target")
	w("Wants=network-online.target")
	w("")
	w("[Service]")
	w("Type=simple")
	q := make([]string, 0, 4)
	for _, a := range s.args() {
		q = append(q, systemdQuote(a))
	}
	w("ExecStart=%s", strings.Join(q, " "))
	w("Restart=on-failure")
	w("RestartSec=5")
	w("StateDirectory=%s", s.Prog)
	w("StateDirectoryMode=0700")
	if s.Prog != "pi-stone-agent" || s.User {
		w("NoNewPrivileges=true")
	}
	// Namespace sandboxing needs privileges that user units usually lack, so user mode skips it.
	if !s.User {
		w("PrivateTmp=true")
	}
	if s.Prog == "pi-stone" && !s.User {
		w("ProtectSystem=strict")
		w("ProtectHome=true")
		w("ProtectKernelTunables=true")
		w("ProtectKernelModules=true")
		w("ProtectControlGroups=true")
		w("RestrictSUIDSGID=true")
		w("LockPersonality=true")
		w("DynamicUser=yes")
	}
	w("")
	w("[Install]")
	if s.User {
		w("WantedBy=default.target")
	} else {
		w("WantedBy=multi-user.target")
	}
	return b.String()
}

func systemdQuote(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"'\\$%;") {
		return a
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
	return `"` + r.Replace(a) + `"`
}

// RCName is the rc.d name on FreeBSD: rc.subr wants a shell variable name, so pi-stone-agent is pi_stone_agent.
func RCName(prog string) string { return strings.ReplaceAll(prog, "-", "_") }

// RCScript returns a FreeBSD rc.d script. daemon(8) runs the program, restarts it 5 seconds after it exits (an agent
// update ends the process) and writes its output to s.Log.
func RCScript(s Spec) string {
	q := make([]string, 0, 4)
	for _, a := range s.args() {
		q = append(q, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
	}
	n := RCName(s.Prog)
	return `#!/bin/sh
# PROVIDE: ` + n + `
# REQUIRE: NETWORKING
# KEYWORD: shutdown
. /etc/rc.subr
name=` + n + `
rcvar=` + n + `_enable
load_rc_config $name
: "${` + n + `_enable:=NO}"
# rc runs services with /sbin:/bin:/usr/sbin:/usr/bin; recipes need bash and other tools from packages
: "${` + n + `_env:=PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin}"
pidfile=/var/run/${name}.pid
command=/usr/sbin/daemon
command_args="-f -R 5 -P ${pidfile} -o ` + strings.ReplaceAll(s.Log, `"`, ``) + ` ` + strings.ReplaceAll(strings.Join(q, " "), `"`, `\"`) + `"
run_rc_command "$1"
`
}

// Label is the launchd label.
func Label(prog string) string { return "com.pi-stone." + prog }

// LaunchdPlist returns the text of a launchd property list. KeepAlive with SuccessfulExit=false
// restarts the process only after a failure, the equivalent of Restart=on-failure.
func LaunchdPlist(s Spec) string {
	var b bytes.Buffer
	esc := func(v string) string {
		var e bytes.Buffer
		_ = xml.EscapeText(&e, []byte(v))
		return e.String()
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + esc(Label(s.Prog)) + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range s.args() {
		b.WriteString("\t\t<string>" + esc(a) + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>StandardOutPath</key>
	<string>` + esc(s.Log) + `</string>
	<key>StandardErrorPath</key>
	<string>` + esc(s.Log) + `</string>
</dict>
</plist>
`)
	return b.String()
}
