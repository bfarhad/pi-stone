package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// runCmd runs a short probe command and returns trimmed stdout, or "" on any error.
func runCmd(name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func firstLine(s string) string { l, _, _ := strings.Cut(s, "\n"); return strings.TrimSpace(l) }

var (
	rtOnce  sync.Once
	rtCache map[string]string
)

// detectRuntimes returns name -> version for the runtimes present: bash, powershell, python3.
// Probing starts pwsh (about a second), so it runs once per process; a runtime installed later
// shows up after an agent restart.
func detectRuntimes() map[string]string {
	rtOnce.Do(func() { rtCache = probeRuntimes() })
	return rtCache
}

func probeRuntimes() map[string]string {
	rt := map[string]string{}
	if p, err := exec.LookPath("bash"); err == nil {
		rt["bash"] = firstLine(runCmd(p, "--version"))
	}
	if p, err := exec.LookPath("python3"); err == nil {
		rt["python3"] = firstLine(runCmd(p, "--version"))
	} else if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("python"); err == nil {
			rt["python3"] = firstLine(runCmd(p, "--version"))
		}
	}
	if p, err := exec.LookPath("pwsh"); err == nil {
		rt["powershell"] = firstLine(runCmd(p, "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"))
	} else if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("powershell.exe"); err == nil {
			rt["powershell"] = firstLine(runCmd(p, "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.ToString()"))
		}
	}
	return rt
}

func osRelease() map[string]string {
	m := map[string]string{}
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return m
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			m[k] = strings.Trim(v, `"'`)
		}
	}
	return m
}

func familyFromRelease(r map[string]string) string {
	for _, id := range strings.Fields(r["ID"] + " " + r["ID_LIKE"]) {
		switch id {
		case "debian", "ubuntu":
			return "debian"
		case "rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn":
			return "rhel"
		case "suse", "opensuse", "sles":
			return "suse"
		case "alpine":
			return "alpine"
		}
	}
	return "other"
}

// CollectFacts gathers host facts, best effort on Linux, macOS and Windows.
// Runtimes are probed once by the caller and passed in because probing is slow.
func CollectFacts(runtimes map[string]string) proto.Facts {
	f := proto.Facts{Arch: runtime.GOARCH, Runtimes: runtimes, AgentVersion: Version, OSFamily: "other"}
	f.Hostname, _ = os.Hostname()
	look := func(names ...string) string {
		for _, n := range names {
			if _, err := exec.LookPath(n); err == nil {
				return n
			}
		}
		return ""
	}
	switch runtime.GOOS {
	case "linux":
		r := osRelease()
		f.OSFamily, f.OSName, f.OSVersion = familyFromRelease(r), r["NAME"], r["VERSION_ID"]
		if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
			f.Kernel = strings.TrimSpace(string(b))
		}
		f.PackageManager = look("apt-get", "dnf", "yum", "zypper", "apk")
		f.InitSystem = "other"
		if _, err := os.Stat("/run/systemd/system"); err == nil {
			f.InitSystem = "systemd"
		} else if _, err := os.Stat("/sbin/openrc"); err == nil {
			f.InitSystem = "openrc"
		}
	case "freebsd":
		r := osRelease() // FreeBSD 13 and later: NAME=FreeBSD, VERSION_ID=14.5
		f.OSFamily, f.OSName, f.OSVersion = "freebsd", "FreeBSD", r["VERSION_ID"]
		f.Kernel = runCmd("uname", "-r")
		f.PackageManager = look("pkg")
		f.InitSystem = "rc"
	case "darwin":
		f.OSFamily, f.OSName = "darwin", "macOS"
		f.OSVersion = runCmd("sw_vers", "-productVersion")
		f.Kernel = runCmd("uname", "-r")
		f.PackageManager = look("brew")
		f.InitSystem = "launchd"
	case "windows":
		f.OSFamily, f.OSName = "windows", "Windows"
		f.OSVersion = runCmd("cmd", "/c", "ver")
		f.Kernel = f.OSVersion
		f.PackageManager = look("winget", "choco")
		f.InitSystem = "scm"
	default:
		f.OSName = runtime.GOOS
	}
	f.Fingerprint = fingerprint(f)
	return f
}

// fingerprint is a stable digest of the facts (without itself): a cheap "did this host change" marker.
func fingerprint(f proto.Facts) string {
	f.Fingerprint = ""
	b, _ := json.Marshal(f) // map keys are sorted, so the output is deterministic
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}
