//go:build !windows

package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// Limits of the pi scan. Home directories belong to their users, so everything read there is untrusted.
const (
	piMaxAccounts = 64
	piMaxJSON     = 1 << 20
	piMaxSessions = 10000
	piScanTime    = 10 * time.Second
)

var piScopes = []string{"@earendil-works", "@mariozechner"} // the package moved scope; both are still installed

type piAccount struct {
	name string
	uid  uint32
	home string
	gid  uint32
}

// piAccounts lists root and the regular accounts of this host.
func piAccounts() []piAccount {
	accts := parsePasswd("/etc/passwd")
	if runtime.GOOS == "darwin" {
		accts = append(accts, darwinUsers("/Users")...)
	}
	return accts
}

// scanPi lists the interactive pi installs on this host. It never fails: problems become warnings.
// collect, when not nil, gets every session file found.
func scanPi(pinned string, collect func(piFile)) []proto.PiInstall {
	return scanPiAccounts(piAccounts(), systemPiVersion(), pinned, time.Now().Add(piScanTime), collect)
}

// parsePasswd returns root and the regular accounts (uid 1000-59999) of a passwd file.
func parsePasswd(file string) []piAccount {
	f, err := os.Open(file)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []piAccount
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) < 7 || strings.HasPrefix(p[0], "#") {
			continue
		}
		uid, err := strconv.ParseUint(p[2], 10, 32)
		gid, gerr := strconv.ParseUint(p[3], 10, 32)
		if err != nil || gerr != nil || (uid != 0 && (uid < 1000 || uid > 59999)) || !filepath.IsAbs(p[5]) {
			continue
		}
		out = append(out, piAccount{name: p[0], uid: uint32(uid), home: p[5], gid: uint32(gid)})
	}
	return out
}

// darwinUsers returns the home directories under dir owned by a regular macOS uid (501-59999); /etc/passwd
// on macOS lists only system accounts.
func darwinUsers(dir string) []piAccount {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []piAccount
	for _, e := range es {
		if !e.IsDir() { // DirEntry type is from lstat: a symlinked home is skipped
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid >= 501 && st.Uid <= 59999 {
			out = append(out, piAccount{name: e.Name(), uid: st.Uid, home: filepath.Join(dir, e.Name()), gid: st.Gid})
		}
	}
	return out
}

// systemPiVersion is the version of a system-wide npm install (root-owned directories), or "".
func systemPiVersion() string {
	for _, d := range []string{"/usr/lib", "/usr/local/lib", "/opt/homebrew/lib"} {
		for _, s := range piScopes {
			if v := pkgVersion(filepath.Join(d, "node_modules", s, "pi-coding-agent", "package.json")); v != "" {
				return v
			}
		}
	}
	return ""
}

func pkgVersion(file string) string {
	fi, err := os.Stat(file)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > piMaxJSON {
		return ""
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	var p struct{ Version string }
	if json.Unmarshal(b, &p) != nil {
		return ""
	}
	return p.Version
}

func scanPiAccounts(accts []piAccount, sysVersion, pinned string, deadline time.Time, collect func(piFile)) []proto.PiInstall {
	seen := map[string]bool{}
	var out []proto.PiInstall
	for _, a := range accts {
		if len(out) >= piMaxAccounts || time.Now().After(deadline) {
			break
		}
		if seen[a.home] {
			continue
		}
		seen[a.home] = true
		if in, ok := scanAccount(a, sysVersion, deadline, collect); ok {
			in.Drift = pinned != "" && in.Version != "" && in.Version != pinned
			out = append(out, in)
		}
	}
	return fitPi(out)
}

// piMaxReport keeps the pi part of the heartbeat well under the server's 256 KiB agent body limit, so a
// user's huge settings.json cannot make the host look offline.
const piMaxReport = 128 << 10

// fitPi cuts lists and strings to the server's bounds and drops installs from the end until the report fits.
func fitPi(in []proto.PiInstall) []proto.PiInstall {
	cut := func(xs []string, n int) []string {
		if len(xs) > 32 {
			xs = xs[:32]
		}
		for i, x := range xs {
			if len(x) > n {
				xs[i] = strings.ToValidUTF8(x[:n], "")
			}
		}
		return xs
	}
	for i := range in {
		in[i].Providers, in[i].Packages = cut(in[i].Providers, 100), cut(in[i].Packages, 256)
		if len(in[i].Version) > 64 {
			in[i].Version = strings.ToValidUTF8(in[i].Version[:64], "")
		}
	}
	for len(in) > 0 {
		if b, _ := json.Marshal(in); len(b) <= piMaxReport {
			break
		}
		in = in[:len(in)-1]
		if len(in) > 0 && !slices.Contains(in[len(in)-1].Warnings, "limit") {
			in[len(in)-1].Warnings = append(in[len(in)-1].Warnings, "limit")
		}
	}
	return in
}

// piHome reads inside one home directory. os.Root keeps every path inside the home even through
// symlinks; on top of that a symlink on the way is refused and reported.
type piHome struct {
	r    *os.Root
	uid  uint32
	warn map[string]bool
}

// dir reports whether rel is a real directory, with no symlink on the way below the home.
func (h *piHome) dir(rel string) bool {
	p := ""
	for _, c := range strings.Split(rel, "/") {
		p = path.Join(p, c)
		fi, err := h.r.Lstat(p)
		if err != nil {
			return false
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			h.warn["symlink"] = true
			return false
		}
		if !fi.IsDir() {
			return false
		}
	}
	return true
}

// open returns a regular file owned by the account (not root: a hard link could point there), opened without
// following symlinks and non-blocking, or nil. The caller closes it.
func (h *piHome) open(rel string) (*os.File, fs.FileInfo) {
	if !h.dir(path.Dir(rel)) {
		return nil, nil
	}
	fi, err := h.r.Lstat(rel)
	if err != nil {
		return nil, nil
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		h.warn["symlink"] = true
		return nil, nil
	}
	if !fi.Mode().IsRegular() {
		h.warn["type"] = true
		return nil, nil
	}
	// Non-blocking: a FIFO swapped in after the Lstat cannot hang the scan.
	f, err := h.r.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			h.warn["symlink"] = true
		}
		return nil, nil
	}
	fi, err = f.Stat()
	if err != nil {
		f.Close()
		return nil, nil
	}
	if !fi.Mode().IsRegular() {
		h.warn["type"] = true
		f.Close()
		return nil, nil
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != h.uid {
		h.warn["owner"] = true
		f.Close()
		return nil, nil
	}
	return f, fi
}

// read returns a small file (see open), or nil.
func (h *piHome) read(rel string) []byte {
	f, fi := h.open(rel)
	if f == nil {
		return nil
	}
	defer f.Close()
	if fi.Size() > piMaxJSON {
		h.warn["size"] = true
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, piMaxJSON+1))
	if err != nil || len(b) > piMaxJSON {
		h.warn["size"] = true
		return nil
	}
	return b
}

func (h *piHome) json(rel string, v any) bool {
	b := h.read(rel)
	if b == nil {
		return false
	}
	if json.Unmarshal(b, v) != nil {
		h.warn["parse"] = true
		return false
	}
	return true
}

func scanAccount(a piAccount, sysVersion string, deadline time.Time, collect func(piFile)) (proto.PiInstall, bool) {
	r, err := os.OpenRoot(a.home)
	if err != nil {
		return proto.PiInstall{}, false
	}
	defer r.Close()
	h := &piHome{r: r, uid: a.uid, warn: map[string]bool{}}
	in := proto.PiInstall{User: a.name, Version: h.managedVersion()}
	hasCfg := h.dir(".pi/agent")
	if !hasCfg && in.Version == "" {
		return in, false
	}
	if in.Version == "" {
		in.Version = sysVersion
	}
	if hasCfg {
		var models struct {
			Providers map[string]json.RawMessage `json:"providers"`
		}
		if h.json(".pi/agent/models.json", &models) {
			for k := range models.Providers {
				in.Providers = append(in.Providers, k)
				in.Managed = in.Managed || k == "pi-stone"
			}
		}
		var settings struct {
			DefaultProvider string            `json:"defaultProvider"`
			Packages        []json.RawMessage `json:"packages"`
		}
		if h.json(".pi/agent/settings.json", &settings) {
			if settings.DefaultProvider != "" && !slices.Contains(in.Providers, settings.DefaultProvider) {
				in.Providers = append(in.Providers, settings.DefaultProvider)
			}
			for _, raw := range settings.Packages { // a source string, or an object with "source"
				var s string
				var o struct{ Source string }
				if json.Unmarshal(raw, &s) != nil && json.Unmarshal(raw, &o) == nil {
					s = o.Source
				}
				if s != "" {
					in.Packages = append(in.Packages, s)
				}
			}
		}
		if _, err := r.Lstat(".pi/agent/auth.json"); err == nil { // existence only, never opened
			in.AuthFile = true
		}
		in.Sessions, in.LastSession = h.sessions(deadline, func(rel string, fi fs.FileInfo) {
			if collect != nil {
				collect(piFile{User: a.name, UID: a.uid, Home: a.home, Rel: rel, Mod: fi.ModTime(), Size: fi.Size()})
			}
		})
	}
	sort.Strings(in.Providers)
	for w := range h.warn {
		in.Warnings = append(in.Warnings, w)
	}
	sort.Strings(in.Warnings)
	return in, true
}

// managedVersion reads the version of a pi.dev managed install (~/.local/share/pi-node/<node>/...).
func (h *piHome) managedVersion() string {
	const base = ".local/share/pi-node"
	if !h.dir(base) {
		return ""
	}
	d, err := h.r.Open(base)
	if err != nil {
		return ""
	}
	es, _ := d.ReadDir(16)
	d.Close()
	sort.Slice(es, func(i, j int) bool { return es[i].Name() > es[j].Name() }) // newest node first
	for _, e := range es {
		if !e.IsDir() {
			continue
		}
		for _, s := range piScopes {
			var p struct{ Version string }
			if h.json(path.Join(base, e.Name(), "lib/node_modules", s, "pi-coding-agent/package.json"), &p) && p.Version != "" {
				return p.Version
			}
		}
	}
	return ""
}

// sessions counts session files (sessions/<cwd>/<file>.jsonl) and returns the latest change time.
func (h *piHome) sessions(deadline time.Time, each0 func(rel string, fi fs.FileInfo)) (int, string) {
	const base = ".pi/agent/sessions"
	if !h.dir(base) {
		return 0, ""
	}
	n, last := 0, time.Time{}
	each := func(dir string, f func(fs.DirEntry) bool) {
		d, err := h.r.Open(dir)
		if err != nil {
			return
		}
		defer d.Close()
		for {
			es, err := d.ReadDir(256)
			for _, e := range es {
				if !f(e) {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	stop := false
	each(base, func(sub fs.DirEntry) bool {
		if sub.Type()&fs.ModeSymlink != 0 {
			h.warn["symlink"] = true
			return true
		}
		if !sub.IsDir() {
			return true
		}
		each(path.Join(base, sub.Name()), func(e fs.DirEntry) bool {
			if time.Now().After(deadline) {
				h.warn["timeout"], stop = true, true
				return false
			}
			if n >= piMaxSessions {
				h.warn["limit"], stop = true, true
				return false
			}
			if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".jsonl") {
				return true
			}
			n++
			if fi, err := e.Info(); err == nil {
				if fi.ModTime().After(last) {
					last = fi.ModTime()
				}
				each0(path.Join(base, sub.Name(), e.Name()), fi)
			}
			return true
		})
		return !stop
	})
	if last.IsZero() {
		return n, ""
	}
	return n, last.UTC().Format(time.RFC3339)
}
