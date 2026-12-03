package server

import (
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	stdos "os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

// Install links: the dashboard or pi-stonectl creates one link per host. The link serves a shell script
// that downloads the pi-stone-agent build for the host, checks its hash, enrolls the host with a one-time
// token that only this link carries, and installs the service. The token is the only secret in the
// link; the binaries are not secret.

//go:embed install.sh.tmpl
var installTmpl string

var (
	installToken = regexp.MustCompile(`^ist_[A-Za-z0-9_-]{20,80}$`)
	installBin   = regexp.MustCompile(`^(pi-stone-agent-(linux|darwin|freebsd)-(amd64|arm64)|(node|pi)-(linux|darwin)-(amd64|arm64)\.tar\.gz)$`)
	shellSafeURL = regexp.MustCompile(`^https://[A-Za-z0-9._:\[\]-]+$`)
	installScr   = template.Must(template.New("install.sh").Parse(installTmpl))
)

func (s *Server) distDir() string {
	if d := s.cfg.Spec.Agent.DistDir; d != "" {
		return d
	}
	return filepath.Join(s.cfg.Spec.DataDir, "dist")
}

// distBuilds lists the pi-stone-agent builds in the dist directory with their SHA-256.
func (s *Server) distBuilds() map[string]string { return s.distFiles("pi-stone-agent-", "") }

// distBundles lists the node and pi bundles (node-OS-ARCH.tar.gz, pi-OS-ARCH.tar.gz) the same way.
// The operator puts them there; the server never fetches anything from the internet.
func (s *Server) distBundles() map[string]string {
	out := s.distFiles("node-", ".tar.gz")
	for k, v := range s.distFiles("pi-", ".tar.gz") {
		out[k] = v
	}
	return out
}

// distFiles lists prefix+OS-ARCH+suffix files in the dist directory with their SHA-256. The
// endpoints that call it are public, so a sum is computed again only when the file's size or time
// changes.
func (s *Server) distFiles(prefix, suffix string) map[string]string {
	out := map[string]string{}
	s.distMu.Lock()
	defer s.distMu.Unlock()
	if s.distSums == nil {
		s.distSums = map[string]distSum{}
	}
	for _, os := range []string{"linux", "darwin", "freebsd"} {
		for _, arch := range []string{"amd64", "arm64"} {
			name := prefix + os + "-" + arch + suffix
			path := filepath.Join(s.distDir(), name)
			fi, err := stdos.Stat(path)
			if err != nil || !fi.Mode().IsRegular() {
				delete(s.distSums, path)
				continue
			}
			c, ok := s.distSums[path]
			if !ok || c.size != fi.Size() || !c.mod.Equal(fi.ModTime()) {
				sum, err := fileSHA256(path)
				if err != nil {
					continue
				}
				c = distSum{fi.Size(), fi.ModTime(), sum}
				s.distSums[path] = c
			}
			out[name] = c.sum
		}
	}
	return out
}

type distSum struct {
	size int64
	mod  time.Time
	sum  string
}

func fileSHA256(path string) (string, error) {
	f, err := stdos.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// serverPin is the SHA-256 of the server certificate's public key, in the form curl's --pinnedpubkey takes.
func (s *Server) serverPin() (string, error) {
	leaf, err := x509.ParseCertificate(s.tr().server.Certificate[0])
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

// createInstallLink makes a one-time enrollment token and the URL and command that use it.
func (s *Server) createInstallLink(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		TTLSeconds int               `json:"ttl_seconds"`
		Labels     map[string]string `json:"labels"`
		Approval   string            `json:"approval"`
		WithPi     bool              `json:"with_pi"` // the command also installs node and pi from the server's dist directory
	}
	if e := decodeJSON(w, r, defaultBodyLimit, true, &req); e != nil {
		return e
	}
	if req.TTLSeconds == 0 {
		req.TTLSeconds = 900 // the token is in the command line for a moment: keep the window short
	}
	if req.TTLSeconds < 1 || req.TTLSeconds > 86400 {
		return invalid("ttl_seconds must be 1 to 86400")
	}
	if e := validLabels(req.Labels); e != nil {
		return e
	}
	approval, e := validApproval(req.Approval)
	if e != nil {
		return e
	}
	base := s.cfg.Spec.AgentURL()
	if !shellSafeURL.MatchString(base) {
		return conflict("agent.public_url is not usable in a shell command")
	}
	if len(s.distBuilds()) == 0 {
		return conflict("no pi-stone-agent builds in " + s.distDir() + ": copy pi-stone-agent-linux-amd64 (and arm64) there, see README")
	}
	if req.WithPi && len(s.distBundles()) == 0 {
		return conflict("no node and pi bundles in " + s.distDir() + ": copy node-linux-amd64.tar.gz and pi-linux-amd64.tar.gz (and arm64) there, see README")
	}
	pin, err := s.serverPin()
	if err != nil {
		return err
	}
	t, val, err := s.newEnrollToken(r.Context(), a, "install_link.create", req.TTLSeconds, 1, req.Labels, approval)
	if err != nil {
		return err
	}
	sudo := "sudo sh"
	if req.WithPi {
		sudo = "sudo PISTONE_WITH_PI=1 sh"
	}
	link, cmd := base+"/install/"+val, ""
	if dl, _ := s.downloadBase(); dl != base {
		// An edge proxy or tunnel ends TLS with a public certificate: the system CAs check it, no pin.
		link = dl + "/install/" + val
		cmd = fmt.Sprintf("curl -fsSL '%s' | %s", link, sudo)
	} else {
		cmd = fmt.Sprintf("curl -fsSL -k --pinnedpubkey '%s' '%s' | %s", pin, link, sudo)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"id": t.ID, "url": link, "expires": t.Expires, "command": cmd})
	return nil
}

// downloadBase is where VMs fetch the installer and binaries: the routing public URL behind an edge proxy or
// tunnel (system CAs), else the agent URL (server CA). config validated public_url; it is shell safe.
func (s *Server) downloadBase() (base, ca string) {
	if rt := s.cfg.Spec.Routing; rt.External() && shellSafeURL.MatchString(rt.PublicURL) {
		return rt.PublicURL, "system"
	}
	return s.cfg.Spec.AgentURL(), "internal"
}

// installScript serves the script for one link. The token is only echoed into the script; it is
// checked and used up by the enrollment call, so a wrong token fails there.
func (s *Server) installScript(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.installTh.blocked(ip) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	s.installTh.fail(ip)
	tok := r.PathValue("token")
	base := s.cfg.Spec.AgentURL()
	if !installToken.MatchString(tok) || !shellSafeURL.MatchString(base) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	builds := s.distBuilds()
	if len(builds) == 0 {
		http.Error(w, "this server has no agent builds", http.StatusNotFound)
		return
	}
	version := s.opts.Version
	if version == "" || !regexp.MustCompile(`^[A-Za-z0-9._+-]{1,40}$`).MatchString(version) {
		version = "dev"
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	dl, dlCA := s.downloadBase()
	t := s.tr()
	if err := installScr.Execute(w, map[string]any{
		"Server": base, "Download": dl, "DownloadCA": dlCA, "Token": tok, "CAPin": t.active.Fingerprint(), "CAPEM": strings.TrimSpace(string(t.bundle)),
		"Version": version, "Builds": builds, "Bundles": s.distBundles(),
	}); err != nil {
		s.log.Error("install script", "err", err.Error())
	}
}

// installBinary serves one pi-stone-agent build from the dist directory.
// agentBinary is GET /agent/v1/agent-binary?os=&arch=&have=: this server's agent build for an enrolled host, over the
// host's mTLS connection, so a running agent can update itself. 204 when the host already runs this version. The
// headers carry the version the build should report and its sha256; the agent checks both before it swaps binaries.
func (s *Server) agentBinary(w http.ResponseWriter, r *http.Request, h store.Host) error {
	q, ver := r.URL.Query(), s.opts.Version
	if ver == "" {
		return conflict("this server has no version, so it cannot offer agent builds")
	}
	if q.Get("have") == ver {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	name := "pi-stone-agent-" + q.Get("os") + "-" + q.Get("arch")
	if !installBin.MatchString(name) {
		return notFound("agent build for this OS and architecture")
	}
	f, err := stdos.Open(filepath.Join(s.distDir(), name))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return notFound("agent build " + name + " on the server")
		}
		return err
	}
	defer f.Close()
	hs := sha256.New() // streamed twice instead of held in memory: a fleet upgrade asks for it many times at once
	if _, err := io.Copy(hs, f); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Pistone-Version", ver)
	w.Header().Set("X-Pistone-Sha256", hex.EncodeToString(hs.Sum(nil)))
	s.log.Info("agent build sent", "host", h.ID, "have", truncStr(q.Get("have"), 32), "version", ver)
	_, err = io.Copy(w, f)
	return err
}

func (s *Server) installBinary(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if s.installTh.blocked(ip) {
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	s.installTh.fail(ip)
	name := r.PathValue("name")
	if !installBin.MatchString(name) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	f, err := stdos.Open(filepath.Join(s.distDir(), name))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	if _, err := io.Copy(w, f); err != nil {
		s.log.Warn("install binary", "name", name, "err", err.Error())
	}
}
