package server

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// realClient sets RemoteAddr to the client behind a trusted edge proxy, or behind the local cloudflared in
// tunnel mode, so throttles and logs count people, not the proxy. Headers from anyone else are ignored.
func (s *Server) realClient(h http.Handler) http.Handler {
	rt := s.cfg.Spec.Routing
	if !rt.External() {
		return h
	}
	var nets []*net.IPNet
	for _, p := range rt.TrustedProxies {
		if _, n, err := net.ParseCIDR(p); err == nil { // config validated them
			nets = append(nets, n)
		}
	}
	trusted := func(ip net.IP) bool {
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peer := net.ParseIP(clientIP(r))
		var client net.IP
		switch {
		case peer == nil:
		case rt.Mode == "tunnel" && peer.IsLoopback():
			client = net.ParseIP(strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")))
		case rt.Mode == "edge" && trusted(peer):
			// X-Forwarded-For: client, proxy1, proxy2. The first address from the right that is not a trusted
			// proxy is the client; anything left of it could be made up.
			hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
			for i := len(hops) - 1; i >= 0; i-- {
				ip := net.ParseIP(strings.TrimSpace(hops[i]))
				if ip == nil {
					break
				}
				client = ip
				if !trusted(ip) {
					break
				}
			}
		}
		if client != nil {
			r2 := *r
			r2.RemoteAddr = net.JoinHostPort(client.String(), "0")
			r = &r2
		}
		h.ServeHTTP(w, r)
	})
}

// publicHost is the host of routing.public_url, or "" when none is set.
func (s *Server) publicHost() string {
	u := s.cfg.Spec.Routing.PublicURL
	if i := strings.Index(u, "://"); i >= 0 {
		return u[i+3:]
	}
	return ""
}

// ---- cloudflared

type tunnelState struct {
	mu       sync.Mutex
	State    string    `json:"state"` // off, starting, running, restarting, stopped
	Restarts int       `json:"restarts"`
	LastErr  string    `json:"last_error,omitempty"`
	Since    time.Time `json:"since"`
}

func (t *tunnelState) set(state, errMsg string, now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if state == "restarting" {
		t.Restarts++
	}
	t.State, t.Since = state, now
	if errMsg != "" {
		t.LastErr = errMsg
	}
}

func (t *tunnelState) snapshot() map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	st := t.State
	if st == "" {
		st = "off"
	}
	return map[string]any{"state": st, "restarts": t.Restarts, "last_error": t.LastErr, "since": t.Since}
}

// runTunnel keeps cloudflared running while ctx lives and restarts it with a growing pause when it exits. The
// token stays in its file (--token-file): it is never an argument, an environment value or a log line.
// Metrics bind to loopback; cloudflared's default is every interface.
func (s *Server) runTunnel(ctx context.Context) {
	rt := s.cfg.Spec.Routing
	pause := time.Second
	for {
		s.tunnel.set("starting", "", s.now())
		cmd := exec.CommandContext(ctx, rt.Tunnel.Cloudflared, "tunnel", "--no-autoupdate", "--metrics", "127.0.0.1:0",
			"run", "--token-file", rt.Tunnel.TokenFile)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir()}
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 10 * time.Second
		out, err := cmd.StderrPipe()
		if err == nil {
			cmd.Stdout = cmd.Stderr // both streams to the log
			err = cmd.Start()
		}
		started := s.now()
		if err == nil {
			s.tunnel.set("running", "", started)
			s.logLines(out)
			err = cmd.Wait()
		}
		if ctx.Err() != nil {
			s.tunnel.set("stopped", "", s.now())
			return
		}
		msg := "cloudflared exited"
		if err != nil {
			msg = "cloudflared: " + err.Error()
		}
		s.log.Warn("tunnel stopped, restarting", "err", msg, "pause", pause.String())
		s.tunnel.set("restarting", msg, s.now())
		if s.now().Sub(started) > 5*time.Minute {
			pause = time.Second // it ran fine for a while: start over quickly
		}
		select {
		case <-ctx.Done():
			s.tunnel.set("stopped", "", s.now())
			return
		case <-time.After(pause):
		}
		pause = min(pause*2, time.Minute)
	}
}

// logLines copies cloudflared output to the server log, one bounded line at a time.
func (s *Server) logLines(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64<<10)
	for sc.Scan() {
		s.log.Info("cloudflared", "line", truncStr(sc.Text(), 500))
	}
	_, _ = io.Copy(io.Discard, r) // after an over-long line: keep draining so cloudflared never blocks on output
}
