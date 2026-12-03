//go:build !windows

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Routing spec: behind a trusted edge proxy the client is the first untrusted X-Forwarded-For hop; a header
// from anyone else, or a Cf-Connecting-Ip in edge mode, changes nothing.
func TestRealClient(t *testing.T) {
	e := newEnv(t, withEnv("PISTONE_ROUTING_MODE", "edge"), withEnv("PISTONE_ROUTING_PUBLIC_URL", "https://panel.example.com/"),
		withEnv("PISTONE_ROUTING_TRUSTED_PROXIES", "10.0.0.0/8,127.0.0.1"))
	var got string
	h := e.srv.realClient(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = clientIP(r) }))
	try := func(peer string, hdr map[string]string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer + ":5555"
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		return got
	}
	for _, c := range []struct {
		peer string
		hdr  map[string]string
		want string
	}{
		{"10.1.2.3", map[string]string{"X-Forwarded-For": "6.6.6.6, 203.0.113.9, 10.9.9.9"}, "203.0.113.9"},
		{"127.0.0.1", map[string]string{"X-Forwarded-For": "203.0.113.9"}, "203.0.113.9"},
		{"198.51.100.7", map[string]string{"X-Forwarded-For": "203.0.113.9"}, "198.51.100.7"}, // not a trusted proxy
		{"10.1.2.3", map[string]string{"X-Forwarded-For": "junk"}, "10.1.2.3"},
		{"10.1.2.3", map[string]string{"Cf-Connecting-Ip": "203.0.113.9"}, "10.1.2.3"},
	} {
		if g := try(c.peer, c.hdr); g != c.want {
			t.Fatalf("peer %s %v: got %s, want %s", c.peer, c.hdr, g, c.want)
		}
	}
	if e.srv.cfg.Spec.Routing.PublicURL != "https://panel.example.com" {
		t.Fatalf("public url not trimmed: %s", e.srv.cfg.Spec.Routing.PublicURL)
	}
}

// Routing spec: behind an edge proxy or tunnel the install link and every download use the public URL and the
// system CAs, served by the operator listener; the agent still enrolls at the agent URL with the server CA.
func TestInstallLinkBehindEdge(t *testing.T) {
	e := newEnv(t, withEnv("PISTONE_ROUTING_MODE", "edge"), withEnv("PISTONE_ROUTING_PUBLIC_URL", "https://panel.example.com"))
	writeDist(t, e, "pi-stone-agent-linux-amd64")
	r := e.mustStatus(e.do("POST", "/v1/install-links", map[string]any{}), 201).JSON(t)
	link, cmd := r["url"].(string), r["command"].(string)
	if !strings.HasPrefix(link, "https://panel.example.com/install/") || cmd != "curl -fsSL '"+link+"' | sudo sh" {
		t.Fatalf("link %s command %s", link, cmd)
	}
	sc := e.mustStatus(e.req("GET", strings.TrimPrefix(link, "https://panel.example.com"), "", "", nil), 200).Body
	for _, want := range []string{"DL='https://panel.example.com'", "DL_CA='system'", "SERVER='" + e.srv.cfg.Spec.AgentURL() + "'"} {
		if !strings.Contains(string(sc), want) {
			t.Fatalf("script lacks %s", want)
		}
	}
	e.mustStatus(e.req("GET", "/install/bin/pi-stone-agent-linux-amd64", "", "", nil), 200)
	// the MCP token points clients at the public URL
	e2 := newEnv(t, withEnv("PISTONE_MCP_ENABLED", "true"), withEnv("PISTONE_ROUTING_MODE", "edge"), withEnv("PISTONE_ROUTING_PUBLIC_URL", "https://panel.example.com"))
	if u := e2.mustStatus(e2.do("POST", "/v1/mcp/tokens", nil), 201).JSON(t)["url"]; u != "https://panel.example.com/mcp" {
		t.Fatalf("mcp url %v", u)
	}
}

// Routing spec: pi-stone keeps cloudflared running, never passes the token as an argument, binds metrics to
// loopback, restarts it when it exits and stops it with the server.
func TestRunTunnel(t *testing.T) {
	dir := t.TempDir()
	tokFile, args := filepath.Join(dir, "tunnel-token"), filepath.Join(dir, "args")
	if err := os.WriteFile(tokFile, []byte("SECRET-TUNNEL-TOKEN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(dir, "cloudflared")
	script := "#!/bin/sh\necho \"$@\" >> " + args + "\necho 'INF Registered tunnel connection' >&2\n" +
		"[ $(wc -l < " + args + ") -ge 2 ] || exit 3\ntrap 'exit 0' TERM\nwhile :; do sleep 0.1; done\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, withEnv("PISTONE_ROUTING_MODE", "tunnel"), withEnv("PISTONE_ROUTING_PUBLIC_URL", "https://panel.example.com"),
		withEnv("PISTONE_ROUTING_TUNNEL_TOKEN_FILE", tokFile), withEnv("PISTONE_ROUTING_TUNNEL_CLOUDFLARED", fake))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.srv.runTunnel(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := e.srv.tunnel.snapshot()
		if st["state"] == "running" && st["restarts"] == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tunnel never restarted: %v", st)
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := os.ReadFile(args)
	if want := "tunnel --no-autoupdate --metrics 127.0.0.1:0 run --token-file " + tokFile; !strings.HasPrefix(string(b), want) || strings.Contains(string(b), "SECRET") {
		t.Fatalf("args %q", b)
	}
	if info := e.mustStatus(e.do("GET", "/v1/enroll-info", nil), 200).JSON(t)["routing"].(map[string]any); info["mode"] != "tunnel" || info["tunnel"].(map[string]any)["state"] != "running" {
		t.Fatalf("enroll-info routing %v", info)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("tunnel did not stop")
	}
	if st := e.srv.tunnel.snapshot(); st["state"] != "stopped" {
		t.Fatalf("state %v", st)
	}
	if strings.Contains(e.logs.String(), "SECRET") || !strings.Contains(e.logs.String(), "Registered tunnel connection") {
		t.Fatal("log: token leaked or cloudflared output missing")
	}
}
