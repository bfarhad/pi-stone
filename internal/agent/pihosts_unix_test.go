//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

func writeIn(t *testing.T, home, rel, body string) string {
	t.Helper()
	p := filepath.Join(home, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func scanOne(t *testing.T, home, pinned string) []byte {
	t.Helper()
	out := scanPiAccounts([]piAccount{{name: "root", uid: uint32(os.Getuid()), home: home}}, "", pinned, time.Now().Add(piScanTime), nil)
	b, _ := json.Marshal(out)
	return b
}

// Spec pi-inventory: a pi.dev install as on the lab VPS; names only, keys never leave the host.
func TestPiScanInstall(t *testing.T) {
	home := t.TempDir()
	writeIn(t, home, ".local/share/pi-node/node-v22.23.2-linux-x64/lib/node_modules/@earendil-works/pi-coding-agent/package.json", `{"name":"@earendil-works/pi-coding-agent","version":"1.6.0"}`)
	writeIn(t, home, ".pi/agent/models.json", `{"providers":{"openrouter":{"apiKey":"MARKER-MODELS-KEY"}}}`)
	writeIn(t, home, ".pi/agent/settings.json", `{"defaultProvider":"openrouter","packages":["npm:@x/tools@1.0.0",{"source":"./local-pkg"}]}`)
	auth := writeIn(t, home, ".pi/agent/auth.json", `{"openrouter":{"key":"MARKER-AUTH-KEY"}}`)
	if err := os.Chmod(auth, 0); err != nil {
		t.Fatal(err)
	}
	writeIn(t, home, ".pi/agent/sessions/--root--/2026-11-27T22-15-55-984Z_a.jsonl", `{"type":"session"}`)
	writeIn(t, home, ".pi/agent/sessions/--root--/b.jsonl", "")
	writeIn(t, home, ".pi/agent/sessions/--root--/notes.txt", "")
	writeIn(t, home, ".pi/agent/sessions/--srv-app--/c.jsonl", "")

	var got []struct {
		User, Version, LastSession string
		Drift                      bool
		AuthFile                   bool `json:"auth_file"`
		Providers, Packages        []string
		Warnings                   []string
		Sessions                   int
	}
	b := scanOne(t, home, "1.6.0")
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 1 {
		t.Fatalf("%v %s", err, b)
	}
	g := got[0]
	if g.User != "root" || g.Version != "1.6.0" || g.Drift || !g.AuthFile || g.Sessions != 3 || len(g.Warnings) != 0 ||
		!reflect.DeepEqual(g.Providers, []string{"openrouter"}) || !reflect.DeepEqual(g.Packages, []string{"npm:@x/tools@1.0.0", "./local-pkg"}) {
		t.Fatalf("install: %s", b)
	}
	if strings.Contains(string(b), "MARKER") {
		t.Fatalf("file content left the host: %s", b)
	}
	if !strings.Contains(string(scanOne(t, home, "1.5.2")), `"drift":true`) {
		t.Fatal("other pinned version: no drift")
	}
}

func TestPiScanOlderScopeAndNoPi(t *testing.T) {
	home := t.TempDir()
	writeIn(t, home, ".local/share/pi-node/node-v20/lib/node_modules/@mariozechner/pi-coding-agent/package.json", `{"version":"0.73.1"}`)
	if b := scanOne(t, home, ""); !strings.Contains(string(b), `"version":"0.73.1"`) || strings.Contains(string(b), "drift") {
		t.Fatalf("older scope: %s", b)
	}
	if b := scanOne(t, t.TempDir(), ""); string(b) != "null" {
		t.Fatalf("no pi reported: %s", b)
	}
}

// Spec pi-inventory: symlink trap; the target is not read.
func TestPiScanSymlinkTrap(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	secret := writeIn(t, outside, "shadow.json", `{"defaultProvider":"MARKER-OUTSIDE"}`)
	writeIn(t, outside, "sess/x/1.jsonl", "")
	writeIn(t, home, ".pi/agent/models.json", `{"providers":{}}`)
	if err := os.Symlink(secret, filepath.Join(home, ".pi/agent/settings.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "sess"), filepath.Join(home, ".pi/agent/sessions")); err != nil {
		t.Fatal(err)
	}
	b := scanOne(t, home, "")
	if strings.Contains(string(b), "MARKER") || !strings.Contains(string(b), `"warnings":["symlink"]`) || !strings.Contains(string(b), `"sessions":0`) {
		t.Fatalf("symlink followed or not reported: %s", b)
	}
}

// Spec pi-inventory: a FIFO does not hang the scan; a huge file is skipped and the rest still reported.
func TestPiScanFIFOAndHugeFile(t *testing.T) {
	home := t.TempDir()
	writeIn(t, home, ".pi/agent/sessions/--root--/a.jsonl", "")
	if err := syscall.Mkfifo(filepath.Join(home, ".pi/agent/models.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeIn(t, home, ".pi/agent/settings.json", `{"defaultProvider":"`+strings.Repeat("x", piMaxJSON)+`"}`)
	done := make(chan []byte, 1)
	go func() { done <- scanOne(t, home, "") }()
	select {
	case b := <-done:
		if !strings.Contains(string(b), `"warnings":["size","type"]`) || !strings.Contains(string(b), `"sessions":1`) {
			t.Fatalf("fifo or size not reported: %s", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("scan blocked on a FIFO")
	}
}

func TestPiScanDeadline(t *testing.T) {
	home := t.TempDir()
	writeIn(t, home, ".pi/agent/models.json", `{}`)
	if out := scanPiAccounts([]piAccount{{name: "root", home: home}}, "", "", time.Now().Add(-time.Second), nil); len(out) != 0 {
		t.Fatalf("scan past its deadline: %+v", out)
	}
}

func TestParsePasswd(t *testing.T) {
	f := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(f, []byte("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"+
		"dev:x:1000:1000::/home/dev:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\nbad line\nrel:x:1001:1001::home/rel:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := parsePasswd(f)
	want := []piAccount{{"root", 0, "/root", 0}, {"dev", 1000, "/home/dev", 1000}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

// Review fix: a huge settings.json must not push the heartbeat over the server's 256 KiB limit.
func TestPiReportFits(t *testing.T) {
	var in []proto.PiInstall
	for range 64 {
		pk := make([]string, 5000)
		for j := range pk {
			pk[j] = strings.Repeat("p", 300)
		}
		in = append(in, proto.PiInstall{User: "u", Packages: pk, Providers: []string{strings.Repeat("v", 200)}})
	}
	out := fitPi(in)
	b, _ := json.Marshal(out)
	if len(b) > piMaxReport || len(out) == 0 || len(out[0].Packages) != 32 || len(out[0].Packages[0]) != 256 || len(out[0].Providers[0]) != 100 {
		t.Fatalf("report %d bytes, %d installs", len(b), len(out))
	}
	if !slices.Contains(out[len(out)-1].Warnings, "limit") {
		t.Fatal("dropped installs not marked")
	}
}

// Review fix: the heartbeat carries the latest scan, but a.facts and the fingerprint stay as they were.
func TestHeartbeatCarriesPi(t *testing.T) {
	var got proto.HeartbeatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	f := CollectFacts(map[string]string{})
	a := &agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), cl: &apiClient{base: srv.URL, hc: srv.Client()}, facts: f}
	p := []proto.PiInstall{{User: "root", Version: "1.6.0", Sessions: 2}}
	a.pi.Store(&p)
	a.heartbeat(context.Background())
	if len(got.Facts.Pi) != 1 || got.Facts.Pi[0].User != "root" || got.Facts.Fingerprint != f.Fingerprint {
		t.Fatalf("heartbeat: %+v", got.Facts)
	}
	if a.facts.Pi != nil {
		t.Fatal("a.facts changed; AI runs read it concurrently")
	}
}
