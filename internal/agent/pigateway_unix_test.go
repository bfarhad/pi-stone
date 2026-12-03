//go:build !windows

package agent

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readModels(t *testing.T, home string) (map[string]map[string]any, os.FileInfo) {
	t.Helper()
	p := filepath.Join(home, piModelsFile)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Providers map[string]map[string]any }
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(p)
	return doc.Providers, fi
}

// Spec pi-host-relay: not opted in; other providers kept; removed when unlisted.
func TestPiGatewayFiles(t *testing.T) {
	me := uint32(os.Getuid())
	root, deploy, nopi := t.TempDir(), t.TempDir(), t.TempDir()
	orig := `{"providers":{"openrouter":{"baseUrl":"https://openrouter.ai/api/v1","apiKey":"$OPENROUTER_API_KEY"}},"extra":1}`
	writeIn(t, root, piModelsFile, orig)
	writeIn(t, deploy, ".pi/agent/settings.json", `{}`)
	accts := []piAccount{{name: "root", uid: me, home: root, gid: uint32(os.Getgid())}, {name: "deploy", uid: me, home: deploy, gid: uint32(os.Getgid())},
		{name: "nopi", uid: me, home: nopi, gid: uint32(os.Getgid())}}

	keys, skipped := piGatewayFiles(accts, []string{"root", "nopi", "ghost"}, nil, "http://127.0.0.1:47011/v1", []string{"m1"})
	if len(keys) != 1 || skipped["nopi"] == "" || skipped["ghost"] != "no such account" || skipped["root"] != "" {
		t.Fatalf("keys %v skipped %v", keys, skipped)
	}
	ps, fi := readModels(t, root)
	if ps["openrouter"]["apiKey"] != "$OPENROUTER_API_KEY" || ps["pi-stone"]["baseUrl"] != "http://127.0.0.1:47011/v1" || fi.Mode().Perm() != 0o600 {
		t.Fatalf("models.json %v %v", ps, fi.Mode())
	}
	key := ps["pi-stone"]["apiKey"].(string)
	if keys[key] != "root" {
		t.Fatalf("relay key %v", keys)
	}
	if b, _ := os.ReadFile(filepath.Join(root, piModelsFile+".pi-stone.bak")); string(b) != orig {
		t.Fatalf("backup %q", b)
	}
	if _, err := os.Stat(filepath.Join(deploy, piModelsFile)); !os.IsNotExist(err) {
		t.Fatal("deploy changed although not listed")
	}
	// a restart keeps the key and writes nothing
	before, _ := os.ReadFile(filepath.Join(root, piModelsFile))
	keys2, _ := piGatewayFiles(accts, []string{"root"}, nil, "http://127.0.0.1:47011/v1", []string{"m1"})
	after, _ := os.ReadFile(filepath.Join(root, piModelsFile))
	if keys2[key] != "root" || string(before) != string(after) {
		t.Fatalf("restart changed key or file: %v", keys2)
	}
	// unlisted: the provider goes, the rest stays
	if keys3, sk := piGatewayFiles(accts, nil, []string{"root"}, "", nil); len(keys3) != 0 || len(sk) != 0 {
		t.Fatalf("drop: %v %v", keys3, sk)
	}
	ps, _ = readModels(t, root)
	if _, ok := ps["pi-stone"]; ok || ps["openrouter"] == nil {
		t.Fatalf("after drop %v", ps)
	}
}

// Spec pi-host-relay: symlinked file; invalid file left alone.
func TestPiGatewayRefuses(t *testing.T) {
	me := uint32(os.Getuid())
	home, outside := t.TempDir(), t.TempDir()
	target := writeIn(t, outside, "passwd", "root:x:0:0::/root:/bin/sh\n")
	writeIn(t, home, ".pi/agent/settings.json", `{}`)
	if err := os.Symlink(target, filepath.Join(home, piModelsFile)); err != nil {
		t.Fatal(err)
	}
	bad := t.TempDir()
	writeIn(t, bad, piModelsFile, `{"providers": [1]}`)
	accts := []piAccount{{name: "root", uid: me, home: home}, {name: "bad", uid: me, home: bad}}
	keys, skipped := piGatewayFiles(accts, []string{"root", "bad"}, nil, "http://127.0.0.1:1/v1", []string{"m"})
	if len(keys) != 0 || !strings.Contains(skipped["root"], "symlink") || !strings.Contains(skipped["bad"], "providers") {
		t.Fatalf("keys %v skipped %v", keys, skipped)
	}
	if b, _ := os.ReadFile(target); string(b) != "root:x:0:0::/root:/bin/sh\n" {
		t.Fatal("symlink target changed")
	}
	if fi, _ := os.Lstat(filepath.Join(home, piModelsFile)); fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced")
	}
}

// Spec pi-host-relay: wrong key; loopback only; new keys reject old ones at once.
func TestHostRelay(t *testing.T) {
	gw, _ := fakeGateway(t, 200, "ok")
	var gotUser string
	gw.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser = r.Header.Get(relayPiUserHeader)
		_, _ = w.Write([]byte("ok"))
	})
	r, err := NewHostRelay(gw.Client(), gw.URL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !strings.HasPrefix(r.URL(), "http://127.0.0.1:") {
		t.Fatalf("url %s", r.URL())
	}
	post := func(key string) int {
		req, _ := http.NewRequest("POST", r.URL()+"/chat/completions", strings.NewReader(`{}`))
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if post("anything") != 401 {
		t.Fatal("no keys yet, but accepted")
	}
	r.SetKeys(map[string]string{"k-root": "root", "k-deploy": "deploy"})
	if post("") != 401 || post("k-other") != 401 {
		t.Fatal("bad key accepted")
	}
	if post("k-deploy") != 200 || gotUser != "deploy" {
		t.Fatalf("forwarded as %q", gotUser)
	}
	r.SetKeys(map[string]string{"k-root-2": "root"})
	if post("k-root") != 401 || post("k-root-2") != 200 || gotUser != "root" {
		t.Fatal("rotation")
	}
	// port taken: an error the agent logs, not a shared port
	if _, err := NewHostRelay(gw.Client(), gw.URL, r.ln.Addr().(*net.TCPAddr).Port); err == nil {
		t.Fatal("second relay on a taken port")
	}
}
