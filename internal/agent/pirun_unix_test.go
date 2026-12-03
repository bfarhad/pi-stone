//go:build !windows

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakePi stands in for pi: it writes its arguments and environment to files, answers every stdin
// line with a record and exits when stdin closes.
const fakePi = `#!/bin/sh
printf '%s\n' "$@" > "$PI_CODING_AGENT_DIR/args.txt"
env > "$PI_CODING_AGENT_DIR/env.txt"
pwd > "$PI_CODING_AGENT_DIR/cwd.txt"
printf '{"type":"ready","s":"a\342\200\250b"}\r\n\n'
while IFS= read -r line; do printf '{"type":"echo","line":%s}\n' "$line"; done
`

type recs struct {
	mu sync.Mutex
	l  []string
}

func (r *recs) add(m json.RawMessage) { r.mu.Lock(); r.l = append(r.l, string(m)); r.mu.Unlock() }
func (r *recs) get() []string         { r.mu.Lock(); defer r.mu.Unlock(); return append([]string(nil), r.l...) }

func piOpts(t *testing.T, script string) PiOptions {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "pi")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	return PiOptions{Bin: bin, Dir: filepath.Join(root, "agentdir"), WorkDir: work, Extension: "/opt/ext/index.ts",
		Model: "good/model", Models: []string{"good/model", "other/model"}, RelayURL: "http://127.0.0.1:1/v1", RelayKey: "relay-key-123"}
}

// pi launcher: locked flags, clean environment, models.json points at the relay only
func TestStartPiConfinesAndTalks(t *testing.T) {
	t.Setenv("HOST_SECRET", "must-not-reach-pi")
	t.Setenv("OPENROUTER_API_KEY", "must-not-reach-pi")
	o := piOpts(t, fakePi)
	var got recs
	p, err := StartPi(t.Context(), o, got.add)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "first record", 5*time.Second, func() bool { return len(got.get()) == 1 })
	if err := p.Send(map[string]any{"type": "get_state", "id": "1"}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "echo record", 5*time.Second, func() bool { return len(got.get()) == 2 })
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	l := got.get()
	var ready struct{ S string }
	if err := json.Unmarshal([]byte(l[0]), &ready); err != nil || ready.S != "a\u2028b" { // CRLF stripped, U+2028 kept inside the record
		t.Fatalf("record 0 %q: %v %q", l[0], err, ready.S)
	}
	if l[1] != `{"type":"echo","line":{"id":"1","type":"get_state"}}` {
		t.Fatalf("record 1 %s", l[1])
	}

	rd := func(n string) string { b, _ := os.ReadFile(filepath.Join(o.Dir, n)); return string(b) }
	args := rd("args.txt")
	for _, want := range []string{"--mode\nrpc", "--no-session", "--no-extensions", "--no-builtin-tools", "--no-context-files", "--no-skills", "--provider\npi-stone", "--model\ngood/model", "-e\n/opt/ext/index.ts"} {
		if !strings.Contains(args, want) {
			t.Errorf("args lack %q:\n%s", want, args)
		}
	}
	env := rd("env.txt")
	for _, want := range []string{"PI_OFFLINE=1", "PI_TELEMETRY=0", "PI_SKIP_VERSION_CHECK=1", "PI_CODING_AGENT_DIR=" + o.Dir} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %q", want)
		}
	}
	if strings.Contains(env, "must-not-reach-pi") {
		t.Error("host secret reached pi")
	}
	if !strings.HasSuffix(strings.TrimSpace(rd("cwd.txt")), "work") {
		t.Errorf("cwd %q", rd("cwd.txt"))
	}

	var mj struct {
		Providers map[string]struct {
			BaseURL, API, APIKey string
			Models               []struct{ ID string }
		}
	}
	if err := json.Unmarshal([]byte(rd("models.json")), &mj); err != nil || len(mj.Providers) != 1 {
		t.Fatalf("models.json: %v %s", err, rd("models.json"))
	}
	pv := mj.Providers["pi-stone"]
	if pv.BaseURL != o.RelayURL || pv.API != "openai-completions" || pv.APIKey != "relay-key-123" || len(pv.Models) != 2 {
		t.Fatalf("provider %+v", pv)
	}
	if !strings.Contains(rd("settings.json"), `"defaultProjectTrust": "never"`) {
		t.Fatal("settings.json")
	}
	for _, n := range []string{"models.json", "settings.json"} {
		if st, _ := os.Stat(filepath.Join(o.Dir, n)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %o", n, st.Mode().Perm())
		}
	}
}

func TestStartPiRejectsUnofferedModel(t *testing.T) {
	o := piOpts(t, fakePi)
	o.Model = "evil/model"
	if _, err := StartPi(t.Context(), o, func(json.RawMessage) {}); err == nil {
		t.Fatal("want error")
	}
}

// an endless record must end the run instead of growing memory
func TestStartPiOversizeRecordEndsRun(t *testing.T) {
	o := piOpts(t, "#!/bin/sh\nhead -c 9000000 /dev/zero | tr '\\0' a\nsleep 30\n")
	p, err := StartPi(t.Context(), o, func(json.RawMessage) { t.Error("record delivered") })
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.Wait() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "record over") {
			t.Fatalf("err %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("run did not end")
	}
}

// a pi that crashes reports its exit and stderr
func TestStartPiCrash(t *testing.T) {
	o := piOpts(t, "#!/bin/sh\necho boom >&2\nexit 3\n")
	p, err := StartPi(t.Context(), o, func(json.RawMessage) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Wait(); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err %v", err)
	}
}

// an existing, loose directory and files are tightened because models.json holds the relay key
func TestPreparePiDirTightensModes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "models.json"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := PreparePiDir(dir, "http://127.0.0.1:1/v1", "k", []string{"m"}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{".", "models.json", "settings.json"} {
		want := os.FileMode(0o600)
		if n == "." {
			want = 0o700
		}
		if st, _ := os.Stat(filepath.Join(dir, n)); st.Mode().Perm() != want {
			t.Errorf("%s mode %o", n, st.Mode().Perm())
		}
	}
	if err := PreparePiDir(dir, "u", "k", nil); err == nil {
		t.Error("no models must fail")
	}
}
