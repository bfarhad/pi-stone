//go:build !windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/proto"
)

// Self-update: only a successful real job that asks for it updates; a bad sum or a build that reports another
// version is refused and the old binary stays; a good build replaces the binary, keeps .prev and makes Run restart.
func TestSelfUpdate(t *testing.T) {
	f, dir := newEnrolled(t)
	exe := filepath.Join(t.TempDir(), "pi-stone-agent")
	oldBin := "#!/bin/sh\necho old\n"
	if err := os.WriteFile(exe, []byte(oldBin), 0o755); err != nil {
		t.Fatal(err)
	}
	was := executable
	executable = func() (string, error) { return exe, nil }
	t.Cleanup(func() { executable = was })
	newBin := "#!/bin/sh\necho 'pi-stone-agent 9.9.9 (commit x, test)'\n"
	set := func(ver, sum string) {
		f.mu.Lock()
		f.binary, f.binVersion, f.binSum = []byte(newBin), ver, sum
		f.mu.Unlock()
	}
	set("9.9.9", "")
	ask := `: > "$PISTONE_AGENT_UPDATE_FILE"`
	run := func(id, src string, dry bool) proto.Result {
		p := basePayload(id, "host-1", bashCell("c", src))
		p.DryRun = dry
		f.enqueue(f.envelope(p))
		return f.waitResult(id)
	}
	binIs := func(want string) bool { b, _ := os.ReadFile(exe); return string(b) == want }
	a := startAgent(t, f, dir, nil)

	run("job-dry", ask, true)
	if r := run("job-fail", ask+"; exit 3", false); r.Status != proto.StatusFailed || strings.Contains(r.Message, "pi-stone-agent") {
		t.Fatalf("failed job: %+v", r)
	}
	if !binIs(oldBin) {
		t.Fatal("a dry run or a failed job updated the agent")
	}
	set("9.9.9", strings.Repeat("0", 64))
	if r := run("job-sum", ask, false); r.Status != proto.StatusSucceeded || !strings.Contains(r.Message, "update failed: sha256") {
		t.Fatalf("bad sum: %+v", r)
	}
	set("9.9.8", "")
	if r := run("job-ver", ask, false); !strings.Contains(r.Message, "not 9.9.8") || !binIs(oldBin) {
		t.Fatalf("wrong version: %+v", r)
	}
	if fileExists(exe+".new") || fileExists(exe+".prev") {
		t.Fatal("refused updates left files")
	}

	set("9.9.9", "")
	// one enqueue: the next poll hands out both jobs, and the one after the update must still run
	f.enqueue(f.envelope(basePayload("job-up", "host-1", bashCell("c", `echo upgraded > "$PISTONE_MESSAGE_FILE"; `+ask))),
		f.envelope(basePayload("job-next", "host-1", bashCell("c", "echo next"))))
	r := f.waitResult("job-up")
	if n := f.waitResult("job-next"); n.Status != proto.StatusSucceeded {
		t.Fatalf("job in the same batch: %+v", n)
	}
	if r.Status != proto.StatusSucceeded || !strings.Contains(r.Message, "upgraded\npi-stone-agent updated from "+Version+" to 9.9.9") {
		t.Fatalf("update: %+v", r)
	}
	if prev, _ := os.ReadFile(exe + ".prev"); !binIs(newBin) || string(prev) != oldBin {
		t.Fatal("binary not swapped with .prev kept")
	}
	// Run ends by itself after the batch; cancelling first would race and return nil
	if err := a.wait(); !errors.Is(err, ErrRestart) {
		t.Fatalf("Run returned %v, want ErrRestart", err)
	}
	if fileExists(filepath.Join(dir, fileUpdateRequest)) {
		t.Fatal("update request left behind")
	}
}
