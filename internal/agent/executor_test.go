package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/proto"
)

func newExec(t *testing.T) (*Executor, string) {
	t.Helper()
	needBash(t)
	root := filepath.Join(t.TempDir(), "work")
	os.MkdirAll(root, 0o700)
	pol := Policy{}
	pol.applyDefaults()
	return &Executor{WorkRoot: root, HostID: "host-1", Policy: pol, Timeout: 10 * time.Second}, root
}

func runJob(t *testing.T, e *Executor, p proto.JobPayload) proto.Result {
	t.Helper()
	return e.Run(context.Background(), &p, nil)
}

func TestExecParameters(t *testing.T) {
	e, root := newExec(t)
	p := basePayload("j", "host-1", bashCell("c1", `echo "hello $PARAMETER_NAME"`))
	p.Params = map[string]string{"NAME": "world"}
	r := runJob(t, e, p)
	if r.Status != proto.StatusSucceeded || !strings.Contains(r.Cells[0].Output, "hello world") {
		t.Fatalf("%+v", r)
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Errorf("temp files not removed: %v", ents)
	}
}

func TestExecStopOnFailure(t *testing.T) {
	e, _ := newExec(t)
	marker := filepath.Join(t.TempDir(), "ran")
	p := basePayload("j", "host-1", bashCell("c1", "echo one; exit 3"), bashCell("c2", "touch "+marker))
	r := runJob(t, e, p)
	if r.Status != proto.StatusFailed || len(r.Cells) != 1 || r.Cells[0].ExitCode != 3 {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("second cell ran after a failure")
	}
}

func TestExecTimeout(t *testing.T) {
	e, root := newExec(t)
	e.Timeout = 400 * time.Millisecond
	start := time.Now()
	r := runJob(t, e, basePayload("j", "host-1", bashCell("c1", "echo started; sleep 30")))
	if r.Status != proto.StatusFailed || r.Reason != "timeout" {
		t.Fatalf("%+v", r)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Fatalf("took %s", d)
	}
	if !strings.Contains(r.Cells[0].Output, "started") {
		t.Error("output before the kill must be kept")
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Errorf("temp files not removed after timeout: %v", ents)
	}
}

func TestExecMessageFile(t *testing.T) {
	e, _ := newExec(t)
	r := runJob(t, e, basePayload("j", "host-1", bashCell("c1", `echo "all good" > "$PISTONE_MESSAGE_FILE"`)))
	if r.Status != proto.StatusSucceeded || strings.TrimSpace(r.Message) != "all good" {
		t.Fatalf("%+v", r)
	}
}

func TestExecDryRunFlag(t *testing.T) {
	for _, tc := range []struct {
		dry  bool
		want string
	}{{true, "True"}, {false, "False"}} {
		e, _ := newExec(t)
		p := basePayload("j", "host-1", bashCell("c1", `printf %s "$PARAMETER_DRY_RUN"`))
		p.DryRun = tc.dry
		p.Params = map[string]string{"DRY_RUN": "spoofed"} // a param must not override the flag
		if r := runJob(t, e, p); r.Cells[0].Output != tc.want {
			t.Errorf("dry=%v output %q want %q", tc.dry, r.Cells[0].Output, tc.want)
		}
	}
}

func TestExecDryRunPrefersCheckCells(t *testing.T) {
	e, _ := newExec(t)
	marker := filepath.Join(t.TempDir(), "applied")
	p := basePayload("j", "host-1", bashCell("apply", "touch "+marker), cell("check", "bash", "check", "echo checking"))
	p.DryRun = true
	r := runJob(t, e, p)
	if r.Status != proto.StatusSucceeded || len(r.Cells) != 1 || r.Cells[0].ID != "check" {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("apply cell ran during a dry run that has check cells")
	}
}

func TestExecNoMatchingCells(t *testing.T) {
	e, _ := newExec(t)
	c := bashCell("c", "exit 1")
	c.OS = []string{"plan9"}
	if r := runJob(t, e, basePayload("j", "host-1", c)); r.Status != proto.StatusSucceeded || len(r.Cells) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestExecCleanEnvAndVars(t *testing.T) {
	e, _ := newExec(t)
	t.Setenv("AGENT_PRIVATE_SENTINEL", "leak")
	p := basePayload("job-42", "host-1", bashCell("c1", `env`))
	p.Phase = "apply"
	out := runJob(t, e, p).Cells[0].Output
	if strings.Contains(out, "AGENT_PRIVATE_SENTINEL") {
		t.Error("agent environment leaked into the cell")
	}
	for _, want := range []string{"PISTONE_RUN_ID=job-42", "PISTONE_PHASE=apply", "PISTONE_HOST=host-1", "PISTONE_MESSAGE_FILE=", "PARAMETER_DRY_RUN=False"} {
		if !strings.Contains(out, want) {
			t.Errorf("env lacks %s", want)
		}
	}
}

func TestExecPrivateWorkDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix modes")
	}
	e, _ := newExec(t)
	out := runJob(t, e, basePayload("j", "host-1", bashCell("c1", `ls -ld "$TMPDIR"`))).Cells[0].Output
	if !strings.HasPrefix(out, "drwx------") {
		t.Fatalf("work dir not 0700: %q", out)
	}
}

func TestExecSecretRedaction(t *testing.T) {
	e, root := newExec(t)
	const named, heur = "hunter2-named-value", "heuristic-pw-value"
	p := basePayload("j", "host-1", bashCell("c1", `
echo "named=$PARAMETER_API"
echo "heur=$PARAMETER_DB_PASSWORD" >&2
grep -rl "$PARAMETER_API" "$TMPDIR" || echo not-on-disk
echo "$PARAMETER_API" > "$PISTONE_MESSAGE_FILE"`))
	p.Params = map[string]string{"API": named, "DB_PASSWORD": heur, "PLAIN": "visible"}
	p.SecretParams = []string{"API"}
	r := runJob(t, e, p)
	out := r.Cells[0].Output
	if strings.Contains(out, named) || strings.Contains(out, heur) || strings.Contains(r.Message, named) {
		t.Fatalf("secret leaked: %q / %q", out, r.Message)
	}
	if !strings.Contains(out, "named=***") || !strings.Contains(out, "heur=***") || !strings.Contains(out, "not-on-disk") {
		t.Fatalf("unexpected output %q", out)
	}
	if r.Message != "***\n" {
		t.Errorf("message %q", r.Message)
	}
	// Also nothing in the work root afterwards.
	filepath.WalkDir(root, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() {
			t.Errorf("leftover file %s", p)
		}
		return nil
	})
}

func TestExecOutputCap(t *testing.T) {
	tests := []struct {
		name      string
		src       string
		wantLen   int
		truncated bool
	}{
		{"under cap", `head -c 1000 /dev/zero | tr '\0' a`, 1000, false},
		{"exactly cap", `head -c 1048576 /dev/zero | tr '\0' a`, 1 << 20, false},
		{"over cap", `head -c 2097152 /dev/zero | tr '\0' a`, 1 << 20, true},
		// 2-byte char straddles the cap: it must be dropped whole, not cut in half
		{"multibyte at cap", `head -c 1048575 /dev/zero | tr '\0' a; printf 'é'`, 1<<20 - 1, true},
		{"3-byte char at cap", `head -c 1048574 /dev/zero | tr '\0' a; printf '€'`, 1<<20 - 2, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newExec(t)
			c := runJob(t, e, basePayload("j", "host-1", bashCell("c1", tc.src))).Cells[0]
			if len(c.Output) != tc.wantLen || c.Truncated != tc.truncated || !utf8.ValidString(c.Output) {
				t.Fatalf("len=%d truncated=%v valid=%v", len(c.Output), c.Truncated, utf8.ValidString(c.Output))
			}
		})
	}
}

func TestExecSecretAtCapIsRedactedWhole(t *testing.T) {
	e, _ := newExec(t)
	p := basePayload("j", "host-1", bashCell("c1", `head -c 1048570 /dev/zero | tr '\0' a; printf %s "$PARAMETER_TOK"`))
	p.Params = map[string]string{"TOK": "SECRETSECRETSECRET"}
	p.SecretParams = []string{"TOK"}
	out := runJob(t, e, p).Cells[0].Output
	if strings.Contains(out, "SECRET") || strings.Contains(out, "SECRE") {
		t.Fatal("secret (or a prefix of it) leaked at the cap boundary")
	}
}

func TestExecInvalidUtf8OutputIsMadeValid(t *testing.T) {
	e, _ := newExec(t)
	c := runJob(t, e, basePayload("j", "host-1", bashCell("c1", `printf 'a\xffb'`))).Cells[0]
	if !utf8.ValidString(c.Output) {
		t.Fatal("output not valid UTF-8")
	}
}

func TestExecPythonAndPowerShell(t *testing.T) {
	e, _ := newExec(t)
	for _, tc := range []struct{ rt, bin, src, want string }{
		{"python", "python3", `import os; print("py", os.environ["PARAMETER_X"])`, "py 1"},
		{"powershell", "pwsh", `Write-Output "ps $env:PARAMETER_X"`, "ps 1"},
	} {
		t.Run(tc.rt, func(t *testing.T) {
			if _, err := exec.LookPath(tc.bin); err != nil {
				t.Skip(tc.bin + " not installed")
			}
			p := basePayload("j", "host-1", cell("c", tc.rt, "apply", tc.src))
			p.Params = map[string]string{"X": "1"}
			r := runJob(t, e, p)
			if r.Status != proto.StatusSucceeded || !strings.Contains(r.Cells[0].Output, tc.want) {
				t.Fatalf("%+v", r)
			}
		})
	}
}

func TestExecShutdownKillsCellAndReports(t *testing.T) {
	e, _ := newExec(t)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(300 * time.Millisecond); cancel() }()
	p := basePayload("j", "host-1", bashCell("c1", "sleep 30"))
	start := time.Now()
	r := e.Run(ctx, &p, nil)
	if r.Status != proto.StatusFailed || r.Reason != "agent shutdown" || time.Since(start) > 8*time.Second {
		t.Fatalf("%+v after %s", r, time.Since(start))
	}
}

func TestSecretValuesLongestFirst(t *testing.T) {
	got := secretValues(&proto.JobPayload{Params: map[string]string{"A": "abc", "B": "abcdef", "C": ""}, SecretParams: []string{"A", "B", "C"}})
	if len(got) != 2 || got[0] != "abcdef" {
		t.Fatalf("%v", got)
	}
}
