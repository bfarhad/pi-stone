package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const (
	outputCap  = 1 << 20 // per cell
	messageCap = 64 << 10
	redacted   = "***"
)

// Executor runs the cells of a verified job. It trusts nothing about the payload except what
// the broker already checked.
type Executor struct {
	WorkRoot string // private parent dir for per-job temp dirs (inside the state dir)
	HostID   string
	Policy   Policy
	Timeout  time.Duration // per cell; zero means Policy.MaxCellSeconds
	Log      *slog.Logger
	// UpdateFile is offered to cells as $PISTONE_AGENT_UPDATE_FILE: a cell that creates it asks for an agent self-update.
	UpdateFile string
}

var secretNameHeuristic = func(n string) bool {
	n = strings.ToUpper(n)
	return strings.HasPrefix(n, "SECRET_") || strings.HasSuffix(n, "_PASSWORD") ||
		strings.HasSuffix(n, "_TOKEN") || strings.HasSuffix(n, "_KEY")
}

// secretValues lists the values to redact: names in secret_params, plus the name heuristic
// as a safety net. Empty values are skipped (nothing to hide, and "" would match everywhere).
func secretValues(p *proto.JobPayload) []string {
	var vals []string
	for k, v := range p.Params {
		if v != "" && (slices.Contains(p.SecretParams, k) || secretNameHeuristic(k)) {
			vals = append(vals, v)
		}
	}
	sort.Slice(vals, func(i, j int) bool { return len(vals[i]) > len(vals[j]) }) // longest first
	return vals
}

// limitedBuffer keeps the first max bytes and counts that more arrived. Write never fails so
// the child process is never blocked by a full pipe.
type limitedBuffer struct {
	mu   sync.Mutex // the progress ticker reads while the process writes
	buf  bytes.Buffer
	max  int
	over bool
}

func (l *limitedBuffer) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	room := l.max - l.buf.Len()
	if len(b) > room {
		l.over = true
		b = b[:room]
	}
	l.buf.Write(b)
	return len(b), nil // callers see a full write; the surplus is dropped on purpose
}

// tail copies the last n bytes written, plus pad bytes before them so a secret that crosses the cut is
// still whole when redacted.
func (l *limitedBuffer) tail(n, pad int) []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buf.Bytes()
	return bytes.Clone(b[max(0, len(b)-n-pad):])
}

// progressEvery is how often a running cell reports its output; progressTail is how much of it.
var progressEvery = 2 * time.Second

const progressTail = 64 << 10

// liveTail redacts a window of recent output and keeps its last progressTail bytes on a character boundary.
func liveTail(l *limitedBuffer, secrets []string) string {
	s, _ := finishOutput(l.tail(progressTail, maxLen(secrets)), false, secrets, 1<<30)
	if len(s) > progressTail {
		cut := len(s) - progressTail
		for cut < len(s) && !utf8.RuneStart(s[cut]) {
			cut++
		}
		s = s[cut:]
	}
	return s
}

// finishOutput redacts, makes the text valid UTF-8, and cuts it to max bytes on a character boundary.
func finishOutput(raw []byte, over bool, secrets []string, max int) (string, bool) {
	s := string(raw)
	if len(secrets) > 0 {
		pairs := make([]string, 0, 2*len(secrets))
		for _, v := range secrets {
			pairs = append(pairs, v, redacted)
		}
		s = strings.NewReplacer(pairs...).Replace(s)
	}
	s = strings.ToValidUTF8(s, "�")
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s, over = s[:cut], true
	}
	return s, over
}

func (e *Executor) cleanEnv(p *proto.JobPayload, dir, msgFile string) []string {
	path := os.Getenv("PATH")
	if path == "" {
		path = "/usr/local/bin:/usr/bin:/bin"
	}
	env := []string{"PATH=" + path, "HOME=" + dir, "TMPDIR=" + dir, "TEMP=" + dir, "TMP=" + dir, "LANG=C"}
	if runtime.GOOS == "windows" {
		for _, k := range []string{"SystemRoot", "SystemDrive", "windir", "ComSpec", "PATHEXT"} {
			if v := os.Getenv(k); v != "" {
				env = append(env, k+"="+v)
			}
		}
	}
	names := make([]string, 0, len(p.Params))
	for k := range p.Params {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		env = append(env, "PARAMETER_"+k+"="+p.Params[k])
	}
	dry := "False"
	if p.DryRun {
		dry = "True"
	}
	return append(env,
		"PISTONE_RUN_ID="+p.JobID, "PISTONE_PHASE="+p.Phase, "PISTONE_HOST="+e.HostID,
		"PISTONE_MESSAGE_FILE="+msgFile, "PISTONE_AGENT_UPDATE_FILE="+e.UpdateFile,
		"PARAMETER_DRY_RUN="+dry, // last, so a param named DRY_RUN cannot override it
	)
}

// interpreter returns the program, its leading args and the script extension for a runtime.
func interpreter(rt string) (prog string, args []string, ext string, err error) {
	switch normRuntime(rt) {
	case "bash":
		prog, err = exec.LookPath("bash")
		return prog, nil, ".sh", err
	case "python":
		if prog, err = exec.LookPath("python3"); err != nil && runtime.GOOS == "windows" {
			prog, err = exec.LookPath("python")
		}
		return prog, nil, ".py", err
	case "powershell":
		if prog, err = exec.LookPath("pwsh"); err == nil {
			return prog, []string{"-NoProfile", "-NonInteractive", "-File"}, ".ps1", nil
		}
		if runtime.GOOS == "windows" {
			prog, err = exec.LookPath("powershell.exe")
			return prog, []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"}, ".ps1", err
		}
		return "", nil, "", err
	}
	return "", nil, "", errors.New("runtime not supported")
}

// HasRuntime reports whether the runtime can be started on this host.
func HasRuntime(rt string) bool { _, _, _, err := interpreter(rt); return err == nil }

// Run executes the selected cells in order and stops at the first failure.
// A cancelled ctx (shutdown) kills the running cell and yields a failed result. progress, when not nil, gets
// the redacted tail of the running cell's output every progressEvery.
func (e *Executor) Run(ctx context.Context, p *proto.JobPayload, progress func(cell, output string)) proto.Result {
	dir, err := os.MkdirTemp(e.WorkRoot, "job-") // mode 0700
	if err != nil {
		return proto.Result{Status: proto.StatusFailed, Reason: "cannot create work dir"}
	}
	defer os.RemoveAll(dir)
	msgFile := filepath.Join(dir, "message.txt")
	if err := os.WriteFile(msgFile, nil, 0o600); err != nil {
		return proto.Result{Status: proto.StatusFailed, Reason: "cannot create message file"}
	}
	secrets := secretValues(p)
	env := e.cleanEnv(p, dir, msgFile)
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = time.Duration(e.Policy.MaxCellSeconds) * time.Second
	}
	res := proto.Result{Status: proto.StatusSucceeded, Cells: []proto.CellResult{}}
	for i, c := range SelectCells(p) {
		cr, reason := e.runCell(ctx, i, c, dir, env, secrets, timeout, progress)
		res.Cells = append(res.Cells, cr)
		if reason != "" {
			res.Status, res.Reason = proto.StatusFailed, reason
			break
		}
	}
	if b, err := os.ReadFile(msgFile); err == nil {
		if len(b) > messageCap {
			b = b[:messageCap]
		}
		res.Message, _ = finishOutput(b, false, secrets, messageCap)
	}
	return res
}

// runCell returns the cell result and a non-empty failure reason if the job must stop.
func (e *Executor) runCell(ctx context.Context, i int, c proto.Cell, dir string, env, secrets []string, timeout time.Duration, progress func(cell, output string)) (proto.CellResult, string) {
	cr := proto.CellResult{ID: c.ID, Started: time.Now().UTC()}
	fail := func(code int, out, reason string) (proto.CellResult, string) {
		cr.ExitCode, cr.Output, cr.Finished = code, out, time.Now().UTC()
		return cr, reason
	}
	prog, args, ext, err := interpreter(c.Runtime)
	if err != nil {
		return fail(-1, "runtime not available on this host", "runtime unavailable")
	}
	script := filepath.Join(dir, fmt.Sprintf("cell-%d%s", i, ext))
	if err := os.WriteFile(script, []byte(c.Source), 0o700); err != nil {
		return fail(-1, "cannot write script", "cannot write script")
	}
	defer os.Remove(script)

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, prog, append(args, script)...)
	cmd.Dir, cmd.Env, cmd.WaitDelay = dir, env, 2*time.Second
	setProcAttr(cmd)
	out := &limitedBuffer{max: outputCap + 4 + maxLen(secrets)} // room so a secret at the cap is redacted whole
	cmd.Stdout, cmd.Stderr = out, out
	if progress != nil {
		done := make(chan struct{})
		defer close(done)
		go func() {
			t := time.NewTicker(progressEvery)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					progress(c.ID, liveTail(out, secrets))
				}
			}
		}()
	}
	runErr := cmd.Run()
	cr.Finished = time.Now().UTC()
	cr.Output, cr.Truncated = finishOutput(out.buf.Bytes(), out.over, secrets, outputCap)

	switch {
	case runErr == nil:
		return cr, ""
	case ctx.Err() != nil:
		cr.ExitCode = -1
		return cr, "agent shutdown"
	case cctx.Err() != nil:
		cr.ExitCode = -1
		return cr, "timeout"
	}
	var ee *exec.ExitError
	if errors.As(runErr, &ee) {
		cr.ExitCode = ee.ExitCode()
		return cr, fmt.Sprintf("cell %s exited %d", c.ID, cr.ExitCode)
	}
	cr.ExitCode = -1
	return cr, "cannot start runtime"
}

func maxLen(ss []string) (m int) {
	for _, s := range ss {
		m = max(m, len(s))
	}
	return
}
