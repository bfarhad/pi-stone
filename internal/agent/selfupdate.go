package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Self-update: a job asks for it by writing the file named in $PISTONE_AGENT_UPDATE_FILE (the built-in linux.os.upgrade
// recipe does). After the job, the agent fetches the server's build for its OS and architecture over its own mTLS
// connection, checks the sha256 and that the new binary runs and reports the version the server named, keeps the old
// binary as <path>.prev, reports the job, and restarts into the new binary (same process id).

// ErrRestart is returned by Run when a new agent binary is in place; the caller starts it (see Reexec).
var ErrRestart = errors.New("agent restart after self-update")

const (
	fileUpdateRequest = "agent-update-request"
	agentBinaryMax    = 256 << 20
)

// executable is the running agent binary; tests point it at a copy.
var executable = func() (string, error) {
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// selfUpdate puts the server's agent build in place of exe. restart is true when a new binary is in place.
func (a *agent) selfUpdate(ctx context.Context, exe string) (msg string, restart bool, err error) {
	if runtime.GOOS == "windows" {
		return "", false, errors.New("not supported on Windows yet")
	}
	if exe == "" {
		return "", false, errors.New("the agent binary path is unknown")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	q := url.Values{"os": {runtime.GOOS}, "arch": {runtime.GOARCH}, "have": {Version}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cl.base+"/agent/v1/agent-binary?"+q.Encode(), nil)
	if err != nil {
		return "", false, err
	}
	resp, err := a.cl.hc.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return "pi-stone-agent " + Version + " is current", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return "", false, fmt.Errorf("server answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	ver, want := resp.Header.Get("X-Pistone-Version"), resp.Header.Get("X-Pistone-Sha256")
	if ver == "" || len(want) != 64 {
		return "", false, errors.New("server sent no version or sha256")
	}
	tmp := exe + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return "", false, err
	}
	defer os.Remove(tmp) // gone after the rename; left only on failure
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, agentBinaryMax+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return "", false, err
	case n > agentBinaryMax:
		return "", false, errors.New("agent build too large")
	case hex.EncodeToString(h.Sum(nil)) != want:
		return "", false, errors.New("sha256 of the downloaded build does not match")
	}
	vctx, vcancel := context.WithTimeout(ctx, 15*time.Second)
	defer vcancel()
	out, err := exec.CommandContext(vctx, tmp, "--version").Output()
	if err != nil {
		return "", false, fmt.Errorf("the new build does not run: %v", err)
	}
	if !strings.HasPrefix(string(out), "pi-stone-agent "+ver+" ") {
		return "", false, fmt.Errorf("the server's build reports %q, not %s", strings.TrimSpace(string(out)), ver)
	}
	prev := exe + ".prev"
	if err := os.Rename(exe, prev); err != nil {
		return "", false, err
	}
	if err := os.Rename(tmp, exe); err != nil {
		if rerr := os.Rename(prev, exe); rerr != nil {
			return "", false, fmt.Errorf("%v; restoring the old binary failed too: %v", err, rerr)
		}
		return "", false, err
	}
	return "pi-stone-agent updated from " + Version + " to " + ver + "; it restarts after this job (the old binary is " + prev + ")", true, nil
}

// afterJob runs the self-update a successful, real job asked for, and adds the outcome to the job's message.
func (a *agent) afterJob(ctx context.Context, ok bool, msg string) string {
	req := a.st.path(fileUpdateRequest)
	if _, err := os.Stat(req); err != nil {
		return msg
	}
	os.Remove(req)
	if !ok {
		return msg
	}
	note, restart, err := a.selfUpdate(ctx, a.exe)
	if err != nil {
		a.log.Warn("agent self-update failed", "error", err.Error())
		note = "pi-stone-agent update failed: " + err.Error()
	} else {
		a.log.Info("agent self-update", "result", note)
	}
	if restart {
		a.restart.Store(true)
	}
	if msg = strings.TrimRight(msg, "\n"); msg != "" {
		msg += "\n"
	}
	return msg + note
}
