package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const (
	piRecordMax = 8 << 20 // longest JSONL record accepted from pi; longer ends the run
	piStderrMax = 4 << 10
	piProvider  = "pi-stone"
)

// PiOptions describe one pi run. pi is the unmodified upstream binary: all routing is configuration.
type PiOptions struct {
	Bin       string   // path to pi
	Dir       string   // PI_CODING_AGENT_DIR, created 0700, holds models.json and settings.json
	WorkDir   string   // working directory of the run
	Extension string   // path of the pi-stone-ext extension, loaded with -e; empty loads none
	Model     string   // must be one of Models
	Models    []string // models offered through the relay
	RelayURL  string   // Relay.URL()
	RelayKey  string   // Relay.Key()
	Env       []string // extra KEY=VALUE for the child (PATH is passed through, nothing else)
}

// PreparePiDir writes models.json (one provider: the loopback relay) and settings.json (project
// trust never) into dir. Both are 0600. The relay key is in models.json, so the directory must
// belong to the user pi runs as.
func PreparePiDir(dir, relayURL, relayKey string, models []string) error {
	if len(models) == 0 {
		return errors.New("pi: no models")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { // a directory that already existed may be looser
		return err
	}
	type model struct {
		ID string `json:"id"`
	}
	ms := make([]model, len(models))
	for i, m := range models {
		ms[i] = model{m}
	}
	mj, err := json.MarshalIndent(map[string]any{"providers": map[string]any{piProvider: map[string]any{
		"baseUrl": relayURL, "api": "openai-completions", "apiKey": relayKey, "models": ms,
	}}}, "", "  ")
	if err != nil {
		return err
	}
	if err := writePrivate(filepath.Join(dir, "models.json"), mj); err != nil {
		return err
	}
	return writePrivate(filepath.Join(dir, "settings.json"), []byte("{\n  \"defaultProjectTrust\": \"never\"\n}\n"))
}

// writePrivate writes a file that holds the relay key; an existing file's looser mode is fixed too.
func writePrivate(path string, b []byte) error {
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// Args is the pi command line: RPC mode, no session on disk, every built-in resource off.
func (o PiOptions) Args() []string {
	a := []string{"--mode", "rpc", "--no-session", "--no-extensions", "--no-builtin-tools", "--no-context-files", "--no-skills",
		"--provider", piProvider, "--model", o.Model}
	if o.Extension != "" {
		a = append(a, "-e", o.Extension)
	}
	return a
}

// childEnv passes only PATH from the host plus what pi needs; host secrets never reach pi.
func (o PiOptions) childEnv() []string {
	env := []string{"PI_CODING_AGENT_DIR=" + o.Dir, "HOME=" + o.Dir, "PI_TELEMETRY=0", "PI_OFFLINE=1", "PI_SKIP_VERSION_CHECK=1"}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	return append(env, o.Env...)
}

// PiRun is a running pi process in RPC mode.
type PiRun struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	wmu    sync.Mutex
	stderr *limitedBuffer
	done   chan struct{}
	err    error // read after done is closed
}

// StartPi writes the pi directory and starts pi. onRecord gets every stdout record (one JSON
// object, no LF) in order, from one goroutine; it must not block for long. The process is killed
// with its group when ctx ends.
func StartPi(ctx context.Context, o PiOptions, onRecord func(json.RawMessage)) (*PiRun, error) {
	ok := false
	for _, m := range o.Models {
		ok = ok || m == o.Model
	}
	if !ok {
		return nil, fmt.Errorf("pi: model %q is not in the offered models", o.Model)
	}
	if err := PreparePiDir(o.Dir, o.RelayURL, o.RelayKey, o.Models); err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, o.Bin, o.Args()...)
	cmd.Dir, cmd.Env = o.WorkDir, o.childEnv()
	setProcAttr(cmd)
	p := &PiRun{cmd: cmd, stderr: &limitedBuffer{max: piStderrMax}, done: make(chan struct{})}
	cmd.Stderr = p.stderr
	var err error
	if p.stdin, err = cmd.StdinPipe(); err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("pi: %w", err)
	}
	go func() {
		defer close(p.done)
		rerr := readRecords(out, onRecord)
		if rerr != nil {
			_ = cmd.Cancel() // oversize record or read failure: do not let the child run on unread
		}
		werr := cmd.Wait()
		switch {
		case rerr != nil:
			p.err = rerr
		case werr != nil:
			p.err = fmt.Errorf("pi exited: %w: %s", werr, p.stderr.buf.String())
		}
	}()
	return p, nil
}

// readRecords splits r on LF only (pi's framing: U+2028 inside a JSON string is data) and strips a
// preceding CR. Blank lines are skipped. A record over piRecordMax is an error.
func readRecords(r io.Reader, fn func(json.RawMessage)) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var rec []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(rec)+len(frag) > piRecordMax {
			return fmt.Errorf("pi: record over %d bytes", piRecordMax)
		}
		rec = append(rec, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		line := bytes.TrimSuffix(bytes.TrimSuffix(rec, []byte("\n")), []byte("\r"))
		if len(line) > 0 {
			fn(json.RawMessage(bytes.Clone(line)))
		}
		rec = rec[:0]
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// Send writes one command as a single JSON line.
func (p *PiRun) Send(cmd any) error {
	b, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_, err = p.stdin.Write(append(b, '\n'))
	return err
}

// Wait blocks until pi has exited and all records were delivered.
func (p *PiRun) Wait() error { <-p.done; return p.err }

// Stop closes stdin, which ends RPC mode, then kills the group if pi is still there.
func (p *PiRun) Stop() error {
	_ = p.stdin.Close()
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		_ = p.cmd.Cancel()
	}
	return p.Wait()
}
