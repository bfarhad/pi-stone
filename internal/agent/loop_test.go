package agent

import (
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/ca"
	"github.com/bfarhad/pi-stone/internal/proto"
)

func newEnrolled(t *testing.T) (*fakeServer, string) {
	t.Helper()
	needBash(t)
	f := newFakeServer(t)
	dir := filepath.Join(t.TempDir(), "state")
	enrollAgent(t, f, dir)
	return f, dir
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestLoopTamperedJobRejectedAndNothingRuns(t *testing.T) {
	f, dir := newEnrolled(t)
	marker := filepath.Join(t.TempDir(), "ran")
	env := f.envelope(basePayload("job-tamper", "host-1", bashCell("c", "touch "+marker)))
	env.Payload[len(env.Payload)-4] ^= 1 // flips a byte of the nonce: still JSON, signature broken
	f.enqueue(env)
	startAgent(t, f, dir, nil)
	r := f.waitResult("job-tamper")
	if r.Status != proto.StatusRejected || r.Reason != ReasonBadSignature {
		t.Fatalf("%+v", r)
	}
	if fileExists(marker) {
		t.Fatal("tampered job was executed")
	}
}

func TestLoopRejectionsPostReason(t *testing.T) {
	f, dir := newEnrolled(t)
	marker := filepath.Join(t.TempDir(), "ran")
	touch := bashCell("c", "touch "+marker)
	badHash := touch
	badHash.Sha256 = strings.Repeat("0", 64)
	expired := basePayload("job-expired", "host-1", touch)
	expired.Expires = time.Now().Add(-time.Hour)
	reboot := basePayload("job-risk", "host-1", touch)
	reboot.Risk = "reboot"
	ts := basePayload("job-ts", "host-1", cell("c", "typescript", "apply", "x"))
	f.enqueue(
		f.envelope(basePayload("job-host", "host-2", touch)),
		f.envelope(expired),
		f.envelope(basePayload("job-hash", "host-1", badHash)),
		f.envelope(reboot),
		f.envelope(ts),
	)
	startAgent(t, f, dir, nil)
	for id, reason := range map[string]string{
		"job-host": ReasonWrongHost, "job-expired": ReasonExpired, "job-hash": ReasonHashMismatch,
		"job-risk": ReasonRisk, "job-ts": ReasonRuntime,
	} {
		r := f.waitResult(id)
		if r.Status != proto.StatusRejected || r.Reason != reason {
			t.Errorf("%s: %+v want reason %q", id, r, reason)
		}
	}
	if fileExists(marker) {
		t.Fatal("a rejected job ran")
	}
}

func TestLoopRunsJobHeartbeatFactsAndNoLeakInLogs(t *testing.T) {
	f, dir := newEnrolled(t)
	p := basePayload("job-ok", "host-1", bashCell("c", `echo "hello $PARAMETER_NAME $PARAMETER_PW"`))
	p.Params = map[string]string{"NAME": "world", "PW": "very-secret-value"}
	p.SecretParams = []string{"PW"}
	f.enqueue(f.envelope(p))
	a := startAgent(t, f, dir, nil)
	r := f.waitResult("job-ok")
	if r.Status != proto.StatusSucceeded || len(r.Cells) != 1 || r.Cells[0].Output != "hello world ***\n" {
		t.Fatalf("%+v", r)
	}
	waitFor(t, "heartbeat", 5*time.Second, func() bool { return f.count(&f.heartbeats) > 0 })
	f.mu.Lock()
	facts := f.facts[0]
	f.mu.Unlock()
	if facts.Hostname == "" || facts.Arch != runtime.GOARCH || facts.Fingerprint == "" || facts.AgentVersion == "" || facts.OSFamily == "" {
		t.Errorf("facts %+v", facts)
	}
	if _, ok := facts.Runtimes["bash"]; !ok {
		t.Errorf("bash not detected: %v", facts.Runtimes)
	}
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a.log.String(), "very-secret-value") || strings.Contains(a.log.String(), "good-token") {
		t.Error("secret in logs")
	}
	if fileExists(filepath.Join(dir, fileInflight)) {
		t.Error("in-flight marker left after a posted result")
	}
}

func TestLoopReplayAfterRestartAndNoReenroll(t *testing.T) {
	f, dir := newEnrolled(t)
	counter := filepath.Join(t.TempDir(), "count")
	env := f.envelope(basePayload("job-once", "host-1", bashCell("c", `echo x >> `+counter)))
	f.enqueue(env)
	a := startAgent(t, f, dir, nil)
	if r := f.waitResult("job-once"); r.Status != proto.StatusSucceeded {
		t.Fatalf("%+v", r)
	}
	a.stop()
	time.Sleep(500 * time.Millisecond) // let the old long poll on the fake server end so it cannot take the job
	// restart on the same state dir; the server redelivers the same signed envelope
	f.enqueue(env)
	startAgent(t, f, dir, nil)
	waitFor(t, "second post", 15*time.Second, func() bool { return len(f.results("job-once")) >= 2 })
	rs := f.results("job-once")
	if rs[1].Status != proto.StatusRejected || rs[1].Reason != ReasonReplay {
		t.Fatalf("second result %+v", rs[1])
	}
	if b, _ := os.ReadFile(counter); strings.Count(string(b), "x") != 1 {
		t.Fatalf("job ran %d times", strings.Count(string(b), "x"))
	}
	if n := f.count(&f.enrolls); n != 1 {
		t.Errorf("re-enrolled: %d enrolls", n)
	}
}

func TestLoopEmptyEarlyPollIsNotAnError(t *testing.T) {
	f, dir := newEnrolled(t)
	f.mu.Lock()
	f.pollEmpty = 3 // the server ends superseded polls with an empty list at once
	f.mu.Unlock()
	f.enqueue(f.envelope(basePayload("job-after-empty", "host-1", bashCell("c", "echo ok"))))
	a := startAgent(t, f, dir, nil)
	if r := f.waitResult("job-after-empty"); r.Status != proto.StatusSucceeded {
		t.Fatalf("%+v", r)
	}
	a.stop()
	if strings.Contains(a.log.String(), "poll failed") {
		t.Errorf("empty early poll treated as error: %s", a.log.String())
	}
}

func TestLoopPollErrorsBackOffAndRecover(t *testing.T) {
	f, dir := newEnrolled(t)
	f.mu.Lock()
	f.pollFail = 2
	f.mu.Unlock()
	f.enqueue(f.envelope(basePayload("job-after-errors", "host-1", bashCell("c", "echo ok"))))
	a := startAgent(t, f, dir, nil)
	if r := f.waitResult("job-after-errors"); r.Status != proto.StatusSucceeded {
		t.Fatalf("%+v", r)
	}
	a.stop()
	if n := strings.Count(a.log.String(), "poll failed"); n != 2 {
		t.Errorf("poll failures logged: %d", n)
	}
}

func TestBackoffBoundsAndReset(t *testing.T) {
	b := &backoff{max: 8 * time.Second}
	var prevMax time.Duration
	for i := 0; i < 8; i++ {
		d := b.next()
		if d < 500*time.Millisecond || d > 8*time.Second {
			t.Fatalf("step %d: %s out of range", i, d)
		}
		if b.cur < prevMax {
			t.Fatalf("not monotonic")
		}
		prevMax = b.cur
	}
	if b.cur != 8*time.Second {
		t.Errorf("cap %s", b.cur)
	}
	b.reset()
	if d := b.next(); d > time.Second {
		t.Errorf("after reset %s", d)
	}
	// jitter: not every draw is identical
	seen := map[time.Duration]bool{}
	for i := 0; i < 20; i++ {
		seen[(&backoff{max: time.Minute, cur: 30 * time.Second}).next()] = true
	}
	if len(seen) < 2 {
		t.Error("no jitter")
	}
}

func TestLoopCrashRecoveryDoesNotRerun(t *testing.T) {
	f, dir := newEnrolled(t)
	marker := filepath.Join(t.TempDir(), "ran")
	// simulate: agent died mid-cell of job-crash, leaving the in-flight marker
	os.WriteFile(filepath.Join(dir, fileInflight), []byte(`{"job_id":"job-crash"}`), 0o600)
	// the server (wrongly) redelivers the same job; it must not run either
	st, _ := OpenState(dir)
	seen, _ := st.OpenSeen(time.Now())
	seen.Add("job-crash", time.Now().Add(time.Hour))
	seen.Close()
	f.enqueue(f.envelope(func() proto.JobPayload {
		p := basePayload("job-crash", "host-1", bashCell("c", "touch "+marker))
		return p
	}()))
	a := startAgent(t, f, dir, nil)
	waitFor(t, "recovery result", 10*time.Second, func() bool { return len(f.results("job-crash")) > 0 })
	r := f.results("job-crash")[0]
	if r.Status != proto.StatusFailed || r.Reason != "agent restarted" {
		t.Fatalf("%+v", r)
	}
	waitFor(t, "marker removed", 5*time.Second, func() bool { return !fileExists(filepath.Join(dir, fileInflight)) })
	a.stop()
	if fileExists(marker) {
		t.Fatal("job re-run after crash")
	}
}

func TestLoopCrashRecoveryRetriesUntilServerAnswers(t *testing.T) {
	f, dir := newEnrolled(t)
	os.WriteFile(filepath.Join(dir, fileInflight), []byte(`{"job_id":"job-crash2"}`), 0o600)
	f.srv.Close() // server down at start
	a := startAgent(t, f, dir, nil)
	time.Sleep(300 * time.Millisecond)
	a.stop() // shutdown while recovering must return promptly (checked by stop)
	if !fileExists(filepath.Join(dir, fileInflight)) {
		t.Error("marker removed although the result was never delivered")
	}
}

func TestLoopInflightMarkerExistsWhileRunning(t *testing.T) {
	f, dir := newEnrolled(t)
	f.enqueue(f.envelope(basePayload("job-slow", "host-1", bashCell("c", "sleep 1"))))
	a := startAgent(t, f, dir, nil)
	waitFor(t, "in-flight marker", 10*time.Second, func() bool { return fileExists(filepath.Join(dir, fileInflight)) })
	b, _ := os.ReadFile(filepath.Join(dir, fileInflight))
	if !strings.Contains(string(b), "job-slow") {
		t.Errorf("marker %s", b)
	}
	f.waitResult("job-slow")
	waitFor(t, "marker removed", 5*time.Second, func() bool { return !fileExists(filepath.Join(dir, fileInflight)) })
	a.stop()
}

func TestLoopGracefulShutdownIdle(t *testing.T) {
	f, dir := newEnrolled(t)
	a := startAgent(t, f, dir, nil)
	waitFor(t, "first poll", 5*time.Second, func() bool { return f.count(&f.polls) > 0 })
	start := time.Now()
	if err := a.stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("idle shutdown took %s", d)
	}
}

func TestLoopShutdownMidCellReportsFailed(t *testing.T) {
	f, dir := newEnrolled(t)
	f.enqueue(f.envelope(basePayload("job-sd", "host-1", bashCell("c", "echo started; sleep 60"))))
	a := startAgent(t, f, dir, nil)
	waitFor(t, "marker", 10*time.Second, func() bool { return fileExists(filepath.Join(dir, fileInflight)) })
	time.Sleep(200 * time.Millisecond)
	a.stop()
	rs := f.results("job-sd")
	if len(rs) != 1 || rs[0].Status != proto.StatusFailed || rs[0].Reason != "agent shutdown" {
		t.Fatalf("%+v", rs)
	}
	if fileExists(filepath.Join(dir, fileInflight)) {
		t.Error("marker left after reported shutdown")
	}
}

func TestLoopRenewsCertificateAtHalfLife(t *testing.T) {
	f := newFakeServer(t)
	needBash(t)
	f.mu.Lock()
	f.certLife = 4 * time.Second // enrollment cert: renew due after ~2 s
	f.mu.Unlock()
	dir := filepath.Join(t.TempDir(), "state")
	enrollAgent(t, f, dir)
	before, _ := os.ReadFile(filepath.Join(dir, fileCert))
	startAgent(t, f, dir, nil)
	waitFor(t, "renewal", 12*time.Second, func() bool { return f.count(&f.renews) >= 1 })
	waitFor(t, "cert.pem updated", 5*time.Second, func() bool {
		after, _ := os.ReadFile(filepath.Join(dir, fileCert))
		return string(before) != string(after)
	})
	if f.count(&f.renews) != 1 {
		t.Errorf("renewed %d times (the new certificate lasts 24 h)", f.count(&f.renews))
	}
	// polls continue and use the new certificate
	waitFor(t, "poll with new cert", 5*time.Second, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.pollSerials) > 1 && f.pollSerials[len(f.pollSerials)-1] != f.pollSerials[0]
	})
	if f.count(&f.enrolls) != 1 {
		t.Error("re-enrolled")
	}
}

func TestLoopNoRenewBeforeHalfLife(t *testing.T) {
	f, dir := newEnrolled(t) // 24 h cert
	a := startAgent(t, f, dir, nil)
	waitFor(t, "polls", 5*time.Second, func() bool { return f.count(&f.polls) >= 3 })
	a.stop()
	if n := f.count(&f.renews); n != 0 {
		t.Errorf("renewed %d times", n)
	}
}

func TestLoopRunWithoutEnrollmentFails(t *testing.T) {
	f := newFakeServer(t)
	cfg := &Config{Spec: Spec{Server: f.url(), StateDir: filepath.Join(t.TempDir(), "none")}}
	cfg.Spec.Policy.applyDefaults()
	if err := Run(t.Context(), cfg, nil); err == nil || !strings.Contains(err.Error(), "not enrolled") {
		t.Fatalf("got %v", err)
	}
}

// The agent never listens: source check (all builds) plus a socket check of this process when lsof exists.
func TestNoListeningSockets(t *testing.T) {
	srcs, _ := filepath.Glob("*.go")
	cmdSrcs, _ := filepath.Glob("../../cmd/pi-stone-agent/*.go")
	for _, p := range append(srcs, cmdSrcs...) {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(p)
		if p == "relay.go" {
			// The one exception: the LLM relays for pi (per run, and the host relay), bound to loopback only.
			if strings.Count(string(b), "net.Listen(") != 1 || !strings.Contains(string(b), `net.Listen("tcp", net.JoinHostPort("127.0.0.1", `) {
				t.Errorf("%s may listen only on 127.0.0.1", p)
			}
			continue
		}
		for _, bad := range []string{"net.Listen", "ListenAndServe", "ListenPacket", "http.Serve(", "httptest", ".Serve("} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", p, bad)
			}
		}
	}
	lsof, err := exec.LookPath("lsof")
	if err != nil {
		t.Log("lsof not found: runtime socket check skipped")
		return
	}
	listening := func() []string {
		out, _ := exec.Command(lsof, "-nP", "-a", "-p", itoa(os.Getpid()), "-iTCP", "-sTCP:LISTEN", "-Fn").Output()
		var l []string
		for _, ln := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(ln, "n") {
				l = append(l, ln)
			}
		}
		sort.Strings(l)
		return l
	}
	f, dir := newEnrolled(t) // the fake server listens; take the baseline after it started
	base := listening()
	a := startAgent(t, f, dir, nil)
	waitFor(t, "polls", 5*time.Second, func() bool { return f.count(&f.polls) >= 2 })
	if now := listening(); !slices.Equal(base, now) {
		t.Fatalf("listening sockets changed while the agent ran: before %v, during %v", base, now)
	}
	a.stop()
}

func itoa(i int) string { return strconv.Itoa(i) }

// CA rotation: a poll that asks for a renewal makes the agent renew before half-life, take the CA bundle,
// trust it for the next connections and report it on later polls.
func TestLoopRenewOnRequestTakesCABundle(t *testing.T) {
	f, dir := newEnrolled(t) // 24 h cert: no renewal of its own
	_, _, nextDER := newCA(t)
	bundle := f.caPEM + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nextDER}))
	want, _, err := ca.SetSum([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.askRenew, f.bundle = true, bundle
	f.mu.Unlock()
	a := startAgent(t, f, dir, nil)
	waitFor(t, "poll reporting the new CAs", 10*time.Second, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.pollCASums) > 1 && f.pollCASums[len(f.pollCASums)-1] == want
	})
	a.stop()
	if n := f.count(&f.renews); n != 1 {
		t.Errorf("renewed %d times", n)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, fileCA)); string(b) != bundle {
		t.Error("ca.pem not replaced by the bundle")
	}
	f.mu.Lock()
	first := f.pollCASums[0]
	f.mu.Unlock()
	if old, _, _ := ca.SetSum([]byte(f.caPEM)); first != old {
		t.Errorf("first poll reported %q, want the enrollment CA", first)
	}
}

// A bundle that shares no CA with the trusted ones would cut the host off: it is refused and nothing changes.
func TestTakeCABundleRefusesForeignSet(t *testing.T) {
	f, dir := newEnrolled(t)
	st, err := OpenState(dir)
	if err != nil {
		t.Fatal(err)
	}
	pool, sum, err := st.LoadCA()
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{log: slog.New(slog.NewTextHandler(io.Discard, nil)), st: st}
	a.roots.Store(pool)
	a.caSum.Store(&sum)
	_, _, otherDER := newCA(t)
	foreign := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherDER}))
	if err := a.takeCABundle([]byte(foreign)); err == nil {
		t.Fatal("foreign CA set accepted")
	}
	if err := a.takeCABundle([]byte("junk")); err == nil {
		t.Fatal("junk accepted")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, fileCA)); string(b) != f.caPEM || *a.caSum.Load() != sum {
		t.Fatal("trusted CAs changed")
	}
}
