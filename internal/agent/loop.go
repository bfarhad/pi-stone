package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bfarhad/pi-stone/internal/ca"
	"github.com/bfarhad/pi-stone/internal/proto"
)

// Tunables, variables only so tests can shorten them.
var (
	emptyPollPause   = time.Second // pause after a poll that returned nothing almost at once
	resultRetryDelay = time.Second
	pollTimeout      = 40 * time.Second // server holds a poll up to 25 s
)

const fileInflight = "inflight.json"

type backoff struct{ cur, max time.Duration }

// next doubles from 1 s up to max and adds jitter in [cur/2, cur].
func (b *backoff) next() time.Duration {
	b.cur = min(max(b.cur*2, time.Second), b.max)
	return b.cur/2 + rand.N(b.cur/2+1)
}
func (b *backoff) reset() { b.cur = 0 }

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

type agent struct {
	log    *slog.Logger
	st     *State
	enr    *Enrollment
	key    *ecdsa.PrivateKey
	cl     *apiClient
	broker *Broker
	exec   *Executor
	facts  proto.Facts
	hbEach time.Duration
	ai     AI
	runs   sync.WaitGroup // AI runs in flight
	piCfg  PiHosts
	pi     atomic.Pointer[[]proto.PiInstall] // latest pi scan, sent with the heartbeat; kept out of a.facts, which runs read
	piSeen map[string]piStamp                // session files already sent; only piLoop uses it
	piMu   sync.Mutex
	piIdx  map[string]piFile // user 0x00 session id -> file, from the last sessions scan; guarded by piMu

	mu   sync.Mutex
	cert *tls.Certificate
	ring *logRing // warnings and errors for the heartbeat
	// updates is a pending-updates list not yet accepted by the server; updatesNow asks for a new one.
	updates    atomic.Pointer[proto.Updates]
	updatesNow chan struct{}
	roots      atomic.Pointer[x509.CertPool] // CAs trusted for the server; a CA rotation replaces them
	caSum      atomic.Pointer[string]        // ca.SetSum of roots, reported on every poll
	exe        string                        // the running binary, replaced by a self-update
	usage      usageReader                   // the CPU share needs the previous reading
	restart    atomic.Bool                   // a self-update put a new binary in place
}

// dialTLS connects with the current client certificate and trusted CAs, so a new CA bundle applies to the
// next connection without a restart.
func (a *agent) dialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: a.roots.Load(), GetClientCertificate: a.clientCert})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

func (a *agent) clientCert(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cert, nil
}

// Run is the agent main loop. It returns nil when ctx is cancelled (SIGTERM/SIGINT), after
// reporting the interrupted job, if any. It opens no listening socket.
func Run(ctx context.Context, cfg *Config, log *slog.Logger) error {
	ring := &logRing{}
	log = slog.New(&ringHandler{Handler: orDiscard(log).Handler(), ring: ring})
	st, err := OpenState(cfg.Spec.StateDir)
	if err != nil {
		return err
	}
	enr, err := st.LoadEnrollment()
	if err != nil {
		return err
	}
	key, err := st.LoadKey()
	if err != nil {
		return err
	}
	pool, caSum, err := st.LoadCA()
	if err != nil {
		return err
	}
	cert, err := st.LoadTLSCert()
	if err != nil {
		return err
	}
	server := cfg.Spec.Server
	if server == "" {
		server = enr.ServerURL
	}
	u, err := parseServerURL(server)
	if err != nil {
		return err
	}
	seen, err := st.OpenSeen(time.Now())
	if err != nil {
		return err
	}
	defer seen.Close()

	work := filepath.Join(st.Dir, "work")
	os.RemoveAll(work) // leftovers of a crashed run
	if err := os.MkdirAll(work, 0o700); err != nil {
		return err
	}
	a := &agent{log: log, st: st, enr: enr, key: key, cert: cert, ring: ring}
	a.roots.Store(pool)
	a.caSum.Store(&caSum)
	a.cl = &apiClient{base: u.Scheme + "://" + u.Host, hc: &http.Client{Transport: &http.Transport{DialTLSContext: a.dialTLS}}}
	defer a.cl.hc.CloseIdleConnections()
	a.broker = &Broker{HostID: enr.HostID, Pub: ed25519.PublicKey(enr.SigningPublicKey), Policy: cfg.Spec.Policy, Seen: seen, Now: time.Now, Runtime: HasRuntime}
	a.exec = &Executor{WorkRoot: work, HostID: enr.HostID, Policy: cfg.Spec.Policy, Log: log, UpdateFile: st.path(fileUpdateRequest)}
	if a.exe, err = executable(); err != nil {
		log.Warn("agent binary path unknown: self-update is off", "error", err.Error())
	}
	a.ai = cfg.Spec.AI
	a.piCfg = cfg.Spec.PiHosts
	a.facts = CollectFacts(detectRuntimes())
	a.hbEach = 30 * time.Second
	if s := cfg.Spec.HeartbeatSeconds; s > 0 {
		a.hbEach = time.Duration(s) * time.Second
	} else if enr.PollInterval > 0 {
		a.hbEach = time.Duration(enr.PollInterval) * time.Second
	}
	bo := &backoff{max: 60 * time.Second}
	if s := cfg.Spec.BackoffMaxSecond; s > 0 {
		bo.max = time.Duration(s) * time.Second
	}

	log.Info("agent started", "host_id", enr.HostID, "version", Version)
	a.recoverInflight(ctx, bo)
	a.heartbeat(ctx)
	if a.piCfg.Inventory || a.piCfg.Sessions {
		go a.piLoop(ctx)
	}
	go a.hostRelay(ctx) // also undoes the provider for accounts no longer listed
	a.updatesNow = make(chan struct{}, 1)
	go a.updatesLoop(ctx)
	go func() {
		for t := time.NewTicker(a.hbEach); ; {
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
				a.heartbeat(ctx)
			}
		}
	}()

	var nextRenew time.Time
	asked := false // the server asked for a renewal (CA rotation)
	for ctx.Err() == nil {
		if time.Now().After(nextRenew) && (asked || a.renewDue()) {
			if err := a.renew(ctx); err != nil {
				log.Warn("certificate renewal failed", "error", err.Error())
				nextRenew = time.Now().Add(30 * time.Second)
			} else if asked {
				nextRenew = time.Now().Add(time.Minute) // at most one asked renewal a minute
			}
			asked = false
		}
		start := time.Now()
		pr, err := a.poll(ctx)
		if err != nil {
			if ctx.Err() == nil {
				d := bo.next()
				log.Warn("poll failed", "error", err.Error(), "retry_in", d.String())
				sleep(ctx, d)
			}
			continue
		}
		bo.reset()
		asked = pr.RenewCert
		jobs := pr.Jobs
		for _, env := range pr.Runs {
			a.handleRun(ctx, env, a.ai)
		}
		for _, env := range pr.Fetches {
			a.runs.Add(1)
			go func() {
				defer a.runs.Done()
				a.handleFetch(ctx, env)
			}()
		}
		for _, env := range jobs {
			if ctx.Err() != nil {
				break // not started jobs stay dispatched and expire on the server
			}
			a.handle(ctx, env) // a self-update waits for the whole batch: dispatched jobs are never sent again
		}
		if a.restart.Load() {
			break
		}
		if len(jobs) == 0 && len(pr.Runs) == 0 && len(pr.Fetches) == 0 && time.Since(start) < emptyPollPause {
			sleep(ctx, emptyPollPause) // an early empty list is normal (superseded poll), just do not spin
		}
	}
	a.runs.Wait()
	if a.restart.Load() && ctx.Err() == nil {
		log.Info("agent restarting into the new binary")
		return ErrRestart
	}
	log.Info("agent stopped")
	return nil
}

func (a *agent) heartbeat(ctx context.Context) {
	f := a.facts
	if p := a.pi.Load(); p != nil {
		f.Pi = *p
	}
	var lines []proto.LogLine
	if a.ring != nil {
		lines = a.ring.pending()
	}
	upd := a.updates.Load()
	if err := a.cl.post(ctx, "/agent/v1/heartbeat", proto.HeartbeatRequest{Facts: f, Usage: a.usage.read(), Log: lines, Updates: upd}, nil); err != nil {
		if ctx.Err() == nil {
			a.log.Warn("heartbeat failed", "error", err.Error())
		}
		return
	}
	if a.ring != nil {
		a.ring.ack(lines)
	}
	a.updates.CompareAndSwap(upd, nil) // sent; a newer list stays for the next heartbeat
}

// piScanEach is how often the pi inventory is refreshed. The scan reads files in home directories, so it is
// not done on every heartbeat.
const piScanEach = 10 * time.Minute

// piLoop scans for interactive pi at start and every piScanEach. It sends the first inventory at once and the
// metadata of changed session files every cycle.
func (a *agent) piLoop(ctx context.Context) {
	for first := true; ctx.Err() == nil; first = false {
		var files []piFile
		var collect func(piFile)
		if a.piCfg.Sessions {
			collect = func(f piFile) { files = append(files, f) }
		}
		p := scanPi(a.piCfg.PinnedVersion, collect)
		if a.piCfg.Inventory {
			a.pi.Store(&p)
			if first {
				a.heartbeat(ctx)
			}
		}
		if a.piCfg.Sessions {
			if a.piSeen == nil {
				a.piSeen = map[string]piStamp{}
			}
			a.sendPiSessions(ctx, files)
		}
		sleep(ctx, piScanEach)
	}
}

func (a *agent) poll(ctx context.Context) (proto.PollResponse, error) {
	pctx, cancel := context.WithTimeout(ctx, pollTimeout)
	defer cancel()
	var r proto.PollResponse
	err := a.cl.post(pctx, "/agent/v1/poll", proto.PollRequest{CASHA256: *a.caSum.Load()}, &r)
	return r, err
}

// handle verifies one envelope, runs it if allowed, and posts exactly one result.
func (a *agent) handle(ctx context.Context, env proto.Envelope) {
	p, rej := a.broker.Verify(env)
	if rej != nil {
		id := RouteID(env.Payload)
		a.log.Warn("job rejected", "job_id", id, "reason", rej.Reason)
		if id != "" {
			a.postResult(ctx, id, proto.Result{Status: proto.StatusRejected, Reason: rej.Reason, Message: rej.Detail, Cells: []proto.CellResult{}})
		}
		return
	}
	a.log.Info("job accepted", "job_id", p.JobID, "recipe", p.Recipe.Name, "phase", p.Phase, "dry_run", p.DryRun)
	if err := a.st.writeFile(fileInflight, []byte(fmt.Sprintf(`{"job_id":%q}`, p.JobID))); err != nil {
		a.postResult(ctx, p.JobID, proto.Result{Status: proto.StatusFailed, Reason: "cannot write in-flight marker", Cells: []proto.CellResult{}})
		return
	}
	os.Remove(a.st.path(fileUpdateRequest)) // only this job may ask for a self-update
	res := a.exec.Run(ctx, p, a.progress(ctx, p.JobID))
	res.Message = a.afterJob(ctx, res.Status == proto.StatusSucceeded && !p.DryRun, res.Message)
	a.log.Info("job finished", "job_id", p.JobID, "status", res.Status, "reason", res.Reason)
	if a.postResult(ctx, p.JobID, res) {
		os.Remove(a.st.path(fileInflight))
	}
	select { // a job may have installed updates: list them again
	case a.updatesNow <- struct{}{}:
	default:
	}
}

// recoverInflight reports a job that was running when the agent died. It never re-runs it.
func (a *agent) recoverInflight(ctx context.Context, bo *backoff) {
	b, err := os.ReadFile(a.st.path(fileInflight))
	if err != nil {
		return
	}
	var m struct {
		JobID string `json:"job_id"`
	}
	if json.Unmarshal(b, &m) != nil || m.JobID == "" {
		os.Remove(a.st.path(fileInflight))
		return
	}
	a.log.Warn("found an unfinished job from a previous run, reporting it as failed", "job_id", m.JobID)
	for ctx.Err() == nil {
		if a.postResult(ctx, m.JobID, proto.Result{Status: proto.StatusFailed, Reason: "agent restarted", Cells: []proto.CellResult{}}) {
			os.Remove(a.st.path(fileInflight))
			return
		}
		sleep(ctx, bo.next())
	}
}

// postResult retries network errors; it returns true when the server answered (2xx or a final 4xx).
func (a *agent) postResult(ctx context.Context, id string, r proto.Result) bool {
	// Reports must survive a shutdown signal, so use a context detached from ctx.
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	path := "/agent/v1/jobs/" + url.PathEscape(id) + "/result"
	for i := 0; ; i++ {
		err := a.cl.post(pctx, path, r, nil)
		var he *httpError
		switch {
		case err == nil:
			return true
		case errors.As(err, &he) && he.Status/100 == 4:
			a.log.Warn("result not accepted", "job_id", id, "error", err.Error())
			return true
		case i == 2 || pctx.Err() != nil:
			a.log.Error("result not delivered", "job_id", id, "error", err.Error())
			return false
		}
		sleep(pctx, resultRetryDelay<<i)
	}
}

func (a *agent) renewDue() bool {
	a.mu.Lock()
	l := a.cert.Leaf
	a.mu.Unlock()
	return !time.Now().Before(l.NotBefore.Add(l.NotAfter.Sub(l.NotBefore) / 2))
}

// renew gets a new certificate for the same key and host id and swaps it in.
func (a *agent) renew(ctx context.Context) error {
	csr, err := newCSR(a.key, a.enr.HostID)
	if err != nil {
		return err
	}
	var r proto.RenewResponse
	if err := a.cl.post(ctx, "/agent/v1/renew", proto.RenewRequest{CSRPEM: csr}, &r); err != nil {
		return err
	}
	blk, _ := pem.Decode([]byte(r.ClientCertPEM))
	if blk == nil {
		return errors.New("renew: no certificate in answer")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}
	if pk, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pk.Equal(&a.key.PublicKey) || leaf.Subject.CommonName != a.enr.HostID {
		return errors.New("renew: certificate does not match our key or host id")
	}
	if r.CABundlePEM != "" {
		if err := a.takeCABundle([]byte(r.CABundlePEM)); err != nil {
			return err
		}
	}
	if err := a.st.SaveCert([]byte(r.ClientCertPEM)); err != nil {
		return err
	}
	nc, err := a.st.LoadTLSCert()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.cert = nc
	a.mu.Unlock()
	a.cl.hc.CloseIdleConnections() // next request handshakes with the new certificate
	a.log.Info("certificate renewed", "not_after", leaf.NotAfter.Format(time.RFC3339))
	return nil
}

// takeCABundle replaces the trusted CAs with the set the server sent at renew. The answer came over a
// connection verified with the current CAs. The new set must share a CA with the current one: every rotation
// step keeps one, so a bundle without one is a mistake that would cut the host off.
func (a *agent) takeCABundle(b []byte) error {
	sum, certs, err := ca.SetSum(b)
	if err != nil {
		return fmt.Errorf("renew: %w", err)
	}
	if sum == *a.caSum.Load() {
		return nil
	}
	cur := a.roots.Load()
	shared := false
	for _, c := range certs {
		if _, err := c.Verify(x509.VerifyOptions{Roots: cur, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
			shared = true // a self-signed CA verifies against a pool only when the pool holds it
			break
		}
	}
	if !shared {
		return errors.New("renew: the CA bundle shares no CA with the trusted ones; keeping the current CAs")
	}
	if err := a.st.SaveCA(b); err != nil {
		return err
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	a.roots.Store(pool)
	a.caSum.Store(&sum)
	a.log.Info("trusted CAs updated", "cas", len(certs))
	return nil
}

// progress posts the output of the running cell so the dashboard can show it while the job runs. A post
// still on its way makes the next tick skip; servers before 0.8.32 answer 404, which is ignored.
func (a *agent) progress(ctx context.Context, jobID string) func(cell, output string) {
	var busy atomic.Bool
	path := "/agent/v1/jobs/" + url.PathEscape(jobID) + "/progress"
	return func(cell, output string) {
		if !busy.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer busy.Store(false)
			pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := a.cl.post(pctx, path, proto.JobProgress{Cell: cell, Output: output}, nil); err != nil && ctx.Err() == nil {
				a.log.Debug("job progress not sent", "job_id", jobID, "error", err.Error())
			}
		}()
	}
}
