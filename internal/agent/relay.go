package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
)

const (
	relayBodyLimit = 4 << 20
	relayRunHeader = "X-Pistone-Run"
	relayPath      = "/agent/v1/llm/chat/completions"
)

// Relay is the loopback endpoint pi talks to. pi cannot present a client certificate, so the relay
// checks a per-run key, adds the host identity (the mTLS client of hc) and forwards to the server
// LLM gateway. It never sees the upstream provider key.
// Local is what pi's extension may ask the agent for, on the same loopback listener and with the
// same per-run key as the model calls. Both calls are read-only; nil fields answer 404.
type Local struct {
	Facts   func() proto.Facts
	Recipes func(ctx context.Context) ([]byte, error) // the JSON the server answered
}

type Relay struct {
	local  Local
	key    string
	base   string // server agent URL without a trailing slash
	run    string
	hc     *http.Client
	ln     net.Listener
	srv    *http.Server
	closed chan struct{}
}

// NewRelay listens on a random loopback port. base is the server agent API URL, hc carries the host
// certificate, run is the run id sent as X-Pistone-Run (1 to 64 of A-Z a-z 0-9 . _ -).
func NewRelay(hc *http.Client, base, run string) (*Relay, error) {
	return NewRelayWith(hc, base, run, Local{})
}

// NewRelayWith is NewRelay plus the local read-only API for the pi extension.
func NewRelayWith(hc *http.Client, base, run string, loc Local) (*Relay, error) {
	if run == "" || len(run) > 64 || strings.Trim(run, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != "" {
		return nil, errors.New("relay: run id must be 1 to 64 of A-Z a-z 0-9 . _ -")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	ln, err := listenLoopback(0)
	if err != nil {
		return nil, fmt.Errorf("relay: %w", err)
	}
	r := &Relay{local: loc, key: base64.RawURLEncoding.EncodeToString(b), base: strings.TrimRight(base, "/"), run: run, hc: hc, ln: ln, closed: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", r.chat)
	mux.HandleFunc("GET /pi-stone-agent/v1/facts", r.localFacts)
	mux.HandleFunc("GET /pi-stone-agent/v1/recipes", r.localRecipes)
	mux.HandleFunc("POST /pi-stone-agent/v1/proposals", r.proposalCreate)
	mux.HandleFunc("GET /pi-stone-agent/v1/proposals/{pid}", r.proposalGet)
	mux.HandleFunc("POST /pi-stone-agent/v1/drafts", r.draftCreate)
	r.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 32 << 10}
	go func() { _ = r.srv.Serve(ln); close(r.closed) }()
	return r, nil
}

// URL is the base URL for models.json (pi appends /chat/completions).
func (r *Relay) URL() string { return "http://" + r.ln.Addr().String() + "/v1" }

// LocalURL is the base of the local read-only API (/pi-stone-agent/v1/...) for the pi extension.
func (r *Relay) LocalURL() string { return "http://" + r.ln.Addr().String() }

// Key is the per-run key pi sends as bearer token.
func (r *Relay) Key() string { return r.key }

// Close stops the relay. In-flight requests are cut.
func (r *Relay) Close() error {
	err := r.srv.Close()
	<-r.closed
	return err
}

func (r *Relay) authorized(w http.ResponseWriter, req *http.Request) bool {
	got, _ := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(r.key)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (r *Relay) localFacts(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(w, req) {
		return
	}
	if r.local.Facts == nil {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(r.local.Facts())
}

func (r *Relay) localRecipes(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(w, req) {
		return
	}
	if r.local.Recipes == nil {
		http.NotFound(w, req)
		return
	}
	b, err := r.local.Recipes(req.Context())
	if err != nil {
		http.Error(w, "server unreachable", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

const relayProposalBody = 32 << 10
const relayDraftBody = 40 << 10 // the server caps the recipe at 16 KiB; JSON escaping can double it

var proposalID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// proposalCreate forwards a proposal to the server for this run. The server decides; the relay adds
// the run id from its own state, so pi cannot name another run.
func (r *Relay) proposalCreate(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(w, req) {
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, req.Body, relayProposalBody))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	r.forward(w, req, http.MethodPost, "/agent/v1/runs/"+r.run+"/proposals", b)
}

// draftCreate forwards a recipe draft to the server for this run, like proposalCreate.
func (r *Relay) draftCreate(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(w, req) {
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, req.Body, relayDraftBody))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	r.forward(w, req, http.MethodPost, "/agent/v1/runs/"+r.run+"/drafts", b)
}

func (r *Relay) proposalGet(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(w, req) {
		return
	}
	pid := req.PathValue("pid")
	if !proposalID.MatchString(pid) {
		http.Error(w, "bad proposal id", http.StatusBadRequest)
		return
	}
	r.forward(w, req, http.MethodGet, "/agent/v1/runs/"+r.run+"/proposals/"+pid, nil)
}

// forward sends one small JSON request to the server with the host certificate and returns status
// and body (cut at 1 MiB). Server error text is passed on: it is meant for the model.
func (r *Relay) forward(w http.ResponseWriter, req *http.Request, method, path string, body []byte) {
	out, err := http.NewRequestWithContext(req.Context(), method, r.base+path, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if body != nil {
		out.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.hc.Do(out)
	if err != nil {
		http.Error(w, "server unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		http.Error(w, "server unreachable", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(b)
}

// listenLoopback is the agent's only listener: 127.0.0.1, a random port (0) or the host relay port.
func listenLoopback(port int) (net.Listener, error) {
	return net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

func (r *Relay) chat(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(w, req) {
		return
	}
	proxyChat(w, req, r.hc, r.base, relayRunHeader, r.run)
}

// proxyChat forwards one chat request to the server gateway with the host certificate and streams the
// answer back. Only status and Content-Type are copied; nothing of the caller's key goes upstream.
func proxyChat(w http.ResponseWriter, req *http.Request, hc *http.Client, base, header, value string) {
	body := http.MaxBytesReader(w, req.Body, relayBodyLimit)
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	out, err := http.NewRequestWithContext(ctx, http.MethodPost, base+relayPath, body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	out.Header.Set("Content-Type", "application/json")
	out.Header.Set(header, value)
	if a := req.Header.Get("Accept"); a != "" {
		out.Header.Set("Accept", a)
	}
	resp, err := hc.Do(out)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "server unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if rerr != nil {
			if rerr != io.EOF {
				cancel()
			}
			return
		}
	}
}

const relayPiUserHeader = "X-Pistone-Pi-User"

// HostRelay is the long-lived loopback relay for interactive pi of opted-in Unix accounts. Each account
// has its own key (in its models.json); the relay names the account to the server, which meters and caps it.
type HostRelay struct {
	hc     *http.Client
	base   string
	mu     sync.RWMutex
	keys   map[string]string // key -> account
	ln     net.Listener
	srv    *http.Server
	closed chan struct{}
}

// NewHostRelay listens on 127.0.0.1:port. It answers 401 until SetKeys.
func NewHostRelay(hc *http.Client, base string, port int) (*HostRelay, error) {
	ln, err := listenLoopback(port)
	if err != nil {
		return nil, fmt.Errorf("host relay: %w", err)
	}
	r := &HostRelay{hc: hc, base: strings.TrimRight(base, "/"), ln: ln, closed: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/chat/completions", r.chat)
	r.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 32 << 10}
	go func() { _ = r.srv.Serve(ln); close(r.closed) }()
	return r, nil
}

// SetKeys replaces every key at once (key -> account); old keys get 401 from then on.
func (r *HostRelay) SetKeys(keys map[string]string) {
	r.mu.Lock()
	r.keys = keys
	r.mu.Unlock()
}

// URL is the base URL for models.json.
func (r *HostRelay) URL() string { return "http://" + r.ln.Addr().String() + "/v1" }

func (r *HostRelay) Close() error {
	err := r.srv.Close()
	<-r.closed
	return err
}

// account finds the key's account. Every key is compared in constant time, so timing tells nothing.
func (r *HostRelay) account(req *http.Request) string {
	got, _ := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
	r.mu.RLock()
	defer r.mu.RUnlock()
	acct := ""
	for k, a := range r.keys {
		if subtle.ConstantTimeCompare([]byte(got), []byte(k)) == 1 {
			acct = a
		}
	}
	return acct
}

func (r *HostRelay) chat(w http.ResponseWriter, req *http.Request) {
	acct := r.account(req)
	if acct == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	proxyChat(w, req, r.hc, r.base, relayPiUserHeader, acct)
}
