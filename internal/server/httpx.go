package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/store"
)

const (
	defaultBodyLimit = 1 << 20
	recipeBodyLimit  = 4 << 20
	resultBodyLimit  = 8 << 20
	maxOutputBytes   = 1 << 20 // per cell
)

// apiError is an error with an HTTP status; handlers and engine functions return it.
type apiError struct {
	Status int
	Code   string
	Msg    string
}

func (e *apiError) Error() string { return e.Msg }

func errf(status int, code, msg string) *apiError { return &apiError{status, code, msg} }

var (
	errUnauthorized = errf(http.StatusUnauthorized, "unauthorized", "authentication required")
	errThrottled    = errf(http.StatusTooManyRequests, "throttled", "too many failed attempts, try again later")
)

func notFound(what string) *apiError {
	return errf(http.StatusNotFound, "not_found", what+" not found")
}
func conflict(msg string) *apiError { return errf(http.StatusConflict, "conflict", msg) }
func invalid(msg string) *apiError {
	return errf(http.StatusUnprocessableEntity, "invalid_request", msg)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var ae *apiError
	if !errors.As(err, &ae) {
		switch {
		case errors.Is(err, store.ErrNotFound):
			ae = notFound("resource")
		case errors.Is(err, store.ErrConflict):
			ae = conflict("conflict")
		case errors.Is(err, store.ErrUnsupported):
			ae = errf(http.StatusNotImplemented, "not_implemented", "this database engine does not support this yet")
		default:
			s.log.Error("internal error", "err", err.Error())
			ae = errf(http.StatusInternalServerError, "internal", "internal error")
		}
	}
	var body proto.ErrorBody
	body.Error.Code, body.Error.Message = ae.Code, ae.Msg
	writeJSON(w, ae.Status, body)
}

// decodeJSON reads a size-limited JSON body. strict rejects unknown fields.
func decodeJSON(w http.ResponseWriter, r *http.Request, limit int64, strict bool, dst any) *apiError {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	dec := json.NewDecoder(r.Body)
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return bodyErr(err)
	}
	if dec.More() {
		return errf(http.StatusBadRequest, "bad_request", "unexpected data after JSON body")
	}
	return nil
}

func bodyErr(err error) *apiError {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return errf(http.StatusRequestEntityTooLarge, "too_large", "request body too large")
	}
	return errf(http.StatusBadRequest, "bad_request", "invalid JSON: "+err.Error())
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func newSecret(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

func newID(prefix string, n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

func hashSecret(v string) string {
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:])
}

// page parses limit and cursor. The cursor is the decimal sequence number of the last item seen.
func page(r *http.Request) (limit int, after int64, err *apiError) {
	limit = 50
	if v := r.URL.Query().Get("limit"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 1 || n > 200 {
			return 0, 0, errf(http.StatusBadRequest, "bad_request", "limit must be 1 to 200")
		}
		limit = n
	}
	if v := r.URL.Query().Get("cursor"); v != "" {
		n, e := strconv.ParseInt(v, 10, 64)
		if e != nil || n < 0 {
			return 0, 0, errf(http.StatusBadRequest, "bad_request", "invalid cursor")
		}
		after = n
	}
	return
}

// throttle counts failures per source address in a sliding window.
type throttle struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	now    func() time.Time
	m      map[string][]time.Time
}

func newThrottle(max int, window time.Duration, now func() time.Time) *throttle {
	return &throttle{max: max, window: window, now: now, m: map[string][]time.Time{}}
}

func (t *throttle) prune(ip string, now time.Time) []time.Time {
	l := t.m[ip]
	i := 0
	for i < len(l) && now.Sub(l[i]) >= t.window {
		i++
	}
	l = l[i:]
	if len(l) == 0 {
		delete(t.m, ip)
		return nil
	}
	t.m[ip] = l
	return l
}

// blocked reports whether ip already used up its failures.
func (t *throttle) blocked(ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.prune(ip, t.now())) >= t.max
}

func (t *throttle) fail(ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.add(ip)
}

// take counts one use of key and reports whether it was still under the limit, in one step.
func (t *throttle) take(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.prune(key, t.now())) >= t.max {
		return false
	}
	t.add(key)
	return true
}

func (t *throttle) add(ip string) {
	now := t.now()
	if len(t.m) > 10000 { // bound memory under address spraying
		for k := range t.m {
			if len(t.prune(k, now)) == 0 || len(t.m) > 9000 {
				delete(t.m, k)
			}
		}
	}
	t.m[ip] = append(t.prune(ip, now), now)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(c int) { w.status = c; w.ResponseWriter.WriteHeader(c) }

// Unwrap lets http.NewResponseController reach Flush on the real writer (streaming responses).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// logging wraps a handler with panic recovery and one JSON log line per request. It never logs
// headers, bodies or query strings.
func (s *Server) logging(name string, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("panic in handler", "path", logPath(r.URL.Path))
				if sw.status == 200 {
					sw.ResponseWriter.WriteHeader(http.StatusInternalServerError)
				}
			}
			s.log.Log(r.Context(), slog.LevelDebug, "request", "listener", name, "method", r.Method, "path", logPath(r.URL.Path), "status", sw.status, "ms", time.Since(start).Milliseconds())
		}()
		h.ServeHTTP(sw, r)
	})
}

// logPath hides the enrollment token that an install link carries in its path.
func logPath(p string) string {
	if strings.HasPrefix(p, "/install/") && !strings.HasPrefix(p, "/install/bin/") {
		return "/install/<token>"
	}
	return p
}
