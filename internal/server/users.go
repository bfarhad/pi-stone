package server

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

const (
	pwRounds      = 600000 // OWASP 2023 minimum for PBKDF2-HMAC-SHA256
	pwRoundsMax   = 10_000_000
	pwMin, pwMax  = 12, 256 // upper bound keeps one request from costing more than one hash of a short input
	sessionTTL    = 12 * time.Hour
	sessionCookie = "pistone_session"
	csrfHeader    = "X-Pistone-CSRF"
	adminName     = "admin"
)

var userNameRe = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// hashPassword returns "pbkdf2-sha256$rounds$salt$key" (salt and key base64, unpadded).
func hashPassword(pw string, rounds int) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, rounds, 32)
	if err != nil {
		return "", err
	}
	e := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", rounds, e.EncodeToString(salt), e.EncodeToString(key)), nil
}

// verifyPassword compares in constant time. A malformed or oversized stored hash never verifies.
func verifyPassword(stored, pw string) bool {
	p := strings.Split(stored, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	rounds, err := strconv.Atoi(p[1])
	if err != nil || rounds < 1 || rounds > pwRoundsMax {
		return false
	}
	e := base64.RawStdEncoding
	salt, err1 := e.DecodeString(p[2])
	want, err2 := e.DecodeString(p[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, rounds, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func checkPassword(pw string) *apiError {
	if n := len([]rune(pw)); n < pwMin || n > pwMax {
		return invalid(fmt.Sprintf("password must be %d to %d characters", pwMin, pwMax))
	}
	return nil
}

// dummy is verified for unknown names so a wrong name costs the same time as a wrong password.
type dummy struct {
	once sync.Once
	hash string
}

func (d *dummy) get(rounds int) string {
	d.once.Do(func() { d.hash, _ = hashPassword("not-a-real-password", rounds) })
	return d.hash
}

// bootstrapUser creates `admin` with a random password when no user exists. The password goes to
// <data_dir>/bootstrap-password (0600) and is never logged. Stores without users keep token login only.
func (s *Server) bootstrapUser(ctx context.Context) error {
	n, err := s.st.CountUsers(ctx)
	if errors.Is(err, store.ErrUnsupported) {
		s.log.Info("this database engine keeps no users: sign in with an API token")
		return nil
	}
	if err != nil || n > 0 {
		return err
	}
	pw := newID("", 12)
	hash, err := hashPassword(pw, s.pwRounds)
	if err != nil {
		return err
	}
	path := s.BootstrapPasswordPath()
	if err := os.WriteFile(path, []byte(pw+"\n"), 0o600); err != nil {
		return fmt.Errorf("write bootstrap password: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	u := store.User{ID: newID("usr_", 8), Name: adminName, Hash: hash, Created: s.now().UTC().Truncate(time.Microsecond)}
	if err := s.st.CreateUser(ctx, u); err != nil {
		return err
	}
	if _, err := s.audit.Append(ctx, "system", "user.bootstrap", "user:"+u.ID, map[string]any{"id": u.ID, "name": u.Name}); err != nil {
		return err
	}
	s.log.Info("bootstrap admin user created", "name", adminName, "password_file", path)
	return nil
}

func (s *Server) BootstrapPasswordPath() string {
	return filepath.Join(s.cfg.Spec.DataDir, "bootstrap-password")
}

// sessionActor resolves the session cookie. The bool is false when there is no valid session.
func (s *Server) sessionActor(r *http.Request) (actor, bool, error) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return actor{}, false, nil
	}
	hash := hashSecret(c.Value)
	se, err := s.st.SessionByHash(r.Context(), hash, s.now())
	if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrUnsupported) {
		return actor{}, false, nil
	}
	if err != nil {
		return actor{}, false, err
	}
	u, err := s.st.GetUser(r.Context(), se.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return actor{}, false, nil
	}
	if err != nil {
		return actor{}, false, err
	}
	return actor{ID: u.ID, Name: u.Name, User: true, Session: hash}, true, nil
}

// setSessionCookie marks the cookie Secure over TLS, and behind an edge proxy or tunnel (public URL is https).
func setSessionCookie(w http.ResponseWriter, r *http.Request, value string, ttl time.Duration, external bool) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/", HttpOnly: true, Secure: r.TLS != nil || external,
		SameSite: http.SameSiteStrictMode, MaxAge: int(ttl / time.Second)})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	ip := clientIP(r)
	if s.authTh.blocked(ip) {
		return errThrottled
	}
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &req); e != nil {
		return e
	}
	ctx := r.Context()
	u, err := s.st.UserByName(ctx, req.Name)
	found := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	hash := u.Hash
	if !found {
		hash = s.dummy.get(s.pwRounds)
	}
	if !verifyPassword(hash, req.Password) || !found {
		s.authTh.fail(ip)
		return errf(http.StatusUnauthorized, "unauthorized", "invalid name or password")
	}
	val := newSecret("iss_")
	now := s.now().UTC().Truncate(time.Microsecond)
	if err := s.st.CreateSession(ctx, store.Session{Hash: hashSecret(val), UserID: u.ID, Created: now, Expires: now.Add(sessionTTL)}); err != nil {
		return err
	}
	a := actor{ID: u.ID, Name: u.Name, User: true}
	if err := s.record(ctx, a, "user.login", "user:"+u.ID, map[string]any{"id": u.ID, "name": u.Name}); err != nil {
		return err
	}
	setSessionCookie(w, r, val, sessionTTL, s.cfg.Spec.Routing.External())
	writeJSON(w, http.StatusOK, map[string]any{"id": u.ID, "name": u.Name, "expires": now.Add(sessionTTL)})
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) error {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if err := s.st.DeleteSession(r.Context(), hashSecret(c.Value)); err != nil && !errors.Is(err, store.ErrUnsupported) {
			return err
		}
	}
	setSessionCookie(w, r, "", -time.Second, s.cfg.Spec.Routing.External()) // MaxAge < 0 deletes the cookie
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, a actor) error {
	kind := "token"
	if a.User {
		kind = "user"
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": a.ID, "name": a.Name, "kind": kind})
	return nil
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, a actor) error {
	if !a.User {
		return errf(http.StatusForbidden, "forbidden", "sign in as a user to change a password")
	}
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &req); e != nil {
		return e
	}
	ip := clientIP(r)
	if s.authTh.blocked(ip) {
		return errThrottled
	}
	ctx := r.Context()
	u, err := s.st.GetUser(ctx, a.ID)
	if err != nil {
		return err
	}
	if !verifyPassword(u.Hash, req.Current) {
		s.authTh.fail(ip)
		return errf(http.StatusForbidden, "forbidden", "current password is wrong")
	}
	if e := checkPassword(req.New); e != nil {
		return e
	}
	hash, err := hashPassword(req.New, s.pwRounds)
	if err != nil {
		return err
	}
	if _, err := s.st.UpdateUser(ctx, u.ID, func(u *store.User) error { u.Hash = hash; return nil }); err != nil {
		return err
	}
	if err := s.st.DeleteUserSessions(ctx, u.ID, a.Session); err != nil {
		return err
	}
	if u.Name == adminName { // the first-run password is stale now
		_ = os.Remove(s.BootstrapPasswordPath())
	}
	if err := s.record(ctx, a, "user.password", "user:"+u.ID, map[string]any{"id": u.ID}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

type userView struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used"`
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &req); e != nil {
		return e
	}
	if !userNameRe.MatchString(req.Name) {
		return invalid("name must be 1 to 64 of A-Z a-z 0-9 . _ @ -")
	}
	if e := checkPassword(req.Password); e != nil {
		return e
	}
	hash, err := hashPassword(req.Password, s.pwRounds)
	if err != nil {
		return err
	}
	u := store.User{ID: newID("usr_", 8), Name: req.Name, Hash: hash, Created: s.now().UTC().Truncate(time.Microsecond)}
	if err := s.st.CreateUser(r.Context(), u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return conflict("a user with this name exists")
		}
		return err
	}
	if err := s.record(r.Context(), a, "user.create", "user:"+u.ID, map[string]any{"id": u.ID, "name": u.Name}); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, userView{u.ID, u.Name, u.Created, u.LastUsed})
	return nil
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, _ actor) error {
	us, err := s.st.ListUsers(r.Context())
	if err != nil {
		return err
	}
	items := make([]userView, len(us))
	for i, u := range us {
		items[i] = userView{u.ID, u.Name, u.Created, u.LastUsed}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Server) renameUser(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Name string `json:"name"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &req); e != nil {
		return e
	}
	if !userNameRe.MatchString(req.Name) {
		return invalid("name must be 1 to 64 of A-Z a-z 0-9 . _ @ -")
	}
	id := r.PathValue("id")
	old, err := s.st.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("user")
		}
		return err
	}
	u, err := s.st.RenameUser(r.Context(), id, req.Name)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return notFound("user")
		case errors.Is(err, store.ErrConflict):
			return conflict("a user with this name exists")
		}
		return err
	}
	if err := s.record(r.Context(), a, "user.rename", "user:"+id, map[string]any{"id": id, "from": old.Name, "to": u.Name}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, userView{u.ID, u.Name, u.Created, u.LastUsed})
	return nil
}

// resetPassword sets another user's password and ends that user's sessions. A user changes their
// own password under Account, which asks for the current one.
func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request, a actor) error {
	var req struct {
		Password string `json:"password"`
	}
	if e := decodeJSON(w, r, 4<<10, true, &req); e != nil {
		return e
	}
	id := r.PathValue("id")
	if a.User && a.ID == id {
		return conflict("change your own password under Account")
	}
	if e := checkPassword(req.Password); e != nil {
		return e
	}
	hash, err := hashPassword(req.Password, s.pwRounds)
	if err != nil {
		return err
	}
	u, err := s.st.UpdateUser(r.Context(), id, func(u *store.User) error { u.Hash = hash; return nil })
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("user")
		}
		return err
	}
	if err := s.st.DeleteUserSessions(r.Context(), id, ""); err != nil {
		return err
	}
	if u.Name == adminName { // the first-run password is stale now
		_ = os.Remove(s.BootstrapPasswordPath())
	}
	if err := s.record(r.Context(), a, "user.password_reset", "user:"+id, map[string]any{"id": id}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request, a actor) error {
	id := r.PathValue("id")
	if a.User && a.ID == id {
		return conflict("you cannot delete yourself")
	}
	u, err := s.st.GetUser(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return notFound("user")
		}
		return err
	}
	if n, err := s.st.CountUsers(r.Context()); err != nil {
		return err
	} else if n <= 1 {
		return conflict("cannot delete the last user")
	}
	if err := s.st.DeleteUser(r.Context(), id); err != nil {
		return err
	}
	if err := s.record(r.Context(), a, "user.delete", "user:"+id, map[string]any{"id": id, "name": u.Name}); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	return nil
}
