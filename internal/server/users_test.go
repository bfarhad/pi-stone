package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"github.com/bfarhad/pi-stone/internal/config"
	"github.com/bfarhad/pi-stone/internal/store"
	"github.com/bfarhad/pi-stone/internal/store/memstore"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// reqCookie sends a request with a session cookie and, when csrf is set, the CSRF header.
func (e *env) reqCookie(method, path, cookie string, csrf bool, body any) resp {
	e.t.Helper()
	var r *strings.Reader
	if body != nil {
		r = strings.NewReader(jsonStr(e.t, body))
	} else {
		r = strings.NewReader("")
	}
	rq, _ := http.NewRequest(method, e.op.URL+path, r)
	rq.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		rq.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
	}
	if csrf {
		rq.Header.Set(csrfHeader, "1")
	}
	res, err := http.DefaultClient.Do(rq)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, b, res.Header}
}

func jsonStr(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sessionOf(r resp) *http.Cookie {
	for _, c := range (&http.Response{Header: r.Header}).Cookies() {
		if c.Name == sessionCookie {
			return c
		}
	}
	return nil
}

// login returns the cookie value, failing the test when the login is refused.
func (e *env) login(name, pw string) string {
	e.t.Helper()
	r := e.do("POST", "/v1/login", map[string]string{"name": name, "password": pw})
	e.mustStatus(r, 200)
	c := sessionOf(r)
	if c == nil || c.Value == "" {
		e.t.Fatal("no session cookie")
	}
	return c.Value
}

func (e *env) adminPassword() string {
	e.t.Helper()
	b, err := os.ReadFile(e.srv.BootstrapPasswordPath())
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// user-login: first start creates admin; the password is in a 0600 file and not in the logs
func TestBootstrapAdmin(t *testing.T) {
	e := newEnv(t)
	pw := e.adminPassword()
	if len(pw) < 20 {
		t.Fatalf("password too short: %d", len(pw))
	}
	if st, _ := os.Stat(e.srv.BootstrapPasswordPath()); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	if strings.Contains(e.logs.String(), pw) {
		t.Fatal("password in logs")
	}
	e.login("ADMIN", pw) // name is case-insensitive
	e.restart()
	if e.adminPassword() != pw {
		t.Fatal("restart replaced the password")
	}
	if n, _ := e.st.CountUsers(t.Context()); n != 1 {
		t.Fatalf("users %d", n)
	}
	e.login("admin", pw)
}

// user-login: cookie works, header needed for changes, token needs none
func TestSessionCookieAndCSRF(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/v1/login", map[string]string{"name": "admin", "password": e.adminPassword()})
	e.mustStatus(r, 200)
	c := sessionOf(r)
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Secure || c.MaxAge != int(sessionTTL/time.Second) {
		t.Fatalf("cookie %+v", c)
	}
	e.mustStatus(e.reqCookie("GET", "/v1/hosts", c.Value, false, nil), 200)
	if r := e.reqCookie("POST", "/v1/tokens", c.Value, false, map[string]string{"name": "x"}); r.Status != 403 {
		t.Fatalf("no header: %d %s", r.Status, r.Body)
	}
	e.mustStatus(e.reqCookie("POST", "/v1/tokens", c.Value, true, map[string]string{"name": "x"}), 201)
	e.mustStatus(e.do("POST", "/v1/tokens", map[string]string{"name": "y"}), 201) // bearer token, no header
	me := e.mustStatus(e.reqCookie("GET", "/v1/me", c.Value, false, nil), 200).JSON(t)
	if me["name"] != "admin" || me["kind"] != "user" {
		t.Fatalf("me %v", me)
	}
	if tk := e.mustStatus(e.do("GET", "/v1/me", nil), 200).JSON(t); tk["kind"] != "token" {
		t.Fatalf("token me %v", tk)
	}
	if r := e.reqCookie("GET", "/v1/hosts", "garbage", false, nil); r.Status != 401 {
		t.Fatalf("bad cookie %d", r.Status)
	}
	// the audit log names the user
	if !strings.Contains(string(e.do("GET", "/v1/audit?limit=200", nil).Body), `"actor":"user:admin"`) {
		t.Fatal("audit lacks the user actor")
	}
}

func TestSecureCookieOverTLS(t *testing.T) {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/v1/login", nil)
	r.TLS = &tls.ConnectionState{}
	setSessionCookie(w, r, "v", time.Hour, false)
	if c := w.Result().Cookies()[0]; !c.Secure {
		t.Fatal("cookie must be Secure over TLS")
	}
	w = httptest.NewRecorder()
	setSessionCookie(w, httptest.NewRequest("POST", "/v1/login", nil), "v", time.Hour, true)
	if c := w.Result().Cookies()[0]; !c.Secure {
		t.Fatal("cookie must be Secure behind an edge proxy or tunnel")
	}
}

// user-login: wrong name and wrong password look the same; failures are throttled
func TestLoginFailures(t *testing.T) {
	e := newEnv(t, withOptions(func(o *Options) { o.ThrottleMax = 3 }))
	pw := e.adminPassword()
	a := e.do("POST", "/v1/login", map[string]string{"name": "admin", "password": "wrong-password-1"})
	b := e.do("POST", "/v1/login", map[string]string{"name": "nobody", "password": "wrong-password-1"})
	if a.Status != 401 || b.Status != 401 || a.ErrMsg() != b.ErrMsg() || sessionOf(a) != nil {
		t.Fatalf("%d %q / %d %q", a.Status, a.ErrMsg(), b.Status, b.ErrMsg())
	}
	e.do("POST", "/v1/login", map[string]string{"name": "admin", "password": "wrong-password-2"})
	if r := e.do("POST", "/v1/login", map[string]string{"name": "admin", "password": pw}); r.Status != 429 {
		t.Fatalf("after 3 failures even the right password is throttled: %d", r.Status)
	}
	e.clk.Advance(2 * time.Minute)
	e.login("admin", pw)
	// unknown JSON field and bad body
	if r := e.do("POST", "/v1/login", map[string]any{"name": "a", "password": "b", "x": 1}); r.Status != 400 {
		t.Fatalf("unknown field %d", r.Status)
	}
}

// user-login: logout, expiry
func TestLogoutAndExpiry(t *testing.T) {
	e := newEnv(t)
	pw := e.adminPassword()
	c1, c2 := e.login("admin", pw), e.login("admin", pw)
	lo := e.reqCookie("POST", "/v1/logout", c1, true, nil)
	e.mustStatus(lo, 200)
	if c := sessionOf(lo); c == nil || c.MaxAge >= 0 {
		t.Fatalf("cookie not cleared: %+v", c)
	}
	if r := e.reqCookie("GET", "/v1/hosts", c1, false, nil); r.Status != 401 {
		t.Fatalf("after logout %d", r.Status)
	}
	e.mustStatus(e.reqCookie("GET", "/v1/hosts", c2, false, nil), 200)
	e.clk.Advance(sessionTTL + time.Minute)
	if r := e.reqCookie("GET", "/v1/hosts", c2, false, nil); r.Status != 401 {
		t.Fatalf("after expiry %d", r.Status)
	}
	e.mustStatus(e.do("POST", "/v1/logout", nil), 200) // no cookie is fine
}

// user-login: password change ends other sessions, removes the bootstrap file, keeps secrets out of audit
func TestChangePassword(t *testing.T) {
	e := newEnv(t)
	old := e.adminPassword()
	mine, other := e.login("admin", old), e.login("admin", old)
	const newPw = "a-much-better-pass-1"
	for name, body := range map[string]map[string]string{
		"wrong current": {"current": "nope-nope-nope-1", "new": newPw},
		"weak new":      {"current": old, "new": "short"},
	} {
		want := 403
		if name == "weak new" {
			want = 422
		}
		if r := e.reqCookie("POST", "/v1/me/password", mine, true, body); r.Status != want {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	e.mustStatus(e.reqCookie("POST", "/v1/me/password", mine, true, map[string]string{"current": old, "new": newPw}), 200)
	e.mustStatus(e.reqCookie("GET", "/v1/hosts", mine, false, nil), 200)
	if r := e.reqCookie("GET", "/v1/hosts", other, false, nil); r.Status != 401 {
		t.Fatalf("other session survived: %d", r.Status)
	}
	if r := e.do("POST", "/v1/login", map[string]string{"name": "admin", "password": old}); r.Status != 401 {
		t.Fatalf("old password still works: %d", r.Status)
	}
	e.login("admin", newPw)
	if _, err := os.Stat(e.srv.BootstrapPasswordPath()); !os.IsNotExist(err) {
		t.Fatal("stale bootstrap password file kept")
	}
	audit := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	if !strings.Contains(audit, "user.password") || strings.Contains(audit, newPw) || strings.Contains(audit, old) || strings.Contains(e.logs.String(), newPw) {
		t.Fatal("audit or logs wrong")
	}
	// an API token is not a user
	if r := e.do("POST", "/v1/me/password", map[string]string{"current": "x", "new": newPw}); r.Status != 403 {
		t.Fatalf("token changing a password: %d", r.Status)
	}
}

// user-login: management
func TestUserManagement(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", e.adminPassword())
	post := func(b map[string]string) resp { return e.reqCookie("POST", "/v1/users", admin, true, b) }
	for name, c := range map[string]struct {
		body map[string]string
		want int
	}{
		"weak":      {map[string]string{"name": "bob", "password": "short"}, 422},
		"bad name":  {map[string]string{"name": "bo b", "password": "long-enough-pass1"}, 422},
		"empty":     {map[string]string{"name": "", "password": "long-enough-pass1"}, 422},
		"duplicate": {map[string]string{"name": "ADMIN", "password": "long-enough-pass1"}, 409},
		"ok":        {map[string]string{"name": "bob", "password": "long-enough-pass1"}, 201},
	} {
		if r := post(c.body); r.Status != c.want {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	l := e.mustStatus(e.reqCookie("GET", "/v1/users", admin, false, nil), 200)
	if strings.Contains(string(l.Body), "pbkdf2") || strings.Contains(string(l.Body), "hash") {
		t.Fatalf("hash leaked: %s", l.Body)
	}
	items := l.JSON(t)["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items %v", items)
	}
	ids := map[string]string{}
	for _, it := range items {
		m := it.(map[string]any)
		ids[m["name"].(string)] = m["id"].(string)
	}
	bobID, adminID := ids["bob"], ids["admin"]
	bob := e.login("bob", "long-enough-pass1")
	e.mustStatus(e.reqCookie("GET", "/v1/hosts", bob, false, nil), 200)
	if r := e.reqCookie("DELETE", "/v1/users/"+adminID, admin, true, nil); r.Status != 409 {
		t.Fatalf("self delete %d", r.Status)
	}
	e.mustStatus(e.reqCookie("DELETE", "/v1/users/"+bobID, admin, true, nil), 200)
	if r := e.reqCookie("GET", "/v1/hosts", bob, false, nil); r.Status != 401 {
		t.Fatalf("deleted user's session %d", r.Status)
	}
	if r := e.reqCookie("DELETE", "/v1/users/"+bobID, admin, true, nil); r.Status != 404 {
		t.Fatalf("double delete %d", r.Status)
	}
	e.mustStatus(post(map[string]string{"name": "bob", "password": "long-enough-pass1"}), 201) // name is free again
	if r := e.req("GET", "/v1/users", "", "", nil); r.Status != 401 {
		t.Fatalf("anonymous %d", r.Status)
	}
}

func TestPasswordHash(t *testing.T) {
	h1, err := hashPassword("correct horse battery", 1000)
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := hashPassword("correct horse battery", 1000)
	if h1 == h2 {
		t.Fatal("salt must differ")
	}
	if !verifyPassword(h1, "correct horse battery") || verifyPassword(h1, "correct horse batterY") {
		t.Fatal("verify")
	}
	for _, bad := range []string{"", "x", "pbkdf2-sha256$1000$AAAA", "md5$1000$AAAA$AAAA", "pbkdf2-sha256$0$AAAA$AAAA", "pbkdf2-sha256$99999999999$AAAA$AAAA", "pbkdf2-sha256$1000$!!$AAAA", "pbkdf2-sha256$1000$AAAA$"} {
		if verifyPassword(bad, "x") {
			t.Errorf("%q verified", bad)
		}
	}
}

// noUsers is a store like PostgreSQL today: everything else works, users and sessions are unsupported.
type noUsers struct{ *memstore.Store }

func (noUsers) CountUsers(context.Context) (int, error) { return 0, store.ErrUnsupported }
func (noUsers) UserByName(context.Context, string) (store.User, error) {
	return store.User{}, store.ErrUnsupported
}
func (noUsers) PurgeSessions(context.Context, time.Time) error { return store.ErrUnsupported }
func (noUsers) SessionByHash(context.Context, string, time.Time) (store.Session, error) {
	return store.Session{}, store.ErrUnsupported
}

// user-login: a store without users keeps token login working and answers 501, never 500
func TestStoreWithoutUsers(t *testing.T) {
	cfg, err := config.Load("", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Spec.DataDir = t.TempDir()
	srv, err := New(cfg, noUsers{memstore.New()}, Options{PasswordRounds: 1000, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv.OperatorHandler())
	defer ts.Close()
	if _, err := os.Stat(srv.BootstrapPasswordPath()); !os.IsNotExist(err) {
		t.Fatal("password file written without a user store")
	}
	tokB, _ := os.ReadFile(srv.BootstrapTokenPath())
	do := func(method, path, tok, cookie, body string) int {
		rq, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if tok != "" {
			rq.Header.Set("Authorization", "Bearer "+strings.TrimSpace(tok))
		}
		if cookie != "" {
			rq.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
		}
		res, err := http.DefaultClient.Do(rq)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := do("POST", "/v1/login", "", "", `{"name":"admin","password":"whatever-it-is"}`); c != 501 {
		t.Fatalf("login %d", c)
	}
	if c := do("GET", "/v1/hosts", string(tokB), "", ""); c != 200 {
		t.Fatalf("token %d", c)
	}
	if c := do("GET", "/v1/hosts", "", "some-cookie", ""); c != 401 {
		t.Fatalf("cookie %d", c)
	}
	if c := do("POST", "/v1/logout", "", "some-cookie", ""); c != 200 {
		t.Fatalf("logout %d", c)
	}
}

// last used: set on the first request of a token or a signed-in user, shown in the lists
func TestLastUsedShownForTokensAndUsers(t *testing.T) {
	e := newEnv(t)
	tok := e.mustStatus(e.do("POST", "/v1/tokens", map[string]any{"name": "ci"}), 201).JSON(t)
	tv := tok["token"].(string)
	if r := e.doTok(tv, "GET", "/v1/hosts", nil); r.Status != 200 {
		t.Fatalf("token use %d", r.Status)
	}
	var found bool
	for _, it := range e.mustStatus(e.do("GET", "/v1/tokens", nil), 200).JSON(t)["items"].([]any) {
		m := it.(map[string]any)
		if m["name"] == "ci" {
			found = true
			if lu, _ := m["last_used"].(string); lu == "" || strings.HasPrefix(lu, "0001-") {
				t.Fatalf("token last_used %v", m["last_used"])
			}
		}
	}
	if !found {
		t.Fatal("token not listed")
	}
	cookie := e.login("admin", e.adminPassword())
	e.mustStatus(e.reqCookie("GET", "/v1/hosts", cookie, false, nil), 200)
	for _, it := range e.mustStatus(e.do("GET", "/v1/users", nil), 200).JSON(t)["items"].([]any) {
		if lu, _ := it.(map[string]any)["last_used"].(string); lu == "" || strings.HasPrefix(lu, "0001-") {
			t.Fatalf("user last_used %v", it)
		}
	}
}
