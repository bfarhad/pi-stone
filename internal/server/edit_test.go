package server

import (
	"os"
	"strings"
	"testing"
)

func (e *env) userIDs(cookie string) map[string]string {
	e.t.Helper()
	ids := map[string]string{}
	for _, it := range e.mustStatus(e.reqCookie("GET", "/v1/users", cookie, false, nil), 200).JSON(e.t)["items"].([]any) {
		m := it.(map[string]any)
		ids[m["name"].(string)] = m["id"].(string)
	}
	return ids
}

// edit-everywhere: Users and tokens
func TestUserRenameAndReset(t *testing.T) {
	e := newEnv(t)
	adminPw := e.adminPassword()
	admin := e.login("admin", adminPw)
	e.mustStatus(e.reqCookie("POST", "/v1/users", admin, true, map[string]string{"name": "bob", "password": "long-enough-pass1"}), 201)
	bobSess := e.login("bob", "long-enough-pass1")
	ids := e.userIDs(admin)
	adminID, bobID := ids["admin"], ids["bob"]

	// rename
	for name, c := range map[string]struct {
		id, to string
		want   int
	}{
		"taken (case)": {bobID, "ADMIN", 409},
		"bad name":     {bobID, "bo b", 422},
		"unknown":      {"nope", "x", 404},
		"ok":           {bobID, "robert", 200},
	} {
		if r := e.reqCookie("PATCH", "/v1/users/"+c.id, admin, true, map[string]string{"name": c.to}); r.Status != c.want {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	e.login("robert", "long-enough-pass1") // new name signs in
	if r := e.do("POST", "/v1/login", map[string]string{"name": "bob", "password": "long-enough-pass1"}); r.Status != 401 {
		t.Fatalf("old name still signs in: %d", r.Status)
	}
	e.mustStatus(e.reqCookie("GET", "/v1/hosts", bobSess, false, nil), 200) // an open session survives a rename

	// reset another user's password
	for name, c := range map[string]struct {
		id, pw string
		want   int
	}{
		"weak":    {bobID, "short", 422},
		"self":    {adminID, "another-long-pass1", 409},
		"unknown": {"nope", "another-long-pass1", 404},
		"ok":      {bobID, "reset-long-pass-1", 200},
	} {
		if r := e.reqCookie("POST", "/v1/users/"+c.id+"/password", admin, true, map[string]string{"password": c.pw}); r.Status != c.want {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	if r := e.reqCookie("GET", "/v1/hosts", bobSess, false, nil); r.Status != 401 {
		t.Fatalf("session survived a reset: %d", r.Status)
	}
	e.login("robert", "reset-long-pass-1")
	if r := e.do("POST", "/v1/login", map[string]string{"name": "robert", "password": "long-enough-pass1"}); r.Status != 401 {
		t.Fatalf("old password still works: %d", r.Status)
	}
	// CSRF and the token actor
	if r := e.reqCookie("PATCH", "/v1/users/"+bobID, admin, false, map[string]string{"name": "x"}); r.Status != 403 {
		t.Fatalf("rename without csrf header: %d", r.Status)
	}
	au := string(e.do("GET", "/v1/audit?limit=200", nil).Body)
	if !strings.Contains(au, "user.rename") || !strings.Contains(au, "user.password_reset") || strings.Contains(au, "reset-long-pass-1") {
		t.Fatal("audit wrong")
	}
}

func TestResetAdminDropsBootstrapFile(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", e.adminPassword())
	e.mustStatus(e.reqCookie("POST", "/v1/users", admin, true, map[string]string{"name": "bob", "password": "long-enough-pass1"}), 201)
	adminID := e.userIDs(admin)["admin"]
	bob := e.login("bob", "long-enough-pass1")
	e.mustStatus(e.reqCookie("POST", "/v1/users/"+adminID+"/password", bob, true, map[string]string{"password": "reset-by-bob-pass1"}), 200)
	if _, err := os.Stat(e.srv.BootstrapPasswordPath()); err == nil {
		t.Fatal("bootstrap password file kept after the admin password was reset")
	}
}

func TestCannotDeleteLastUser(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin", e.adminPassword())
	adminID := e.userIDs(admin)["admin"]
	// a machine token (not a user) tries to remove the only user
	if r := e.do("DELETE", "/v1/users/"+adminID, nil); r.Status != 409 {
		t.Fatalf("delete last user: %d %s", r.Status, r.Body)
	}
	e.mustStatus(e.reqCookie("GET", "/v1/hosts", admin, false, nil), 200)
}

func TestTokenRename(t *testing.T) {
	e := newEnv(t)
	c := e.mustStatus(e.do("POST", "/v1/tokens", map[string]string{"name": "ci"}), 201).JSON(t)
	id := c["id"].(string)
	e.mustStatus(e.do("PATCH", "/v1/tokens/"+id, map[string]string{"name": "deploy"}), 200)
	found := false
	for _, it := range e.mustStatus(e.do("GET", "/v1/tokens", nil), 200).JSON(t)["items"].([]any) {
		if m := it.(map[string]any); m["id"] == id {
			found = m["name"] == "deploy"
		}
	}
	if !found {
		t.Fatal("token not renamed in the list")
	}
	for _, bad := range []map[string]string{{"name": ""}, {"name": strings.Repeat("x", 65)}} {
		if r := e.do("PATCH", "/v1/tokens/"+id, bad); r.Status != 422 {
			t.Fatalf("bad name %v: %d", bad, r.Status)
		}
	}
	if r := e.do("PATCH", "/v1/tokens/nope", map[string]string{"name": "x"}); r.Status != 404 {
		t.Fatalf("unknown: %d", r.Status)
	}
	e.mustStatus(e.do("DELETE", "/v1/tokens/"+id, nil), 204)
	if r := e.do("PATCH", "/v1/tokens/"+id, map[string]string{"name": "x"}); r.Status != 404 {
		t.Fatalf("revoked: %d", r.Status)
	}
	if hasAction(auditEntries(t, e), "token.rename") == nil {
		t.Fatal("no token.rename audit entry")
	}
}
