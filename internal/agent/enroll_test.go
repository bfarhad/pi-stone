package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/proto"
)

func enrollWith(t *testing.T, f *fakeServer, dir string, mut func(*EnrollOptions)) (string, error, string) {
	t.Helper()
	lg, buf := testLogger()
	o := EnrollOptions{Server: f.url(), Token: "good-token", CAPin: f.pin, StateDir: dir, Log: lg}
	if mut != nil {
		mut(&o)
	}
	id, err := Enroll(context.Background(), o)
	return id, err, buf.String()
}

func requireNothingStored(t *testing.T, dir string) {
	t.Helper()
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Errorf("state dir not empty after failed enrollment: %v", ents)
	}
}

func TestEnrollRefusals(t *testing.T) {
	wrongPin := "sha256:" + strings.Repeat("ab", 32)
	tests := []struct {
		name        string
		mut         func(*EnrollOptions)
		sendCA      bool
		wantErr     string
		wantServerN int // enroll requests that must have reached the server
	}{
		{"wrong pin: fails before any token is sent", func(o *EnrollOptions) { o.CAPin = wrongPin }, true, "pin", 0},
		{"no pin and no insecure flag", func(o *EnrollOptions) { o.CAPin = "" }, true, "--ca-pin", 0},
		{"malformed pin", func(o *EnrollOptions) { o.CAPin = "sha256:zz" }, true, "pin must look like", 0},
		{"pin without sha256 prefix", func(o *EnrollOptions) { o.CAPin = strings.Repeat("ab", 32) }, true, "pin must look like", 0},
		{"pin ok but server does not send its CA", nil, false, "CA matching the pin", 0},
		{"ca file does not match the pin", func(o *EnrollOptions) {
			_, _, der := newCA(t)
			p := filepath.Join(t.TempDir(), "ca.pem")
			os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
			o.CAFile = p
		}, false, "does not match the pin", 0},
		{"bad token is refused by the server", func(o *EnrollOptions) { o.Token = "bad-token" }, true, "401", 1},
		{"empty token", func(o *EnrollOptions) { o.Token = "" }, true, "token", 0},
		{"http url", func(o *EnrollOptions) { o.Server = "http://127.0.0.1:1" }, true, "https", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeServer(t)
			f.mu.Lock()
			f.sendCA = tc.sendCA
			f.mu.Unlock()
			dir := filepath.Join(t.TempDir(), "state")
			_, err, _ := enrollWith(t, f, dir, tc.mut)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
			if n := f.count(&f.enrolls); n != tc.wantServerN {
				t.Errorf("server saw %d enroll requests, want %d", n, tc.wantServerN)
			}
			if err != nil && strings.Contains(err.Error(), "bad-token") {
				t.Error("token must not appear in errors")
			}
			if ents, _ := os.ReadDir(dir); len(ents) != 0 {
				t.Errorf("identity stored after failure: %v", ents)
			}
		})
	}
}

func TestEnrollServerReturnsDifferentCA(t *testing.T) {
	f := newFakeServer(t)
	_, _, otherDER := newCA(t)
	f.mutateEnroll = func(r *proto.EnrollResponse) {
		r.CAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherDER}))
	}
	dir := filepath.Join(t.TempDir(), "state")
	if _, err, _ := enrollWith(t, f, dir, nil); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Fatalf("got %v", err)
	}
	requireNothingStored(t, dir)
}

func TestEnrollServerReturnsBadSigningKey(t *testing.T) {
	f := newFakeServer(t)
	f.mutateEnroll = func(r *proto.EnrollResponse) { r.SigningPublicKey = []byte{1, 2, 3} }
	dir := filepath.Join(t.TempDir(), "state")
	if _, err, _ := enrollWith(t, f, dir, nil); err == nil {
		t.Fatal("want error")
	}
	requireNothingStored(t, dir)
}

func TestEnrollServerReturnsCertForOtherHostCN(t *testing.T) {
	f := newFakeServer(t)
	f.mutateEnroll = func(r *proto.EnrollResponse) { r.HostID = "someone-else" }
	if _, err, _ := enrollWith(t, f, filepath.Join(t.TempDir(), "s"), nil); err == nil || !strings.Contains(err.Error(), "CN") {
		t.Fatalf("got %v", err)
	}
}

func TestEnrollSuccessStoresIdentityPrivately(t *testing.T) {
	f := newFakeServer(t)
	dir := filepath.Join(t.TempDir(), "state")
	id, err, logs := enrollWith(t, f, dir, nil)
	if err != nil || id != "host-1" {
		t.Fatalf("%q %v", id, err)
	}
	if strings.Contains(logs, "good-token") {
		t.Error("token logged")
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
			t.Errorf("dir mode %v", fi.Mode().Perm())
		}
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v", e.Name(), fi.Mode().Perm())
			}
		}
	}
	st, _ := OpenState(dir)
	enr, err := st.LoadEnrollment()
	if err != nil || enr.HostID != "host-1" || len(enr.SigningPublicKey) != 32 || enr.SigningKeyID == "" || enr.ServerURL != f.url() {
		t.Fatalf("%+v %v", enr, err)
	}
	if c, err := st.LoadTLSCert(); err != nil || c.Leaf.Subject.CommonName != "host-1" {
		t.Fatalf("cert: %v", err)
	}
	if _, err := st.LoadKey(); err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	blk, _ := pem.Decode(ca)
	if h := sha256.Sum256(blk.Bytes); "sha256:"+hex.EncodeToString(h[:]) != f.pin {
		t.Error("stored CA is not the pinned one")
	}
	// the CSR carried facts and no identity of our own choosing
	f.mu.Lock()
	req := f.enrollReqs[0]
	f.mu.Unlock()
	if req.Facts.Hostname == "" || req.Facts.Fingerprint == "" || req.Facts.AgentVersion == "" {
		t.Errorf("facts missing: %+v", req.Facts)
	}
	// second enroll into the same dir is refused and burns no token
	if _, err, _ := enrollWith(t, f, dir, nil); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("got %v", err)
	}
	if f.count(&f.enrolls) != 1 {
		t.Error("second enroll reached the server")
	}
}

func TestEnrollPinWithCAFileWhenServerSendsOnlyLeaf(t *testing.T) {
	f := newFakeServer(t)
	f.mu.Lock()
	f.sendCA = false
	f.mu.Unlock()
	p := filepath.Join(t.TempDir(), "ca.pem")
	os.WriteFile(p, []byte(f.caPEM), 0o600)
	if _, err, _ := enrollWith(t, f, filepath.Join(t.TempDir(), "s"), func(o *EnrollOptions) { o.CAFile = p }); err != nil {
		t.Fatal(err)
	}
}

func TestEnrollInsecureFirstContact(t *testing.T) {
	f := newFakeServer(t)
	dir := filepath.Join(t.TempDir(), "state")
	_, err, logs := enrollWith(t, f, dir, func(o *EnrollOptions) { o.CAPin = ""; o.InsecureFirstContact = true })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs, "insecure first contact") || !strings.Contains(logs, `"level":"WARN"`) {
		t.Errorf("no warning logged: %s", logs)
	}
	ca, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if !bytes.Equal(ca, []byte(f.caPEM)) {
		t.Error("returned CA not stored")
	}
}

func TestParsePin(t *testing.T) {
	good := "sha256:" + strings.Repeat("0a", 32)
	if _, err := ParsePin(good); err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePin(strings.ToUpper(good[:7]) + good[7:]); err == nil {
		t.Error("prefix is case sensitive")
	}
	for _, bad := range []string{"", "sha256:", "sha256:abcd", "md5:" + strings.Repeat("0a", 32)} {
		if _, err := ParsePin(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
