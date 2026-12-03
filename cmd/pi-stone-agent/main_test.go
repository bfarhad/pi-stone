package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string // stdout
		wantErr  string // stderr
	}{
		{"no args", nil, 2, "", "usage"},
		{"unknown command", []string{"frobnicate"}, 2, "", "usage"},
		{"version", []string{"--version"}, 0, "pi-stone-agent ", ""},
		{"enroll without pin or insecure flag", []string{"enroll", "--server", "https://127.0.0.1:1", "--token", "t", "--state-dir", filepath.Join(dir, "a")}, 1, "", "--ca-pin"},
		{"enroll with missing token file", []string{"enroll", "--server", "https://127.0.0.1:1", "--token-file", filepath.Join(dir, "nope"), "--ca-pin", "sha256:00", "--state-dir", dir}, 1, "", "nope"},
		{"run with missing config", []string{"run", "--config", filepath.Join(dir, "none.yaml")}, 1, "", "pi-stone-agent run"},
		{"service without a command is a usage error", []string{"service"}, 2, "", ""}, // svc writes to the process streams
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			if code := run(tc.args, &out, &errb); code != tc.wantCode {
				t.Fatalf("exit %d, want %d (stderr %q)", code, tc.wantCode, errb.String())
			}
			if !strings.Contains(out.String(), tc.wantOut) || !strings.Contains(errb.String(), tc.wantErr) {
				t.Fatalf("stdout %q stderr %q", out.String(), errb.String())
			}
		})
	}
}
