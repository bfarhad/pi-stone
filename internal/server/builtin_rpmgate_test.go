package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The recipes that run dnf upgrade must stop before dnf when the agent has NoNewPrivileges and SELinux is enforcing:
// rpm scriptlets then fail with "failed to exec scriptlet interpreter" and the host is left half updated.
var rpmGateCells = map[string]string{
	"linux.os.upgrade":          "apply-linux",
	"linux.os.upgrade-software": "apply-software",
	"linux.os.patch-cves":       "patch-linux",
}

// gateBlock returns the `if getenforce ... fi` block of a recipe's apply cell and the text of the dnf branch it sits in.
func gateBlock(t *testing.T, name, cell string) (block, dnfBranch string) {
	t.Helper()
	body, err := builtinFS.ReadFile("builtin/" + name + ".recipe.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Spec struct {
			Cells []struct {
				ID     string `yaml:"id"`
				Source string `yaml:"source"`
			} `yaml:"cells"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Spec.Cells {
		if c.ID != cell {
			continue
		}
		_, dnfBranch, ok := strings.Cut(c.Source, "elif command -v dnf >/dev/null 2>&1; then\n")
		if !ok {
			t.Fatalf("%s: no dnf branch", name)
		}
		start := strings.Index(dnfBranch, `if [ "$(getenforce`)
		end := strings.Index(dnfBranch, "\n  fi\n")
		if start < 0 || end < start {
			t.Fatalf("%s: the dnf branch of %s has no getenforce check", name, cell)
		}
		return dedent(dnfBranch[start : end+len("\n  fi")]), dnfBranch
	}
	t.Fatalf("%s: no cell %s", name, cell)
	return "", ""
}

func dedent(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimPrefix(l, "  ")
	}
	return strings.Join(lines, "\n")
}

func TestRPMGateInEveryDnfRecipe(t *testing.T) {
	var first string
	for name, cell := range rpmGateCells {
		block, branch := gateBlock(t, name, cell)
		if first == "" {
			first = block
		} else if block != first {
			t.Errorf("%s: the check differs from the other recipes", name)
		}
		if i, d := strings.Index(branch, "getenforce"), strings.Index(branch, "dnf -"); d < 0 || i > d {
			t.Errorf("%s: the check must come before the first dnf call", name)
		}
	}
}

func noNewPrivs(t *testing.T) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	return err == nil && strings.Contains(string(b), "NoNewPrivs:\t1")
}

// Runs the real check text with a fake getenforce, with and without NoNewPrivs (setpriv sets it for the child).
func TestRPMGateBehaviour(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc and setpriv")
	}
	setpriv, err := exec.LookPath("setpriv")
	if err != nil {
		t.Skip("setpriv not installed")
	}
	block, _ := gateBlock(t, "linux.os.upgrade", rpmGateCells["linux.os.upgrade"])
	run := func(selinux string, nnp bool) (string, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "getenforce"), []byte("#!/bin/sh\necho "+selinux+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		argv := []string{"bash", "-c", "set -eu\n" + block + "\necho passed"}
		if nnp {
			argv = append([]string{setpriv, "--no-new-privs"}, argv...)
		}
		cmd := exec.Command(argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("Enforcing", true); err == nil || !strings.Contains(out, "refused") || !strings.Contains(out, "NoNewPrivileges=no") || strings.Contains(out, "passed") {
		t.Errorf("enforcing with NoNewPrivs must be refused with the fix: err=%v out=%q", err, out)
	}
	if out, err := run("Permissive", true); err != nil || !strings.Contains(out, "passed") {
		t.Errorf("permissive must pass: err=%v out=%q", err, out)
	}
	if noNewPrivs(t) {
		t.Skip("the test process itself has NoNewPrivs, so the no-NoNewPrivs case cannot run")
	}
	if out, err := run("Enforcing", false); err != nil || !strings.Contains(out, "passed") {
		t.Errorf("enforcing without NoNewPrivs must pass: err=%v out=%q", err, out)
	}
}
