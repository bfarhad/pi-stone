package server

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/config"
	"github.com/bfarhad/pi-stone/internal/recipe"
)

// The dashboard files are public (no data in them) but must carry the CSP, and the API behind them
// must still demand a token.
func TestUIServed(t *testing.T) {
	e := newEnv(t)
	r := e.req("GET", "/ui/", "", "", nil)
	if r.Status != 200 || !strings.Contains(string(r.Body), "Pi-Stone Console") {
		t.Fatalf("index: %d %s", r.Status, r.Body)
	}
	for _, p := range []string{"/ui/", "/ui/app.js", "/ui/terminal.js", "/ui/app.css"} {
		r := e.req("GET", p, "", "", nil)
		if r.Status != 200 {
			t.Fatalf("%s: %d", p, r.Status)
		}
		if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe-inline") {
			t.Fatalf("%s: CSP %q", p, csp)
		}
		if r.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s: no nosniff", p)
		}
	}
	if r := e.req("GET", "/ui/app.js", "", "", nil); !strings.Contains(r.Header.Get("Content-Type"), "javascript") {
		t.Fatalf("js type %q", r.Header.Get("Content-Type"))
	}
	if r := e.req("GET", "/", "", "", nil); r.Status != 302 && r.Status != 200 {
		t.Fatalf("root: %d", r.Status)
	}
	if r := e.req("GET", "/v1/hosts", "", "", nil); r.Status != 401 {
		t.Fatalf("api open: %d", r.Status)
	}
	if r := e.req("GET", "/ui/../v1/hosts", "", "", nil); r.Status == 200 {
		t.Fatalf("path escape: %d", r.Status)
	}
}

// The Settings page shows only the keys in SETTING_GROUPS: a setting missing there cannot be changed in the
// dashboard (cve.osv was, in 0.8.35).
func TestUISettingsListEveryKey(t *testing.T) {
	js, err := uiFS.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, groups, _ := strings.Cut(string(js), "const SETTING_GROUPS = ")
	groups, _, _ = strings.Cut(groups, ";\n")
	for _, st := range config.Settings {
		if !strings.Contains(groups, `"`+st.Key+`"`) {
			t.Errorf("setting %s is not in SETTING_GROUPS", st.Key)
		}
	}
}

// Terminal pi: earlier turns go in front of a new prompt, oldest dropped first to stay under the server's limit.
func TestTerminalPiPrompt(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := uiFS.ReadFile("ui/terminal.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i, j := strings.Index(s, "const TM_PI_MAX"), strings.Index(s, "// tmPi starts")
	if i < 0 || j < i {
		t.Fatal("tmPiPrompt not found")
	}
	js := s[i:j] + `
const out = [];
out.push(tmPiPrompt({}, "first"));
out.push(tmPiPrompt({ chat: [{ q: "a", a: "b" }, { q: "c" }] }, "next"));
const long = Array.from({ length: 6 }, (_, k) => ({ q: "q" + k, a: "x".repeat(2000) }));
const p = tmPiPrompt({ chat: long }, "last");
out.push(String(p.length <= TM_PI_MAX), String(p.includes("q5") && !p.includes("q0")), String(p.endsWith("Now the user asks: last")));
console.log(JSON.stringify(out));`
	b, err := exec.Command(node, "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	var got []string
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("%s", b)
	}
	want := []string{"first", "Earlier in this conversation on this host:\n\nUser: a\nPi: b\n\nUser: c\nPi: (no answer)\n\nNow the user asks: next", "true", "true", "true"}
	for k := range want {
		if got[k] != want[k] {
			t.Errorf("case %d: got %q want %q", k, got[k], want[k])
		}
	}
}

// pi save: the commands become a draft recipe word for word (quotes, newlines, $, unicode), and it passes lint.
func TestTerminalRecipeYaml(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := uiFS.ReadFile("ui/terminal.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i, j := strings.Index(s, "// tmRecipeYaml"), strings.Index(s, "// tmSaveRecipe")
	if i < 0 || j < i {
		t.Fatal("tmRecipeYaml not found")
	}
	cmds := []string{"df -h /", "echo \"$HOME\" 'it''s' \\ done: yes # no comment", "for f in /etc/*.conf; do\n  wc -l \"$f\"\ndone", "printf 'ü ✓ \\t'"}
	arg, _ := json.Marshal(cmds)
	js := s[i:j] + "process.stdout.write(tmRecipeYaml(\"web.fix\", \"vm1\", [\"why: \\\"disk\\\" full?\"], " + string(arg) + "));"
	b, err := exec.Command(node, "-e", js).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	comp, fs := recipe.Compile(b)
	if len(fs) > 0 {
		t.Fatalf("lint: %v\n%s", fs, b)
	}
	r := comp.Recipe
	if r.Metadata.Name != "web.fix" || r.Spec.Risk != "write" || len(r.Spec.Cells) != len(cmds)+2 || !strings.Contains(r.Spec.Cells[0].Source, `"disk" full?`) {
		t.Fatalf("recipe %+v", r)
	}
	for k, c := range cmds {
		if got := r.Spec.Cells[k+2]; got.Source != c || got.Phase != "apply" || got.Runtime != "bash" {
			t.Errorf("cell %d: %q, want %q", k, got.Source, c)
		}
	}
}

// recipe import: one file may hold several recipes split by --- lines; empty and comment-only parts are skipped, and
// a --- inside a block scalar (indented) does not split.
func TestSplitYamlDocs(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := uiFS.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "const splitYamlDocs")
	if i < 0 {
		t.Fatal("splitYamlDocs not found")
	}
	line := s[i : i+strings.Index(s[i:], "\n")]
	in := "# exported\n---\nkind: A\nsource: |\n  ---\n  x\n---\n# only a comment\n--- \r\nkind: B\n"
	arg, _ := json.Marshal(in)
	b, err := exec.Command(node, "-e", line+"\nconsole.log(JSON.stringify(splitYamlDocs("+string(arg)+").map(d => d.trim())));").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	var got []string
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 2 || got[0] != "kind: A\nsource: |\n  ---\n  x" || got[1] != "kind: B" {
		t.Fatalf("%s", b)
	}
}
