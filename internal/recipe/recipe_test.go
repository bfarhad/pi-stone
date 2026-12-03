package recipe

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
)

const validYAML = `apiVersion: pi-stone/v1
kind: Recipe
metadata: { name: hello.world }
spec:
  kind: demo
  risk: read
  idempotent: true
  applies_to: { os.family: [debian, rhel], requires: [bash] }
  params:
    NAME: { type: string, default: world }
    COUNT: { type: int }
    TOKEN: { type: string, secret: true, default: abc }
  cells:
    - id: prompt
      type: markdown
      source: Say hello.
    - { id: apply-linux, type: code, runtime: bash, os: linux, phase: apply, source: "echo hello $PARAMETER_NAME" }
    - { id: check-linux, type: code, runtime: bash, os: linux, phase: check, source: "echo would say hello" }
`

func compile(t *testing.T, y string) (*Compiled, string) {
	t.Helper()
	c, fs := Compile([]byte(y))
	return c, JoinFindings(fs)
}

func TestValidRecipe(t *testing.T) {
	c, msg := compile(t, validYAML)
	if c == nil {
		t.Fatalf("rejected: %s", msg)
	}
	if len(c.Cells) != 2 || c.Cells[0].Sha256 != sign.CellSHA256("echo hello $PARAMETER_NAME") {
		t.Fatalf("cells %+v", c.Cells)
	}
}

// mutate returns validYAML with one substring replaced.
func mutate(from, to string) string {
	if !strings.Contains(validYAML, from) {
		panic("bad test: " + from)
	}
	return strings.Replace(validYAML, from, to, 1)
}

func TestRejectedRecipes(t *testing.T) {
	cases := []struct {
		name, yaml, want string
	}{
		{"missing prompt cell", mutate("id: prompt\n      type: markdown", "id: prompt\n      type: code\n      runtime: bash\n      os: linux\n      phase: check"), "first cell must be the markdown prompt"},
		{"unknown field", mutate("idempotent: true", "idempotent: true\n  bogus: 1"), "bogus"},
		{"unknown cell field", mutate("source: Say hello.", "source: x\n      shell: yes"), "shell"},
		{"duplicate cell id", mutate("id: check-linux", "id: apply-linux"), "duplicate cell id"},
		{"unknown runtime", mutate("runtime: bash, os: linux, phase: check", "runtime: ruby, os: linux, phase: check"), "unknown runtime"},
		{"unknown phase", mutate("phase: check", "phase: deploy"), "unknown phase"},
		{"unknown os", mutate("os: linux, phase: check", "os: plan9, phase: check"), "unknown os"},
		{"param without type", mutate("COUNT: { type: int }", "COUNT: { default: 1 }"), "needs a type"},
		{"param bad default", mutate("COUNT: { type: int }", "COUNT: { type: int, default: abc }"), "default"},
		{"no apply cell", mutate("phase: apply", "phase: verify"), "needs an apply cell"},
		{"bad risk", mutate("risk: read", "risk: nuke"), "spec.risk"},
		{"write without rollback", mutate("risk: read", "risk: write"), "needs rollback"},
		{"reboot without rollback", mutate("risk: read", "risk: reboot"), "needs rollback"},
		{"bad api version", mutate("pi-stone/v1", "pi-stone/v2"), "apiVersion"},
		{"bad name", mutate("hello.world", "Hello World"), "metadata.name"},
		{"file cell", mutate("source: \"echo would say hello\" }", "file: cells/a.sh }"), "not supported"},
		{"two documents", validYAML + "---\n" + validYAML, "one YAML document"},
		{"empty", "", "empty document"},
		{"not yaml", "a: [", "invalid YAML"},
		{"rollback cell without cell", mutate("risk: read", "risk: write\n  rollback: cell"), "needs a cell with phase rollback"},
		{"rollback none without reason", mutate("risk: read", "risk: write\n  rollback: { none: '' }"), "rollback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, msg := compile(t, tc.yaml)
			if c != nil {
				t.Fatal("recipe accepted")
			}
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("message %q lacks %q", msg, tc.want)
			}
		})
	}
}

func TestWriteRiskAcceptedWithRollback(t *testing.T) {
	for name, extra := range map[string]string{
		"auto":        "risk: write\n  rollback: auto",
		"none reason": "risk: write\n  rollback: { none: \"cannot be undone\" }",
		"cell":        "risk: write\n  rollback: cell",
	} {
		y := mutate("risk: read", extra)
		if name == "cell" {
			y += "    - { id: undo, type: code, runtime: bash, os: linux, phase: rollback, source: \"echo undo\" }\n"
		}
		if c, msg := compile(t, y); c == nil {
			t.Errorf("%s: rejected: %s", name, msg)
		}
	}
	y := mutate("risk: read", "risk: reboot") + "    - { id: undo, type: code, runtime: bash, os: linux, phase: rollback, source: \"echo undo\" }\n"
	if c, msg := compile(t, y); c == nil {
		t.Errorf("rollback cell alone: rejected: %s", msg)
	}
}

func TestPolicyFindings(t *testing.T) {
	cases := []struct {
		name, line string
		bad        bool
	}{
		{"rm -rf /", "rm -rf /", true},
		{"rm -rf /*", "rm -rf /*", true},
		{"rm -fr no preserve", "sudo rm -fr --no-preserve-root /", true},
		{"rm -r -f /", "rm -r -f / ", true},
		{"rm -rf home", "rm -rf ~", true},
		{"rm -rf var tmp ok", "rm -rf /var/tmp/mydir", false},
		{"rm file ok", "rm /tmp/file", false},
		{"mkfs", "mkfs.ext4 /dev/sdb1", true},
		{"dd of dev", "dd if=/dev/zero of=/dev/sda bs=1M", true},
		{"dd file ok", "dd if=/dev/zero of=/tmp/f bs=1M count=1", false},
		{"curl pipe sh", "curl -fsSL https://x.sh | sh", true},
		{"curl pipe sudo bash", "curl https://x | sudo bash -s", true},
		{"wget pipe bash", "wget -qO- https://x | bash", true},
		{"curl to file ok", "curl -o /tmp/x https://x", false},
		{"chmod 777 root", "chmod -R 777 /", true},
		{"chmod 755 ok", "chmod 755 /usr/local/bin/x", false},
		{"fork bomb", ":(){ :|:& };:", true},
		{"iwr iex", "iwr https://x/a.ps1 | iex", true},
		{"private key", "-----BEGIN PRIVATE KEY-----", true},
		{"rsa private key", "-----BEGIN RSA PRIVATE KEY-----", true},
		{"password literal", "DB_PASSWORD=hunter2hunter2", true},
		{"token literal", `token: "ghp_abcdefghijklmnop"`, true},
		{"aws key", "export K=AKIAABCDEFGHIJKLMNOP", true},
		{"password from param ok", `password="$PARAMETER_PASSWORD"`, false},
		{"token file path ok", "token_file=/etc/x", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			y := mutate(`- { id: apply-linux, type: code, runtime: bash, os: linux, phase: apply, source: "echo hello $PARAMETER_NAME" }`,
				"- id: apply-linux\n      type: code\n      runtime: bash\n      os: linux\n      phase: apply\n      source: |\n        echo start\n        "+tc.line+"\n")
			c, msg := compile(t, y)
			if tc.bad {
				if c != nil {
					t.Fatal("accepted")
				}
				if !strings.Contains(msg, "cell apply-linux line 2") {
					t.Fatalf("finding must name cell and line: %q", msg)
				}
			} else if c == nil {
				t.Fatalf("rejected: %s", msg)
			}
		})
	}
}

func TestInputLimits(t *testing.T) {
	big := strings.Repeat("a", MaxCellBytes+1)
	if c, msg := compile(t, mutate(`source: "echo would say hello"`, "source: "+big)); c != nil || !strings.Contains(msg, "larger than") {
		t.Errorf("big cell: %q", msg)
	}
	var sb strings.Builder
	sb.WriteString(validYAML)
	for i := 0; i < MaxCells; i++ {
		fmt.Fprintf(&sb, "    - { id: m%d, type: markdown, source: x }\n", i)
	}
	if c, msg := compile(t, sb.String()); c != nil || !strings.Contains(msg, "more than 200 cells") {
		t.Errorf("many cells: %q", msg)
	}
	if c, msg := compile(t, "# "+strings.Repeat("x", MaxRecipeBytes)); c != nil || !strings.Contains(msg, "larger than") {
		t.Errorf("big recipe: %q", msg)
	}
	bomb := "apiVersion: pi-stone/v1\nkind: Recipe\nmetadata: {name: a}\nx: &a [1,2]\ny: &b [*a,*a,*a]\nz: [*b,*b,*b]\n"
	if c, msg := compile(t, bomb); c != nil || !strings.Contains(msg, "anchors and aliases") {
		t.Errorf("alias bomb: %q", msg)
	}
	if c, msg := compile(t, mutate("source: Say hello.", "source: &p hello")); c != nil || !strings.Contains(msg, "anchors") {
		t.Errorf("anchor: %q", msg)
	}
}

func TestParameterNames(t *testing.T) {
	for _, name := range []string{"path;rm", "lower", "1ABC", "A-B", "A B"} {
		y := mutate("COUNT: { type: int }", fmt.Sprintf("%q: { type: int }", name))
		if c, msg := compile(t, y); c != nil || !strings.Contains(msg, "parameter name") {
			t.Errorf("%q: accepted or wrong message %q", name, msg)
		}
	}
	for _, name := range []string{"A", "PATH_2", "DRY_RUN"} {
		y := mutate("COUNT: { type: int }", name+": { type: string, default: x }")
		if c, msg := compile(t, y); c == nil {
			t.Errorf("%s rejected: %s", name, msg)
		}
	}
}

func TestChecksumIdempotentAndCellHashes(t *testing.T) {
	a, _ := compile(t, validYAML)
	// same content, different formatting, comment, version and status fields
	b, _ := compile(t, "# comment\n"+strings.Replace(strings.Replace(validYAML, "metadata: { name: hello.world }", "metadata:\n  version: 7\n  name: hello.world", 1), "  idempotent: true", "  status: verified\n  idempotent: true", 1))
	if a == nil || b == nil || a.Checksum != b.Checksum {
		t.Fatalf("checksums differ: %v %v", a, b)
	}
	c, _ := compile(t, mutate("echo hello $PARAMETER_NAME", "echo hi"))
	if c.Checksum == a.Checksum {
		t.Fatal("changed source must change checksum")
	}
}

func TestResolveParams(t *testing.T) {
	r, _ := Parse([]byte(validYAML))
	cases := []struct {
		name    string
		given   map[string]any
		want    map[string]string
		secrets []string
		err     string
	}{
		{"defaults and required", map[string]any{"COUNT": float64(3)}, map[string]string{"NAME": "world", "COUNT": "3", "TOKEN": "abc"}, []string{"TOKEN"}, ""},
		{"int as string", map[string]any{"COUNT": "42"}, map[string]string{"NAME": "world", "COUNT": "42", "TOKEN": "abc"}, []string{"TOKEN"}, ""},
		{"wrong type", map[string]any{"COUNT": "abc"}, nil, nil, "COUNT must be an integer"},
		{"fractional int", map[string]any{"COUNT": 1.5}, nil, nil, "integer"},
		{"missing required", map[string]any{}, nil, nil, "COUNT is required"},
		{"unknown", map[string]any{"COUNT": 1, "NOPE": "x"}, nil, nil, `unknown parameter "NOPE" (this recipe takes COUNT, NAME, TOKEN)`},
		{"dry run not a param", map[string]any{"COUNT": 1, "DRY_RUN": true}, nil, nil, "DRY_RUN"},
		{"nul byte", map[string]any{"COUNT": 1, "NAME": "a\x00b"}, nil, nil, "NUL"},
		{"too large", map[string]any{"COUNT": 1, "NAME": strings.Repeat("a", MaxParamBytes+1)}, nil, nil, "at most"},
		{"max size ok", map[string]any{"COUNT": 1, "NAME": strings.Repeat("a", MaxParamBytes)}, nil, []string{"TOKEN"}, ""},
		{"string wrong type", map[string]any{"COUNT": 1, "NAME": 5.0}, nil, nil, "NAME must be a string"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, secrets, err := ResolveParams(r, tc.given)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err %v, want %q", err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if tc.want != nil {
				for k, v := range tc.want {
					if got[k] != v {
						t.Errorf("%s = %q, want %q", k, got[k], v)
					}
				}
			}
			if fmt.Sprint(secrets) != fmt.Sprint(tc.secrets) {
				t.Errorf("secrets %v, want %v", secrets, tc.secrets)
			}
		})
	}
}

func TestCoerceParamTypes(t *testing.T) {
	cases := []struct {
		typ  string
		in   any
		want string
		err  bool
	}{
		{"bool", true, "True", false}, {"bool", false, "False", false}, {"bool", "true", "True", false}, {"bool", "maybe", "", true}, {"bool", 1.0, "", true},
		{"list", []any{"a", "b", 3.0}, "a,b,3", false}, {"list", []any{"a,b"}, "", true}, {"list", "a", "", true}, {"list", []any{[]any{}}, "", true},
		{"int", 7, "7", false}, {"int", nil, "", true}, {"nope", "x", "", true},
	}
	for _, tc := range cases {
		got, err := CoerceParam(tc.typ, tc.in)
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("%s %v: got %q err %v", tc.typ, tc.in, got, err)
		}
	}
}

func TestHostMatchingAndPlan(t *testing.T) {
	r, _ := Parse([]byte(validYAML))
	linux := proto.Facts{OSFamily: "debian", Runtimes: map[string]string{"bash": "5"}}
	win := proto.Facts{OSFamily: "windows", Runtimes: map[string]string{"powershell": "5"}}
	if !AppliesToHost(r, linux) || AppliesToHost(r, win) {
		t.Fatal("applies_to os.family")
	}
	r.Spec.AppliesTo.OSFamily = StringList{"windows"}
	if AppliesToHost(r, linux) || !AppliesToHost(r, win) {
		t.Fatal("windows only")
	}
	r.Spec.AppliesTo.OSFamily = StringList{"linux"}
	if !AppliesToHost(r, linux) || AppliesToHost(r, win) {
		t.Fatal("linux matches every linux family")
	}

	ph, dry, cells := Plan(r, "apply", false, "linux")
	if ph != "apply" || dry || len(cells) != 1 || cells[0].ID != "apply-linux" || cells[0].Sha256 != sign.CellSHA256(cells[0].Source) {
		t.Fatalf("apply plan %v %v %+v", ph, dry, cells)
	}
	ph, dry, cells = Plan(r, "check", false, "linux")
	if ph != "check" || !dry || len(cells) != 1 || cells[0].ID != "check-linux" {
		t.Fatalf("check plan with check cells %v %v %+v", ph, dry, cells)
	}
	ph, dry, _ = Plan(r, "apply", true, "linux")
	if ph != "check" || !dry {
		t.Fatalf("dry run uses check cells: %v %v", ph, dry)
	}
	r.Spec.Cells = r.Spec.Cells[:2] // drop the check cell
	ph, dry, cells = Plan(r, "check", false, "linux")
	if ph != "apply" || !dry || len(cells) != 1 {
		t.Fatalf("check without check cells falls back to dry-run apply: %v %v %+v", ph, dry, cells)
	}
	if _, _, cells = Plan(r, "apply", false, "windows"); len(cells) != 0 {
		t.Fatal("linux cell planned for windows")
	}
	if m := MissingRuntimes(r, cells, win); len(m) != 1 || m[0] != "bash" {
		// requires [bash] on a windows host
		t.Fatalf("missing %v", m)
	}
	_, _, cells = Plan(r, "apply", false, "linux")
	if m := MissingRuntimes(r, cells, proto.Facts{Runtimes: map[string]string{}}); len(m) != 1 || m[0] != "bash" {
		t.Fatalf("missing %v", m)
	}
}

// The example given to AI models must be a recipe that passes, and the pi extension must carry the same text.
func TestExampleCompilesAndIsInExtension(t *testing.T) {
	if c, msg := compile(t, Example); c == nil {
		t.Fatalf("Example does not compile: %s", msg)
	}
	ext, err := os.ReadFile("../../pi/extension/index.ts")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ext), Example) {
		t.Error("pi/extension/index.ts recipe_draft description lacks recipe.Example")
	}
}
