// Package recipe parses, lints and checksums recipe notebooks (YAML), and resolves job parameters.
package recipe

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/bfarhad/pi-stone/internal/proto"
	"github.com/bfarhad/pi-stone/internal/sign"
)

const (
	APIVersion = "pi-stone/v1"
	Kind       = "Recipe"
	// KindScaffold is a list of recipes run one after another on each host (spec.steps, no code cells).
	KindScaffold = "Scaffold"
	MaxSteps     = 50

	MaxRecipeBytes = 4 << 20
	MaxCells       = 200
	MaxCellBytes   = 256 << 10
	MaxParamBytes  = 64 << 10
)

type Recipe struct {
	APIVersion string   `yaml:"apiVersion" json:"apiVersion"`
	Kind       string   `yaml:"kind" json:"kind"`
	Metadata   Metadata `yaml:"metadata" json:"metadata"`
	Spec       Spec     `yaml:"spec" json:"spec"`
}

// Metadata.Version is ignored: the server assigns versions.
type Metadata struct {
	Name      string `yaml:"name" json:"name"`
	Version   int    `yaml:"version" json:"version"`
	ControlID string `yaml:"control_id" json:"control_id"`
	Owner     string `yaml:"owner" json:"owner"`
}

type Spec struct {
	Kind       string           `yaml:"kind" json:"kind"`
	Risk       string           `yaml:"risk" json:"risk"`
	Idempotent bool             `yaml:"idempotent" json:"idempotent"`
	AppliesTo  AppliesTo        `yaml:"applies_to" json:"applies_to"`
	Params     map[string]Param `yaml:"params" json:"params"`
	Commit     *Commit          `yaml:"commit" json:"commit"`
	Rollback   *Rollback        `yaml:"rollback" json:"rollback"`
	Cells      []Cell           `yaml:"cells" json:"cells"`
	Steps      []Step           `yaml:"steps" json:"steps,omitempty"` // Scaffold only
	VerifiedOn []string         `yaml:"verified_on" json:"verified_on"`
	Status     string           `yaml:"status" json:"status"` // ignored: lifecycle status is server-side
}

type AppliesTo struct {
	OSFamily StringList `yaml:"os.family" json:"os_family"`
	Requires StringList `yaml:"requires" json:"requires"`
}

type Commit struct {
	Mode           string           `yaml:"mode" json:"mode"`
	ConfirmTimeout string           `yaml:"confirm_timeout" json:"confirm_timeout"`
	Health         []map[string]any `yaml:"health" json:"health"`
}

// Rollback is `auto`, `cell` or `{none: "reason"}`.
type Rollback struct {
	Mode string `json:"mode,omitempty"`
	None string `json:"none,omitempty"`
}

func (r *Rollback) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		r.Mode = n.Value
		if r.Mode != "auto" && r.Mode != "cell" {
			return fmt.Errorf("line %d: rollback must be auto, cell or {none: reason}", n.Line)
		}
	case yaml.MappingNode:
		if len(n.Content) != 2 || n.Content[0].Value != "none" || strings.TrimSpace(n.Content[1].Value) == "" {
			return fmt.Errorf("line %d: rollback mapping must be {none: \"reason\"}", n.Line)
		}
		r.None = n.Content[1].Value
	default:
		return fmt.Errorf("line %d: rollback must be auto, cell or {none: reason}", n.Line)
	}
	return nil
}

// StringList accepts a scalar or a sequence.
type StringList []string

func (s *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*s = StringList{n.Value}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: expected a list of strings", c.Line)
			}
			*s = append(*s, c.Value)
		}
	default:
		return fmt.Errorf("line %d: expected a string or a list of strings", n.Line)
	}
	return nil
}

// Step is one recipe of a scaffold. Version 0 means the latest version when the job is made. Phase check keeps the
// step to its check cells even when the scaffold is applied. Params are fixed values for this step.
type Step struct {
	Recipe  string         `yaml:"recipe" json:"recipe"`
	Version int            `yaml:"version" json:"version,omitempty"`
	Phase   string         `yaml:"phase" json:"phase,omitempty"`
	Params  map[string]any `yaml:"params" json:"params,omitempty"`
}

type Param struct {
	Type    string `yaml:"type" json:"type"`
	Default any    `yaml:"default" json:"default"`
	Secret  bool   `yaml:"secret" json:"secret"`
}

type Cell struct {
	ID      string     `yaml:"id" json:"id"`
	Type    string     `yaml:"type" json:"type"`
	Runtime string     `yaml:"runtime" json:"runtime"`
	OS      StringList `yaml:"os" json:"os"`
	Phase   string     `yaml:"phase" json:"phase"`
	Source  string     `yaml:"source" json:"source"`
	File    string     `yaml:"file" json:"file"`
}

// Finding is one lint result. Cell is empty for recipe-level findings; Line is 1-based within the
// cell source (or the YAML document for parse errors), 0 when not applicable.
type Finding struct {
	Cell string
	Line int
	Msg  string
}

func (f Finding) String() string {
	switch {
	case f.Cell != "" && f.Line > 0:
		return fmt.Sprintf("cell %s line %d: %s", f.Cell, f.Line, f.Msg)
	case f.Cell != "":
		return fmt.Sprintf("cell %s: %s", f.Cell, f.Msg)
	case f.Line > 0:
		return fmt.Sprintf("line %d: %s", f.Line, f.Msg)
	}
	return f.Msg
}

func JoinFindings(fs []Finding) string {
	parts := make([]string, len(fs))
	for i, f := range fs {
		parts[i] = f.String()
	}
	return strings.Join(parts, "; ")
}

// Compiled is an accepted recipe.
type Compiled struct {
	Recipe   *Recipe
	Checksum string // SHA-256 of the normalized content: identical content has the same checksum
	Cells    []CellSum
}

type CellSum struct{ ID, Sha256 string }

// Compile parses and lints. It returns findings (and a nil Compiled) when the recipe is rejected.
func Compile(data []byte) (*Compiled, []Finding) {
	r, fs := Parse(data)
	if len(fs) > 0 {
		return nil, fs
	}
	if fs := Lint(r); len(fs) > 0 {
		return nil, fs
	}
	c := &Compiled{Recipe: r, Checksum: Checksum(r)}
	for _, cell := range r.Spec.Cells {
		if cell.Type == "code" {
			c.Cells = append(c.Cells, CellSum{cell.ID, sign.CellSHA256(cell.Source)})
		}
	}
	return c, nil
}

// Checksum hashes the recipe with server-controlled fields (version, status) cleared, so
// whitespace, comments and key order in the YAML do not create new versions.
func Checksum(r *Recipe) string {
	n := *r
	n.Metadata.Version = 0
	n.Spec.Status = ""
	b, _ := json.Marshal(n)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Parse decodes strictly: one document, no anchors or aliases, unknown fields are findings.
func Parse(data []byte) (*Recipe, []Finding) {
	if len(data) > MaxRecipeBytes {
		return nil, []Finding{{Msg: fmt.Sprintf("recipe larger than %d bytes", MaxRecipeBytes)}}
	}
	// Pass 1: node tree. Aliases stay unexpanded here, so this is safe against alias bombs.
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, []Finding{{Msg: "empty document"}}
		}
		return nil, []Finding{{Msg: "invalid YAML: " + cleanErr(err)}}
	}
	var second yaml.Node
	if err := dec.Decode(&second); !errors.Is(err, io.EOF) {
		return nil, []Finding{{Msg: "only one YAML document is allowed"}}
	}
	var fs []Finding
	walk(&root, func(n *yaml.Node) {
		if n.Kind == yaml.AliasNode || n.Anchor != "" {
			fs = append(fs, Finding{Line: n.Line, Msg: "YAML anchors and aliases are not allowed"})
		}
	})
	if len(fs) > 0 {
		return nil, fs[:1]
	}
	// Pass 2: typed, strict.
	d2 := yaml.NewDecoder(bytes.NewReader(data))
	d2.KnownFields(true)
	var r Recipe
	if err := d2.Decode(&r); err != nil {
		var te *yaml.TypeError
		if errors.As(err, &te) {
			for _, m := range te.Errors {
				fs = append(fs, Finding{Msg: m})
			}
			return nil, fs
		}
		return nil, []Finding{{Msg: "invalid recipe: " + cleanErr(err)}}
	}
	return &r, nil
}

func cleanErr(err error) string { return strings.TrimPrefix(err.Error(), "yaml: ") }

func walk(n *yaml.Node, f func(*yaml.Node)) {
	f(n)
	for _, c := range n.Content {
		walk(c, f)
	}
}

var paramName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// ---- parameters

// CoerceParam converts a JSON or YAML value to the string form carried in the job payload
// (bool "True"/"False", list comma-separated, int decimal).
func CoerceParam(typ string, v any) (string, error) {
	var out string
	switch typ {
	case "string":
		s, ok := v.(string)
		if !ok {
			return "", errors.New("must be a string")
		}
		out = s
	case "int":
		switch x := v.(type) {
		case int:
			out = strconv.Itoa(x)
		case int64:
			out = strconv.FormatInt(x, 10)
		case float64:
			if x != float64(int64(x)) {
				return "", errors.New("must be an integer")
			}
			out = strconv.FormatInt(int64(x), 10)
		case json.Number:
			n, err := x.Int64()
			if err != nil {
				return "", errors.New("must be an integer")
			}
			out = strconv.FormatInt(n, 10)
		case string:
			n, err := strconv.ParseInt(x, 10, 64)
			if err != nil {
				return "", errors.New("must be an integer")
			}
			out = strconv.FormatInt(n, 10)
		default:
			return "", errors.New("must be an integer")
		}
	case "bool":
		switch x := v.(type) {
		case bool:
			out = map[bool]string{true: "True", false: "False"}[x]
		case string:
			switch strings.ToLower(x) {
			case "true":
				out = "True"
			case "false":
				out = "False"
			default:
				return "", errors.New("must be a boolean")
			}
		default:
			return "", errors.New("must be a boolean")
		}
	case "list":
		l, ok := v.([]any)
		if !ok {
			return "", errors.New("must be a list")
		}
		parts := make([]string, len(l))
		for i, e := range l {
			switch x := e.(type) {
			case string:
				parts[i] = x
			case bool, int, int64, float64, json.Number:
				parts[i] = fmt.Sprint(x)
			default:
				return "", errors.New("list items must be scalars")
			}
			if strings.Contains(parts[i], ",") {
				return "", errors.New("list items must not contain a comma")
			}
		}
		out = strings.Join(parts, ",")
	default:
		return "", fmt.Errorf("unknown type %q", typ)
	}
	if strings.ContainsRune(out, 0) {
		return "", errors.New("must not contain a NUL byte")
	}
	if len(out) > MaxParamBytes {
		return "", fmt.Errorf("must be at most %d bytes", MaxParamBytes)
	}
	return out, nil
}

// ResolveParams validates the given values against the recipe and applies defaults. It returns the
// payload parameters and the sorted names of secret parameters present. DRY_RUN is controlled by the
// job's dry_run flag and cannot be given.
func ResolveParams(r *Recipe, given map[string]any) (values map[string]string, secrets []string, err error) {
	values = map[string]string{}
	var errs []string
	names := make([]string, 0, len(r.Spec.Params))
	for n := range r.Spec.Params {
		names = append(names, n)
	}
	sort.Strings(names)
	takes := "this recipe takes no parameters"
	if len(names) > 0 {
		takes = "this recipe takes " + strings.Join(names, ", ")
	}
	for name := range given {
		if name == "DRY_RUN" {
			errs = append(errs, "DRY_RUN is set by dry_run, not as a parameter")
		} else if _, ok := r.Spec.Params[name]; !ok {
			// the list lets a caller (often pi) fix the name instead of guessing
			errs = append(errs, fmt.Sprintf("unknown parameter %q (%s)", truncate(name, 40), takes))
		}
	}
	for _, name := range names {
		p := r.Spec.Params[name]
		if name == "DRY_RUN" {
			continue
		}
		v, ok := given[name]
		if !ok {
			if p.Default == nil {
				errs = append(errs, fmt.Sprintf("parameter %s is required", name))
				continue
			}
			v = p.Default
		}
		s, err := CoerceParam(p.Type, v)
		if err != nil {
			errs = append(errs, fmt.Sprintf("parameter %s %v", name, err))
			continue
		}
		values[name] = s
		if p.Secret {
			secrets = append(secrets, name)
		}
	}
	if len(errs) > 0 {
		sort.Strings(errs)
		return nil, nil, errors.New(strings.Join(errs, "; "))
	}
	return values, secrets, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ---- host matching and cell selection

// HostOS maps the OS family fact to the cell os value: linux, windows, darwin or freebsd.
func HostOS(f proto.Facts) string {
	switch f.OSFamily {
	case "windows", "darwin", "freebsd":
		return f.OSFamily
	}
	return "linux"
}

// AppliesToHost checks applies_to.os.family against the host facts. "linux" matches every Linux family.
func AppliesToHost(r *Recipe, f proto.Facts) bool {
	if len(r.Spec.AppliesTo.OSFamily) == 0 {
		return true
	}
	for _, fam := range r.Spec.AppliesTo.OSFamily {
		if fam == f.OSFamily || fam == HostOS(f) {
			return true
		}
	}
	return false
}

var reqName = regexp.MustCompile(`^[A-Za-z0-9_.+-]+`)

// hasRuntime maps a cell runtime to the key agents report in facts.Runtimes.
func hasRuntime(f proto.Facts, runtime string) bool {
	switch runtime {
	case "python":
		_, ok := f.Runtimes["python3"]
		return ok
	case "powershell":
		_, a := f.Runtimes["powershell"]
		_, b := f.Runtimes["pwsh"]
		return a || b
	}
	_, ok := f.Runtimes[runtime]
	return ok
}

// MissingRuntimes lists runtimes the cells and applies_to.requires need that the host lacks.
// Version constraints in requires are not evaluated in v0.1 (only presence).
func MissingRuntimes(r *Recipe, cells []proto.Cell, f proto.Facts) []string {
	need := map[string]bool{}
	for _, c := range cells {
		need[c.Runtime] = true
	}
	var missing []string
	for rt := range need {
		if !hasRuntime(f, rt) {
			missing = append(missing, rt)
		}
	}
	for _, req := range r.Spec.AppliesTo.Requires {
		if n := reqName.FindString(req); n != "" && !hasRuntime(f, n) {
			missing = append(missing, n)
		}
	}
	sort.Strings(missing)
	return dedupe(missing)
}

func dedupe(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// Plan chooses the payload phase, dry-run flag and cells for a job.
//   - phase apply, not dry run: the apply cells.
//   - phase check or dry run: the recipe's check cells when it has any, otherwise the apply cells
//     with dry_run forced to true.
//
// Only cells whose os list contains hostOS are included. Verify and rollback cells are not
// dispatched in v0.1.
func Plan(r *Recipe, jobPhase string, dryRun bool, hostOS string) (phase string, outDryRun bool, cells []proto.Cell) {
	pick := func(ph string) (out []proto.Cell) {
		for _, c := range r.Spec.Cells {
			if c.Type != "code" || c.Phase != ph || !contains(c.OS, hostOS) {
				continue
			}
			out = append(out, proto.Cell{ID: c.ID, Runtime: c.Runtime, OS: append([]string(nil), c.OS...), Phase: c.Phase, Source: c.Source, Sha256: sign.CellSHA256(c.Source)})
		}
		return
	}
	if jobPhase == "check" || dryRun {
		if cs := pick("check"); len(cs) > 0 {
			return "check", true, cs
		}
		return "apply", true, pick("apply")
	}
	return "apply", false, pick("apply")
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}
