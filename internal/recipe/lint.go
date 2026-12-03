package recipe

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var (
	recipeName = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	cellID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

	risks    = []string{"read", "write", "restart", "reboot"}
	runtimes = []string{"bash", "powershell", "python", "typescript"}
	phases   = []string{"check", "apply", "verify", "rollback"}
	oses     = []string{"linux", "windows", "darwin", "freebsd"}
	types    = []string{"string", "int", "bool", "list"}
)

type rule struct {
	name string
	re   *regexp.Regexp
}

func rules(m map[string]string) []rule {
	var out []rule
	for name, re := range m {
		out = append(out, rule{name, regexp.MustCompile(re)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name }) // stable finding order
	return out
}

// Destructive-command denylist. A guardrail against accidents, not a sandbox.
var denylist = rules(map[string]string{
	"rm -rf /":                `\brm\s+(?:-\S+\s+)*(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\s+(?:-\S+\s+)*(?:/\*?|~/?|\$HOME/?|"\$HOME/?")(?:\s|$|[;&|])`,
	"mkfs":                    `\bmkfs(?:\.[a-z0-9]+)?\b`,
	"dd of=/dev/":             `\bdd\s+[^\n;|&]*\bof=/dev/`,
	"pipe download to shell":  `(?i)\b(?:curl|wget|fetch)\b[^\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b`,
	"pipe download to python": `(?i)\b(?:curl|wget|fetch)\b[^\n]*\|\s*(?:sudo\s+)?python[0-9.]*\b`,
	"pipe download to iex":    `(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b[^\n]*\|\s*(?:iex|invoke-expression)\b`,
	"iex of download":         `(?i)\b(?:iex|invoke-expression)\b[^\n]*\b(?:downloadstring|iwr|irm|invoke-webrequest|invoke-restmethod)\b`,
	"chmod -R 777 /":          `\bchmod\s+(?:-\S+\s+)*(?:-[a-zA-Z]*R[a-zA-Z]*|--recursive)\s+(?:0?777|a\+rwx|ugo\+rwx)\s+/(?:\s|$|[;&|])`,
	"fork bomb":               `:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`,
	"write to disk device":    `>\s*/dev/(?:sd[a-z]|nvme[0-9]|hd[a-z]|vd[a-z])`,
	"Format-Volume":           `(?i)\b(?:format-volume|clear-disk)\b`,
	"Remove-Item drive root":  `(?i)\bremove-item\b[^\n]*-recurse[^\n]*\s["']?[a-z]:\\+["']?(?:\s|$)`,
})

// Inline secrets.
var secretRules = rules(map[string]string{
	"private key":              `-----BEGIN [A-Z ]*PRIVATE KEY-----`,
	"inline password or token": `(?i)(?:password|passwd|secret|api[_-]?key|token)["']?\s*[=:]\s*["']?[A-Za-z0-9+/_\-.=]{8,}`,
	"AWS access key":           `\bAKIA[0-9A-Z]{16}\b`,
	"GitHub token":             `\bgh[pousr]_[A-Za-z0-9]{36,}\b`,
	"Slack token":              `\bxox[baprs]-[A-Za-z0-9-]{10,}`,
	"bearer token":             `(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}`,
})

func oneOf(v string, set []string) bool { return contains(set, v) }

// Lint checks a parsed recipe and returns every finding.
func Lint(r *Recipe) []Finding {
	var fs []Finding
	add := func(cell string, line int, f string, a ...any) {
		fs = append(fs, Finding{cell, line, fmt.Sprintf(f, a...)})
	}

	if r.APIVersion != APIVersion {
		add("", 0, "apiVersion must be %s", APIVersion)
	}
	if r.Kind == KindScaffold {
		lintScaffold(r, add)
		return fs
	}
	if r.Kind != Kind {
		add("", 0, "kind must be %s or %s", Kind, KindScaffold)
	}
	if !recipeName.MatchString(r.Metadata.Name) {
		add("", 0, "metadata.name must match %s", recipeName)
	}
	if len(r.Spec.Steps) > 0 {
		add("", 0, "steps belong to kind %s", KindScaffold)
	}
	if !oneOf(r.Spec.Risk, risks) {
		add("", 0, "spec.risk must be one of %s", strings.Join(risks, ", "))
	}
	for name, p := range r.Spec.Params {
		if !paramName.MatchString(name) {
			add("", 0, "parameter name %q must match %s", truncate(name, 40), paramName)
			continue
		}
		if !oneOf(p.Type, types) {
			add("", 0, "parameter %s needs a type (%s)", name, strings.Join(types, ", "))
			continue
		}
		if p.Default != nil {
			if _, err := CoerceParam(p.Type, p.Default); err != nil {
				add("", 0, "parameter %s default %v", name, err)
			}
		}
	}

	cells := r.Spec.Cells
	if len(cells) > MaxCells {
		add("", 0, "more than %d cells", MaxCells)
		return fs
	}
	if len(cells) == 0 {
		add("", 0, "recipe has no cells")
		return fs
	}
	if cells[0].Type != "markdown" {
		add("", 0, "first cell must be the markdown prompt")
	}
	seen := map[string]bool{}
	hasApply, hasRollback := false, false
	for _, c := range cells {
		if !cellID.MatchString(c.ID) {
			add(c.ID, 0, "cell id must match %s", cellID)
			continue
		}
		if seen[c.ID] {
			add(c.ID, 0, "duplicate cell id")
		}
		seen[c.ID] = true
		if len(c.Source) > MaxCellBytes {
			add(c.ID, 0, "source larger than %d bytes", MaxCellBytes)
			continue
		}
		switch c.Type {
		case "markdown":
			if c.Runtime != "" || c.Phase != "" || c.File != "" {
				add(c.ID, 0, "markdown cell must not have runtime, phase or file")
			}
		case "code":
			if !oneOf(c.Runtime, runtimes) {
				add(c.ID, 0, "unknown runtime %q (want %s)", truncate(c.Runtime, 20), strings.Join(runtimes, ", "))
			}
			if !oneOf(c.Phase, phases) {
				add(c.ID, 0, "unknown phase %q (want %s)", truncate(c.Phase, 20), strings.Join(phases, ", "))
			}
			if len(c.OS) == 0 {
				add(c.ID, 0, "code cell needs os")
			}
			for _, o := range c.OS {
				if !oneOf(o, oses) {
					add(c.ID, 0, "unknown os %q (want %s)", truncate(o, 20), strings.Join(oses, ", "))
				}
			}
			if c.File != "" {
				add(c.ID, 0, "file cells are not supported in v0.1, use inline source")
			} else if strings.TrimSpace(c.Source) == "" {
				add(c.ID, 0, "code cell needs source")
			}
			hasApply = hasApply || c.Phase == "apply"
			hasRollback = hasRollback || c.Phase == "rollback"
			scan(c, denylist, "destructive command: ", add)
		default:
			add(c.ID, 0, "cell type must be markdown or code")
		}
		scan(c, secretRules, "inline secret: ", add)
	}
	if !hasApply {
		add("", 0, "recipe needs an apply cell")
	}
	if r.Spec.Risk != "read" && oneOf(r.Spec.Risk, risks) && r.Spec.Rollback == nil && !hasRollback {
		add("", 0, "risk %s needs rollback (auto, cell or {none: \"reason\"}) or a rollback cell", r.Spec.Risk)
	}
	if rb := r.Spec.Rollback; rb != nil && rb.Mode == "cell" && !hasRollback {
		add("", 0, "rollback: cell needs a cell with phase rollback")
	}
	for _, f := range dryRunFindings(r) {
		add(f.Cell, f.Line, "%s", f.Msg)
	}
	return fs
}

// lintScaffold checks a scaffold: steps in order, each naming a recipe; markdown cells only. The steps' recipes are
// checked when jobs are made (they may not exist yet, and their versions change).
func lintScaffold(r *Recipe, add func(string, int, string, ...any)) {
	if !recipeName.MatchString(r.Metadata.Name) {
		add("", 0, "metadata.name must match %s", recipeName)
	}
	sp := r.Spec
	if sp.Risk != "" || len(sp.Params) > 0 || sp.Commit != nil || sp.Rollback != nil || len(sp.AppliesTo.OSFamily)+len(sp.AppliesTo.Requires) > 0 {
		add("", 0, "a scaffold takes only steps and markdown cells: risk, params, rollback and applies_to come from its recipes")
	}
	for _, c := range sp.Cells {
		if c.Type != "markdown" || c.Runtime != "" || c.Phase != "" || c.File != "" {
			add(c.ID, 0, "a scaffold has markdown cells only")
		}
		scan(c, secretRules, "inline secret: ", add)
	}
	if len(sp.Steps) == 0 || len(sp.Steps) > MaxSteps {
		add("", 0, "a scaffold needs 1 to %d steps", MaxSteps)
	}
	for i, st := range sp.Steps {
		n := fmt.Sprintf("step %d", i+1)
		if !recipeName.MatchString(st.Recipe) {
			add("", 0, "%s: recipe must name a recipe (%s)", n, recipeName)
		}
		if st.Version < 0 {
			add("", 0, "%s: version must not be negative", n)
		}
		if st.Phase != "" && st.Phase != "check" && st.Phase != "apply" {
			add("", 0, "%s: phase must be check or apply", n)
		}
		for k, v := range st.Params {
			if !paramName.MatchString(k) {
				add("", 0, "%s: parameter name %q must match %s", n, truncate(k, 40), paramName)
				continue
			}
			scan(Cell{ID: n, Source: fmt.Sprintf("%s=%v", k, v)}, secretRules, "inline secret: ", add)
		}
	}
}

func scan(c Cell, rs []rule, prefix string, add func(string, int, string, ...any)) {
	for i, line := range strings.Split(c.Source, "\n") {
		for _, r := range rs {
			if r.re.MatchString(line) {
				add(c.ID, i+1, "%s%s", prefix, r.name)
			}
		}
	}
}
