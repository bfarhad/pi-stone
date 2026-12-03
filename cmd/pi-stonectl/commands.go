package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

var commands = map[string]func(*cli, []string) error{
	"host list":           hostList,
	"host get":            hostGet,
	"host revoke":         hostRevoke,
	"host update":         hostUpdate,
	"host delete":         hostDelete,
	"host approve":        hostApprove,
	"enroll-token create": enrollTokenCreate,
	"enroll-token list":   enrollTokenList,
	"enroll-token delete": enrollTokenDelete,
	"enroll-info":         enrollInfo,
	"install-link create": installLinkCreate,
	"recipe apply":        recipeApply,
	"recipe list":         recipeList,
	"recipe get":          recipeGet,
	"recipe export":       recipeExport,
	"recipe promote":      recipePromote,
	"job create":          jobCreate,
	"job get":             jobGet,
	"job list":            jobList,
	"job cancel":          jobCancel,
	"schedule list":       scheduleList,
	"schedule pause":      schedulePause,
	"schedule resume":     scheduleResume,
	"schedule delete":     scheduleDelete,
	"ai run":              aiRun,
	"ai list":             aiList,
	"ai get":              aiGet,
	"ai events":           aiEvents,
	"ai cancel":           aiCancel,
	"ai approve":          aiApprove,
	"llm show":            llmShow,
	"llm set":             llmSet,
	"llm test":            llmTest,
	"llm remove":          llmRemove,
	"ai reject":           aiReject,
	"ai draft save":       aiDraftSave,
	"ai draft discard":    aiDraftDiscard,
	"audit verify":        auditVerify,
	"token create":        tokenCreate,
	"token list":          tokenList,
	"token revoke":        tokenRevoke,
	"token rename":        tokenRename,
	"user list":           userList,
	"user create":         userCreate,
	"user rename":         userRename,
	"user password":       userPassword,
	"user delete":         userDelete,
}

func esc(s string) string { return url.PathEscape(s) }

func jsonBody(v any) []byte {
	b, _ := json.Marshal(v) // plain structs and maps of strings cannot fail
	return b
}

// show sends the request and prints the response.
func (c *cli) show(method, path string, q url.Values, body []byte, ctype string, cols ...string) error {
	data, err := c.call(method, path, q, body, ctype)
	if err != nil {
		return err
	}
	return c.print(data, cols...)
}

// paging adds the shared list flags and returns a function that builds the query.
func paging(fs *flag.FlagSet) func(q url.Values) {
	var limit int
	var cursor string
	fs.IntVar(&limit, "limit", 0, "page size")
	fs.StringVar(&cursor, "cursor", "", "page cursor")
	return func(q url.Values) {
		if limit > 0 {
			q.Set("limit", strconv.Itoa(limit))
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
	}
}

var hostCols = []string{"id", "name", "status", "labels", "last_seen"}

func hostList(c *cli, args []string) error {
	fs := c.flags("host list")
	page := paging(fs)
	label := fs.String("label", "", "filter by label K=V")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	q := url.Values{}
	page(q)
	if *label != "" {
		q.Set("label", *label)
	}
	return c.show("GET", "/v1/hosts", q, nil, "", hostCols...)
}

func hostGet(c *cli, args []string) error {
	pos, err := parse(c.flags("host get"), args, 1)
	if err != nil {
		return err
	}
	return c.show("GET", "/v1/hosts/"+esc(pos[0]), nil, nil, "")
}

func hostRevoke(c *cli, args []string) error {
	pos, err := parse(c.flags("host revoke"), args, 1)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/hosts/"+esc(pos[0])+"/revoke", nil, nil, "")
}

// hostUpdate sends only the fields that were given. --label replaces all labels; --no-labels clears them.
func hostUpdate(c *cli, args []string) error {
	fs := c.flags("host update")
	name := fs.String("name", "", "new name")
	notes := fs.String("notes", "", "notes (empty text clears them)")
	noLabels := fs.Bool("no-labels", false, "remove all labels")
	var labels multi
	fs.Var(&labels, "label", "label K=V; the given labels replace the old ones (repeatable)")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	lm, err := kv(labels)
	if err != nil {
		return err
	}
	body := map[string]any{}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "name":
			body["name"] = *name
		case "notes":
			body["notes"] = *notes
		}
	})
	if *noLabels && lm != nil {
		return usageErr("--label and --no-labels exclude each other")
	}
	if lm != nil {
		body["labels"] = lm
	} else if *noLabels {
		body["labels"] = map[string]string{}
	}
	if len(body) == 0 {
		return usageErr("host update: give at least one of --name, --label, --no-labels, --notes")
	}
	return c.show("PATCH", "/v1/hosts/"+esc(pos[0]), nil, jsonBody(body), "application/json")
}

func hostApprove(c *cli, args []string) error {
	pos, err := parse(c.flags("host approve"), args, 1)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/hosts/"+esc(pos[0])+"/approve", nil, nil, "")
}

// hostDelete removes a revoked host; the server answers 409 for an active one.
func hostDelete(c *cli, args []string) error {
	pos, err := parse(c.flags("host delete"), args, 1)
	if err != nil {
		return err
	}
	return c.show("DELETE", "/v1/hosts/"+esc(pos[0]), nil, nil, "")
}

func enrollTokenList(c *cli, args []string) error {
	if _, err := parse(c.flags("enroll-token list"), args, 0); err != nil {
		return err
	}
	return c.show("GET", "/v1/enroll-tokens", nil, nil, "", "id", "status", "uses_left", "expires", "labels")
}

func enrollTokenDelete(c *cli, args []string) error {
	pos, err := parse(c.flags("enroll-token delete"), args, 1)
	if err != nil {
		return err
	}
	return c.show("DELETE", "/v1/enroll-tokens/"+esc(pos[0]), nil, nil, "")
}

func enrollTokenCreate(c *cli, args []string) error {
	fs := c.flags("enroll-token create")
	ttl := fs.Duration("ttl", 0, "token lifetime, for example 1h (server default 1h, max 24h)")
	uses := fs.Int("uses", 0, "how many agents may enroll (server default 1)")
	var labels multi
	fs.Var(&labels, "label", "label K=V given to hosts that enroll with this token (repeatable)")
	approval := fs.String("approval", "", "manual: hosts wait for host approve before they get jobs (default auto)")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	lm, err := kv(labels)
	if err != nil {
		return err
	}
	body := jsonBody(struct {
		TTL      int               `json:"ttl_seconds,omitempty"`
		Uses     int               `json:"uses,omitempty"`
		Labels   map[string]string `json:"labels,omitempty"`
		Approval string            `json:"approval,omitempty"`
	}{seconds(*ttl), *uses, lm, *approval})
	fmt.Fprintln(c.errw, "note: the token value is shown once")
	return c.show("POST", "/v1/enroll-tokens", nil, body, "application/json")
}

// installLinkCreate makes a one-time install command for one host (see POST /v1/install-links).
func installLinkCreate(c *cli, args []string) error {
	fs := c.flags("install-link create")
	ttl := fs.Duration("ttl", 0, "link lifetime, for example 1h (server default 1h, max 24h)")
	var labels multi
	fs.Var(&labels, "label", "label K=V given to the host that installs with this link (repeatable)")
	approval := fs.String("approval", "", "manual: the host waits for host approve before it gets jobs (default auto)")
	withPi := fs.Bool("with-pi", false, "the command also installs node and pi from the server and turns AI runs on")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	lm, err := kv(labels)
	if err != nil {
		return err
	}
	body := jsonBody(struct {
		TTL      int               `json:"ttl_seconds,omitempty"`
		Labels   map[string]string `json:"labels,omitempty"`
		Approval string            `json:"approval,omitempty"`
		WithPi   bool              `json:"with_pi,omitempty"`
	}{seconds(*ttl), lm, *approval, *withPi})
	fmt.Fprintln(c.errw, "note: the link works once and is shown once; run the command on the host as root")
	return c.show("POST", "/v1/install-links", nil, body, "application/json")
}

func enrollInfo(c *cli, args []string) error {
	if _, err := parse(c.flags("enroll-info"), args, 0); err != nil {
		return err
	}
	return c.show("GET", "/v1/enroll-info", nil, nil, "")
}

func recipeApply(c *cli, args []string) error {
	fs := c.flags("recipe apply")
	file := fs.String("f", "", "recipe YAML file, or - for stdin")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	if *file == "" {
		return usageErr("recipe apply: -f FILE is required")
	}
	var src io.Reader = c.in
	if *file != "-" {
		f, err := os.Open(*file)
		if err != nil {
			return err
		}
		defer f.Close()
		src = f
	}
	body, err := io.ReadAll(io.LimitReader(src, 4<<20+1))
	if err != nil {
		return err
	}
	if len(body) > 4<<20 {
		return fmt.Errorf("recipe is larger than 4 MiB")
	}
	return c.show("PUT", "/v1/recipes", nil, body, "application/yaml")
}

func recipeList(c *cli, args []string) error {
	if _, err := parse(c.flags("recipe list"), args, 0); err != nil {
		return err
	}
	return c.show("GET", "/v1/recipes", nil, nil, "", "name", "latest_version", "status")
}

func recipeGet(c *cli, args []string) error {
	fs := c.flags("recipe get")
	ver := fs.Int("version", 0, "version (default latest)")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	q := url.Values{}
	if *ver > 0 {
		q.Set("version", strconv.Itoa(*ver))
	}
	return c.show("GET", "/v1/recipes/"+esc(pos[0]), q, nil, "")
}

// recipeExport writes a version's YAML as it is stored, so recipe apply -f takes it back (on this or another server).
// --all writes the latest version of every recipe and scaffold, documents split by --- lines (the dashboard's
// Download all); the dashboard's Import takes that file back.
func recipeExport(c *cli, args []string) error {
	fs := c.flags("recipe export")
	ver := fs.Int("version", 0, "version (default latest)")
	file := fs.String("f", "", "write to FILE instead of stdout")
	all := fs.Bool("all", false, "every recipe and scaffold, latest version, in one file")
	want := 1
	if slices.ContainsFunc(args, func(a string) bool {
		return a == "--all" || a == "-all" || strings.HasPrefix(a, "--all=") || strings.HasPrefix(a, "-all=")
	}) {
		want = 0
	}
	pos, err := parse(fs, args, want)
	if err != nil {
		return err
	}
	if *all && *ver > 0 {
		return usageErr("recipe export: --version needs one recipe, not --all")
	}
	if !*all && len(pos) == 0 {
		return usageErr("recipe export: name a recipe, or use --all")
	}
	getYAML := func(name string, q url.Values) (string, error) {
		data, err := c.call("GET", "/v1/recipes/"+esc(name), q, nil, "")
		if err != nil {
			return "", err
		}
		var r struct {
			YAML string `json:"yaml"`
		}
		if err := json.Unmarshal(data, &r); err != nil || r.YAML == "" {
			return "", fmt.Errorf("the server sent no YAML for recipe %s", name)
		}
		return r.YAML, nil
	}
	var text string
	if *all {
		var docs []string
		for cursor := ""; ; {
			q := url.Values{"limit": {"200"}}
			if cursor != "" {
				q.Set("cursor", cursor)
			}
			data, err := c.call("GET", "/v1/recipes", q, nil, "")
			if err != nil {
				return err
			}
			var l struct {
				Items []struct {
					Name string `json:"name"`
				} `json:"items"`
				Next string `json:"next_cursor"`
			}
			if err := json.Unmarshal(data, &l); err != nil {
				return fmt.Errorf("recipe list: %w", err)
			}
			for _, it := range l.Items {
				y, err := getYAML(it.Name, nil)
				if err != nil {
					return err
				}
				docs = append(docs, strings.TrimRight(y, "\n")+"\n")
			}
			if cursor = l.Next; cursor == "" {
				break
			}
		}
		text = strings.Join(docs, "---\n")
	} else {
		q := url.Values{}
		if *ver > 0 {
			q.Set("version", strconv.Itoa(*ver))
		}
		if text, err = getYAML(pos[0], q); err != nil {
			return err
		}
	}
	if *file == "" {
		_, err = io.WriteString(c.out, text)
		return err
	}
	return os.WriteFile(*file, []byte(text), 0o644)
}

func recipePromote(c *cli, args []string) error {
	fs := c.flags("recipe promote")
	ver := fs.Int("version", 0, "version to promote")
	to := fs.String("to", "", "candidate, verified, approved or deprecated")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	if *ver <= 0 || *to == "" {
		return usageErr("recipe promote: --version N and --to STATE are required")
	}
	return c.show("POST", "/v1/recipes/"+esc(pos[0])+"/versions/"+strconv.Itoa(*ver)+"/promote",
		nil, jsonBody(map[string]string{"to": *to}), "application/json")
}

func jobCreate(c *cli, args []string) error {
	fs := c.flags("job create")
	recipe := fs.String("recipe", "", "recipe name")
	ver := fs.Int("version", 0, "recipe version (default latest)")
	phase := fs.String("phase", "check", "check or apply")
	dry := fs.Bool("dry-run", false, "ask the agent for a dry run")
	ttl := fs.Duration("ttl", 0, "job lifetime, for example 15m (server default 15m, max 1h)")
	plan := fs.Bool("plan", false, "show which hosts would run and why others would not; creates nothing")
	yes := fs.Bool("yes", false, "confirm the no-sandbox warning for a real run without asking (for scripts)")
	at := fs.String("at", "", "schedule instead of running now: a time like 2026-12-01T03:00:00Z, or a wait like 2h")
	every := fs.Duration("every", 0, "with --at: repeat every this long, for example 24h (at least 5m)")
	name := fs.String("name", "", "with --at: a name for the schedule")
	var hosts, params multi
	fs.Var(&hosts, "host", "host id (repeatable)")
	fs.Var(&params, "param", "parameter K=V (repeatable)")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	if *recipe == "" || len(hosts) == 0 {
		return usageErr("job create: --recipe and at least one --host are required")
	}
	pm, err := kv(params)
	if err != nil {
		return err
	}
	when, err := scheduleTime(*at, time.Now())
	if err != nil {
		return err
	}
	if when == "" && (*every != 0 || *name != "") {
		return usageErr("job create: --every and --name need --at")
	}
	send := func(ack bool) error {
		via := ""
		if ack {
			via = "cli"
		}
		body := jsonBody(struct {
			Recipe  string            `json:"recipe"`
			Version int               `json:"version,omitempty"`
			Hosts   []string          `json:"hosts"`
			Phase   string            `json:"phase"`
			Params  map[string]string `json:"params,omitempty"`
			DryRun  bool              `json:"dry_run"`
			TTL     int               `json:"ttl_seconds,omitempty"`
			AckRisk bool              `json:"ack_risk,omitempty"`
			AckVia  string            `json:"ack_via,omitempty"`
			Name    string            `json:"name,omitempty"`
			At      string            `json:"at,omitempty"`
			Every   int               `json:"every_minutes,omitempty"`
		}{*recipe, *ver, hosts, *phase, pm, *dry, seconds(*ttl), ack, via, *name, when, int(*every / time.Minute)})
		if when != "" {
			return c.show("POST", "/v1/schedules", nil, body, "application/json", "id", "name", "recipe", "next", "every_minutes", "enabled")
		}
		return c.show("POST", "/v1/jobs", nil, body, "application/json", "id", "host_id", "state")
	}
	if *plan {
		body := jsonBody(struct {
			Recipe  string            `json:"recipe"`
			Version int               `json:"version,omitempty"`
			Hosts   []string          `json:"hosts"`
			Phase   string            `json:"phase"`
			Params  map[string]string `json:"params,omitempty"`
			DryRun  bool              `json:"dry_run"`
		}{*recipe, *ver, hosts, *phase, pm, *dry})
		return c.show("POST", "/v1/jobs/plan", nil, body, "application/json")
	}
	err = send(*yes)
	if err == nil || !strings.Contains(err.Error(), "ack_required") {
		return err
	}
	// The server wants the no-sandbox warning confirmed. Ask on a terminal, refuse in a script.
	if !c.interactive() {
		return fmt.Errorf("%w\nre-run with --yes to confirm", err)
	}
	fmt.Fprintf(c.errw, "WARNING: this script runs directly on %d host(s). There is no sandbox in the free edition.\nIt may change or damage the system. Test it on a non-production host first.\nType yes to run it: ", len(hosts))
	line, _ := bufio.NewReader(c.in).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		return errors.New("cancelled, nothing was queued")
	}
	return send(true)
}

// interactive reports whether stdin is a terminal.
func (c *cli) interactive() bool {
	f, ok := c.in.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func jobGet(c *cli, args []string) error {
	pos, err := parse(c.flags("job get"), args, 1)
	if err != nil {
		return err
	}
	return c.show("GET", "/v1/jobs/"+esc(pos[0]), nil, nil, "")
}

func jobList(c *cli, args []string) error {
	fs := c.flags("job list")
	page := paging(fs)
	host := fs.String("host", "", "filter by host id")
	state := fs.String("state", "", "filter by state")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	q := url.Values{}
	page(q)
	if *host != "" {
		q.Set("host", *host)
	}
	if *state != "" {
		q.Set("state", *state)
	}
	return c.show("GET", "/v1/jobs", q, nil, "", "id", "host_id", "recipe.name", "recipe.version", "phase", "state", "created")
}

func jobCancel(c *cli, args []string) error {
	pos, err := parse(c.flags("job cancel"), args, 1)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/jobs/"+esc(pos[0])+"/cancel", nil, nil, "")
}

// auditVerify prints the result and exits non-zero when the chain does not verify.
func auditVerify(c *cli, args []string) error {
	if _, err := parse(c.flags("audit verify"), args, 0); err != nil {
		return err
	}
	data, err := c.call("GET", "/v1/audit/verify", nil, nil, "")
	if err != nil {
		return err
	}
	if err := c.print(data); err != nil {
		return err
	}
	var r struct {
		OK          bool `json:"ok"`
		FirstBadSeq int  `json:"first_bad_seq"`
	}
	if err := json.Unmarshal(data, &r); err != nil {
		return fmt.Errorf("response is not JSON: %w", err)
	}
	if !r.OK {
		return fmt.Errorf("audit chain does not verify (first bad seq %d)", r.FirstBadSeq)
	}
	return nil
}

func tokenCreate(c *cli, args []string) error {
	fs := c.flags("token create")
	name := fs.String("name", "", "token name")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	if *name == "" {
		return usageErr("token create: --name is required")
	}
	fmt.Fprintln(c.errw, "note: the token value is shown once")
	return c.show("POST", "/v1/tokens", nil, jsonBody(map[string]string{"name": *name}), "application/json")
}

func tokenList(c *cli, args []string) error {
	if _, err := parse(c.flags("token list"), args, 0); err != nil {
		return err
	}
	return c.show("GET", "/v1/tokens", nil, nil, "", "id", "name", "created")
}

func tokenRevoke(c *cli, args []string) error {
	pos, err := parse(c.flags("token revoke"), args, 1)
	if err != nil {
		return err
	}
	return c.show("DELETE", "/v1/tokens/"+esc(pos[0]), nil, nil, "")
}

func tokenRename(c *cli, args []string) error {
	pos, err := parse(c.flags("token rename"), args, 2)
	if err != nil {
		return err
	}
	return c.show("PATCH", "/v1/tokens/"+esc(pos[0]), nil, jsonBody(map[string]string{"name": pos[1]}), "application/json")
}

// readPassword reads a password from a file, or from stdin for "-". It never takes one on the command line.
func (c *cli) readPassword(path string) (string, error) {
	if path == "" {
		return "", usageErr("--password-file is required (use - for stdin); passwords are not taken on the command line")
	}
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(io.LimitReader(c.in, 4096))
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func userList(c *cli, args []string) error {
	if _, err := parse(c.flags("user list"), args, 0); err != nil {
		return err
	}
	return c.show("GET", "/v1/users", nil, nil, "", "id", "name", "created")
}

func userCreate(c *cli, args []string) error {
	fs := c.flags("user create")
	pwf := fs.String("password-file", "", "file holding the password, or - for stdin")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	pw, err := c.readPassword(*pwf)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/users", nil, jsonBody(map[string]string{"name": pos[0], "password": pw}), "application/json", "id", "name", "created")
}

func userRename(c *cli, args []string) error {
	pos, err := parse(c.flags("user rename"), args, 2)
	if err != nil {
		return err
	}
	return c.show("PATCH", "/v1/users/"+esc(pos[0]), nil, jsonBody(map[string]string{"name": pos[1]}), "application/json")
}

// userPassword resets another user's password; a user changes their own in the dashboard under Account.
func userPassword(c *cli, args []string) error {
	fs := c.flags("user password")
	pwf := fs.String("password-file", "", "file holding the new password, or - for stdin")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	pw, err := c.readPassword(*pwf)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/users/"+esc(pos[0])+"/password", nil, jsonBody(map[string]string{"password": pw}), "application/json")
}

func userDelete(c *cli, args []string) error {
	pos, err := parse(c.flags("user delete"), args, 1)
	if err != nil {
		return err
	}
	return c.show("DELETE", "/v1/users/"+esc(pos[0]), nil, nil, "")
}

// aiRun orders one pi run on one host. The prompt comes from --prompt or --prompt-file (- is stdin).
func aiRun(c *cli, args []string) error {
	fs := c.flags("ai run")
	host := fs.String("host", "", "host id")
	model := fs.String("model", "", "model (default: the first the gateway offers)")
	prompt := fs.String("prompt", "", "what the agent should do")
	pfile := fs.String("prompt-file", "", "file holding the prompt (- is stdin)")
	draft := fs.Bool("recipe", false, "let the model hand over a recipe for what it did (recipe_draft)")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	if *host == "" || (*prompt == "") == (*pfile == "") {
		return usageErr("ai run: --host and exactly one of --prompt or --prompt-file are required")
	}
	text := *prompt
	if *pfile != "" {
		var r io.Reader = c.in
		if *pfile != "-" {
			f, err := os.Open(*pfile)
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		}
		b, err := io.ReadAll(io.LimitReader(r, 64<<10))
		if err != nil {
			return err
		}
		text = string(b)
	}
	req := map[string]any{"host_id": *host, "prompt": text, "model": *model}
	if *draft {
		req["recipe_draft"] = true
	}
	body := jsonBody(req)
	return c.show("POST", "/v1/ai-runs", nil, body, "application/json", "id", "host_id", "model", "state")
}

func aiList(c *cli, args []string) error {
	fs := c.flags("ai list")
	host := fs.String("host", "", "filter by host id")
	state := fs.String("state", "", "filter by state")
	limit := fs.Int("limit", 0, "most runs to show (default 50)")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	q := url.Values{}
	if *host != "" {
		q.Set("host", *host)
	}
	if *state != "" {
		q.Set("state", *state)
	}
	if *limit > 0 {
		q.Set("limit", strconv.Itoa(*limit))
	}
	return c.show("GET", "/v1/ai-runs", q, nil, "", "id", "host_id", "model", "state", "events", "created")
}

func aiGet(c *cli, args []string) error {
	pos, err := parse(c.flags("ai get"), args, 1)
	if err != nil {
		return err
	}
	return c.show("GET", "/v1/ai-runs/"+esc(pos[0]), nil, nil, "")
}

// aiEvents prints the transcript records after --after.
func aiEvents(c *cli, args []string) error {
	fs := c.flags("ai events")
	after := fs.Int("after", 0, "show records after this number")
	pos, err := parse(fs, args, 1)
	if err != nil {
		return err
	}
	q := url.Values{"after": {strconv.Itoa(*after)}}
	return c.show("GET", "/v1/ai-runs/"+esc(pos[0])+"/events", q, nil, "", "seq", "time", "record")
}

func aiCancel(c *cli, args []string) error {
	pos, err := parse(c.flags("ai cancel"), args, 1)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/ai-runs/"+esc(pos[0])+"/cancel", nil, nil, "")
}

// aiApprove approves a proposal of an AI run. A recipe that changes the host needs the no-sandbox
// acknowledgement: asked on a terminal, given with --yes in scripts.
func aiApprove(c *cli, args []string) error {
	fs := c.flags("ai approve")
	yes := fs.Bool("yes", false, "confirm the no-sandbox warning without asking (for scripts)")
	pos, err := parse(fs, args, 2)
	if err != nil {
		return err
	}
	send := func(ack bool) error {
		via := ""
		if ack {
			via = "cli"
		}
		body := jsonBody(struct {
			AckRisk bool   `json:"ack_risk,omitempty"`
			AckVia  string `json:"ack_via,omitempty"`
		}{ack, via})
		return c.show("POST", "/v1/ai-runs/"+esc(pos[0])+"/proposals/"+esc(pos[1])+"/approve", nil, body, "application/json")
	}
	err = send(*yes)
	if err == nil || !strings.Contains(err.Error(), "ack_required") {
		return err
	}
	if !c.interactive() {
		return fmt.Errorf("%w\nre-run with --yes to confirm", err)
	}
	fmt.Fprint(c.errw, "WARNING: the AI asked for this script to run directly on the host. There is no sandbox in the free edition.\nIt may change or damage the system. Type yes to approve it: ")
	line, _ := bufio.NewReader(c.in).ReadString('\n')
	if strings.TrimSpace(line) != "yes" {
		return errors.New("cancelled, the proposal is still pending")
	}
	return send(true)
}

func aiReject(c *cli, args []string) error {
	pos, err := parse(c.flags("ai reject"), args, 2)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/ai-runs/"+esc(pos[0])+"/proposals/"+esc(pos[1])+"/reject", nil, nil, "")
}

// ai draft: a recipe the model wrote during a run. save stores it as a recipe version in status draft (it still needs
// promoting by a person); discard throws it away.
func aiDraftSave(c *cli, args []string) error {
	pos, err := parse(c.flags("ai draft save"), args, 2)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/ai-runs/"+esc(pos[0])+"/drafts/"+esc(pos[1])+"/save", nil, nil, "", "recipe", "version", "status")
}

func aiDraftDiscard(c *cli, args []string) error {
	pos, err := parse(c.flags("ai draft discard"), args, 2)
	if err != nil {
		return err
	}
	return c.show("POST", "/v1/ai-runs/"+esc(pos[0])+"/drafts/"+esc(pos[1])+"/discard", nil, nil, "", "id", "name", "state")
}

// llm: the provider the AI runs use (OpenRouter or any OpenAI-compatible endpoint). The key is never a flag, so it does
// not show in the process list: --key-file F reads it from a file, --key-file - from stdin. It is never printed back.
func llmShow(c *cli, args []string) error {
	if _, err := parse(c.flags("llm show"), args, 0); err != nil {
		return err
	}
	return c.show("GET", "/v1/llm/provider", nil, nil, "", "configured", "source", "preset", "base_url", "models", "key_last4")
}

func llmSet(c *cli, args []string) error {
	fs := c.flags("llm set")
	preset := fs.String("preset", "openrouter", "openrouter, custom or ollama (no key; a stored key is dropped)")
	base := fs.String("base-url", "", "base URL (needed for custom; https, or http for localhost; ollama: default http://localhost:11434, http also to a private IP)")
	keyFile := fs.String("key-file", "", "file holding the API key (- is stdin); omit to keep the stored key (ollama needs none)")
	models := fs.String("models", "", "allowed models, comma separated")
	maxOut := fs.Int("max-output-tokens", 0, "cap of output tokens per request (default 4096)")
	daily := fs.Int64("daily-tokens", 0, "tokens per host per day (default 200000)")
	if _, err := parse(fs, args, 0); err != nil {
		return err
	}
	if *models == "" {
		return usageErr("llm set: --models is required")
	}
	body := map[string]any{"preset": *preset, "base_url": *base, "models": splitList(*models), "max_output_tokens": *maxOut, "daily_tokens_per_host": *daily}
	if *keyFile != "" {
		var r io.Reader = c.in
		if *keyFile != "-" {
			f, err := os.Open(*keyFile)
			if err != nil {
				return err
			}
			defer f.Close()
			r = f
		}
		b, err := io.ReadAll(io.LimitReader(r, 4<<10))
		if err != nil {
			return err
		}
		body["api_key"] = strings.TrimSpace(string(b))
	}
	return c.show("PUT", "/v1/llm/provider", nil, jsonBody(body), "application/json", "configured", "source", "preset", "base_url", "models", "key_last4")
}

func llmTest(c *cli, args []string) error {
	if _, err := parse(c.flags("llm test"), args, 0); err != nil {
		return err
	}
	return c.show("POST", "/v1/llm/provider/test", nil, nil, "", "ok", "status", "message")
}

func llmRemove(c *cli, args []string) error {
	if _, err := parse(c.flags("llm remove"), args, 0); err != nil {
		return err
	}
	return c.show("DELETE", "/v1/llm/provider", nil, nil, "", "configured", "source")
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// scheduleTime turns --at into an RFC 3339 time: a time as given, or a wait like 2h counted from now.
func scheduleTime(v string, now time.Time) (string, error) {
	if v == "" {
		return "", nil
	}
	if d, err := time.ParseDuration(v); err == nil {
		return now.Add(d).UTC().Format(time.RFC3339), nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return "", usageErr("--at must be a time like 2026-12-01T03:00:00Z or a wait like 2h")
	}
	return t.UTC().Format(time.RFC3339), nil
}

func scheduleList(c *cli, args []string) error {
	if _, err := parse(c.flags("schedule list"), args, 0); err != nil {
		return err
	}
	return c.show("GET", "/v1/schedules", nil, nil, "", "id", "name", "recipe", "phase", "next", "every_minutes", "enabled", "runs", "last_error")
}

func schedulePause(c *cli, args []string) error {
	return scheduleEnable(c, args, "schedule pause", false)
}
func scheduleResume(c *cli, args []string) error {
	return scheduleEnable(c, args, "schedule resume", true)
}

func scheduleEnable(c *cli, args []string, name string, on bool) error {
	pos, err := parse(c.flags(name), args, 1)
	if err != nil {
		return err
	}
	return c.show("PATCH", "/v1/schedules/"+esc(pos[0]), nil, jsonBody(map[string]bool{"enabled": on}), "application/json", "id", "name", "next", "enabled")
}

func scheduleDelete(c *cli, args []string) error {
	pos, err := parse(c.flags("schedule delete"), args, 1)
	if err != nil {
		return err
	}
	return c.show("DELETE", "/v1/schedules/"+esc(pos[0]), nil, nil, "")
}
