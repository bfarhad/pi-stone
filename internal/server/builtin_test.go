package server

import (
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bfarhad/pi-stone/internal/store"
)

// Built-in recipes: stored verified once, a daily linux.os.cve-scan schedule on all hosts that skips hosts that cannot run,
// linux.os.upgrade without a schedule, and a deleted schedule is not made again.
func TestBuiltinRecipes(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if err := e.srv.seedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"linux.os.cve-scan", "linux.os.upgrade", "linux.os.get-facts", "freebsd.os.cve-scan", "freebsd.os.patch-cves", "freebsd.os.upgrade", "freebsd.os.get-facts", "linux.os.upgrade-software", "freebsd.os.upgrade-software"} {
		rv, err := e.st.GetRecipeVersion(ctx, n, 0)
		if err != nil || rv.Version != 1 || rv.Status != store.RecipeVerified {
			t.Fatalf("%s: %v %+v", n, err, rv)
		}
	}
	scs, _ := e.st.ListSchedules(ctx)
	sort.Slice(scs, func(i, j int) bool { return scs[i].Recipe > scs[j].Recipe }) // linux first
	if len(scs) != 2 || scs[0].Recipe != "linux.os.cve-scan" || !scs[0].AllHosts || scs[0].EveryMinutes != 1440 || !scs[0].Enabled ||
		scs[1].Recipe != "freebsd.os.cve-scan" || scs[1].Name != "Daily CVE scan (FreeBSD)" || !scs[1].AllHosts {
		t.Fatalf("schedules %+v", scs)
	}
	if au := string(e.mustStatus(e.do("GET", "/v1/audit?limit=50", nil), 200).Body); !strings.Contains(au, `"actor":"system"`) {
		t.Fatal("seed not audited as system")
	}
	if l := e.mustStatus(e.do("GET", "/v1/schedules", nil), 200).Body; !strings.Contains(string(l), `"hosts":[]`) {
		t.Fatalf("schedule hosts must be a list for the dashboard: %s", l)
	}

	// a run on all hosts: the approved linux host gets a job, a host waiting for approval is left out
	a := e.enrollAgent("web1", nil)
	e.mustStatus(a.heartbeat(linuxFacts("web1")), 200)
	b := e.enrollAgent("web2", nil)
	e.mustStatus(b.heartbeat(linuxFacts("web2")), 200)
	if _, err := e.st.UpdateHost(ctx, b.HostID, func(h *store.Host) error { h.Pending = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UpdateSchedule(ctx, scs[0].ID, func(x *store.Schedule) error { x.Next = time.Now().Add(-time.Minute); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.runSchedules(ctx); err != nil {
		t.Fatal(err)
	}
	sc, _ := e.st.GetSchedule(ctx, scs[0].ID)
	if sc.LastError != "" || len(sc.LastJobs) != 1 {
		t.Fatalf("run: %q %v", sc.LastError, sc.LastJobs)
	}
	if j, _ := e.st.GetJob(ctx, sc.LastJobs[0]); j.HostID != a.HostID || j.Recipe.Name != "linux.os.cve-scan" {
		t.Fatalf("job %+v", j)
	}

	// a second start changes nothing; a deleted schedule stays deleted
	if err := e.srv.seedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	if rv, _ := e.st.GetRecipeVersion(ctx, "linux.os.upgrade", 0); rv.Version != 1 {
		t.Fatal("unchanged built-in stored again")
	}
	// a newer built-in linux.os.cve-scan moves the built-in schedule to it
	if err := e.srv.seedScanSchedule(ctx, builtinScan, 2); err != nil {
		t.Fatal(err)
	}
	if sc, _ = e.st.GetSchedule(ctx, sc.ID); sc.Version != 2 {
		t.Fatalf("built-in schedule still on version %d", sc.Version)
	}
	e.mustStatus(e.do("DELETE", "/v1/schedules/"+sc.ID, nil), 200)
	if err := e.srv.seedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	if scs, _ := e.st.ListSchedules(ctx); len(scs) != 1 || scs[0].Recipe != "freebsd.os.cve-scan" {
		t.Fatalf("deleted built-in schedule made again: %+v", scs)
	}
}

// A server from before the rename: its built-in schedule and an operator's schedule move to the new names, the old
// verified versions are deprecated, an operator's draft of an old name stays, and no second daily scan is made.
func TestBuiltinRename(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	oldBody := map[string]string{}
	for _, f := range []string{"linux.os.cve-scan", "linux.os.upgrade"} {
		body, _ := builtinFS.ReadFile("builtin/" + f + ".recipe.yaml")
		old := strings.TrimPrefix(f, "linux.")
		oldBody[old] = strings.Replace(string(body), "name: "+f, "name: "+old, 1)
		rv, _, err := e.srv.addRecipe(ctx, systemActor, []byte(oldBody[old]), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.UpdateRecipeStatus(ctx, old, rv.Version, func(x *store.RecipeVersion) error { x.Status = store.RecipeVerified; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	e.mustStatus(e.putRecipe(strings.Replace(oldBody["os.upgrade"], "\n  cells:\n", "\n  params:\n    MINE: { type: string, default: \"\" }\n  cells:\n", 1)), 201)
	if err := e.srv.seedScanSchedule(ctx, builtinScan, 1); err != nil {
		t.Fatal(err)
	}
	scs, _ := e.st.ListSchedules(ctx)
	if _, err := e.st.UpdateSchedule(ctx, scs[0].ID, func(x *store.Schedule) error { x.Recipe = "os.cve-scan"; return nil }); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mine := store.Schedule{ID: "sch_mine", Name: "nightly upgrade", Recipe: "os.upgrade", Version: 1, Hosts: []string{"h1"}, Phase: "apply", EveryMinutes: 1440, Enabled: true, Next: now.Add(time.Hour), CreatedBy: "u1", Created: now}
	if err := e.st.CreateSchedule(ctx, mine); err != nil {
		t.Fatal(err)
	}

	if err := e.srv.seedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	scs, _ = e.st.ListSchedules(ctx)
	sort.Slice(scs, func(i, j int) bool { return scs[i].Recipe < scs[j].Recipe })
	if len(scs) != 3 || scs[0].Recipe != "freebsd.os.cve-scan" || scs[1].Recipe != "linux.os.cve-scan" || scs[2].Recipe != "linux.os.upgrade" || scs[2].Version != 1 {
		t.Fatalf("schedules %+v", scs)
	}
	if rv, _ := e.st.GetRecipeVersion(ctx, "os.cve-scan", 1); rv.Status != store.RecipeDeprecated {
		t.Fatalf("old os.cve-scan is %s", rv.Status)
	}
	if rv, _ := e.st.GetRecipeVersion(ctx, "os.upgrade", 1); rv.Status != store.RecipeDeprecated {
		t.Fatalf("old os.upgrade v1 is %s", rv.Status)
	}
	if rv, _ := e.st.GetRecipeVersion(ctx, "os.upgrade", 2); rv.Status != store.RecipeDraft {
		t.Fatalf("operator draft is %s", rv.Status)
	}
	if err := e.srv.seedBuiltins(ctx); err != nil { // a second start changes nothing
		t.Fatal(err)
	}
	if scs2, _ := e.st.ListSchedules(ctx); len(scs2) != 3 {
		t.Fatalf("schedules after restart %+v", scs2)
	}
}

// A new host gets <os>.os.get-facts once: at enrollment, or at approval when it waited for one; macOS has none.
func TestFactsJobOnEnroll(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if err := e.srv.seedBuiltins(ctx); err != nil {
		t.Fatal(err)
	}
	recipesOf := func(id string) []string {
		js, _ := e.st.ListJobs(ctx, store.JobFilter{HostID: id}, 0, 50)
		var out []string
		for _, j := range js {
			out = append(out, j.Recipe.Name)
		}
		return out
	}
	lx := e.enrollAgent("lx", nil)
	if got := recipesOf(lx.HostID); len(got) != 1 || got[0] != "linux.os.get-facts" {
		t.Fatalf("linux host jobs %v", got)
	}
	bf := linuxFacts("bsd")
	bf.OSFamily, bf.OSName, bf.OSVersion, bf.PackageManager, bf.InitSystem = "freebsd", "FreeBSD", "14.5", "pkg", "rc"
	tok := e.mustStatus(e.do("POST", "/v1/enroll-tokens", map[string]any{"approval": "manual"}), 201).JSON(t)["token"].(string)
	bsd := e.enrollAgentTok(tok, bf)
	if got := recipesOf(bsd.HostID); len(got) != 0 {
		t.Fatalf("pending host got jobs %v", got)
	}
	e.mustStatus(e.do("POST", "/v1/hosts/"+bsd.HostID+"/approve", nil), 200)
	if got := recipesOf(bsd.HostID); len(got) != 1 || got[0] != "freebsd.os.get-facts" {
		t.Fatalf("freebsd host jobs %v", got)
	}
	mf := linuxFacts("mac")
	mf.OSFamily, mf.OSName = "darwin", "macOS"
	if got := recipesOf(e.enrollAgentFacts(mf, nil).HostID); len(got) != 0 {
		t.Fatalf("macOS host jobs %v", got)
	}
}
