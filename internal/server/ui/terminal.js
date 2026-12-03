// Pi-Stone terminal: tmux-style windows and panes in the browser. Each pane is bound to one host and speaks a small
// command language over the operator API (facts, recipes, run, jobs, pi). It is not a shell on the host: nothing here
// executes code except through the normal job path, with its plan, verification and risk acknowledgement. pi starts an
// AI run: the pi agent on the host, whose proposals still wait for a person.
// Plain JS like app.js: values are inserted as text, never as HTML. The layout (not the output) is kept in localStorage.
"use strict";

const TM_KEY = "pi-stone.terminal", TM_WINS = 8, TM_PANES = 6, TM_LINES = 500;
let tm = { wins: [], w: 0 }; // wins: [{ name, root, cur }]; root: { p } (a pane) or { d: "h" | "v", a, b }; pane: { id, host }
let tmHosts = [], tmOpenHost = ""; // tmOpenHost: a host to open in a new window (set by the terminal button of the hosts table)
const tmRt = new Map(); // pane id -> { lines, hist, h, pending, out }: output and history live only in memory
let tmPrefix = false, tmPrefixTimer = null, tmBar = null;

const termIcon = () => icon("M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1z", "M7.5 10l3 2.5-3 2.5", "M13 15h3.5");

function tmSave() { try { localStorage.setItem(TM_KEY, JSON.stringify(tm)); } catch (_) { /* per-viewer convenience only */ } }
function tmRestore() {
  try {
    const t = JSON.parse(localStorage.getItem(TM_KEY) || "null");
    if (t && Array.isArray(t.wins)) tm = { wins: t.wins.slice(0, TM_WINS), w: Number(t.w) || 0 };
  } catch (_) { tm = { wins: [], w: 0 }; }
}
const tmNode = (n, f) => { if (n.p) f(n.p); else { tmNode(n.a, f); tmNode(n.b, f); } };
const tmPanes = w => { const l = []; tmNode(w.root, p => l.push(p)); return l; };
let tmSeq = 0;
const tmNew = host => ({ id: "t" + Date.now().toString(36) + (tmSeq++), host });
const tmR = p => { let r = tmRt.get(p.id); if (!r) tmRt.set(p.id, r = { lines: [], hist: [], h: -1, pending: null, out: null }); return r; };
const tmHost = id => tmHosts.find(h => h.id === id);
const tmCur = () => tm.wins[tm.w];
const tmActive = () => { const w = tmCur(); return w && (tmPanes(w).find(p => p.id === w.cur) || tmPanes(w)[0]); };

// Drop what cannot be shown: hosts that are gone, damaged entries.
function tmClean() {
  const prune = n => {
    if (n.p) return tmHost(n.p.host) && typeof n.p.id === "string" ? n : null;
    if (!n.a || !n.b) return null;
    const a = prune(n.a), b = prune(n.b);
    return a && b ? { d: n.d === "v" ? "v" : "h", a, b } : (a || b);
  };
  tm.wins = tm.wins.map(w => { const r = w && w.root && prune(w.root); return r ? { name: String(w.name || "").slice(0, 24), root: r, cur: w.cur } : null; }).filter(Boolean);
  if (tm.w >= tm.wins.length || tm.w < 0) tm.w = 0;
}

function tmAddWindow(host) {
  if (tm.wins.length >= TM_WINS) return;
  const p = tmNew(host);
  tm.wins.push({ name: (tmHost(host) || {}).name || "shell", root: { p }, cur: p.id });
  tm.w = tm.wins.length - 1;
}
function tmSplit(dir) {
  const w = tmCur(), a = tmActive();
  if (!w || !a || tmPanes(w).length >= TM_PANES) return;
  const p = tmNew(a.host);
  const swap = n => n.p ? (n.p.id === a.id ? { d: dir, a: n, b: { p } } : n) : { d: n.d, a: swap(n.a), b: swap(n.b) };
  w.root = swap(w.root);
  w.cur = p.id;
}
function tmClosePane() {
  const w = tmCur(), a = tmActive();
  if (!w || !a) return;
  const drop = n => n.p ? (n.p.id === a.id ? null : n) : (() => { const x = drop(n.a), y = drop(n.b); return x && y ? { d: n.d, a: x, b: y } : (x || y); })();
  tmRt.delete(a.id);
  const r = drop(w.root);
  if (!r) { tm.wins.splice(tm.w, 1); tm.w = Math.max(0, tm.w - 1); return; }
  w.root = r;
  w.cur = tmPanes(w)[0].id;
}

// ---- output

function tmPrint(p, text, cls) {
  const r = tmR(p);
  for (const t of String(text).split("\n")) r.lines.push({ t, cls: cls || "" });
  if (r.lines.length > TM_LINES) r.lines.splice(0, r.lines.length - TM_LINES);
  if (r.out && r.out.isConnected) {
    r.out.replaceChildren(...r.lines.map(l => el("div", { class: "tm-line " + l.cls }, l.t || " ")));
    r.out.scrollTop = r.out.scrollHeight;
  }
}
const TM_HELP = [
  "Commands (this terminal talks to the Pi-Stone API for this host; it is not a shell on the host):",
  "  facts                              what the agent reported about the host",
  "  recipes                            recipes you can run",
  "  run RECIPE [check|apply] [--dry] [NAME=value ...]   plan and create a job (default phase check)",
  "  jobs                               latest jobs of this host",
  "  confirm                            accept the risk question after run",
  "  pi PROMPT                          ask pi on this host; later prompts in this pane carry the conversation",
  "  pi approve | pi reject             answer what pi proposes to run (the oldest open proposal)",
  "  pi approve all                     approve what waits and everything else this run proposes, without asking",
  "  pi cancel | pi open | pi new       stop the run | open it in AI tasks | start a new conversation",
  "  pi free | pi safe                  let pi run its own commands without asking (at your own risk) | ask again",
  "  pi save NAME                       save the commands that worked in this conversation as draft recipe NAME",
  "  clear, exit",
  "Keys (prefix Ctrl-b, like tmux): c new window, n/p next/previous, 0-9 window, % split side by side,",
  "  \" split stacked, o next pane, x close pane, ? this help.",
];

const tmDone = new Set(["succeeded", "failed", "rejected", "expired", "cancelled"]);
async function tmFollow(p, id) {
  let last = "";
  for (let i = 0; i < 400; i++) { // about 10 minutes
    if (!tmRt.has(p.id)) return;
    const j = await api("GET", "/v1/jobs/" + encodeURIComponent(id));
    if (j.state !== last) { last = j.state; tmPrint(p, "  " + id + ": " + j.state, "tm-dim"); }
    if (tmDone.has(j.state)) {
      if (j.result) {
        tmPrint(p, "result: " + j.result.status + (j.result.reason ? " (" + j.result.reason + ")" : ""), j.result.status === "succeeded" ? "tm-ok" : "tm-bad");
        if (j.result.message) tmPrint(p, j.result.message);
        for (const c of j.result.cells || []) tmPrint(p, "[" + c.id + "] exit " + c.exit_code + "\n" + c.output + (c.truncated ? "\n[output truncated]" : ""));
      }
      return;
    }
    await new Promise(r => setTimeout(r, 1500));
  }
  tmPrint(p, "stopped following " + id + "; see Jobs.", "tm-dim");
}

async function tmRun(p, name, phase, dry, params) {
  const recipes = (await apiAll("/v1/recipes")).items, r = recipes.find(x => x.name === name);
  if (!r) return tmPrint(p, "no recipe named " + name + " (try: recipes)", "tm-bad");
  const b = { recipe: name, version: r.latest_version, hosts: [p.host], phase, dry_run: dry, params };
  const plan = await api("POST", "/v1/jobs/plan", b), h = plan.hosts[0];
  if (!h || !h.will_run) return tmPrint(p, "not run: " + ((h && h.reason) || "the host cannot run it"), "tm-bad");
  tmPrint(p, "plan: " + name + "@" + r.latest_version + " (" + plan.status + "), " + phase + (dry ? ", dry run" : "") + ", " + h.cells + " cell(s)", "tm-dim");
  const create = async ack => {
    const jobs = (await api("POST", "/v1/jobs", ack ? { ...b, ack_risk: true, ack_via: "dashboard" } : b)).jobs;
    tmPrint(p, jobs.length > 1 ? jobs.length + " jobs created, one per scaffold step: " + jobs.map(j => j.id).join(", ") : "job " + jobs[0].id + " created", "tm-ok");
    for (const j of jobs) await tmFollow(p, j.id); // scaffold steps in order; a cancelled step ends its follow
  };
  try { await create(false); } catch (e) {
    if (e.code !== "ack_required") throw e;
    tmPrint(p, "This runs a script directly on the host. There is no sandbox in the free edition, and the recipe is " + plan.status + ". Type confirm within a minute to run it, anything else cancels.", "tm-warn");
    tmR(p).pending = { until: Date.now() + 60000, go: () => create(true) };
  }
}

// tmPiPrompt puts the pane's earlier turns in front of a new prompt, newest kept when the server limit is near: each run
// starts a fresh pi, so the conversation travels as text (tool output is not carried).
const TM_PI_MAX = 7500, TM_PI_TURNS = 6;
function tmPiPrompt(r, prompt) {
  const turns = (r.chat || []).slice(-TM_PI_TURNS).map(t => "User: " + t.q + "\nPi: " + (t.a || "(no answer)"));
  while (turns.length) {
    const full = "Earlier in this conversation on this host:\n\n" + turns.join("\n\n") + "\n\nNow the user asks: " + prompt;
    if (full.length <= TM_PI_MAX) return full;
    turns.shift();
  }
  return prompt;
}

// tmRecipeYaml turns the commands that worked into a draft recipe: one bash cell per command, in order, word for word.
// Strings are JSON-quoted, which YAML reads as double-quoted scalars.
function tmRecipeYaml(name, host, asks, cmds) {
  const q = JSON.stringify, note = "Saved from a pi conversation on " + host + ". The commands ran in this order and succeeded there.\n\nAsked:\n" + asks.map(a => "- " + a).join("\n");
  return ["apiVersion: pi-stone/v1", "kind: Recipe", "metadata:", "  name: " + name, "spec:", "  kind: pi.saved", "  risk: write", "  idempotent: false",
    "  rollback: { none: " + q("saved shell commands; no undo is known") + " }", "  cells:", "    - id: prompt", "      type: markdown", "      source: " + q(note),
    "    - id: check", "      type: code", "      runtime: bash", "      os: [linux, darwin]", "      phase: check", // a dry run runs this, not the commands
    "      source: " + q("echo " + JSON.stringify("apply runs " + cmds.length + " saved command(s) in order; see the cells of this recipe").replace(/[$`]/g, "")),
    ...cmds.flatMap((c, i) => ["    - id: step-" + (i + 1), "      type: code", "      runtime: bash", "      os: [linux, darwin]", "      phase: apply", "      source: " + q(c)])].join("\n") + "\n";
}

// tmSaveRecipe saves the commands of the pane's conversation that ran and succeeded (pi.command jobs) as draft recipe name.
async function tmSaveRecipe(p, name) {
  const r = tmR(p), cmds = [];
  if ((await apiAll("/v1/recipes")).items.some(x => x.name === name)) return tmPrint(p, "a recipe named " + name + " exists; pick a new name", "tm-bad");
  for (const id of r.runs || []) {
    for (const q of (await api("GET", "/v1/ai-runs/" + encodeURIComponent(id))).proposals || []) {
      if (q.recipe !== "pi.command" || q.dry_run || !q.job_id || !q.params || !q.params.COMMAND) continue;
      if ((await api("GET", "/v1/jobs/" + encodeURIComponent(q.job_id))).state === "succeeded") cmds.push(q.params.COMMAND);
    }
  }
  if (!cmds.length) return tmPrint(p, "no command of this conversation has run successfully yet", "tm-bad");
  const h = tmHost(p.host), rv = await api("PUT", "/v1/recipes", tmRecipeYaml(name, h ? h.name : p.host, (r.chat || []).map(t => t.q), cmds), true);
  tmPrint(p, "saved " + rv.name + "@" + rv.version + " (" + rv.status + ") with " + cmds.length + " command(s). Review it in Recipes and verify it there; run " + rv.name + " apply runs it.", "tm-ok");
}

// tmPi starts an AI run on the pane's host and prints its transcript: the model's text, tool calls and their results.
// Proposals to run recipes are answered here (pi approve, pi reject) or in AI tasks (pi open).
async function tmPi(p, prompt) {
  const r = tmR(p);
  let run;
  try { run = await api("POST", "/v1/ai-runs", { host_id: p.host, prompt: tmPiPrompt(r, prompt), ...(r.free ? { free: true, ack_risk: true } : {}) }); } catch (e) {
    if (r.free && /ai\.commands/.test(e.message)) { r.free = false; e.message += ". Free mode is off now in this pane; run the prompt again."; }
    throw e;
  }
  r.runs = [...(r.runs || []), run.id].slice(-TM_PI_TURNS * 3);
  const turn = { q: prompt, a: "" };
  r.chat = [...(r.chat || []), turn].slice(-TM_PI_TURNS);
  r.run = r.lastRun = run.id;
  tmPrint(p, "pi run " + run.id + " started (" + run.model + ")" + (run.free ? " in FREE MODE: its commands run without asking" : "") + ". pi cancel stops it, pi open shows it in AI tasks.", run.free ? "tm-warn" : "tm-ok");
  let after = 0, say = "", last = run.state, seen = new Set();
  const flush = () => { if (say.trim()) { tmPrint(p, say.replace(/^\s+/, "")); turn.a = (turn.a + "\n" + say.trim()).trim().slice(-2000); } say = ""; };
  for (let i = 0; i < 900 && tmRt.has(p.id); i++) { // about 30 minutes
    const [x, ev] = await Promise.all([api("GET", "/v1/ai-runs/" + encodeURIComponent(run.id)), api("GET", "/v1/ai-runs/" + encodeURIComponent(run.id) + "/events?after=" + after + "&limit=500")]);
    for (const it of ev.items) {
      after = it.seq;
      const rec = it.record || {}, e = rec.assistantMessageEvent;
      if (rec.type === "message_update" && e && e.type === "text_delta" && typeof e.delta === "string") say += e.delta;
      else if (rec.type === "message_update" && e && e.type === "text_end") flush();
      else if (rec.type === "tool_execution_start") { flush(); tmPrint(p, "> " + rec.toolName + " " + aiCut(JSON.stringify(rec.args || {}), 200), "tm-dim"); }
      else if (rec.type === "tool_execution_end") tmPrint(p, aiCut(aiResultText(rec.result), 2000), rec.isError ? "tm-bad" : "tm-dim");
      else if (rec.type === "message_end" && rec.message && rec.message.errorMessage) tmPrint(p, "model call failed: " + rec.message.errorMessage, "tm-bad");
    }
    for (const q of x.proposals || []) {
      if (q.state === "pending" && !q.auto && !seen.has(q.id)) {
        seen.add(q.id);
        const what = q.recipe === "pi.command" && q.params ? "pi wants to run" + (q.dry_run ? " (dry run)" : "") + ":\n  $ " + String(q.params.COMMAND).replace(/\n/g, "\n    ") + "\nwhy: " + q.reason
          : "pi proposes " + q.recipe + "@" + q.version + " " + q.phase + (q.dry_run ? " (dry run)" : "") + ": " + q.reason;
        tmPrint(p, what + "\nIt waits for you:\n  pi approve       run it\n  pi approve all   run it and all that follows in this run\n  pi reject        do not run it\n  pi open          details in AI tasks", "tm-warn");
      }
    }
    if (x.state !== last) { last = x.state; tmPrint(p, "  " + run.id + ": " + x.state, "tm-dim"); }
    if (x.state !== "queued" && x.state !== "running" && ev.items.length < 500) {
      flush();
      return tmPrint(p, "pi run " + x.state + (x.reason ? " (" + x.reason + ")" : ""), x.state === "succeeded" ? "tm-ok" : "tm-bad");
    }
    if (ev.items.length < 500) await new Promise(f => setTimeout(f, 1500));
  }
  flush();
  tmPrint(p, "stopped following " + run.id + "; see AI tasks.", "tm-dim");
}

async function tmExec(p, line) {
  const r = tmR(p), w = line.trim().split(/\s+/);
  tmPrint(p, "$ " + line, "tm-cmd");
  if (r.pending) {
    const q = r.pending; r.pending = null;
    if (w[0] !== "confirm") return tmPrint(p, "cancelled", "tm-dim");
    return Date.now() < q.until ? q.go() : tmPrint(p, "the question expired after a minute; run the command again", "tm-warn");
  }
  const h = tmHost(p.host);
  switch (w[0]) {
    case "": return;
    case "help": case "?": return tmPrint(p, TM_HELP.join("\n"));
    case "clear": r.lines = []; return tmPrint(p, "");
    case "exit": tmClosePane(); tmSave(); return tmDraw();
    case "facts": {
      const x = await api("GET", "/v1/hosts/" + encodeURIComponent(p.host)), f = x.facts;
      return tmPrint(p, [x.name + "  " + x.id + "  " + x.status + (x.revoked ? " (revoked)" : ""), "os      " + [f.os_family, f.os_name, f.os_version].filter(Boolean).join(" ") + "  " + f.arch,
        "kernel  " + f.kernel, "pkg     " + f.package_manager + "  init " + f.init_system, "agent   " + f.agent_version, "seen    " + when(x.last_seen),
        "tools   " + Object.entries(f.runtimes || {}).map(([k, v]) => k + " " + String(v).split("\n")[0]).join(", ")].join("\n"));
    }
    case "recipes": {
      const rs = (await apiAll("/v1/recipes")).items;
      return tmPrint(p, rs.length ? rs.map(x => x.name + "@" + x.latest_version + "  " + x.status + (x.kind ? "  scaffold" : "")).join("\n") : "no recipes yet");
    }
    case "jobs": {
      const js = (await api("GET", "/v1/jobs?order=desc&limit=10&host=" + encodeURIComponent(p.host))).items;
      return tmPrint(p, js.length ? js.map(j => j.id + "  " + j.recipe.name + "@" + j.recipe.version + "  " + j.phase + (j.dry_run ? " dry" : "") + "  " + j.state).join("\n") : "no jobs on this host");
    }
    case "run": {
      if (!w[1]) return tmPrint(p, "usage: run RECIPE [check|apply] [--dry] [NAME=value ...]", "tm-bad");
      if (!h || h.revoked || h.status === "pending") return tmPrint(p, "the host is not approved", "tm-bad");
      const rest = w.slice(2), phase = rest.find(x => x === "check" || x === "apply") || "check", dry = rest.includes("--dry"), params = {};
      for (const x of rest) { const i = x.indexOf("="); if (i > 0) params[x.slice(0, i)] = x.slice(i + 1); }
      return tmRun(p, w[1], phase, dry, params);
    }
    case "pi": {
      if (w[1] === "cancel" && w.length === 2) {
        if (!r.run) return tmPrint(p, "no pi run in this pane", "tm-bad");
        await api("POST", "/v1/ai-runs/" + encodeURIComponent(r.run) + "/cancel");
        return tmPrint(p, "cancel sent", "tm-dim");
      }
      if (w[1] === "approve" && w[2] === "all" && w.length === 3) {
        if (!r.run) return tmPrint(p, "no pi run in this pane", "tm-bad");
        const id = r.run;
        tmPrint(p, "WARNING: approve all. Everything pi proposes in run " + id + " runs on " + (h ? h.name : p.host) + " without asking you, until the run ends: " +
          "what waits now and every later command or recipe, as root. There is no sandbox and no undo: you run them at your own risk.\nType confirm within a minute, anything else cancels.", "tm-bad");
        r.pending = { until: Date.now() + 60000, go: async () => {
          const x = await api("POST", "/v1/ai-runs/" + encodeURIComponent(id) + "/approve-all", { ack_risk: true });
          tmPrint(p, "approved " + x.approved + " waiting; pi runs the rest of " + id + " without asking" + (x.errors.length ? "\nnot approved: " + x.errors.join("; ") : ""), x.errors.length ? "tm-warn" : "tm-ok");
        } };
        return;
      }
      if ((w[1] === "approve" || w[1] === "reject") && w.length === 2) {
        if (!r.run) return tmPrint(p, "no pi run in this pane", "tm-bad");
        const id = encodeURIComponent(r.run), x = await api("GET", "/v1/ai-runs/" + id);
        const q = (x.proposals || []).find(y => y.state === "pending" && new Date(y.expires) > new Date());
        if (!q) return tmPrint(p, "nothing waits for an answer", "tm-bad");
        const path = "/v1/ai-runs/" + id + "/proposals/" + encodeURIComponent(q.id) + "/" + w[1];
        if (w[1] === "reject") { await api("POST", path); return tmPrint(p, "rejected " + q.recipe, "tm-dim"); }
        const ok = () => tmPrint(p, "approved " + q.recipe + "; pi goes on", "tm-ok");
        try { await api("POST", path, {}); return ok(); } catch (e) {
          if (e.code !== "ack_required") throw e;
          tmPrint(p, "This runs " + q.recipe + " " + q.phase + " directly on the host. There is no sandbox in the free edition, and the recipe is " + (q.status || "verified") + ". Type confirm within a minute to run it, anything else cancels.", "tm-warn");
          r.pending = { until: Date.now() + 60000, go: async () => { await api("POST", path, { ack_risk: true, ack_via: "dashboard" }); ok(); } };
          return;
        }
      }
      if (w[1] === "new" && w.length === 2) { r.chat = []; r.runs = []; return tmPrint(p, "new pi conversation in this pane", "tm-dim"); }
      if (w[1] === "free" && w.length === 2) {
        const it = ((await api("GET", "/v1/settings")).items || []).find(x => x.key === "ai.commands");
        if (!it || it.value !== "any") return tmPrint(p, "free mode needs the setting ai.commands = any (Settings). Now pi runs recipes only.", "tm-bad");
        tmPrint(p, "WARNING: free mode on " + (h ? h.name : p.host) + ". pi will run the shell commands it writes, and the recipes it picks, as root, without asking you first. " +
          "There is no sandbox and no undo: you run them at your own risk. Each command is still a signed job in Jobs and in the audit log.\nType confirm within a minute to turn it on for this pane, anything else cancels.", "tm-bad");
        r.pending = { until: Date.now() + 60000, go: () => { r.free = true; tmPrint(p, "free mode on for the next pi runs in this pane. pi safe turns it off.", "tm-warn"); } };
        return;
      }
      if (w[1] === "safe" && w.length === 2) { r.free = false; return tmPrint(p, "free mode off: pi asks before each command", "tm-ok"); }
      if (w[1] === "save") {
        if (w.length !== 3 || !/^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?$/.test(w[2])) return tmPrint(p, "usage: pi save NAME   (lowercase letters, digits, . _ -)", "tm-bad");
        return tmSaveRecipe(p, w[2]);
      }
      if (w[1] === "open" && w.length === 2) return r.run || r.lastRun ? aiDrawer(r.run || r.lastRun) : tmPrint(p, "no pi run in this pane yet", "tm-bad");
      const prompt = line.trim().slice(2).trim();
      if (!prompt) return tmPrint(p, "usage: pi PROMPT, pi approve [all], pi reject, pi cancel, pi open, pi new, pi free, pi safe, pi save NAME", "tm-bad");
      if (!h || h.revoked || h.status === "pending") return tmPrint(p, "the host is not approved", "tm-bad");
      if (r.run) return tmPrint(p, "pi is still running in this pane (" + r.run + "): wait, or pi cancel", "tm-bad");
      try { return await tmPi(p, prompt); } finally { r.run = null; } // a failed poll must not leave the pane busy
    }
    default: return tmPrint(p, "unknown command " + w[0] + " (try: help)", "tm-bad");
  }
}
const tmGo = (p, line) => tmExec(p, line).catch(e => { if (e.message !== "signed out") tmPrint(p, e.message, "tm-bad"); });

// ---- layout

function tmPaneEl(w, p) {
  const r = tmR(p), h = tmHost(p.host);
  const sel = el("select", { "aria-label": "host", onchange: () => { p.host = sel.value; r.pending = null; r.chat = []; r.runs = []; r.free = false; tmSave(); tmDraw(); } }, ...tmHosts.filter(x => !x.revoked).map(x => el("option", { value: x.id }, x.name)));
  sel.value = p.host;
  const input = el("input", { "aria-label": "command", placeholder: "help", autocomplete: "off", spellcheck: "false" });
  input.addEventListener("keydown", e => {
    if (e.key === "Enter") { const v = input.value; input.value = ""; r.h = -1; if (v.trim()) r.hist.unshift(v); tmGo(p, v); }
    else if (e.key === "ArrowUp" || e.key === "ArrowDown") {
      r.h = Math.max(-1, Math.min(r.hist.length - 1, r.h + (e.key === "ArrowUp" ? 1 : -1)));
      input.value = r.h < 0 ? "" : r.hist[r.h]; e.preventDefault();
    }
  });
  const out = el("div", { class: "tm-out", role: "log", tabindex: "0" });
  r.out = out;
  if (!r.lines.length) r.lines.push({ t: "Pi-Stone terminal. Type help. Commands run against " + (h ? h.name : p.host) + " through the Pi-Stone API.", cls: "tm-dim" });
  out.replaceChildren(...r.lines.map(l => el("div", { class: "tm-line " + l.cls }, l.t || " ")));
  const picker = el("div", { class: "tm-pick", hidden: true });
  const runBtn = el("button", { class: "tm-btn", title: "Run a recipe on this host", onclick: async () => {
    if (!picker.hidden) { picker.hidden = true; return; }
    try {
      const rs = (await apiAll("/v1/recipes")).items;
      const rec = el("select", { "aria-label": "recipe" }, ...rs.map(x => el("option", { value: x.name }, x.name + "@" + x.latest_version + " (" + x.status + ")")));
      const ph = el("select", { "aria-label": "phase" }, el("option", {}, "check"), el("option", {}, "apply"));
      const dry = el("input", { type: "checkbox", "aria-label": "dry run" });
      picker.replaceChildren(rec, ph, el("label", {}, dry, " dry run"), el("button", { class: "pri", onclick: () => {
        if (!rec.value) return;
        picker.hidden = true;
        tmGo(p, "run " + rec.value + " " + ph.value + (dry.checked ? " --dry" : ""));
      } }, "Run"));
      picker.hidden = false;
      if (!rs.length) picker.replaceChildren(el("span", { class: "sub" }, "No recipes yet."));
    } catch (e) { tmPrint(p, e.message, "tm-bad"); }
  } }, "Run recipe");
  const box = el("div", { class: "tm-pane" + (w.cur === p.id ? " on" : "") },
    el("div", { class: "tm-head" }, termIcon(), sel, runBtn, el("button", { class: "tm-btn", title: "Close pane", "aria-label": "Close pane", onclick: () => { w.cur = p.id; tmClosePane(); tmSave(); tmDraw(); } }, "×")),
    picker, out, el("div", { class: "tm-in" }, el("span", { class: "tm-prompt mono" }, (h ? h.name : "?") + " $"), input));
  box.addEventListener("focusin", () => { if (w.cur !== p.id) { w.cur = p.id; tmSave(); for (const n of document.querySelectorAll(".tm-pane")) n.classList.toggle("on", n === box); } });
  return box;
}
const tmTree = (w, n) => n.p ? tmPaneEl(w, n.p) : el("div", { class: "tm-split " + n.d }, tmTree(w, n.a), tmTree(w, n.b));

function tmStatus() {
  tmBar.replaceChildren(...tm.wins.map((w, i) => el("button", { class: "tm-win" + (i === tm.w ? " on" : ""), onclick: () => { tm.w = i; tmSave(); tmDraw(); } }, i + ":" + (w.name || "shell") + (i === tm.w ? "*" : ""))),
    el("button", { class: "tm-win", title: "New window (Ctrl-b c)", "aria-label": "New window", onclick: () => { const a = tmActive(); tmAddWindow(a ? a.host : (tmHosts.find(x => !x.revoked) || {}).id); tmSave(); tmDraw(); } }, "+"),
    el("span", { class: "tm-hint" }, tmPrefix ? "Ctrl-b … press a key" : "Ctrl-b ? for keys"));
}

let tmMain = null;
function tmDraw() {
  const main = tmMain, w = tmCur();
  const body = main.querySelector(".tm-body");
  body.replaceChildren(w ? tmTree(w, w.root) : el("div", { class: "msg mut" }, "No windows. Pick a host above and press New window."));
  tmStatus();
  const a = w && tmActive();
  if (a) { const r = tmR(a); const inp = r.out && r.out.parentElement && r.out.parentElement.querySelector("input"); if (inp && !document.activeElement.matches(".tm-in input")) inp.focus(); }
}

function tmKey(e) {
  if (tmPrefix) {
    const k = e.key, w = tmCur();
    if (["Shift", "Control", "Alt", "Meta"].includes(k)) return; // a modifier alone keeps waiting; the timer still runs
    tmPrefix = false; clearTimeout(tmPrefixTimer);
    e.preventDefault();
    if (k === "c") { const a = tmActive(); tmAddWindow(a ? a.host : (tmHosts.find(x => !x.revoked) || {}).id); }
    else if (k === "n" && w) tm.w = (tm.w + 1) % tm.wins.length;
    else if (k === "p" && w) tm.w = (tm.w + tm.wins.length - 1) % tm.wins.length;
    else if (/^[0-9]$/.test(k) && tm.wins[Number(k)]) tm.w = Number(k);
    else if (k === "%") tmSplit("h");
    else if (k === '"') tmSplit("v");
    else if (k === "o" && w) { const l = tmPanes(w), i = l.findIndex(p => p.id === w.cur); w.cur = l[(i + 1) % l.length].id; }
    else if (k === "x") tmClosePane();
    else if (k === "?") { const a = tmActive(); if (a) tmPrint(a, TM_HELP.join("\n")); }
    tmSave(); tmDraw();
    return;
  }
  if (e.ctrlKey && !e.altKey && !e.metaKey && e.key === "b") {
    e.preventDefault();
    tmPrefix = true; tmStatus();
    tmPrefixTimer = setTimeout(() => { tmPrefix = false; if (tmBar && tmBar.isConnected) tmStatus(); }, 2500);
  }
}

async function vTerminal(main) {
  tmHosts = (await apiAll("/v1/hosts")).items;
  if (!tm.wins.length) tmRestore();
  tmClean();
  const open = tmHosts.filter(h => !h.revoked && h.status !== "pending");
  if (tmOpenHost) { if (tmHost(tmOpenHost)) tmAddWindow(tmOpenHost); tmOpenHost = ""; tmSave(); }
  const pick = el("select", { "aria-label": "host for a new window" }, ...open.map(h => el("option", { value: h.id }, h.name + " (" + h.status + ")")));
  tmBar = el("div", { class: "tm-bar" });
  tmMain = el("div", { class: "tm" },
    el("div", { class: "row" }, pick, el("button", { class: "pri", disabled: !open.length, onclick: () => { tmAddWindow(pick.value); tmSave(); tmDraw(); } }, "New window")),
    el("div", { class: "tm-body" }), tmBar);
  tmMain.addEventListener("keydown", tmKey);
  main.replaceChildren(el("h1", {}, "Terminal"),
    el("p", { class: "sub" }, "Windows and panes like tmux (prefix Ctrl-b). Each pane is bound to a host and runs commands against the Pi-Stone API: facts, recipes, run, jobs, and pi PROMPT to ask the pi agent on the host. It is not a shell on the host; recipes still go through plan, verification and the risk question."),
    tmMain);
  if (!open.length) tmMain.querySelector(".tm-body").replaceChildren(el("div", { class: "msg mut" }, "No approved host yet. Use Enroll."));
  else tmDraw();
}
