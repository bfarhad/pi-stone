// Pi-Stone console. Plain JS, no build step, no dependencies. Every value from the API is
// inserted with textContent (never innerHTML), and the CSP forbids inline script.
"use strict";

const root = document.getElementById("app");
let me = null, token = "", loginMsg = ""; // token is only the API-token fallback for engines without user accounts, kept in memory // me is the signed-in user; the session itself is an HttpOnly cookie the page cannot read
let view = "overview", timer = null;

function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else if (k === "class") n.className = v;
    else if (v === true) n.setAttribute(k, "");
    else if (v !== false && v != null) n.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) n.append(c.nodeType ? c : String(c));
  return n;
}
const pill = (t, cls) => el("span", { class: "pill " + (cls || "mut") }, t);
const stateCls = s => ({ succeeded: "ok", online: "ok", approved: "ok", verified: "ok", failed: "bad", rejected: "bad", offline: "warn", revoked: "bad",
  expired: "warn", pending: "warn", cancelled: "mut", queued: "info", dispatched: "info", running: "info", candidate: "info", draft: "mut", deprecated: "warn" })[s] || "mut";
const when = t => (!t || t.startsWith("0001")) ? "never" : new Date(t).toLocaleString();
const labels = l => Object.entries(l || {}).map(([k, v]) => el("span", { class: "chip" }, k + "=" + v));
const labelText = l => Object.entries(l || {}).map(([k, v]) => k + "=" + v).join(", ");
const parseLabels = t => { const l = {}; for (const p of t.split(",").map(x => x.trim()).filter(Boolean)) { const [k, ...v] = p.split("="); l[k] = v.join("="); } return l; };

// SVG nodes are built through the DOM (no innerHTML). Colours come from CSS classes, never inline styles.
const NS = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  for (const c of kids.flat()) if (c != null) n.append(c.nodeType ? c : String(c));
  return n;
}
const icon = (...paths) => svg("svg", { viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" }, paths.map(d => svg("path", { d })));
// Steam over a plate: the brand mark.
const mark = () => el("span", { class: "mark" }, svg("svg", { viewBox: "0 0 32 32", fill: "none", stroke: "currentColor", "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" },
  svg("path", { d: "M6 27h20" }), svg("path", { d: "M10 22c-2.5-3.5 2.5-5 0-8.5s2.5-5 0-8.5" }), svg("path", { d: "M16 22c-2.5-3.5 2.5-5 0-8.5s2.5-5 0-8.5" }), svg("path", { d: "M22 22c-2.5-3.5 2.5-5 0-8.5s2.5-5 0-8.5" })));

const THEMES = ["dark", "light", "system"];
let theme = "dark";
try { const t = localStorage.getItem("pi-stone.theme"); if (THEMES.includes(t)) theme = t; } catch (_) { /* storage can be blocked */ }
const applyTheme = () => document.documentElement.setAttribute("data-theme", theme);
applyTheme();
function cycleTheme(btn) {
  theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
  try { localStorage.setItem("pi-stone.theme", theme); } catch (_) { /* per-viewer convenience only */ }
  applyTheme();
  btn.title = "Theme: " + theme;
  btn.setAttribute("aria-label", "Theme: " + theme);
  btn.replaceChildren(themeIcon());
}
const THEME_ICON = {
  dark: () => icon("M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z"),
  light: () => icon("M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"),
  system: () => icon("M5 4h14a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2z", "M8 21h8M12 17v4"),
};
const themeIcon = () => THEME_ICON[theme]();

async function api(method, path, body, yaml) {
  // The browser sends the session cookie itself; the CSRF header blocks cross-site posts.
  const h = { "X-Pistone-CSRF": "1" };
  if (token) h.Authorization = "Bearer " + token;
  let data;
  if (yaml) { h["Content-Type"] = "application/yaml"; data = body; }
  else if (body !== undefined) { h["Content-Type"] = "application/json"; data = JSON.stringify(body); }
  const r = await fetch(path, { method, headers: h, body: data });
  if (r.status === 401 && path !== "/v1/login") { me = null; token = ""; loginMsg = "Session ended. Sign in again."; render(); throw new Error("signed out"); }
  const txt = await r.text();
  let j = {};
  try { j = txt ? JSON.parse(txt) : {}; } catch (_) { j = { error: { message: txt.slice(0, 200) } }; }
  if (!r.ok) { const e = new Error((j.error && j.error.message) || ("HTTP " + r.status)); e.code = j.error && j.error.code; throw e; }
  return j;
}
// every page of a list API that pages with next_cursor (hosts, recipes)
async function apiAll(path) {
  let items = [], cursor = "";
  do {
    const r = await api("GET", path + (path.includes("?") ? "&" : "?") + "limit=200" + (cursor ? "&cursor=" + encodeURIComponent(cursor) : ""));
    items = items.concat(r.items); cursor = r.next_cursor || "";
  } while (cursor && items.length < 10000); // shortcut: stops at 10000 rows, page the API itself past that
  return { items };
}

async function logout() {
  try { await fetch("/v1/logout", { method: "POST", headers: { "X-Pistone-CSRF": "1" } }); } catch (_) { /* the cookie expires anyway */ }
  me = null; token = ""; loginMsg = "";
  render();
}

// Sidebar groups; the dot colour is the section's accent.
const GROUPS = [["Fleet", [["overview", "Overview", "--info"], ["hosts", "Hosts", "--ok"], ["jobs", "Jobs", "--warn"], ["recipes", "Recipes", "--faint"], ["patching", "Patching", "--bad"]]],
  ["Operate", [["terminal", "Terminal", "--ok"], ["enroll", "Enroll", "--ok"], ["ai", "AI tasks", "--info"], ["provider", "LLM provider", "--warn"], ["audit", "Audit", "--info"]]],
  ["Admin", [["users", "Users", "--warn"], ["tokens", "API tokens", "--faint"], ["certificates", "Certificates", "--ok"], ["settings", "Settings", "--info"]]]];

// List pages reload every ui.refresh_seconds (GET /v1/version carries it; 0 = off). autoRefresh sets the page's reload;
// a page that sets its own timer (Enroll) is left alone when the setting changes.
let refreshMs = 60000, refreshFn = null;
const arm = () => { if (!refreshFn) return; clearInterval(timer); if (refreshMs > 0) timer = setInterval(refreshFn, refreshMs); };
const autoRefresh = fn => { refreshFn = fn; arm(); };
const setRefresh = sec => { if (typeof sec !== "number") return; const ms = sec > 0 ? sec * 1000 : 0; if (ms !== refreshMs) { refreshMs = ms; arm(); } };

function render() {
  clearInterval(timer); refreshFn = null;
  root.replaceChildren();
  if (!me) return login();
  const nav = groupNav => el("nav", {}, ...groupNav.map(([id, name, c]) => el("button", { class: id === view ? "on" : "", onclick: () => { view = id; render(); } },
    el("i", { class: "dot c-" + c.slice(2) }), name)));
  const main = el("main", { id: "main" });
  const themeBtn = el("button", { class: "icon", title: "Theme: " + theme, "aria-label": "Theme: " + theme, onclick: () => cycleTheme(themeBtn) }, themeIcon());
  root.append(el("div", { class: "shell" },
    el("aside", { class: "side" },
      el("div", { class: "brand" }, mark(), "Pi-Stone"), pill("lab build, not production", "warn lab"),
      ...GROUPS.flatMap(([label, items]) => [el("div", { class: "side-label" }, label), nav(items)]),
      el("div", { class: "side-foot" }, el("div", { class: "foot-text" }, el("span", { id: "ver", class: "mono" }, "v…"), el("br"), el("b", {}, me.name), " · ", el("a", { href: "#", class: "link", onclick: e => { e.preventDefault(); logout(); } }, "Sign out")),
        el("span", { class: "foot-sep" }), themeBtn)),
    main));
  load(main);
  // Build version and git commit from the server.
  api("GET", "/v1/version").then(v => { const n = document.getElementById("ver"); if (n) n.textContent = "v" + v.version.replace(/^v/, "") + " · " + v.commit; loadedBuild = loadedBuild || v.version + v.commit; setRefresh(v.refresh_seconds); }).catch(() => {});
  if (["overview", "hosts", "patching"].includes(view)) autoRefresh(() => { if (!document.querySelector(".drawer, .modal") && !document.activeElement.matches("input,textarea,select")) load(main); });
}

// A tab that stays open across a server upgrade keeps running the old page: offer a reload when the build changed.
let loadedBuild = "";
setInterval(async () => {
  if (!me) return; // signed out: a 401 here would redraw the login form
  try {
    const v = await api("GET", "/v1/version");
    setRefresh(v.refresh_seconds);
    if (loadedBuild && v.version + v.commit !== loadedBuild && !document.querySelector(".newbuild"))
      document.body.append(el("div", { class: "msg info newbuild", role: "status" }, "Pi-Stone was updated to v" + v.version.replace(/^v/, "") + ". ", el("button", { onclick: () => location.reload() }, "Reload")));
  } catch (_) {}
}, 60000);

async function load(main) {
  try { await VIEW_FN[view](main); } catch (e) { if (e.message !== "signed out") main.replaceChildren(el("h1", {}, "Error"), el("div", { class: "msg bad" }, e.message)); }
}

function login() {
  const name = el("input", { placeholder: "name", autocomplete: "username", value: "admin" });
  const pw = el("input", { type: "password", placeholder: "password", autocomplete: "current-password" });
  const msg = el("div", {}, loginMsg ? el("div", { class: "msg bad" }, loginMsg) : null);
  loginMsg = "";
  const go = async () => {
    try { me = await api("POST", "/v1/login", { name: name.value.trim(), password: pw.value }); render(); }
    catch (e) {
      if (e.message === "signed out") return;
      me = null; pw.value = "";
      if (e.code === "not_implemented") showTok();
      msg.replaceChildren(el("div", { class: "msg bad" }, e.code === "not_implemented" ? "This database engine has no user accounts yet. Use an API token." : e.message)); pw.focus();
    }
  };
  // Fallback for PostgreSQL deployments: an API token, held in memory only (a reload signs out).
  const tok = el("input", { type: "password", placeholder: "API token (isk_...)", autocomplete: "off", hidden: true });
  const useTok = async () => {
    token = tok.value.trim();
    try { const m = await api("GET", "/v1/me"); me = m; render(); }
    catch (e) { token = ""; if (e.message !== "signed out") msg.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  };
  tok.addEventListener("keydown", e => { if (e.key === "Enter") useTok(); });
  const useBtn = el("button", { onclick: useTok, hidden: true }, "Use token");
  const link = el("button", { onclick: () => { showTok(); tok.focus(); } }, "Use an API token instead");
  function showTok() { tok.hidden = useBtn.hidden = false; link.hidden = true; }
  for (const i of [name, pw]) i.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  root.append(el("div", { class: "glow-bg" }), el("div", { class: "login" }, el("div", { class: "login-card" }, el("div", { class: "brand" }, mark(), "Pi-Stone Console"),
    el("p", { class: "sub" }, "Sign in with your name and password. On first run the user is admin and the password is in the bootstrap-password file in the server data directory. Change it under Account."),
    name, pw, el("button", { class: "pri", onclick: go }, "Sign in"), el("div", { class: "row" }, link, tok, useBtn), msg)));
  (name.value ? pw : name).focus();
}

// Real runs above risk read need an explicit yes: the free edition has no sandbox (run-safety spec).
function confirmRisk(what) {
  return new Promise(res => {
    const done = v => { m.remove(); res(v); };
    const m = el("div", { class: "modal", role: "dialog", "aria-modal": "true" }, el("div", { class: "card" },
      el("h2", {}, "Run directly on the host?"),
      el("div", { class: "msg warn" }, "This script runs directly on the host. There is no sandbox in the free edition. It may change or damage the system. Test it on a non-production host first."),
      kv({ recipe: what.recipe, hosts: String(what.hosts), phase: what.phase, verified: what.status === "verified" || what.status === "approved" ? "yes (" + what.status + ")" : "NOT VERIFIED (" + what.status + ")" }),
      el("div", { class: "row" }, el("button", { class: "pri", onclick: () => done(true) }, "I understand, run it"), el("button", { onclick: () => done(false) }, "Cancel"))));
    document.body.append(m);
    m.querySelector("button").focus();
  });
}

// Small form dialog. submit gets the field values and may throw; the dialog shows the error and stays open.
function formModal(title, fields, submit, okLabel) {
  return new Promise(res => {
    const inputs = fields.map(f => f.options ? el("select", { "aria-label": f.label }, ...f.options.map(([v, t]) => el("option", { value: v, selected: String(v) === String(f.value) }, t)))
      : el("input", { type: f.type || "text", value: f.value || "", placeholder: f.label, "aria-label": f.label, autocomplete: f.type === "password" ? "new-password" : "off" }));
    const msg = el("div");
    const close = v => { m.remove(); res(v); };
    const go = async () => { try { await submit(inputs.map(i => i.value)); close(true); } catch (e) { msg.replaceChildren(el("div", { class: "msg bad" }, e.message)); } };
    for (const i of inputs) i.addEventListener("keydown", e => { if (e.key === "Enter") go(); else if (e.key === "Escape") close(false); });
    const m = el("div", { class: "modal", role: "dialog", "aria-modal": "true" }, el("div", { class: "card" }, el("h2", {}, title), ...inputs.map((i, k) => el("div", { class: "row" }, i.value ? el("span", { class: "sub" }, fields[k].label) : null, i)), msg,
      el("div", { class: "row" }, el("button", { class: "pri", onclick: go }, okLabel || "Save"), el("button", { onclick: () => close(false) }, "Cancel"))));
    document.body.append(m);
    inputs[0].focus();
  });
}

function drawer(...kids) {
  document.querySelector(".drawer")?.remove();
  const d = el("div", { class: "drawer" }, el("div", { class: "row" }, el("span", { class: "mono" }), el("button", { onclick: () => d.remove() }, "Close")), ...kids);
  document.body.append(d);
  return d;
}
const note = (parent, text, cls) => { parent.querySelector(".note")?.remove(); parent.append(el("div", { class: "msg note " + (cls || "") }, text)); };
// osIcon is a small pictogram of the host's system: window panes (Windows), penguin (Linux), daemon (BSD), apple
// (macOS), a server box for anything else. Drawn here, no logo files.
const OS_ICONS = {
  windows: ["Windows", [["rect", { x: 3, y: 3, width: 8.4, height: 8.4, fill: "#1f8fe5" }], ["rect", { x: 12.6, y: 3, width: 8.4, height: 8.4, fill: "#1f8fe5" }],
    ["rect", { x: 3, y: 12.6, width: 8.4, height: 8.4, fill: "#1f8fe5" }], ["rect", { x: 12.6, y: 12.6, width: 8.4, height: 8.4, fill: "#1f8fe5" }]]],
  linux: ["Linux", [["ellipse", { cx: 12, cy: 12.5, rx: 7, ry: 9, fill: "#262626", stroke: "#8a8a8a", "stroke-width": ".6" }], ["ellipse", { cx: 12, cy: 15, rx: 4.6, ry: 6, fill: "#f4f4f0" }],
    ["circle", { cx: 9.9, cy: 7.8, r: 1.4, fill: "#fff" }], ["circle", { cx: 14.1, cy: 7.8, r: 1.4, fill: "#fff" }], ["circle", { cx: 10.1, cy: 8, r: .65, fill: "#111" }], ["circle", { cx: 13.9, cy: 8, r: .65, fill: "#111" }],
    ["path", { d: "M10.2 9.9h3.6L12 12z", fill: "#f2b705" }], ["ellipse", { cx: 8.6, cy: 21.4, rx: 2.8, ry: 1.3, fill: "#f2b705" }], ["ellipse", { cx: 15.4, cy: 21.4, rx: 2.8, ry: 1.3, fill: "#f2b705" }]]],
  bsd: ["BSD", [["path", { d: "M6.6 8.4 3.6 2.5l5.6 3.7zM17.4 8.4l3-5.9-5.6 3.7z", fill: "#d42a2a" }], ["circle", { cx: 12, cy: 13.5, r: 7.5, fill: "#d42a2a" }],
    ["ellipse", { cx: 9.4, cy: 12, rx: 1.4, ry: 1.8, fill: "#fff" }], ["ellipse", { cx: 14.6, cy: 12, rx: 1.4, ry: 1.8, fill: "#fff" }], ["circle", { cx: 9.7, cy: 12.4, r: .7, fill: "#111" }], ["circle", { cx: 14.3, cy: 12.4, r: .7, fill: "#111" }],
    ["path", { d: "M8.8 16.2q3.2 2.6 6.4 0", fill: "none", stroke: "#fff", "stroke-width": "1.1", "stroke-linecap": "round" }]]],
  macos: ["macOS", [["path", { d: "M12 7.4c-1.3-1-3.6-1.3-5.1.4-1.9 2-1.6 5.8.4 8.9 1 1.5 2.2 2.8 3.3 2.6.6-.1 1-.5 1.4-.5s.8.4 1.4.5c1.1.2 2.3-1.1 3.3-2.6 2-3.1 2.3-6.9.4-8.9-1.5-1.7-3.8-1.4-5.1-.4z", fill: "#a5a5ad" }],
    ["path", { d: "M12.2 6.6c-.1-1.8 1.1-3.4 2.9-3.8.1 1.8-1.1 3.4-2.9 3.8z", fill: "#6cc04a" }]]],
  other: ["Other system", [["rect", { x: 4, y: 3.5, width: 16, height: 7, rx: 1.5, fill: "none", stroke: "#8a8a8a", "stroke-width": "1.4" }],
    ["rect", { x: 4, y: 13.5, width: 16, height: 7, rx: 1.5, fill: "none", stroke: "#8a8a8a", "stroke-width": "1.4" }], ["circle", { cx: 7.5, cy: 7, r: 1, fill: "#5fe08a" }], ["circle", { cx: 7.5, cy: 17, r: 1, fill: "#5fe08a" }]]],
};
function osKind(f) {
  const fam = (f.os_family || "").toLowerCase(), name = (f.os_name || "").toLowerCase();
  if (fam === "windows" || name.includes("windows")) return "windows";
  if (fam === "darwin" || /macos|mac os|darwin/.test(name)) return "macos";
  if (/bsd/.test(fam + " " + name)) return "bsd";
  if (["debian", "rhel", "suse", "alpine", "linux"].includes(fam) || /linux|ubuntu|debian|fedora|centos|red hat|rocky|alma|suse|alpine|arch|mint/.test(name)) return "linux";
  return "other";
}
function osIcon(f) {
  const [label, shapes] = OS_ICONS[osKind(f || {})];
  const title = [label, f && f.os_name !== label ? f.os_name : "", f && f.os_version].filter(Boolean).join(" ");
  return svg("svg", { class: "osi", viewBox: "0 0 24 24", role: "img", "aria-label": title }, svg("title", {}, title), ...shapes.map(([t, a]) => svg(t, a)));
}

// piBadge marks a host where the agent found interactive pi installs (facts.pi); null when there are none.
function piBadge(h) {
  const p = (h.facts && h.facts.pi) || [];
  if (!p.length) return null;
  const vs = [...new Set(p.map(i => i.version || "unknown version"))].join(", ");
  return el("span", { class: "chip", role: "img", "aria-label": "pi installed", title: "pi " + vs + " (" + p.length + (p.length > 1 ? " accounts)" : " account)") }, "π");
}
// piTranscript asks the host for one session transcript and shows it as text. The host may refuse (transcripts off).
async function piTranscript(h, x, d) {
  d.querySelector("[data-pi-transcript]")?.remove();
  const status = el("p", { class: "sub" }, "Asking the host...");
  const box = el("div", { "data-pi-transcript": "" }, el("h2", {}, "Transcript: " + (x.name || x.id.slice(0, 8))),
    el("div", { class: "msg warn" }, "Untrusted, redaction is best effort."), status);
  d.append(box);
  const base = "/v1/hosts/" + encodeURIComponent(h.id) + "/pi/";
  try {
    const c = await api("POST", base + "sessions/" + encodeURIComponent(x.id) + "/fetch", { user: x.user });
    for (let i = 0; i < 400 && box.isConnected; i++) { // about 13 minutes, longer than the order lives
      const t = await api("GET", base + "transcripts/" + encodeURIComponent(c.id));
      if (t.state === "done" || t.state === "failed") {
        status.textContent = t.state === "failed" ? "Refused by the host: " + t.error
          : (t.records || []).length + " records, " + t.redactions + " redacted" + (t.truncated ? ", cut at 4 MiB" : "");
        if (t.records) box.append(el("pre", { class: "log" }, t.records.map(r => JSON.stringify(r)).join("\n")));
        return;
      }
      status.textContent = "Waiting for the host (" + t.state + ")...";
      await new Promise(r => setTimeout(r, 2000));
    }
  } catch (e) { status.textContent = e.message; }
}

// Long tables show PAGE rows with Prev and Next. The page is kept per view and table, so a refresh does not jump back.
// opt.key tells apart two tables with the same columns in one view; opt.more loads older rows from the server when Next
// passes the last loaded page.
const PAGE = 25, pageAt = {};
function table(cols, rows, onclick, opt = {}) {
  const key = view + "|" + (opt.key || cols.join("|")), pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const p = pageAt[key] = Math.min(pageAt[key] || 0, pages - 1);
  const tr = r => el("tr", { class: onclick ? "click" : "", onclick: onclick ? () => Promise.resolve(onclick(r)).catch(e => alert(e.message)) : null }, ...r.cells.map(c => el("td", {}, c)));
  const w = el("div", { class: "tw" }), draw = () => w.replaceWith(table(cols, rows, onclick, opt));
  const go = async n => {
    pageAt[key] = n;
    if (n < pages) return draw();
    try { await opt.more(); } catch (e) { pageAt[key] = p; alert(e.message); } // more redraws the table itself
  };
  w.append(el("table", {}, el("thead", {}, el("tr", {}, ...cols.map(c => el("th", {}, c)))), el("tbody", {}, ...rows.slice(p * PAGE, (p + 1) * PAGE).map(tr))));
  if (pages > 1 || opt.more) w.append(el("div", { class: "pager" },
    el("button", { disabled: p === 0, onclick: () => go(p - 1) }, "‹ Prev"),
    el("span", { class: "sub" }, "Page " + (p + 1) + " of " + pages + (opt.more ? "+" : "") + " · " + rows.length + (opt.more ? "+" : "") + " rows"),
    el("button", { disabled: p === pages - 1 && !opt.more, onclick: () => go(p + 1) }, "Next ›")));
  return w;
}
const kv = obj => el("dl", { class: "kv" }, ...Object.entries(obj).flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));

// ---- views

let ovRange = "24h";
const RANGES = { "24h": "24 hours", "7d": "7 days", "30d": "30 days" }, STEPS = { 3600: "hour", 21600: "6 hours", 86400: "day" };

async function vOverview(main) {
  const [hosts, m] = await Promise.all([apiAll("/v1/hosts"), api("GET", "/v1/metrics?range=" + ovRange)]);
  const count = (a, f) => a.filter(f).length;
  const kpi = (l, v, tone, sub) => el("div", { class: "card kpi k-" + tone }, el("div", { class: "l" }, l), el("div", { class: "v" }, v), sub ? el("div", { class: "sub" }, sub) : null);
  const online = count(hosts.items, h => h.status === "online" && !h.revoked), offline = count(hosts.items, h => h.status === "offline" && !h.revoked);
  const names = Object.fromEntries(hosts.items.map(h => [h.id, h.name]));
  const j = m.jobs, span = RANGES[m.range];
  const seg = el("div", { class: "seg", role: "group", "aria-label": "time range" }, ...Object.entries(RANGES).map(([k, l]) =>
    el("button", { "aria-pressed": String(k === ovRange), onclick: () => { ovRange = k; vOverview(main).catch(e => alert(e.message)); } }, l)));
  const pct = m.success_rate == null ? "n/a" : Math.round(m.success_rate * 100) + "%";
  const dur = [j.failed ? j.failed + " failed" : null, m.duration_seconds ? "median " + secs(m.duration_seconds.p50) + ", p95 " + secs(m.duration_seconds.p95) : null].filter(Boolean).join(", ");
  const recipes = m.recipes.length ? table(["Recipe", "Runs", "Applied", "Failed"], m.recipes.map(r => ({ cells: [r.name, String(r.runs), String(r.applied), r.failed ? pill(String(r.failed), "bad") : "0"] })))
    : el("div", { class: "empty" }, "No recipe runs in the last " + span + ".");
  const changes = m.changes.length ? table(["Finished", "Host", "Recipe"], m.changes.map(c => ({ c, cells: [when(c.finished), names[c.host_id] || el("span", { class: "mono" }, c.host_id), c.recipe] })), r => jobDrawer(r.c.job_id))
    : el("div", { class: "empty" }, "No changes applied in the last " + span + ".");
  const card = (title, n, body) => el("div", { class: "card list" }, el("div", { class: "list-head" }, el("h3", {}, title, n == null ? null : el("span", { class: "n" }, String(n)))), body);
  main.replaceChildren(el("div", { class: "crumb" }, "Fleet"), el("div", { class: "row spread" }, el("h1", {}, "Overview"), seg),
    el("p", { class: "sub" }, "Activity of the last " + span + " from the job history. Refreshes every 10 s."),
    el("div", { class: "grid" },
      kpi("Hosts online", online, "ok"), kpi("Hosts offline", offline, offline ? "warn" : "mut"),
      kpi("Recipe runs", j.runs, "info", j.other ? j.other + " not finished" : null),
      kpi("Changes applied", j.applied, j.applied ? "ok" : "mut", "on " + m.hosts_changed + (m.hosts_changed === 1 ? " host" : " hosts")),
      kpi("Success rate", pct, j.failed ? "bad" : "mut", dur || null), kpi("AI runs", m.ai_runs ?? "n/a", "mut")),
    jobsChart(m),
    el("div", { class: "grid2" }, card("Changes applied", m.changes.length, changes), card("Top recipes", m.recipes.length, recipes)),
    el("div", { class: "grid2" },
      card("Latest jobs", m.latest_jobs.length, jobTable(m.latest_jobs)),
      card("Hosts", hosts.items.length, hostMini(hosts.items.slice(0, 8)))));
}
const secs = v => v < 90 ? Math.round(v) + " s" : v < 5400 ? Math.round(v / 60) + " min" : (v / 3600).toFixed(1) + " h";

// Jobs per bucket of the range, split into succeeded, failed and other; applied changes are part of succeeded.
function jobsChart(m) {
  const bk = m.buckets, H = bk.length;
  const b = { ok: bk.map(x => x.succeeded), bad: bk.map(x => x.failed), info: bk.map(x => x.other) };
  const total = m.jobs.runs, span = RANGES[m.range];
  const W = 1000, T = 280, L = 34, B = 26, pw = W - L - 8, ph = T - B - 14;
  const peak = Math.max(1, ...Object.values(b).flat()), max = Math.ceil(peak / 4) * 4; // whole-number ticks
  const x = i => L + (pw * i) / (H - 1), y = v => 14 + ph - (ph * v) / max;
  const root = svg("svg", { class: "plot", viewBox: "0 0 " + W + " " + T, role: "img", "aria-label": "Jobs per " + STEPS[m.bucket_seconds] + ", last " + span });
  const defs = svg("defs");
  for (const k of ["ok", "bad", "info"]) defs.append(svg("linearGradient", { id: "g-" + k, x1: "0", y1: "0", x2: "0", y2: "1" },
    svg("stop", { offset: "0", class: "st-" + k, "stop-opacity": ".35" }), svg("stop", { offset: "1", class: "st-" + k, "stop-opacity": "0" })));
  root.append(defs);
  for (let g = 0; g <= 4; g++) {
    const v = (max * g) / 4, yy = y(v);
    root.append(svg("line", { class: g ? "grid-l" : "base", x1: L, x2: W - 8, y1: yy, y2: yy }), svg("text", { class: "axis", x: L - 8, y: yy + 4, "text-anchor": "end" }, v));
  }
  const fmt = m.range === "24h" ? { hour: "2-digit", minute: "2-digit" } : { month: "short", day: "numeric" };
  for (const i of [0, Math.round(H / 4), Math.round(H / 2), Math.round((3 * H) / 4), H - 1]) {
    root.append(svg("text", { class: "axis", x: x(i), y: T - 6, "text-anchor": i === 0 ? "start" : i === H - 1 ? "end" : "middle" },
      i === H - 1 ? "now" : new Date(bk[i].start).toLocaleString([], fmt)));
  }
  for (const k of ["info", "ok", "bad"]) {
    const pts = b[k].map((v, i) => x(i).toFixed(1) + "," + y(v).toFixed(1));
    root.append(svg("polygon", { class: "ar", fill: "url(#g-" + k + ")", points: x(0).toFixed(1) + "," + y(0) + " " + pts.join(" ") + " " + x(H - 1).toFixed(1) + "," + y(0) }),
      svg("polyline", { class: "ln " + k, points: pts.join(" ") }));
  }
  const lg = (c, t) => el("span", {}, el("i", { class: "c-" + c }), t);
  return el("div", { class: "card chart" },
    el("div", { class: "chart-head" }, el("div", {}, el("div", { class: "label" }, "Jobs in the last " + span + ", per " + STEPS[m.bucket_seconds]), el("div", { class: "big" }, String(total))),
      el("div", { class: "legend" }, lg("ok", "succeeded " + m.jobs.succeeded + " (" + m.jobs.applied + " applied)"), lg("bad", "failed " + m.jobs.failed), lg("info", "other " + m.jobs.other))),
    total ? root : el("div", { class: "empty" }, "No jobs in the last " + span + "."));
}

function hostMini(hs) {
  return hs.length ? table(["Name", "Status", "Last seen"], hs.map(h => ({ h, cells: [el("span", {}, osIcon(h.facts), h.name, " ", piBadge(h)), pill(h.revoked ? "revoked" : h.status, stateCls(h.revoked ? "revoked" : h.status)), when(h.last_seen)] })), r => hostDrawer(r.h.id))
    : el("div", { class: "empty" }, "No hosts yet. Open Enroll to add one.");
}

function jobTable(items, more) {
  return table(["Job", "Host", "Recipe", "Phase", "State", "Created"], items.map(j => ({ j, cells: [el("span", { class: "mono" }, j.id), el("span", { class: "mono" }, j.host_id), [j.recipe.name + "@" + j.recipe.version, j.scaffold ? el("div", { class: "sub" }, "step " + j.scaffold.step + "/" + j.scaffold.steps + " of " + j.scaffold.name) : null], j.phase + (j.dry_run ? " (dry run)" : ""), pill(j.state, stateCls(j.state)), when(j.created)] })), r => jobDrawer(r.j.id), { more });
}

// Patching: pending updates per host and, with cve.osv on, the CVEs they fix.
async function vPatching(main) {
  const [p, recipes] = await Promise.all([api("GET", "/v1/patching"), apiAll("/v1/recipes")]);
  const o = p.osv, hs = p.hosts, vs = p.vulns, un = p.unfixed || [];
  // The recipes for a host are named after its OS: linux.os.upgrade, freebsd.os.patch-cves. A job runs one recipe, so
  // hosts of different OSes get one button each.
  const osOf = Object.fromEntries(hs.map(h => [h.id, h.host_os || "linux"])), osName = { linux: "Linux", freebsd: "FreeBSD" };
  const recipeFor = (os, action) => recipes.items.find(r => r.name === os + ".os." + action);
  const byOS = ids => ids.reduce((m, id) => ((m[osOf[id]] = m[osOf[id]] || []).push(id), m), {});
  const plan = (r, ids) => { prefill = { recipe: r && r.name, version: r && r.latest_version, phase: "apply", hosts: ids, params: {} }; document.querySelector(".drawer")?.remove(); view = "jobs"; render(); };
  const planBtn = ids => { const g = byOS(ids), oses = Object.keys(g); return oses.map(os => { const r = recipeFor(os, "upgrade") || recipes.items.find(x => /update|upgrade|patch/i.test(x.name));
    return el("button", { style: "white-space:nowrap", onclick: e => { e.stopPropagation(); plan(r, g[os]); }, title: r ? "New job with " + r.name : "New job for these hosts; pick an update recipe" }, oses.length > 1 ? "Plan update (" + (osName[os] || os) + ")…" : "Plan update…"); }); };
  // <os>.os.patch-cves: upgrade only the packages whose pending update fixes a CVE. byHost is host id -> items (name=fixed,
  // or a name on FreeBSD): each host gets its own list, since the fixed versions (and epochs) differ between OS releases.
  const patchBtn = (byHost, label) => {
    const g = byOS(Object.keys(byHost).filter(id => byHost[id].length)), oses = Object.keys(g), pk = id => ({ PACKAGES: [...new Set(byHost[id])].join(" ") });
    const btns = oses.map(os => { const cveRecipe = recipeFor(os, "patch-cves"), ids = g[os];
      return cveRecipe ? el("button", { class: "pri", style: "white-space:nowrap", title: "New job with " + cveRecipe.name + ": " + ids.map(id => pk(id).PACKAGES).join(" | "), onclick: e => { e.stopPropagation();
        prefill = { recipe: cveRecipe.name, version: cveRecipe.latest_version, phase: "apply", hosts: ids, params: ids.length === 1 ? pk(ids[0]) : {}, hostParams: ids.length > 1 ? Object.fromEntries(ids.map(id => [id, pk(id)])) : null };
        document.querySelector(".drawer")?.remove(); view = "jobs"; render(); } }, oses.length > 1 ? label.replace("…", " (" + (osName[os] || os) + ")…") : label) : null; }).filter(Boolean);
    return btns.length ? btns : null;
  };
  const vulnOf = Object.fromEntries(hs.map(h => [h.id, h.vulnerable || []]));
  const rowPatch = v => patchBtn(Object.fromEntries(v.hosts.filter(h => h.fixed_by_update).map(h => { const names = new Set(h.package.split(", ")); return [h.id, (vulnOf[h.id] || []).filter(x => names.has(x.split("=")[0]))]; })), "Patch…");
  const sevCls = s => ({ critical: "bad", high: "bad", medium: "warn", low: "info" }[s] || "mut");
  const days = t => t && !t.startsWith("0001") ? Math.floor((Date.now() - new Date(t)) / 86400e3) : null;
  const kpi = (l, v, tone) => el("div", { class: "card kpi k-" + tone }, el("div", { class: "l" }, l), el("div", { class: "v" }, v));
  const withUpd = hs.filter(h => h.pending).length, sec = hs.reduce((n, h) => n + h.security, 0), kev = [...vs, ...un].filter(v => v.kev).length;
  // OS release support: past its end the release gets no security updates, so package updates stop fixing CVEs
  const upTo = (h, s) => /^\d/.test(s.upgrade) ? h.os.replace(/\s[\d.]+.*$/, "") + " " + s.upgrade : s.upgrade;
  const osCell = h => { const s = h.os_support; return [h.os, !s ? el("div", { class: "sub" }, "support dates unknown")
    : s.status === "ok" ? el("div", { class: "sub" }, "supported until " + s.ends)
    : el("div", {}, pill(s.status === "ended" ? "support ended " + s.ends : "support ends " + s.ends, s.status === "ended" ? "bad" : "warn"), s.upgrade ? el("div", { class: "sub" }, "upgrade to " + upTo(h, s)) : null)]; };
  const few = l => l.slice(0, 5).join(", ") + (l.length > 5 ? " and " + (l.length - 5) + " more" : ""); // the table lists them all
  const eol = hs.filter(h => h.os_support && h.os_support.status === "ended"), ending = hs.filter(h => h.os_support && h.os_support.status === "ending");
  const eolNote = eol.length || ending.length ? el("div", { class: "msg " + (eol.length ? "bad" : "warn") },
    (eol.length ? eol.length + " host" + (eol.length > 1 ? "s run an OS release" : " runs an OS release") + " past the end of its security support (" + few(eol.map(h => h.name + ": " + h.os)) + "). Package updates no longer fix new CVEs there: upgrade the release (Ubuntu: do-release-upgrade, Debian: change the suite and apt full-upgrade, RHEL clones: leapp) or replace the host. " : "")
    + (ending.length ? ending.length + " host" + (ending.length > 1 ? "s" : "") + " lose security support within 6 months (" + few(ending.map(h => h.name + ": " + h.os + " on " + h.os_support.ends)) + ")." : "")) : null;
  const status = !o.enabled
    ? el("div", { class: "msg info" }, "CVE lookups are off. Turn on cve.osv under Settings and restart. The server then sends the names and versions of the hosts' installed packages, and the OS release, to api.osv.dev, and reads the CISA list of known exploited CVEs. The pending updates below come from the hosts' own package lists either way.")
    : o.error ? el("div", { class: "msg warn" }, "Last CVE lookup had errors: " + o.error)
    : el("p", { class: "sub" }, o.synced ? "Installed packages checked " + when(o.synced) + " at OSV.dev (Ubuntu, Debian, AlmaLinux, Rocky Linux; agent 0.8.38+ sends the full list, older agents only pending updates)." : "The first CVE lookup runs about 30 s after the server starts.");
  const rpm = new Set(hs.filter(h => h.manager === "rpm" && !h.lists_updated).map(h => h.id)); // rpm agents before 0.8.50: no pending list
  const hostNote = h => h.fixed_by_update ? h.name : h.candidate ? h.name + " (the pending update does not fix it yet)" : rpm.has(h.id) ? h.name + " (" + h.installed + ")" : h.name + " (" + h.installed + ": no update pending; refresh lists with " + (osOf[h.id] || "linux") + ".os.cve-scan)";
  const cveLink = v => el("a", { class: "link mono", href: v.url && v.url.startsWith("https://") ? v.url : "https://osv.dev/vulnerability/" + encodeURIComponent(v.id), target: "_blank", rel: "noopener noreferrer" }, v.cve || v.id);
  const vulnRows = (l, fixable) => l.map(v => ({ cells: [
    el("span", {}, cveLink(v), v.kev ? " " : "", v.kev ? pill("known exploited", "bad") : null, el("div", { class: "sub" }, v.summary)),
    pill(v.severity, sevCls(v.severity)), el("span", { class: "mono" }, v.source), el("span", { class: "mono", style: "white-space:nowrap" }, v.fixed || "no fix yet"),
    el("span", {}, v.hosts.map(h => fixable ? hostNote(h) : h.name + " (" + h.installed + ")").join(", ")),
    fixable ? rowPatch(v) || planBtn([...new Set(v.hosts.map(h => h.id))]) : ""] }));
  const cves = vs.length ? table(["CVE", "Severity", "Package", "Fixed in", "Hosts", ""], vulnRows(vs, true))
    : el("div", { class: "empty" }, o.enabled ? "No CVE with a fix affects the hosts." : "Turn on cve.osv to see CVEs.");
  const open = un.length ? el("details", { class: "card" }, el("summary", {}, "No fix yet: " + o.unfixed_advisories + " advisories" + (o.unfixed_advisories > un.length ? " (" + un.length + " shown)" : "") + ". Updating does not help until the distribution ships a fix; many are rated low or negligible."),
    table(["CVE", "Severity", "Package", "Fixed in", "Hosts", ""], vulnRows(un, false), null, { key: "unfixed" })) : null;
  const hostDrawerP = h => drawer(el("h2", {}, h.name), kv({ os: h.os, "os support": h.os_support ? h.os_support.status + " (until " + h.os_support.ends + ")" + (h.os_support.upgrade && h.os_support.status !== "ok" ? ", upgrade to " + upTo(h, h.os_support) : "") : "unknown", pending: String(h.pending), security: String(h.security), "package lists": h.lists_updated ? when(h.lists_updated) : "unknown", checked: h.collected ? when(h.collected) : "never" }),
    el("div", { class: "row" }, patchBtn({ [h.id]: vulnOf[h.id] }, "Patch CVEs only (" + vulnOf[h.id].length + ")…"), planBtn([h.id])),
    h.packages.length ? table(["Package", "Installed", "Candidate", ""], h.packages.map(x => ({ cells: [el("span", { class: "mono" }, x.name), el("span", { class: "mono" }, x.installed), el("span", { class: "mono" }, x.candidate), x.security ? pill("security", "bad") : ""] })), null, { key: "pkgs-" + h.id })
      : el("div", { class: "empty" }, "No pending updates."));
  const hosts = table(["Host", "OS", "Packages", "CVEs", "Pending", "Security", "Package lists", "Checked"], hs.map(h => {
    const d = days(h.lists_updated);
    return { h, cells: [el("span", {}, osIcon({ os_name: h.os }), h.name), osCell(h), h.installed ? String(h.installed) : el("span", { class: "sub" }, "-"), [h.cves ? pill(String(h.cves), "warn") : "0", h.cves_unfixed ? el("div", { class: "sub" }, "+" + h.cves_unfixed + " no fix yet") : null], String(h.pending), h.security ? pill(String(h.security), "bad") : "0",
      rpm.has(h.id) ? el("span", { class: "sub" }, "no pending list (rpm agent before 0.8.50)") : d == null ? el("span", { class: "sub" }, h.collected ? "unknown" : "not reported (agent 0.8.35+)") : d > 7 ? pill(d + " days old: run " + (osOf[h.id] || "linux") + ".os.cve-scan", "warn") : when(h.lists_updated),
      h.collected ? when(h.collected) : "never"] };
  }), r => hostDrawerP(r.h));
  main.replaceChildren(el("div", { class: "crumb" }, "Fleet"), el("h1", {}, "Patching"),
    el("p", { class: "sub" }, "Installed packages and pending updates the agents read from each host (dpkg and apt, rpm and dnf, pkg). The agent does not refresh the package lists: the linux.os.cve-scan and freebsd.os.cve-scan recipes do. FreeBSD advisories come from the host's own pkg audit (VuXML), the others from OSV.dev."), status,
    el("div", { class: "grid" }, kpi("Hosts with updates", withUpd + " / " + hs.length, withUpd ? "warn" : "ok"), kpi("Security updates", sec, sec ? "bad" : "mut"),
      kpi("CVEs with a fix", o.enabled ? vs.length : "off", vs.length ? "warn" : "mut"), kpi("Known exploited", o.enabled ? kev : "off", kev ? "bad" : "mut"),
      kpi("OS out of support", eol.length + (ending.length ? " (+" + ending.length + " soon)" : ""), eol.length ? "bad" : ending.length ? "warn" : "ok")),
    eolNote, el("h2", {}, "CVEs"), el("div", { class: "row" }, patchBtn(vulnOf, "Patch CVEs on all hosts…")), cves, open, el("h2", {}, "Hosts"), hosts);
}

let showRevoked = false;
// Host resources: CPU, memory and disk as small bars (SVG: the CSP allows no inline styles), and 24-hour lines.
const pctOf = (used, total) => used && total ? Math.round(used * 100 / total) : null; // used 0: not measured (macOS memory)
const usagePcts = u => u ? [["CPU", u.cpu_percent == null ? null : Math.round(u.cpu_percent)], ["RAM", pctOf(u.mem_used, u.mem_total)], ["Disk", pctOf(u.disk_used, u.disk_total)]] : [];
const levelCls = v => v >= 90 ? "bad" : v >= 75 ? "warn" : "ok";
function usageMeters(h) {
  if (h.status !== "online" || !h.usage) return el("span", { class: "sub" }, "-");
  return el("span", { class: "meters" }, ...usagePcts(h.usage).filter(([, v]) => v != null).map(([k, v]) => el("span", { class: "meter", title: k + " " + v + "%" }, k,
    svg("svg", { width: 36, height: 6, viewBox: "0 0 36 6", "aria-hidden": "true" }, svg("rect", { class: "mtrack", width: 36, height: 6, rx: 3 }), svg("rect", { class: "mfill " + levelCls(v), width: Math.max(1, 0.36 * v), height: 6, rx: 3 })),
    el("span", { class: "mono" }, v + "%"))));
}
const bytes = n => n >= 1 << 30 ? (n / (1 << 30)).toFixed(1) + " GiB" : Math.round(n / (1 << 20)) + " MiB";
function usageLine(points, label, pick) {
  const vs = points.map(pick), W = 300, T = 60;
  const ok = vs.filter(v => v != null);
  if (ok.length < 2) return null;
  const x = i => (W * i) / (vs.length - 1), y = v => T - 2 - ((T - 4) * v) / 100;
  const pts = vs.map((v, i) => v == null ? null : x(i).toFixed(1) + "," + y(v).toFixed(1)).filter(Boolean).join(" ");
  const last = ok[ok.length - 1];
  return el("div", { class: "uchart" }, el("div", { class: "label" }, label + " ", el("b", {}, last + "%"), el("span", { class: "sub" }, "  max " + Math.max(...ok) + "%")),
    svg("svg", { class: "plot", viewBox: "0 0 " + W + " " + T, role: "img", "aria-label": label + " over the last 24 hours" },
      svg("line", { class: "grid-l", x1: 0, x2: W, y1: y(50), y2: y(50) }), svg("polyline", { class: "ln " + levelCls(Math.max(...ok)), points: pts })));
}

async function vHosts(main) {
  const all = (await apiAll("/v1/hosts")).items;
  const hs = showRevoked ? all : all.filter(h => !h.revoked), hidden = all.length - hs.length;
  const tog = el("label", {}, el("input", { type: "checkbox", checked: showRevoked, onchange: e => { showRevoked = e.target.checked; load(main); } }), " show revoked");
  main.replaceChildren(el("h1", {}, "Hosts"), el("p", { class: "sub" }, hs.length + " shown" + (hidden ? ", " + hidden + " revoked hidden" : "") + (hs.some(h => h.status === "pending") ? ", " + hs.filter(h => h.status === "pending").length + " waiting for approval" : "") + ". Click a host to edit it, see facts and run a recipe."),
    el("div", { class: "row" }, el("button", { class: "pri", onclick: () => { view = "enroll"; render(); } }, "Add host"), tog),
    hs.length ? table(["Name", "Status", "OS", "Agent", "Resources", "Last seen", "Labels", ""], hs.map(h => ({ h, cells: [el("span", {}, osIcon(h.facts), h.name, " ", piBadge(h)), pill(h.revoked ? "revoked" : h.status, stateCls(h.revoked ? "revoked" : h.status)), (h.facts.os_name || h.facts.os_family) + " " + h.facts.os_version, h.facts.agent_version, usageMeters(h), when(h.last_seen), labels(h.labels),
    h.revoked || h.status === "pending" ? "" : el("button", { class: "icon", title: "Open a terminal for " + h.name, "aria-label": "Terminal for " + h.name, onclick: e => { e.stopPropagation(); tmOpenHost = h.id; view = "terminal"; render(); } }, termIcon())] })), r => hostDrawer(r.h.id))
      : el("div", { class: "msg mut" }, "No hosts yet. Use Add host."));
}

// Approve or reject (revoke) a host that waits for approval.
function approveRow(h, done, errParent) {
  return el("div", { class: "row" }, el("button", { class: "pri", onclick: async () => {
    try { await api("POST", "/v1/hosts/" + encodeURIComponent(h.id) + "/approve"); done(); } catch (e) { note(errParent, e.message, "bad"); }
  } }, "Approve"), el("button", { class: "danger", onclick: async () => {
    if (!confirm("Reject " + h.name + "? The agent loses access and must enroll again.")) return;
    try { await api("POST", "/v1/hosts/" + encodeURIComponent(h.id) + "/revoke"); done(); } catch (e) { note(errParent, e.message, "bad"); }
  } }, "Reject"));
}

async function hostDrawer(id) {
  const [h, rs] = await Promise.all([api("GET", "/v1/hosts/" + encodeURIComponent(id)), apiAll("/v1/recipes")]);
  const f = h.facts;
  const d = drawer(el("h1", {}, osIcon(f), h.name), pill(h.revoked ? "revoked" : h.status, stateCls(h.revoked ? "revoked" : h.status)),
    kv({ id: h.id, "last seen": when(h.last_seen), os: [f.os_family, f.os_name, f.os_version].filter(Boolean).join(" "), arch: f.arch, kernel: f.kernel, "package manager": f.package_manager, init: f.init_system,
      runtimes: Object.entries(f.runtimes || {}).map(([k, v]) => el("span", { class: "chip" }, k + " " + v)), agent: f.agent_version, fingerprint: el("span", { class: "mono" }, f.fingerprint), labels: labels(h.labels) }));
  if (f.pi && f.pi.length) d.append(el("h2", {}, "pi"), el("p", { class: "sub" }, "Interactive pi installs the agent found. Names only; keys and session content stay on the host."),
    table(["Account", "Version", "Providers", "Packages", "Sessions", "Last session", "Notes"], f.pi.map(i => ({ cells: [el("span", { class: "mono" }, i.user),
      [i.version || "unknown", i.drift ? pill("drift", "warn") : null], (i.providers || []).map(p => el("span", { class: "chip" }, p)), (i.packages || []).map(p => el("span", { class: "chip" }, p)),
      String(i.sessions), i.last_session ? when(i.last_session) : "", [i.managed_provider ? "panel gateway" : "", i.auth_file ? " own login" : "", ...(i.warnings || []).map(w => pill(w, "warn"))]] })), null, { key: "pi-" + h.id }));
  if (f.pi && f.pi.length) api("GET", "/v1/hosts/" + encodeURIComponent(h.id) + "/pi/sessions").then(r => {
    const ss = r.items.slice(0, 50);
    if (!ss.length) return;
    const tools = t => Object.entries(t || {}).sort((a, b) => b[1] - a[1]).map(([k, v]) => k + " " + v).join(", ");
    d.querySelector("[data-pi-sessions]")?.remove();
    d.append(el("div", { "data-pi-sessions": "" }, el("h2", {}, "pi sessions"), el("p", { class: "sub" }, "Metadata only, newest first" + (r.items.length > 50 ? " (50 of " + r.items.length + ")" : "") + ". Text the session holds stays on the host."),
      table(["Last", "Account", "Session", "Folder", "Models", "Tokens in / out", "Cost", "Tool calls", ""], ss.map(x => ({ cells: [when(x.last), el("span", { class: "mono" }, x.user),
        [x.name || el("span", { class: "mono" }, x.id.slice(0, 8)), x.partial ? pill("partial", "warn") : null], el("span", { class: "mono" }, x.cwd || ""), (x.models || []).map(m => el("span", { class: "chip" }, m)),
        x.input_tokens + " / " + x.output_tokens, x.cost ? "$" + x.cost.toFixed(4) : "", tools(x.tools), el("button", { onclick: () => piTranscript(h, x, d) }, "Transcript")] })), null, { key: "pis-" + h.id })));
  }).catch(() => {}); // no sessions reported, or a store without them (501)
  if (h.usage) {
    const u = h.usage, res = el("div");
    d.append(el("h2", {}, "Resources"), kv({ cpu: (u.cpu_percent == null ? "-" : Math.round(u.cpu_percent) + "%") + (u.cpus ? " of " + u.cpus + " CPUs" : ""), load: u.load1.toFixed(2),
      memory: u.mem_used ? bytes(u.mem_used) + " of " + bytes(u.mem_total) : u.mem_total ? bytes(u.mem_total) + " total" : "-", disk: u.disk_total ? bytes(u.disk_used) + " of " + bytes(u.disk_total) + " (/)" : "-",
      up: u.uptime_seconds ? secs(u.uptime_seconds) : "-", as: when(h.last_seen) }), res);
    api("GET", "/v1/hosts/" + encodeURIComponent(h.id) + "/usage").then(r => {
      const ps = r.items, lines = [usageLine(ps, "CPU", p => p.cpu_percent == null ? null : Math.round(p.cpu_percent)), usageLine(ps, "RAM", p => pctOf(p.mem_used, p.mem_total)), usageLine(ps, "Disk", p => pctOf(p.disk_used, p.disk_total))].filter(Boolean);
      res.replaceChildren(lines.length ? el("div", { class: "ucharts" }, ...lines) : el("p", { class: "sub" }, "Charts appear after a few readings (one point per 5 minutes, kept for 24 hours since the server started)."));
    }).catch(() => {});
  }
  const agentLog = el("div");
  d.append(agentLog);
  api("GET", "/v1/hosts/" + encodeURIComponent(h.id) + "/agent-log").then(r => {
    if (!r.items.length) return;
    agentLog.replaceChildren(el("h2", {}, "Agent warnings and errors"), el("p", { class: "sub" }, "Newest first, kept by the server since its last start (" + r.items.length + ")."),
      el("div", { class: "log" }, r.items.slice(0, 30).map(l => when(l.time) + "  " + l.level + "  " + l.msg + (l.attrs ? "  " + l.attrs : "")).join("\n")));
  }).catch(() => {});
  const url = "/v1/hosts/" + encodeURIComponent(h.id);
  const nameIn = el("input", { value: h.name, maxlength: 100, "aria-label": "name" }), labIn = el("input", { value: labelText(h.labels), placeholder: "env=prod, role=web", "aria-label": "labels" });
  const notesIn = el("textarea", { rows: 3, placeholder: "notes", "aria-label": "notes" });
  notesIn.value = h.notes || "";
  d.append(el("h2", {}, "Edit"), el("div", { class: "row" }, nameIn), el("div", { class: "row" }, labIn), notesIn,
    el("div", { class: "row" }, el("button", { class: "pri", onclick: async () => {
      try { await api("PATCH", url, { name: nameIn.value, labels: parseLabels(labIn.value), notes: notesIn.value }); note(d, "Saved.", "ok"); load(document.getElementById("main")); } catch (e) { note(d, e.message, "bad"); }
    } }, "Save")));
  if (h.status === "pending") {
    d.append(el("h2", {}, "Waiting for approval"), el("div", { class: "msg warn" }, "This host enrolled with a link that needs approval. It gets no jobs until you approve it."),
      approveRow(h, () => { d.remove(); render(); }, d));
    return;
  }
  if (h.revoked) {
    d.append(el("div", { class: "row" }, el("button", { class: "danger", onclick: async () => {
      if (!confirm("Delete " + h.name + "? Its jobs and audit entries stay.")) return;
      try { await api("DELETE", url); d.remove(); render(); } catch (e) { note(d, e.message, "bad"); }
    } }, "Delete host")));
    return;
  }
  const rec = el("select", {}, ...rs.items.map(r => el("option", { value: r.name + "|" + r.latest_version }, recLabel(r))));
  const phase = el("select", {}, ...["check", "apply", "verify", "rollback"].map(p => el("option", {}, p)));
  const dry = el("input", { type: "checkbox", checked: true });
  const params = el("textarea", { rows: 3, placeholder: '{"name": "value"}' });
  d.append(el("h2", {}, "Run a recipe"), el("div", { class: "row" }, rec, phase, el("label", {}, dry, " dry run")), params,
    el("div", { class: "row" }, el("button", { class: "pri", onclick: async () => {
      try {
        const [name, version] = rec.value.split("|");
        const body = { recipe: name, version: Number(version), hosts: [h.id], phase: phase.value, dry_run: dry.checked, params: params.value.trim() ? JSON.parse(params.value) : {} };
        let r;
        try { r = await api("POST", "/v1/jobs", body); }
        catch (e) {
          if (e.code !== "ack_required") throw e;
          const meta = rs.items.find(x => x.name === name);
          if (!await confirmRisk({ recipe: name + "@" + version, hosts: 1, phase: phase.value, status: meta ? meta.status : "unknown" })) return;
          r = await api("POST", "/v1/jobs", { ...body, ack_risk: true, ack_via: "dashboard" });
        }
        jobDrawer(r.jobs[0].id);
      } catch (e) { note(d, e.message, "bad"); }
    } }, "Create job"), el("button", { class: "danger", onclick: async () => {
      if (!confirm("Revoke " + h.name + "? The agent loses access and must enroll again.")) return;
      try { await api("POST", "/v1/hosts/" + encodeURIComponent(h.id) + "/revoke"); d.remove(); render(); } catch (e) { note(d, e.message, "bad"); }
    } }, "Revoke host")));
}

// download hands the browser a text file to save.
function download(name, text) {
  const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: "application/yaml" })), download: name });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// splitYamlDocs splits a file of several recipes at the "---" lines between YAML documents.
const splitYamlDocs = text => text.split(/^---[ \t\r]*$/m).filter(d => d.replace(/^\s*#.*$/gm, "").trim()); // drop empty or comment-only parts

// recLabel names a recipe or scaffold in a picker. The status stays last: schedule() reads it from the text.
const recLabel = r => (r.kind ? "[scaffold] " : "") + r.name + "@" + r.latest_version + " (" + r.status + ")";

async function vRecipes(main) {
  const rs = (await apiAll("/v1/recipes")).items, msg = el("div");
  // Import: each document of each file is stored like a saved edit (PUT /v1/recipes), as a new draft version.
  const pick = el("input", { type: "file", accept: ".yaml,.yml,application/yaml,text/yaml", multiple: true, hidden: true, onchange: async () => {
    const out = [];
    for (const f of pick.files) {
      const docs = splitYamlDocs(await f.text());
      for (const [i, d] of docs.entries()) {
        const where = f.name + (docs.length > 1 ? " #" + (i + 1) : "");
        try { const r = await api("PUT", "/v1/recipes", d, true); out.push(el("div", {}, where + ": " + r.name + " v" + r.version + " (" + r.status + ")")); }
        catch (e) { out.push(el("div", { class: "msg bad" }, where + ": " + e.message)); }
      }
    }
    pick.value = "";
    await vRecipes(main);
    main.querySelector(".imported")?.replaceChildren(el("div", { class: "msg info" }, el("b", {}, "Import"), ...out));
  } });
  const exportAll = async () => {
    const docs = [];
    for (const r of rs) docs.push((await api("GET", "/v1/recipes/" + encodeURIComponent(r.name))).yaml.replace(/\n*$/, "\n"));
    download("pi-stone-recipes.yaml", docs.join("---\n"));
  };
  const dl = r => el("button", { title: "Save the latest version as a YAML file", onclick: e => { e.stopPropagation();
    api("GET", "/v1/recipes/" + encodeURIComponent(r.name)).then(x => download(r.name + "-v" + x.version + ".recipe.yaml", x.yaml)).catch(err => msg.replaceChildren(el("div", { class: "msg bad" }, err.message))); } }, "Download");
  main.replaceChildren(el("h1", {}, "Recipes"), el("p", { class: "sub" }, "Notebook recipes as YAML. A saved edit is a new draft version. Only verified or approved versions run on production hosts. A scaffold lists recipes that run one after another on each host: a step starts when the one before succeeded, and a failed step cancels the rest. Import stores each recipe or scaffold in a YAML file (several in one file split by ---) as a new draft version. Download saves the latest version of one recipe; Download all saves every one in one file. Built-in names start with the OS they run on (linux.os.upgrade)."),
    el("div", { class: "row" }, el("button", { class: "pri", onclick: () => recipeDrawer(null) }, "New recipe"), el("button", { onclick: () => recipeDrawer(null, NEW_SCAFFOLD) }, "New scaffold"),
      el("button", { onclick: () => pick.click() }, "Import YAML files…"), rs.length ? el("button", { onclick: () => exportAll().catch(e => msg.replaceChildren(el("div", { class: "msg bad" }, e.message))) }, "Download all (one file)") : null, pick),
    el("div", { class: "imported" }), msg,
    table(["Name", "Kind", "Latest", "Status", ""], rs.map(r => ({ r, cells: [r.name, r.kind ? "scaffold" : "recipe", "v" + r.latest_version, pill(r.status, stateCls(r.status)), dl(r)] })), r => recipeDrawer(r.r.name)));
}

const NEW_RECIPE = `apiVersion: pi-stone/v1
kind: Recipe
metadata:
  name: my-recipe
spec:
  kind: demo.hello
  risk: read
  idempotent: true
  params:
    NAME: { type: string, default: world }
  cells:
    - id: prompt
      type: markdown
      source: |
        Say what this recipe does, when to use it and when not to.
    - id: apply
      type: code
      runtime: bash
      os: [linux, darwin]
      phase: apply
      source: |
        : "\${PARAMETER_DRY_RUN:=False}"
        echo "hello \${PARAMETER_NAME}"
`;
const NEW_SCAFFOLD = `apiVersion: pi-stone/v1
kind: Scaffold
metadata:
  name: my-scaffold
spec:
  cells:
    - id: prompt
      type: markdown
      source: |
        Say what this scaffold sets up. Its steps run in this order on each host.
  # Each step runs a recipe: version 0 or none is the latest, phase check keeps a step to its check cells, params
  # fixes values. Parameters given to the job go to every step whose recipe takes them.
  steps:
    - recipe: my-recipe
      params: { NAME: world }
`;
async function recipeDrawer(name, seed) {
  const r = name ? await api("GET", "/v1/recipes/" + encodeURIComponent(name)) : { yaml: seed || NEW_RECIPE, status: "new", cells: [] };
  const ta = el("textarea", { rows: 22, spellcheck: "false" }); ta.value = r.yaml;
  const d = drawer(el("h1", {}, name ? name + " v" + r.version : /^kind:\s*Scaffold/m.test(r.yaml) ? "New scaffold" : "New recipe"), pill(r.status, stateCls(r.status)), ta,
    el("div", { class: "row" }, el("button", { class: "pri", onclick: async () => {
      try { const s = await api("PUT", "/v1/recipes", ta.value, true); d.remove(); render(); recipeDrawer(s.name); } catch (e) { note(d, e.message, "bad"); }
    } }, "Save as new version")));
  if (name) {
    // Clone: a new recipe with a new name from this version's YAML. Save it to create it.
    d.querySelectorAll(".row")[1].append(el("button", { onclick: () => download(name + "-v" + r.version + ".recipe.yaml", r.yaml) }, "Download YAML"), el("button", { onclick: () => {
      const y = ta.value.replace(/(metadata:\s*(?:\{\s*)?(?:\n\s*)?name:\s*)([^\s,}]+)/, "$1$2-copy");
      d.remove(); recipeDrawer(null, y);
    } }, "Clone"), el("button", { class: "danger", onclick: async () => {
      if (!confirm("Delete recipe " + name + " with all its versions? Jobs that ran it stay in the history.")) return;
      try { await api("DELETE", "/v1/recipes/" + encodeURIComponent(name)); d.remove(); render(); } catch (e) { note(d, e.message, "bad"); }
    } }, "Delete recipe"));
    const to = el("select", {}, ...["candidate", "verified", "approved", "deprecated"].map(p => el("option", {}, p)));
    d.append(el("h2", {}, "Promote this version"), el("div", { class: "row" }, to, el("button", { onclick: async () => {
      try { await api("POST", "/v1/recipes/" + encodeURIComponent(name) + "/versions/" + r.version + "/promote", { to: to.value }); d.remove(); render(); recipeDrawer(name); } catch (e) { note(d, e.message, "bad"); }
    } }, "Promote")), el("h2", {}, "Cells"), ...r.cells.map(c => el("div", {}, el("span", { class: "chip" }, c.id), " ", el("span", { class: "mono" }, c.sha256.slice(0, 16) + "..."))));
  }
}

let jobState = "", prefill = null; // prefill: set by Re-run in the job drawer, read once by the form
const REPEATS = [["0", "once"], ["60", "every hour"], ["1440", "every day"], ["10080", "every week"]];
const repeatText = m => ({ 60: "every hour", 1440: "every day", 10080: "every week" })[m] || (m ? "every " + m + " min" : "once");

// Scheduled jobs: when they run next, what happened last, pause or delete.
function scheduleTable(items, names, again) {
  const act = x => el("span", { class: "row" },
    el("button", { title: "Make the jobs now; the next planned run stays", onclick: async () => {
      try { const r = await api("POST", "/v1/schedules/" + encodeURIComponent(x.id) + "/run"); again(); alert("Started " + r.jobs.length + " job(s) from " + x.name + ". They are in the Jobs list below."); } catch (e) { alert(e.message); again(); } } }, "Run now"),
    el("button", { onclick: () => editSchedule(x, again) }, "Edit"),
    x.done ? "" : el("button", { onclick: async () => { try { await api("PATCH", "/v1/schedules/" + encodeURIComponent(x.id), { enabled: !x.enabled }); again(); } catch (e) { alert(e.message); } } }, x.enabled ? "Pause" : "Resume"),
    el("button", { class: "danger", onclick: async () => { if (!confirm("Delete schedule " + x.name + "?")) return; try { await api("DELETE", "/v1/schedules/" + encodeURIComponent(x.id)); again(); } catch (e) { alert(e.message); } } }, "Delete"));
  return table(["Name", "Recipe", "Hosts", "Next run", "Repeat", "Last run", "State", ""], items.map(x => ({ cells: [x.name,
    x.recipe + "@" + x.version + " " + x.phase + (x.dry_run ? " (dry run)" : ""), x.all_hosts ? "all hosts that fit" : x.hosts.map(h => names[h] || h).join(", "),
    x.enabled ? when(x.next) : "-", repeatText(x.every_minutes),
    x.last_run && !x.last_run.startsWith("0001") ? [when(x.last_run), x.last_error ? el("div", { class: "msg bad" }, x.last_error) : null] : "never",
    x.done ? pill("done", "mut") : x.enabled ? pill("waiting", "info") : pill("paused", "warn"), act(x)] })));
}

// editSchedule changes the name, next run and repeat. The recipe, hosts and phase stay: make a new schedule for those.
function editSchedule(x, again) {
  const local = t => new Date(new Date(t) - new Date(t).getTimezoneOffset() * 60000).toISOString().slice(0, 16); // datetime-local wants local time
  const was = local(x.next), reps = REPEATS.some(([v]) => Number(v) === x.every_minutes) ? REPEATS : [...REPEATS, [x.every_minutes, repeatText(x.every_minutes)]];
  return formModal("Edit schedule " + x.name, [{ label: "name", value: x.name }, { label: "next run", type: "datetime-local", value: was }, { label: "repeat", options: reps, value: x.every_minutes }],
    async ([name, next, every]) => {
      const b = { name, every_minutes: Number(every) };
      if (next !== was) { // only a changed time is sent: the old one of a paused schedule may be past
        const at = new Date(next);
        if (isNaN(at)) throw new Error("The date and time are not valid.");
        b.at = at.toISOString().replace(/\.\d+Z$/, "Z");
      }
      await api("PATCH", "/v1/schedules/" + encodeURIComponent(x.id), b);
      again();
    });
}

async function vJobs(main) {
  const [hs, rs] = await Promise.all([apiAll("/v1/hosts"), apiAll("/v1/recipes")]);
  const list = el("div");
  let loaded = 1; // server pages shown; a refresh reloads all of them so the rows stay in place
  const refreshList = async () => {
    try {
      let js = [], cursor = "";
      for (let i = 0; i < loaded && (i === 0 || cursor); i++) {
        const r = await api("GET", "/v1/jobs?order=desc&limit=200" + (jobState ? "&state=" + jobState : "") + (cursor ? "&cursor=" + cursor : ""));
        js = js.concat(r.items); cursor = r.next_cursor || "";
      }
      list.replaceChildren(js.length ? jobTable(js, cursor ? () => { loaded++; return refreshList(); } : null) : el("div", { class: "msg mut" }, "No jobs."));
    } catch (e) { if (e.message !== "signed out") list.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  };
  const names = Object.fromEntries(hs.items.map(h => [h.id, h.name])), sched = el("div");
  const refreshSched = async () => {
    try {
      const sc = (await api("GET", "/v1/schedules")).items;
      sched.replaceChildren(sc.length ? scheduleTable(sc, names, () => { refreshSched(); refreshList(); }) : el("div", { class: "msg mut" }, "Nothing scheduled."));
    } catch (e) { if (e.message !== "signed out") sched.replaceChildren(el("div", { class: "msg mut" }, e.code === "not_implemented" ? "This database engine has no schedules yet." : e.message)); }
  };
  const sel = el("select", { "aria-label": "state", onchange: () => { jobState = sel.value; refreshList(); } }, ...["", "queued", "dispatched", "running", "succeeded", "failed", "rejected", "expired", "cancelled"].map(s => el("option", { value: s, selected: s === jobState }, s || "all states")));
  main.replaceChildren(el("h1", {}, "Jobs"), newJobForm(hs.items.filter(h => !h.revoked), rs.items, () => { refreshList(); refreshSched(); }), el("h2", {}, "Scheduled jobs"), sched, el("h2", {}, "Jobs"), el("div", { class: "row" }, sel), list);
  await Promise.all([refreshList(), refreshSched()]);
  autoRefresh(() => { if (!main.isConnected) clearInterval(timer); else if (!document.querySelector(".drawer")) { refreshList(); refreshSched(); } }); // only the lists: the form keeps its state
}

// New job: pick hosts and a recipe, preview which hosts will run, then dry run or run.
function newJobForm(hosts, recipes, onCreated) {
  const pf = prefill; prefill = null;
  const rec = el("select", { "aria-label": "recipe" }, ...recipes.map(r => el("option", { value: r.name + "|" + r.latest_version }, recLabel(r))));
  const phase = el("select", { "aria-label": "phase" }, ...["check", "apply"].map(p => el("option", {}, p)));
  const ptxt = el("textarea", { rows: 2, placeholder: '{"name": "value"}', "aria-label": "parameters" });
  if (pf && pf.recipe) { // Patching prefills only hosts when no update recipe is known
    const key = pf.recipe + "|" + pf.version;
    if (![...rec.options].some(o => o.value === key)) rec.append(el("option", { value: key }, pf.recipe + "@" + pf.version));
    rec.value = key; phase.value = pf.phase;
    const shown = Object.fromEntries(Object.entries(pf.params || {}).filter(([, v]) => v !== "***")); // secret values are never filled in
    if (Object.keys(shown).length) ptxt.value = JSON.stringify(shown);
  }
  const per = pf && pf.hostParams; // from Patching: each host its own PACKAGES, so one job per host
  if (per) ptxt.placeholder = "each host gets its own PACKAGES from Patching; parameters typed here go to other hosts";
  const picked = new Set(pf ? pf.hosts : []);
  const out = el("div"), count = el("span", { class: "sub" });
  const changed = () => { count.textContent = picked.size + " selected"; out.replaceChildren(); };
  const q = el("input", { placeholder: "filter hosts by name, label or os", "aria-label": "filter hosts" });
  const rows = hosts.map(h => {
    const cb = el("input", { type: "checkbox", checked: picked.has(h.id), "aria-label": "select " + h.name, onchange: () => { if (cb.checked) picked.add(h.id); else picked.delete(h.id); changed(); } });
    const os = [h.facts.os_name || h.facts.os_family, h.facts.os_version].filter(Boolean).join(" ");
    return { h, cb, row: el("label", { class: "pickrow" }, cb, el("span", {}, osIcon(h.facts), h.name), pill(h.status, stateCls(h.status)), el("span", { class: "sub" }, os), ...labels(h.labels)), text: (h.name + " " + labelText(h.labels) + " " + os).toLowerCase() };
  });
  q.addEventListener("input", () => { const v = q.value.trim().toLowerCase(); for (const r of rows) r.row.hidden = !r.text.includes(v); });
  const setShown = on => { for (const r of rows) if (!r.row.hidden) { r.cb.checked = on; if (on) picked.add(r.h.id); else picked.delete(r.h.id); } changed(); };
  count.textContent = picked.size + " selected";

  const request = dry => {
    if (!picked.size) throw new Error("Select at least one host.");
    const [name, version] = rec.value.split("|");
    return { recipe: name, version: Number(version), hosts: [...picked], phase: phase.value, dry_run: dry, params: ptxt.value.trim() ? JSON.parse(ptxt.value) : {} };
  };
  async function preview(dry) {
    try {
      const b = request(dry), p = await api("POST", "/v1/jobs/plan", b), ok = p.hosts.filter(r => r.will_run);
      out.replaceChildren(el("h3", {}, (dry ? "Dry run" : "Run") + ": " + ok.length + " of " + p.hosts.length + " hosts will run"),
        p.steps ? el("ol", { class: "sub" }, ...p.steps.map(x => el("li", {}, x.recipe + "@" + x.version + " (" + x.status + ", " + x.risk + ", " + x.phase + ")"))) : null,
        table(["Host", "Result", "Cells"], p.hosts.map(r => ({ cells: [r.name || r.host_id, r.will_run ? pill("will run", "ok") : pill(r.reason, "warn"), String(r.cells)] }))),
        el("div", { class: "row" }, ok.length ? el("button", { class: dry ? "pri" : "danger", onclick: () => create(b, p, ok) }, dry ? "Create " + ok.length + " dry run job(s)" : "Run on " + ok.length + " host(s)") : null,
          el("button", { onclick: () => out.replaceChildren() }, "Cancel")));
    } catch (e) { out.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  }
  async function create(b, p, ok) {
    const jobs = [];
    try {
      const each = per && b.recipe === pf.recipe; // another recipe picked: the PACKAGES lists do not apply to it
      const bodies = each ? ok.map(r => ({ ...b, hosts: [r.host_id], params: per[r.host_id] || b.params })) : [{ ...b, hosts: ok.map(r => r.host_id) }];
      const post = async extra => { for (const body of bodies) jobs.push(...(await api("POST", "/v1/jobs", { ...body, ...extra })).jobs); };
      try { await post({}); }
      catch (e) {
        if (e.code !== "ack_required" || jobs.length) throw e;
        if (!await confirmRisk({ recipe: p.recipe + "@" + p.version, hosts: ok.length, phase: b.phase, status: p.status })) return;
        await post({ ack_risk: true, ack_via: "dashboard" });
      }
      out.replaceChildren(el("div", { class: "msg ok" }, "Created " + jobs.length + " job(s)."), el("div", { class: "row" }, ...jobs.map(j => el("button", { onclick: () => jobDrawer(j.id) }, j.id))));
      onCreated();
    } catch (e) { out.replaceChildren(el("div", { class: "msg bad" }, e.message + (jobs.length ? " (" + jobs.length + " job(s) were created before: " + jobs.map(j => j.id).join(", ") + ")" : ""))); if (jobs.length) onCreated(); }
  }
  // Schedule: the same job later, once or repeating. The server makes the jobs when the time comes.
  const whenIn = el("input", { type: "datetime-local", "aria-label": "schedule time" });
  const rep = el("select", { "aria-label": "repeat" }, ...REPEATS.map(([v, t]) => el("option", { value: v }, t)));
  const sdry = el("input", { type: "checkbox", "aria-label": "dry run" });
  async function schedule() {
    try {
      if (!whenIn.value) throw new Error("Pick the date and time to run at.");
      if (per && rec.value.split("|")[0] === pf.recipe && !ptxt.value.trim()) throw new Error("Each host has its own PACKAGES here, and a schedule takes one list: run it now, or enter the parameters to schedule.");
      const at = new Date(whenIn.value);
      if (isNaN(at)) throw new Error("The date and time are not valid.");
      const b = { ...request(sdry.checked), at: at.toISOString().replace(/\.\d+Z$/, "Z"), every_minutes: Number(rep.value) };
      let r;
      try { r = await api("POST", "/v1/schedules", b); }
      catch (e) {
        if (e.code !== "ack_required") throw e;
        const status = (rec.options[rec.selectedIndex].text.match(/\((\w+)\)$/) || [])[1] || "";
        if (!await confirmRisk({ recipe: b.recipe + "@" + b.version, hosts: b.hosts.length, phase: b.phase, status })) return;
        r = await api("POST", "/v1/schedules", { ...b, ack_risk: true, ack_via: "dashboard" });
      }
      out.replaceChildren(el("div", { class: "msg ok" }, "Scheduled " + r.name + ": first run " + when(r.next) + (r.every_minutes ? ", then " + repeatText(r.every_minutes) : ", once") + "."));
      onCreated();
    } catch (e) { out.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  }
  return el("details", { class: "card newjob", open: !!pf }, el("summary", {}, "New job"),
    el("div", { class: "row" }, rec, phase), ptxt,
    el("div", { class: "row" }, q, el("button", { onclick: () => setShown(true) }, "Select shown"), el("button", { onclick: () => setShown(false) }, "Clear"), count),
    hosts.length >= 200 ? el("div", { class: "msg warn" }, "Only the first 200 hosts are listed. Use pi-stonectl for the rest.") : null,
    rows.length ? el("div", { class: "pick" }, ...rows.map(r => r.row)) : el("div", { class: "msg mut" }, "No hosts to pick."),
    el("div", { class: "row" }, el("button", { class: "pri", onclick: () => preview(true) }, "Dry run"), el("button", { class: "danger", onclick: () => preview(false) }, "Run")),
    el("h3", {}, "Or schedule it"), el("div", { class: "row" }, whenIn, rep, el("label", {}, sdry, " dry run"), el("button", { onclick: schedule }, "Schedule")),
    el("div", { class: "sub" }, "Uses the recipe version, phase, parameters and hosts chosen above. Secret parameters cannot be scheduled. The recipe must still be verified when the time comes."), out);
}

// ---- AI tasks: order a pi run on a host, follow its transcript, see token use.

let aiHost = "";
async function vAI(main) {
  const [opt, hs] = await Promise.all([api("GET", "/v1/ai-runs/options"), apiAll("/v1/hosts")]);
  const list = el("div");
  const refresh = async () => {
    try {
      const rs = (await api("GET", "/v1/ai-runs?limit=200")).items /* shortcut: the newest 200 runs, the API has no cursor yet */, name = Object.fromEntries(hs.items.map(h => [h.id, h.name]));
      list.replaceChildren(rs.length ? table(["Run", "Host", "Model", "State", "Records", "Started by", "Created"],
        rs.map(r => ({ id: r.id, cells: [r.id, name[r.host_id] || r.host_id, r.model, pill(r.state, stateCls(r.state)), String(r.events) + (r.truncated ? " (cut)" : ""), r.created_by, when(r.created)] })), r => aiDrawer(r.id, refresh)) : el("div", { class: "msg mut" }, "No AI runs yet."));
    } catch (e) { if (e.message !== "signed out") list.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  };
  const usage = el("div");
  main.replaceChildren(el("h1", {}, "AI tasks"), el("p", { class: "sub" }, "Ask the pi agent on one host to look into something. It can read the host facts and the recipes, and it can propose a check or a change that you approve before anything runs."));
  if (!opt.enabled) main.append(el("div", { class: "msg warn" }, "The LLM gateway is not configured on this server, so runs cannot start."));
  else {
    const ready = hs.items.filter(h => !h.revoked && h.status === "online");
    const host = el("select", { "aria-label": "host" }, ...ready.map(h => el("option", { value: h.id, selected: h.id === aiHost }, h.name)));
    const model = el("select", { "aria-label": "model" }, ...opt.models.map(m => el("option", { value: m }, (opt.names && opt.names[m]) ? opt.names[m] + " (" + m + ")" : m)));
    const prompt = el("textarea", { rows: 4, maxlength: String(opt.prompt_max), placeholder: "What should the agent look into?", "aria-label": "prompt" });
    const draft = el("input", { type: "checkbox", "aria-label": "convert the result to a recipe" });
    const out = el("div");
    const go = el("button", { class: "pri", onclick: async () => {
      try {
        if (!host.value) throw new Error("No online host to run on.");
        const r = await api("POST", "/v1/ai-runs", { host_id: host.value, model: model.value, prompt: prompt.value, recipe_draft: draft.checked });
        aiHost = host.value; prompt.value = ""; out.replaceChildren(); refresh(); aiDrawer(r.id, refresh);
      } catch (e) { out.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
    } }, "Start");
    main.append(el("div", { class: "card" }, el("div", { class: "row" }, host, model), prompt, el("div", { class: "row" }, el("label", { title: "The model may hand you a recipe for what it did. You read it and save it, or discard it. Nothing runs by itself." }, draft, " Convert to recipe (the model may offer a recipe to save)")), el("div", { class: "row" }, go), out));
  }
  main.append(el("h2", {}, "Runs"), list, el("h2", {}, "Token use"), usage);
  await refresh();
  api("GET", "/v1/usage?limit=1").then(u => {
    const rows = Object.entries(u.totals.by_model || {}).map(([m, t]) => ({ cells: [m, String(t.requests), String(t.input_tokens), String(t.output_tokens)] }));
    usage.replaceChildren(rows.length ? table(["Model", "Requests", "Input tokens", "Output tokens"], rows) : el("div", { class: "msg mut" }, "Nothing used yet."));
  }).catch(e => { if (e.message !== "signed out") usage.replaceChildren(el("div", { class: "msg mut" }, e.code === "not_implemented" ? "This database engine keeps no usage yet." : e.message)); });
  autoRefresh(() => { if (!main.isConnected) clearInterval(timer); else if (!document.querySelector(".drawer")) refresh(); });
}

// The transcript is read by people: the model's answer is plain text, what it did (tool calls) and what it thought sit in
// closed <details> blocks you open with the triangle, and the bookkeeping records go into one closed block at the end.
// Records are model and VM output, so they are only ever added as text, never as HTML.
function aiCut(s, n) { return s.length > n ? s.slice(0, n) + "\n… (cut, " + (s.length - n) + " more characters)" : s; }
function aiPretty(v) { try { return JSON.stringify(typeof v === "string" ? JSON.parse(v) : v, null, 2); } catch (_) { return String(v); } }
function aiResultText(res) {
  if (res && Array.isArray(res.content)) return res.content.map(c => (c && typeof c.text === "string") ? c.text : JSON.stringify(c)).join("\n");
  return JSON.stringify(res);
}
function aiTranscript() {
  const box = el("div", { class: "ai-chat tall" });
  const rawBody = el("div", { class: "ai-raw" }), rawSum = el("summary", {}, "Technical records (0)");
  const raw = el("details", { class: "ai-block ai-tech" }, rawSum, rawBody);
  let think = null, say = null, nraw = 0;
  const tools = {};
  const put = n => box.insertBefore(n, raw);
  box.append(raw);
  raw.hidden = true;
  const add = rec => {
    const e = rec.assistantMessageEvent;
    if (rec.type === "message_update" && e && typeof e.type === "string") {
      if (e.type === "thinking_delta" && typeof e.delta === "string") {
        if (!think) { think = el("div", { class: "ai-body" }); put(el("details", { class: "ai-block ai-think" }, el("summary", {}, "Thinking"), think)); }
        think.append(e.delta); return;
      }
      if (e.type === "thinking_end") { think = null; return; }
      if (e.type === "text_delta" && typeof e.delta === "string") {
        if (!say) { say = el("div", { class: "ai-say" }); put(say); e.delta = e.delta.replace(/^\s+/, ""); }
        say.append(e.delta); return;
      }
      if (e.type === "text_end") { say = null; return; }
      if (/^(thinking|text|toolcall)_/.test(e.type)) return; // pieces of what is shown elsewhere
    }
    if (rec.type === "tool_execution_start") {
      const args = el("pre", { class: "ai-pre" }, aiCut(aiPretty(rec.args || {}), 4000)), res = el("div"), st = el("span", { class: "ai-st" }, "running…");
      const one = JSON.stringify(rec.args || {});
      const d = el("details", { class: "ai-block ai-tool" }, el("summary", {}, el("b", {}, "Tool: " + String(rec.toolName)), " ", el("span", { class: "ai-args" }, one === "{}" ? "" : aiCut(one, 80)), " ", st),
        el("div", { class: "ai-body" }, el("div", { class: "ai-lbl" }, "Request"), args, el("div", { class: "ai-lbl" }, "Result"), res));
      tools[rec.toolCallId] = { res, st, d };
      put(d); return;
    }
    if (rec.type === "tool_execution_end") {
      const t = tools[rec.toolCallId];
      if (t) {
        t.res.replaceChildren(el("pre", { class: "ai-pre" }, aiCut(aiPretty(aiResultText(rec.result)), 20000)));
        t.st.textContent = rec.isError ? "failed" : "done"; t.st.className = "ai-st " + (rec.isError ? "bad" : "ok");
        return;
      }
    }
    if (rec.type === "message_end" && rec.message && rec.message.role === "assistant" && rec.message.errorMessage) {
      put(el("div", { class: "ai-err" }, "The model call failed: " + String(rec.message.errorMessage)));
    }
    nraw++; raw.hidden = false; rawSum.textContent = "Technical records (" + nraw + ")";
    rawBody.append(el("div", { class: "ai-rec" }, aiCut(rec.type ? "[" + rec.type + "] " + JSON.stringify(rec) : JSON.stringify(rec), 400)));
  };
  return { box, add };
}

// Proposals of a run: what pi asked to run on its host. A read recipe ran at once; the rest wait here.
// Approving a recipe that changes the host is the no-sandbox acknowledgement.
function renderProposals(box, run, again) {
  const ps = run.proposals || [];
  if (!ps.length) { box.replaceChildren(); return; }
  const now = Date.now();
  const waiting = run.state === "running" && ps.some(p => p.state === "pending" && new Date(p.expires).getTime() > now);
  const allMsg = el("div");
  const all = waiting && !run.free ? el("div", { class: "row" }, el("button", { class: "danger", onclick: async () => {
    if (!confirm("Approve all: what waits now and everything pi proposes later in this run runs on the host without asking, as root, until the run ends. No sandbox, no undo: at your own risk.")) return;
    try { const x = await api("POST", "/v1/ai-runs/" + encodeURIComponent(run.id) + "/approve-all", { ack_risk: true }); if (x.errors.length) allMsg.replaceChildren(el("div", { class: "msg warn" }, "Not approved: " + x.errors.join("; "))); again(); }
    catch (e) { allMsg.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  } }, "Approve all"), allMsg) : null;
  box.replaceChildren(el("h2", {}, "Proposals"), all, ...ps.map(p => {
    const expired = p.state === "pending" && new Date(p.expires).getTime() <= now;
    const st = expired ? "expired" : p.state;
    const act = [];
    if (st === "pending" && run.state === "running") {
      const msg = el("div");
      act.push(el("button", { class: "danger", onclick: async () => {
        try {
          let ack = false;
          if (p.phase === "apply" && !p.dry_run) ack = await confirmRisk({ recipe: p.recipe + "@" + p.version, hosts: 1, phase: p.phase, status: p.status });
          if (p.phase === "apply" && !p.dry_run && !ack) return;
          await api("POST", "/v1/ai-runs/" + encodeURIComponent(run.id) + "/proposals/" + encodeURIComponent(p.id) + "/approve", ack ? { ack_risk: true, ack_via: "dashboard" } : {});
          again();
        } catch (e) { msg.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
      } }, "Approve"), el("button", { onclick: async () => {
        try { await api("POST", "/v1/ai-runs/" + encodeURIComponent(run.id) + "/proposals/" + encodeURIComponent(p.id) + "/reject"); again(); }
        catch (e) { msg.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
      } }, "Reject"), msg);
    }
    // The reason and parameters come from the model: shown as text only.
    return el("div", { class: "card" }, el("div", { class: "row" }, el("b", {}, p.recipe + "@" + p.version), pill(p.phase + (p.dry_run ? " (dry run)" : ""), "info"),
      pill(st, stateCls(st)), p.auto ? pill(/^auto: free/.test(p.decided_by || "") ? "free mode, ran at once" : "read recipe, ran at once", run.free ? "warn" : "mut") : null),
      el("div", { class: "log" }, p.reason),
      p.recipe === "pi.command" && p.params ? el("pre", { class: "ai-pre" }, "$ " + String(p.params.COMMAND)) // the command pi wrote, as text
        : Object.keys(p.params || {}).length ? el("div", {}, ...labels(Object.fromEntries(Object.entries(p.params).map(([k, v]) => [k, String(v)])))) : null,
      p.job_id ? el("div", { class: "sub" }, "job ", el("a", { href: "#", class: "link", onclick: e => { e.preventDefault(); jobDrawer(p.job_id).catch(() => {}); } }, p.job_id)) : null,
      p.decided_by ? el("div", { class: "sub" }, "decided by " + p.decided_by) : null, ...act);
  }));
}

// Recipe drafts of a run: recipes the model wrote. Nothing runs. Saving stores a recipe version in status draft, which a
// person still has to promote. The YAML comes from the model: shown as text only.
function renderDrafts(box, run, again) {
  const ds = run.drafts || [];
  if (!ds.length) { box.replaceChildren(); return; }
  box.replaceChildren(el("h2", {}, "Recipe drafts"), ...ds.map(d => {
    const msg = el("div"), act = [];
    if (d.state === "pending") {
      act.push(el("button", { class: "pri", onclick: async () => {
        try { await api("POST", "/v1/ai-runs/" + encodeURIComponent(run.id) + "/drafts/" + encodeURIComponent(d.id) + "/save"); again(); }
        catch (e) { msg.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
      } }, "Save as recipe"), el("button", { onclick: async () => {
        try { await api("POST", "/v1/ai-runs/" + encodeURIComponent(run.id) + "/drafts/" + encodeURIComponent(d.id) + "/discard"); again(); }
        catch (e) { msg.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
      } }, "Discard"), msg);
    }
    return el("div", { class: "card" }, el("div", { class: "row" }, el("b", {}, d.name), pill(d.state, stateCls(d.state)),
      d.saved_version ? pill("recipe version " + d.saved_version + " (draft)", "mut") : null),
      el("div", { class: "log" }, d.reason), el("pre", { class: "log" }, d.yaml || ""),
      d.decided_by ? el("div", { class: "sub" }, "decided by " + d.decided_by) : null, ...act);
  }));
}

async function aiDrawer(id, onUpdate) {
  const r = await api("GET", "/v1/ai-runs/" + encodeURIComponent(id));
  const tr = aiTranscript(), log = tr.box, state = pill(r.state, stateCls(r.state)), meta = el("div"), props = el("div"), drafts = el("div");
  const d = drawer(el("h1", {}, "AI run " + r.id), state, meta, props, drafts, el("h2", {}, "Prompt"), el("div", { class: "log" }, r.prompt), el("h2", {}, "Transcript"), log);
  let after = 0, stop = false, lastState = r.state, n = 0, use0 = { items: [] }, running = true;
  const cancel = el("button", { class: "danger", onclick: async () => { try { await api("POST", "/v1/ai-runs/" + encodeURIComponent(id) + "/cancel"); } catch (e) { note(d, e.message, "bad"); } } }, "Cancel run");
  const refreshProps = async () => { try { const rr = await api("GET", "/v1/ai-runs/" + encodeURIComponent(id)); renderProposals(props, rr, refreshProps); renderDrafts(drafts, rr, refreshProps); } catch (e) { if (e.message !== "signed out") note(d, e.message, "bad"); } };
  const tick = async () => {
    if (stop || !d.isConnected) return;
    try {
      const [run, ev, use] = await Promise.all([api("GET", "/v1/ai-runs/" + encodeURIComponent(id)), api("GET", "/v1/ai-runs/" + encodeURIComponent(id) + "/events?after=" + after + "&limit=500"),
        n++ % 5 === 0 || !running ? api("GET", "/v1/usage?limit=200").catch(() => ({ items: [] })) : Promise.resolve(use0)]); // usage totals scan every record: ask every 10 s while running
      for (const x of ev.items) {
        after = x.seq;
        tr.add(x.record);
      }
      if (ev.items.length) log.scrollTop = log.scrollHeight;
      use0 = use; running = run.state === "queued" || run.state === "running";
      const mine = (use.items || []).filter(u => u.run_id === id);
      state.className = "pill " + stateCls(run.state); state.textContent = run.state;
      meta.replaceChildren(kv({ host: run.host_id, model: run.model, "started by": run.created_by, created: when(run.created), ended: when(run.ended), records: String(run.events) + (run.truncated ? " (transcript cut)" : ""),
        tokens: mine.length ? mine.reduce((a, u) => a + u.input_tokens, 0) + " in, " + mine.reduce((a, u) => a + u.output_tokens, 0) + " out (last 200 requests)" : "none seen", reason: run.reason || "" }));
      if (onUpdate && run.state !== lastState) { lastState = run.state; onUpdate(); }
      renderProposals(props, run, refreshProps);
      renderDrafts(drafts, run, refreshProps);
      const open = run.state === "queued" || run.state === "running";
      cancel.hidden = !open;
      if (open || ev.items.length === 500) setTimeout(tick, 2000); else stop = true;
    } catch (e) { if (e.message !== "signed out") note(d, e.message, "bad"); }
  };
  d.append(el("div", { class: "row" }, cancel));
  tick();
}

async function jobDrawer(id) {
  const j = await api("GET", "/v1/jobs/" + encodeURIComponent(id));
  const d = drawer(el("h1", {}, "Job " + j.id), pill(j.state, stateCls(j.state)),
    kv({ host: j.host_id, recipe: j.recipe.name + "@" + j.recipe.version, ...(j.scaffold ? { scaffold: j.scaffold.name + "@" + j.scaffold.version + ", step " + j.scaffold.step + " of " + j.scaffold.steps } : {}),
      ...(j.wait ? { "waits for": el("button", { onclick: () => jobDrawer(j.wait) }, j.wait) } : {}), phase: j.phase, "dry run": String(j.dry_run), "created by": j.created_by, created: when(j.created), expires: when(j.expires),
      params: Object.entries(j.params || {}).map(([k, v]) => el("span", { class: "chip" }, k + "=" + v)) }));
  d.append(el("h2", {}, "History"), ...(j.history || []).map(t => el("div", {}, pill(t.state, stateCls(t.state)), " ", when(t.time))));
  if (j.result) {
    d.append(el("h2", {}, "Result: " + j.result.status + (j.result.reason ? " (" + j.result.reason + ")" : "")));
    if (j.result.message) d.append(el("div", { class: "log" }, j.result.message));
    for (const c of j.result.cells || []) d.append(el("h2", {}, "Cell " + c.id + ", exit " + c.exit_code), el("div", { class: "log" }, c.output + (c.truncated ? "\n[output truncated]" : "")));
    if (j.state === "succeeded" && (j.phase === "check" || j.dry_run)) d.append(el("div", { class: "msg info" },
      (j.dry_run ? "Dry run" : "Check phase") + ": the host was only inspected, nothing was changed. ",
      el("button", { class: "pri", onclick: () => { prefill = { recipe: j.recipe.name, version: j.recipe.version, phase: "apply", hosts: [j.host_id], params: j.params }; d.remove(); view = "jobs"; render(); } }, "Run apply…")));
  }
  if (j.live) {
    const lo = el("div", { class: "log" }, j.live.output || "(no output yet)");
    d.append(el("h2", {}, "Running cell " + j.live.cell + " (live, " + when(j.live.updated) + ")"), lo);
    lo.scrollTop = lo.scrollHeight;
  } else if (j.state === "dispatched") d.append(el("p", { class: "sub" }, "Running on the host. Output appears here every few seconds."));
  if (["queued", "dispatched", "running"].includes(j.state)) setTimeout(() => { if (d.isConnected) jobDrawer(id).catch(() => {}); }, 2000); // follow the job until it ends
  d.append(el("div", { class: "row" }, el("button", { onclick: () => { prefill = { recipe: j.recipe.name, version: j.recipe.version, phase: j.phase, hosts: [j.host_id], params: j.params }; d.remove(); view = "jobs"; render(); } }, "Re-run")));
  if (["queued", "dispatched", "running"].includes(j.state)) d.append(el("div", { class: "row" }, el("button", { class: "danger", onclick: async () => {
    try { await api("POST", "/v1/jobs/" + encodeURIComponent(j.id) + "/cancel"); d.remove(); render(); } catch (e) { note(d, e.message, "bad"); }
  } }, "Cancel job")));
}

async function vAudit(main) {
  let cursor = "", rows = [];
  const body = el("div");
  const draw = () => body.replaceChildren(table(["Seq", "Time", "Actor", "Action", "Target", "Detail"], rows.map(e => ({ cells: [e.seq, when(e.time), e.actor, e.action, e.target, el("span", { class: "mono" }, JSON.stringify(e.detail))] })), null, { more: cursor ? fetchPage : null }));
  const fetchPage = async () => { const r = await api("GET", "/v1/audit?limit=200" + (cursor ? "&cursor=" + cursor : "")); rows = rows.concat(r.items); cursor = r.next_cursor || ""; draw(); };
  const res = el("span");
  main.replaceChildren(el("h1", {}, "Audit log"), el("p", { class: "sub" }, "Hash-chained. Verify recomputes the chain."),
    el("div", { class: "row" }, el("button", { onclick: async () => { const v = await api("GET", "/v1/audit/verify"); res.replaceChildren(pill(v.ok ? "chain ok, " + v.entries + " entries" : "BROKEN at seq " + v.first_bad_seq, v.ok ? "ok" : "bad")); } }, "Verify chain"), res), body);
  await fetchPage();
}

async function vEnroll(main) {
  const info = await api("GET", "/v1/enroll-info");
  const pin = "sha256:" + info.ca_sha256.replace(/^sha256:/, "");
  const lab = el("input", { placeholder: "env=prod, role=web (optional)", "aria-label": "labels" });
  const manual = el("input", { type: "checkbox", "aria-label": "require approval" });
  const withPi = el("input", { type: "checkbox", "aria-label": "install pi" });
  const step = el("div"), open = el("div"), manualOut = el("div");
  const local = /127\.0\.0\.1|localhost/.test(info.agent_url);

  async function start() {
    try {
      const r = await api("POST", "/v1/install-links", { labels: parseLabels(lab.value), approval: manual.checked ? "manual" : "auto", with_pi: withPi.checked });
      showLink(r);
      listTokens();
    } catch (e) { step.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  }
  function showLink(r) {
    const copy = el("button", { onclick: async () => { try { await navigator.clipboard.writeText(r.command); copy.textContent = "Copied"; } catch (_) { copy.textContent = "Copy by hand"; } } }, "Copy");
    const wait = el("div", { class: "msg mut" }, "Waiting for the host to enroll. This page updates by itself.");
    step.replaceChildren(el("h2", {}, "2. Run this on the host as root"),
      local ? el("div", { class: "msg warn" }, "The server address is local. Set agent.public_url so a remote host can reach it.") : null,
      el("div", { class: "log" }, r.command), el("div", { class: "row" }, copy, el("span", { class: "sub" }, "Linux and macOS. Works once, until " + when(r.expires) + ".")), wait);
    clearInterval(timer);
    const end = new Date(r.expires).getTime();
    timer = setInterval(async () => {
      if (!main.isConnected) return clearInterval(timer);
      if (Date.now() > end) { clearInterval(timer); wait.textContent = "The link expired. Create a new one."; return; }
      try {
        const hs = (await api("GET", "/v1/hosts?enrolled_via=" + encodeURIComponent(r.id))).items;
        if (hs.length) { clearInterval(timer); found(hs[0]); listTokens(); }
      } catch (_) { /* try again on the next tick */ }
    }, 3000);
  }
  function found(h) {
    const f = h.facts || {};
    const nameIn = el("input", { value: h.name, maxlength: 100, "aria-label": "name" }), labIn = el("input", { value: labelText(h.labels), "aria-label": "labels" });
    const notesIn = el("textarea", { rows: 2, placeholder: "notes", "aria-label": "notes" });
    const out = el("div");
    const approval = el("div");
    if (h.status === "pending") approval.append(el("div", { class: "msg warn" }, "This host waits for your approval. It gets no jobs until you approve it."),
      approveRow(h, () => { approval.replaceChildren(el("div", { class: "msg ok" }, "Done. Open the host to see its state.")); }, approval));
    step.replaceChildren(el("h2", {}, "3. Host enrolled"), approval,
      el("div", { class: "card narrow" }, el("div", { class: "row" }, pill(h.status, stateCls(h.status)), el("span", { class: "sub" }, [f.os_name || f.os_family, f.os_version, f.arch, "agent " + (f.agent_version || "?")].filter(Boolean).join(" "))),
        el("div", { class: "row" }, nameIn), el("div", { class: "row" }, labIn), notesIn,
        el("div", { class: "row" }, el("button", { class: "pri", onclick: async () => {
          try { await api("PATCH", "/v1/hosts/" + encodeURIComponent(h.id), { name: nameIn.value, labels: parseLabels(labIn.value), notes: notesIn.value }); out.replaceChildren(el("div", { class: "msg ok" }, "Saved.")); }
          catch (e) { out.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
        } }, "Save"), el("button", { onclick: () => hostDrawer(h.id) }, "Open host"), el("button", { onclick: () => vEnroll(main) }, "Add another")), out));
  }
  async function listTokens() {
    try {
      const ts = (await api("GET", "/v1/enroll-tokens")).items;
      open.replaceChildren(ts.length ? table(["Id", "Created", "Expires", "Uses left", "Status", "Approval", "Labels", ""], ts.map(t => ({ cells: [el("span", { class: "mono" }, t.id), when(t.created), when(t.expires), String(t.uses_left),
        pill(t.status, t.status === "active" ? "ok" : t.status === "expired" ? "warn" : "mut"), t.approval === "manual" ? pill("manual", "warn") : "auto", labels(t.labels), el("button", { class: "danger", onclick: async () => {
          if (!confirm("Remove " + t.id + "? A host that has not enrolled with it yet cannot.")) return;
          try { await api("DELETE", "/v1/enroll-tokens/" + encodeURIComponent(t.id)); listTokens(); } catch (e) { note(open, e.message, "bad"); }
        } }, "Remove")] }))) : el("div", { class: "msg mut" }, "No tokens or links."));
    } catch (e) { open.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  }

  const ttl = el("input", { type: "number", value: 3600, min: 1, max: 86400 }), uses = el("input", { type: "number", value: 1, min: 1, max: 1000 }), lab2 = el("input", { placeholder: "env=prod, role=web" });
  const man2 = el("input", { type: "checkbox", "aria-label": "manual approval" });
  main.replaceChildren(el("h1", {}, "Add a host"), el("p", { class: "sub" }, "Create an install command, run it on the host, then name and label the host here."),
    el("h2", {}, "1. Create the install command"),
    el("div", { class: "row" }, lab, el("button", { class: "pri", onclick: start }, "Create install command")),
    el("label", { class: "row" }, manual, " Require my approval before the host gets jobs"),
    el("label", { class: "row" }, withPi, " Also install Node and pi, and turn AI runs on for this host (bundles must be in the server's dist directory)"),
    el("p", { class: "sub" }, "If pi is installed for accounts on the host, the script asks whether to connect it to the panel LLM gateway. Without a terminal, put PISTONE_PI_CONNECT=all (or no, or account names) after sudo."), step,
    el("h2", {}, "Open tokens and links"), open,
    el("details", {}, el("summary", {}, "Manual token (Windows, or when you do not want the script)"),
      kv({ "agent URL": el("span", { class: "mono" }, info.agent_url), "CA pin": el("span", { class: "mono" }, pin) }),
      el("div", { class: "row" }, el("label", {}, "TTL s ", ttl), el("label", {}, "uses ", uses), el("label", {}, "labels ", lab2), el("label", {}, man2, " approval"), el("button", { class: "pri", onclick: async () => {
        try {
          const t = await api("POST", "/v1/enroll-tokens", { ttl_seconds: Number(ttl.value), uses: Number(uses.value), labels: parseLabels(lab2.value), approval: man2.checked ? "manual" : "auto" });
          manualOut.replaceChildren(el("div", { class: "msg warn" }, "Shown once. Expires " + when(t.expires) + "."),
            el("div", { class: "log" }, "umask 077; printf '%s' '" + t.token + "' > /root/enroll.token\npi-stone-agent enroll --server " + info.agent_url + " --token-file /root/enroll.token --ca-pin " + pin + " --state-dir /var/lib/pi-stone-agent"));
          listTokens();
        } catch (e) { manualOut.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
      } }, "Create token")), manualOut));
  listTokens();
}

async function vProvider(main) {
  const p = await api("GET", "/v1/llm/provider");
  const bases = { openrouter: "https://openrouter.ai/api/v1", custom: "https://host/v1", ollama: "http://localhost:11434 (or a private IP)" };
  const preset = el("select", {}, el("option", { value: "openrouter" }, "OpenRouter"), el("option", { value: "custom" }, "Custom (OpenAI-compatible)"), el("option", { value: "ollama" }, "Ollama (no key)"));
  preset.value = bases[p.preset] ? p.preset : "openrouter";
  const base = el("input", { value: p.preset === "custom" || p.preset === "ollama" ? p.base_url : "", autocomplete: "off" });
  const key = el("input", { type: "password", autocomplete: "new-password" });
  const hint = () => {
    base.placeholder = bases[preset.value];
    key.placeholder = preset.value === "ollama" ? "no key needed (a saved key is dropped)" : p.key_last4 ? "key saved, ends in " + p.key_last4 + " (leave empty to keep)" : "API key";
  };
  preset.onchange = hint;
  hint();
  const models = el("input", { placeholder: "model names, comma separated", value: p.models.join(", "), autocomplete: "off" });
  const out = el("div"), list = el("div");
  const say = (m, c) => out.replaceChildren(el("div", { class: "msg " + c }, m));
  const mq = "/v1/llm/provider/models";
  const probeCell = m => {
    const r = m.probe;
    if (!r) return el("span", { class: "sub" }, p.probe_minutes < 0 ? "not tested (periodic test is off)" : "not tested yet");
    const age = Math.max(0, Math.round((Date.now() - new Date(r.tested).getTime()) / 60000));
    return el("span", {}, pill(r.ok ? "ok" : "failed", r.ok ? "ok" : "bad"), " ", r.ok ? r.latency_ms + " ms" : r.message, " ", el("span", { class: "sub" }, age < 1 ? "just now" : age + " min ago"));
  };
  const renderList = pv => {
    const act = (m) => el("span", { class: "row" },
      el("button", { onclick: async e => {
        e.target.disabled = true;
        try { await api("POST", mq + "/test", { id: m.id }); await reload(); } catch (x) { say(x.message, "bad"); e.target.disabled = false; }
      } }, "Test"),
      pv.editable ? el("button", { onclick: async () => {
        if (await formModal("Name for " + m.id, [{ label: "display name (empty to clear)", value: m.name }], v => api("PATCH", mq, { id: m.id, name: v[0].trim() }), "Rename")) reload();
      } }, "Rename") : "",
      pv.editable ? el("button", { class: "danger", onclick: async () => {
        if (!confirm("Remove model " + m.id + " from the list?")) return;
        try { await api("DELETE", mq + "?id=" + encodeURIComponent(m.id)); reload(); } catch (x) { say(x.message, "bad"); }
      } }, "Remove") : "");
    const addId = el("input", { placeholder: "vendor/model", autocomplete: "off" }), addName = el("input", { placeholder: "display name (optional)", autocomplete: "off" });
    list.replaceChildren(el("h2", {}, "Models"),
      el("p", { class: "sub" }, "Used by AI tasks. " + (pv.probe_minutes < 0 ? "Periodic test is off." : "Every " + pv.probe_minutes + " minutes the server sends each model a tiny request (about 8 tokens) to show if it answers and how fast.")),
      pv.model_items.length ? table(["Model", "Id", "Status and latency", ""], pv.model_items.map(m => ({ cells: [m.name || el("span", { class: "sub" }, "no name"), el("span", { class: "mono" }, m.id), probeCell(m), act(m)] }))) : el("div", { class: "msg mut" }, "No models."),
      pv.editable ? el("div", { class: "row" }, addId, addName, el("button", { onclick: async () => {
        try { await api("POST", mq, { id: addId.value.trim(), name: addName.value.trim() }); reload(); } catch (x) { say(x.message, "bad"); }
      } }, "Add model")) : (pv.configured ? el("div", { class: "msg mut" }, "These models come from the server config. Save a provider here to edit the list.") : ""));
  };
  const reload = async () => { try { const pv = await api("GET", "/v1/llm/provider"); Object.assign(p, pv); renderList(pv); } catch (e) { if (e.message !== "signed out") say(e.message, "bad"); } };
  main.replaceChildren(el("h1", {}, "LLM provider"),
    el("p", { class: "sub" }, "Where AI tasks send their requests. The key is write-only: the server keeps it and shows only the last four characters. Changes apply at once."),
    el("div", { class: "msg mut" }, p.configured ? "In use: " + p.base_url + " (from " + (p.source === "settings" ? "these settings" : "the server config") + (p.key_last4 ? ", key ends in " + p.key_last4 : ", no key") + ")" : "No provider yet, so AI tasks cannot start."),
    el("div", { class: "row" }, preset, base), el("div", { class: "row" }, key), el("div", { class: "row" }, models),
    el("div", { class: "row" },
      el("button", { class: "pri", onclick: async () => {
        const body = { preset: preset.value, base_url: base.value.trim(), models: models.value.split(",").map(s => s.trim()).filter(Boolean) };
        if (key.value) body.api_key = key.value;
        try { await api("PUT", "/v1/llm/provider", body); load(main); } catch (e) { say(e.message, "bad"); }
      } }, "Save"),
      el("button", { onclick: async () => {
        try { const t = await api("POST", "/v1/llm/provider/test"); say(t.message, t.ok ? "ok" : "bad"); } catch (e) { say(e.message, "bad"); }
      } }, "Test connection"),
      p.source === "settings" ? el("button", { class: "danger", onclick: async () => {
        if (!confirm("Remove these provider settings and the saved key?")) return;
        try { await api("DELETE", "/v1/llm/provider"); load(main); } catch (e) { say(e.message, "bad"); }
      } }, "Remove provider") : ""), out, list);
  renderList(p);
  // refresh the latencies while the page is open, but not under an open form or drawer
  autoRefresh(() => { if (!main.isConnected) clearInterval(timer); else if (!document.querySelector(".modal, .drawer") && !document.activeElement?.matches("input")) reload(); });
}

async function vTokens(main) {
  const ts = (await api("GET", "/v1/tokens")).items;
  const name = el("input", { placeholder: "token name" }), out = el("div");
  const prop = el("input", { type: "checkbox", checked: true }), run = el("input", { type: "checkbox", checked: true }), adm = el("input", { type: "checkbox" }), mcpOut = el("div");
  const enableMCP = async () => {
    try {
      const t = await api("POST", "/v1/mcp/tokens", { scopes: ["mcp:read"].concat(prop.checked ? ["mcp:propose"] : [], run.checked ? ["mcp:run"] : [], adm.checked ? ["mcp:admin"] : []) });
      const url = t.url || location.origin + t.path;
      mcpOut.replaceChildren(el("div", { class: "msg warn" }, "Token " + t.name + " (" + t.scopes.join(", ") + "). Shown once:"), el("div", { class: "log" }, t.token),
        el("div", { class: "msg mut" }, "Claude Code:"), el("div", { class: "log" }, "claude mcp add --transport http pi-stone " + url + " --header \"Authorization: Bearer " + t.token + "\""),
        el("div", { class: "msg mut" }, "Codex (~/.codex/config.toml, then export PISTONE_MCP_TOKEN=<token>):"), el("div", { class: "log" }, "[mcp_servers.pi-stone]\nurl = \"" + url + "\"\nbearer_token_env_var = \"PISTONE_MCP_TOKEN\""),
        el("div", { class: "msg mut" }, "Other clients, also Ollama MCP clients (mcp.json):"), el("div", { class: "log" }, JSON.stringify({ mcpServers: { "pi-stone": { type: "http", url, headers: { Authorization: "Bearer " + t.token } } } }, null, 2)));
    } catch (e) { mcpOut.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
  };
  main.replaceChildren(el("h1", {}, "API tokens"), el("p", { class: "sub" }, "For pi-stonectl, scripts and tools. Every token has full operator rights, except MCP tokens. People sign in with a name and password instead."),
    el("div", { class: "row" }, name, el("button", { class: "pri", onclick: async () => {
      try { const t = await api("POST", "/v1/tokens", { name: name.value.trim() }); out.replaceChildren(el("div", { class: "msg warn" }, "Shown once:"), el("div", { class: "log" }, t.token)); }
      catch (e) { out.replaceChildren(el("div", { class: "msg bad" }, e.message)); }
    } }, "Create")), out,
    el("h2", {}, "MCP for AI clients"), el("p", { class: "sub" }, "Creates a token mcp-<you>-<date> that works only at /mcp. Tools read the fleet, store draft recipes, run jobs and create install links; admin adds settings and restart. Approvals stay in this dashboard. MCP must be on under Settings."),
    el("div", { class: "row" }, el("label", {}, el("input", { type: "checkbox", checked: true, disabled: true }), " read"), el("label", {}, prop, " propose"), el("label", {}, run, " run"), el("label", { title: "read and change settings, restart the server" }, adm, " admin"),
      el("button", { class: "pri", onclick: enableMCP }, "Enable MCP")), mcpOut,
    table(["Name", "Id", "Scopes", "Created", "Last used", ""], ts.map(t => ({ cells: [t.name, el("span", { class: "mono" }, t.id), (t.scopes || ["operator"]).join(", "), when(t.created), when(t.last_used), el("span", { class: "row" },
      el("button", { onclick: async () => {
        if (await formModal("Rename token", [{ label: "name", value: t.name }], v => api("PATCH", "/v1/tokens/" + encodeURIComponent(t.id), { name: v[0].trim() }))) load(main);
      } }, "Rename"),
      el("button", { class: "danger", onclick: async () => {
        if (!confirm("Revoke token " + t.name + "?")) return;
        try { await api("DELETE", "/v1/tokens/" + encodeURIComponent(t.id)); load(main); } catch (e) { note(main, e.message, "bad"); }
      } }, "Revoke"))] }))));
}

async function vUsers(main) {
  const us = (await api("GET", "/v1/users")).items;
  const name = el("input", { placeholder: "name", autocomplete: "off" });
  const pw = el("input", { type: "password", placeholder: "password (12+ characters)", autocomplete: "new-password" });
  main.replaceChildren(el("h1", {}, "Users"), el("p", { class: "sub" }, "Everyone listed here can sign in and has full operator rights. Roles come later. Your own row holds your account: change your password there (it ends your other sessions)."),
    table(["Name", "Created", "Last used", "Account"], us.map(u => ({ u, cells: [u.name, when(u.created), when(u.last_used), el("span", { class: "row" },
      el("button", { onclick: async () => {
        if (!await formModal("Rename " + u.name, [{ label: "name", value: u.name }], v => api("PATCH", "/v1/users/" + encodeURIComponent(u.id), { name: v[0].trim() }))) return;
        if (u.id === me.id) { me = await api("GET", "/v1/me"); render(); } else load(main);
      } }, "Rename"),
      u.id === me.id ? [pill("you", "mut"), el("button", { onclick: async () => {
        if (await formModal("Change your password", [{ label: "current password", type: "password" }, { label: "new password (12+ characters)", type: "password" }, { label: "repeat new password", type: "password" }],
          async v => { if (v[1] !== v[2]) throw new Error("The new passwords differ."); await api("POST", "/v1/me/password", { current: v[0], new: v[1] }); }, "Change password")) note(main, "Password changed. Your other sessions ended.", "ok");
      } }, "Change password")] : [
        el("button", { onclick: async () => {
          if (await formModal("New password for " + u.name, [{ label: "new password (12+ characters)", type: "password" }], v => api("POST", "/v1/users/" + encodeURIComponent(u.id) + "/password", { password: v[0] }), "Set password")) note(main, "Password set. " + u.name + " was signed out.", "ok");
        } }, "Reset password"),
        el("button", { class: "danger", onclick: async () => {
          if (!confirm("Delete user " + u.name + "? Their sessions end.")) return;
          try { await api("DELETE", "/v1/users/" + encodeURIComponent(u.id)); load(main); } catch (e) { note(main, e.message, "bad"); }
        } }, "Delete")])] }))),
    el("h2", {}, "Add a user"),
    el("div", { class: "row" }, name, pw, el("button", { class: "pri", onclick: async () => {
      try { await api("POST", "/v1/users", { name: name.value.trim(), password: pw.value }); load(main); } catch (e) { note(main, e.message, "bad"); }
    } }, "Create")));
}

// Server settings stored in the data directory. Secrets and file paths stay in pi-stone.yaml; a PISTONE_* variable
// locks its setting.
const SETTING_GROUPS = [["MCP for AI clients", ["mcp.enabled"]], ["What pi may run (safety)", ["ai.commands"]], ["CVE lookups (Patching)", ["cve.osv"]], ["Dashboard", ["ui.refresh_seconds"]], ["Routing and Cloudflare tunnel", ["routing.mode", "routing.public_url", "routing.trusted_proxies"]],
  ["Listeners", ["operator.listen", "operator.tls.internal_ca", "agent.listen", "agent.public_url", "agent.poll_interval_seconds", "agent.poll_timeout_seconds", "server_cert_sans"]],
  ["LLM limits", ["llm.models", "llm.max_output_tokens", "llm.daily_tokens_per_host", "llm.daily_tokens_per_pi_user", "llm.probe_minutes"]], ["Logging", ["log_level"]]];
const SETTING_CHOICES = { "ai.commands": ["recipes", "any"], "routing.mode": ["standard", "edge", "tunnel"], log_level: ["debug", "info", "warn", "error"] };
const SETTING_LISTS = ["routing.trusted_proxies", "server_cert_sans", "llm.models"];

async function vSettings(main) {
  const v = await api("GET", "/v1/settings");
  const byKey = Object.fromEntries(v.items.map(i => [i.key, i]));
  const out = el("div"), inputs = {};
  const say = (m, c) => out.replaceChildren(el("div", { class: "msg " + c }, m));
  const show = x => Array.isArray(x) ? x.join(", ") : (x ?? "");
  const field = it => {
    let inp;
    if (typeof it.value === "boolean") inp = el("input", { type: "checkbox", checked: it.value });
    else if (SETTING_CHOICES[it.key]) { inp = el("select", {}, ...SETTING_CHOICES[it.key].map(o => el("option", { value: o }, o))); inp.value = it.value; }
    else inp = el("input", { type: typeof it.value === "number" ? "number" : "text", value: show(it.value), autocomplete: "off", placeholder: SETTING_LISTS.includes(it.key) ? "comma separated" : "" });
    if (it.env) inp.disabled = true;
    inputs[it.key] = inp;
    const read = () => inp.type === "checkbox" ? inp.checked : inp.type === "number" ? Number(inp.value) : SETTING_LISTS.includes(it.key) ? inp.value.split(",").map(x => x.trim()).filter(Boolean) : inp.value.trim();
    inp.read = read;
    return { cells: [el("span", { class: "mono" }, it.key), inp, el("span", { class: "sub" }, it.help),
      el("span", { class: "row" }, it.env ? pill("set by " + it.env, "warn") : "", it.live ? pill("live", "ok") : "", it.restart ? pill("restart needed", "warn") : "",
        "override" in it && !it.env ? el("button", { title: "Back to the value from pi-stone.yaml", onclick: async () => {
          try { await api("PUT", "/v1/settings", { [it.key]: null }); load(main); } catch (e) { say(e.message, "bad"); }
        } }, "Reset") : "")] };
  };
  const save = async () => {
    const body = {};
    for (const it of v.items) {
      const inp = inputs[it.key];
      if (!inp || it.env) continue;
      const nv = inp.read();
      if (JSON.stringify(nv) !== JSON.stringify(it.value ?? (SETTING_LISTS.includes(it.key) ? [] : ""))) body[it.key] = nv;
    }
    if (!Object.keys(body).length) return say("Nothing changed.", "mut");
    try { const r = await api("PUT", "/v1/settings", body); setRefresh(r.items.find(i => i.key === "ui.refresh_seconds")?.value); await load(main); note(main, "Saved.", "ok"); } catch (e) { say(e.message, "bad"); }
  };
  const restart = async () => {
    if (!confirm("Restart the server now? The dashboard, /mcp and agents reconnect after a few seconds.")) return;
    try { await api("POST", "/v1/server/restart"); } catch (e) { return say(e.message, "bad"); }
    say("Restarting…", "warn");
    for (let i = 0; i < 60; i++) { await new Promise(r => setTimeout(r, 1000)); try { if ((await fetch("/healthz")).ok) return load(main); } catch (_) {} }
    say("The server did not come back within a minute. Check its log. To undo the settings, remove " + v.file + " and start it again.", "bad");
  };
  const tok = el("input", { type: "password", placeholder: v.tunnel_token_saved ? "token saved (paste a new one to replace it)" : "cloudflared tunnel token", autocomplete: "new-password" });
  const tunnelBox = el("div", {}, el("p", { class: "sub" }, "Tunnel: in the Cloudflare dashboard (Zero Trust, Networks, Tunnels) create a tunnel, copy its token and point its public hostname to http://127.0.0.1:" + (byKey["operator.listen"].value.split(":").pop()) + ". Set routing.mode to tunnel and routing.public_url to that hostname. pi-stone runs cloudflared itself. Agents still need a direct route to the agent API (mTLS)."),
    el("div", { class: "row" }, tok, el("button", { onclick: async () => {
      try { await api("PUT", "/v1/settings/tunnel-token", { token: tok.value.trim() }); tok.value = ""; load(main); } catch (e) { say(e.message, "bad"); }
    } }, "Save token"), v.tunnel_token_saved ? pill("token saved", "ok") : pill("no token saved", "mut")),
    v.tunnel_token_file && !v.tunnel_token_file.endsWith("/cloudflared-token") ? el("div", { class: "msg warn" }, "The tunnel reads its token from " + v.tunnel_token_file + " (routing.tunnel.token_file in pi-stone.yaml or the environment). A token saved here is not used.") : "");
  main.replaceChildren(el("h1", {}, "Settings"),
    el("p", { class: "sub" }, "Saved in " + v.file + ". They win over pi-stone.yaml and lose to PISTONE_* environment variables. Secrets and file paths stay in pi-stone.yaml; the tunnel token is write-only."),
    v.error ? el("div", { class: "msg bad" }, "The saved settings would not load: " + v.error) : "",
    v.restart_needed ? el("div", { class: "msg warn" }, "Some saved settings apply after a restart. ", v.can_restart ? el("button", { onclick: restart }, "Restart server") : "Restart pi-stone by hand.") : "",
    ...SETTING_GROUPS.flatMap(([title, keys]) => [el("h2", {}, title), table(["Setting", "Value", "", ""], keys.filter(k => byKey[k]).map(k => field(byKey[k]))),
      title.startsWith("Routing") ? tunnelBox : ""]),
    el("div", { class: "row" }, el("button", { class: "pri", onclick: save }, "Save"), v.can_restart ? el("button", { onclick: restart }, "Restart server") : ""), out);
}

// Certificates: the internal CA, the agent API certificate and the staged CA rotation (start, switch, retire).
async function vCertificates(main) {
  const v = await api("GET", "/v1/certificates");
  const out = el("div");
  const say = (m, c) => out.replaceChildren(el("div", { class: "msg " + c }, m));
  const fp = x => el("span", { class: "mono", title: x }, x.slice(0, 16) + "…");
  const caCard = (title, c) => c ? el("div", { class: "card narrow" }, el("h2", {}, title), kv({ fingerprint: fp(c.fingerprint), subject: c.subject, "valid until": when(c.not_after) })) : "";
  const act = async (path, body, ok) => { try { await api("POST", path, body); await load(main); note(main, ok, "ok"); } catch (e) { say(e.message, "bad"); } };
  const force = el("input", { type: "checkbox", "aria-label": "force" });
  const forceRow = text => el("label", { class: "row" }, force, " " + text);
  const yes = b => b ? pill("yes", "ok") : pill("no", "warn");
  const total = v.hosts.length;
  const step = (name, label, question) => el("button", { class: "pri", onclick: () => { if (confirm(question)) act("/v1/certificates/rotation", { step: name, force: force.checked }, label + ": done."); } }, label);
  const sorted = a => JSON.stringify([...a].sort());
  let next;
  if (v.stage === "idle") next = el("div", {}, el("p", { class: "sub" }, "Step 1 of 3. Makes a new CA. The server trusts both CAs; each agent gets the new CA at its next poll and renews its certificate from it. Hosts keep working and are not enrolled again. Agents older than 0.8.31 cannot follow: update them first."),
    step("start", "Start rotation", "Make a new CA and start the rotation?"));
  else if (v.stage === "staged") next = el("div", {}, el("p", { class: "sub" }, v.switch_ready + " of " + total + " hosts trust the new CA. Step 2 of 3: switch when all do. The agent API then uses a certificate from the new CA; a host that does not trust it cannot connect and must be enrolled again."),
    forceRow("Switch even if some hosts are not ready"), step("switch", "Switch to the new CA", "Serve the agent API with a certificate from the new CA? Install commands made before stop working: create them again."));
  else next = el("div", {}, el("p", { class: "sub" }, v.retire_ready + " of " + total + " hosts use a certificate from the new CA. Step 3 of 3: retire the old CA when all do. It is deleted and no longer trusted."),
    forceRow("Retire even if some hosts are not ready"), step("retire", "Retire the old CA", "Delete the old CA? Hosts that still use a certificate from it must be enrolled again."));
  const hostRows = v.hosts.map(h => ({ cells: [h.name, el("span", { class: "mono" }, h.id), h.agent_version || "?", when(h.last_seen),
    !h.reported ? pill("not seen since the server started", "mut") : !h.reports_ca ? pill("agent too old: update it", "warn") : yes(h.trusts_all), h.reported ? yes(h.cert_on_new) : ""] }));
  main.replaceChildren(el("h1", {}, "Certificates"),
    el("p", { class: "sub" }, "The internal CA signs the agent API certificate and the client certificate of every host. Its fingerprint is the pin in install commands."),
    el("div", { class: "row" }, caCard("Active CA", v.active), caCard("New CA (staged)", v.next), caCard("Old CA (still trusted)", v.old)),
    el("h2", {}, "Agent API certificate"),
    kv({ fingerprint: fp(v.server.fingerprint), names: v.server.sans.join(", "), "valid until": when(v.server.not_after), "signed by": fp(v.server.issuer) }),
    sorted(v.server.sans) !== sorted(v.server.configured_sans) ? el("div", { class: "msg warn" }, "The saved settings give other names (" + v.server.configured_sans.join(", ") + "). Reissue to use them.") : "",
    el("div", { class: "row" }, el("button", { onclick: () => { if (confirm("Issue a new agent API certificate now? Agents keep working. Install commands made before stop working: create them again.")) act("/v1/certificates/server/reissue", undefined, "New certificate issued."); } }, "Reissue"),
      el("span", { class: "sub" }, "From the active CA, with the names from Settings (server_cert_sans, agent.public_url).")),
    el("h2", {}, "CA rotation: " + v.stage), next,
    v.stage !== "idle" ? table(["Host", "Id", "Agent", "Last seen", "Trusts all CAs", "Certificate from the newest CA"], hostRows) : "",
    out);
}

const VIEWS = [["overview", "Overview"], ["hosts", "Hosts"], ["recipes", "Recipes"], ["jobs", "Jobs"], ["patching", "Patching"], ["ai", "AI tasks"], ["terminal", "Terminal"], ["audit", "Audit"], ["enroll", "Enroll"], ["users", "Users"], ["tokens", "API tokens"]];
const VIEW_FN = { overview: vOverview, patching: vPatching, hosts: vHosts, recipes: vRecipes, jobs: vJobs, ai: vAI, terminal: vTerminal, provider: vProvider, audit: vAudit, enroll: vEnroll, users: vUsers, tokens: vTokens, settings: vSettings, certificates: vCertificates };

// A reload keeps the session: ask who is signed in before showing the login form.
fetch("/v1/me").then(r => r.ok ? r.json() : null).then(m => { me = m; }).catch(() => {}).finally(render);
