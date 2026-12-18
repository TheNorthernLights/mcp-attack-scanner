/* mcp-attack-scanner dashboard.
 *
 * Security notes:
 *  - Everything shown here (tool output, evidence, target names, errors) can be
 *    written by a malicious MCP server. The DOM is built ONLY with
 *    createElement + textContent via el(); innerHTML is never used.
 *  - The session token comes from the URL the CLI printed, is moved into
 *    sessionStorage, and is stripped from the address bar immediately.
 */
"use strict";

// ---------------------------------------------------------------- token ----

const TOKEN_KEY = "mcp-scanner-token";

(function captureToken() {
  const params = new URLSearchParams(window.location.search);
  const fromUrl = params.get("token");
  if (fromUrl) {
    try { sessionStorage.setItem(TOKEN_KEY, fromUrl); } catch (_) { /* ignore */ }
    window.__scannerToken = fromUrl;
    params.delete("token");
    const rest = params.toString();
    const clean = window.location.pathname + (rest ? "?" + rest : "") + window.location.hash;
    history.replaceState(null, "", clean);
  }
})();

function getToken() {
  if (window.__scannerToken) return window.__scannerToken;
  try { return sessionStorage.getItem(TOKEN_KEY) || ""; } catch (_) { return ""; }
}

// ------------------------------------------------------------------ DOM ----

/** Build an element. String/number children become text nodes. */
function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, value] of Object.entries(attrs)) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = String(value);
      else if (key.startsWith("on") && typeof value === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else if (key === "value") node.value = value;
      else if (key === "checked" || key === "disabled" || key === "selected") node[key] = Boolean(value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
  }
  appendChildren(node, children);
  return node;
}

function appendChildren(node, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) appendChildren(node, child);
    else if (child instanceof Node) node.appendChild(child);
    else node.appendChild(document.createTextNode(String(child)));
  }
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

const app = () => document.getElementById("app");

function mount(...children) {
  const root = app();
  clear(root);
  appendChildren(root, children);
}

// -------------------------------------------------------------- banners ----

function showBanner(message, kind) {
  const area = document.getElementById("banner-area");
  clear(area);
  if (!message) return;
  const close = el("button", { class: "btn small", type: "button", onclick: () => clear(area) }, "Dismiss");
  area.appendChild(el("div", { class: "banner" + (kind === "info" ? " info" : ""), role: "alert" },
    el("div", { class: "banner-text" }, message), close));
}

function clearBanner() { clear(document.getElementById("banner-area")); }

// ------------------------------------------------------------------ API ----

class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}

class AuthError extends Error {}

function describeDetail(detail, status) {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((d) => {
      if (d && typeof d === "object") {
        const where = Array.isArray(d.loc) ? d.loc.filter((p) => p !== "body").join(".") : "";
        return (where ? where + ": " : "") + (d.msg || JSON.stringify(d));
      }
      return String(d);
    }).join("\n");
  }
  if (detail && typeof detail === "object") return JSON.stringify(detail);
  return "Request failed with status " + status + ".";
}

async function api(method, path, body) {
  const headers = { "X-Scanner-Token": getToken(), "Accept": "application/json" };
  const init = { method, headers, cache: "no-store" };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (err) {
    throw new ApiError("Could not reach the scanner server. Is `mcp-attack-scanner ui` still running?", 0);
  }
  if (res.status === 401) {
    showAuthError();
    throw new AuthError("unauthorized");
  }
  if (res.status === 204) return null;
  let data = null;
  const text = await res.text();
  if (text) {
    try { data = JSON.parse(text); } catch (_) { data = { detail: text }; }
  }
  if (!res.ok) {
    throw new ApiError(describeDetail(data && data.detail, res.status), res.status);
  }
  return data;
}

function handleError(err) {
  if (err instanceof AuthError) return;
  showBanner(err && err.message ? err.message : String(err));
}

let authFailed = false;

function showAuthError() {
  authFailed = true;
  stopPolling();
  clearBanner();
  mount(el("div", { class: "auth-block" },
    el("h1", null, "Session token missing or invalid"),
    el("p", null, "Open the link printed in your terminal when you ran `mcp-attack-scanner ui`."),
    el("p", { class: "faint" }, "The link includes a one-time token that keeps other websites and users on this machine from driving the scanner.")));
}

// ---------------------------------------------------------------- utils ----

function relTime(iso) {
  if (!iso) return "";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return iso;
  const s = Math.round((Date.now() - t) / 1000);
  if (s < 0) return "just now";
  if (s < 45) return "just now";
  if (s < 90) return "1 min ago";
  const m = Math.round(s / 60);
  if (m < 60) return m + " min ago";
  const h = Math.round(m / 60);
  if (h < 24) return h + (h === 1 ? " hour ago" : " hours ago");
  const d = Math.round(h / 24);
  if (d < 30) return d + (d === 1 ? " day ago" : " days ago");
  return new Date(t).toLocaleDateString();
}

function timeEl(iso) {
  if (!iso) return el("span", { class: "faint" }, "–");
  return el("time", { datetime: iso, title: iso }, relTime(iso));
}

function duration(startIso, endIso) {
  const a = Date.parse(startIso);
  const b = endIso ? Date.parse(endIso) : Date.now();
  if (Number.isNaN(a) || Number.isNaN(b)) return "";
  const s = Math.max(0, Math.round((b - a) / 1000));
  if (s < 60) return s + "s";
  return Math.floor(s / 60) + "m " + (s % 60) + "s";
}

function statusPill(status) {
  const labels = { queued: "Queued", running: "Running", completed: "Completed", failed: "Failed", interrupted: "Interrupted" };
  return el("span", { class: "pill " + (labels[status] ? status : "") }, labels[status] || String(status));
}

function countBadge(n) {
  const v = Number(n) || 0;
  return el("span", { class: "count-badge " + (v > 0 ? "hot" : "zero"), title: v + " confirmed vulnerabilities" }, String(v));
}

const SEVERITIES = ["info", "low", "medium", "high", "critical"];

function sevBadge(sev) {
  const s = SEVERITIES.includes(sev) ? sev : "info";
  return el("span", { class: "sev " + s }, s.charAt(0).toUpperCase() + s.slice(1));
}

function isActive(status) { return status === "queued" || status === "running"; }

function targetText(scan) {
  return scan.target_name ? scan.target_name : scan.target;
}

function widthClass(fraction) {
  const pct = Math.max(0, Math.min(100, Math.round((fraction * 100) / 5) * 5));
  return "w-" + (fraction > 0 && pct === 0 ? 5 : pct);
}

async function withBusy(button, busyLabel, fn) {
  const original = Array.from(button.childNodes);
  button.disabled = true;
  clear(button);
  button.appendChild(el("span", { class: "spinner", "aria-hidden": "true" }));
  button.appendChild(document.createTextNode(busyLabel));
  try {
    return await fn();
  } finally {
    button.disabled = false;
    clear(button);
    original.forEach((n) => button.appendChild(n));
  }
}

function go(hash) {
  if (window.location.hash === hash) render();
  else window.location.hash = hash;
}

// ----------------------------------------------------------------- meta ----

let meta = null;

async function loadMeta() {
  if (meta) return meta;
  meta = await api("GET", "/api/meta");
  const v = document.getElementById("app-version");
  if (v && meta && meta.version) v.textContent = "v" + meta.version;
  return meta;
}

// -------------------------------------------------------------- routing ----

let pollTimer = null;
let renderSeq = 0;

function stopPolling() {
  if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
}

function parseRoute() {
  const hash = window.location.hash.replace(/^#/, "") || "/";
  const parts = hash.split("/").filter(Boolean);
  if (parts.length === 0) return { name: "dashboard" };
  if (parts[0] === "new") return { name: "new" };
  if (parts[0] === "history") return { name: "history" };
  if (parts[0] === "scans" && parts[1]) return { name: "scan", id: decodeURIComponent(parts[1]) };
  return { name: "notfound" };
}

function setActiveNav(name) {
  document.querySelectorAll(".mainnav a").forEach((a) => {
    a.classList.toggle("active", a.getAttribute("data-route") === name);
    if (a.getAttribute("data-route") === name) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
}

async function render() {
  if (authFailed) return;
  stopPolling();
  clearBanner();
  const seq = ++renderSeq;
  const route = parseRoute();
  setActiveNav(route.name === "scan" ? "" : route.name);
  mount(el("p", { class: "loading" }, "Loading…"));
  try {
    await loadMeta();
    if (seq !== renderSeq) return;
    if (route.name === "dashboard") await renderDashboard(seq);
    else if (route.name === "new") await renderNewScan(seq);
    else if (route.name === "history") await renderHistory(seq, 0, "");
    else if (route.name === "scan") await renderScan(seq, route.id);
    else mount(el("div", { class: "empty" }, el("h2", null, "Page not found"),
      el("p", null, "That address doesn't match any page in the dashboard."),
      el("a", { class: "btn primary", href: "#/" }, "Go to dashboard")));
  } catch (err) {
    if (seq !== renderSeq) return;
    if (err instanceof AuthError) return;
    mount(el("div", { class: "empty" }, el("h2", null, "Couldn't load this page"),
      el("p", null, err && err.message ? err.message : String(err)),
      el("button", { class: "btn", type: "button", onclick: () => render() }, "Try again")));
  }
}

// ------------------------------------------------------------ dashboard ----

async function renderDashboard(seq) {
  const [stats, list] = await Promise.all([
    api("GET", "/api/stats"),
    api("GET", "/api/scans?limit=10&offset=0"),
  ]);
  if (seq !== renderSeq) return;

  const head = el("div", { class: "page-head" },
    el("div", null,
      el("h1", null, "Dashboard"),
      el("p", null, "Confirmed results from live attacks against your MCP servers. A finding only appears here when the attack actually worked.")),
    el("a", { class: "btn primary", href: "#/new" }, "New scan"));

  if (!stats.total_scans) {
    mount(head, el("div", { class: "empty" },
      el("h2", null, "No scans yet"),
      el("p", null, "Point the scanner at an MCP server you're allowed to test. It runs every attack module end to end and reports only what it could prove."),
      el("a", { class: "btn primary", href: "#/new" }, "Run your first scan")));
    return;
  }

  const vuln = Number(stats.vulnerable_findings) || 0;
  const statsRow = el("div", { class: "stats" },
    el("div", { class: "stat" },
      el("div", { class: "stat-value" }, String(stats.total_scans)),
      el("div", { class: "stat-label" },
        "Scans run",
        stats.failed_scans ? " (" + stats.failed_scans + " failed)" : "")),
    el("div", { class: "stat " + (vuln > 0 ? "alert" : "clean") },
      el("div", { class: "stat-value" }, String(vuln)),
      el("div", { class: "stat-label" }, "Confirmed vulnerabilities")),
    el("div", { class: "stat" },
      el("div", { class: "stat-value" }, String(stats.targets_scanned || 0)),
      el("div", { class: "stat-label" }, "Targets scanned")),
    el("div", { class: "stat" },
      el("div", { class: "stat-value" }, stats.last_scan_at ? timeEl(stats.last_scan_at) : "–"),
      el("div", { class: "stat-label" }, "Last scan")));

  const cats = Object.entries(stats.by_category || {}).filter(([, n]) => Number(n) > 0)
    .sort((a, b) => b[1] - a[1]);
  let catSection;
  if (cats.length) {
    const max = Math.max(...cats.map(([, n]) => Number(n)));
    catSection = el("section", { class: "section" },
      el("h2", null, "Vulnerabilities by category"),
      el("div", { class: "panel bars" },
        cats.map(([name, n]) => el("div", { class: "bar-row" },
          el("span", { class: "bar-name", title: name }, name),
          el("div", { class: "bar-track" }, el("div", { class: "bar-fill " + widthClass(Number(n) / max) })),
          el("span", { class: "bar-count" }, String(n))))));
  } else {
    catSection = el("section", { class: "section" },
      el("h2", null, "Vulnerabilities by category"),
      el("p", { class: "muted" }, "No confirmed vulnerabilities across your scans so far."));
  }

  const recent = el("section", { class: "section" },
    el("div", { class: "page-head" },
      el("h2", null, "Recent scans"),
      el("a", { href: "#/history" }, "All scans")),
    scansTable(list.scans || [], { showDelete: false }));

  mount(head, statsRow, catSection, recent);
}

function scansTable(scans, opts) {
  if (!scans.length) {
    return el("p", { class: "muted" }, "No scans match.");
  }
  const rows = scans.map((s) => {
    const open = () => go("#/scans/" + encodeURIComponent(s.id));
    const cells = [
      el("td", null, statusPill(s.status)),
      el("td", { class: "target-cell" },
        el("div", null, targetText(s)),
        s.target_name ? el("div", { class: "tag" }, s.target) : null),
      el("td", { class: "num" }, s.status === "completed" ? countBadge(s.vulnerable_count) : el("span", { class: "faint" }, "–")),
      el("td", null, timeEl(s.started_at)),
      el("td", { class: "faint" }, s.source === "cli" ? "Terminal" : "Dashboard"),
    ];
    if (opts.showDelete) {
      cells.push(el("td", null, el("button", {
        class: "btn small danger", type: "button",
        "aria-label": "Delete scan of " + targetText(s),
        onclick: (ev) => { ev.stopPropagation(); deleteScan(s, opts.onDeleted); },
      }, "Delete")));
    }
    return el("tr", {
      class: "clickable", tabindex: "0",
      onclick: open,
      onkeydown: (ev) => { if (ev.key === "Enter") open(); },
    }, cells);
  });
  const headers = ["Status", "Target", "Vulns", "Started", "Source"];
  if (opts.showDelete) headers.push("");
  return el("div", { class: "table-wrap" },
    el("table", null,
      el("thead", null, el("tr", null, headers.map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", null, rows)));
}

async function deleteScan(scan, after) {
  if (!window.confirm("Delete this scan of " + targetText(scan) + "? This removes it from history.")) return;
  try {
    await api("DELETE", "/api/scans/" + encodeURIComponent(scan.id));
    if (after) after(); else go("#/history");
  } catch (err) { handleError(err); }
}

// ------------------------------------------------------------- new scan ----

const draft = {
  mode: "config",
  transport: "stdio",
  configTarget: "",
  command: "",
  args: "",
  cwd: "",
  url: "",
  headers: [],
  timeout: "30",
  label: "",
};

async function renderNewScan(seq) {
  const targetsResp = await api("GET", "/api/targets");
  if (seq !== renderSeq) return;
  const targets = (targetsResp && targetsResp.targets) || [];
  if (!targets.length && draft.mode === "config" && !draft._chosen) draft.mode = "adhoc";
  if (targets.length && !targets.some((t) => t.name === draft.configTarget)) draft.configTarget = targets[0].name;

  const resultsArea = el("div", { class: "panel" },
    el("h2", null, "Discovered tools"),
    el("p", { class: "muted" }, "Use Test connection to check the target is reachable and see which tools it exposes before you scan."));

  const formArea = el("div");
  const tabs = el("div", { class: "tabs", role: "tablist" });

  function drawTabs() {
    clear(tabs);
    [["config", "From config"], ["adhoc", "Ad-hoc target"]].forEach(([key, label]) => {
      tabs.appendChild(el("button", {
        type: "button", role: "tab",
        "aria-selected": draft.mode === key ? "true" : "false",
        onclick: () => { draft.mode = key; draft._chosen = true; drawTabs(); drawForm(); },
      }, label));
    });
  }

  function buildBody() {
    if (draft.mode === "config") {
      if (!draft.configTarget) throw new Error("Choose a saved target first.");
      return { target_name: draft.configTarget };
    }
    const target = { transport: draft.transport };
    const timeout = Number(draft.timeout);
    if (draft.timeout !== "" && (!Number.isFinite(timeout) || timeout <= 0)) {
      throw new Error("Connect timeout must be a positive number of seconds.");
    }
    if (draft.timeout !== "") target.connect_timeout = timeout;
    if (draft.transport === "stdio") {
      if (!draft.command.trim()) throw new Error("Enter the command that starts the MCP server.");
      target.command = draft.command.trim();
      target.args = draft.args.split("\n").map((a) => a.trim()).filter((a) => a.length);
      if (draft.cwd.trim()) target.cwd = draft.cwd.trim();
    } else {
      if (!draft.url.trim()) throw new Error("Enter the server's streamable-HTTP URL.");
      target.url = draft.url.trim();
      const headers = {};
      for (const h of draft.headers) {
        const name = h.name.trim();
        if (!name && !h.value) continue;
        if (!name) throw new Error("Every header needs a name.");
        headers[name] = h.value;
      }
      if (Object.keys(headers).length) target.headers = headers;
    }
    const body = { target };
    if (draft.label.trim()) body.name = draft.label.trim();
    return body;
  }

  function drawForm() {
    clear(formArea);
    if (draft.mode === "config") {
      if (!targets.length) {
        formArea.appendChild(el("div", { class: "empty" },
          el("h3", null, "No saved targets loaded"),
          el("p", null, "Start the dashboard with a config file to pick targets from a list: mcp-attack-scanner ui --config targets.yaml"),
          el("button", { class: "btn", type: "button", onclick: () => { draft.mode = "adhoc"; draft._chosen = true; drawTabs(); drawForm(); } }, "Enter a target by hand")));
        return;
      }
      const select = el("select", {
        id: "cfg-target",
        onchange: (ev) => { draft.configTarget = ev.target.value; drawConfigInfo(); },
      }, targets.map((t) => el("option", { value: t.name, selected: t.name === draft.configTarget }, t.name)));
      const info = el("div", { class: "field-hint" });
      function drawConfigInfo() {
        clear(info);
        const t = targets.find((x) => x.name === draft.configTarget);
        if (!t) return;
        info.appendChild(el("span", { class: "tag" }, t.transport + "  " + t.target));
        if (t.header_names && t.header_names.length) {
          info.appendChild(el("div", null, "Sends headers: " + t.header_names.join(", ") + " (values stay in the config)"));
        }
      }
      drawConfigInfo();
      formArea.appendChild(el("label", { class: "field", for: "cfg-target" },
        el("span", { class: "field-label" }, "Saved target"), select, info));
      if (meta && meta.config_path) {
        formArea.appendChild(el("p", { class: "faint" }, "Loaded from " + meta.config_path));
      }
      return;
    }

    // Ad-hoc
    const seg = el("div", { class: "segmented", role: "group", "aria-label": "Transport" },
      ["stdio", "http"].map((t) => el("button", {
        type: "button", "aria-pressed": draft.transport === t ? "true" : "false",
        onclick: () => { draft.transport = t; drawForm(); },
      }, t === "stdio" ? "Local process (stdio)" : "Remote (HTTP)")));
    formArea.appendChild(el("div", { class: "field" },
      el("span", { class: "field-label" }, "Transport"), seg));

    const bind = (key) => (ev) => { draft[key] = ev.target.value; };

    if (draft.transport === "stdio") {
      formArea.appendChild(el("label", { class: "field" },
        el("span", { class: "field-label" }, "Command"),
        el("input", { type: "text", value: draft.command, placeholder: "python", spellcheck: "false", autocomplete: "off", oninput: bind("command") })));
      formArea.appendChild(el("p", { class: "note" }, "This runs the command on this machine."));
      formArea.appendChild(el("label", { class: "field" },
        el("span", { class: "field-label" }, "Arguments"),
        el("textarea", { placeholder: "-m\nvulnerable_mcp_lab.server", spellcheck: "false", value: draft.args, oninput: bind("args") }),
        el("span", { class: "field-hint" }, "One argument per line.")));
      formArea.appendChild(el("label", { class: "field" },
        el("span", { class: "field-label" }, "Working directory (optional)"),
        el("input", { type: "text", value: draft.cwd, placeholder: "/path/to/server", spellcheck: "false", oninput: bind("cwd") })));
    } else {
      formArea.appendChild(el("label", { class: "field" },
        el("span", { class: "field-label" }, "Server URL"),
        el("input", { type: "url", value: draft.url, placeholder: "http://127.0.0.1:8081/mcp", spellcheck: "false", oninput: bind("url") })));
      const headerList = el("div");
      function drawHeaders() {
        clear(headerList);
        draft.headers.forEach((h, i) => {
          const valueInput = el("input", {
            type: h.show ? "text" : "password", value: h.value, placeholder: "Bearer …",
            autocomplete: "off", spellcheck: "false", "aria-label": "Header value",
            oninput: (ev) => { h.value = ev.target.value; },
          });
          headerList.appendChild(el("div", { class: "header-row" },
            el("input", { type: "text", value: h.name, placeholder: "Authorization", spellcheck: "false", "aria-label": "Header name", oninput: (ev) => { h.name = ev.target.value; } }),
            valueInput,
            el("button", { class: "btn small", type: "button", onclick: () => { h.show = !h.show; drawHeaders(); } }, h.show ? "Hide" : "Show"),
            el("button", { class: "btn small danger", type: "button", "aria-label": "Remove header", onclick: () => { draft.headers.splice(i, 1); drawHeaders(); } }, "Remove")));
        });
        headerList.appendChild(el("button", { class: "btn small add-header", type: "button", onclick: () => { draft.headers.push({ name: "", value: "", show: false }); drawHeaders(); } }, "Add header"));
      }
      drawHeaders();
      formArea.appendChild(el("div", { class: "field" },
        el("span", { class: "field-label" }, "Headers"),
        el("span", { class: "field-hint" }, "For tokens or API keys the server requires. Values are sent to the target and are not saved in scan history."),
        headerList));
    }

    formArea.appendChild(el("div", { class: "field-grid" },
      el("label", { class: "field" },
        el("span", { class: "field-label" }, "Connect timeout (seconds)"),
        el("input", { type: "number", min: "0.1", step: "any", value: draft.timeout, oninput: bind("timeout") })),
      el("label", { class: "field" },
        el("span", { class: "field-label" }, "Label (optional)"),
        el("input", { type: "text", value: draft.label, placeholder: "staging server", oninput: bind("label") }))));
  }

  const testBtn = el("button", { class: "btn", type: "button" }, "Test connection");
  const runBtn = el("button", { class: "btn primary", type: "button" }, "Run scan");

  testBtn.addEventListener("click", async () => {
    clearBanner();
    let body;
    try { body = buildBody(); } catch (err) { showBanner(err.message); return; }
    await withBusy(testBtn, "Connecting…", async () => {
      try {
        const resp = await api("POST", "/api/tools", body);
        drawTools(resp);
      } catch (err) {
        handleError(err);
        clear(resultsArea);
        resultsArea.appendChild(el("h2", null, "Discovered tools"));
        resultsArea.appendChild(el("p", { class: "muted" }, "Connection failed. See the error above."));
      }
    });
  });

  runBtn.addEventListener("click", async () => {
    clearBanner();
    let body;
    try { body = buildBody(); } catch (err) { showBanner(err.message); return; }
    await withBusy(runBtn, "Starting…", async () => {
      try {
        const resp = await api("POST", "/api/scans", body);
        go("#/scans/" + encodeURIComponent(resp.id));
      } catch (err) { handleError(err); }
    });
  });

  function drawTools(resp) {
    clear(resultsArea);
    const tools = (resp && resp.tools) || [];
    resultsArea.appendChild(el("h2", null, "Discovered tools"));
    resultsArea.appendChild(el("p", { class: "muted" },
      tools.length + (tools.length === 1 ? " tool" : " tools") + " on " + (resp && resp.target ? resp.target : "the target")));
    if (!tools.length) return;
    resultsArea.appendChild(el("div", { class: "table-wrap section" },
      el("table", null,
        el("thead", null, el("tr", null, ["Tool", "Description", "Parameters"].map((h) => el("th", { scope: "col" }, h)))),
        el("tbody", null, tools.map((t) => {
          const props = t.input_schema && typeof t.input_schema === "object" && t.input_schema.properties
            ? Object.keys(t.input_schema.properties) : [];
          return el("tr", null,
            el("td", { class: "mono" }, t.name),
            el("td", null, t.description || el("span", { class: "faint" }, "No description")),
            el("td", { class: "mono" }, props.length ? props.join(", ") : el("span", { class: "faint" }, "none")));
        })))));
  }

  drawTabs();
  drawForm();

  mount(
    el("div", { class: "page-head" },
      el("div", null,
        el("h1", null, "New scan"),
        el("p", null, "Runs every attack module against the target. Only scan servers you own or have permission to test."))),
    el("div", { class: "form-layout" },
      el("div", { class: "panel" }, tabs, formArea, el("div", { class: "btn-row" }, runBtn, testBtn)),
      resultsArea));
}

// ---------------------------------------------------------- scan detail ----

async function renderScan(seq, id) {
  const scan = await api("GET", "/api/scans/" + encodeURIComponent(id));
  if (seq !== renderSeq) return;
  drawScan(scan);
  if (isActive(scan.status)) schedulePoll(seq, id);
}

function schedulePoll(seq, id) {
  stopPolling();
  pollTimer = setTimeout(async () => {
    if (seq !== renderSeq) return;
    try {
      const scan = await api("GET", "/api/scans/" + encodeURIComponent(id));
      if (seq !== renderSeq) return;
      drawScan(scan);
      if (isActive(scan.status)) schedulePoll(seq, id);
    } catch (err) {
      if (seq !== renderSeq) return;
      handleError(err);
      if (!(err instanceof AuthError)) schedulePoll(seq, id);
    }
  }, 1000);
}

function drawScan(scan) {
  const report = scan.report;
  const findings = (report && report.findings) || [];
  const vulns = findings.filter((f) => f.outcome === "vulnerable");
  const errors = findings.filter((f) => f.outcome === "error");

  const actions = el("div", { class: "btn-row" });
  if (report) {
    actions.appendChild(el("button", { class: "btn", type: "button", onclick: () => downloadReport(scan) }, "Download JSON"));
  }
  if (scan.target_name && !isActive(scan.status)) {
    const rerun = el("button", { class: "btn", type: "button" }, "Re-run");
    rerun.addEventListener("click", () => withBusy(rerun, "Starting…", async () => {
      try {
        const resp = await api("POST", "/api/scans", { target_name: scan.target_name });
        go("#/scans/" + encodeURIComponent(resp.id));
      } catch (err) { handleError(err); }
    }));
    actions.appendChild(rerun);
  }
  if (isActive(scan.status) && scan.source === "ui") {
    const cancel = el("button", { class: "btn danger", type: "button" }, "Cancel scan");
    cancel.addEventListener("click", () => withBusy(cancel, "Cancelling…", async () => {
      try {
        await api("POST", "/api/scans/" + encodeURIComponent(scan.id) + "/cancel");
      } catch (err) { handleError(err); }
    }));
    actions.appendChild(cancel);
  }
  if (!isActive(scan.status)) {
    actions.appendChild(el("button", { class: "btn danger", type: "button", onclick: () => deleteScan(scan) }, "Delete"));
  }

  const head = el("div", { class: "scan-head" },
    el("div", null,
      el("div", { class: "finding-top" }, statusPill(scan.status),
        el("span", { class: "faint" }, scan.source === "cli" ? "Run from the terminal" : "Run from the dashboard")),
      el("h1", null, scan.target_name || "Scan"),
      el("div", { class: "scan-target" }, scan.transport + "  " + scan.target),
      el("div", { class: "scan-meta" },
        el("span", null, "Started ", el("strong", null, timeEl(scan.started_at))),
        el("span", null, scan.finished_at ? "Took " : "Running for ", el("strong", null, duration(scan.started_at, scan.finished_at))),
        el("span", { class: "tag" }, "id " + scan.id))),
    actions);

  const parts = [el("p", { class: "back-link" }, el("a", { href: "#/history" }, "Back to history")), head];

  if (scan.status === "failed") {
    parts.push(el("div", { class: "error-box", role: "alert" },
      el("h2", null, "Scan failed"),
      el("pre", null, scan.error || "The scan stopped before it could finish.")));
  } else if (scan.status === "interrupted") {
    parts.push(el("div", { class: "verdict warn" }, "This scan was interrupted",
      el("div", { class: "verdict-sub" }, scan.error || "The dashboard stopped while the scan was running, so results are incomplete.")));
  }

  if (isActive(scan.status) || !report) {
    if (isActive(scan.status)) parts.push(moduleTrace(scan, findings));
  } else {
    const n = (meta && meta.attack_modules ? meta.attack_modules.length : 0);
    if (vulns.length) {
      parts.push(el("div", { class: "verdict bad" },
        vulns.length + (vulns.length === 1 ? " confirmed vulnerability" : " confirmed vulnerabilities"),
        el("div", { class: "verdict-sub" }, "Each one below was proven by actually running the attack against the target.")));
    } else if (errors.length) {
      parts.push(el("div", { class: "verdict warn" },
        "No confirmed vulnerabilities, but " + errors.length + (errors.length === 1 ? " module" : " modules") + " could not complete",
        el("div", { class: "verdict-sub" }, "Coverage is incomplete. Check the errors below before treating this target as clean.")));
    } else {
      parts.push(el("div", { class: "verdict good" },
        "No confirmed vulnerabilities. All " + (n || "") + (n === 1 ? " attack module" : " attack modules") + " ran clean.",
        el("div", { class: "verdict-sub" }, "Clean means none of the implemented attacks succeeded. It is not proof the server has no other weaknesses.")));
    }
    parts.push(moduleTrace(scan, findings));
    if (findings.length) {
      parts.push(el("section", { class: "section" },
        el("h2", null, "Findings"),
        findings.map(findingCard)));
    }
  }

  mount(...parts);
}

function moduleTrace(scan, findings) {
  const modules = (meta && meta.attack_modules) || [];
  const progress = scan.progress || { current: null, completed: [] };
  const completed = new Set(progress.completed || []);
  const finished = !isActive(scan.status);
  const hitIds = new Set(findings.filter((f) => f.outcome === "vulnerable").map((f) => f.attack_id));
  const errIds = new Set(findings.filter((f) => f.outcome === "error").map((f) => f.attack_id));

  const items = modules.map((m) => {
    let state = "pending";
    let label = scan.status === "queued" ? "Waiting for a free slot" : "Pending";
    if (finished && scan.report) {
      state = hitIds.has(m.attack_id) ? "hit" : errIds.has(m.attack_id) ? "errored" : "done";
      label = hitIds.has(m.attack_id) ? "Vulnerable" : errIds.has(m.attack_id) ? "Could not complete" : "No issue found";
    } else if (completed.has(m.attack_id)) {
      state = hitIds.has(m.attack_id) ? "hit" : "done";
      label = "Done";
    } else if (progress.current === m.attack_id) {
      state = "running";
      label = "Running";
    } else if (finished) {
      label = "Did not run";
    }
    return el("li", { class: state },
      el("span", { class: "trace-node", "aria-hidden": "true" }),
      el("div", null,
        el("span", { class: "trace-title" }, m.title || m.attack_id),
        el("span", { class: "trace-state" }, label)),
      m.description ? el("div", { class: "trace-desc" }, m.description) : null);
  });

  return el("section", { class: "section" },
    el("h2", null, "Attack modules"),
    el("div", { class: "panel" }, el("ol", { class: "trace", "aria-live": finished ? null : "polite" }, items)));
}

function findingCard(f) {
  const isError = f.outcome === "error";
  const sev = SEVERITIES.includes(f.severity) ? f.severity : "info";
  const outcomeLabels = {
    vulnerable: "Vulnerable",
    not_vulnerable: "Not vulnerable",
    inconclusive: "Inconclusive",
    error: "Module could not complete",
  };

  const evidence = f.evidence && typeof f.evidence === "object" ? Object.entries(f.evidence) : [];
  return el("article", { class: "finding sev-" + sev + (isError ? " is-error" : "") },
    el("div", { class: "finding-top" },
      isError ? null : sevBadge(sev),
      el("span", { class: "outcome" + (isError ? " error" : "") }, outcomeLabels[f.outcome] || String(f.outcome)),
      f.category ? el("span", { class: "tag" }, f.category) : null,
      el("span", { class: "tag faint" }, f.attack_id)),
    el("h3", null, f.title || f.attack_id),
    f.description ? el("p", { class: "finding-desc" }, f.description) : null,
    evidence.length ? el("dl", { class: "evidence" }, evidence.map(([k, v]) => [
      el("dt", null, k),
      el("dd", null, evidenceValue(v)),
    ])) : null);
}

function evidenceValue(v) {
  const text = typeof v === "string" ? v : JSON.stringify(v, null, 2);
  const pre = el("pre", null, text === undefined ? String(v) : text);
  const lines = (text || "").split("\n").length;
  if (lines <= 6 && (text || "").length <= 600) return pre;
  pre.classList.add("collapsed");
  const toggle = el("button", { class: "btn link", type: "button", "aria-expanded": "false" }, "Show more");
  toggle.addEventListener("click", () => {
    const collapsed = pre.classList.toggle("collapsed");
    toggle.textContent = collapsed ? "Show more" : "Show less";
    toggle.setAttribute("aria-expanded", collapsed ? "false" : "true");
  });
  return [pre, toggle];
}

function downloadReport(scan) {
  const payload = JSON.stringify(scan.report, null, 2);
  const blob = new Blob([payload], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: "scan-" + String(scan.id).replace(/[^A-Za-z0-9_-]/g, "") + ".json" });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// -------------------------------------------------------------- history ----

const PAGE_SIZE = 50;

async function renderHistory(seq, offset, targetFilter) {
  const q = "/api/scans?limit=" + PAGE_SIZE + "&offset=" + offset +
    (targetFilter ? "&target=" + encodeURIComponent(targetFilter) : "");
  const [list, targetsResp] = await Promise.all([api("GET", q), api("GET", "/api/targets")]);
  if (seq !== renderSeq) return;

  const names = new Set(((targetsResp && targetsResp.targets) || []).map((t) => t.name));
  (list.scans || []).forEach((s) => { if (s.target_name) names.add(s.target_name); });
  if (targetFilter) names.add(targetFilter);

  const filter = el("select", {
    "aria-label": "Filter by target",
    onchange: (ev) => renderHistory(renderSeq, 0, ev.target.value).catch(handleError),
  },
  el("option", { value: "", selected: !targetFilter }, "All targets"),
  Array.from(names).sort().map((n) => el("option", { value: n, selected: n === targetFilter }, n)));

  const total = Number(list.total) || 0;
  const from = total ? offset + 1 : 0;
  const to = Math.min(offset + PAGE_SIZE, total);
  const prev = el("button", { class: "btn small", type: "button", disabled: offset <= 0,
    onclick: () => renderHistory(renderSeq, Math.max(0, offset - PAGE_SIZE), targetFilter).catch(handleError) }, "Previous");
  const next = el("button", { class: "btn small", type: "button", disabled: offset + PAGE_SIZE >= total,
    onclick: () => renderHistory(renderSeq, offset + PAGE_SIZE, targetFilter).catch(handleError) }, "Next");

  const body = total || targetFilter
    ? scansTable(list.scans || [], { showDelete: true, onDeleted: () => renderHistory(renderSeq, offset, targetFilter).catch(handleError) })
    : el("div", { class: "empty" },
      el("h2", null, "No scans yet"),
      el("p", null, "Scans you run here or from the terminal show up in this list."),
      el("a", { class: "btn primary", href: "#/new" }, "Run your first scan"));

  mount(
    el("div", { class: "page-head" },
      el("div", null,
        el("h1", null, "History"),
        el("p", null, "Every scan, from the dashboard and the terminal.")),
      el("a", { class: "btn primary", href: "#/new" }, "New scan")),
    el("div", { class: "toolbar" }, filter),
    body,
    total ? el("div", { class: "pager" }, el("span", null, from + "–" + to + " of " + total), prev, next) : null);
}

// ---------------------------------------------------------------- start ----

window.addEventListener("hashchange", render);
document.addEventListener("DOMContentLoaded", render);
