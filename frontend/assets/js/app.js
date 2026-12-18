import { api, hasToken, setToken } from "./api.js";

const $ = id => document.getElementById(id);
const nav = [...document.querySelectorAll("[data-view]")];
const state = { view: "overview", incidentOffset: 0, auditOffset: 0, pending: null, incident: null };
const pageSize = 30;

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function feedback(text = "", error = false, target = $("message")) {
  target.textContent = text;
  target.classList.toggle("error", error);
}

function listen(node, event, handler, target) {
  node.addEventListener(event, async message => {
    if (event === "submit") message.preventDefault();
    const trigger = message.submitter || (node.tagName === "BUTTON" ? node : null);
    if (trigger) trigger.disabled = true;
    try {
      feedback("", false, target);
      await handler(message);
    } catch (error) {
      feedback(error.message, true, target);
    } finally {
      if (trigger) trigger.disabled = false;
    }
  });
}

function button(text, handler) {
  const node = element("button", text);
  node.type = "button";
  listen(node, "click", handler);
  return node;
}

function table(target, headings, rows, columnClasses = []) {
  if (!rows.length) {
    target.replaceChildren(element("p", "No records to display."));
    return;
  }
  const node = element("table");
  const head = node.createTHead().insertRow();
  for (const title of headings) {
    const th = element("th", title);
    th.scope = "col";
    head.append(th);
  }
  const body = node.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    values.forEach((value, index) => {
      const cell = row.insertCell();
      if (columnClasses[index]) cell.className = columnClasses[index];
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? "—";
    });
  }
  target.replaceChildren(node);
}

function graph(image, svg) {
  image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;
}

function date(value) {
  return value ? new Date(value).toLocaleString() : "—";
}

function severity(value) {
  const colors = { "High Risk": "badge risk", Suspicious: "badge warning", Normal: "badge normal" };
  return element("span", value, colors[value] || "badge neutral");
}

function statusBadge(value) {
  const map = {
    New: "badge risk",
    Investigating: "badge warning",
    Resolved: "badge normal",
    Active: "badge normal",
    Blocked: "badge risk",
    "No permission": "badge risk",
    "Not found": "badge warning"
  };
  return element("span", value, map[value] || "badge info");
}

function options(select, names) {
  const chosen = select.value;
  select.replaceChildren(...names.map(name => new Option(name, name)));
  if (names.includes(chosen)) select.value = chosen;
}

function fields(form) {
  return Object.fromEntries(new FormData(form));
}

function populate(form, values) {
  for (const [name, value] of Object.entries(values)) {
    const input = form.elements.namedItem(name);
    if (!input) continue;
    if (input.type === "checkbox") input.checked = Boolean(value);
    else input.value = value ?? "";
  }
}

function actions(...buttons) {
  const wrapper = element("div", undefined, "actions");
  wrapper.append(...buttons);
  return wrapper;
}

function pages(container, size, offset, change) {
  const previous = button("Previous", () => change(offset - pageSize));
  previous.disabled = offset === 0;
  const next = button("Next", () => change(offset + pageSize));
  next.disabled = size < pageSize;
  $(container).replaceChildren(previous, next);
}

function severityBar(counts) {
  const high = counts["High Risk"] || 0;
  const susp = counts.Suspicious || 0;
  const norm = counts.Normal || 0;
  const total = high + susp + norm;
  const panel = $("severity-chart");
  panel.hidden = total === 0;
  if (!total) return;

  const head = element("div", undefined, "sev-bar-head");
  head.append(
    element("strong", "Threat severity distribution"),
    element("span", `${total} total · ${high} High Risk · ${susp} Suspicious · ${norm} Normal`)
  );
  const track = element("div", undefined, "sev-track");
  for (const [count, cls] of [[high, "sev-seg-risk"], [susp, "sev-seg-warn"], [norm, "sev-seg-norm"]]) {
    if (!count) continue;
    const seg = element("div", undefined, cls);
    seg.style.width = `${(count / total) * 100}%`;
    track.append(seg);
  }
  panel.replaceChildren(head, track);
}

function effortCell(cost, maxCost) {
  const wrap = element("div", undefined, "effort-cell");
  wrap.append(element("span", cost, "mono"));
  const track = element("div", undefined, "effort-track");
  const fill = element("div", undefined, "effort-fill");
  fill.style.width = `${maxCost > 0 ? Math.max(8, Math.round((cost / maxCost) * 100)) : 8}%`;
  track.append(fill);
  wrap.append(track);
  return wrap;
}

async function overview() {
  const result = await api("/overview");
  const lockdownOn = Boolean(result.access.lockdown_enabled);
  const topPill = $("topbar-lockdown");
  if (topPill) {
    topPill.textContent = lockdownOn ? "Lockdown: Active" : "Lockdown: Off";
    topPill.className = lockdownOn ? "badge risk" : "badge neutral";
  }

  const metrics = [
    ["High risk", result.incidents["High Risk"] || 0, "metric-risk"],
    ["Suspicious", result.incidents.Suspicious || 0, "metric-warn"],
    ["Normal", result.incidents.Normal || 0, "metric-normal"],
    ["Topology hosts", result.hosts, "metric-info"],
    ["Lockdown", lockdownOn ? "Enabled" : "Off", lockdownOn ? "metric-lockdown" : ""]
  ];
  $("metrics").replaceChildren(...metrics.map(([label, value, accent]) => {
    const card = element("div", undefined, `panel metric ${accent}`.trim());
    card.append(element("small", label), element("strong", value));
    return card;
  }));
  severityBar(result.incidents);
  table(
    $("recent"),
    ["Time", "Event", "Source", "Severity", "Status"],
    result.recent.map(row => [date(row.timestamp), row.event_type, row.source_ip, severity(row.severity), statusBadge(row.status)]),
    ["mono", "nowrap", "mono", "nowrap", "nowrap"]
  );
  table(
    $("log-monitors"),
    ["Log file", "Status", "Offset (bytes)"],
    (result.monitored_logs || []).map(item => [item.path, statusBadge(item.state), item.bytes_read]),
    ["mono", "nowrap", "mono"]
  );
}

async function triage() {
  const query = new URLSearchParams({ limit: pageSize, offset: state.incidentOffset });
  for (const [name, value] of Object.entries(fields($("filters")))) if (value) query.set(name, value);
  const rows = await api(`/incidents?${query}`);
  table(
    $("incidents"),
    ["Time", "Event", "Source", "Severity", "Status", "Response"],
    rows.map(row => [
      date(row.timestamp), row.event_type, row.source_ip, severity(row.severity), statusBadge(row.status),
      actions(
        button("Review", () => {
          state.incident = row.id;
          $("incident-title").textContent = row.event_type;
          $("incident-raw").textContent = row.raw_line || "No raw log line available.";
          populate($("incident-response"), { status: row.status, advisory: "" });
          feedback("", false, $("guidance"));
          $("incident-dialog").showModal();
        }),
        button("Resolve", async () => {
          await api(`/incidents/${row.id}/respond`, { method: "POST", data: { status: "Resolved" } });
          await triage();
          feedback(`Incident #${row.id} marked Resolved.`);
        }),
        button("Block Rule", async () => {
          const res = await api(`/incidents/${row.id}/respond`, {
            method: "POST",
            data: { status: "Investigating", advisory: "ufw" }
          });
          await triage();
          feedback(res.guidance || `UFW block rule saved for ${row.source_ip}.`);
        })
      )
    ]),
    ["mono", "nowrap", "mono", "nowrap", "nowrap", "nowrap"]
  );
  pages("incident-pages", rows.length, state.incidentOffset, offset => {
    state.incidentOffset = offset;
    return triage();
  });
}

async function topology() {
  const [{ hosts, svg }, links] = await Promise.all([api("/topology/hosts"), api("/topology/links")]);
  graph($("topology-image"), svg);
  const link = $("link-form").elements;
  const names = hosts.map(row => row.name);
  options(link.source_host, names);
  options(link.target_host, names);
  table(
    $("hosts"),
    ["Host", "IP", "Role", "CVSS", "Actions"],
    hosts.map(row => [
      row.name, row.ip, row.role, row.cvss_score,
      actions(button("Edit", () => {
        populate($("host-form"), { ...row, record_id: row.id });
        $("host-save").textContent = "Save host";
        $("host-form").elements.name.focus();
      }), button("Delete", async () => {
        if (!window.confirm(`Delete ${row.name} and its links?`)) return;
        await api(`/topology/hosts/${row.id}`, { method: "DELETE" });
        await topology();
      }))
    ]),
    ["nowrap", "mono", "nowrap", "mono", "nowrap"]
  );
  table(
    $("links"),
    ["Source", "Target", "Port", "State", "Actions"],
    links.map(row => [
      row.source_host, row.target_host, `${row.port}/${row.protocol}`, statusBadge(row.is_blocked ? "Blocked" : "Active"),
      actions(button("Edit", () => {
        populate($("link-form"), { ...row, record_id: row.id });
        $("link-save").textContent = "Save link";
        link.source_host.focus();
      }), button("Delete", async () => {
        await api(`/topology/links/${row.id}`, { method: "DELETE" });
        await topology();
      }))
    ]),
    ["nowrap", "nowrap", "mono", "nowrap", "nowrap"]
  );
}

async function ai() {
  const { hosts } = await api("/topology/hosts");
  const names = hosts.filter(row => !row.is_isolated).map(row => row.name);
  const form = $("search-form").elements;
  const hadGoal = Boolean(form.goal_host.value);
  options(form.start_host, names);
  options(form.goal_host, names);
  if (!hadGoal && names.length > 1) form.goal_host.selectedIndex = 1;
}

function renderAnalysis(result) {
  const panel = element("article", undefined, "panel");
  const data = element("div", undefined, "scroll");
  if (result.results) {
    panel.append(element("h2", "Search results"));
    if (result.formulation) {
      const f = result.formulation;
      const specGrid = element("div", undefined, "formulation-grid");
      for (const [label, val] of [
        ["Initial state", f.initial_state],
        ["Goal state", f.goal_state],
        ["State space", `${f.state_space_size} active hosts · ${f.active_transitions} links`],
        ["Cost model", f.cost_model],
        ["Admissible heuristic", f.heuristic]
      ]) {
        const tile = element("div", undefined, "spec-tile");
        tile.append(element("small", label), element("span", val));
        specGrid.append(tile);
      }
      panel.append(specGrid);
    }
    const image = element("img");
    image.alt = "Network topology with selected route highlighted";
    const graphPanel = element("div", undefined, "graph route-graph");
    graphPanel.append(image);
    graph(image, result.svg);
    panel.append(graphPanel, data);
    const maxEffort = Math.max(0, ...result.results.map(item => Number(item.total_cost) || 0));
    table(
      data,
      ["Algorithm", "Route", "Hops", "Effort", "Visited", "Time (ms)"],
      result.results.map(item => [
        element("span", item.algorithm === "astar" ? "A*" : item.algorithm.toUpperCase(), "badge info"),
        item.found ? item.path.join(" → ") : "Unreachable", item.hops, effortCell(item.total_cost, maxEffort),
        item.nodes_expanded, item.execution_time_ms
      ]),
      ["nowrap", "cell-wrap", "mono", "nowrap", "mono", "mono"]
    );
    const blastStrip = element("div", undefined, "blast-strip");
    blastStrip.append(element("strong", "Blast radius:"));
    for (const [host, hops] of Object.entries(result.blast_radius)) {
      blastStrip.append(element("span", `${host} (${hops})`, "badge info"));
    }
    const traceList = element("div", undefined, "trace-list");
    for (const item of result.results) {
      const row = element("div", undefined, "trace-row");
      const name = item.algorithm === "astar" ? "A*" : item.algorithm.toUpperCase();
      row.append(
        element("span", `${name} Traversal`, "badge neutral"),
        element("span", (item.traversal_order || []).join(" → "), "mono")
      );
      traceList.append(row);
    }
    panel.append(blastStrip, traceList);
  } else {
    panel.append(element("h2", "Containment options"), element("p", `Baseline effort: ${result.baseline_cost ?? "unreachable"}`), data);
    table(
      data,
      ["Type", "Target", "Remaining effort", "Effect"],
      result.options.map(item => [
        item.type, item.target, item.remaining_cost,
        element("span", item.disconnected ? "Disconnected" : `+${item.cost_increase} effort`, item.disconnected ? "badge normal" : "badge warning")
      ]),
      ["nowrap", "nowrap", "mono", "nowrap"]
    );
  }
  $("analysis").replaceChildren(panel);
}

function countdown() {
  const pending = state.pending;
  $("pending").hidden = !pending;
  if (!pending) return;
  const remaining = Math.max(0, Math.ceil((Date.parse(pending.pending_confirm_until) - Date.now()) / 1000));
  $("countdown").textContent = remaining ? `Confirm from an allowed IP within ${remaining}s.` : "Checking rollback status…";
  $("confirm-access").disabled = remaining === 0;
  if (!remaining && state.view === "access" && !state.loadingAccess) {
    state.loadingAccess = true;
    refreshAccess().catch(error => feedback(error.message, true)).finally(() => { state.loadingAccess = false; });
  }
}

function showAccess(config) {
  populate($("access-form"), config);
  state.pending = config.pending_confirm_until ? config : null;
  countdown();
}

async function refreshAccess() {
  showAccess(await api("/access/config"));
}

function showBot(config) {
  populate($("telegram-form"), { ...config, token: "", password: "" });
  $("telegram-form").elements.token.placeholder = config.bot_token_masked || "";
  $("telegram-form").elements.password.placeholder = config.password_set ? "Password saved" : "";
}

async function access() {
  const [policy, bot] = await Promise.all([api("/access/config"), api("/telegram/config")]);
  showAccess(policy);
  showBot(bot);
}

async function audit() {
  const rows = await api(`/audit?limit=${pageSize}&offset=${state.auditOffset}`);
  table(
    $("audit-events"),
    ["Time", "Actor", "Source", "Action", "Details"],
    rows.map(row => [date(row.timestamp), row.actor, row.source_ip, row.event_action, row.details]),
    ["mono", "nowrap", "mono", "mono", "cell-wrap"]
  );
  pages("audit-pages", rows.length, state.auditOffset, offset => {
    state.auditOffset = offset;
    return audit();
  });
}

const views = { overview, triage, topology, ai, access, audit };

async function show(view, focus = true) {
  state.view = view;
  const section = $(view);
  section.inert = true;
  for (const item of nav) {
    const current = item.dataset.view === view;
    if (current) item.setAttribute("aria-current", "page");
    else item.removeAttribute("aria-current");
    $(item.dataset.view).hidden = !current;
  }
  if (focus) $("content").focus();
  try {
    await views[view]();
  } finally {
    section.inert = false;
  }
}

function showLogin(message = "") {
  $("workspace").hidden = true;
  $("login").hidden = false;
  if ($("incident-dialog").open) $("incident-dialog").close();
  feedback(message, Boolean(message), $("login-message"));
  $("login-form").elements.username.focus();
}

async function enter(user) {
  $("account").textContent = user.username;
  $("login").hidden = true;
  $("workspace").hidden = false;
  await show("overview");
}

listen($("login-form"), "submit", async () => {
  const form = $("login-form");
  const user = await api("/auth/login", { method: "POST", data: fields(form) });
  form.reset();
  setToken(user.token);
  await enter(user);
}, $("login-message"));
listen($("logout"), "click", async () => {
  await api("/auth/logout", { method: "POST" });
  setToken("");
  showLogin();
});
document.addEventListener("session-expired", () => showLogin("Session expired. Sign in again."));
for (const item of nav) listen(item, "click", () => show(item.dataset.view));
listen($("refresh-overview"), "click", overview);
listen($("refresh-audit"), "click", audit);
listen($("filters"), "submit", () => { state.incidentOffset = 0; return triage(); });
listen($("upload"), "submit", async () => {
  const form = $("upload");
  const file = form.elements.file.files[0];
  if (!file || file.size > 1_500_000) throw new Error("Choose a log file smaller than 1.5 MB");
  const result = await api("/logs/ingest", { method: "POST", data: { filename: file.name, content: await file.text() } });
  form.reset();
  state.incidentOffset = 0;
  await triage();
  feedback(`Imported ${result.inserted}. Skipped ${result.skipped}. Duplicates ${result.duplicates}.`);
});
for (const sampleBtn of document.querySelectorAll("[data-sample]")) {
  listen(sampleBtn, "click", async () => {
    const name = sampleBtn.dataset.sample;
    const result = await api(`/logs/sample/${encodeURIComponent(name)}`, { method: "POST" });
    state.incidentOffset = 0;
    await triage();
    feedback(`Sample ${name}: imported ${result.inserted}, duplicates ${result.duplicates}.`);
  });
}
listen($("ai-auto-triage"), "click", async () => {
  const result = await api("/ai/auto-triage", { method: "POST" });
  const container = $("triage-trace");
  if (!result.processed) {
    container.replaceChildren();
    feedback("No 'New' incidents to auto-triage.");
    return;
  }
  const traceBox = element("div", undefined, "scroll");
  table(
    traceBox,
    ["ID", "Event", "Severity", "Entry Node", "A* Cost", "Blast (2h)", "New Status", "Action"],
    result.traces.map(t => [
      `#${t.id}`, t.event_type, severity(t.severity), t.start_host,
      t.astar_cost, t.blast_2hops, statusBadge(t.new_status), t.action
    ]),
    ["mono", "nowrap", "nowrap", "nowrap", "mono", "mono", "nowrap", "nowrap"]
  );
  container.replaceChildren(traceBox);
  await triage();
  feedback(`Autonomous AI Agent triaged ${result.processed} incident(s) using A* & BFS.`);
});
listen($("incident-response"), "submit", async () => {
  const data = fields($("incident-response"));
  data.advisory ||= null;
  const result = await api(`/incidents/${state.incident}/respond`, { method: "POST", data });
  feedback(result.guidance || "Incident response saved.", false, $("guidance"));
  await triage();
}, $("guidance"));
$("close-incident").addEventListener("click", () => $("incident-dialog").close());

for (const [id, key, numbers, toggle] of [
  ["host-form", "host", ["cvss_score", "x", "y"], "is_isolated"],
  ["link-form", "link", ["port", "friction"], "is_blocked"]
]) {
  const form = $(id);
  form.addEventListener("reset", () => {
    form.elements.record_id.value = "";
    $(`${key}-save`).textContent = `Add ${key}`;
  });
  listen(form, "submit", async () => {
    const { record_id, ...data } = fields(form);
    for (const field of numbers) data[field] = Number(data[field]);
    data[toggle] = form.elements[toggle].checked;
    const base = `/topology/${key}s`;
    await api(record_id ? `${base}/${record_id}` : base, { method: record_id ? "PUT" : "POST", data });
    form.reset();
    await topology();
    feedback(`Saved ${key}.`);
  });
}
listen($("reset-topology"), "click", async () => {
  if (!window.confirm("Replace the current topology with the sample topology?")) return;
  await api("/topology/reset", { method: "POST" });
  $("host-form").reset();
  $("link-form").reset();
  await topology();
});
listen($("search-form"), "submit", async event => {
  const data = fields($("search-form"));
  data.radius = Number(data.radius);
  const action = event.submitter?.value || "search";
  if (action !== "search") delete data.algorithm;
  renderAnalysis(await api(`/ai/${action}`, { method: "POST", data }));
});
listen($("access-form"), "submit", async () => {
  const form = $("access-form");
  const data = { ...fields(form), lockdown_enabled: form.elements.lockdown_enabled.checked,
    enforce_kernel: form.elements.enforce_kernel.checked };
  showAccess(await api("/access/config", { method: "PUT", data }));
  feedback("Access policy saved.");
});
listen($("confirm-access"), "click", async () => {
  if (!state.pending) return;
  showAccess(await api("/access/confirm", { method: "POST", data: { updated_at: state.pending.updated_at } }));
  feedback("Access confirmed.");
});
listen($("rollback-access"), "click", async () => {
  showAccess(await api("/access/rollback", { method: "POST" }));
  feedback("Access policy restored.");
});
listen($("telegram-form"), "submit", async () => {
  const form = $("telegram-form");
  const data = { ...fields(form), enabled: form.elements.enabled.checked };
  data.session_ttl_minutes = Number(data.session_ttl_minutes);
  if (!data.token) delete data.token;
  if (!data.password) delete data.password;
  showBot(await api("/telegram/config", { method: "PUT", data }));
  feedback("Telegram settings saved.");
});
listen($("test-telegram"), "click", async () => {
  const result = await api("/telegram/test", { method: "POST" });
  feedback(result.ok ? `Connected to @${result.bot_username}.` : "Telegram long polling is unavailable.", !result.ok);
});
for (const item of document.querySelectorAll("[data-export]")) {
  listen(item, "click", async () => {
    const format = item.dataset.export;
    const blob = await api(`/reports/export?format=${format}`, { download: true });
    const url = URL.createObjectURL(blob);
    const download = element("a");
    download.href = url;
    download.download = `cyberguard-report.${format}`;
    download.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}
setInterval(() => {
  if (state.view === "access" && !$("workspace").hidden) countdown();
}, 1000);
setInterval(() => {
  if (state.view === "triage" && !$("workspace").hidden && !document.hidden && !$("incident-dialog").open
      && state.incidentOffset === 0 && !$("triage").inert) {
    triage().catch(error => feedback(error.message, true));
  }
}, 15000);

if (hasToken()) {
  api("/auth/me").then(enter).catch(error => showLogin(error.message));
}
