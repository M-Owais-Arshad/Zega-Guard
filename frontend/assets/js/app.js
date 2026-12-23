import { api, hasToken, setToken } from "./api.js";
import { TopologyMap } from "./topology.js";

const $ = id => document.getElementById(id);
const nav = [...document.querySelectorAll("[data-view]")];
const state = { view: "overview", incidentOffset: 0, auditOffset: 0, pending: null, incident: null,
  activityPeriod: 24, activityRows: null, activitySelection: null, viewRequest: 0, incidentRequest: 0,
  overviewRequest: 0, auditRequest: 0, nextAccessPoll: 0, viewAbort: null, evidenceAbort: null,
  countdownTimer: null, triageTimer: null };
state.filters = { scope: "operations" };
const pageSize = 30;
const validViews = new Set(["overview", "triage", "topology", "ai", "access", "audit"]);

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function showToast(text, error = false) {
  const stack = $("toast-stack");
  if (!stack || !text) return;
  const item = element("div", text, `toast${error ? " error" : ""}`);
  stack.append(item);
  while (stack.children.length > 3) stack.firstElementChild.remove();
  setTimeout(() => item.remove(), error ? 6500 : 3500);
}

function feedback(text = "", error = false, target = $("message")) {
  target.setAttribute("role", error ? "alert" : "status");
  target.setAttribute("aria-atomic", "true");
  target.replaceChildren(...(text ? [element("span", text, "feedback-text")] : []));
  target.classList.toggle("error", error);
  if (text && target === $("message")) showToast(text, error);
}

function confirmAction(title, body, okLabel = "Confirm") {
  const dialog = $("confirm-dialog");
  $("confirm-title").textContent = title;
  $("confirm-body").textContent = body;
  $("confirm-ok").textContent = okLabel;
  return new Promise(resolve => {
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      resolve(dialog.returnValue === "confirm");
    };
    dialog.returnValue = "cancel";
    dialog.addEventListener("close", onClose);
    dialog.showModal();
  });
}

function listen(node, event, handler, target) {
  node.addEventListener(event, async message => {
    if (event === "submit") message.preventDefault();
    const trigger = message.submitter || (node.tagName === "BUTTON" ? node : null);
    if (trigger) {
      trigger.disabled = true;
      trigger.setAttribute("aria-busy", "true");
    }
    try {
      feedback("", false, target);
      await handler(message);
    } catch (error) {
      if (error?.name !== "AbortError") feedback(error.message, true, target);
    } finally {
      if (trigger) {
        trigger.disabled = false;
        trigger.removeAttribute("aria-busy");
        if (trigger === $("confirm-access") && state.pending) countdown();
      }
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

function date(value) {
  return value ? new Date(value).toLocaleString() : "—";
}

function severity(value) {
  const colors = { "High Risk": "badge risk", Suspicious: "badge warning", Normal: "badge normal" };
  return element("span", value, colors[value] || "badge neutral");
}

function statusBadge(value) {
  const map = {
    New: "badge info",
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

function pages(container, hasMore, offset, change) {
  const previous = button("Previous", () => change(Math.max(0, offset - pageSize)));
  previous.disabled = offset === 0;
  const next = button("Next", () => change(offset + pageSize));
  next.disabled = !hasMore;
  $(container).replaceChildren(previous, next);
}

const series = [["High Risk", "bar-risk"], ["Suspicious", "bar-warning"], ["Normal", "bar-normal"]];

function renderActivity() {
  const chart = $("activity-chart");
  const detail = $("activity-detail");
  if (!state.activityRows) {
    chart.replaceChildren(element("p", "Loading recorded events…", "empty"));
    detail.textContent = "";
    $("activity-review").hidden = true;
    return;
  }
  const shortRange = state.activityPeriod === 24;
  const step = 2 * 3_600_000;
  const count = shortRange ? 12 : 7;
  const now = Date.now();
  const today = new Date(now);
  const localMidnight = offset => new Date(today.getFullYear(), today.getMonth(), today.getDate() + offset).getTime();
  const bucketEnd = new Date(today.getFullYear(), today.getMonth(), today.getDate(),
    today.getHours() + 2 - (today.getHours() % 2)).getTime();
  const start = shortRange ? bucketEnd - count * step : localMidnight(1 - count);
  const buckets = Array.from({ length: count }, (_, i) => ({
    start: shortRange ? start + step * i : localMidnight(i + 1 - count),
    end: shortRange ? start + step * (i + 1) : localMidnight(i + 2 - count),
    counts: { "High Risk": 0, Suspicious: 0, Normal: 0 },
    latest: null
  }));
  for (const row of state.activityRows) {
    const timestamp = new Date(row.timestamp).getTime();
    const bucket = timestamp <= now ? buckets.find(item => timestamp >= item.start
      && (timestamp < item.end || (item.end === now && timestamp === now))) : null;
    if (bucket && Object.hasOwn(bucket.counts, row.severity)) {
      bucket.counts[row.severity]++;
      if (!bucket.latest || timestamp > bucket.latest.timestamp) bucket.latest = { id: row.id, timestamp };
    }
  }
  const totals = buckets.map(bucket => Object.values(bucket.counts).reduce((sum, value) => sum + value, 0));
  const max = Math.max(...totals);
  if (!max) {
    const blank = element("div", undefined, "activity-blank");
    blank.append(element("strong", shortRange ? "No events in the last 24 hours" : "No events in the last 7 days"),
      element("p", shortRange && state.activityRows.length
        ? "Check the wider time range for earlier records."
        : "Imported operational logs and live collection will appear here.", "panel-sub"),
      button(shortRange && state.activityRows.length ? "View 7 days" : "Open incident queue",
        () => shortRange && state.activityRows.length ? selectActivityPeriod(168) : openFilteredQueue({})));
    chart.replaceChildren(blank);
    detail.textContent = "";
    state.activityReview = null;
    $("activity-review").hidden = true;
    return;
  }
  const foundIndex = totals.findLastIndex(Boolean);
  const selected = Math.max(0, Math.min(buckets.length - 1, state.activitySelection ?? (foundIndex >= 0 ? foundIndex : 0)));
  const formatter = new Intl.DateTimeFormat(undefined, shortRange ? { hour: "numeric" } : { weekday: "short" });
  const compactClock = new Intl.DateTimeFormat(undefined, { hour: "2-digit", hourCycle: "h23" });
  const detailClock = new Intl.DateTimeFormat(undefined, shortRange ? { hour: "numeric", minute: "2-digit" }
    : { weekday: "short", month: "short", day: "numeric" });
  const column = element("div", undefined, "chart-scale mono");
  column.append(element("span", max), element("span", "0"));
  const grid = element("div", undefined, "chart-grid");
  grid.classList.toggle("is-hourly", shortRange);
  grid.style.setProperty("--bucket-count", String(count));
  const bars = buckets.map((bucket, index) => {
    const caption = formatter.format(bucket.start);
    const description = `${date(bucket.start)} – ${date(Math.min(bucket.end, now))} · ${totals[index]} events`;
    const bar = button("", () => {
      state.activitySelection = index;
      updateSelection(index);
    });
    bar.className = "chart-bucket";
    bar.setAttribute("aria-label", description);
    bar.title = description;
    const stack = element("span", undefined, "bucket-stack");
    for (const [name, cls] of series) {
      const segment = element("i", undefined, cls);
      segment.style.height = `${(bucket.counts[name] / max) * 100}%`;
      stack.append(segment);
    }
    const label = element("span", caption, "bucket-label mono");
    if (shortRange) {
      label.classList.add("bucket-wide");
      bar.append(stack, label, element("span", compactClock.format(bucket.start), "bucket-label bucket-compact mono"));
    } else {
      bar.append(stack, label);
    }
    return bar;
  });
  const updateSelection = index => {
    const bucket = buckets[index];
    bars.forEach((bar, barIndex) => bar.setAttribute("aria-pressed", String(index === barIndex)));
    const rangeLabel = shortRange ? `${detailClock.format(bucket.start)} – ${detailClock.format(bucket.end)}` : detailClock.format(bucket.start);
    detail.textContent = `${rangeLabel} · ${bucket.counts["High Risk"]} high risk · ${bucket.counts.Suspicious} suspicious · ${bucket.counts.Normal} normal`;
    state.activityReview = bucket.latest?.id;
    $("activity-review").hidden = !state.activityReview;
  };
  grid.append(...bars);
  chart.replaceChildren(column, grid);
  updateSelection(selected);
}

async function loadActivity(signal, reqId) {
  try {
    const rows = await api(`/overview/activity?hours=${state.activityPeriod}`, { signal });
    if (reqId !== undefined && reqId !== state.overviewRequest) return;
    state.activityRows = rows;
    renderActivity();
  } catch (error) {
    if (error?.name === "AbortError") return;
    $("activity-chart").replaceChildren(element("p", "Activity unavailable. Refresh to retry.", "empty"));
    $("activity-detail").textContent = "";
    $("activity-review").hidden = true;
  }
}

function effortCell(cost, maxCost) {
  if (cost === null || cost === undefined) return "—";
  const wrap = element("div", undefined, "effort-cell");
  wrap.append(element("span", cost, "mono"));
  const track = element("div", undefined, "effort-track");
  const fill = element("div", undefined, "effort-fill");
  fill.style.width = `${maxCost > 0 ? Math.max(8, Math.round((cost / maxCost) * 100)) : 8}%`;
  track.append(fill);
  wrap.append(track);
  return wrap;
}

async function overview(signal) {
  const reqId = ++state.overviewRequest;
  const [result] = await Promise.all([api("/overview", { signal }), loadActivity(signal, reqId)]);
  if (reqId !== state.overviewRequest) return;
  const lockdownOn = Boolean(result.access.lockdown_enabled);
  const topPill = $("topbar-lockdown");
  if (topPill) {
    topPill.textContent = result.access.pending_confirm_until ? "Lockdown: Pending" : lockdownOn ? "Lockdown: Active" : "Lockdown: Off";
    topPill.className = result.access.pending_confirm_until ? "badge warning" : lockdownOn ? "badge risk" : "badge neutral";
  }

  const metrics = [
    ["New incidents", result.open_counts.New || 0, "metric-info", { status: "New" }, "Awaiting review"],
    ["Investigating", result.open_counts.Investigating || 0, "metric-warn", { status: "Investigating" }, "In progress"],
    ["High-risk records", result.incidents["High Risk"] || 0, "metric-risk", { severity: "High Risk" }, "All recorded statuses"],
    ["Managed assets", result.hosts, "metric-normal", null, "Saved topology"]
  ];
  $("metrics").replaceChildren(...metrics.map(([label, value, accent, filters, scope]) => {
    const card = button("", () => filters ? openFilteredQueue(filters) : show("topology"));
    card.className = `metric ${accent}`;
    card.append(element("small", label), element("strong", value), element("span", scope, "metric-scope"));
    return card;
  }));
  table(
    $("recent"),
    ["Event", "Severity", "Status", ""],
    result.recent.map(row => [eventCell(row), severity(row.severity), statusBadge(row.status),
      button("Review", () => openIncident(row.id))]),
    ["cell-wrap", "nowrap", "nowrap", "nowrap"]
  );
  const monitored = result.monitored_logs || [];
  const sampleBtn = document.querySelector('[data-incident-scope="sample"]');
  if (sampleBtn) sampleBtn.textContent = result.sample_count > 0 ? `Training samples (${result.sample_count})` : "Training samples";
  const active = monitored.filter(item => item.state === "Active").length;
  $("collection-summary").textContent = monitored.length
    ? `${active} of ${monitored.length} sources readable`
    : "Live log sources are unconfigured";
  $("overview-import").hidden = Boolean(monitored.length);
  $("overview-inventory").textContent = `${result.hosts} ${result.hosts === 1 ? "asset" : "assets"} · ${result.links} ${result.links === 1 ? "directed link" : "directed links"}`;
  $("overview-access").textContent = result.access.pending_confirm_until ? "Awaiting confirmation"
    : lockdownOn ? (result.access.enforce_kernel ? "Application and firewall" : "Application allowlist") : "Lockdown disabled";
  $("collection-details").hidden = !monitored.length;
  table(
    $("log-monitors"),
    ["Log file", "Status", "Offset (bytes)"],
    monitored.map(item => [item.path, statusBadge(item.state), item.bytes_read]),
    ["mono", "nowrap", "mono"]
  );
}

const sourceNames = { upload: "File import", live: "Live monitor", system: "Panel", sample: "Training sample", legacy: "Historical" };

function eventCell(row) {
  const item = element("div", undefined, "event-cell");
  item.append(element("strong", row.event_type), element("small", date(row.timestamp)));
  return item;
}

function sourceCell(row) {
  const item = element("div", undefined, "source-cell");
  const file = element("small", row.source_log || "—", "mono");
  if (row.source_log) file.title = row.source_log;
  item.append(element("span", sourceNames[row.source_kind] || row.source_kind), file);
  return item;
}

async function openIncident(id) {
  const reqId = ++state.incidentRequest;
  const detail = await api(`/incidents/${id}`);
  if (reqId !== state.incidentRequest) return;
  state.incident = detail;
  $("incident-title").textContent = detail.event_type;
  $("incident-raw").textContent = detail.raw_line || "No raw log line available.";
  $("copy-raw").hidden = !detail.raw_line;
  $("incident-meta").replaceChildren(...Object.entries({
    Severity: detail.severity,
    "Source IP": detail.source_ip,
    "Recorded target": detail.target_host,
    "Collection source": sourceNames[detail.source_kind] || detail.source_kind,
    Log: detail.source_log,
    "Topology match": detail.matched_host || "No unique active asset match"
  }).map(([label, value]) => {
    const item = element("div");
    item.append(element("dt", label), element("dd", value));
    return item;
  }));
  $("incident-route").hidden = !detail.matched_host;
  const form = $("incident-response");
  populate(form, { status: detail.status, advisory: "", note: "" });
  form.elements.advisory.disabled = detail.source_kind === "sample";
  table($("incident-history"), ["Time", "Analyst", "Status", "Advisory", "Note"],
    detail.history.map(item => [date(item.timestamp), item.actor, item.status, item.advisory || "—", item.note || "—"]));
  feedback("", false, $("guidance"));
  if (!$("incident-dialog").open) $("incident-dialog").showModal();
}

async function triage({ background = false, signal } = {}) {
  const samples = state.filters.scope === "sample";
  for (const toggle of document.querySelectorAll("[data-incident-scope]")) {
    toggle.setAttribute("aria-pressed", String(toggle.dataset.incidentScope === state.filters.scope));
  }
  $("training-panel").hidden = !samples;
  $("triage-sources").hidden = samples;
  $("operational-import").hidden = samples;
  $("server-log-panel").hidden = samples;
  $("jump-import").hidden = samples;
  $("queue-title").textContent = samples ? "Training queue" : "Operational queue";
  $("queue-scope-note").textContent = samples ? "Practice records are excluded from operational totals."
    : "Imported operational logs and live collector events";
  const query = new URLSearchParams({ limit: pageSize + 1, offset: state.incidentOffset });
  for (const [name, value] of Object.entries(state.filters)) if (value) query.set(name, value);
  const requestId = (state.triageRequest || 0) + 1;
  state.triageRequest = requestId;
  const rawRows = await api(`/incidents?${query}`, { signal });
  if (requestId !== state.triageRequest) return;
  const hasMore = rawRows.length > pageSize;
  const rows = rawRows.slice(0, pageSize);
  const snapshot = JSON.stringify([String(query), rows, hasMore]);
  if (background && snapshot === state.triageSnapshot) return;
  state.triageSnapshot = snapshot;
  const fileNote = state.filters.source_log ? ` · File: ${state.filters.source_log}` : "";
  $("queue-summary").textContent = rows.length
    ? `Showing ${state.incidentOffset + 1}–${state.incidentOffset + rows.length} · Most recently added first${fileNote}`
    : (samples ? "Load a fixture or clear the filters to see training records." : "No operational records match these filters.") + fileNote;
  table(
    $("incidents"),
    ["Event", "Source IP", "Source & file", "Severity", "Status", ""],
    rows.map(row => [
      eventCell(row), row.source_ip, sourceCell(row),
      severity(row.severity), statusBadge(row.status), button("Review", () => openIncident(row.id))
    ]),
    ["cell-wrap", "mono", "cell-wrap", "nowrap", "nowrap", "nowrap"]
  );
  pages("incident-pages", hasMore, state.incidentOffset, offset => {
    state.incidentOffset = offset;
    return triage();
  });
  if (!background) loadLogSources(signal);
}

async function loadLogSources(signal) {
  const container = $("custom-log-sources");
  const select = $("filter-source-log");
  const scope = state.filters.scope;
  try {
    const data = await api(`/logs/sources?scope=${encodeURIComponent(scope)}`, { signal });
    if (select) {
      const selected = state.filters.source_log || "";
      const options = [new Option("All log files", "")];
      const seen = new Set([""]);
      for (const item of data.log_files || []) {
        seen.add(item.source_log);
        const stateNote = item.state && (item.state !== "Active" || item.count === 0) ? ` · ${item.state}` : "";
        options.push(new Option(`${item.source_log} (${item.count}${stateNote})`, item.source_log));
      }
      if (selected && !seen.has(selected)) {
        options.push(new Option(`${selected} (selected)`, selected));
      }
      select.replaceChildren(...options);
      select.value = selected;
    }
    if (!container || scope === "sample") return;
    const statusByPath = new Map((data.sources || []).map(item => [item.path, item.state]));
    const custom = data.custom_paths || [];
    if (!custom.length) {
      container.hidden = true;
      container.replaceChildren();
      return;
    }
    container.hidden = false;
    table(
      container,
      ["Path", "Status", ""],
      custom.map(path => {
        const actions = element("div", undefined, "actions");
        actions.append(
          button("View logs", async () => {
            populate($("filters"), { scope: "operations", source_log: path });
            await applyFilters();
            $("queue-title")?.scrollIntoView({ behavior: "smooth", block: "start" });
          }),
          button("Remove", async () => {
            if (!await confirmAction("Remove monitored path", `Stop live monitoring "${path}"? Existing incidents will be preserved.`, "Remove path")) return;
            await api(`/logs/sources?path=${encodeURIComponent(path)}`, { method: "DELETE" });
            await loadLogSources();
            feedback(`Stopped monitoring ${path}.`);
          })
        );
        return [path, statusBadge(statusByPath.get(path) || "Active"), actions];
      }),
      ["mono cell-wrap", "nowrap", "nowrap"]
    );
  } catch (error) {
    if (error?.name !== "AbortError" && container && scope !== "sample") {
      container.hidden = false;
      container.replaceChildren(element("p", error.message));
    }
  }
}

const assetMap = new TopologyMap({
  viewport: $("topology-map"),
  canvas: $("map-links"),
  layer: $("map-nodes"),
  picker: $("map-asset-select"),
  zoom: $("map-zoom"),
  empty: $("map-empty"),
  inspect: inspectAsset
});

function inspectAsset(host, connections) {
  const inspector = $("map-inspector");
  if (!host) {
    inspector.replaceChildren(element("h2", "Asset details"), element("p", "Select a saved asset to inspect it."));
    return;
  }
  const heading = element("div", undefined, "asset-inspector-heading");
  heading.append(element("small", host.role), element("h2", host.name),
    element("span", host.ip, "mono"));
  const details = element("div", undefined, "asset-details");
  details.append(element("span", `CVSS ${Number(host.cvss_score).toFixed(1)}`, "badge neutral"),
    element("span", host.is_isolated ? "Isolated in model" : "Included in model",
      host.is_isolated ? "badge warning" : "badge normal"));

  const route = button("Open Route Lab", async () => {
    state.context = { matched_host: host.name };
    resetAnalysis();
    await show("ai");
  });
  route.disabled = Boolean(host.is_isolated) || assetMap.points.size < 2;
  if (route.disabled) {
    route.title = host.is_isolated ? "Isolated hosts are excluded from Route Lab" : "Add another host to trace routes";
  }
  const edit = button("Edit asset", () => editTopologyHost(host));
  const peers = element("div", undefined, "asset-peer-list");
  if (!connections.length) peers.append(element("p", "No connections in the saved topology.", "panel-sub"));
  for (const link of connections) {
    const outgoing = link.source_host === host.name;
    const peer = outgoing ? link.target_host : link.source_host;
    const peerButton = button("", () => {
      assetMap.select(peer, true);
      $("map-asset-select").focus();
    });
    peerButton.className = "asset-peer";
    const left = element("span");
    const stateText = link.is_blocked || host.is_isolated || assetMap.points.get(peer)?.host.is_isolated
      ? "Blocked" : "Configured";
    left.append(element("strong", peer), element("small", `${outgoing ? "Outbound" : "Inbound"} · ${stateText}`));
    peerButton.append(left, element("span", `${link.protocol}/${link.port}`, "mono"));
    peers.append(peerButton);
  }
  const evidence = element("div", undefined, "asset-evidence");
  evidence.textContent = "Checking recorded events…";
  inspector.replaceChildren(heading, details, actions(route, edit),
    element("h3", "Connections"), peers, element("h3", "Matching operational events"), evidence);
  loadAssetEvidence(host, evidence);
}

async function loadAssetEvidence(host, target) {
  state.evidenceAbort?.abort();
  const controller = new AbortController();
  state.evidenceAbort = controller;
  try {
    const results = await Promise.all([host.name, host.ip].map(query =>
      api(`/incidents?scope=operations&limit=30&q=${encodeURIComponent(query)}`, { signal: controller.signal })));
    if (controller.signal.aborted) return;
    const byId = new Map();
    const name = host.name.trim().toLowerCase();
    for (const row of results.flat()) {
      const recordedTarget = row.target_host.trim().toLowerCase();
      if (row.source_ip === host.ip || recordedTarget === name || recordedTarget === host.ip) byId.set(row.id, row);
    }
    const evidence = [...byId.values()].sort((a, b) => b.id - a.id).slice(0, 3);
    target.replaceChildren(...evidence.map(row => {
      const event = button("", () => openIncident(row.id));
      event.className = "asset-event";
      event.append(eventCell(row), severity(row.severity));
      return event;
    }));
    if (!evidence.length) target.textContent = "No exact IP or target matches in recent records.";
  } catch (error) {
    if (error?.name === "AbortError") return;
    target.textContent = error.message;
  }
}

function openInventory(focusTarget = $("inventory-title")) {
  const editor = $("topology-editor");
  if (!editor.open) {
    state.inventoryTrigger = document.activeElement;
    editor.showModal();
  }
  focusTarget.focus({ preventScroll: focusTarget === $("inventory-title") });
}

function editTopologyHost(host) {
  populate($("host-form"), { ...host, record_id: host.id });
  $("host-save").textContent = "Save host";
  openInventory($("host-form").elements.name);
}

async function topology(signal) {
  const [{ hosts }, links] = await Promise.all([
    api("/topology/hosts", { signal }),
    api("/topology/links", { signal })
  ]);
  assetMap.load(hosts, links);
  const exampleInventory = hosts.length && hosts.every(host =>
    /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|2001:db8(?::|$))/i.test(host.ip));
  $("topology-count").textContent = `${hosts.length} ${hosts.length === 1 ? "asset" : "assets"} · ${links.length} ${links.length === 1 ? "directed link" : "directed links"}${exampleInventory ? " · Example IP ranges" : ""}`;
  const link = $("link-form").elements;
  const names = hosts.map(row => row.name);
  options(link.source_host, names);
  options(link.target_host, names);
  if (names.length > 1 && link.target_host.value === link.source_host.value) {
    link.target_host.value = names.find(name => name !== link.source_host.value);
  }
  const delHost = row => {
    const btn = element("button", "Delete");
    btn.type = "button";
    listen(btn, "click", async () => {
      if (!await confirmAction("Delete host", `Delete ${row.name} and its connected links?`, "Delete host")) return;
      await api(`/topology/hosts/${row.id}`, { method: "DELETE" });
      await topology();
      feedback(`Deleted host ${row.name}.`, false, $("topology-message"));
    }, $("topology-message"));
    return btn;
  };
  const delLink = row => {
    const btn = element("button", "Delete");
    btn.type = "button";
    listen(btn, "click", async () => {
      if (!await confirmAction("Delete link", `Delete link ${row.source_host} → ${row.target_host} (${row.port}/${row.protocol})?`, "Delete link")) return;
      await api(`/topology/links/${row.id}`, { method: "DELETE" });
      await topology();
      feedback("Deleted link.", false, $("topology-message"));
    }, $("topology-message"));
    return btn;
  };
  table(
    $("hosts"),
    ["Host", "IP", "Role", "CVSS", "Actions"],
    hosts.map(row => [
      row.name, row.ip, row.role, row.cvss_score,
      actions(button("Edit", () => editTopologyHost(row)), delHost(row))
    ]),
    ["nowrap", "mono", "nowrap", "mono", "nowrap"]
  );
  table(
    $("links"),
    ["Source", "Target", "Port", "Friction", "State", "Actions"],
    links.map(row => [
      row.source_host, row.target_host, `${row.port}/${row.protocol}`, row.friction,
      statusBadge(row.is_blocked ? "Blocked" : "Active"),
      actions(button("Edit", () => {
        populate($("link-form"), { ...row, record_id: row.id });
        $("link-save").textContent = "Save link";
        link.source_host.focus();
      }), delLink(row))
    ]),
    ["nowrap", "nowrap", "mono", "mono", "nowrap", "nowrap"]
  );
}

async function loadSearchHistory(signal) {
  const container = $("search-history");
  if (!container) return;
  try {
    const rows = await api("/ai/history", { signal });
    table(
      container,
      ["Time", "Entry", "Goal", "Algorithm", "Hops", "Effort", "Checked"],
      rows.map(row => [
        date(row.timestamp), row.start_host, row.goal_host,
        element("span", searchMethods[row.algorithm]?.[0] || row.algorithm, "badge info"),
        row.hops < 0 ? "—" : row.hops,
        row.total_cost < 0 ? "—" : row.total_cost,
        row.nodes_expanded,
      ]),
      ["mono", "nowrap", "nowrap", "nowrap", "mono", "mono", "mono"]
    );
  } catch (error) {
    if (error?.name !== "AbortError") container.replaceChildren(element("p", error.message));
  }
}

async function ai(signal) {
  const [{ hosts }] = await Promise.all([api("/topology/hosts", { signal }), loadSearchHistory(signal)]);
  const names = hosts.filter(row => !row.is_isolated).map(row => row.name);
  const form = $("search-form").elements;
  const hadGoal = Boolean(form.goal_host.value);
  options(form.start_host, names);
  options(form.goal_host, names);
  if (!hadGoal && names.length > 1) form.goal_host.selectedIndex = 1;
  if (state.context && names.includes(state.context.matched_host)) {
    form.start_host.value = state.context.matched_host;
    if (form.goal_host.value === form.start_host.value) {
      form.goal_host.value = names.find(name => name !== form.start_host.value) || names[0];
    }
    const origin = state.context.id ? `Incident #${state.context.id} · Recorded asset` : "Selected inventory asset";
    $("analysis-context").textContent = `${origin}: ${state.context.matched_host}. Choose the goal to assess exposure.`;
    $("analysis-context").hidden = false;
  } else {
    $("analysis-context").hidden = true;
  }
}

const searchMethods = {
  bfs: ["BFS", "Breadth-first search checks nearby hosts first and finds the route with the fewest hops."],
  dfs: ["DFS", "Depth-first search follows one branch before going back to check another."],
  ucs: ["UCS", "Uniform-cost search checks routes in order of accumulated effort."],
  astar: ["A*", "A* checks routes using effort so far plus an estimate of the effort still needed."]
};

function searchModelNotes(model) {
  const disclosure = element("details", undefined, "analysis-details");
  const body = element("div", undefined, "analysis-detail-body");
  const scope = element("dl", undefined, "formulation-grid");
  for (const [label, value] of [
    ["Entry host", model.initial_state],
    ["Goal host", model.goal_state],
    ["Topology included", `${model.state_space_size} active hosts · ${model.active_transitions} directed links`]
  ]) {
    const item = element("div");
    item.append(element("dt", label), element("dd", value));
    scope.append(item);
  }
  const formulas = element("div", undefined, "formula-grid");
  for (const [title, description, formula] of [
    ["Effort per hop", "The destination host’s CVSS score and the link’s friction set the modeled cost of each hop. The route’s effort is the sum of those costs.", model.cost_model],
    ["A* estimate", "A* multiplies the fewest remaining hops by the cheapest hop cost in this model. This gives a lower bound on the remaining effort.", model.heuristic]
  ]) {
    const item = element("div", undefined, "formula-note");
    item.append(element("h3", title), element("p", description, "panel-sub"), element("code", formula));
    formulas.append(item);
  }
  body.append(scope, formulas);
  disclosure.append(element("summary", "Search model and formulas"), body);
  return disclosure;
}

function renderAnalysis(result) {
  const panel = element("article", undefined, "panel analysis-output");
  const data = element("div", undefined, "scroll");
  if (result.results) {
    panel.append(element("h2", "Search results"));
    const routes = element("div", undefined, "route-selector");
    routes.setAttribute("role", "group");
    routes.setAttribute("aria-label", "Select route to inspect");
    const map = element("div", undefined, "route-result");
    const traversal = element("details", undefined, "analysis-details");
    const traceSummary = element("summary");
    const traceBody = element("div", undefined, "analysis-detail-body");
    traversal.append(traceSummary, traceBody);
    function showRoute(index) {
      const selected = result.results[index];
      if (!selected) return;
      for (const [i, control] of [...routes.children].entries()) {
        control.setAttribute("aria-pressed", String(index === i));
      }
      const [name, method] = searchMethods[selected.algorithm] || [String(selected.algorithm || "Search"), ""];
      const caption = selected.found ? `${name} route` : `${name} · No traversable route`;
      const flow = element("ol", undefined, "route-flow");
      flow.append(...selected.path.map(host => element("li", host)));
      const details = element("p", caption, "route-caption");
      details.setAttribute("aria-live", "polite");
      map.replaceChildren(details);
      if (selected.path.length) map.append(flow);
      const metrics = element("dl", undefined, "route-metrics");
      for (const [label, value] of [
        ["Hops", selected.hops], ["Effort", selected.total_cost],
        ["Hosts checked", selected.nodes_expanded], ["Runtime", `${selected.execution_time_ms} ms`]
      ]) {
        const metric = element("div");
        metric.append(element("dt", label), element("dd", value ?? "—"));
        metrics.append(metric);
      }
      map.append(metrics);
      traceSummary.textContent = `Search order · ${name}`;
      const order = element("ol", undefined, "trace-list");
      order.setAttribute("aria-label", "Hosts in the order checked");
      if (selected.traversal_order.length > 8) order.tabIndex = 0;
      order.append(...selected.traversal_order.map(host => element("li", host)));
      traceBody.replaceChildren(
        element("p", method, "trace-method"),
        element("p", "This list records the hosts checked during the search. It can include branches outside the returned route.", "panel-sub"),
        order
      );
    }
    result.results.forEach((item, index) => {
      routes.append(button(searchMethods[item.algorithm][0], () => showRoute(index)));
    });
    if (result.results.length) showRoute(0);
    if (result.results.length > 1) panel.append(routes);
    panel.append(map);
    const maxEffort = Math.max(0, ...result.results.map(item => Number(item.total_cost) || 0));
    if (result.results.length > 1) table(
      data,
      ["Algorithm", "Route", "Hops", "Effort", "Hosts checked", "Time (ms)"],
      result.results.map(item => [
        element("span", searchMethods[item.algorithm][0], "badge info"),
        item.found ? item.path.join(" → ") : "Unreachable", item.hops, effortCell(item.total_cost, maxEffort),
        item.nodes_expanded, item.execution_time_ms
      ]),
      ["nowrap", "cell-wrap", "mono", "nowrap", "mono", "mono"]
    );
    if (result.results.length > 1) panel.append(data);
    const blastStrip = element("div", undefined, "blast-strip");
    blastStrip.append(element("strong", "Reachable from entry"));
    for (const [host, hops] of Object.entries(result.blast_radius)) {
      blastStrip.append(element("span", `${host} · ${hops} ${hops === 1 ? "hop" : "hops"}`, "badge info"));
    }
    panel.append(blastStrip);
    panel.append(traversal);
    if (result.formulation) panel.append(searchModelNotes(result.formulation));
  } else {
    panel.append(element("h2", "Containment options"), element("p", `Baseline effort: ${result.baseline_cost ?? "unreachable"}`), data);
    table(
      data,
      ["Type", "Target", "Remaining effort", "Effect"],
      result.options.map(item => [
        item.type, item.label || item.target, item.remaining_cost,
        element("span", item.disconnected ? "Disconnected" : `+${item.cost_increase} effort`, item.disconnected ? "badge normal" : "badge warning")
      ]),
      ["nowrap", "cell-wrap", "mono", "nowrap"]
    );
  }
  $("analysis").replaceChildren(panel);
}

function resetAnalysis() {
  const panel = element("article", undefined, "panel analysis-empty");
  panel.append(element("h2", "Analysis results"),
    element("p", "Choose a goal, then run a search or compare algorithms.", "panel-sub"));
  $("analysis").replaceChildren(panel);
}

function countdown() {
  const pending = state.pending;
  $("pending").hidden = !pending;
  if (!pending) return;
  const remaining = Math.max(0, Math.ceil((Date.parse(pending.pending_confirm_until) - Date.now()) / 1000));
  $("countdown").textContent = remaining ? `Confirm from an allowed IP within ${remaining}s.` : "Checking rollback status…";
  $("countdown-fill").style.setProperty("--time-left", String(Math.min(remaining / 60, 1)));
  $("confirm-access").disabled = remaining === 0;
  if (!remaining && !state.loadingAccess && Date.now() >= state.nextAccessPoll) {
    state.loadingAccess = true;
    state.nextAccessPoll = Date.now() + 3000;
    refreshAccess().catch(error => feedback(error.message, true)).finally(() => { state.loadingAccess = false; });
  }
}

function syncPortPresets() {
  const input = $("access-form").elements.protected_ports;
  if (!input) return;
  const raw = input.value.trim().toLowerCase();
  const isAll = raw === "all" || raw === "*";
  const active = new Set(isAll ? ["all"] : input.value.split(",").map(item => item.trim()).filter(Boolean));
  for (const btn of document.querySelectorAll(".port-presets button[data-port]")) {
    btn.setAttribute("aria-pressed", String(active.has(btn.dataset.port)));
  }
}

function showAccess(config) {
  populate($("access-form"), config);
  syncPortPresets();
  state.clientIp = config.client_ip || "";
  const useIpBtn = $("use-my-ip");
  if (useIpBtn) {
    const isLoopback = !state.clientIp || state.clientIp === "127.0.0.1" || state.clientIp === "::1";
    useIpBtn.disabled = isLoopback;
    useIpBtn.title = isLoopback ? "Connect via public/VPN IP to autofill" : `Use ${state.clientIp}`;
  }
  const kernelCheck = $("access-form").elements.enforce_kernel;
  const kernelHint = $("kernel-hint");
  if (kernelCheck && kernelHint) {
    const unavailable = config.kernel_enforce_available === false && !config.enforce_kernel;
    kernelCheck.disabled = unavailable;
    kernelHint.hidden = !unavailable;
    kernelHint.textContent = unavailable
      ? "Kernel firewall enforcement is disabled on this host (set ZEGA_GUARD_ENFORCE=1 on Linux to enable)."
      : "";
  }
  const backupNote = config.backup_ip ? ` · Backup: ${config.backup_ip}` : "";
  const isAll = String(config.protected_ports || "").trim().toLowerCase() === "all";
  const portsNote = config.protected_ports ? (isAll ? " · Scope: Full server (All ports)" : ` · Ports: ${config.protected_ports}`) : "";
  const selfNote = state.clientIp && state.clientIp !== "127.0.0.1" && state.clientIp !== "::1" ? ` · Your IP: ${state.clientIp}` : "";
  $("access-summary").textContent = config.lockdown_enabled
    ? `${config.pending_confirm_until ? "Pending confirmation" : "Active"} · ${config.enforce_kernel ? "App and Linux firewall" : "Application only"} · ${config.whitelist_ip}${backupNote}${portsNote}${selfNote}`
    : `Lockdown is off. Enabling it starts a 60-second confirmation window.${portsNote}${selfNote}`;
  $("topbar-lockdown").textContent = config.pending_confirm_until ? "Lockdown: Pending"
    : config.lockdown_enabled ? "Lockdown: Active" : "Lockdown: Off";
  $("topbar-lockdown").className = `badge ${config.pending_confirm_until ? "warning" : config.lockdown_enabled ? "risk" : "neutral"}`;
  state.pending = config.pending_confirm_until ? config : null;
  state.nextAccessPoll = 0;
  countdown();
}

async function refreshAccess() {
  showAccess(await api("/access/config"));
}

function showBot(config) {
  populate($("telegram-form"), { ...config, token: "", password: "" });
  $("telegram-form").elements.token.placeholder = config.bot_token_masked || "";
  $("telegram-form").elements.password.placeholder = config.password_set ? "Password saved" : "";
  $("telegram-summary").textContent = config.enabled
    ? "Enabled for the configured private administrator chat."
    : "Disabled. Save bot credentials and test the connection before relying on recovery.";
}

async function access(signal) {
  const [policy, bot] = await Promise.all([
    api("/access/config", { signal }),
    api("/telegram/config", { signal })
  ]);
  showAccess(policy);
  showBot(bot);
}

async function loadPlaybooks(signal) {
  const container = $("saved-playbooks");
  if (!container) return;
  try {
    const rows = await api("/remediation/rules", { signal });
    table(
      container,
      ["Time", "Target IP", "Backend", "Command", ""],
      rows.map(row => [
        date(row.created_at), row.target_ip, element("span", row.backend, "badge info"),
        element("pre", row.command_text),
        button("Copy", async () => {
          if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(row.command_text);
          feedback("Command copied.");
        }),
      ]),
      ["mono", "mono", "nowrap", "cell-wrap", "nowrap"]
    );
  } catch (error) {
    if (error?.name !== "AbortError") container.replaceChildren(element("p", error.message));
  }
}

async function audit(signal) {
  const reqId = ++state.auditRequest;
  const [rawRows] = await Promise.all([
    api(`/audit?limit=${pageSize + 1}&offset=${state.auditOffset}`, { signal }),
    loadPlaybooks(signal),
  ]);
  if (reqId !== state.auditRequest) return;
  const hasMore = rawRows.length > pageSize;
  state.auditRows = rawRows.slice(0, pageSize);
  renderAudit();
  pages("audit-pages", hasMore, state.auditOffset, offset => {
    state.auditOffset = offset;
    return audit();
  });
}

function formatAuditDetails(action, raw) {
  if (action === "auth.login") return "Signed in";
  if (action === "auth.logout") return "Signed out";
  if (action === "auth.password_change") return "Password updated · Other sessions revoked";
  if (action === "topology.reset") return "Restored sample topology";
  if (action === "access.confirm") return "Access policy confirmed";
  if (!raw || raw === "{}") return "—";
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    return String(raw);
  }
  if (!data || typeof data !== "object") return String(raw);
  if (action === "incident.respond") {
    const parts = [`Incident #${data.id} → ${data.status}`];
    if (data.advisory) parts.push(`Advisory: ${data.advisory}`);
    if (data.note) parts.push(data.note);
    return parts.join(" · ");
  }
  if (action === "logs.ingest" || action === "logs.sample_ingest") {
    const file = data.file || data.filename || "log";
    return `${file}: ${data.inserted ?? 0} imported, ${data.duplicates ?? 0} duplicates`;
  }
  if (action === "logs.source.add") {
    return `Scanned ${data.kind || "path"} ${data.scanned_path}: ${data.added ?? 0} added (${data.total_found ?? 0} found)`;
  }
  if (action === "logs.source.remove") return `Stopped monitoring ${data.path}`;
  if (action === "topology.host.add") {
    return data.host ? `Added ${data.host} (${data.ip})` : `Added host #${data.id}`;
  }
  if (action === "topology.host.edit") {
    if (data.previous_host && data.host) return `Renamed ${data.previous_host} → ${data.host} (${data.ip})`;
    return data.host ? `Updated ${data.host} (${data.ip})` : `Updated host #${data.id}`;
  }
  if (action === "topology.host.delete") {
    return data.host ? `Deleted ${data.host} (${data.ip})` : `Deleted host #${data.id}`;
  }
  if (action === "topology.link.add" || action === "topology.link.edit" || action === "topology.link.delete") {
    const verb = action.endsWith(".add") ? "Added" : action.endsWith(".edit") ? "Updated" : "Deleted";
    return data.source && data.target
      ? `${verb} link ${data.source} → ${data.target} (${data.protocol}/${data.port})`
      : `${verb} link #${data.id}`;
  }
  if (action === "topology.discover_local") {
    const parts = [`Detected ${data.host} (${data.ip})`];
    if (data.ports?.length) parts.push(`Ports: ${data.ports.join(", ")}`);
    if (data.removed_samples) parts.push(`Cleared ${data.removed_samples} sample hosts`);
    return parts.join(" · ");
  }
  if (action === "access.update" || action === "access.recover") {
    if (!data.lockdown_enabled) return "Lockdown disabled";
    const parts = ["Lockdown enabled", data.whitelist_ip];
    if (data.backup_ip) parts.push(`Backup: ${data.backup_ip}`);
    if (data.protected_ports) parts.push(`Ports: ${data.protected_ports}`);
    return parts.filter(Boolean).join(" · ");
  }
  if (action === "access.rollback") {
    return data.automatic ? "Automatic rollback after confirmation timeout" : "Manual policy rollback";
  }
  if (action === "access.firewall_rollback") return "Firewall apply failed · Policy restored";
  if (action === "telegram.update") return "Telegram recovery settings updated";
  const entries = Object.entries(data).filter(([, value]) => value !== null && value !== "");
  return entries.length ? entries.map(([key, value]) => `${key.replace(/_/g, " ")}: ${Array.isArray(value) ? value.join(", ") : value}`).join(" · ") : "—";
}

function renderAudit() {
  const query = $("audit-filter").value.trim().toLowerCase();
  const rows = (state.auditRows || []).filter(row => {
    const summary = formatAuditDetails(row.event_action, row.details);
    return [row.actor, row.source_ip, row.event_action, row.details, summary]
      .some(value => String(value ?? "").toLowerCase().includes(query));
  });
  table(
    $("audit-events"),
    ["Time", "Actor", "Source", "Action", "Details"],
    rows.map(row => {
      const detailCell = element("span", formatAuditDetails(row.event_action, row.details));
      if (row.details && row.details !== "{}") detailCell.title = row.details;
      return [date(row.timestamp), row.actor, row.source_ip, row.event_action, detailCell];
    }),
    ["mono", "nowrap", "mono", "mono", "cell-wrap"]
  );
}

const views = { overview, triage: signal => triage({ signal }), topology, ai, access, audit };

function setMobileNav(open) {
  const topbar = document.querySelector(".topbar");
  if (topbar) document.documentElement.style.setProperty("--topbar-h", `${topbar.offsetHeight}px`);
  $("mobile-nav").setAttribute("aria-expanded", String(open));
  $("workspace").classList.toggle("nav-open", open);
  for (const section of document.querySelectorAll("#content > section")) {
    section.inert = open;
  }
}

async function show(view, focus = true) {
  if (!validViews.has(view)) view = "overview";
  state.viewAbort?.abort();
  const controller = new AbortController();
  state.viewAbort = controller;
  const reqId = ++state.viewRequest;
  state.view = view;
  if (location.hash !== `#${view}`) history.replaceState(null, "", `#${view}`);
  setMobileNav(false);
  const section = $(view);
  section.inert = true;
  section.setAttribute("aria-busy", "true");
  for (const item of nav) {
    const current = item.dataset.view === view;
    if (current) {
      item.setAttribute("aria-current", "page");
      $("current-view").textContent = item.textContent.trim();
    }
    else item.removeAttribute("aria-current");
    $(item.dataset.view).hidden = !current;
  }
  window.scrollTo(0, 0);
  if (focus) $("content").focus({ preventScroll: true });
  try {
    await views[view](controller.signal);
  } catch (error) {
    if (reqId === state.viewRequest && error?.name !== "AbortError") throw error;
  } finally {
    if (reqId === state.viewRequest) {
      section.inert = false;
      section.removeAttribute("aria-busy");
    }
  }
}

async function openFilteredQueue(filters) {
  populate($("filters"), { scope: "operations", q: "", status: "", severity: "", ...filters });
  state.filters = fields($("filters"));
  state.incidentOffset = 0;
  $("triage-trace").replaceChildren();
  await show("triage");
}

function renderCommands() {
  const value = $("command-query").value.trim().toLowerCase();
  const items = nav.filter(item => item.textContent.toLowerCase().includes(value)).map(item => {
    const name = item.textContent.trim();
    const command = button("", async () => {
      $("command-dialog").close();
      await show(item.dataset.view);
    });
    command.className = "command-item";
    command.append(element("span", name), element("span", "↗", "command-arrow"));
    return command;
  });
  $("command-results").replaceChildren(...(items.length ? items : [element("p", "No matching views.")]));
}

function openCommands() {
  if ($("workspace").hidden || $("command-dialog").open || $("incident-dialog").open
      || $("topology-editor").open || $("password-dialog").open || $("confirm-dialog").open) return;
  $("command-query").value = "";
  renderCommands();
  $("command-dialog").showModal();
  $("command-query").focus();
}

function stopTimers() {
  if (state.countdownTimer) clearInterval(state.countdownTimer);
  if (state.triageTimer) clearInterval(state.triageTimer);
  state.countdownTimer = null;
  state.triageTimer = null;
}

function startTimers() {
  stopTimers();
  state.countdownTimer = setInterval(() => {
    if (state.pending && !$("workspace").hidden) countdown();
  }, 1000);
  state.triageTimer = setInterval(() => {
    if (state.view === "triage" && !$("workspace").hidden && !document.hidden && !$("incident-dialog").open
        && state.incidentOffset === 0 && !$("triage").inert) {
      triage({ background: true }).catch(error => feedback(error.message, true));
    }
  }, 15000);
}

function showLogin(message = "") {
  stopTimers();
  state.viewAbort?.abort();
  state.evidenceAbort?.abort();
  state.pending = null;
  state.incident = null;
  state.context = null;
  state.auditRows = null;
  state.activityRows = null;
  state.triageSnapshot = null;
  $("account").textContent = "";
  $("access-form").reset();
  $("telegram-form").reset();
  $("password-form").reset();
  feedback("", false, $("password-message"));
  $("telegram-form").elements.token.placeholder = "";
  $("telegram-form").elements.password.placeholder = "";
  $("toast-stack").replaceChildren();
  feedback("");
  document.querySelector(".skip")?.setAttribute("href", "#login");
  $("workspace").hidden = true;
  $("login").hidden = false;
  setMobileNav(false);
  if ($("command-dialog").open) $("command-dialog").close();
  if ($("incident-dialog").open) $("incident-dialog").close();
  if ($("topology-editor").open) $("topology-editor").close();
  if ($("password-dialog").open) $("password-dialog").close();
  if ($("confirm-dialog").open) $("confirm-dialog").close();
  feedback(message, Boolean(message), $("login-message"));
  if (message) $("login-form").elements.username.focus({ preventScroll: true });
}

async function enter(user) {
  $("account").textContent = user.username;
  document.querySelector(".skip")?.setAttribute("href", "#content");
  $("login").hidden = true;
  $("workspace").hidden = false;
  startTimers();
  const requested = location.hash.replace(/^#/, "");
  const initialView = validViews.has(requested) ? requested : "overview";
  refreshAccess().catch(() => {});
  await show(initialView, false);
}

window.addEventListener("hashchange", () => {
  const target = location.hash.replace(/^#/, "");
  if (!$("workspace").hidden && validViews.has(target) && target !== state.view) {
    show(target).catch(error => feedback(error.message, true));
  }
});

listen($("login-form"), "submit", async () => {
  const form = $("login-form");
  const user = await api("/auth/login", { method: "POST", data: fields(form) });
  form.reset();
  setToken(user.token);
  await enter(user);
}, $("login-message"));
listen($("logout"), "click", async () => {
  try {
    await api("/auth/logout", { method: "POST" });
  } finally {
    setToken("");
    showLogin();
  }
});
document.addEventListener("session-expired", () => showLogin("Session expired. Sign in again."));
document.addEventListener("service-connection", event => {
  $("connection-status").textContent = event.detail ? "Service connected" : "Service unreachable";
  $("connection-status").classList.toggle("connection-error", !event.detail);
});
for (const item of nav) listen(item, "click", event => show(item.dataset.view, event.detail === 0));
for (const item of document.querySelectorAll("[data-go]")) listen(item, "click", event => show(item.dataset.go, event.detail === 0));
$("mobile-nav").addEventListener("click", event => {
  const open = $("mobile-nav").getAttribute("aria-expanded") !== "true";
  setMobileNav(open);
  if (open && event.detail === 0) nav.find(item => item.dataset.view === state.view)?.focus();
});
$("open-command").addEventListener("click", openCommands);
$("close-command").addEventListener("click", () => $("command-dialog").close());
$("command-query").addEventListener("input", renderCommands);
$("command-form").addEventListener("submit", event => {
  event.preventDefault();
  $("command-results").querySelector("button")?.click();
});
$("command-form").addEventListener("keydown", event => {
  if (!["ArrowDown", "ArrowUp"].includes(event.key)) return;
  const items = [...$("command-results").querySelectorAll("button")];
  if (!items.length) return;
  event.preventDefault();
  const current = items.indexOf(document.activeElement);
  const next = current < 0 ? (event.key === "ArrowDown" ? 0 : items.length - 1)
    : (current + (event.key === "ArrowDown" ? 1 : -1) + items.length) % items.length;
  items[next].focus();
});
document.addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k" && !$("workspace").hidden
      && !$("incident-dialog").open && !$("topology-editor").open
      && !$("password-dialog").open && !$("confirm-dialog").open) {
    event.preventDefault();
    openCommands();
  }
  if (event.key === "Escape" && $("mobile-nav").getAttribute("aria-expanded") === "true") {
    setMobileNav(false);
    $("mobile-nav").focus();
  }
});
function selectActivityPeriod(hours) {
  state.activityPeriod = hours;
  state.activitySelection = null;
  for (const choice of document.querySelectorAll("[data-period]")) {
    choice.setAttribute("aria-pressed", String(Number(choice.dataset.period) === hours));
  }
  loadActivity();
}
for (const period of document.querySelectorAll("[data-period]")) {
  period.addEventListener("click", () => selectActivityPeriod(Number(period.dataset.period)));
}
listen($("jump-import"), "click", () => $("upload").elements.file.focus());
listen($("overview-import"), "click", async () => {
  await openFilteredQueue({});
  $("upload").elements.file.focus();
});
listen($("activity-review"), "click", () => openIncident(state.activityReview));
listen($("refresh-overview"), "click", () => overview());
listen($("refresh-audit"), "click", () => audit());
$("audit-filter").addEventListener("input", renderAudit);
function applyFilters() {
  state.filters = fields($("filters"));
  state.incidentOffset = 0;
  $("triage-trace").replaceChildren();
  return triage();
}
$("filters").addEventListener("reset", () => {
  const scope = state.filters.scope;
  setTimeout(() => {
    populate($("filters"), { scope });
    applyFilters().catch(error => feedback(error.message, true));
  }, 0);
});
for (const toggle of document.querySelectorAll("[data-incident-scope]")) {
  listen(toggle, "click", () => {
    populate($("filters"), { scope: toggle.dataset.incidentScope, q: "", source_log: "", severity: "", status: "" });
    return applyFilters();
  });
}
listen($("filters"), "submit", applyFilters);
for (const sel of [$("filters").elements.source_log, $("filters").elements.severity, $("filters").elements.status]) {
  sel?.addEventListener("change", () => applyFilters().catch(error => feedback(error.message, true)));
}
listen($("upload"), "submit", async () => {
  const form = $("upload");
  const file = form.elements.file.files[0];
  if (!file || file.size > 1_500_000) throw new Error("Choose a log file smaller than 1.5 MB");
  const result = await api("/logs/ingest", { method: "POST", data: { filename: file.name, content: await file.text() } });
  form.reset();
  populate($("filters"), { scope: "operations", q: "", source_log: "", severity: "", status: "" });
  await applyFilters();
  feedback(`Imported ${result.inserted}. Skipped ${result.skipped}. Duplicates ${result.duplicates}.`);
});
listen($("log-source-form"), "submit", async () => {
  const form = $("log-source-form");
  const targetPath = (form.elements.path.value || "").trim();
  if (!targetPath) throw new Error("Enter an absolute server file or folder path");
  const ok = await confirmAction(
    "Confirm server log scan",
    `Are you sure you want to scan "${targetPath}" on this server for .log files and attach them to live monitoring? Only readable regular .log files (up to 25 files, max depth 2) will be added.`,
    "Scan & monitor"
  );
  if (!ok) return;
  const result = await api("/logs/sources/scan", { method: "POST", data: { path: targetPath } });
  form.reset();
  await loadLogSources();
  const kindLabel = result.kind === "directory" ? "folder" : "file";
  feedback(`Scanned ${kindLabel}: added ${result.added.length} new source(s) (${result.total_found} found).`);
});
for (const sampleBtn of document.querySelectorAll("[data-sample]")) {
  listen(sampleBtn, "click", async () => {
    const name = sampleBtn.dataset.sample;
    const result = await api(`/logs/sample/${encodeURIComponent(name)}`, { method: "POST" });
    populate($("filters"), { scope: "sample", q: "", source_log: "", severity: "", status: "" });
    await applyFilters();
    feedback(`Sample ${name}: imported ${result.inserted}, duplicates ${result.duplicates}.`);
  });
}
async function refreshRecommendations({ silent = false } = {}) {
  const scope = state.filters.scope;
  const result = await api(`/ai/auto-triage?scope=${encodeURIComponent(scope)}`, { method: "POST" });
  if (state.filters.scope !== scope) return;
  const container = $("triage-trace");
  if (!result.processed) {
    container.replaceChildren();
    if (!silent) feedback("No 'New' incidents to auto-triage.");
    return;
  }
  const traceBox = element("div", undefined, "scroll");
  table(
    traceBox,
    ["Event", "Severity", "Matched asset", "Review recommendation", ""],
    result.traces.map(t => [
      t.event_type, severity(t.severity), t.matched_host || "Unmapped", t.recommendation,
      button("Review", () => openIncident(t.id))
    ]),
    ["cell-wrap", "nowrap", "nowrap", "cell-wrap", "nowrap"]
  );
  container.replaceChildren(element("h3", "Review recommendations"), traceBox);
  if (!silent) feedback(`${result.processed} recommendations ready for review. Incident statuses are unchanged.`);
}
listen($("ai-auto-triage"), "click", () => refreshRecommendations());
listen($("incident-response"), "submit", async () => {
  const data = fields($("incident-response"));
  data.advisory ||= null;
  const id = state.incident.id;
  const result = await api(`/incidents/${id}/respond`, { method: "POST", data });
  const autoClose = data.status === "Resolved" && !data.advisory;
  if (autoClose) {
    $("incident-dialog").close();
    feedback("Incident resolved.");
  } else {
    await openIncident(id);
    feedback(result.guidance || "Incident response saved.", false, $("guidance"));
  }
  if (state.view === "overview") await overview();
  if (state.view === "triage") {
    await triage();
    if ($("triage-trace").childElementCount > 0) {
      await refreshRecommendations({ silent: true });
    }
  }
}, $("guidance"));
$("close-incident").addEventListener("click", () => $("incident-dialog").close());
listen($("copy-raw"), "click", async () => {
  const text = $("incident-raw").textContent || "";
  if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(text);
  feedback("Raw log copied.", false, $("guidance"));
}, $("guidance"));
$("map-zoom-in").addEventListener("click", () => assetMap.magnify(1.22));
$("map-zoom-out").addEventListener("click", () => assetMap.magnify(1 / 1.22));
$("map-fit").addEventListener("click", () => assetMap.fit());
$("edit-topology").addEventListener("click", () => openInventory());
$("close-topology").addEventListener("click", () => $("topology-editor").close());
$("topology-editor").addEventListener("close", () => {
  if (!$("topology").hidden) state.inventoryTrigger?.focus({ preventScroll: true });
});
listen($("incident-route"), "click", async () => {
  state.context = state.incident;
  $("incident-dialog").close();
  resetAnalysis();
  await show("ai");
});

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
    feedback(`Saved ${key}.`, false, $("topology-message"));
  }, $("topology-message"));
}
listen($("discover-local"), "click", async () => {
  const result = await api("/topology/discover-local", { method: "POST" });
  await topology();
  if (result.host?.name) assetMap.select(result.host.name, true);
  const portText = result.ports?.length ? ` · Open ports: ${result.ports.join(", ")}` : "";
  const removedText = result.removed_samples ? ` · Cleared ${result.removed_samples} sample hosts` : "";
  feedback(`${result.created ? "Added" : "Updated"} ${result.host.name} (${result.host.ip})${portText}${removedText}.`, false, $("topology-message"));
}, $("topology-message"));
listen($("reset-topology"), "click", async () => {
  if (!await confirmAction("Restore sample topology", "Replace the current topology with the sample topology?", "Restore sample")) return;
  await api("/topology/reset", { method: "POST" });
  $("host-form").reset();
  $("link-form").reset();
  await topology();
  feedback("Restored sample topology.", false, $("topology-message"));
}, $("topology-message"));
listen($("search-form"), "submit", async event => {
  const data = fields($("search-form"));
  data.radius = Number(data.radius);
  const action = event.submitter?.value || "search";
  if (action !== "search") delete data.algorithm;
  renderAnalysis(await api(`/ai/${action}`, { method: "POST", data }));
  if (action !== "containment") loadSearchHistory();
});
$("access-form").elements.protected_ports.addEventListener("input", syncPortPresets);
for (const btn of document.querySelectorAll(".port-presets button[data-port]")) {
  btn.addEventListener("click", () => {
    const input = $("access-form").elements.protected_ports;
    const raw = input.value.trim().toLowerCase();
    if (btn.dataset.port === "all") {
      input.value = raw === "all" || raw === "*" ? "2098" : "all";
      syncPortPresets();
      return;
    }
    const set = new Set(raw === "all" || raw === "*" ? [] : input.value.split(",").map(item => item.trim()).filter(Boolean));
    if (set.has(btn.dataset.port)) set.delete(btn.dataset.port);
    else set.add(btn.dataset.port);
    input.value = [...set].sort((a, b) => Number(a) - Number(b)).join(", ");
    syncPortPresets();
  });
}
listen($("use-my-ip"), "click", () => {
  if (state.clientIp && state.clientIp !== "127.0.0.1" && state.clientIp !== "::1") {
    $("access-form").elements.whitelist_ip.value = state.clientIp;
    feedback(`Filled primary IP: ${state.clientIp}.`);
  }
});
$("open-password").addEventListener("click", () => {
  $("password-form").reset();
  feedback("", false, $("password-message"));
  $("password-dialog").showModal();
});
$("close-password").addEventListener("click", () => $("password-dialog").close());
listen($("password-form"), "submit", async () => {
  const data = fields($("password-form"));
  if (data.new_password !== data.confirm_password) throw new Error("New passwords do not match");
  await api("/auth/password", {
    method: "POST",
    data: { current_password: data.current_password, new_password: data.new_password },
  });
  $("password-form").reset();
  $("password-dialog").close();
  feedback("Password updated. Other sessions were signed out.");
}, $("password-message"));
$("search-form").elements.start_host.addEventListener("change", () => {
  state.context = null;
  $("analysis-context").hidden = true;
});
listen($("access-form"), "submit", async () => {
  const form = $("access-form");
  const data = { ...fields(form), lockdown_enabled: form.elements.lockdown_enabled.checked,
    enforce_kernel: form.elements.enforce_kernel.checked };
  const primary = (data.whitelist_ip || "").trim();
  const backup = (data.backup_ip || "").trim();
  const selfIp = state.clientIp;
  if (data.lockdown_enabled && selfIp && selfIp !== "127.0.0.1" && selfIp !== "::1"
      && selfIp !== primary && selfIp !== backup) {
    const proceed = await confirmAction(
      "Your current IP will be blocked",
      `You are connected from ${selfIp}, which is not in Primary (${primary || "empty"}) or Backup (${backup || "none"}). Saving will deny your current session for 60 seconds unless you switch to an allowed IP to confirm — otherwise it auto-rolls back.`,
      "Save anyway"
    );
    if (!proceed) return;
  }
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
listen($("clear-telegram-token"), "click", async () => {
  if (!await confirmAction("Clear Telegram token", "Remove the saved Telegram bot token? Recovery polling will be disabled until a new token is saved.", "Clear token")) return;
  const form = $("telegram-form");
  const data = { ...fields(form), enabled: false, token: "" };
  data.session_ttl_minutes = Number(data.session_ttl_minutes) || 15;
  if (!data.password) delete data.password;
  showBot(await api("/telegram/config", { method: "PUT", data }));
  feedback("Saved Telegram token cleared.");
});
listen($("test-telegram"), "click", async () => {
  const result = await api("/telegram/test", { method: "POST" });
  const webhookNote = result.webhook_active ? " (Note: an active webhook may conflict with long polling.)" : "";
  const menuNote = result.menu_sent ? " Interactive menu sent to your admin chat." : "";
  feedback(result.ok ? `Connected to @${result.bot_username}.${menuNote}${webhookNote}` : "Telegram long polling is unavailable.", !result.ok);
});
for (const item of document.querySelectorAll("[data-export]")) {
  listen(item, "click", async () => {
    const format = item.dataset.export === "html" ? "html" : "json";
    const blob = await api(`/reports/export?format=${encodeURIComponent(format)}`, { download: true });
    const url = URL.createObjectURL(blob);
    const download = element("a");
    download.href = url;
    download.download = `zega-guard-report.${format}`;
    download.click();
    feedback("Report download started.");
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
}

if (hasToken()) {
  api("/auth/me").then(enter).catch(error => showLogin(error.message));
}
