"use strict";
// Deciding what deserves attention: grouped and muted alerts, the "Needs
// attention" list, threat-list health, risk scores from the backend and the
// connection report for your provider. Shares helpers and `state` with
// app.js, which loads after this file.

// ------------------------------------------------------------------ alert groups

// These kinds put a timestamp or date in their key, so each one is unique and
// muting it would do nothing.
const ONE_OFF_KINDS = new Set(["outage", "dns_down", "host_down", "host_up", "daily_summary", "data_cap", "data_forecast", "port_audit_summary"]);
const canMute = (a) => !ONE_OFF_KINDS.has(a.kind);

// Alerts about the same thing share a group: a host going up and down, the
// connection dropping repeatedly, the same device flagged again and again.
function alertGroupKey(a) {
  if (a.kind === "host_down" || a.kind === "host_up") return `host|${(a.key || "").replace(/:\d{10,}$/, "")}`;
  if (ONE_OFF_KINDS.has(a.kind)) return a.kind;
  return `${a.kind}|${a.key}`;
}

const SEV_RANK = { high: 3, medium: 2, low: 1, info: 0 };

// Newest group first. Each is { key, latest, alerts (newest first), severity, times }.
function groupAlerts(alerts) {
  const groups = new Map();
  for (const a of alerts) {
    const key = alertGroupKey(a);
    const g = groups.get(key);
    if (!g) { groups.set(key, { key, latest: a, alerts: [a], severity: a.severity, times: a.count }); continue; }
    g.alerts.push(a);
    g.times += a.count;
    // An acknowledged alert can still be repeating; the open one is what to show.
    if (g.latest.acknowledged === a.acknowledged ? a.last_ts > g.latest.last_ts : g.latest.acknowledged) g.latest = a;
    if (SEV_RANK[a.severity] > SEV_RANK[g.severity]) g.severity = a.severity;
  }
  const out = [...groups.values()];
  for (const g of out) g.alerts.sort((a, b) => b.last_ts - a.last_ts);
  return out.sort((a, b) => b.latest.last_ts - a.latest.last_ts);
}

const openGroups = () => groupAlerts(openAlerts());

// Joins, leaves, summaries and recoveries: worth keeping, not worth acting on.
const isRoutine = (a) => a.severity === "info" || a.kind === "host_up";

function alertGroupHtml(g, expert) {
  const a = g.latest;
  const open = g.alerts.filter((x) => !x.acknowledged);
  const expanded = state.groupsOpen.has(g.key);
  const first = Math.min(...g.alerts.map((x) => x.ts));
  const when = g.times > 1 ? `${g.times} times since ${esc(shortDate(first))} · last ${ago(a.last_ts)}` : ago(a.ts);
  const history = g.alerts.length > 1
    ? `<button class="btn link small" data-group-toggle="${esc(g.key)}" aria-expanded="${expanded}">${expanded ? "Hide" : "Show"} all ${g.alerts.length}</button>` : "";
  const rows = expanded
    ? `<div class="group-rows">${g.alerts.slice(0, 50).map((x) => `<div class="group-row"><span class="muted">${esc(fullTime(x.ts))}</span><span>${esc(x.title)}${x.count > 1 ? ` <span class="muted">×${x.count}</span>` : ""}</span></div>`).join("")}
        ${g.alerts.length > 50 ? `<div class="muted small">and ${g.alerts.length - 50} older</div>` : ""}</div>` : "";
  return `<div class="alert-card ${g.severity} ${open.length ? "" : "acked"}" data-key="${esc(g.key)}">
      ${sevBadge(g.severity)}
      <div><div class="title">${esc(a.title)}</div><div class="detail">${esc(a.detail)}</div>
        <div class="meta" title="${esc(fullTime(a.ts))}">${when} ${history}</div>${rows}${expert ? expertHtml(a) : ""}</div>
      <div class="alert-actions">
        ${open.length ? `<button class="btn small" data-ack-ids="${open.map((x) => x.id).join(",")}">Acknowledge${open.length > 1 ? ` ${open.length}` : ""}</button>` : '<span class="muted small">Acknowledged</span>'}
        ${canMute(a) ? `<button class="btn small link" data-mute="${a.id}" title="Don't raise this alert again">Mute</button>` : ""}
      </div></div>`;
}

async function muteAlert(id) {
  const a = state.alerts.find((x) => x.id === id);
  if (!a) return;
  if (a.severity === "high" && !(await askDialog({
    title: "Mute this alert from now on?",
    body: `<p>"${esc(a.title)}" is a high-severity alert. Mute it only if you know what causes it.</p>`,
    buttons: [["mute", "Mute", "danger-ghost"]],
  }))) return;
  await call("mute_alert", { id });
  toast({ severity: "info", title: "Alert muted", detail: "You won't see this one again. Undo it in Settings → Alerts." });
}

function renderMutes() {
  const list = state.mutes || [];
  section("#mute-list").innerHTML = list.length
    ? `<table class="table compact"><thead><tr><th>Alert</th><th>About</th><th>Muted</th><th></th></tr></thead><tbody>${[...list].reverse().map((m) => `<tr>
        <td>${esc(m.title)}</td><td class="mono small">${esc(m.key)}</td><td class="nowrap">${ago(m.since)}</td>
        <td class="num"><button class="btn small" data-unmute-kind="${esc(m.kind)}" data-unmute-key="${esc(m.key)}">Unmute</button></td></tr>`).join("")}</tbody></table>`
    : '<p class="muted small">Nothing is muted. Press Mute on an alert to stop that one alert; everything else still comes through.</p>';
}

// ------------------------------------------------------------------ needs attention

function actionButton(a) {
  if (!a) return "";
  if (a.url) return `<button class="btn small" data-url="${esc(a.url)}">${esc(a.label)}</button>`;
  if (a.action) return `<button class="btn small" data-action="${esc(a.action)}">${esc(a.label)}</button>`;
  return `<button class="btn small" data-goto="${esc(a.goto)}"${a.filter ? ` data-filter="${esc(a.filter)}"` : ""}${a.tab ? ` data-tab="${esc(a.tab)}"` : ""}${a.audit ? ` data-audit="${esc(a.audit)}"` : ""}>${esc(a.label)}</button>`;
}

const TONE_LABEL = { bad: "Problem", warn: "Look at this", note: "Tidy up", info: "Not checked", good: "Passed" };

// Everything the Security page lists, most serious first: the connection,
// open alerts, then the checkup. `id` stays the same while counts change.
function securityItems() {
  const items = [];
  if (state.outage) items.push({ id: "outage", tone: "bad", title: outageLabel(state.outage), detail: `Since ${hhmm(state.outage.start)}. ${outageMeaning(state.outage)} NetWatch keeps checking every 10 seconds.`, action: { label: "Connection", goto: "network" } });
  if (dnsDown()) items.push({ id: "dns_down", tone: "bad", title: "DNS isn't working", detail: `Since ${hhmm(dnsDown())}. ${DNS_DOWN_WHY} ${DNS_DOWN_FIX}`, action: { label: "Connection", goto: "network" } });
  const tone = { high: "bad", medium: "warn", low: "note" };
  // The alert for what's going on right now would repeat the line above.
  const ongoing = (a) => (a.kind === "outage" && a.key === String(state.outage?.start)) || (a.kind === "dns_down" && a.key === String(dnsDown()));
  for (const g of openGroups()) if (!ongoing(g.latest)) items.push({ id: `alert|${g.key}`, tone: tone[g.severity] || "note", title: g.latest.title, detail: g.latest.detail, group: g });
  // The checkup's own "open alerts" line would repeat the alerts listed here.
  for (const c of securityChecks()) {
    if (c.action?.goto === "alerts" || c.action?.fromAlerts || c.title === "No open alerts") continue;
    items.push({ ...c, id: `check|${c.title.replace(/[\d.,%]+/g, "#")}`, tone: c.status });
  }
  const rank = { bad: 0, warn: 1, note: 2, info: 3, good: 4 };
  return items.sort((a, b) => rank[a.tone] - rank[b.tone]);
}

const attentionItems = () => securityItems().filter((i) => i.tone === "bad" || i.tone === "warn");

const ATTENTION_SHOWN = 4;

function renderAttention() {
  const items = attentionItems();
  section("#ov-attention").innerHTML = `
    <div class="panel-head"><h2>Needs you${items.length ? ` <span class="count-chip">${items.length}</span>` : ""}</h2>
      ${items.length > ATTENTION_SHOWN ? `<button class="btn link" data-goto="security">All ${items.length} in Security</button>` : ""}</div>
    ${items.length
      ? items.slice(0, ATTENTION_SHOWN).map((i) => `<div class="attn-row ${i.tone}" data-key="${esc(i.id)}"><span class="attn-mark"></span>
          <div class="grow"><div class="title truncate">${esc(i.title)}</div><div class="muted small truncate" title="${esc(i.detail)}">${esc(i.detail)}</div></div>
          <button class="btn small" data-goto="security" data-sec-open="${esc(i.id)}" aria-label="Review ${esc(i.title)}">Review</button></div>`).join("")
      : `<div class="attn-clear"><span class="dot good"></span> Nothing needs you right now. NetWatch is watching for new devices, spoofing, scans and malware lookups.</div>`}`;
}

// ------------------------------------------------------------------ threat lists

const LIST_STATE = {
  ok: ["good", "Up to date"], stale: ["bad", "Out of date"], missing: ["warn", "Not downloaded"], needs_key: ["", "Needs a free key"],
};

// One line for the security checkup. A fresh list never hides a stale one.
function threatListCheck() {
  const lists = (state.feeds?.lists || []).filter((l) => l.state !== "needs_key");
  if (!lists.length || (state.feeds.updating && lists.some((l) => l.state === "missing"))) return ["info", "Threat lists are still downloading", "NetWatch matches traffic against lists of known malware and botnet servers."];
  const old = lists.filter((l) => l.state !== "ok");
  if (!old.length) return ["good", "Threat lists are up to date", `${lists.length} lists, the oldest updated ${ago(Math.min(...lists.map((l) => l.updated)))}.`];
  const names = old.map((l) => `${l.name} (${l.updated ? `last updated ${shortDate(l.updated)}` : "never downloaded"}${l.error ? `: ${l.error}` : ""})`).join("; ");
  return ["warn", old.length === lists.length ? "Threat lists are out of date" : `${old.length} of ${lists.length} threat lists ${old.length > 1 ? "are" : "is"} out of date`, `${names}.`];
}

function renderThreatLists() {
  const f = state.feeds;
  if (!f) return;
  section("#feed-lists").innerHTML = `<table class="table compact"><thead><tr><th>List</th><th>Status</th><th class="num">Entries</th><th>Updated</th></tr></thead><tbody>${(f.lists || []).map((l) => {
    const [tone, word] = LIST_STATE[l.state] || ["", l.state];
    return `<tr><td>${esc(l.name)}${l.error ? `<div class="muted small">Last try: ${esc(l.error)}</div>` : ""}</td>
      <td class="nowrap"><span class="chip ${tone}">${word}</span></td><td class="num">${l.entries.toLocaleString()}</td>
      <td class="nowrap">${l.updated ? `<span title="${esc(fullTime(l.updated))}">${ago(l.updated)}</span>` : "—"}</td></tr>`;
  }).join("")}</tbody></table>`;
  section("#feed-facts").innerHTML = `
    <dt>Matching now</dt><dd>${f.blocklist.domains.toLocaleString()} domains and ${f.blocklist.ips.toLocaleString()} addresses, including your own and any older ThreatFox copies still in date</dd>
    <dt>Vendor database</dt><dd>${f.vendors ? `${f.vendors.toLocaleString()} manufacturers` : "Not downloaded"}${f.error ? ` <span class="muted small">· last try: ${esc(f.error)}</span>` : ""}</dd>`;
  $("#update-feeds").disabled = f.updating;
  $("#update-feeds").textContent = f.updating ? "Updating…" : "Update now";
  $("#feed-key").placeholder = f.has_key ? "Key saved" : "Paste your Auth-Key";
  $("#feed-key-remove").hidden = !f.has_key;
}

async function saveFeedKey(key) {
  await call("set_feed_key", { key });
  $("#feed-key").value = "";
  toast({ severity: "info", title: key ? "Key saved" : "Key removed", detail: key ? "Fetching the ThreatFox list now. Its status appears in the table." : "NetWatch no longer contacts ThreatFox." });
}

// ------------------------------------------------------------------ risk scores

// Scores come from the backend (risk.rs); this only looks them up.
const NO_RISK = { score: 0, level: "none", reasons: [] };
const deviceRisk = (d) => state.risks[d.mac] || NO_RISK;

let risksTimer = null;
function refreshRisks() {
  if (risksTimer) return;
  risksTimer = setTimeout(async () => {
    risksTimer = null;
    try { state.risks = await invoke("get_device_risks"); } catch { return; }
    if (["overview", "security", "map"].includes(state.view) || !$("#drawer").hidden) render();
  }, 500);
}

// ------------------------------------------------------------------ connection report

// A page to send to your internet provider: what dropped, when, for how long.
// Leaves out devices, alerts, addresses and anything else about your home.
async function connectionReport() {
  const days = 30;
  const now = Date.now();
  const since = now - days * 86_400_000;
  let hist = [];
  try { hist = await invoke("get_history", { range: "30d" }); } catch {}
  // Failed checks aren't shown: they include times the home Wi-Fi was off,
  // which says nothing about the provider.
  const lat = hist.map((p) => p.inet_ms).filter((v) => v != null);
  const slowest = Math.max(...hist.map((p) => p.inet_max || 0));
  const outs = [...state.outages, ...(state.outage ? [state.outage] : [])].filter((o) => o.start >= since);
  const theirs = outs.filter((o) => o.kind === "internet");
  const unknown = outs.filter((o) => o.kind === "unknown");
  const ours = outs.length - theirs.length - unknown.length;
  const down = theirs.reduce((a, o) => a + outageMs(o), 0);
  const tests = state.speedtests.filter((t) => t.ts >= since);
  const drops = state.linkLog.filter((c) => c.ts >= since && LINK_ORDER.indexOf(c.to) < LINK_ORDER.indexOf(c.from));
  const when = (ts) => esc(new Date(ts).toLocaleString([], { weekday: "short", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }));
  const provider = state.publicInfo?.org?.replace(/^AS\d+\s*/, "");
  const firstCheck = hist.length ? hist[0].t : null;
  const outTable = (list) => `<table><thead><tr><th>Started</th><th>Ended</th><th>Length</th></tr></thead><tbody>${[...list].reverse().map((o) => `<tr><td>${when(o.start)}</td><td>${!o.end ? "ongoing" : o.app_closed === "end" ? `after ${when(o.end)}` : when(o.end)}</td><td>${fmtDuration(outageMs(o) / 1000)}${outageGap(o) ? " *" : ""}</td></tr>`).join("")}</tbody></table>`;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Internet connection report</title><style>${REPORT_CSS}</style></head><body><div class="wrap">
<h1>Internet connection report</h1>
<div class="muted">${esc(new Date(since).toLocaleDateString([], { day: "numeric", month: "long" }))} – ${esc(new Date(now).toLocaleDateString([], { day: "numeric", month: "long", year: "numeric" }))}${provider ? ` · ${esc(provider)}` : ""}</div>
<div class="kpis">
  ${reportKpi("Internet outages", String(theirs.length), "router fine, internet not")}
  ${reportKpi("Time offline", theirs.length ? fmtDuration(down / 1000) : "none", "counting only time checked")}
  ${reportKpi("Typical latency", lat.length ? `${Math.round(median(lat))} ms` : "—", "to 1.1.1.1 or 8.8.8.8")}
  ${reportKpi("Slowest reply", slowest ? `${Math.round(slowest)} ms` : "—", "to 1.1.1.1 or 8.8.8.8")}
</div>
<h2>Internet outages</h2>
<div class="card">${theirs.length ? outTable(theirs) : "None recorded."}
<p class="muted">During these, the router in the home answered but the internet didn't.${ours ? ` Another ${ours} dropout${ours > 1 ? "s" : ""} where the router itself didn't answer ${ours > 1 ? "are" : "is"} left out, because ${ours > 1 ? "those are" : "that is"} usually home Wi-Fi.` : ""}</p></div>
${unknown.length ? `<h2>Dropouts with an unknown cause</h2><div class="card">${outTable(unknown)}<p class="muted">The internet didn't answer, but the router in the home doesn't answer checks, so these could be the provider or the home network. They aren't counted above.</p></div>` : ""}
${[...theirs, ...unknown].some(outageGap) ? '<p class="muted">* The computer was asleep, or NetWatch was closed, for part of this period, so only the time it was really checking is counted.</p>' : ""}
${drops.length ? `<h2>Mobile network drops</h2><div class="card"><table><tbody>${[...drops].reverse().slice(0, 60).map((c) => `<tr><td>${when(c.ts)}</td><td>${esc(c.from)} → ${esc(c.to)}</td></tr>`).join("")}</tbody></table></div>` : ""}
${tests.length ? `<h2>Speed tests</h2><div class="card"><table><thead><tr><th>When</th><th>Download</th><th>Upload</th><th>Latency</th></tr></thead><tbody>${[...tests].reverse().map((t) => `<tr><td>${when(t.ts)}</td><td>${esc(t.down_mbps)} Mb/s</td><td>${esc(t.up_mbps)} Mb/s</td><td>${Math.round(t.latency_ms)} ms</td></tr>`).join("")}</tbody></table></div>` : ""}
<p class="muted" style="margin-top:28px">Measured by NetWatch from one computer in the home: a ping to the router and to 1.1.1.1 and 8.8.8.8 every 10 seconds, with three misses in a row counted as an outage.${firstCheck && firstCheck > since + 86_400_000 ? ` Measurements start on ${when(firstCheck)}.` : ""} Nothing is recorded while the computer is off or asleep.</p>
</div></body></html>`;
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const path = await call("save_export", { name: `NetWatch-connection-report-${stamp}.html`, content: html });
  invoke("open_export", { path }).catch(() => {});
  toast({ severity: "info", title: "Connection report saved", detail: `Opened in your browser. Saved to ${path}.`, onClick: () => invoke("reveal_file", { path }) });
}

const LINK_ORDER = ["No service", "2G", "3G", "4G", "4G+"];
const reportKpi = (label, value, sub) => `<div class="kpi"><div class="l">${esc(label)}</div><div class="v">${value}</div><div class="s">${esc(sub)}</div></div>`;
