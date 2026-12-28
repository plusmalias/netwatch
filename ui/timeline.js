"use strict";
// The Timeline page: one history of what happened on the network, built
// from alerts, device sessions, outages, mobile link changes and speed tests.
// Shares helpers and `state` with app.js, which loads after this file.

const TL_DAYS = 7;

function timelineEvents() {
  const since = Date.now() - TL_DAYS * 86_400_000;
  const ev = [];
  const add = (ts, group, icon, title, detail, tone, device) => { if (ts >= since) ev.push({ ts, group, icon, title, detail, tone, device }); };
  // Alerts, except the kinds rebuilt below from richer sources.
  const rebuilt = new Set(["presence", "outage", "link_downgrade", "new_device"]);
  for (const a of state.alerts) {
    if (rebuilt.has(a.kind)) continue;
    const group = a.kind === "daily_summary" ? "summary" : a.kind.startsWith("host_") || a.kind === "dns_down" ? "connection" : "security";
    add(a.ts, group, a.severity, a.title, a.detail, a.severity === "high" ? "bad" : a.severity === "info" ? "" : "warn");
  }
  // Devices: first appearance, then each online session.
  for (const d of state.devices) {
    if (d.is_self) continue;
    const name = deviceName(d);
    add(d.first_seen, "devices", "device", `New device: ${name}`, `${d.ip} · ${d.mac}${d.vendor ? ` · ${d.vendor}` : ""}`, d.trusted ? "" : "warn");
    for (const [start, end] of d.sessions || []) {
      if (start !== d.first_seen) add(start, "devices", "joined", `${name} joined`, d.ip, "good", name);
      if (Date.now() - end > 5 * 60_000) add(end, "devices", "left", `${name} left`, `Online for ${fmtDuration((end - start) / 1000)}`, "", name);
    }
  }
  for (const o of state.outages) {
    add(o.start, "connection", "outage", outageLabel(o),
      o.end ? o.app_closed ? `Seen down for ${fmtDuration(outageMs(o) / 1000)}, last at ${hhmm(o.end)}; ${outageGap(o)}` : o.checked_ms != null ? `Seen down for ${fmtDuration(outageMs(o) / 1000)}; this computer was mostly asleep until ${hhmm(o.end)}` : `For ${fmtDuration(outageMs(o) / 1000)}, until ${hhmm(o.end)}` : "Ongoing", "bad");
  }
  if (state.outage) add(state.outage.start, "connection", "outage", outageLabel(state.outage), "Ongoing", "bad");
  const order = ["No service", "2G", "3G", "4G", "4G+"];
  for (const c of state.linkLog) {
    const down = order.indexOf(c.to) < order.indexOf(c.from);
    add(c.ts, "connection", down ? "down" : "up", `Mobile link ${c.from} → ${c.to}`, down ? "Dropped to an older network" : "Back on a faster network", down ? "warn" : "good");
  }
  for (const r of state.speedtests) {
    add(r.ts, "connection", "speed", `Speed test: ${r.down_mbps} down / ${r.up_mbps} up Mb/s`, `Latency ${Math.round(r.latency_ms)} ms · used ${fmtBytes(r.bytes_used)}`, "");
  }
  return ev.sort((a, b) => b.ts - a.ts);
}

const TL_ICON = {
  high: ICONS_LAZY("high"), medium: ICONS_LAZY("medium"), low: ICONS_LAZY("low"), info: ICONS_LAZY("info"), device: ICONS_LAZY("device"),
  joined: '<svg viewBox="0 0 24 24"><path d="M5 12h12M13 7l5 5-5 5"/></svg>',
  left: '<svg viewBox="0 0 24 24"><path d="M19 12H7M11 7l-5 5 5 5"/></svg>',
  outage: '<svg viewBox="0 0 24 24"><path d="M2 8.5a15 15 0 0 1 20 0M5.5 12a10 10 0 0 1 13 0M9 15.5a5 5 0 0 1 6 0M12 19h.01M3 3l18 18"/></svg>',
  down: '<svg viewBox="0 0 24 24"><path d="M12 5v14M6 13l6 6 6-6"/></svg>',
  up: '<svg viewBox="0 0 24 24"><path d="M12 19V5M6 11l6-6 6 6"/></svg>',
  speed: '<svg viewBox="0 0 24 24"><path d="M4 16a8 8 0 1 1 16 0"/><path d="m12 16 4-5"/></svg>',
};
// Icons shared with app.js are resolved when used (app.js loads later).
function ICONS_LAZY(k) { return { lazy: k }; }
const tlIcon = (k) => { const i = TL_ICON[k]; return i && i.lazy ? ICONS[i.lazy] : i || ""; };

const tlDayLabel = (ts) => {
  const d = new Date(ts).toDateString();
  return d === new Date().toDateString() ? "Today" : d === new Date(Date.now() - 86_400_000).toDateString() ? "Yesterday"
    : new Date(ts).toLocaleDateString([], { weekday: "long", day: "numeric", month: "long" });
};

// Phones come and go all day, so joins and leaves become one line: per day
// when everything is shown, per device and day under the Devices filter.
function tlCollapse(list, perDevice) {
  const out = [];
  const seen = new Map();
  for (const e of list) {
    if (e.icon !== "joined" && e.icon !== "left") { out.push(e); continue; }
    const key = `${dayStart(e.ts)}|${perDevice ? e.device : ""}`;
    let row = seen.get(key);
    if (!row) { seen.set(key, (row = { ts: e.ts, icon: e.icon, tone: "", joined: [], left: [], devices: new Set(), title: e.device })); out.push(row); }
    row[e.icon].push(e.ts);
    row.devices.add(e.device);
  }
  for (const r of seen.values()) {
    if (perDevice) {
      const times = (word, l) => (l.length ? `${word} ${l.slice(0, 6).reverse().map(hhmm).join(", ")}${l.length > 6 ? ` and ${l.length - 6} more` : ""}` : "");
      r.detail = [times("Joined", r.joined), times("Left", r.left)].filter(Boolean).join(" · ");
    } else {
      const n = r.devices.size;
      r.title = `${n} device${n === 1 ? "" : "s"} came and went`;
      r.detail = [...r.devices].slice(0, 6).join(", ") + (n > 6 ? ` and ${n - 6} more` : "");
      r.more = true;
    }
  }
  return out;
}

const tlRowHtml = (e) => `<div class="tl-row ${e.tone}">
      <span class="tl-time">${hhmm(e.ts)}</span>
      <span class="tl-icon">${tlIcon(e.icon)}</span>
      <div class="grow"><div class="tl-title">${esc(e.title)}${e.more ? ' <button class="btn link small" data-tl-filter="devices">Show times</button>' : ""}</div>${e.detail ? `<div class="muted small tl-detail">${esc(e.detail)}</div>` : ""}</div>
    </div>`;

// The Overview's short version of this page.
function renderRecent() {
  const list = tlCollapse(timelineEvents().slice(0, 80), true).slice(0, 5);
  section("#ov-activity").innerHTML = list.length
    ? list.map((e) => `<div class="recent-row"><span class="muted small">${tlDayLabel(e.ts) === "Today" ? hhmm(e.ts) : esc(shortDate(e.ts))}</span>
        <span class="truncate" title="${esc(e.detail || "")}">${esc(e.title)}${e.joined ? (e.icon === "joined" ? " joined" : " left") : ""}</span></div>`).join("")
    : `<div class="empty">Nothing yet. Joins, outages and alerts show up here.</div>`;
}

function renderTimeline() {
  const f = state.tlFilter;
  const all = timelineEvents();
  const rows = tlCollapse(all.filter((e) => f === "all" || e.group === f), f === "devices");
  const since = addDays(dayStart(Date.now()), 1 - state.tlDays);
  let html = "";
  let day = "";
  for (const e of rows.filter((x) => x.ts >= since)) {
    const label = tlDayLabel(e.ts);
    if (label !== day) { day = label; html += `<h3 class="tl-day">${esc(label)}</h3>`; }
    html += tlRowHtml(e);
  }
  if (rows.some((x) => x.ts < since)) html += `<button class="btn tl-more" data-tl-more="1">Show earlier days</button>`;
  section("#tl-list").innerHTML = html || `<div class="panel empty">Nothing in the last ${TL_DAYS} days${f === "all" ? "" : " for this filter"}.</div>`;
  const counts = { devices: 0, connection: 0, security: 0, summary: 0 };
  for (const e of all) counts[e.group]++;
  document.querySelectorAll("#tl-filter button").forEach((b) => {
    const n = b.dataset.f === "all" ? all.length : counts[b.dataset.f];
    b.textContent = `${b.dataset.label} ${n ? `(${n})` : ""}`.trim();
  });
}
