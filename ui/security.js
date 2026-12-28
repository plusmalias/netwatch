"use strict";
// The Security checkup page: one list of what NetWatch knows, each item
// marked good, worth a look, or a problem, with a way to act on it.
// Shares helpers and `state` with app.js, which loads after this file.

const CHECK_ICON = {
  bad: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/></svg>',
  warn: '<svg viewBox="0 0 24 24"><path d="M12 3 2.5 20h19z"/><path d="M12 10v4M12 17h.01"/></svg>',
  good: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="m8 12.5 2.8 2.8L16 10"/></svg>',
  info: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 8h.01M12 11v5.5"/></svg>',
};
CHECK_ICON.note = CHECK_ICON.info;

// The Audits tab that shows more about each kind of alert.
const AUDIT_OF = {
  port_audit: "ports", new_listener: "listeners", launch_item: "launch",
  dns_change: "network", dhcp_change: "network", evil_twin: "network",
  cert: "certs", tls_intercept: "certs",
};

function securityChecks() {
  const out = [];
  const add = (status, title, detail, action) => out.push({ status, title, detail, action });
  const r = state.router;
  const admin = r?.identity?.admin_url;

  // Router
  if (r?.checked) {
    if (r.upnp) add("warn", "UPnP is on at your router", "Any device on your network can open ports to the internet without asking. Turn UPnP off in the router's settings unless a game console or media server needs it.", admin && { label: "Open router settings", url: admin });
    else add("good", "UPnP is off", "Devices can't open ports on your router by themselves.");
    const maps = r.mappings || [];
    if (r.upnp && r.mappings) {
      if (maps.length) add("warn", `${maps.length} port forward${maps.length > 1 ? "s" : ""} open on your router`, `${maps.map((m) => `${m.protocol} ${m.external_port} → ${m.internal_client}`).join(", ")}. Each one lets the internet reach a device here.`, { label: "See forwards", action: "show-forwards" });
      else add("good", "No port forwards", "Nothing on your network is opened up to the internet through the router.");
    }
    if (r.status?.cgnat) add("good", "Not directly reachable from the internet", "Your provider uses carrier-grade NAT, so incoming connections from the internet can't reach your network.");
  } else {
    add("info", "Router not checked yet", "NetWatch is still looking for your router.");
  }

  // Wi-Fi
  const sec = state.wifi?.current?.security;
  if (sec) {
    if (/^(Open|WEP)/.test(sec)) add("bad", `Wi-Fi security is weak (${sec})`, "Anyone nearby can join or listen in. Set the router to WPA2 (AES) or WPA3 with a strong password.", admin && { label: "Open router settings", url: admin });
    else if (/^(WPA Personal|WPA\/WPA2)/.test(sec)) add("warn", `Wi-Fi allows outdated WPA (${sec})`, "Switch the router's Wi-Fi security to WPA2-PSK (AES) only, or WPA2/WPA3, so old, weaker encryption isn't accepted.", admin && { label: "Open router settings", url: admin });
    else add("good", `Wi-Fi security is strong (${sec})`, "Your network uses modern encryption.");
  }

  // This computer
  const fw = state.firewall;
  if (fw) {
    if (!fw.enabled) add("bad", "This computer's firewall is off", FIREWALL_HOW.replace(/<\/?code>/g, ""));
    else add("good", "This computer's firewall is on", fw.block_all ? "It blocks all incoming connections." : fw.stealth ? "Stealth mode is on too." : "Consider turning on stealth mode so this computer doesn't answer probes.");
  }

  else if (OS === "linux") add("info", "Firewall state unknown", "NetWatch found neither ufw nor firewalld, and other firewalls can only be read by an administrator.");

  // Apps on this computer that accept connections from the network
  if (state.listeners) {
    const open = state.listeners;
    const names = [...new Set(open.map((l) => l.process || "unknown"))];
    if (!open.length) add("good", "No apps on this computer accept network connections", "Nothing is listening on your network interfaces.");
    else if (fw?.block_all) add("good", `${names.length} app${names.length > 1 ? "s" : ""} listen for connections, but your firewall blocks them`, `${names.slice(0, 6).join(", ")}${names.length > 6 ? "…" : ""}. Block-all mode stops other devices reaching them.`);
    else add("warn", `${names.length} app${names.length > 1 ? "s" : ""} on this computer accept${names.length > 1 ? "" : "s"} connections from the network`, `${open.slice(0, 8).map((l) => `${l.process || "unknown"} (port ${l.port})`).join(", ")}${open.length > 8 ? "…" : ""}. Other devices on your Wi-Fi can try to connect. Quit apps you don't need sharing, or turn on the firewall.`, { label: "See connections", goto: "connections" });
  }

  // Devices
  const untrusted = state.devices.filter((d) => !d.trusted && d.online);
  if (untrusted.length) add("warn", `${untrusted.length} device${untrusted.length > 1 ? "s" : ""} online that you haven't marked as trusted`, `${untrusted.slice(0, 4).map(deviceName).join(", ")}${untrusted.length > 4 ? "…" : ""}. Check each one is yours, then mark it trusted so new arrivals stand out.`, { label: "Review devices", goto: "devices", filter: "untrusted" });
  else if (state.devices.length) add("good", "Every online device is trusted", "New devices raise an alert when they join.");
  const exposed = state.devices.filter((d) => (d.open_ports || []).some((p) => RISKY_PORTS.has(p)));
  const checked = state.devices.filter((d) => d.open_ports != null).length;
  if (exposed.length) add("bad", `Remote-access services open on ${exposed.length} device${exposed.length > 1 ? "s" : ""}`, `${exposed.map((d) => `${deviceName(d)} (${d.open_ports.filter((p) => RISKY_PORTS.has(p)).map((p) => PORT_LABEL[p]).join(", ")})`).join("; ")}. Turn these off if you don't use them.`, { label: "Review devices", goto: "devices" });
  else if (checked) add("good", "No risky services found", `Checked ${checked} device${checked > 1 ? "s" : ""} for Telnet, FTP, Remote Desktop, VNC and ADB.`);
  else add("info", "Devices' open ports not checked", "Open a device and press Check common ports to look for remote-access services.", { label: "Open devices", goto: "devices" });

  // Alerts and detection
  const open = openAlerts();
  const high = open.filter((a) => a.severity === "high").length;
  if (high) add("bad", `${high} high-severity alert${high > 1 ? "s" : ""} open`, "These need a look: spoofing, rogue DHCP, or malware lookups.", { label: "See alerts", goto: "alerts" });
  else if (open.length) add("warn", `${open.length} open alert${open.length > 1 ? "s" : ""}`, "Nothing high-severity. Review and acknowledge them.", { label: "See alerts", goto: "alerts" });
  else add("good", "No open alerts", "Nothing needs attention right now.");
  if (state.capture.state === "running") add("good", "Traffic monitoring is on", "Spoofing, rogue DHCP, port-scan and malware-lookup detection are active.");
  else add("warn", "Traffic monitoring is off", "Spoofing, rogue DHCP, port-scan and malware-lookup detection need it.", { label: "Settings", goto: "settings", tab: "monitoring" });
  const [listStatus, listTitle, listDetail] = threatListCheck();
  add(listStatus, listTitle, listDetail, listStatus === "warn" ? { label: "Threat lists", goto: "settings", tab: "lists" } : undefined);
  if ((state.feeds?.lists || []).some((l) => l.state === "needs_key")) add("info", "ThreatFox list not set up", "A free abuse.ch key adds recently reported malware domains and botnet servers.", { label: "Add a key", goto: "settings", tab: "lists" });

  // DNS
  const mine = (state.dnsCheck.results || []).filter((x) => x.label.startsWith("Your DNS"));
  if (mine.some((x) => x.nxdomain_hijack)) add("warn", "Your DNS redirects addresses that don't exist", "Your provider sends mistyped addresses to its own pages. A public resolver such as 1.1.1.1 or 9.9.9.9 avoids that.", { label: "See DNS check", goto: "tools" });
  else if (mine.length && mine.every((x) => x.answered > 0)) add("good", "Your DNS server answers normally", `${mine.map((x) => x.server).join(", ")} didn't redirect a made-up address.`);
  else add("info", "DNS not checked", "Run the DNS check to test your DNS server's speed and honesty.", { label: "Check DNS", action: "dns-check" });

  // Bluetooth
  const bt = state.bt;
  const suspects = (bt?.nearby || []).filter(isSuspectTracker);
  if (suspects.length) add("warn", `${suspects.length} unknown tracker${suspects.length > 1 ? "s" : ""} nearby`, `${suspects.map((d) => d.tracker).join(", ")}. If one stays with you, check your belongings.`, { label: "Open Bluetooth", goto: "bluetooth" });
  else if (bt?.scan_state === "scanning") add("good", "No unknown trackers nearby", "NetWatch is listening for AirTags, Tiles, SmartTags and Find My Device tags.");
  else add("info", "Not watching for Bluetooth trackers", "Turn on listening to be warned about unknown item trackers near you.", { label: "Open Bluetooth", goto: "bluetooth" });
  // Bluetooth hygiene. macOS makes the Mac discoverable while System Settings → Bluetooth is open.
  const ctrl = bt?.info?.controller;
  if (ctrl?.powered) {
    if (ctrl.discoverable) add("warn", "This computer is discoverable over Bluetooth", `Any device nearby can see it and try to pair. ${OS_NAME} does this while ${BLUETOOTH_WHERE} is open, so close that window; if it stays discoverable afterwards, turn Bluetooth off and on again.`, { label: "Open Bluetooth", goto: "bluetooth" });
    else add("good", "This computer isn't discoverable over Bluetooth", "Only devices you've already paired can find it.");
  }
  const stale = bt?.stale_paired || [];
  if (stale.length) add("note", `${stale.length} paired Bluetooth device${stale.length > 1 ? "s" : ""} unused for 30+ days`, `${stale.map((s) => `${s.name} (${s.last_connected ? `last connected ${ago(s.last_connected)}` : "not connected since NetWatch started tracking it"})`).join(", ")}. Remove pairings you no longer use in ${BLUETOOTH_WHERE}, so an old device can't reconnect.`, { label: "Open Bluetooth", goto: "bluetooth" });

  // Security audits (audit.js)
  auditChecks(add);

  // Data allowance
  const cap = state.settings?.data_cap_gb;
  if (cap && state.router?.counters) {
    const used = usageTotal(cycleStartMs(state.settings.cycle_day || 1));
    const pct = (used / (cap * 1e9)) * 100;
    if (pct >= 80) add(pct >= 100 ? "bad" : "warn", `${Math.round(pct)}% of your data allowance used`, `${fmtBytes(used)} of ${cap} GB this cycle.`, { label: "See usage", goto: "usage" });
  }

  const order = { bad: 0, warn: 1, note: 2, info: 3, good: 4 };
  return out.sort((a, b) => order[a.status] - order[b.status]);
}

// Listening sockets on non-loopback addresses, one row per app and port.
async function refreshListeners() {
  try {
    const conns = await invoke("list_connections");
    const seen = new Set();
    state.listeners = conns
      .filter((c) => c.proto === "TCP" && c.state === "Listen" && !/^(127\.|::1$)/.test(c.local_ip))
      .filter((c) => { const k = `${c.process}:${c.local_port}`; if (seen.has(k)) return false; seen.add(k); return true; })
      .map((c) => ({ process: c.process, port: c.local_port, addr: c.local_ip }))
      .sort((a, b) => a.port - b.port);
  } catch {
    state.listeners = null;
  }
  render(); // the sidebar count changes on every page
}

// What an open alert says in full, with the buttons to deal with it.
function alertDetailHtml(g) {
  const a = g.latest;
  const first = Math.min(...g.alerts.map((x) => x.ts));
  const steps = state.expertInfo.get(a.kind)?.steps || [];
  return `
    <dl class="facts compact">
      <dt>First seen</dt><dd>${esc(fullTime(first))}</dd>
      ${g.times > 1 ? `<dt>Last seen</dt><dd>${esc(fullTime(a.last_ts))}</dd><dt>Happened</dt><dd>${g.times} times</dd>` : ""}
    </dl>
    ${steps.length ? `<h3 class="audit-sub">What to do</h3><ol class="steps">${steps.map((x) => `<li>${esc(x)}</li>`).join("")}</ol>` : ""}
    <div class="row">
      <button class="btn primary" data-ack-ids="${g.alerts.map((x) => x.id).join(",")}">Acknowledge</button>
      ${canMute(a) ? `<button class="btn" data-mute="${a.id}" title="Don't raise this alert again">Mute</button>` : ""}
      ${AUDIT_OF[a.kind] ? actionButton({ label: "See audit", goto: "audit", audit: AUDIT_OF[a.kind] }) : ""}
      <button class="btn link" data-goto="alerts">Alert history</button>
    </div>`;
}

function renderSecurity() {
  const items = securityItems();
  const lists = {
    open: items.filter((i) => i.tone === "bad" || i.tone === "warn"),
    note: items.filter((i) => i.tone === "note"),
    info: items.filter((i) => i.tone === "info"),
  };
  const passed = items.filter((i) => i.tone === "good");
  const names = { open: "Needs you", note: "Tidy up", info: "Not checked" };
  for (const f of Object.keys(lists)) $(`#sec-filter [data-f="${f}"]`).textContent = `${names[f]} ${lists[f].length}`;
  const list = lists[state.secFilter];
  const pick = items.find((i) => i.id === state.secPick) || list[0];
  $("#sec-title").textContent = state.secFilter !== "open" || list.length ? names[state.secFilter] : "Everything checks out";
  section("#sec-list").innerHTML = list.length
    ? list.map((i) => `<button class="sec-item ${i.tone}" data-sec="${esc(i.id)}" aria-pressed="${i === pick}">
        <span class="check-badge ${i.tone}">${CHECK_ICON[i.tone]}</span>
        <span class="grow"><span class="title truncate">${esc(i.title)}</span><span class="muted small truncate">${esc(i.detail)}</span></span></button>`).join("")
    : `<div class="attn-clear"><span class="dot good"></span> ${{ open: "Nothing needs you right now.", note: "Nothing to tidy up.", info: "Every check has run." }[state.secFilter]}</div>`;
  section("#sec-detail").innerHTML = pick
    ? `<span class="check-badge ${pick.tone}">${CHECK_ICON[pick.tone]}${TONE_LABEL[pick.tone]}</span>
       <h2 class="sec-head">${esc(pick.title)}</h2><p class="sec-text">${esc(pick.detail)}</p>
       ${pick.group ? alertDetailHtml(pick.group) : pick.action ? `<div class="row">${actionButton(pick.action)}</div>` : ""}`
    : '<div class="empty">Pick a check to see the details.</div>';
  $("#sec-passed-title").textContent = `${passed.length} check${passed.length === 1 ? "" : "s"} passed`;
  section("#sec-passed").innerHTML = passed.map((i) => `<button class="passed-chip" data-sec="${esc(i.id)}" aria-pressed="${i === pick}" title="${esc(i.detail)}">${CHECK_ICON.good}${esc(i.title)}</button>`).join("");
}
