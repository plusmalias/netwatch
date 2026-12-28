"use strict";
// The alert list ("Alert on this") and real blocking on this computer: the
// row buttons, the device panel's section and Settings → Blocked. Shares
// helpers and `state` with app.js, which loads after this file.

// ------------------------------------------------------------------ alert list

// Whether the user's own list has this address, or this name or a parent of it.
function onAlertList(name, ip) {
  const n = (name || "").toLowerCase().replace(/\.$/, "");
  return (state.feeds?.custom || []).some((e) => e === ip || e === n || (n && n.endsWith(`.${e}`)));
}

async function alertOnEntry(entry) {
  const added = await call("add_custom_blocklist_entry", { entry });
  toast({
    severity: "info",
    title: added ? `NetWatch will alert on ${entry}` : `${entry} is already on your alert list`,
    detail: added ? "Future lookups or connections raise a High alert. Nothing is blocked." : "Edit the list in Settings → Threat lists.",
  });
  if (state.view === "settings") loadCustomList();
}

const blockedEntry = (name, ip) => (state.blocked?.entries || []).find((b) => b.state !== "off" && (b.ips.includes(ip) || (name && b.target === name.toLowerCase())));

// The buttons at the end of a Traffic, DNS or Connections row. `listed` means
// a threat list already flags it, so there is nothing to add an alert for.
function rowActions({ name, ip, listed }) {
  const entry = name || ip;
  const alert = onAlertList(name, ip)
    ? '<button class="btn small row-act on" data-goto="settings" data-tab="lists" title="On your alert list. Click to edit the list">Alerting</button>'
    : listed ? "" : `<button class="btn small row-act" data-alert-on="${esc(entry)}" title="Raise a High alert when this is looked up or connected to. Nothing is blocked" aria-label="Alert on ${esc(entry)}">Alert me</button>`;
  const block = blockedEntry(name, ip)
    ? '<button class="btn small row-act on" data-goto="settings" data-tab="blocked" title="Blocked on this computer. Click to see the list">Blocked</button>'
    : `<button class="btn small row-act" data-block-target="${esc(entry)}"${ip ? ` data-seen="${esc(ip)}"` : ""} title="Stop this computer connecting to it">Block…</button>`;
  return `<div class="row-acts">${alert}${block}</div>`;
}

// What a flagged row's chip says: the user's own entry, or a threat list's.
const listedChip = (name, ip, flagged) => (onAlertList(name, ip) ? '<span class="chip warn">On your alert list</span> ' : flagged ? '<span class="chip bad">Blocklisted</span> ' : "");

// ------------------------------------------------------------------ blocking

const ADMIN_PROMPT = { mac: "macOS asks for an administrator's password.", windows: "Windows asks for permission.", linux: "Your system asks for an administrator's password." }[OS];
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : /s$/.test(word) ? "es" : "s"}`;

async function refreshBlocked() {
  try { state.blocked = await invoke("get_blocked"); } catch { return; }
  render();
}

const routerButton = () => {
  const url = state.router?.identity?.admin_url;
  return url ? `<button class="btn" data-url="${esc(url)}">Open router settings</button>` : "";
};

// The name of a blocked entry; a device's comes from the live list.
function blockName(b) {
  const d = b.mac && state.devices.find((x) => x.mac === b.mac);
  return d ? deviceName(d) : b.label || b.target;
}

async function confirmBlock(p) {
  const what = blockName(p);
  const list = p.ips.length > 4 ? `${p.ips.slice(0, 4).join(", ")} and ${p.ips.length - 4} more` : p.ips.join(", ");
  const text = {
    site: `This computer won't be able to reach the ${plural(p.ips.length, "address")} it uses now: ${list}\n\nOther sites that share ${p.ips.length > 1 ? "these addresses" : "this address"} stop working here too. Large sites use many changing addresses, so the block can be incomplete or wear off.`,
    ip: "This computer and that address won't be able to talk to each other. Any other sites at that address stop working here too.",
    device: `This computer and ${what} (${p.ips[0]}) won't be able to talk to each other. ${what} keeps its internet access and can still reach your other devices.`,
  }[p.kind];
  const more = `Only this computer is covered. To block something for the whole home, use your router's settings.\n\n${ADMIN_PROMPT}`;
  return (await askDialog({
    title: `Block ${what} on this computer?`,
    body: `${text}\n\n${more}`.split("\n\n").map((x) => `<p>${esc(x)}</p>`).join(""),
    buttons: [["block", "Block", "danger-ghost"]],
  })) === "block";
}

let blockBusy = false;

// Runs one change; the backend waits for the administrator prompt meanwhile.
async function changeBlocks(command, args, done) {
  if (blockBusy) return toast({ severity: "info", title: "One change at a time", detail: "Answer the administrator prompt that's already open first." });
  blockBusy = true;
  render();
  try {
    state.blocked = await invoke(command, args);
    toast({ severity: "info", ...done });
  } catch (err) {
    toast({ severity: "info", title: "That didn't work", detail: String(err), long: true });
    await refreshBlocked();
  } finally {
    blockBusy = false;
    render();
  }
}

// `args` is { target, seen } for a site or address, { mac } for a device.
async function startBlock(args) {
  let plan;
  try {
    plan = await invoke("plan_block", args);
  } catch (err) {
    return toast({ severity: "info", title: "Can't block this", detail: String(err), long: true });
  }
  if (!(await confirmBlock(plan))) return;
  return changeBlocks("apply_block", { plan }, { title: `Blocked ${blockName(plan)} on this computer`, detail: "Undo it in Settings → Blocked." });
}

// Handles this file's buttons. True if `t` was one of them.
function blockClick(t) {
  const d = t.dataset;
  if (d.alertOn) alertOnEntry(d.alertOn);
  else if (d.blockTarget) startBlock({ target: d.blockTarget, seen: d.seen || null });
  else if (d.blockMac) startBlock({ mac: d.blockMac });
  else if (d.unblock) {
    const b = state.blocked.entries.find((x) => x.id === +d.unblock);
    if (b) changeBlocks("remove_block", { id: b.id }, b.state === "off" ? { title: `Removed ${blockName(b)} from the list`, detail: "It was already unblocked." } : { title: `Unblocked ${blockName(b)}`, detail: "This computer can reach it again." });
  } else if (d.action === "block-add") {
    const target = $("#block-input").value.trim();
    if (target) startBlock({ target }).then(() => { if (blockedEntry(target, target)) $("#block-input").value = ""; });
    else $("#block-input").focus();
  } else if (d.action === "unblock-all") {
    askDialog({
      title: "Unblock everything?",
      body: `<p>This removes every block NetWatch set on this computer. ${esc(ADMIN_PROMPT)}</p>`,
      buttons: [["unblock", "Unblock everything"]],
    }).then((a) => a && changeBlocks("remove_all_blocks", {}, { title: "Everything is unblocked", detail: "NetWatch's firewall rules are gone from this computer." }));
  } else if (d.action === "block-reapply") changeBlocks("reapply_blocks", {}, { title: "Blocks are back on", detail: "Everything on the list is blocked on this computer again." });
  else return false;
  return true;
}

const BLOCK_STATE = {
  on: ["bad", "Blocked"], partial: ["warn", "Partly off"], off: ["", "Off"], unknown: ["", "Can't tell"],
};

function blockedRow(b) {
  const [tone, word] = BLOCK_STATE[b.state];
  const d = b.mac && state.devices.find((x) => x.mac === b.mac);
  const moved = d && onNetwork(d, currentNetwork()) && d.ip !== b.target;
  const again = b.kind === "device" ? `data-block-mac="${esc(b.mac)}"` : `data-block-target="${esc(b.target)}"`;
  const sub = [
    b.kind === "site" ? plural(b.ips.length, "address") : b.kind === "device" ? `Device at ${esc(b.target)}` : "Address",
    `added ${ago(b.since)}`,
  ].join(" · ");
  return `<tr><td><b>${esc(blockName(b))}</b><div class="muted small" title="${esc(b.ips.join(", "))}">${sub}</div>
      ${b.problem ? `<div class="small bad-text">${esc(b.problem)} Unblock this so the connection here works.</div>` : ""}
      ${moved ? `<div class="small">It now uses ${esc(d.ip)}, which isn't blocked. Press Block again.</div>` : ""}</td>
    <td class="nowrap"><span class="chip ${tone}">${word}</span></td>
    <td class="num"><div class="row-acts"><button class="btn small" ${again} title="Look up its current addresses and block those" ${blockBusy ? "disabled" : ""}>Block again</button>
      <button class="btn small" data-unblock="${b.id}" ${blockBusy ? "disabled" : ""}>${b.state === "off" ? "Remove" : "Unblock"}</button></div></td></tr>`;
}

function renderBlocked() {
  const list = state.blocked;
  const items = list?.entries || [];
  const off = items.filter((b) => b.state === "off" || b.state === "partial").length;
  const fwOff = OS === "windows" && state.firewall && !state.firewall.enabled;
  section("#block-router").innerHTML = routerButton();
  $("#block-add").disabled = blockBusy;
  $("#blocked-wait").hidden = !blockBusy;
  section("#blocked-all").innerHTML = items.length || list?.orphans ? `<button class="btn danger-ghost" data-action="unblock-all" ${blockBusy ? "disabled" : ""}>Unblock everything</button>` : "";
  section("#blocked-list").innerHTML = `
    ${fwOff ? `<div class="hint">Windows' firewall is switched off for some networks, so blocks may not work. ${FIREWALL_HOW}</div>` : ""}
    ${off ? `<div class="hint row"><span class="grow">${list.survives_restart ? "Some of these were changed outside NetWatch." : `${OS_NAME} forgot ${off === items.length ? "these" : "some of these"} when this computer restarted.`}</span><button class="btn small" data-action="block-reapply" ${blockBusy ? "disabled" : ""}>Turn all back on</button></div>` : ""}
    ${items.length ? `<table class="table compact"><thead><tr><th>Blocked</th><th>State</th><th></th></tr></thead><tbody>${items.map(blockedRow).join("")}</tbody></table>`
      : `<p class="muted small">${list ? "Nothing is blocked." : "Reading the list…"}</p>`}
    ${list?.orphans ? `<p class="small">Windows' firewall also holds NetWatch rules for ${plural(list.orphans, "block")} that ${list.orphans === 1 ? "isn't" : "aren't"} on this list. Unblock everything removes them.</p>` : ""}`;
  $("#blocked-note").textContent = OS === "windows"
    ? "Read from Windows' firewall. Blocks stay after a restart, and even after NetWatch is uninstalled, so unblock everything first if you remove it."
    : `Only an administrator can read ${OS_NAME}'s firewall, so this shows what NetWatch last set; other firewall tools can clear it without NetWatch knowing. Blocks end when this computer restarts. Turn them back on here afterwards.`;
}

// The device panel's section. Hidden where blocking makes no sense.
function deviceBlockHtml(d) {
  if (d.is_self || d.is_gateway || !onNetwork(d, currentNetwork())) return "";
  const b = (state.blocked?.entries || []).find((x) => x.mac === d.mac && x.state !== "off" && x.target === d.ip);
  return `<div>
      <h3>Block on this computer</h3>
      <div class="row">${b ? `<span class="chip bad">Blocked</span><button class="btn" data-unblock="${b.id}" ${blockBusy ? "disabled" : ""}>Unblock</button>` : `<button class="btn danger-ghost" data-block-mac="${esc(d.mac)}" ${blockBusy ? "disabled" : ""}>Block…</button>`}${routerButton()}</div>
      <p class="muted small" style="margin-top:6px">Stops this computer and this device talking to each other at ${esc(d.ip)}. It doesn't take the device off your Wi-Fi or cut its internet: that's done in your router's settings.</p>
    </div>`;
}
