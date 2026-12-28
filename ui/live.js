"use strict";
// Shared by every page: redraw live sections in place, reach everything by
// keyboard, and move focus in and out of panels. Loads before the page files.

// ------------------------------------------------------------------ live sections

// section("#x").innerHTML = html changes only what differs, so focus, selected
// text, scrolling and half-finished clicks survive data that arrives every
// second. Always write a section this way: a plain innerHTML in between would
// make the next identical update look already drawn.
function section(target) {
  const el = typeof target === "string" ? document.querySelector(target) : target;
  return { set innerHTML(html) { updateLive(el, String(html)); } };
}

const drawn = new WeakMap(); // element → the HTML it shows
const NOT_IDENTITY = new Set(["data-tip", "data-on"]); // these change on the same control

function updateLive(el, html) {
  if (pressedIn(el)) { press.skipped = true; return; }
  if (drawn.get(el) === html) return;
  drawn.set(el, html);
  const tpl = document.createElement("template");
  tpl.innerHTML = html;
  makeAccessible(tpl.content);
  const focused = el.contains(document.activeElement) ? document.activeElement : null;
  const sel = getSelection();
  const range = !sel.isCollapsed && el.contains(sel.anchorNode) && el.contains(sel.focusNode) ? [sel.anchorNode, sel.anchorOffset, sel.focusNode, sel.focusOffset] : null;
  syncChildren(el, tpl.content);
  // Moving a row to a new place in its list drops the selection and focus.
  if (range && range[0].isConnected && range[2].isConnected) {
    const [a, ao, f, fo] = range;
    const max = (n) => (n.nodeType === 1 ? n.childNodes.length : n.length);
    sel.setBaseAndExtent(a, Math.min(ao, max(a)), f, Math.min(fo, max(f)));
  }
  if (focused?.isConnected && document.activeElement !== focused) focused.focus({ preventScroll: true });
}

// What an element stands for: its id, or its data-* attributes (data-mac,
// data-block…). A control is never reused for a different target.
function keyOf(n) {
  if (n.nodeType !== 1) return "";
  if (n.id) return `#${n.id}`;
  let key = "";
  for (const a of n.attributes) if (a.name.startsWith("data-") && !NOT_IDENTITY.has(a.name)) key += `|${a.name}=${a.value}`;
  return key && n.nodeName + key;
}

function syncChildren(from, to) {
  const next = [...to.childNodes].map((n) => [n, keyOf(n)]);
  const wanted = new Set(next.map(([, k]) => k));
  const old = new Map();
  for (const n of [...from.childNodes]) {
    const k = keyOf(n);
    if (!k) continue;
    if (!wanted.has(k)) n.remove();
    else if (old.has(k)) old.get(k).push(n);
    else old.set(k, [n]);
  }
  let cur = from.firstChild;
  for (const [n, k] of next) {
    let match = null;
    if (k) match = old.get(k)?.shift();
    else for (match = cur; match && (match.nodeName !== n.nodeName || keyOf(match)); ) match = match.nextSibling;
    if (!match) { from.insertBefore(n, cur); continue; }
    if (match === cur) cur = cur.nextSibling;
    else from.insertBefore(match, cur);
    syncNode(match, n);
  }
  while (cur) { const after = cur.nextSibling; cur.remove(); cur = after; }
}

function syncNode(a, b) {
  if (a.nodeType !== 1) { if (a.data !== b.data) a.data = b.data; return; }
  if (a.matches(".chart") || a.isEqualNode(b)) return; // charts draw themselves
  const typing = a === document.activeElement;
  const valueChanged = a.getAttribute("value") !== b.getAttribute("value");
  for (const { name } of [...a.attributes]) if (!b.hasAttribute(name) && !(name === "open" && a.nodeName === "DETAILS")) a.removeAttribute(name);
  for (const { name, value } of [...b.attributes]) if (a.getAttribute(name) !== value) a.setAttribute(name, value);
  // Changing the HTML doesn't change what a field shows once it was edited.
  if (a.nodeName === "INPUT") { if (valueChanged && !typing) a.value = b.value; return; }
  if (a.nodeName === "TEXTAREA") { if (a.defaultValue !== b.defaultValue) { a.defaultValue = b.defaultValue; if (!typing) a.value = b.value; } return; }
  const chosen = a.nodeName === "SELECT" ? a.value : null;
  syncChildren(a, b);
  if (chosen != null && [...a.options].some((o) => o.value === chosen)) a.value = chosen;
}

// While the button is down, the section under the pointer stays as it is, so
// the click lands on what was pressed. It is redrawn right after.
const press = { target: null, at: 0, skipped: false };
const pressedIn = (el) => press.target && Date.now() - press.at < 10_000 && el.contains(press.target);
document.addEventListener("pointerdown", (e) => { press.target = press.last = e.target; press.at = Date.now(); }, true);
function release() {
  if (!press.target) return;
  // After the click event that follows.
  setTimeout(() => {
    press.target = null;
    if (press.skipped) { press.skipped = false; state.drawerSig = state.btDrawerSig = ""; render(); }
  }, 0);
}
for (const type of ["pointerup", "pointercancel", "dragend"]) document.addEventListener(type, release, true);
// A scrollbar or a release outside the window sends no pointerup.
document.addEventListener("pointermove", (e) => { if (!e.buttons) release(); }, true);

// ------------------------------------------------------------------ keyboard and screen readers

// Rows and tiles that open something work like buttons. In a table the
// row's name is the button, so the row keeps its cells.
function makeAccessible(root) {
  for (const el of root.querySelectorAll(".click")) {
    const b = el.nodeName === "TR" ? el.querySelector(".truncate") || el : el;
    if (b.matches("button")) continue;
    b.setAttribute("role", "button");
    b.setAttribute("tabindex", "0");
  }
  for (const el of root.querySelectorAll(".dot[title]")) el.setAttribute("role", "img");
  for (const b of root.querySelectorAll(".seg button, .cat-chip")) b.setAttribute("aria-pressed", b.classList.contains("on"));
}
makeAccessible(document);

document.addEventListener("keydown", (e) => {
  if ((e.key !== "Enter" && e.key !== " ") || e.metaKey || e.ctrlKey || e.altKey) return;
  if (!e.target.matches?.('[role="button"]:not(button)')) return;
  e.preventDefault();
  if (!e.repeat) e.target.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
});

// ------------------------------------------------------------------ panels

const openedFrom = new WeakMap(); // panel → what had focus when it opened

function showPanel(el, focus = el) {
  const active = document.activeElement;
  // Safari doesn't focus a clicked button, so fall back to what was pressed.
  if (!el.contains(active)) openedFrom.set(el, active && active !== document.body ? active : press.last?.closest?.("button, [tabindex]"));
  el.hidden = false;
  focus.focus({ preventScroll: true });
}

function hidePanel(el) {
  if (el.hidden) return;
  const hadFocus = el.contains(document.activeElement);
  el.hidden = true;
  // Focus goes back only if it was still in the panel.
  if (!hadFocus) return;
  let to = openedFrom.get(el);
  while (to && !to.getClientRects().length) {
    let p = to;
    while (p && !openedFrom.has(p)) p = p.parentElement;
    to = p && p !== el ? openedFrom.get(p) : null;
  }
  (to || document.querySelector("#view-title")).focus({ preventScroll: true });
}
