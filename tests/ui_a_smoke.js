"use strict";
/* Regression harness for the ops/tools UI (no browser, no network, no deps).
   Run with: node tests/ui_a_smoke.js */
const path = require("node:path");
const BASE = path.resolve(__dirname, "..");

let failures = 0;
function check(label, condition) {
  if (condition) {
    console.log(`ok - ${label}`);
  } else {
    failures += 1;
    console.error(`FAIL - ${label}`);
  }
}

/* --- minimal DOM -------------------------------------------------------- */
class Fragment {}
class Node {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attrs = {};
    this.dataset = {};
    this.style = {};
    this.listeners = {};
    this.className = "";
    this._text = "";
    this.value = "";
    this.disabled = false;
    this.hidden = false;
    this.files = [];
    const self = this;
    this.classList = {
      add: (n) => { self.className = [...new Set([...self.className.split(/\s+/).filter(Boolean), n])].join(" "); },
      remove: (n) => { self.className = self.className.split(/\s+/).filter((c) => c && c !== n).join(" "); },
      toggle: (n, on) => { if (on === undefined) on = !self.className.split(/\s+/).includes(n); on ? self.classList.add(n) : self.classList.remove(n); },
      contains: (n) => self.className.split(/\s+/).includes(n),
    };
  }
  set textContent(v) { this._text = String(v); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k.startsWith("data-")) this.dataset[k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener(t, fn) { (this.listeners[t] ||= []).push(fn); }
  dispatch(t, ev = {}) { const e = { target: this, preventDefault() {}, ...ev }; for (const fn of [...(this.listeners[t] || [])]) fn(e); }
  append(...items) { for (const item of items.flat(Infinity)) { if (item === null || item === undefined || item === false || !item) continue; const parts = item instanceof Fragment ? item.children : [item]; for (const c of parts) { c.parentNode = this; this.children.push(c); } } }
  replaceChildren(...items) { this.children = []; this._text = ""; this.append(...items); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this); }
  focus() {}
  select() {}
  closest(sel) { const cls = sel.replace(/^\./, "").split("[")[0]; let n = this; while (n) { if (n.className && n.className.split(/\s+/).includes(cls)) return n; n = n.parentNode; } return null; }
}
const document = {
  head: new Node("head"), body: new Node("body"),
  createElement: (t) => new Node(t),
  createTextNode: (t) => { const n = new Node("#text"); n._text = String(t); return n; },
  createDocumentFragment: () => new Fragment(),
  querySelector: () => null, querySelectorAll: () => [], addEventListener() {},
  execCommand() { throw new Error("execCommand blocked"); },
};
const win = {
  document,
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (id) => clearTimeout(id),
  requestAnimationFrame: (fn) => { fn(0); return 1; },
  navigator: { clipboard: null },
  isSecureContext: false,
  addEventListener() {}, removeEventListener() {}, scrollTo() {},
};
global.window = win;
global.document = document;
global.Node = Node;
Object.defineProperty(global, "navigator", { value: win.navigator, configurable: true });
global.FileReader = class { readAsText() { this.result = "{}"; this.onload(); } };

/* --- shared components (same semantics as app.js) ----------------------- */
function append(parent, children) { for (const child of children.flat(Infinity)) { if (child === null || child === undefined || child === false) continue; parent.append(child instanceof Node ? child : document.createTextNode(String(child))); } }
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key === "value") node.value = value;
    else if (key === "checked") node.checked = Boolean(value);
    else if (key === "hidden") node.hidden = Boolean(value);
    else if (key === "disabled") node.disabled = Boolean(value);
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2).toLowerCase(), value);
    else if (value === true) node.setAttribute(key, "");
    else node.setAttribute(key, String(value));
  }
  append(node, children);
  return node;
}
function table({ columns, rows = [], emptyMessage = "" }) {
  return el("div", { class: "table-scroll" }, rows.length
    ? el("div", {}, ...rows.map((row) => el("div", {}, ...columns.map((c) => el("span", {}, c.render(row))))))
    : el("p", { class: "panel-empty" }, emptyMessage));
}
const toasts = [];
const G = {
  el,
  panel: (_, ...children) => el("section", { class: "panel" }, ...children),
  table,
  tabs: ({ items, active, onSelect }) => el("div", { class: "tabs" }, ...items.map((item) =>
    el("button", { class: `tab${item.key === active ? " is-active" : ""}`, onClick: () => onSelect(item.key) }, item.label))),
  pageHeader: ({ title, actions = [] }) => el("div", { class: "page-heading" }, el("h1", {}, title), ...actions),
  inlineError: (m) => el("p", { class: "inline-error", role: "alert" }, m),
  loadingBlock: (m) => el("div", { class: "loading-block" }, m),
  sectionHeading: (t, c) => el("div", {}, el("h3", {}, t), c || null),
  kvList: (pairs) => el("dl", { class: "kv-list" }, ...pairs.filter(([, v]) => v !== null && v !== undefined && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)])),
  badge: (t) => el("span", {}, t),
  formatDate: (v) => (v ? String(v) : "—"),
  formatNumber: (v) => String(v),
  toast: (message, tone) => toasts.push([message, tone]),
  refreshView() {},
  loadInvestigations: async () => [{ id: "i1", name: "Caso 1" }],
  confirm: async () => true,
  api: (...args) => G.apiImpl(...args),
  apiImpl: async () => ({}),
  views: {},
};
win.GARBAGE = G;

require(path.join(BASE, "web", "tools.js"));
require(path.join(BASE, "web", "views-ops.js"));

function find(root, pred) {
  if (pred(root)) return root;
  for (const child of root.children || []) { const found = find(child, pred); if (found) return found; }
  return null;
}
function findAll(root, pred, out = []) {
  if (pred(root)) out.push(root);
  for (const child of root.children || []) findAll(child, pred, out);
  return out;
}
function byClass(root, cls) { return findAll(root, (n) => n.className && n.className.split(/\s+/).includes(cls)); }
const tick = () => new Promise((resolve) => setTimeout(resolve, 20));

(async () => {
  check("tools views registered", ["toolsTimestamp", "toolsSubnet", "toolsJson"].every((v) => typeof G.views[v] === "function"));
  check("ops view registered", typeof G.views.ops === "function");

  // 1. copyText must remove the hidden textarea even when execCommand throws.
  const before = document.body.children.length;
  const copied = await G.tools.copyText("abc");
  check("copyText reports failure", copied === false);
  check("copyText leaves no hidden textarea", document.body.children.length === before);

  // 2. Invalid JSON disables the exploration buttons.
  let root = new Node("div");
  G.views.toolsJson(root);
  let textarea = find(root, (n) => n.tagName === "TEXTAREA");
  let form = find(root, (n) => n.tagName === "FORM");
  textarea.value = '{"a":1}';
  form.dispatch("submit");
  const copyBtn = find(root, (n) => n.tagName === "BUTTON" && n.textContent === "Copiar JSON");
  check("copy enabled for valid JSON", copyBtn.disabled === false);
  textarea.value = "{invalid";
  form.dispatch("submit");
  check("copy disabled after invalid JSON", copyBtn.disabled === true);
  check("parse error displayed", Boolean(find(root, (n) => n.className === "inline-error")));
  copyBtn.dispatch("click");
  await tick();
  check("clicking disabled copy does not toast", !toasts.some(([m]) => m === "JSON copiado."));

  // 3. Loading a new file clears a stale filter.
  root = new Node("div");
  G.views.toolsJson(root);
  textarea = find(root, (n) => n.tagName === "TEXTAREA");
  form = find(root, (n) => n.tagName === "FORM");
  textarea.value = '{"zzz":1}';
  form.dispatch("submit");
  const filter = find(root, (n) => n.attrs.type === "search");
  filter.value = "nomatch";
  filter.dispatch("input");
  check("stale filter hides nodes", byClass(root, "tool-json-leaf").length === 0);
  const fileInput = find(root, (n) => n.attrs.type === "file");
  fileInput.files = [{ size: 9, text: async () => '{"ok":true}' }];
  fileInput.dispatch("change");
  await tick();
  check("filter reset after file load", filter.value === "");
  check("new JSON is visible", byClass(root, "tool-json-leaf").length === 1);

  // 4. Stale ATT&CK responses must not overwrite newer results.
  const pending = {};
  G.apiImpl = (url) => new Promise((resolve) => {
    const q = decodeURIComponent(url.split("?q=")[1] || "");
    (pending[q] ||= []).push(resolve);
    if (url.includes("/api/intel/runs")) resolve({ items: [] });
    else if (url.includes("/api/investigations/i1/pushes")) resolve({ items: [] });
    else if (url.includes("/api/evidence")) resolve({ items: [] });
    else if (url.includes("/api/intelligence/live-checks?")) resolve({ items: [] });
    else if (url.includes("/api/intelligence/live-checks/")) resolve({ id: "c1", url: "u", final_url: "u", final_status: 200, stopped: false, created_at: "", hops: [], screenshot: null });
  });
  root = new Node("div");
  await G.views.ops(root);
  const attackInput = find(root, (n) => n.attrs.type === "search");
  const attackForm = find(root, (n) => n.tagName === "FORM");
  attackInput.value = "OLD";
  attackForm.dispatch("submit");
  attackInput.value = "NEW";
  attackForm.dispatch("submit");
  await tick();
  pending.OLD[0]({ items: [{ id: "T0001", name: "OLD_RESULT", kind: "technique" }] });
  await tick();
  pending.NEW[0]({ items: [{ id: "T9999", name: "NEW_RESULT", kind: "technique" }] });
  await tick();
  check("newest ATT&CK results win", root.textContent.includes("NEW_RESULT") && !root.textContent.includes("OLD_RESULT"));

  // 5. A failed confirm dialog must be reported, not rejected silently.
  G.apiImpl = async (url) => {
    if (url.includes("/api/intel/runs")) return { items: [{ id: "r1", query_value: "example.com", query_type: "domain", status: "running", started_at: "" }] };
    return { items: [] };
  };
  G.confirm = async () => { throw new Error("dialog indisponível"); };
  root = new Node("div");
  await G.views.ops(root);
  await tick();
  const cancel = find(root, (n) => n.tagName === "BUTTON" && n.textContent === "Cancelar");
  if (cancel) cancel.dispatch("click");
  await tick();
  check("confirm failure toasts error", toasts.some(([m, tone]) => tone === "error" && m === "dialog indisponível"));

  // 6. Live-check detail renders a boolean value instead of an empty cell.
  G.confirm = async () => true;
  G.apiImpl = async (url) => {
    if (url.includes("/api/intel/runs")) return { items: [] };
    if (url.includes("/api/investigations/i1/pushes")) return { items: [] };
    if (url.includes("/api/evidence")) return { items: [] };
    if (url.includes("/api/intelligence/live-checks?")) return { items: [{ id: "c1", url: "https://example.org" }] };
    if (url.includes("/api/intelligence/live-checks/c1")) return { id: "c1", url: "https://example.org", final_url: "https://example.org", final_status: 200, stopped: false, created_at: "2026-01-01", hops: [], screenshot: null };
    return {};
  };
  root = new Node("div");
  await G.views.ops(root);
  await tick();
  const checkSelect = find(root, (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === "Verificação ao vivo");
  check("live-check select exists", Boolean(checkSelect));
  if (checkSelect) checkSelect.dispatch("change");
  await tick();
  const dds = findAll(root, (n) => n.tagName === "DD").map((n) => n.textContent);
  check("stopped=false renders as Não", dds.includes("Não"));

  console.log(failures ? `\n${failures} regression(s) failed` : "\nAll UI-A regressions passed");
  process.exitCode = failures ? 1 : 0;
})().catch((error) => {
  console.error("harness error:", error);
  process.exitCode = 1;
});
