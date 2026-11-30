"use strict";

/* DOM mínimo e determinístico para exercitar web/hexview.js sem navegador.
   Chamado por tests/test_ui_assets.py (regressões da auditoria de UI-B). */

const assert = require("assert");
const path = require("path");

const WEB = path.join(__dirname, "..", "web");

function matchesSimple(node, token) {
  token = token.trim();
  let match = /^([A-Za-z][\w-]*)$/.exec(token);
  if (match) return node.tagName === match[1].toUpperCase();
  match = /^\.([\w-]+)$/.exec(token);
  if (match) return node.classList.contains(match[1]);
  match = /^\[([\w-]+)\]$/.exec(token);
  if (match) return node.hasAttribute(match[1]);
  match = /^\[([\w-]+)=["']?([^\]"']+)["']?\]$/.exec(token);
  if (match) return node.getAttribute(match[1]) === match[2];
  return false;
}

function matches(node, selector) {
  return String(selector)
    .split(",")
    .some((raw) => {
      let rest = raw.trim();
      let ok = true;
      while (rest) {
        let match = /^([A-Za-z][\w-]*)/.exec(rest);
        if (match) {
          ok = matchesSimple(node, match[1]) && ok;
          rest = rest.slice(match[0].length);
          continue;
        }
        match = /^\.([\w-]+)/.exec(rest);
        if (match) {
          ok = matchesSimple(node, "." + match[1]) && ok;
          rest = rest.slice(match[0].length);
          continue;
        }
        match = /^\[[^\]]+\]/.exec(rest);
        if (match) {
          ok = matchesSimple(node, match[0]) && ok;
          rest = rest.slice(match[0].length);
          continue;
        }
        return false;
      }
      return ok;
    });
}

class El {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.nodeType = 1;
    this.childNodes = [];
    this.parentNode = null;
    this.attrs = {};
    this.listeners = {};
    this.style = {};
    this.dataset = {};
    this._text = "";
    this.className = "";
    this.value = "";
    this.checked = false;
    this.hidden = false;
    this.disabled = false;
    this.readOnly = false;
    this.title = "";
    this.clientHeight = 240;
    this.clientWidth = 800;
    this.scrollTop = 0;
    const self = this;
    this.classList = {
      add: (name) => {
        const set = self._classes();
        set.add(name);
        self.className = Array.from(set).join(" ");
      },
      remove: (name) => {
        const set = self._classes();
        set.delete(name);
        self.className = Array.from(set).join(" ");
      },
      contains: (name) => self._classes().has(name),
      toggle: (name, on) => {
        if (on === undefined) on = !self._classes().has(name);
        if (on) self.classList.add(name);
        else self.classList.remove(name);
        return Boolean(on);
      },
    };
  }
  _classes() {
    return new Set(String(this.className || "").split(/\s+/).filter(Boolean));
  }
  get children() {
    return this.childNodes.filter((node) => node.nodeType === 1);
  }
  get textContent() {
    return this._text + this.childNodes.map((node) => node.textContent || "").join("");
  }
  set textContent(value) {
    this._text = String(value);
    this.childNodes.forEach((node) => (node.parentNode = null));
    this.childNodes = [];
  }
  setAttribute(key, value) {
    this.attrs[key] = String(value);
  }
  getAttribute(key) {
    return key in this.attrs ? this.attrs[key] : null;
  }
  hasAttribute(key) {
    return key in this.attrs;
  }
  removeAttribute(key) {
    delete this.attrs[key];
  }
  append(...nodes) {
    for (const node of nodes) {
      if (node === null || node === undefined) continue;
      if (node.nodeType === 11) {
        const pending = node.childNodes.slice();
        node.childNodes = [];
        pending.forEach((child) => this.append(child));
      } else {
        node.parentNode = this;
        this.childNodes.push(node);
      }
    }
  }
  replaceChildren(...nodes) {
    this.childNodes.forEach((node) => (node.parentNode = null));
    this.childNodes = [];
    this.append(...nodes);
  }
  remove() {
    if (!this.parentNode) return;
    const index = this.parentNode.childNodes.indexOf(this);
    if (index >= 0) this.parentNode.childNodes.splice(index, 1);
    this.parentNode = null;
  }
  addEventListener(type, handler) {
    (this.listeners[type] = this.listeners[type] || []).push(handler);
  }
  removeEventListener(type, handler) {
    const handlers = this.listeners[type] || [];
    const index = handlers.indexOf(handler);
    if (index >= 0) handlers.splice(index, 1);
  }
  dispatch(type, props = {}) {
    const event = Object.assign(
      { type, target: this, button: 0, preventDefault() {}, stopPropagation() {} },
      props,
    );
    for (const handler of (this.listeners[type] || []).slice()) handler(event);
    return event;
  }
  closest(selector) {
    let node = this;
    while (node && node.nodeType === 1) {
      if (matches(node, selector)) return node;
      node = node.parentNode;
    }
    return null;
  }
  focus() {}
  select() {}
  click() {
    this.dispatch("click");
  }
}

class Fragment extends El {
  constructor() {
    super("#fragment");
    this.nodeType = 11;
  }
}

function makeEnvironment() {
  const pendingTimers = new Map();
  const pendingFrames = new Map();
  let nextId = 1;
  let timerId = 0;
  const documentEvents = {};

  const document = {
    head: new El("head"),
    body: new El("body"),
    currentScript: { src: "http://127.0.0.1:8731/hexview.js" },
    querySelector: () => null,
    createElement: (tag) => new El(tag),
    createDocumentFragment: () => new Fragment(),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text), parentNode: null }),
    addEventListener: (type, handler) => {
      (documentEvents[type] = documentEvents[type] || []).push(handler);
    },
    removeEventListener: (type, handler) => {
      const handlers = documentEvents[type] || [];
      const index = handlers.indexOf(handler);
      if (index >= 0) handlers.splice(index, 1);
    },
    execCommand: () => true,
  };
  const window = {
    setTimeout: (handler, delay) => {
      const id = ++timerId;
      pendingTimers.set(id, { handler, delay });
      return id;
    },
    clearTimeout: (id) => pendingTimers.delete(id),
    requestAnimationFrame: (handler) => {
      const id = nextId++;
      pendingFrames.set(id, handler);
      return id;
    },
    cancelAnimationFrame: (id) => pendingFrames.delete(id),
  };
  globalThis.Node = El;
  globalThis.window = window;
  globalThis.document = document;
  globalThis.FileReader = class {
    readAsArrayBuffer(file) {
      this.result = file.buffer;
      this.onload();
    }
  };
  return {
    window,
    document,
    documentEvents,
    flushTimers() {
      const callbacks = Array.from(pendingTimers.values());
      pendingTimers.clear();
      callbacks.forEach(({ handler }) => handler());
    },
    flushFrames() {
      const callbacks = Array.from(pendingFrames.values());
      pendingFrames.clear();
      callbacks.forEach((handler) => handler());
    },
  };
}

function all(node, predicate, out = []) {
  for (const child of node.childNodes) {
    if (child.nodeType !== 1) continue;
    if (predicate(child)) out.push(child);
    all(child, predicate, out);
  }
  return out;
}

function setup(byteArray) {
  const env = makeEnvironment();
  const modulePath = path.join(WEB, "hexview.js");
  delete require.cache[modulePath];
  const api = require(modulePath);
  const mount = new El("div");
  const destroy = env.window.GARBAGE.views.hexview(mount);
  const search = all(mount, (node) => node.getAttribute("type") === "search")[0];
  const fileInput = all(mount, (node) => node.getAttribute("type") === "file")[0];
  const mode = all(mount, (node) => node.getAttribute("aria-label") === "Modo da busca")[0];
  const ignoreCase = all(mount, (node) => node.getAttribute("type") === "checkbox")[0];
  const bpr = all(mount, (node) => node.getAttribute("aria-label") === "Bytes por linha")[0];
  const viewport = all(mount, (node) => node.classList.contains("hv-viewport"))[0];
  assert(search && fileInput && mode && ignoreCase && bpr && viewport, "controles não encontrados");
  fileInput.dispatch("change", {
    target: { files: [{ name: "amostra.bin", buffer: byteArray.buffer }] },
  });
  return { env, api, mount, destroy, search, mode, ignoreCase, bpr, viewport };
}

function selectedOffsets(mount) {
  const offsets = all(
    mount,
    (node) =>
      node.classList.contains("hv-byte") &&
      node.classList.contains("is-selected") &&
      node.hasAttribute("data-offset"),
  ).map((node) => Number(node.getAttribute("data-offset")));
  return Array.from(new Set(offsets)).sort((a, b) => a - b);
}

function matchOffsets(mount) {
  const offsets = all(
    mount,
    (node) =>
      node.classList.contains("hv-byte") &&
      (node.classList.contains("is-match") || node.classList.contains("is-current-match")) &&
      node.hasAttribute("data-offset"),
  ).map((node) => Number(node.getAttribute("data-offset")));
  return Array.from(new Set(offsets)).sort((a, b) => a - b);
}

function run() {
  /* Busca hexadecimal não deve sofrer dobra de caixa. */
  {
    const ctx = setup(Uint8Array.from([0x41, 0x61]));
    ctx.mode.value = "hex";
    ctx.ignoreCase.checked = true;
    ctx.ignoreCase.dispatch("change");
    ctx.search.value = "41";
    ctx.search.dispatch("input");
    ctx.env.flushTimers();
    ctx.env.flushFrames();
    assert.deepStrictEqual(
      matchOffsets(ctx.mount),
      [0],
      "busca hex com 'ignorar maiúsculas' não pode casar 0x61 com 0x41",
    );
    assert.strictEqual(ctx.api.parseQuery("41", "hex", true).ignoreCase, false);
    assert.strictEqual(ctx.api.parseQuery("abc", "ascii", true).ignoreCase, true);
    ctx.destroy();
  }

  /* Enter: primeira ocorrência quando a busca ainda não foi debounced. */
  {
    const ctx = setup(Uint8Array.from([0x41, 0x00, 0x41, 0x00, 0x41]));
    ctx.mode.value = "hex";
    ctx.search.value = "41";
    ctx.search.dispatch("input");
    ctx.search.dispatch("keydown", { key: "Enter", shiftKey: false });
    ctx.env.flushTimers();
    ctx.env.flushFrames();
    assert.deepStrictEqual(selectedOffsets(ctx.mount), [0], "Enter deve selecionar a 1ª ocorrência");
    ctx.search.dispatch("keydown", { key: "Enter", shiftKey: false });
    ctx.env.flushFrames();
    assert.deepStrictEqual(selectedOffsets(ctx.mount), [2], "Enter seguinte deve avançar");
    ctx.search.dispatch("keydown", { key: "Enter", shiftKey: true });
    ctx.env.flushFrames();
    assert.deepStrictEqual(selectedOffsets(ctx.mount), [0], "Shift+Enter deve voltar");
    assert.strictEqual(ctx.api.enterMatchIndex(0, 3, false), 1);
    assert.strictEqual(ctx.api.enterMatchIndex(0, 3, true), 0);
    ctx.destroy();
  }

  /* Listener global do atalho "/" não pode sobreviver ao destroy(). */
  {
    const ctx = setup(Uint8Array.from([0x41, 0x42]));
    assert.strictEqual(ctx.mount.listeners.keydown.length, 1);
    ctx.destroy();
    assert.strictEqual(
      ctx.mount.listeners.keydown.length,
      0,
      "destroy() deve remover o listener de keydown preso no mount",
    );
  }

  /* Trocar bytes por linha preserva a primeira linha visível. scrollTop é a
     linha do spacer: com 48px a primeira linha de dados é a de índice 2
     (offset 32), que com bpr 8 vira a linha 4 (scrollTop 96). */
  {
    const ctx = setup(new Uint8Array(64));
    ctx.viewport.scrollTop = 48;
    ctx.bpr.value = "8";
    ctx.bpr.dispatch("change", { target: { value: "8" } });
    ctx.env.flushFrames();
    assert.strictEqual(
      ctx.viewport.scrollTop,
      96,
      "a primeira linha visível (offset 32) deve permanecer abaixo do cabeçalho",
    );
    ctx.destroy();
  }

  /* findAll continua sobrepondo ocorrências e respeitando o limite. */
  {
    const api = require(path.join(WEB, "hexview.js"));
    assert.deepStrictEqual(
      Array.from(api.findAll(Uint8Array.from([0x41, 0x41, 0x41]), Uint8Array.from([0x41, 0x41]), false).offsets),
      [0, 1],
    );
    assert.strictEqual(api.MAX_MATCHES, 20000);
  }

  console.log("ui_b_js_checks: OK");
}

try {
  run();
} catch (error) {
  console.error("ui_b_js_checks: FAIL");
  console.error(error && error.stack ? error.stack : String(error));
  process.exit(1);
}
