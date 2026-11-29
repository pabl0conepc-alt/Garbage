"use strict";

/* Atalhos configuráveis e navegação por teclado (G-1123, G-1124).
   Arquivo autocontido: JavaScript clássico, nenhuma dependência, nenhuma rede,
   nenhum CDN e nenhum dado enviado para fora desta máquina. Registra
   G.keyboard (API) e G.views.keyboard (renderizador da ajuda). A inclusão do
   script e a ligação com a navegação são feitas em um passe de integração
   separado; este módulo não altera app.js, index.html nem style.css.

   Não-objetivos: substituir o gerenciador de foco do navegador, interceptar
   atalhos reservados do navegador ou do sistema, digitar por conta própria em
   campos, busca de pessoas, qualquer comunicação de rede. */

(function () {
  const G = (window.GARBAGE = window.GARBAGE || {});
  G.views = G.views || {};

  const VERSION = "1.0.0";
  const STORAGE_KEY = "garbage.keyboard.shortcuts.v1";
  const STYLE_ID = "gkeyboard-styles";
  const IS_MAC = /Mac|iPhone|iPad|iPod/i.test(
    (window.navigator && (window.navigator.platform || window.navigator.userAgent)) || "",
  );

  const MODIFIER_KEYS = ["ctrl", "alt", "shift", "meta"];
  const ALIASES = {
    control: "ctrl",
    command: "meta",
    cmd: "meta",
    "⌘": "meta",
    windows: "meta",
    option: "alt",
    "⌥": "alt",
    escape: "esc",
    esc: "esc",
    return: "enter",
    spacebar: "space",
    " ": "space",
    arrowup: "up",
    arrowdown: "down",
    arrowleft: "left",
    arrowright: "right",
    pageup: "pgup",
    pagedown: "pgdn",
    delete: "del",
    plus: "+",
  };

  /* Combinações que o navegador ou o sistema usam. Nunca são registradas,
     nunca são disparadas e nunca têm preventDefault chamado por este módulo.
     Um atalho configurado para uma delas é recusado com erro explícito. */
  const RESERVED = new Map();
  [
    "f1", "f3", "f4", "f5", "f6", "f11", "f12",
    "esc", "tab", "shift+tab", "enter", "space",
    "ctrl+tab", "ctrl+shift+tab", "meta+tab",
    "*",
    "alt+left", "alt+right", "alt+up", "alt+down",
    "ctrl+0", "meta+0", "ctrl++", "meta++", "ctrl+-", "meta+-",
  ].forEach((combo) => RESERVED.set(combo, "navegação ou comando do navegador"));
  RESERVED.set("*", "tecla fixa da navegação em árvores (G-1124)");
  ["c", "v", "x", "a", "z", "y", "s", "p", "o", "n", "t", "w", "q", "r",
    "f", "h", "l", "u", "i", "j", "k", "b", "d", "g"].forEach((key) => {
    RESERVED.set(`ctrl+${key}`, "atalho do navegador (Ctrl)");
    RESERVED.set(`meta+${key}`, "atalho do navegador (⌘)");
  });
  ["ctrl+shift+i", "meta+shift+i", "ctrl+shift+j", "meta+shift+j",
    "ctrl+shift+c", "meta+shift+c", "ctrl+shift+n", "meta+shift+n",
    "ctrl+shift+t", "meta+shift+t", "ctrl+shift+p", "meta+shift+p",
    "ctrl+shift+z", "meta+shift+z", "ctrl+alt+del", "ctrl+alt+delete",
  ].forEach((combo) => RESERVED.set(combo, "atalho do navegador ou do sistema"));

  const DEFAULT_ACTIONS = [
    {
      id: "help",
      label: "Abrir ajuda de atalhos",
      group: "Geral",
      combo: "?",
      configurable: true,
      description: "Mostra a ajuda, a configuração e os conflitos detectados.",
    },
    {
      id: "configure",
      label: "Configurar atalhos",
      group: "Geral",
      combo: "",
      configurable: true,
      description: "Abre a ajuda na seção de configuração (sem atalho padrão).",
    },
    {
      id: "context-primary",
      label: "Ação principal do contexto",
      group: "Integração",
      combo: "",
      configurable: true,
      description: "Publica gkeyboard:action para a tela ativa.",
    },
    {
      id: "context-secondary",
      label: "Ação secundária do contexto",
      group: "Integração",
      combo: "",
      configurable: true,
      description: "Publica gkeyboard:action para a tela ativa.",
    },
  ];

  const NAV_KEYS = [
    ["↑ / ↓", "Tabelas e árvores", "linha anterior / seguinte"],
    ["← / →", "Tabelas", "célula anterior / seguinte na linha"],
    ["→", "Árvores", " abre o nó ou vai ao primeiro filho"],
    ["←", "Árvores", " fecha o nó ou vai ao pai"],
    ["Home / End", "Tabelas e árvores", "primeiro / último item"],
    ["PgUp / PgDn", "Tabelas e árvores", "salta 5 itens"],
    ["Enter / Espaço", "Tabelas e árvores", " ativa o item (gkeyboard:activate)"],
    ["*", "Árvores", " abre todos os nós irmãos visíveis"],
  ];

  /* ---------------- helpers de DOM (sem dependências) ---------------- */

  function h(tag, attrs, ...children) {
    const node = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([key, value]) => {
      if (value === null || value === undefined || value === false) return;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = String(value);
      else if (key === "checked" || key === "disabled" || key === "hidden" || key === "readOnly") {
        node[key] = Boolean(value);
      } else if (key.slice(0, 2) === "on" && typeof value === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else node.setAttribute(key, String(value));
    });
    children.flat(Infinity).forEach((child) => {
      if (child === null || child === undefined || child === false) return;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    });
    return node;
  }

  function textOf(node) {
    if (node === null || node === undefined) return "";
    const raw = typeof node === "string" || typeof node === "number" ? String(node) : (node.textContent || "");
    return raw.replace(/\s+/g, " ").trim();
  }

  function emit(name, detail, target) {
    const event = new CustomEvent(name, { bubbles: true, cancelable: true, detail: detail || {} });
    (target || window).dispatchEvent(event);
    return event;
  }

  /* ---------------- normalização de combinações ---------------- */

  function normalizeKey(raw) {
    const key = String(raw === null || raw === undefined ? "" : raw).trim();
    const lower = key.toLowerCase();
    return Object.prototype.hasOwnProperty.call(ALIASES, lower) ? ALIASES[lower] : lower;
  }

  function comboId(mods, key) {
    return MODIFIER_KEYS.filter((mod) => mods.has(mod)).concat(key).join("+");
  }

  function parseCombo(value) {
    const raw = String(value === null || value === undefined ? "" : value).trim();
    if (!raw) return null;
    const mods = new Set();
    let key = "";
    raw.split("+").forEach((piece) => {
      const part = piece.trim();
      if (!part) return;
      const norm = normalizeKey(part);
      if (norm === "mod") mods.add(IS_MAC ? "meta" : "ctrl");
      else if (MODIFIER_KEYS.indexOf(norm) !== -1) mods.add(norm);
      else if (!key) key = norm;
      else key = `${key}+${norm}`;
    });
    if (!key || MODIFIER_KEYS.indexOf(key) !== -1) return null;
    return { id: comboId(mods, key), mods: mods, key: key };
  }

  function comboFromEvent(event) {
    const mods = new Set();
    if (event.ctrlKey) mods.add("ctrl");
    if (event.altKey) mods.add("alt");
    if (event.shiftKey) mods.add("shift");
    if (event.metaKey) mods.add("meta");
    let key = normalizeKey(event.key);
    /* A própria caractere já carrega o Shift (?, !, :, etc.). */
    if (mods.has("shift") && key.length === 1 && /[!@#$%^&*()_+{}|:"<>?~]/.test(key)) {
      mods.delete("shift");
    }
    return comboId(mods, key);
  }

  function isModifierOnly(event) {
    return MODIFIER_KEYS.indexOf(normalizeKey(event.key)) !== -1;
  }

  function formatCombo(id) {
    if (!id) return "—";
    return id.split("+").map((token) => {
      if (token === "ctrl") return IS_MAC ? "⌃" : "Ctrl";
      if (token === "meta") return "⌘";
      if (token === "alt") return IS_MAC ? "⌥" : "Alt";
      if (token === "shift") return IS_MAC ? "⇧" : "Shift";
      if (token === "up") return "↑";
      if (token === "down") return "↓";
      if (token === "left") return "←";
      if (token === "right") return "→";
      if (token === "pgup") return "PgUp";
      if (token === "pgdn") return "PgDn";
      if (token === "space") return "Espaço";
      if (token === "+") return "+";
      return token.length === 1 ? token.toUpperCase() : token;
    }).join(" + ");
  }

  function isReserved(id) {
    return RESERVED.has(id);
  }

  function isTypingTarget(target) {
    if (!target || !target.closest) return false;
    if (target.isContentEditable) return true;
    return Boolean(target.closest("input, textarea, select, [contenteditable='true']"));
  }

  function inModal() {
    return Boolean(document.querySelector("dialog[open], [aria-modal='true']"));
  }

  /* ---------------- estado e detecção de conflito (G-1123) ---------------- */

  const state = {
    actions: DEFAULT_ACTIONS.map((action) => ({ ...action })),
    external: new Map(),
    conflicts: [],
    bindings: new Map(),
    loadWarnings: [],
    listeners: new Set(),
    installed: false,
    capturing: null,
    dialog: null,
    lastRoot: null,
    lastOptions: null,
    tabindex: typeof WeakMap === "function" ? new WeakMap() : null,
  };

  function rebuild() {
    const byCombo = new Map();
    const found = [];
    state.actions.forEach((action) => {
      const combo = parseCombo(action.combo);
      if (!combo) return;
      if (!byCombo.has(combo.id)) byCombo.set(combo.id, []);
      byCombo.get(combo.id).push(action.id);
      if (isReserved(combo.id)) {
        found.push({ type: "reserved", combo: combo.id, ids: [action.id], detail: RESERVED.get(combo.id) });
      }
    });
    byCombo.forEach((ids, combo) => {
      if (ids.length > 1) found.push({ type: "duplicate", combo: combo, ids: ids.slice(), detail: "mais de um atalho usa a mesma combinação" });
      if (state.external.has(combo)) {
        found.push({ type: "external", combo: combo, ids: ids.slice(), detail: state.external.get(combo).label || "atalho da aplicação" });
      }
    });
    const badIds = new Set();
    found.forEach((item) => item.ids.forEach((id) => badIds.add(id)));
    const bindings = new Map();
    state.actions.forEach((action) => {
      const combo = parseCombo(action.combo);
      if (!combo || badIds.has(action.id) || bindings.has(combo.id)) return;
      bindings.set(combo.id, action);
    });
    state.conflicts = found;
    state.bindings = bindings;
    return found;
  }

  function persist() {
    try {
      const saved = {};
      state.actions.forEach((action) => {
        const combo = parseCombo(action.combo);
        if (combo) saved[action.id] = combo.id;
      });
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
      return true;
    } catch (_error) {
      /* file:// ou armazenamento bloqueado: a sessão continua funcionando. */
      return false;
    }
  }

  function load() {
    let saved = null;
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) saved = JSON.parse(raw);
    } catch (_error) {
      saved = null;
    }
    state.loadWarnings = [];
    if (!saved || typeof saved !== "object") {
      rebuild();
      return state.actions;
    }
    const proposed = state.actions.map((action) => ({ ...action }));
    Object.keys(saved).forEach((id) => {
      const target = proposed.filter((action) => action.id === id)[0];
      if (!target || !target.configurable) return;
      const combo = parseCombo(saved[id]);
      if (!combo) {
        state.loadWarnings.push(`Atalho salvo inválido para "${target.label}" foi ignorado.`);
        return;
      }
      if (isReserved(combo.id)) {
        state.loadWarnings.push(`Atalho salvo "${formatCombo(combo.id)}" é reservado e foi ignorado.`);
        return;
      }
      if (state.external.has(combo.id)) {
        state.loadWarnings.push(`Atalho salvo "${formatCombo(combo.id)}" conflita com a aplicação e foi ignorado.`);
        return;
      }
      const taken = proposed.filter((action) => action.id !== id && parseCombo(action.combo) && parseCombo(action.combo).id === combo.id)[0];
      if (taken) {
        state.loadWarnings.push(`Atalho salvo "${formatCombo(combo.id)}" conflita com "${taken.label}" e foi ignorado.`);
        return;
      }
      target.combo = combo.id;
    });
    state.actions = proposed;
    rebuild();
    return state.actions;
  }

  function getAction(id) {
    return state.actions.filter((action) => action.id === id)[0] || null;
  }

  function validate(id, value) {
    const action = getAction(id);
    if (!action) return { ok: false, type: "missing", error: "Atalho desconhecido." };
    if (!action.configurable) return { ok: false, type: "fixed", error: "Este atalho não é configurável." };
    if (!value) return { ok: true, combo: "" };
    const combo = parseCombo(value);
    if (!combo) return { ok: false, type: "invalid", error: "Combinação inválida. Use, por exemplo, Alt+K." };
    if (isReserved(combo.id)) {
      return { ok: false, type: "reserved", combo: combo.id, error: `"${formatCombo(combo.id)}" é reservado pelo navegador e não pode ser capturado.` };
    }
    if (state.external.has(combo.id)) {
      return { ok: false, type: "external", combo: combo.id, error: `"${formatCombo(combo.id)}" já é usado pela aplicação (${state.external.get(combo.id).label || "atalho registrado"}).` };
    }
    const taken = state.actions.filter((other) => {
      if (other.id === id) return false;
      const current = parseCombo(other.combo);
      return current && current.id === combo.id;
    })[0];
    if (taken) {
      return { ok: false, type: "duplicate", combo: combo.id, error: `"${formatCombo(combo.id)}" já está atribuído a "${taken.label}".` };
    }
    return { ok: true, combo: combo.id };
  }

  function notifyChange(action) {
    emit("gkeyboard:change", { action: action.id, combo: action.combo }, window);
    state.listeners.forEach((handler) => {
      try { handler({ action: action.id, combo: action.combo }); } catch (_error) { /* isolado */ }
    });
  }

  function notifyConflict(result) {
    emit("gkeyboard:conflict", { action: result.action, combo: result.combo, type: result.type, error: result.error }, window);
  }

  function setShortcut(id, value) {
    const result = validate(id, value);
    result.action = id;
    if (!result.ok) {
      notifyConflict(result);
      return result;
    }
    const action = getAction(id);
    action.combo = result.combo;
    rebuild();
    persist();
    notifyChange(action);
    return { ok: true, action: id, combo: result.combo };
  }

  function clearShortcut(id) {
    return setShortcut(id, "");
  }

  function reset() {
    state.actions = DEFAULT_ACTIONS.map((action) => ({ ...action }));
    state.loadWarnings = [];
    rebuild();
    persist();
    emit("gkeyboard:reset", {}, window);
    return state.actions;
  }

  function declareExternal(list) {
    const items = Array.isArray(list) ? list : [list];
    items.forEach((item) => {
      if (!item) return;
      const combo = parseCombo(item.combo);
      if (combo) state.external.set(combo.id, { id: item.id || "", label: item.label || "atalho da aplicação" });
    });
    rebuild();
    return state.conflicts;
  }

  function clearExternal() {
    state.external.clear();
    rebuild();
    return state.conflicts;
  }

  function actions() {
    return state.actions.map((action) => ({ ...action }));
  }

  function conflicts() {
    rebuild();
    return state.conflicts.map((item) => ({ ...item, ids: item.ids.slice() }));
  }

  /* ---------------- despacho de atalhos configuráveis ---------------- */

  function invoke(action, event) {
    const detail = { id: action.id, label: action.label, combo: action.combo, event: event || null };
    emit("gkeyboard:action", detail, window);
    state.listeners.forEach((handler) => {
      try { handler(detail); } catch (_error) { /* um assinante não bloqueia os outros */ }
    });
    if (action.id === "help") openHelp();
    if (action.id === "configure") openHelp("config");
  }

  function onShortcut(event) {
    if (event.defaultPrevented || event.isComposing) return;
    if (event.repeat) return;
    if (isModifierOnly(event)) return;
    if (isTypingTarget(event.target) || inModal()) return;
    const combo = comboFromEvent(event);
    if (!combo || isReserved(combo)) return; /* nunca captura o navegador */
    const action = state.bindings.get(combo);
    if (!action) return;
    event.preventDefault();
    invoke(action, event);
  }

  /* ---------------- navegação em tabelas e árvores (G-1124) ---------------- */

  function navRootFor(target) {
    if (!target || !target.closest) return null;
    return target.closest('[data-kbd-nav], [role="grid"], [role="treegrid"], [role="tree"]');
  }

  function navMode(root) {
    const value = (root.getAttribute("data-kbd-nav") || root.getAttribute("role") || "").toLowerCase();
    return value === "tree" || value === "treegrid" ? "tree" : "table";
  }

  function hiddenInTree(node) {
    let current = node;
    while (current && current !== document.body) {
      if (current.hidden || current.getAttribute("aria-hidden") === "true") return true;
      if (current.getAttribute("role") === "treeitem" && current.getAttribute("aria-expanded") === "false" && current !== node) return true;
      const style = window.getComputedStyle ? window.getComputedStyle(current) : null;
      if (style && (style.display === "none" || style.visibility === "hidden")) return true;
      current = current.parentElement;
    }
    return false;
  }

  function visible(node) {
    if (node.hidden || node.getAttribute("aria-hidden") === "true") return false;
    const style = window.getComputedStyle ? window.getComputedStyle(node) : null;
    return !(style && (style.display === "none" || style.visibility === "hidden"));
  }

  function itemsOf(root, mode) {
    const selector = mode === "tree"
      ? '[role="treeitem"], [data-kbd-item]'
      : 'tbody tr, [role="row"], tr';
    return Array.prototype.filter.call(root.querySelectorAll(selector), (node) => {
      return mode === "tree" ? !hiddenInTree(node) : visible(node);
    });
  }

  function cellsOf(row) {
    return Array.prototype.filter.call(
      row.querySelectorAll('[role="gridcell"], [role="cell"], td, th'),
      visible,
    );
  }

  function levelOf(item) {
    const raw = Number(item.getAttribute("aria-level"));
    return Number.isFinite(raw) && raw > 0 ? raw : 1;
  }

  function treeParent(root, item) {
    const group = item.parentElement && item.parentElement.closest ? item.parentElement.closest('[role="group"]') : null;
    if (group && group.parentElement && group.parentElement.closest) {
      const owner = group.parentElement.closest('[role="treeitem"]');
      if (owner && root.contains(owner)) return owner;
    }
    const level = levelOf(item);
    let previous = item.previousElementSibling;
    while (previous) {
      if (previous.getAttribute("role") === "treeitem" && levelOf(previous) < level) return previous;
      previous = previous.previousElementSibling;
    }
    return null;
  }

  function treeChildren(root, item) {
    const group = Array.prototype.filter.call(item.children || [], (child) => {
      return child.getAttribute && child.getAttribute("role") === "group";
    })[0];
    if (group) {
      return Array.prototype.filter.call(
        group.querySelectorAll('[role="treeitem"]'),
        (child) => !hiddenInTree(child) && treeParent(root, child) === item,
      );
    }
    const level = levelOf(item);
    const out = [];
    let sibling = item.nextElementSibling;
    while (sibling) {
      const siblingLevel = levelOf(sibling);
      if (siblingLevel <= level) break;
      if (sibling.getAttribute("role") === "treeitem" && !hiddenInTree(sibling)) out.push(sibling);
      sibling = sibling.nextElementSibling;
    }
    return out;
  }

  function rememberTabindex(node) {
    if (!state.tabindex || state.tabindex.has(node)) return;
    state.tabindex.set(node, node.getAttribute("tabindex"));
  }

  function restoreTabindex(node) {
    if (state.tabindex && state.tabindex.has(node)) {
      const original = state.tabindex.get(node);
      if (original === null) node.removeAttribute("tabindex");
      else node.setAttribute("tabindex", original);
      state.tabindex.delete(node);
    }
  }

  function focusNode(node) {
    if (!node) return;
    rememberTabindex(node);
    if (node.getAttribute("tabindex") === null) node.setAttribute("tabindex", "-1");
    try { node.focus({ preventScroll: false }); } catch (_error) { node.focus(); }
  }

  function setActive(root, items, node) {
    items.forEach((item) => {
      if (item === node) return;
      rememberTabindex(item);
      if (item.getAttribute("tabindex") !== "-1") item.setAttribute("tabindex", "-1");
    });
    rememberTabindex(node);
    node.setAttribute("tabindex", "0");
    focusNode(node);
  }

  function setExpanded(item, expanded) {
    if (!item || item.getAttribute("aria-expanded") === String(expanded)) return false;
    item.setAttribute("aria-expanded", String(expanded));
    emit("gkeyboard:expand", { item: item, expanded: Boolean(expanded), id: item.id || null }, item);
    return true;
  }

  function activateItem(item, combo) {
    if (!item) return false;
    const event = emit("gkeyboard:activate", { item: item, id: item.id || null, combo: combo || "" }, item);
    if (!event.defaultPrevented) {
      const control = item.matches("button, a, [role='button']")
        ? item
        : item.querySelector("button, a, [role='button']");
      if (control && !control.disabled) control.click();
    }
    return true;
  }

  function step(items, current, delta, pageSize) {
    if (!items.length) return null;
    const index = Math.max(0, items.indexOf(current));
    const next = Math.min(items.length - 1, Math.max(0, index + delta * (pageSize || 1)));
    return items[next];
  }

  function onNavKeydown(event) {
    if (event.defaultPrevented || event.isComposing) return;
    /* Qualquer combinação com Ctrl, Alt ou ⌘ pertence ao navegador ou ao
       sistema; a navegação local usa apenas setas, Home/End, PgUp/PgDn,
       Enter/Espaço e * (com Shift). */
    if (event.ctrlKey || event.altKey || event.metaKey) return;
    if (isTypingTarget(event.target)) return;
    const root = navRootFor(event.target);
    if (!root) return;
    const mode = navMode(root);
    const items = itemsOf(root, mode);
    if (!items.length) return;
    const key = normalizeKey(event.key);
    const row = mode === "tree" ? event.target.closest('[role="treeitem"], [data-kbd-item]') : event.target.closest("tr, [role='row']");
    const current = row && items.indexOf(row) !== -1 ? row : items[0];
    if (!current) return;

    if (mode === "table") {
      const cells = cellsOf(current);
      const cell = event.target.closest('td, th, [role="gridcell"], [role="cell"]');
      const cellIndex = cell ? Math.max(0, cells.indexOf(cell)) : 0;
      if (key === "up" || key === "down") {
        const target = step(items, current, key === "up" ? -1 : 1, 1);
        if (!target) return;
        event.preventDefault();
        const targetCells = cellsOf(target);
        setActive(root, items, target);
        if (targetCells.length) setActive(root, targetCells, targetCells[Math.min(cellIndex, targetCells.length - 1)]);
        return;
      }
      if (key === "left" || key === "right") {
        if (!cells.length) return;
        event.preventDefault();
        setActive(root, cells, cells[Math.min(cells.length - 1, Math.max(0, cellIndex + (key === "left" ? -1 : 1)))]);
        return;
      }
      if (key === "home" || key === "end") {
        event.preventDefault();
        setActive(root, cells.length ? cells : [current], key === "home" ? (cells[0] || current) : (cells[cells.length - 1] || current));
        return;
      }
      if (key === "pgup" || key === "pgdn") {
        event.preventDefault();
        const target = step(items, current, key === "pgup" ? -1 : 1, 5);
        setActive(root, items, target);
        const targetCells = cellsOf(target);
        if (targetCells.length) setActive(root, targetCells, targetCells[Math.min(cellIndex, targetCells.length - 1)]);
        return;
      }
      if (key === "enter" || key === "space") {
        event.preventDefault();
        activateItem(current, key);
      }
      return;
    }

    /* árvore */
    if (key === "up" || key === "down" || key === "pgup" || key === "pgdn") {
      event.preventDefault();
      setActive(root, items, step(items, current, key === "up" || key === "pgup" ? -1 : 1, key === "pgup" || key === "pgdn" ? 5 : 1));
      return;
    }
    if (key === "home" || key === "end") {
      event.preventDefault();
      setActive(root, items, key === "home" ? items[0] : items[items.length - 1]);
      return;
    }
    if (key === "right") {
      event.preventDefault();
      const children = treeChildren(root, current);
      if (current.getAttribute("aria-expanded") === "false" || (children.length && current.getAttribute("aria-expanded") !== "true")) {
        setExpanded(current, true);
      } else if (children.length) {
        setActive(root, items, children[0]);
      }
      return;
    }
    if (key === "left") {
      event.preventDefault();
      if (current.getAttribute("aria-expanded") === "true") setExpanded(current, false);
      else {
        const parent = treeParent(root, current);
        if (parent && items.indexOf(parent) !== -1) setActive(root, items, parent);
      }
      return;
    }
    if (key === "*") {
      event.preventDefault();
      treeChildren(root, treeParent(root, current) || current).concat([current]).forEach((node) => {
        if (treeChildren(root, node).length) setExpanded(node, true);
      });
      return;
    }
    if (key === "enter" || key === "space") {
      event.preventDefault();
      activateItem(current, key);
    }
  }

  function onFocusOut(event) {
    const root = navRootFor(event.target);
    const next = event.relatedTarget;
    if (!root || (next && root.contains(next))) return;
    Array.prototype.forEach.call(root.querySelectorAll("[tabindex]"), restoreTabindex);
    restoreTabindex(event.target);
  }

  /* ---------------- ajuda e configuração ---------------- */

  function ensureStyles() {
    if (document.getElementById(STYLE_ID)) return;
    const style = document.createElement("style");
    style.id = STYLE_ID;
    style.textContent = `
.kb-panel{--kb-bg:var(--surface,#141416);--kb-raised:var(--surface-secondary,#1c1c20);--kb-line:var(--border,#36363c);--kb-text:var(--text-primary,#f5f5f6);--kb-soft:var(--text-secondary,#b9b9bf);--kb-focus:#ffffff;box-sizing:border-box;max-width:960px;padding:clamp(14px,2vw,26px);border:1px solid var(--kb-line);border-radius:var(--radius-panel,14px);background:var(--kb-bg);color:var(--kb-text);font-family:var(--font-sans,sans-serif);font-size:var(--text-base,14px);line-height:1.5}
.kb-panel h1,.kb-panel h2{font-family:var(--font-serif,Georgia,serif);font-weight:600;margin:0 0 8px}
.kb-panel h2{margin-top:22px;font-size:1.15rem}
.kb-panel p{margin:0 0 12px;color:var(--kb-soft)}
.kb-note{font-size:.88em;color:var(--kb-soft)}
.kb-eyebrow{font-size:.72rem;letter-spacing:.14em;text-transform:uppercase;color:var(--kb-soft)}
.kb-table{width:100%;border-collapse:collapse;margin:8px 0 4px}
.kb-table th,.kb-table td{padding:8px 10px;border-bottom:1px solid var(--kb-line);text-align:left;vertical-align:top}
.kb-table th{color:var(--kb-soft);font-size:.8rem;text-transform:uppercase;letter-spacing:.06em}
.kb-table kbd,.kb-kbd{display:inline-block;padding:2px 7px;border:1px solid var(--kb-line);border-radius:6px;background:var(--kb-raised);font-family:var(--font-mono,monospace);font-size:.88em;white-space:nowrap}
.kb-actions{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.kb-panel button{font:inherit;padding:6px 12px;border:1px solid var(--kb-line);border-radius:8px;background:var(--kb-raised);color:var(--kb-text);cursor:pointer}
.kb-panel button:hover{border-color:var(--kb-text)}
.kb-panel button:focus-visible,.kb-dialog:focus-visible{outline:2px solid var(--kb-focus);outline-offset:2px}
.kb-status{min-height:1.4em;margin:8px 0;color:var(--kb-soft)}
.kb-status[data-kind="error"]{color:#ff9b9b}
.kb-status[data-kind="ok"]{color:#8fd6a2}
.kb-warn{padding:8px 10px;border-left:3px solid #d8a657;background:var(--kb-raised);margin:6px 0}
.kb-dialog{border:1px solid var(--kb-line);border-radius:14px;background:var(--kb-bg);color:var(--kb-text);max-width:min(96vw,980px);max-height:90vh;padding:0}
.kb-dialog::backdrop{background:rgba(0,0,0,.6)}
.kb-dialog-body{overflow:auto;max-height:88vh;padding:4px}
`;
    (document.head || document.documentElement).appendChild(style);
  }

  function stopCapture() {
    if (!state.capturing) return;
    const capture = state.capturing;
    state.capturing = null;
    if (capture.listener) window.removeEventListener("keydown", capture.listener, true);
    if (capture.button && capture.button.isConnected) capture.button.textContent = "Alterar";
  }

  function rerenderWithStatus(root, options, text, kind) {
    if (root && root.isConnected) render(root, options);
    const target = root && root.querySelector ? root.querySelector(".kb-status") : null;
    if (!target) return;
    target.textContent = text;
    if (kind) target.setAttribute("data-kind", kind);
    else target.removeAttribute("data-kind");
  }

  function beginCapture(id, button, status, root, options) {
    stopCapture();
    button.textContent = "Pressione…";
    status.textContent = `Capturando atalho para "${getAction(id).label}". Pressione a combinação ou Esc para cancelar.`;
    status.removeAttribute("data-kind");
    const listener = function (event) {
      const combo = comboFromEvent(event);
      const isEsc = normalizeKey(event.key) === "esc";
      const reserved = isReserved(combo);
      event.stopImmediatePropagation();
      if (!isEsc && reserved) {
        /* Sem preventDefault: o atalho do navegador continua disponível. */
        stopCapture();
        rerenderWithStatus(root, options,
          `"${formatCombo(combo)}" é reservado pelo navegador; nada foi alterado.`, "error");
        return;
      }
      event.preventDefault();
      stopCapture();
      if (isEsc) {
        rerenderWithStatus(root, options, "Alteração cancelada.");
        return;
      }
      const result = setShortcut(id, combo);
      if (result.ok) {
        rerenderWithStatus(root, options,
          result.combo ? `Atalho alterado para ${formatCombo(result.combo)}.` : "Atalho removido.", "ok");
      } else {
        rerenderWithStatus(root, options, result.error, "error");
      }
    };
    state.capturing = { id: id, button: button, listener: listener };
    window.addEventListener("keydown", listener, true);
  }

  function shortcutRow(action, status, root, options) {
    const change = h("button", {
      type: "button",
      "data-kb-capture": action.id,
      onClick: () => {
        if (!action.configurable) return;
        beginCapture(action.id, change, status, root, options);
      },
    }, "Alterar");
    const clear = h("button", {
      type: "button",
      onClick: () => {
        const result = clearShortcut(action.id);
        rerenderWithStatus(root, options,
          result.ok ? `Atalho de "${action.label}" removido.` : result.error,
          result.ok ? "ok" : "error");
      },
    }, "Limpar");
    return h("tr", {},
      h("td", {}, h("div", {}, action.label), h("p", { class: "kb-note" }, action.description)),
      h("td", {}, h("kbd", { class: "kb-kbd" }, formatCombo(parseCombo(action.combo) ? parseCombo(action.combo).id : ""))),
      h("td", {}, action.configurable ? h("div", { class: "kb-actions" }, change, clear) : h("span", { class: "kb-note" }, "fixo")),
    );
  }

  function render(root, options) {
    if (!root) return null;
    stopCapture();
    ensureStyles();
    const opts = options || {};
    state.lastRoot = root;
    state.lastOptions = opts;
    const status = h("p", { class: "kb-status", role: "status", "aria-live": "polite" }, "");
    const body = h("div", { class: "kb-panel", "data-a11y-ignore": "true" },
      h("p", { class: "kb-eyebrow" }, "TECLADO · G-1123 / G-1124"),
      h("h1", {}, "Ajuda e atalhos de teclado"),
      h("p", {},
        "Atalhos configuráveis ficam gravados apenas neste navegador. Nenhuma combinação reservada pelo navegador é capturada; " +
        "se houver conflito, a combinação é recusada e o atalho anterior permanece ativo."),
      h("h2", {}, "Atalhos configuráveis"),
      h("table", { class: "kb-table" },
        h("thead", {}, h("tr", {}, h("th", {}, "Ação"), h("th", {}, "Combinação"), h("th", {}, "Controle"))),
        h("tbody", {}, state.actions.map((action) => shortcutRow(action, status, root, opts))),
      ),
      status,
      h("div", { class: "kb-actions" },
        h("button", {
          type: "button",
          onClick: () => {
            reset();
            rerenderWithStatus(root, opts, "Atalhos restaurados ao padrão.", "ok");
          },
        }, "Restaurar padrões"),
        opts.dialog
          ? h("button", { type: "button", onClick: closeHelp }, "Fechar")
          : null,
      ),
      h("h2", {}, "Navegação em tabelas e árvores"),
      h("p", { class: "kb-note" },
        "Estas teclas valem quando o foco está dentro de um container marcado com data-kbd-nav " +
        "(ou com role=grid, role=treegrid, role=tree). Tab e Shift+Tab continuam com o navegador."),
      h("table", { class: "kb-table" },
        h("thead", {}, h("tr", {}, h("th", {}, "Tecla"), h("th", {}, "Onde"), h("th", {}, "Efeito"))),
        h("tbody", {}, NAV_KEYS.map((row) => h("tr", {}, row.map((cell) => h("td", {}, cell))))),
      ),
      conflictSection(),
      h("p", { class: "kb-note" },
        "Não-objetivos: não substitui o gerenciador de foco nativo, não intercepta atalhos do navegador ou do sistema, " +
        "não atua em campos de texto e não faz buscas de pessoas ou qualquer chamada de rede."),
    );
    root.replaceChildren(body);
    if (opts.focusSection === "config") {
      const first = body.querySelector('[data-kb-capture="help"]');
      if (first) first.focus();
    }
    return body;
  }

  function conflictSection() {
    const list = conflicts();
    const warnings = state.loadWarnings.slice();
    return h("section", {},
      h("h2", {}, "Conflitos detectados"),
      list.length === 0 && warnings.length === 0
        ? h("p", { class: "kb-note" }, "Nenhum conflito. Combinações reservadas, duplicadas ou já usadas pela aplicação são recusadas antes de serem aplicadas.")
        : h("div", {},
          list.map((item) => h("p", { class: "kb-warn" },
            `${formatCombo(item.combo)} — ${item.type}: ${item.detail || ""} (${item.ids.join(", ")}).`)),
          warnings.map((message) => h("p", { class: "kb-warn" }, message)),
        ),
    );
  }

  function closeHelp() {
    const dialog = state.dialog;
    if (!dialog) return;
    state.dialog = null;
    if (dialog.open && typeof dialog.close === "function") dialog.close();
    if (dialog.isConnected && typeof dialog.remove === "function") dialog.remove();
  }

  function openHelp(section) {
    ensureStyles();
    if (state.dialog && state.dialog.isConnected) {
      const existing = state.dialog.querySelector(".kb-panel");
      if (existing && section === "config") {
        const first = existing.querySelector('[data-kb-capture="help"]');
        if (first) first.focus();
      }
      return state.dialog;
    }
    const dialog = h("dialog", { class: "kb-dialog", "data-kb-dialog": "true", "aria-label": "Ajuda de atalhos de teclado" });
    const body = h("div", { class: "kb-dialog-body" });
    dialog.appendChild(body);
    document.body.appendChild(dialog);
    state.dialog = dialog;
    render(body, { dialog: true, focusSection: section });
    dialog.addEventListener("close", () => {
      if (state.dialog === dialog) state.dialog = null;
      dialog.remove();
    });
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) closeHelp();
    });
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    return dialog;
  }

  function helpOpen() {
    return Boolean(state.dialog && state.dialog.isConnected);
  }

  /* ---------------- instalação dos listeners ---------------- */

  function install() {
    if (state.installed) return true;
    document.addEventListener("keydown", onShortcut, false);
    document.addEventListener("keydown", onNavKeydown, false);
    document.addEventListener("focusout", onFocusOut, false);
    state.installed = true;
    return true;
  }

  function uninstall() {
    if (!state.installed) return false;
    document.removeEventListener("keydown", onShortcut, false);
    document.removeEventListener("keydown", onNavKeydown, false);
    document.removeEventListener("focusout", onFocusOut, false);
    state.installed = false;
    return true;
  }

  function onAction(handler) {
    if (typeof handler !== "function") return () => {};
    state.listeners.add(handler);
    return () => state.listeners.delete(handler);
  }

  function observe(root) {
    const scope = root || document;
    let marked = 0;
    Array.prototype.forEach.call(scope.querySelectorAll("table"), (table) => {
      if (table.hasAttribute("data-kbd-nav")) return;
      table.setAttribute("data-kbd-nav", "table");
      marked += 1;
    });
    Array.prototype.forEach.call(scope.querySelectorAll('[role="tree"], [role="treegrid"]'), (tree) => {
      if (tree.hasAttribute("data-kbd-nav")) return;
      tree.setAttribute("data-kbd-nav", "tree");
      marked += 1;
    });
    return marked;
  }

  G.keyboard = {
    VERSION,
    STORAGE_KEY,
    RESERVED_COMBOS: Array.from(RESERVED.keys()),
    NAV_KEYS: NAV_KEYS.map((row) => row.slice()),
    defaults: () => DEFAULT_ACTIONS.map((action) => ({ ...action })),
    actions,
    get: getAction,
    setShortcut,
    clearShortcut,
    reset,
    validate,
    declareExternal,
    clearExternal,
    conflicts,
    external: () => Array.from(state.external.entries()).map(([combo, info]) => ({ combo, ...info })),
    isReserved,
    parseCombo,
    comboFromEvent,
    formatCombo,
    install,
    uninstall,
    installed: () => state.installed,
    onAction,
    observe,
    setExpanded,
    activateItem,
    openHelp,
    closeHelp,
    helpOpen,
    render,
  };
  G.views.keyboard = (root) => render(root);

  load();
  install();
})();
