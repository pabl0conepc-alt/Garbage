"use strict";

/* Acessibilidade local (G-1125, G-1126, G-1149).
   Arquivo autocontido: nenhuma dependência de outro módulo, nenhuma rede,
   nenhum CDN e nenhum dado enviado para fora desta máquina. Registra
   G.a11y e G.views.a11y; a integração na navegação é feita à parte. */

(function () {
  const G = (window.GARBAGE = window.GARBAGE || {});
  G.views = G.views || {};

  const CONTRAST_CLASS = "a11y-high-contrast";
  const CONTRAST_ATTR = "data-a11y-contrast";
  const STORAGE_KEY = "garbage.a11y.high-contrast";
  const MIN_TARGET = 24; /* WCAG 2.2 AA: alvo mínimo de 24 x 24 px */

  const ISSUE_TYPES = {
    "img-alt": {
      label: "Imagem sem texto alternativo",
      severity: "alta",
      hint: "Adicione alt descritivo à imagem, ou alt=\"\" quando ela for decorativa.",
      message: () => "Imagem sem atributo alt; leitores de tela não conseguem anunciar o conteúdo.",
    },
    "button-name": {
      label: "Botão sem nome acessível",
      severity: "alta",
      hint: "Inclua texto visível, aria-label ou aria-labelledby no botão.",
      message: () => "Botão sem nome acessível; o operador ouve apenas 'botão'.",
    },
    "field-label": {
      label: "Campo sem rótulo",
      severity: "alta",
      hint: "Associe um <label for=\"id\">, envolva o campo em <label> ou use aria-label.",
      message: () => "Campo de formulário sem rótulo associado; placeholder não substitui rótulo.",
    },
    contrast: {
      label: "Contraste insuficiente",
      severity: "alta",
      hint: "Escolha cores com ratio suficiente ou ative o alto contraste monocromático.",
      message: (d) => `Texto com contraste ${d.ratio}:1; o mínimo local é ${d.required}:1 (fonte de ${d.size} px).`,
    },
    "heading-order": {
      label: "Título fora de ordem",
      severity: "média",
      hint: "Use h1 para o título da tela e avance um nível por vez (h1 → h2 → h3).",
      message: (d) => d.expected
        ? `Primeiro título da tela é h${d.found}; o esperado é h${d.expected}.`
        : `Título h${d.found} aparece logo após h${d.previous}; esperava-se no máximo h${d.previous + 1}.`,
    },
    "target-size": {
      label: "Alvo de toque pequeno",
      severity: "média",
      hint: "Amplie a área clicável para pelo menos 24 x 24 px sem sobrepor controles.",
      message: (d) => `Alvo de ${d.width} x ${d.height} px; o mínimo é ${d.min} x ${d.min} px.`,
    },
  };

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

  function clip(value, limit = 180) {
    const text = textOf(value);
    return text.length > limit ? `${text.slice(0, limit - 1).trimEnd()}…` : text;
  }

  function isVisible(el, cs) {
    if (!el || el.nodeType !== 1) return false;
    if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse") return false;
    const rect = el.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return false;
    if (el.closest("[hidden], [aria-hidden='true'], script, style, noscript, template, svg")) return false;
    if (el.closest("[data-a11y-ignore]")) return false;
    return true;
  }

  function selectorOf(el) {
    const parts = [];
    let node = el;
    while (node && node.nodeType === 1 && parts.length < 4) {
      let part = node.tagName.toLowerCase();
      if (node.id) {
        parts.unshift(`${part}#${node.id}`);
        break;
      }
      const classes = String(node.className || "")
        .split(/\s+/)
        .filter((name) => name && name.indexOf("a11y-") !== 0)
        .slice(0, 2)
        .map((name) => `.${name}`);
      const parent = node.parentElement;
      if (parent) {
        const twins = Array.from(parent.children).filter((child) => child.tagName === node.tagName);
        if (twins.length > 1) part += `:nth-of-type(${twins.indexOf(node) + 1})`;
      }
      parts.unshift(part + classes.join(""));
      node = parent;
    }
    return parts.join(" > ");
  }

  function viewLabel(key) {
    const nav = G.NAV;
    if (Array.isArray(nav)) {
      for (const group of nav) {
        const item = Array.isArray(group.items) && group.items.find((entry) => entry.view === key);
        if (item) return item.label;
      }
    }
    return String(key || "tela").replace(/[-_]+/g, " ").replace(/^./, (c) => c.toUpperCase());
  }

  function screenInfo(el) {
    let node = el;
    while (node && node.nodeType === 1) {
      const marker = node.getAttribute("data-a11y-screen") || node.getAttribute("data-screen");
      if (marker) return { key: marker, label: marker };
      if (node.id === "view-root") {
        const key = node.dataset.view || (location.hash.replace(/^#\/?/, "").split("?")[0].split("/")[0] || "overview");
        return { key, label: viewLabel(key) };
      }
      if (node.matches("dialog, #search-dialog")) return { key: "dialog", label: "Janela de comandos" };
      if (node.matches("aside.sidebar, header, nav")) return { key: "navegacao", label: "Navegação" };
      node = node.parentElement;
    }
    return { key: "geral", label: "Geral" };
  }

  /* ---------------- nomes acessíveis ---------------- */

  function labelledByText(el) {
    const ids = (el.getAttribute("aria-labelledby") || "").trim().split(/\s+/).filter(Boolean);
    const parts = ids.map((id) => textOf(document.getElementById(id))).filter(Boolean);
    return parts.join(" ").trim();
  }

  function accessibleName(el) {
    const direct = textOf(el.getAttribute("aria-label"));
    if (direct) return direct;
    const viaAria = labelledByText(el);
    if (viaAria) return viaAria;
    if (el.matches("input[type='button'], input[type='submit'], input[type='reset']")) {
      const value = textOf(el.getAttribute("value"));
      if (value) return value;
    }
    const ownText = textOf(el.textContent);
    if (ownText) return ownText;
    const imageAlt = Array.from(el.querySelectorAll("img[alt]")).map((img) => textOf(img.getAttribute("alt"))).find(Boolean);
    if (imageAlt) return imageAlt;
    return textOf(el.getAttribute("title"));
  }

  function hasFieldLabel(el) {
    if (accessibleName(el)) return true;
    if (el.closest("label")) return true;
    if (el.id) {
      const labels = Array.from(document.querySelectorAll("label[for]"));
      if (labels.some((label) => label.getAttribute("for") === el.id && textOf(label))) return true;
    }
    return false;
  }

  /* ---------------- contraste, calculado somente no navegador -------- */

  function clamp(value, min, max) {
    return Math.min(max, Math.max(min, value));
  }

  function parseColor(value) {
    if (!value) return null;
    const raw = String(value).trim().toLowerCase();
    if (raw === "transparent") return [0, 0, 0, 0];
    if (raw === "white") return [255, 255, 255, 1];
    if (raw === "black") return [0, 0, 0, 1];
    if (raw.charAt(0) === "#") {
      const hex = raw.slice(1);
      const byte = (pair) => parseInt(pair, 16);
      if (/^[0-9a-f]{3}$/.test(hex)) return [byte(hex[0] + hex[0]), byte(hex[1] + hex[1]), byte(hex[2] + hex[2]), 1];
      if (/^[0-9a-f]{4}$/.test(hex)) {
        return [byte(hex[0] + hex[0]), byte(hex[1] + hex[1]), byte(hex[2] + hex[2]), byte(hex[3] + hex[3]) / 255];
      }
      if (/^[0-9a-f]{6}$/.test(hex)) return [byte(hex.slice(0, 2)), byte(hex.slice(2, 4)), byte(hex.slice(4, 6)), 1];
      if (/^[0-9a-f]{8}$/.test(hex)) {
        return [byte(hex.slice(0, 2)), byte(hex.slice(2, 4)), byte(hex.slice(4, 6)), byte(hex.slice(6, 8)) / 255];
      }
      return null;
    }
    const match = raw.match(/^rgba?\(([^)]+)\)$/);
    if (!match) return null; /* named colors other than preto/branco: não presumir */
    const parts = match[1].split(/[\s,/]+/).filter(Boolean);
    if (parts.length < 3) return null;
    const channel = (part) => (part.charAt(part.length - 1) === "%" ? parseFloat(part) * 2.55 : parseFloat(part));
    const rgb = parts.slice(0, 3).map(channel);
    if (rgb.some((n) => !isFinite(n))) return null;
    let alpha = 1;
    if (parts.length > 3) alpha = parts[3].charAt(parts[3].length - 1) === "%" ? parseFloat(parts[3]) / 100 : parseFloat(parts[3]);
    if (!isFinite(alpha)) return null;
    return [clamp(rgb[0], 0, 255), clamp(rgb[1], 0, 255), clamp(rgb[2], 0, 255), clamp(alpha, 0, 1)];
  }

  function composite(top, bottom) {
    const a = top[3];
    return [
      top[0] * a + bottom[0] * (1 - a),
      top[1] * a + bottom[1] * (1 - a),
      top[2] * a + bottom[2] * (1 - a),
      1,
    ];
  }

  function luminance(rgb) {
    const linear = rgb.slice(0, 3).map((channel) => {
      const c = channel / 255;
      return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2];
  }

  function contrastRatio(a, b) {
    const la = luminance(a);
    const lb = luminance(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  }

  function effectiveBackground(el) {
    const layers = [];
    let node = el;
    while (node && node.nodeType === 1) {
      const cs = getComputedStyle(node);
      /* Imagens e gradientes não podem ser avaliados localmente: não chutar. */
      if (cs.backgroundImage && cs.backgroundImage !== "none") return null;
      const color = parseColor(cs.backgroundColor);
      if (color && color[3] > 0) layers.push(color);
      if (color && color[3] >= 0.999) break;
      node = node.parentElement;
    }
    if (!layers.length) return null;
    let result = layers[layers.length - 1];
    for (let i = layers.length - 2; i >= 0; i -= 1) result = composite(layers[i], result);
    return result[3] >= 0.999 ? result : null;
  }

  function hasDirectText(el) {
    return Array.from(el.childNodes).some((child) => child.nodeType === 3 && child.textContent.trim());
  }

  function checkContrast(el, cs, config, add) {
    let node = el;
    while (node && node.nodeType === 1) {
      if (parseFloat(getComputedStyle(node).opacity) < 0.999) return;
      node = node.parentElement;
    }
    const background = effectiveBackground(el);
    if (!background) return;
    const foreground = parseColor(cs.color);
    if (!foreground || foreground[3] <= 0) return;
    const text = foreground[3] >= 0.999 ? foreground : composite(foreground, background);
    const ratio = contrastRatio(text, background);
    const size = parseFloat(cs.fontSize) || 14;
    const weight = cs.fontWeight === "bold" ? 700 : parseInt(cs.fontWeight, 10) || 400;
    const large = size >= 24 || (size >= 18.66 && weight >= 700);
    const required = large ? config.contrastLarge : config.contrastNormal;
    if (ratio + 0.001 < required) {
      add("contrast", el, { ratio: ratio.toFixed(2), required: required.toFixed(1), size: Math.round(size) });
    }
  }

  /* ---------------- auditoria ---------------- */

  const BUTTONS = "button, input[type='button'], input[type='submit'], input[type='reset'], [role='button']";
  const FIELDS = "input:not([type='hidden']):not([type='button']):not([type='submit']):not([type='reset']), select, textarea, [role='textbox'], [role='combobox']";
  const TARGETS = "button, a[href], input, select, textarea, summary, [role='button'], [role='link'], [tabindex]:not([tabindex='-1'])";
  const HEADING = /^H[1-6]$/;

  /**
   * Examina o DOM atual e devolve uma lista de telas, cada uma com seus
   * problemas. Nada é calculado fora do navegador e nada é transmitido.
   * @param {Object} [options] root, minTarget, contrastNormal, contrastLarge
   * @returns {Array<{key:string,label:string,count:number,issues:Array}>}
   */
  function audit(options = {}) {
    const scope = options.root || document;
    const config = {
      minTarget: Number(options.minTarget) || MIN_TARGET,
      contrastNormal: Number(options.contrastNormal) || 4.5,
      contrastLarge: Number(options.contrastLarge) || 3,
    };
    const groups = new Map();
    const headings = new Map();
    const nodes = Array.from(scope.querySelectorAll("*"));

    function add(code, el, details, order) {
      const definition = ISSUE_TYPES[code];
      const screen = screenInfo(el);
      const rect = el.getBoundingClientRect();
      const item = {
        code,
        type: definition.label,
        severity: definition.severity,
        message: definition.message(details),
        hint: definition.hint,
        screen: screen.key,
        screenLabel: screen.label,
        selector: selectorOf(el),
        details: Object.entries(details).map(([key, value]) => `${key}=${value}`).join("; "),
        size: { width: Math.round(rect.width), height: Math.round(rect.height) },
        order,
      };
      if (!groups.has(screen.key)) {
        groups.set(screen.key, { key: screen.key, label: screen.label, count: 0, issues: [] });
      }
      const group = groups.get(screen.key);
      group.issues.push(item);
      group.count += 1;
    }

    nodes.forEach((el, index) => {
      const cs = getComputedStyle(el);
      if (!isVisible(el, cs)) return;

      if (el.tagName === "IMG" && !el.hasAttribute("alt")) add("img-alt", el, {}, index);
      if (el.matches(BUTTONS) && !accessibleName(el)) add("button-name", el, {}, index);
      if (el.matches(FIELDS) && !hasFieldLabel(el)) add("field-label", el, {}, index);

      if (HEADING.test(el.tagName)) {
        const level = Number(el.tagName.charAt(1));
        const key = screenInfo(el).key;
        const previous = headings.get(key);
        if (!previous && level !== 1) add("heading-order", el, { expected: 1, found: level }, index);
        else if (previous && level > previous + 1) add("heading-order", el, { expected: 0, found: level, previous }, index);
        headings.set(key, level);
      }

      if (el.matches(TARGETS)) {
        const rect = el.getBoundingClientRect();
        /* Links dentro de texto corrente têm exceção na WCAG 2.2. */
        const inlineLink = el.tagName === "A" && el.closest("p, li, td, span");
        if (!inlineLink && (rect.width < config.minTarget || rect.height < config.minTarget)) {
          add("target-size", el, { width: Math.round(rect.width), height: Math.round(rect.height), min: config.minTarget }, index);
        }
      }

      if (hasDirectText(el)) checkContrast(el, cs, config, (code, node, details) => add(code, node, details, index));
    });

    const result = Array.from(groups.values());
    result.forEach((group) => group.issues.sort((a, b) => a.order - b.order));
    return result;
  }

  /* ---------------- leitor semântico de evidências (G-1125) ---------- */

  function titleOf(node) {
    const caption = node.tagName === "TABLE" ? node.querySelector("caption") : null;
    if (caption && textOf(caption)) return textOf(caption);
    const direct = textOf(node.getAttribute("aria-label"));
    if (direct) return direct;
    const viaAria = labelledByText(node);
    if (viaAria) return viaAria;
    const heading = node.previousElementSibling;
    if (heading && HEADING.test(heading.tagName) && textOf(heading)) return textOf(heading);
    if (node.tagName === "TABLE") return "Tabela de evidências";
    return node.tagName === "OL" ? "Lista ordenada de evidências" : "Lista de evidências";
  }

  function evidenceStructures(root) {
    const scope = root || document;
    const nodes = Array.from(scope.querySelectorAll("table, ul, ol"))
      .filter((node) => !node.closest("[data-a11y-ignore]"));
    const topLevel = nodes.filter((node) => !nodes.some((other) => other !== node && other.contains(node)));
    const marked = topLevel.filter((node) => {
      const haystack = [
        node.className,
        node.getAttribute("data-evidence"),
        node.getAttribute("data-a11y-evidence"),
        node.getAttribute("aria-label"),
        node.tagName === "TABLE" && node.caption ? textOf(node.caption) : "",
      ].join(" ").toLowerCase();
      return /evid|evidenc|evidence|artefat|anexo/.test(haystack);
    });
    return (marked.length ? marked : topLevel).slice(0, 50);
  }

  function tableModel(node) {
    const rows = Array.from(node.querySelectorAll("tr")).filter((row) => row.closest("table") === node);
    const withHeader = rows.find((row) => Array.from(row.children).some((cell) => cell.tagName === "TH"));
    const columnCells = withHeader
      ? Array.from(withHeader.children).filter((cell) => /^(TH|TD)$/.test(cell.tagName))
      : [];
    const columns = columnCells.map((cell, index) => textOf(cell) || `Coluna ${index + 1}`);
    const dataRows = (withHeader ? rows.filter((row) => row !== withHeader) : rows)
      .map((row) => Array.from(row.children).filter((cell) => /^(TH|TD)$/.test(cell.tagName)).map((cell) => clip(cell)))
      .filter((cells) => cells.some(Boolean));
    return {
      kind: "table",
      title: titleOf(node),
      summary: `Tabela com ${columns.length || (dataRows[0] || []).length} coluna(s) e ${dataRows.length} linha(s).`,
      headers: columns,
      rows: dataRows,
    };
  }

  function listModel(node) {
    const items = Array.from(node.children)
      .filter((child) => child.tagName === "LI")
      .map((item) => clip(item))
      .filter(Boolean);
    return {
      kind: "list",
      title: titleOf(node),
      summary: `Lista ${node.tagName === "OL" ? "ordenada" : "não ordenada"} com ${items.length} item(ns).`,
      ordered: node.tagName === "OL",
      rows: items,
    };
  }

  /** Modelo determinístico: título, tipo/contagem, cabeçalhos, linhas/itens. */
  function semanticModel(root) {
    return evidenceStructures(root).map((node) => (node.tagName === "TABLE" ? tableModel(node) : listModel(node)));
  }

  function rowText(model, cells, index) {
    const labelled = cells.map((value, position) => {
      const name = model.headers[position] || (model.kind === "table" ? `Coluna ${position + 1}` : "");
      return name ? `${name}: ${value}` : value;
    });
    const prefix = model.kind === "table" ? `Linha ${index + 1} de ${model.rows.length}.` : `Item ${index + 1} de ${model.rows.length}.`;
    const parts = labelled.filter(Boolean);
    return parts.length ? `${prefix} ${parts.join(". ")}.` : prefix;
  }

  /** Texto estruturado, em português, pronto para leitura em voz alta. */
  function semanticText(root) {
    const models = semanticModel(root);
    const lines = [
      "Leitura semântica local de evidências",
      "Ordem explícita: título → tipo e contagem → cabeçalhos → linhas e itens na ordem do DOM.",
      "",
    ];
    if (!models.length) lines.push("Nenhuma tabela ou lista de evidências encontrada na tela atual.");
    models.forEach((model, index) => {
      lines.push(`${index + 1}) ${model.title}`, model.summary);
      if (model.headers && model.headers.length) lines.push(`Cabeçalhos: ${model.headers.join("; ")}`);
      model.rows.forEach((cells, rowIndex) => lines.push(rowText(model, Array.isArray(cells) ? cells : [cells], rowIndex)));
      lines.push("");
    });
    return lines.join("\n").trimEnd();
  }

  function renderSemanticInto(container, root) {
    const models = semanticModel(root);
    const nodes = [
      h("p", { class: "a11y-note" }, "Ordem: título, tipo e contagem, cabeçalhos, depois linhas e itens na ordem do DOM. Nenhum texto é enviado para fora da máquina."),
    ];
    if (!models.length) {
      nodes.push(h("p", { class: "a11y-empty" }, "Nenhuma tabela ou lista de evidências encontrada na tela atual."));
    }
    models.forEach((model, index) => {
      const list = h("ol", { class: "a11y-semantic-list" });
      model.rows.forEach((cells, rowIndex) => {
        list.append(h("li", { text: rowText(model, Array.isArray(cells) ? cells : [cells], rowIndex) }));
      });
      nodes.push(h(
        "article",
        { class: "a11y-structure" },
        h("h3", {}, `${index + 1}) ${model.title}`),
        h("p", { class: "a11y-structure-summary" }, model.summary),
        model.headers && model.headers.length ? h("p", { class: "a11y-structure-headers" }, `Cabeçalhos: ${model.headers.join("; ")}`) : null,
        list,
      ));
    });
    container.replaceChildren(...nodes);
    return models.length;
  }

  /* ---------------- CSV local (opcional) ---------------- */

  function csvFrom(groups) {
    const header = ["Tela", "Tipo", "Severidade", "Código", "Descrição", "Seletor", "Detalhes", "Como corrigir"];
    const escapeCell = (value) => {
      const raw = String(value === null || value === undefined ? "" : value);
      const text = raw.replace(/"/g, '""').replace(/\s+/g, " ");
      // Spreadsheets evaluate cells starting with these characters as formulas.
      const safe = /^[=+\-@\t\r]/.test(raw) ? "'" + text : text;
      return `"${safe}"`;
    };
    const lines = [header.map(escapeCell).join(";")];
    groups.forEach((group) => {
      group.issues.forEach((issue) => {
        lines.push([
          group.label, issue.type, issue.severity, issue.code, issue.message,
          issue.selector, issue.details, issue.hint,
        ].map(escapeCell).join(";"));
      });
    });
    return "\ufeff" + lines.join("\r\n");
  }

  function downloadCSV(groups) {
    const csv = csvFrom(groups);
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
    const link = h("a", { href: url, download: "auditoria-acessibilidade.csv" });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    return csv;
  }

  /* ---------------- alto contraste monocromático (G-1126) ------------ */

  function highContrastEnabled() {
    return document.documentElement.classList.contains(CONTRAST_CLASS) || document.documentElement.getAttribute(CONTRAST_ATTR) === "true";
  }

  function applyHighContrast(enabled) {
    const on = enabled === undefined ? !highContrastEnabled() : Boolean(enabled);
    const root = document.documentElement;
    root.classList.toggle(CONTRAST_CLASS, on);
    if (on) root.setAttribute(CONTRAST_ATTR, "true");
    else root.removeAttribute(CONTRAST_ATTR);
    try {
      window.localStorage.setItem(STORAGE_KEY, on ? "1" : "0");
    } catch (_) {
      /* Preferência local pode estar indisponível; o modo ainda funciona. */
    }
    if (typeof window.CustomEvent === "function") {
      window.dispatchEvent(new window.CustomEvent("a11y:contrastchange", { detail: { enabled: on } }));
    }
    return on;
  }

  /** Aplica a preferência salva nesta máquina, se houver. Sem rede. */
  function restoreHighContrast() {
    let saved = null;
    try {
      saved = window.localStorage.getItem(STORAGE_KEY);
    } catch (_) {
      return false;
    }
    return saved === "1" ? applyHighContrast(true) : highContrastEnabled();
  }

  /* ---------------- tela do painel (G-1149) ---------------- */

  function summaryCards(groups) {
    const issues = groups.reduce((all, group) => all.concat(group.issues), []);
    const byType = Object.keys(ISSUE_TYPES).map((code) => ({
      code,
      label: ISSUE_TYPES[code].label,
      count: issues.filter((issue) => issue.code === code).length,
    }));
    return h(
      "div",
      { class: "a11y-summary" },
      h("div", { class: "a11y-card" }, h("strong", { text: String(issues.length) }), h("span", {}, "problemas")),
      h("div", { class: "a11y-card" }, h("strong", { text: String(groups.length) }), h("span", {}, "telas com problemas")),
      h("div", { class: "a11y-card a11y-card-wide" },
        h("span", { class: "a11y-card-title" }, "Por verificação"),
        h("ul", { class: "a11y-type-list" },
          byType.map((entry) => h("li", {}, h("span", { text: entry.label }), h("strong", { text: String(entry.count) })))),
      ),
    );
  }

  function screenSection(group) {
    const id = `a11y-screen-${group.key.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
    const list = h("ol", { class: "a11y-issues" });
    group.issues.forEach((issue) => {
      list.append(h(
        "li",
        { class: "a11y-issue" },
        h("div", { class: "a11y-issue-head" },
          h("span", { class: "a11y-severity", text: issue.severity }),
          h("strong", { text: issue.type }),
          h("code", { class: "a11y-issue-code", text: issue.code }),
        ),
        h("p", { class: "a11y-issue-message", text: issue.message }),
        h("p", { class: "a11y-issue-target" }, "Elemento: ", h("code", { text: issue.selector })),
        issue.details ? h("p", { class: "a11y-issue-target", text: issue.details }) : null,
        h("p", { class: "a11y-issue-hint", text: issue.hint }),
      ));
    });
    return h(
      "section",
      { class: "a11y-screen", "aria-labelledby": id },
      h("div", { class: "a11y-screen-head" },
        h("h2", { id, text: group.label }),
        h("span", { class: "a11y-count", text: `${group.count} problema(s)` }),
      ),
      list,
    );
  }

  function render(root) {
    if (!root) return;
    let groups = [];
    const status = h("p", { class: "a11y-status", role: "status", "aria-live": "polite", "aria-atomic": "true" }, "Auditoria ainda não executada.");
    const summary = h("div", { class: "a11y-summary-host" });
    const screens = h("div", { class: "a11y-screens" });
    const semantic = h("div", { class: "a11y-semantic-host" });
    const includeCsv = h("input", { type: "checkbox", id: "a11y-include-csv" });
    const contrast = h("input", { type: "checkbox", id: "a11y-contrast", checked: highContrastEnabled() });
    const download = h("button", { class: "a11y-button", type: "button", disabled: true }, "Baixar CSV");
    const csvPreview = h("textarea", { class: "a11y-csv-preview", readOnly: true, rows: 8, "aria-label": "Prévia do CSV gerado localmente" });
    const csvArea = h(
      "div",
      { class: "a11y-csv-area", hidden: true },
      h("h2", {}, "CSV opcional"),
      h("p", { class: "a11y-note" }, "Delimitador ponto e vírgula e BOM UTF-8 para abrir em planilhas. O arquivo é gerado nesta máquina."),
      csvPreview,
    );

    function refreshCsv() {
      const csv = csvFrom(groups);
      csvPreview.value = csv;
      download.disabled = !groups.length;
      csvArea.hidden = !includeCsv.checked;
    }

    function runAudit() {
      groups = audit({ root: document });
      const total = groups.reduce((sum, group) => sum + group.count, 0);
      summary.replaceChildren(summaryCards(groups));
      screens.replaceChildren(
        groups.length
          ? groups.map(screenSection)
          : h("p", { class: "a11y-empty" }, "Nenhuma falha detectada nas telas examinadas nesta auditoria."),
      );
      refreshCsv();
      const time = new Date().toLocaleTimeString("pt-BR");
      status.textContent = `Auditoria concluída às ${time}: ${total} problema(s) em ${groups.length} tela(s). Nenhum dado saiu desta máquina.`;
      return groups;
    }

    includeCsv.addEventListener("change", refreshCsv);
    download.addEventListener("click", () => downloadCSV(groups));
    contrast.addEventListener("change", () => applyHighContrast(contrast.checked));

    const panel = h(
      "section",
      {
        class: "a11y-panel",
        "data-a11y-screen": "a11y-panel",
        "data-a11y-ignore": "true",
        "aria-labelledby": "a11y-title",
      },
      h("div", { class: "a11y-head" },
        h("p", { class: "a11y-eyebrow" }, "ACESSIBILIDADE"),
        h("h1", { id: "a11y-title" }, "Painel de acessibilidade"),
        h("p", { class: "a11y-lead" },
          "Falhas por tela da interface atual, calculadas no navegador. Sem rede, sem envio de dados e sem busca de pessoas."),
      ),
      h("div", { class: "a11y-controls", role: "group", "aria-label": "Controles da auditoria" },
        h("button", { class: "a11y-button a11y-button-primary", type: "button", onClick: runAudit }, "Executar auditoria"),
        download,
        h("button", {
          class: "a11y-button",
          type: "button",
          onClick: () => renderSemanticInto(semantic, document),
        }, "Gerar leitura semântica"),
        h("label", { class: "a11y-check" }, includeCsv, h("span", {}, "Incluir CSV no relatório")),
        h("label", { class: "a11y-check" }, contrast, h("span", {}, "Alto contraste monocromático")),
      ),
      status,
      h("p", { class: "a11y-note" },
        "Verificações: imagens sem alt, botões sem nome, campos sem rótulo, contraste calculado por luminância relativa, " +
        "títulos fora de ordem e alvos de toque abaixo de 24 px. Fundos com imagem ou gradiente são ignorados no cálculo de contraste, " +
        "para não inventar um resultado."),
      summary,
      screens,
      csvArea,
      h("section", { class: "a11y-semantic", "aria-labelledby": "a11y-semantic-title" },
        h("h2", { id: "a11y-semantic-title" }, "Leitura semântica de evidências"),
        h("p", { class: "a11y-note" }, "Tabelas e listas são narradas com cabeçalhos e posição explícita, na ordem do DOM."),
        semantic,
      ),
    );

    root.replaceChildren(panel);
    runAudit();
    renderSemanticInto(semantic, document);
    return groups;
  }

  /* Sem esta chamada a preferência salva nunca volta a ser aplicada depois
     de recarregar a página (restoreHighContrast ficava sem chamador). */
  restoreHighContrast();

  G.a11y = {
    audit,
    render,
    applyHighContrast,
    highContrastEnabled,
    restoreHighContrast,
    semanticModel,
    semanticText,
    renderSemanticInto,
    csvFrom,
    downloadCSV,
    ISSUE_TYPES,
    CONTRAST_CLASS,
    CONTRAST_ATTR,
  };
  G.views.a11y = render;
})();
