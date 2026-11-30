"use strict";

/* G-1111 / G-1112 — visualizador hexadecimal local, sem dependências.
 *
 * O arquivo é lido com FileReader e permanece somente na memória do navegador:
 * nenhuma requisição de rede é feita, nenhum conteúdo é executado e nenhum
 * parsing de formato é tentado. A coluna de ASCII usa apenas caracteres
 * imprimíveis de 7 bits; todo o resto aparece como ".".
 *
 * A grade é virtualizada: só as linhas visíveis (mais um pequeno overscan)
 * entram no DOM. As funções puras no final do arquivo também são exportadas
 * para Node, para permitir testes sem um DOM.
 */

(function (root) {
  "use strict";

  const G = (root.GARBAGE = root.GARBAGE || {});
  G.views = G.views || {};

  const ROW_HEIGHT = 24;
  const OVERSCAN = 6;
  const MAX_MATCHES = 20000;
  const MAX_SEGMENTS = 3000;
  const KIND = { zero: 0, printable: 1, other: 2, mixed: 3 };
  const HEX = [];
  const ASCII = [];
  for (let value = 0; value < 256; value += 1) {
    HEX.push(value.toString(16).toUpperCase().padStart(2, "0"));
    ASCII.push(value >= 0x20 && value <= 0x7e ? String.fromCharCode(value) : ".");
  }

  function fold(byte) {
    return byte >= 0x41 && byte <= 0x5a ? byte + 32 : byte;
  }

  function clamp(value, min, max) {
    return Math.max(min, Math.min(max, value));
  }

  function formatOffset(value, base) {
    const position = Math.max(0, Math.floor(Number(value) || 0));
    if (base === "dec") return String(position).padStart(8, "0");
    return `0x${position.toString(16).toUpperCase().padStart(8, "0")}`;
  }

  function normaliseHexText(text) {
    return String(text || "")
      .replace(/0x/gi, " ")
      .replace(/[\s,;:_\-\[\]()]/g, " ")
      .trim()
      .split(/\s+/)
      .filter(Boolean);
  }

  function looksHex(text) {
    const tokens = normaliseHexText(text);
    return (
      tokens.length > 0 &&
      tokens.every((token) => /^[0-9a-fA-F]+$/.test(token) && token.length % 2 === 0)
    );
  }

  function parseHex(text) {
    const tokens = normaliseHexText(text);
    if (!tokens.length) return { error: "Informe pelo menos um byte hexadecimal." };
    const bytes = [];
    for (const token of tokens) {
      if (!/^[0-9a-fA-F]+$/.test(token) || token.length % 2 !== 0) {
        return { error: `Byte inválido: “${token}”. Use pares de dígitos (ex.: DE AD BE EF).` };
      }
      for (let index = 0; index < token.length; index += 2) {
        bytes.push(parseInt(token.slice(index, index + 2), 16));
      }
    }
    return { bytes: Uint8Array.from(bytes), ignoreCase: false };
  }

  function parseAscii(text, ignoreCase) {
    let bytes;
    if (typeof TextEncoder !== "undefined") {
      bytes = new TextEncoder().encode(String(text));
    } else {
      bytes = Uint8Array.from(String(text), (character) => character.charCodeAt(0) & 0xff);
    }
    if (!bytes.length) return { error: "Informe o texto a procurar." };
    if (ignoreCase) for (let index = 0; index < bytes.length; index += 1) bytes[index] = fold(bytes[index]);
    /* Só o modo ASCII pode dobrar maiúsculas: bytes hexadecimais são literais. */
    return { bytes, ignoreCase: Boolean(ignoreCase) };
  }

  /* "auto" prefere hexadecimal quando todos os tokens são pares de dígitos
     hexadecimais; use o seletor para forçar ASCII em palavras como "face". */
  function parseQuery(text, mode, ignoreCase) {
    if (!String(text || "").trim()) return { error: "Informe um padrão de busca." };
    if (mode === "hex") return parseHex(text);
    if (mode === "ascii") return parseAscii(text, Boolean(ignoreCase));
    return looksHex(text) ? parseHex(text) : parseAscii(text, Boolean(ignoreCase));
  }

  /* Busca de bytes com sobreposição. O array de offsets já vem ordenado, o
     que permite localizar a janela visível por busca binária. */
  function findAll(haystack, needle, ignoreCase) {
    const offsets = [];
    if (!haystack || !needle || !needle.length || haystack.length < needle.length) {
      return { offsets, truncated: false };
    }
    const size = needle.length;
    const last = haystack.length - size;
    const firstNeedle = ignoreCase ? fold(needle[0]) : needle[0];
    let truncated = false;
    for (let index = 0; index <= last; index += 1) {
      const firstByte = ignoreCase ? fold(haystack[index]) : haystack[index];
      if (firstByte !== firstNeedle) continue;
      let cursor = 1;
      while (cursor < size) {
        const actual = ignoreCase ? fold(haystack[index + cursor]) : haystack[index + cursor];
        const expected = ignoreCase ? fold(needle[cursor]) : needle[cursor];
        if (actual !== expected) break;
        cursor += 1;
      }
      if (cursor !== size) continue;
      if (offsets.length >= MAX_MATCHES) {
        truncated = true;
        break;
      }
      offsets.push(index);
    }
    return { offsets, truncated };
  }

  function lowerBound(values, target) {
    let low = 0;
    let high = values.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (values[middle] < target) low = middle + 1;
      else high = middle;
    }
    return low;
  }

  /* Enter/Shift+Enter avançam a partir da ocorrência atual; índice 0 quando
     não há ocorrências. Mantido puro para teste sem DOM. */
  function enterMatchIndex(current, total, backwards) {
    if (!total) return -1;
    return clamp(current + (backwards ? -1 : 1), 0, total - 1);
  }

  /* Mapa estrutural leve: classes de bytes em execuções contíguas. Não é um
     parser de formato — apenas uma visão de densidade do conteúdo. */
  function classifyRuns(bytes, maxSegments) {
    const runs = [];
    const limit = Math.max(1, maxSegments || MAX_SEGMENTS);
    if (!bytes || !bytes.length) return runs;
    let kind = bytes[0] === 0 ? KIND.zero : ASCII[bytes[0]] === "." && bytes[0] !== 0x2e ? KIND.other : KIND.printable;
    let start = 0;
    for (let index = 1; index < bytes.length; index += 1) {
      const byte = bytes[index];
      const next = byte === 0 ? KIND.zero : ASCII[byte] === "." && byte !== 0x2e ? KIND.other : KIND.printable;
      if (next === kind) continue;
      if (runs.length >= limit - 1) {
        if (!runs.length) return [{ start: 0, end: bytes.length, kind: KIND.mixed }];
        runs[runs.length - 1].end = bytes.length;
        runs[runs.length - 1].kind = KIND.mixed;
        return runs;
      }
      runs.push({ start, end: index, kind });
      start = index;
      kind = next;
    }
    runs.push({ start, end: bytes.length, kind });
    return runs;
  }

  const KIND_LABEL = {
    [KIND.zero]: "bytes zero",
    [KIND.printable]: "texto imprimível",
    [KIND.other]: "dados binários",
    [KIND.mixed]: "região mista (detalhes agrupados)",
  };

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key === "value") node.value = value;
      else if (key === "checked" || key === "hidden" || key === "disabled") node[key] = Boolean(value);
      else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2).toLowerCase(), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function ensureStyles() {
    if (typeof document === "undefined" || document.querySelector('link[href$="hexview.css"]')) return;
    let href = "/hexview.css";
    const script = document.currentScript;
    if (script && script.src) {
      try {
        href = new URL("hexview.css", script.src).href;
      } catch (error) {
        href = "/hexview.css";
      }
    }
    const link = el("link", { rel: "stylesheet", href });
    document.head.append(link);
  }

  function section(title, ...children) {
    return el(
      "section",
      { class: "panel hv-panel" },
      el("div", { class: "panel-heading" }, el("div", {}, el("h2", {}, title))),
      el("div", { class: "panel-body" }, ...children),
    );
  }

  function button(label, handler) {
    return el("button", { class: "button button-secondary button-small", type: "button", onClick: handler }, label);
  }

  /* R-1112/G-1112: um único ponto de feedback para todas as cópias. */
  function renderHexView(mount) {
    ensureStyles();

    const state = {
      bytes: new Uint8Array(0),
      name: "",
      bpr: 16,
      base: "hex",
      ignoreCase: false,
      anchor: 0,
      focus: 0,
      hasSelection: false,
      matches: { offsets: [], truncated: false },
      needleLen: 0,
      matchIndex: -1,
      searchSignature: "",
      parseError: "",
      first: -1,
      last: -1,
      dragging: false,
      destroyed: false,
    };
    const timers = new Set();
    const segments = [];
    let frame = 0;
    let frameDirty = false;

    function later(callback, delay) {
      const id = window.setTimeout(() => {
        timers.delete(id);
        if (!state.destroyed) callback();
      }, delay);
      timers.add(id);
      return id;
    }

    function cancel(id) {
      if (id) window.clearTimeout(id);
      timers.delete(id);
    }

    function selection() {
      if (!state.bytes.length) return [0, 0];
      return [Math.min(state.anchor, state.focus), Math.max(state.anchor, state.focus)];
    }

    function rowStart(offset) {
      return Math.floor(offset / state.bpr) * state.bpr;
    }

    function rowCount() {
      return Math.ceil(state.bytes.length / state.bpr);
    }

    function message(text, isError) {
      feedbackNode.textContent = text;
      feedbackNode.classList.toggle("is-error", Boolean(isError));
    }

    /* -------------------------------------------------------------- */
    /* Interface                                                      */
    /* -------------------------------------------------------------- */

    const fileInput = el("input", {
      class: "hv-file",
      type: "file",
      "aria-label": "Arquivo local para inspeção hexadecimal",
      onChange: (event) => loadFile(event.target.files && event.target.files[0]),
    });
    const searchInput = el("input", {
      class: "input",
      type: "search",
      autocomplete: "off",
      spellcheck: "false",
      placeholder: "Buscar bytes: 48 65 6C 6C 6F ou texto",
      "aria-label": "Buscar bytes ou texto ASCII",
      onInput: scheduleSearch,
    });
    const modeSelect = el(
      "select",
      { class: "input", "aria-label": "Modo da busca", onChange: scheduleSearch },
      el("option", { value: "auto" }, "Automático"),
      el("option", { value: "hex" }, "Hexadecimal"),
      el("option", { value: "ascii" }, "ASCII"),
    );
    const caseInput = el("input", {
      type: "checkbox",
      "aria-label": "Ignorar maiúsculas e minúsculas na busca ASCII",
      onChange: (event) => {
        state.ignoreCase = Boolean(event.target.checked);
        scheduleSearch();
      },
    });
    /* Assinatura da busca em curso: permite a Enter navegar sem refazer a
       busca (e sem voltar à primeira ocorrência) quando nada mudou. */
    function searchSignature() {
      return [searchInput.value, modeSelect.value, caseInput.checked].join("\u001f");
    }

    const searchCount = el("span", { class: "hv-search-count", "aria-live": "polite" }, "Busca por bytes desativada.");
    const previousButton = button("‹ Anterior", () => gotoMatch(state.matchIndex - 1));
    const nextButton = button("Próxima ›", () => gotoMatch(state.matchIndex + 1));
    const bprSelect = el(
      "select",
      { class: "input", "aria-label": "Bytes por linha", onChange: (event) => changeBpr(Number(event.target.value)) },
      el("option", { value: "8" }, "8 bytes/linha"),
      el("option", { value: "16" }, "16 bytes/linha"),
      el("option", { value: "24" }, "24 bytes/linha"),
      el("option", { value: "32" }, "32 bytes/linha"),
    );
    bprSelect.value = String(state.bpr);
    const baseSelect = el(
      "select",
      { class: "input", "aria-label": "Base dos offsets", onChange: (event) => {
        state.base = event.target.value === "dec" ? "dec" : "hex";
        updateSelectionInfo();
        renderSoon(true);
      } },
      el("option", { value: "hex" }, "Offsets em hex"),
      el("option", { value: "dec" }, "Offsets em decimal"),
    );

    const meta = el("div", { class: "hv-meta" }, "Nenhum arquivo carregado.");
    const selectionInfo = el("div", { class: "hv-info" }, "Nenhuma posição selecionada.");
    const feedbackNode = el("div", { class: "hv-feedback", role: "status", "aria-live": "polite" }, "");
    const structure = el("div", { class: "hv-structure", "aria-hidden": "true" });
    const legend = el(
      "div",
      { class: "hv-legend", "aria-hidden": "true" },
      el("span", { class: "hv-legend-item hv-legend-printable" }, "Imprimível"),
      el("span", { class: "hv-legend-item hv-legend-zero" }, "Zero"),
      el("span", { class: "hv-legend-item hv-legend-other" }, "Binário"),
    );
    const columnHeader = el("div", { class: "hv-row hv-row-header", role: "row" });
    const viewport = el("div", {
      class: "hv-viewport",
      role: "grid",
      tabindex: "0",
      "aria-label": "Bytes do arquivo. Use as setas para navegar e Shift para selecionar.",
      "aria-rowcount": "0",
    });
    const spacer = el("div", { class: "hv-spacer" });
    const windowNode = el("div", { class: "hv-window" });
    spacer.append(windowNode);
    viewport.append(columnHeader, spacer);

    const copyOffsetButton = button("Copiar offset", copyOffset);
    const copyHexButton = button("Copiar hex", copyHex);
    const copyAsciiButton = button("Copiar ASCII", copyAscii);

    mount.replaceChildren(
      el("div", { class: "page-heading" }, el("div", { class: "page-heading-copy" }, el("h1", {}, "Visualizador hexadecimal"))),
      el("p", { class: "hv-intro" }, "Inspeção somente leitura de um arquivo local. O conteúdo é lido no navegador e nunca é enviado ao servidor."),
      section(
        "Arquivo e busca",
        el(
          "div",
          { class: "hv-toolbar" },
          el("div", { class: "hv-field hv-field-file" }, el("span", { class: "hv-field-label" }, "Arquivo local"), fileInput),
          el("div", { class: "hv-field hv-field-search" }, el("span", { class: "hv-field-label" }, "Padrão"), searchInput),
          el("div", { class: "hv-field hv-field-small" }, el("span", { class: "hv-field-label" }, "Modo"), modeSelect),
          el("label", { class: "hv-field hv-check" }, caseInput, el("span", {}, "Ignorar maiúsculas")),
        ),
        el(
          "div",
          { class: "hv-toolbar" },
          el("div", { class: "hv-field" }, el("span", { class: "hv-field-label" }, "Exibição"), bprSelect),
          el("div", { class: "hv-field" }, el("span", { class: "hv-field-label" }, "Offset"), baseSelect),
          previousButton,
          nextButton,
          searchCount,
        ),
        meta,
      ),
      section(
        "Bytes",
        viewport,
        el("div", { class: "hv-actions" }, copyOffsetButton, copyHexButton, copyAsciiButton, feedbackNode),
        selectionInfo,
      ),
      section("Estrutura do arquivo", structure, legend),
      el("p", { class: "tool-limit" }, "Somente uma visão de bytes: nenhum arquivo é executado, descompactado ou enviado. A busca é limitada a 20.000 ocorrências e ignora maiúsculas apenas em ASCII."),
    );

    function rebuildHeader() {
      const hexes = el("span", { class: "hv-cell hv-hex", role: "columnheader" });
      for (let column = 0; column < state.bpr; column += 1) {
        hexes.append(
          el("span", {
            class: `hv-byte${column > 0 && column % 8 === 0 ? " hv-break" : ""}`,
            "aria-hidden": "true",
          }, HEX[column]),
        );
      }
      columnHeader.replaceChildren(
        el("span", { class: "hv-cell hv-offset", role: "columnheader" }, "OFFSET"),
        hexes,
        el("span", { class: "hv-cell hv-ascii", role: "columnheader" }, "ASCII"),
      );
    }

    rebuildHeader();

    /* -------------------------------------------------------------- */
    /* Carregamento (FileReader, 100% local)                           */
    /* -------------------------------------------------------------- */

    function loadFile(file) {
      if (!file) return;
      const reader = new FileReader();
      reader.onerror = () => message("Não foi possível ler o arquivo selecionado.", true);
      reader.onabort = () => message("Leitura do arquivo cancelada.", true);
      reader.onload = () => {
        const buffer = reader.result;
        if (!(buffer instanceof ArrayBuffer)) {
          message("O navegador não devolveu os bytes do arquivo.", true);
          return;
        }
        state.bytes = new Uint8Array(buffer);
        state.name = file.name;
        state.anchor = 0;
        state.focus = 0;
        state.hasSelection = false;
        state.matches = { offsets: [], truncated: false };
        state.needleLen = 0;
        state.matchIndex = -1;
        state.searchSignature = "";
        state.parseError = "";
        state.first = -1;
        state.last = -1;
        searchInput.value = "";
        searchCount.textContent = "Busca por bytes desativada.";
        searchCount.classList.remove("is-error");
        spacer.style.height = `${rowCount() * ROW_HEIGHT}px`;
        viewport.scrollTop = 0;
        viewport.setAttribute("aria-rowcount", String(rowCount()));
        buildStructure();
        updateMeta();
        updateSelectionInfo();
        renderSoon(true);
        message(`${file.name} carregado localmente (${state.bytes.length.toLocaleString("pt-BR")} bytes).`, false);
      };
      reader.readAsArrayBuffer(file);
    }

    function changeBpr(value) {
      if (![8, 16, 24, 32].includes(value) || value === state.bpr) return;
      /* scrollTop é sempre a linha do spacer: o cabeçalho sticky ocupa
         ROW_HEIGHT no início do conteúdo, então scrollTop = linha * ROW_HEIGHT
         mantém a mesma linha logo abaixo dele (mesma convenção de
         ensureVisible() e renderWindow()). */
      const firstRow = Math.max(0, Math.floor(viewport.scrollTop / ROW_HEIGHT));
      const firstOffset = firstRow * state.bpr;
      state.bpr = value;
      rebuildHeader();
      spacer.style.height = `${rowCount() * ROW_HEIGHT}px`;
      viewport.setAttribute("aria-rowcount", String(rowCount()));
      viewport.scrollTop = Math.floor(firstOffset / value) * ROW_HEIGHT;
      updateMeta();
      updateSelectionInfo();
      renderSoon(true);
    }

    /* -------------------------------------------------------------- */
    /* Grade virtualizada                                              */
    /* -------------------------------------------------------------- */

    function byteCell(offset, text, kind) {
      const classes = ["hv-byte"];
      if (kind === "hex" && offset % state.bpr > 0 && offset % state.bpr % 8 === 0) classes.push("hv-break");
      const [start, end] = selection();
      if (state.hasSelection && offset >= start && offset <= end) classes.push("is-selected");
      if (state.matches.offsets.length && state.needleLen) {
        const flags = matchFlagsFor(offset);
        if (flags === 2) classes.push("is-current-match");
        else if (flags === 1) classes.push("is-match");
      }
      if (state.focus === offset && state.bytes.length) classes.push("is-cursor");
      const cell = el("span", { class: classes.join(" "), "data-offset": String(offset) }, text);
      cell.title = `${formatOffset(offset, state.base)} · ${kind === "hex" ? HEX[state.bytes[offset]] : ASCII[state.bytes[offset]]}`;
      return cell;
    }

    let windowStart = 0;
    let matchWindow = new Uint8Array(0);

    function matchFlagsFor(offset) {
      const index = offset - windowStart;
      return index >= 0 && index < matchWindow.length ? matchWindow[index] : 0;
    }

    function prepareMatchWindow(start, end) {
      const size = Math.max(0, end - start);
      matchWindow = new Uint8Array(size);
      windowStart = start;
      if (!state.matches.offsets.length || !state.needleLen) return;
      const offsets = state.matches.offsets;
      const needleLen = state.needleLen;
      let index = lowerBound(offsets, Math.max(0, start - needleLen + 1));
      for (; index < offsets.length && offsets[index] < end; index += 1) {
        const begin = Math.max(start, offsets[index]);
        const finish = Math.min(end, offsets[index] + needleLen);
        const flag = index === state.matchIndex ? 2 : 1;
        for (let position = begin; position < finish; position += 1) {
          const slot = position - start;
          if (flag > matchWindow[slot]) matchWindow[slot] = flag;
        }
      }
    }

    function renderRow(index) {
      const offset = index * state.bpr;
      const hexes = el("span", { class: "hv-cell hv-hex", role: "cell" });
      const text = el("span", { class: "hv-cell hv-ascii", role: "cell" });
      for (let column = 0; column < state.bpr; column += 1) {
        const position = offset + column;
        if (position >= state.bytes.length) {
          hexes.append(el("span", { class: "hv-byte hv-empty" }, "  "));
          text.append(el("span", { class: "hv-byte hv-empty" }, " "));
          continue;
        }
        hexes.append(byteCell(position, HEX[state.bytes[position]], "hex"));
        text.append(byteCell(position, ASCII[state.bytes[position]], "ascii"));
      }
      return el(
        "div",
        { class: "hv-row", role: "row", "aria-rowindex": String(index + 1) },
        el("span", { class: "hv-cell hv-offset", role: "cell" }, formatOffset(offset, state.base)),
        hexes,
        text,
      );
    }

    function renderWindow(force) {
      frame = 0;
      if (state.destroyed) return;
      const total = rowCount();
      const first = total ? Math.max(0, Math.floor(viewport.scrollTop / ROW_HEIGHT) - OVERSCAN) : 0;
      const visible = Math.ceil(viewport.clientHeight / ROW_HEIGHT) + OVERSCAN * 2 + 1;
      const last = Math.min(total, first + visible);
      if (!force && first === state.first && last === state.last) return;
      state.first = first;
      state.last = last;
      windowNode.style.transform = `translateY(${first * ROW_HEIGHT}px)`;
      const fragment = document.createDocumentFragment();
      if (!state.bytes.length) {
        windowNode.replaceChildren(el("div", { class: "hv-empty" }, "Selecione um arquivo local para exibir os bytes."));
        return;
      }
      prepareMatchWindow(first * state.bpr, Math.min(state.bytes.length, last * state.bpr));
      for (let index = first; index < last; index += 1) {
        fragment.append(renderRow(index));
      }
      windowNode.replaceChildren(fragment);
    }

    function renderSoon(force) {
      frameDirty = frameDirty || Boolean(force);
      if (frame) return;
      frame = window.requestAnimationFrame(() => {
        const dirty = frameDirty;
        frameDirty = false;
        renderWindow(dirty);
      });
    }

    viewport.addEventListener("scroll", () => renderSoon(false), { passive: true });

    /* -------------------------------------------------------------- */
    /* Seleção sincronizada                                            */
    /* -------------------------------------------------------------- */

    function ensureVisible(offset) {
      if (!state.bytes.length || !viewport.clientHeight) return;
      const top = Math.floor(offset / state.bpr) * ROW_HEIGHT;
      if (top < viewport.scrollTop) viewport.scrollTop = top;
      else if (top + ROW_HEIGHT > viewport.scrollTop + viewport.clientHeight) {
        viewport.scrollTop = top + ROW_HEIGHT - viewport.clientHeight;
      }
    }

    function setSelection(start, end, scroll) {
      if (!state.bytes.length) return;
      const max = state.bytes.length - 1;
      state.anchor = clamp(Math.floor(start), 0, max);
      state.focus = clamp(Math.floor(end), 0, max);
      state.hasSelection = true;
      updateSelectionInfo();
      updateStructureOverlays();
      renderSoon(true);
      if (scroll) ensureVisible(state.focus);
    }

    function updateSelectionInfo() {
      if (!state.bytes.length) {
        selectionInfo.textContent = "Nenhuma posição selecionada.";
        return;
      }
      const [start, end] = selection();
      const preview = [];
      for (let offset = start; offset <= Math.min(end, start + 15); offset += 1) preview.push(HEX[state.bytes[offset]]);
      const suffix = end > start + 15 ? " …" : "";
      selectionInfo.textContent = `${formatOffset(start, state.base)} – ${formatOffset(end, state.base)} · ${(end - start + 1).toLocaleString("pt-BR")} bytes · ${preview.join(" ")}${suffix}`;
    }

    windowNode.addEventListener("pointerdown", (event) => {
      const cell = event.target.closest(".hv-byte[data-offset]");
      if (!cell || !state.bytes.length || event.button !== 0) return;
      event.preventDefault();
      const offset = Number(cell.dataset.offset);
      state.anchor = offset;
      state.focus = offset;
      state.hasSelection = true;
      state.dragging = true;
      viewport.focus({ preventScroll: true });
      updateSelectionInfo();
      updateStructureOverlays();
      renderSoon(true);
    });
    windowNode.addEventListener("pointerover", (event) => {
      if (!state.dragging) return;
      const cell = event.target.closest(".hv-byte[data-offset]");
      if (cell) setSelection(state.anchor, Number(cell.dataset.offset), false);
    });
    const stopDrag = () => {
      state.dragging = false;
    };
    document.addEventListener("pointerup", stopDrag);
    document.addEventListener("pointercancel", stopDrag);

    viewport.addEventListener("keydown", (event) => {
      if (!state.bytes.length || event.altKey) return;
      let target = null;
      const extend = event.shiftKey;
      const page = Math.max(1, Math.floor(viewport.clientHeight / ROW_HEIGHT) - 1) * state.bpr;
      if ((event.ctrlKey || event.metaKey) && (event.key === "c" || event.key === "C")) {
        event.preventDefault();
        copyHex();
        return;
      }
      if (event.key === "ArrowRight") target = state.focus + 1;
      else if (event.key === "ArrowLeft") target = state.focus - 1;
      else if (event.key === "ArrowDown") target = state.focus + state.bpr;
      else if (event.key === "ArrowUp") target = state.focus - state.bpr;
      else if (event.key === "PageDown") target = state.focus + page;
      else if (event.key === "PageUp") target = state.focus - page;
      else if (event.key === "Home") target = event.ctrlKey || event.metaKey ? 0 : rowStart(state.focus);
      else if (event.key === "End") {
        target = event.ctrlKey || event.metaKey ? state.bytes.length - 1 : Math.min(state.bytes.length - 1, rowStart(state.focus) + state.bpr - 1);
      } else if (event.key === "Escape") {
        event.preventDefault();
        state.anchor = state.focus;
        updateSelectionInfo();
        updateStructureOverlays();
        renderSoon(true);
        return;
      } else return;
      event.preventDefault();
      if (!extend) state.anchor = clamp(target, 0, state.bytes.length - 1);
      setSelection(state.anchor, target, true);
    });

    /* #view-root sobrevive à navegação: o handler precisa ser removido no
       destroy(), senão cada visita deixa um atalho "/" preso no mount. */
    function slashShortcut(event) {
      if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) return;
      if (/^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName)) return;
      event.preventDefault();
      searchInput.focus();
      searchInput.select();
    }
    mount.addEventListener("keydown", slashShortcut);
    searchInput.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        event.preventDefault();
        viewport.focus({ preventScroll: true });
      } else if (event.key === "Enter") {
        event.preventDefault();
        cancel(state.searchTimer);
        /* Busca nova começa na 1ª ocorrência (runSearch já navega até ela);
           com a mesma assinatura, apenas avança/retrocede uma ocorrência. */
        if (state.searchSignature === searchSignature() && state.matches.offsets.length) {
          gotoMatch(enterMatchIndex(state.matchIndex, state.matches.offsets.length, event.shiftKey));
        } else {
          runSearch();
        }
      }
    });

    /* -------------------------------------------------------------- */
    /* Busca por bytes                                                 */
    /* -------------------------------------------------------------- */

    function updateSearchCount() {
      const query = searchInput.value.trim();
      if (!query) {
        searchCount.textContent = "Busca por bytes desativada.";
        searchCount.classList.remove("is-error");
        return;
      }
      const total = state.matches.offsets.length;
      const extra = state.matches.truncated ? "+" : "";
      searchCount.textContent = state.parseError
        ? state.parseError
        : total
          ? `${state.matchIndex + 1} / ${total}${extra} ocorrências`
          : `Nenhuma ocorrência${state.matches.truncated ? " (limite atingido)" : ""}.`;
      searchCount.classList.toggle("is-error", Boolean(state.parseError));
    }

    function scheduleSearch() {
      cancel(state.searchTimer);
      state.searchTimer = later(runSearch, 150);
    }

    function runSearch() {
      const parsed = parseQuery(searchInput.value, modeSelect.value, caseInput.checked);
      state.parseError = parsed.error || "";
      state.searchSignature = searchSignature();
      if (parsed.error) {
        state.matches = { offsets: [], truncated: false };
        state.needleLen = 0;
        state.matchIndex = -1;
      } else {
        state.matches = findAll(state.bytes, parsed.bytes, parsed.ignoreCase);
        state.needleLen = parsed.bytes.length;
        state.matchIndex = state.matches.offsets.length ? 0 : -1;
      }
      updateSearchCount();
      if (state.matchIndex >= 0) gotoMatch(0);
      else {
        updateStructureOverlays();
        renderSoon(true);
      }
    }

    function gotoMatch(index) {
      const offsets = state.matches.offsets;
      if (!offsets.length) return;
      const current = clamp(index, 0, offsets.length - 1);
      state.matchIndex = current;
      const start = offsets[current];
      const end = Math.min(state.bytes.length - 1, start + Math.max(1, state.needleLen) - 1);
      setSelection(start, end, true);
      updateSearchCount();
    }

    /* -------------------------------------------------------------- */
    /* Mapa de estrutura com destaque sincronizado                     */
    /* -------------------------------------------------------------- */

    function buildStructure() {
      segments.length = 0;
      const runs = classifyRuns(state.bytes, MAX_SEGMENTS);
      if (!runs.length) {
        structure.replaceChildren(el("span", { class: "hv-structure-empty" }, "Nenhum byte carregado."));
        return;
      }
      const fragment = document.createDocumentFragment();
      for (const run of runs) {
        const classNames = {
          [KIND.zero]: "hv-seg-zero",
          [KIND.printable]: "hv-seg-printable",
          [KIND.other]: "hv-seg-other",
          [KIND.mixed]: "hv-seg-mixed",
        };
        const overlay = el("span", { class: "hv-seg-overlay" });
        const current = el("span", { class: "hv-seg-current" });
        const node = el(
          "span",
          {
            class: `hv-seg ${classNames[run.kind]}`,
            title: `${formatOffset(run.start)}–${formatOffset(Math.max(run.start, run.end - 1))} · ${run.end - run.start} bytes · ${KIND_LABEL[run.kind]}`,
            onClick: () => {
              if (run.end > run.start) setSelection(run.start, run.end - 1, true);
            },
          },
          overlay,
          current,
        );
        node.style.flexGrow = String(run.end - run.start);
        fragment.append(node);
        segments.push({ node, overlay, current, start: run.start, end: run.end });
      }
      structure.replaceChildren(fragment);
      updateStructureOverlays();
    }

    function setOverlay(node, from, to, segment) {
      const size = segment.end - segment.start;
      const begin = Math.max(from, segment.start);
      const finish = Math.min(to + 1, segment.end);
      if (finish <= begin) {
        node.style.display = "none";
        return;
      }
      node.style.display = "block";
      node.style.left = `${((begin - segment.start) / size) * 100}%`;
      node.style.width = `${((finish - begin) / size) * 100}%`;
    }

    function updateStructureOverlays() {
      if (!segments.length) return;
      const [start, end] = selection();
      const hasSelection = state.hasSelection && Boolean(state.bytes.length);
      const matchStart = state.matchIndex >= 0 && state.matches.offsets.length ? state.matches.offsets[state.matchIndex] : -1;
      const matchEnd = matchStart >= 0 ? matchStart + Math.max(1, state.needleLen) - 1 : -1;
      for (const segment of segments) {
        setOverlay(segment.overlay, start, end, segment);
        if (!hasSelection) segment.overlay.style.display = "none";
        if (matchStart >= 0) setOverlay(segment.current, matchStart, matchEnd, segment);
        else segment.current.style.display = "none";
      }
    }

    /* -------------------------------------------------------------- */
    /* Cópia com feedback (Clipboard API + fallback local)             */
    /* -------------------------------------------------------------- */

    function copyText(value, success) {
      if (!value) {
        message("Nada para copiar.", true);
        return;
      }
      const finish = (ok) => message(ok ? success : "Cópia automática indisponível — selecione o texto manualmente.", !ok);
      if (root.navigator && root.navigator.clipboard && typeof root.navigator.clipboard.writeText === "function") {
        root.navigator.clipboard.writeText(value).then(() => finish(true), () => fallback());
      } else {
        fallback();
      }
      function fallback() {
        const area = el("textarea", { class: "hv-clipboard", readonly: true, "aria-hidden": "true" });
        area.value = value;
        document.body.append(area);
        let ok = false;
        try {
          area.focus();
          area.select();
          ok = document.execCommand("copy");
        } catch (error) {
          ok = false;
        }
        area.remove();
        finish(ok);
      }
    }

    function selectedBytes() {
      if (!state.bytes.length) return new Uint8Array(0);
      const [start, end] = selection();
      return state.bytes.subarray(start, end + 1);
    }

    function copyOffset() {
      if (!state.bytes.length) return message("Carregue um arquivo antes de copiar.", true);
      copyText(formatOffset(state.focus, state.base), "Offset copiado.");
    }

    function copyHex() {
      const bytes = selectedBytes();
      if (!bytes.length) return message("Carregue um arquivo antes de copiar.", true);
      copyText(Array.from(bytes, (byte) => HEX[byte]).join(" "), "Hexadecimal copiado.");
    }

    function copyAscii() {
      const bytes = selectedBytes();
      if (!bytes.length) return message("Carregue um arquivo antes de copiar.", true);
      copyText(Array.from(bytes, (byte) => ASCII[byte]).join(""), "Texto ASCII copiado.");
    }

    function updateMeta() {
      meta.textContent = state.bytes.length
        ? `${state.name} · ${state.bytes.length.toLocaleString("pt-BR")} bytes · ${rowCount().toLocaleString("pt-BR")} ${rowCount() === 1 ? "linha" : "linhas"} · ${state.bpr} bytes por linha`
        : "Nenhum arquivo carregado.";
    }

    updateMeta();
    renderSoon(true);

    function destroy() {
      state.destroyed = true;
      cancel(state.searchTimer);
      for (const id of timers) window.clearTimeout(id);
      timers.clear();
      if (frame) window.cancelAnimationFrame(frame);
      document.removeEventListener("pointerup", stopDrag);
      document.removeEventListener("pointercancel", stopDrag);
      mount.removeEventListener("keydown", slashShortcut);
    }

    if (Array.isArray(G.cleanupFns)) G.cleanupFns.push(destroy);
    return destroy;
  }

  const api = {
    ROW_HEIGHT,
    MAX_MATCHES,
    KIND,
    formatOffset,
    parseQuery,
    parseHex,
    parseAscii,
    findAll,
    classifyRuns,
    enterMatchIndex,
    render: renderHexView,
  };

  G.hexview = api;
  G.views.hexview = renderHexView;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof window !== "undefined" ? window : globalThis);
