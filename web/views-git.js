"use strict";

/* Tela Git — uma única tela para as rotas somente leitura sob /api/git/*.
 *
 * A fonte é sempre um objeto JSON desta sessão, com objects/refs/packed_refs
 * e packs; os bytes de objects e packs seguem em base64 estrito. Cada
 * operação envia um corpo pequeno e recebe um relatório determinístico; o
 * cliente projeta esse relatório antes de tocar no DOM, usando apenas uma
 * lista de campos conhecidos. Nada de conteúdo bruto, bytes, segredos ou
 * identidades inferidas aparece na tela.
 *
 * Regras do arquivo: JavaScript clássico em window.GARBAGE, IIFE, sem módulos
 * ES, sem rede externa, sem HTML cru, sem interpretação de texto recebido e
 * sem CSS novo. Os caminhos abaixo são literais e completos — a montagem por
 * concatenação quebra tests/test_e2e.py::test_every_api_path_called...
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const {
    el, api, toast, pageHeader, panel, badge, table, kvList,
    loadingBlock, inlineError, tabs, formatNumber,
  } = G;

  const ROUTES = Object.freeze({
    inventory: "/api/git/inventory",
    validate: "/api/git/validate",
    compare: "/api/git/compare",
    integrity: "/api/git/integrity",
    explain: "/api/git/explain",
    exported: "/api/git/export",
    report: "/api/git/report",
    index: "/api/git/index",
    track: "/api/git/track",
  });

  const OPS = Object.freeze([
    { key: "inventory", label: "Inventário", caption: "Catálogo estável de objetos, refs e packs." },
    { key: "validate", label: "Validação", caption: "Esquema e questões por registro." },
    { key: "compare", label: "Comparação", caption: "Duas fontes, sem inferir identidades." },
    { key: "integrity", label: "Integridade", caption: "Verificação de objetos e refs." },
    { key: "explain", label: "Explicação", caption: "Afirmações e códigos estáveis." },
    { key: "exported", label: "Exportação", caption: "Resumo do pacote produzido." },
    { key: "report", label: "Relatório", caption: "Seções consolidadas." },
    { key: "index", label: "Índice", caption: "Chaves e mapas consultáveis." },
    { key: "track", label: "Rastreio", caption: "Verificações e mudanças." },
  ]);

  /* Lista fechada: se um campo não está aqui, ele não chega ao documento. */
  const FIELDS = Object.freeze([
    "key", "kind", "label", "oid", "object_type", "size", "payload_size",
    "name", "target", "targets", "symbolic", "sources", "source", "field",
    "object_ids", "provenance", "reason_codes", "reason_code", "category",
    "detail", "identity", "ref", "from", "to", "verdict", "status", "state",
    "valid", "code", "subject", "message", "severity", "summary", "totals",
    "verdicts", "counts", "format", "version", "order", "digest", "schema",
    "truncated", "count", "total", "section", "sections", "statements",
    "checks", "changes", "links", "results", "issues", "notes", "records",
    "items", "entries", "objects", "refs", "packs", "catalog", "keys",
    "value", "before", "after", "index", "entries_reported", "index_version",
  ]);
  const ALLOWED = new Set(FIELDS);
  const LISTS = Object.freeze([
    "catalog", "objects", "refs", "packs", "records", "items", "entries",
    "categories", "checks", "changes", "statements", "sections", "links",
    "results", "issues", "notes", "keys", "verdicts",
  ]);
  const SUMMARY = Object.freeze([
    "valid", "summary", "totals", "verdicts", "counts", "format", "version",
    "order", "digest", "schema", "truncated", "count", "total",
    "entries_reported", "index_version",
  ]);
  const MAX_ROWS = 80;
  const MAX_COLUMNS = 7;
  const MAX_CHARS = 200;

  function clip(value, limit = MAX_CHARS) {
    const text = String(value).replace(/\s+/g, " ").trim();
    return text.length > limit ? `${text.slice(0, limit)}…` : text;
  }

  function project(value, depth = 0) {
    if (value === null || value === undefined || value === "") return "—";
    if (typeof value === "boolean") return value ? "sim" : "não";
    if (typeof value === "number") return Number.isFinite(value) ? formatNumber(value) : "—";
    if (typeof value === "string") return clip(value);
    if (depth >= 2) return "…";
    if (Array.isArray(value)) {
      return value.slice(0, 8).map((item) => project(item, depth + 1)).join(" · ") || "—";
    }
    if (typeof value === "object") {
      const pairs = Object.entries(value)
        .filter(([field]) => ALLOWED.has(field))
        .slice(0, 8)
        .map(([field, item]) => `${clip(field, 32)}: ${project(item, depth + 1)}`);
      return pairs.join(" · ") || "—";
    }
    return clip(String(value));
  }

  function summaryPairs(payload) {
    if (!payload || typeof payload !== "object") return [];
    const pairs = [];
    for (const field of SUMMARY) {
      if (!Object.prototype.hasOwnProperty.call(payload, field)) continue;
      const value = payload[field];
      if (value && typeof value === "object" && !Array.isArray(value)) {
        for (const [name, item] of Object.entries(value).slice(0, 12)) {
          if (!/^[a-z][a-z0-9_]{0,47}$/.test(name)) continue;
          pairs.push([`${field}.${name}`, project(item)]);
        }
      } else {
        pairs.push([field, project(value)]);
      }
    }
    return pairs;
  }

  function isRecord(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value);
  }

  function recordsOf(payload) {
    if (!isRecord(payload)) return null;
    for (const field of LISTS) {
      const value = payload[field];
      if (!Array.isArray(value)) continue;
      const rows = value.filter(isRecord).slice(0, MAX_ROWS);
      return { field, rows, total: value.length, scalars: value.filter((item) => !isRecord(item)).slice(0, MAX_ROWS) };
    }
    return null;
  }

  function scalarLists(payload, skip) {
    if (!isRecord(payload)) return [];
    const found = [];
    for (const field of LISTS) {
      if (field === skip || !Array.isArray(payload[field])) continue;
      const scalars = payload[field].filter((item) => !isRecord(item)).slice(0, MAX_ROWS);
      if (scalars.length) found.push({ field, scalars });
    }
    return found.slice(0, 4);
  }

  function columnsFor(rows) {
    const present = new Set();
    for (const row of rows) {
      for (const field of Object.keys(row)) {
        if (ALLOWED.has(field)) present.add(field);
      }
    }
    return FIELDS.filter((field) => present.has(field)).slice(0, MAX_COLUMNS);
  }

  function recordTable(found) {
    const columns = columnsFor(found.rows);
    if (!columns.length) return null;
    const nodes = [
      el("h3", {}, `Registros · ${found.field} (${formatNumber(found.total)})`),
      table({
        columns: columns.map((field) => ({
          label: field.replace(/_/g, " ").toLocaleUpperCase("pt-BR"),
          render: (row) => project(row[field]),
        })),
        rows: found.rows,
        emptyMessage: "Nenhum registro.",
      }),
    ];
    if (found.total > found.rows.length) {
      nodes.push(el("p", { class: "tool-limit" }, `Exibindo ${formatNumber(found.rows.length)} de ${formatNumber(found.total)} registros.`));
    }
    return nodes;
  }

  function resultPanel(op, data) {
    const parts = [];
    if (!isRecord(data)) {
      parts.push(el("p", {}, project(data)));
      return panel({ eyebrow: "RESULTADO", title: op.label, caption: op.caption }, ...parts);
    }
    if (typeof data.valid === "boolean") {
      parts.push(el("p", {}, badge(data.valid ? "Sem questões" : "Com questões", data.valid ? "success" : "warning")));
    }
    const pairs = summaryPairs(data);
    if (pairs.length) parts.push(kvList(pairs));
    const found = recordsOf(data);
    if (found) {
      const rendered = recordTable(found);
      if (rendered) parts.push(...rendered);
    }
    const lists = [];
    if (found && found.scalars.length) lists.push({ field: found.field, scalars: found.scalars });
    for (const item of scalarLists(data, found && found.field)) lists.push(item);
    for (const item of lists) {
      parts.push(el("h3", {}, `${item.field} (${formatNumber(item.scalars.length)})`));
      parts.push(el("ul", { class: "plain-list" }, ...item.scalars.map((entry) => el("li", {}, project(entry)))));
    }
    if (!parts.length) parts.push(el("p", { class: "panel-empty" }, "A resposta não trouxe campos exibíveis."));
    parts.push(el("p", { class: "tool-limit" }, "Somente dados fornecidos nesta sessão; nenhum comando é executado e nenhuma identidade é inferida."));
    return panel({ eyebrow: "RESULTADO", title: op.label, caption: op.caption }, ...parts);
  }

  function parseSource(raw) {
    const value = String(raw || "").trim();
    if (!value) throw new Error("Informe a fonte como JSON.");
    let source;
    try {
      source = JSON.parse(value);
    } catch (error) {
      throw new Error("O JSON da fonte é inválido.");
    }
    if (!source || typeof source !== "object" || Array.isArray(source)) {
      throw new Error("A fonte deve ser um objeto JSON.");
    }
    return source;
  }

  function renderGit(root) {
    let active = "inventory";
    const output = el("div");
    const sourceInput = el("textarea", {
      class: "input",
      rows: "5",
      spellcheck: "false",
      placeholder: '{"objects": {}, "refs": {}, "packed_refs": null, "packs": {}}',
      "aria-label": "Fonte Git",
    });
    const modeWrap = el("div", { hidden: true });
    const modeInput = el(
      "select",
      { class: "input", "aria-label": "Modo de comparação" },
      el("option", { value: "diff" }, "Diferenças"),
      el("option", { value: "changes" }, "Mudanças"),
      el("option", { value: "correlate" }, "Correlação"),
    );
    modeWrap.append(el("span", { class: "field-label" }, "Modo"), modeInput);
    const otherWrap = el("div", { hidden: true });
    const otherInput = el("textarea", {
      class: "input",
      rows: "5",
      spellcheck: "false",
      placeholder: "Segunda fonte, no mesmo formato",
      "aria-label": "Segunda fonte Git",
    });
    otherWrap.append(el("span", { class: "field-label" }, "Segunda fonte"), otherInput);

    const caption = el("p", { class: "tool-limit" }, OPS[0].caption);
    const tabHost = el("div");

    function syncTabs() {
      const op = OPS.find((item) => item.key === active) || OPS[0];
      tabHost.replaceChildren(tabs({
        items: OPS.map((item) => ({ key: item.key, label: item.label })),
        active,
        onSelect: (key) => {
          active = key;
          syncTabs();
        },
      }));
      caption.textContent = op.caption;
      modeWrap.hidden = active !== "compare";
      otherWrap.hidden = active !== "compare" || modeInput.value === "correlate";
    }

    modeInput.addEventListener("change", () => {
      otherWrap.hidden = modeInput.value === "correlate";
    });

    async function run(event) {
      event.preventDefault();
      output.replaceChildren(loadingBlock("Consultando…"));
      try {
        const source = parseSource(sourceInput.value);
        let body;
        if (active === "compare") {
          body = { before: source };
          if (modeInput.value !== "correlate") body.after = parseSource(otherInput.value);
          if (modeInput.value !== "diff") body.mode = modeInput.value;
        } else if (active === "track") {
          body = { snapshots: [source] };
        } else {
          body = { source };
        }
        const data = await api(ROUTES[active], { method: "POST", body: JSON.stringify(body) });
        const op = OPS.find((item) => item.key === active) || OPS[0];
        output.replaceChildren(resultPanel(op, data));
        toast(`${op.label} concluída.`);
      } catch (error) {
        output.replaceChildren(inlineError(error.message || "A consulta falhou."));
      }
    }

    const form = el(
      "form",
      { class: "query-panel watch-form", onSubmit: run },
      el("span", { class: "field-label" }, "Fonte Git"),
      sourceInput,
      modeWrap,
      otherWrap,
      caption,
      el("button", { class: "button button-primary", type: "submit" }, "Executar"),
    );

    root.replaceChildren(
      pageHeader({ title: "Git e histórico" }),
      panel({ eyebrow: "CONSULTA", title: "Operação", caption: "Somente leitura" }, tabHost, form),
      output,
    );
    syncTabs();
  }

  G.views.git = renderGit;
  G.views.gitHistory = renderGit;
})();
