"use strict";

/* Tela de séries — uma única tela para as rotas somente leitura sob
 * /api/series/*.
 *
 * A fonte é sempre um objeto JSON desta sessão: o analista informa o corpo
 * documentado da rota (campos conhecidos, validados pela API) e o cliente
 * projeta o relatório antes de tocar no DOM, usando apenas uma lista fechada
 * de campos. Nada de comandos, caminhos, segredos ou atribuição aparece na
 * tela. A API permanece a única autoridade sobre o que é aceito.
 *
 * Regras do arquivo: JavaScript clássico em window.GARBAGE, IIFE, sem módulos
 * ES, sem rede externa, sem HTML cru, sem interpretação de texto recebido e
 * sem CSS novo. Os caminhos abaixo são literais e completos — a montagem por
 * concatenação quebra os testes de superfície da API.
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const {
    el, api, toast, pageHeader, panel, badge, table, kvList,
    loadingBlock, inlineError, tabs, formatNumber,
  } = G;

  const ROUTES = Object.freeze({
    inventory: "/api/series/inventory",
    validate: "/api/series/validate",
    classify: "/api/series/classify",
    explain: "/api/series/explain",
    exported: "/api/series/export",
    report: "/api/series/report",
    integrity: "/api/series/integrity",
    index: "/api/series/index",
    watch: "/api/series/watch",
  });

  const OPS = Object.freeze([
    { key: "inventory", label: "Inventário", caption: "Catálogo estável e deduplicado." },
    { key: "validate", label: "Validação", caption: "Questões e códigos por registro." },
    { key: "classify", label: "Classificação", caption: "Padrões como pista, nunca causa." },
    { key: "explain", label: "Explicação", caption: "Afirmações com origem declarada." },
    { key: "exported", label: "Exportação", caption: "Resumo do formato gerado." },
    { key: "report", label: "Relatório", caption: "Seções consolidadas da série." },
    { key: "integrity", label: "Integridade", caption: "Encadeamento e divergências." },
    { key: "index", label: "Índice", caption: "Chaves e consultas consultáveis." },
    { key: "watch", label: "Acompanhamento", caption: "Linha de base e mudanças." },
  ]);

  /* Lista fechada: se um campo não está aqui, ele não chega ao documento. */
  const FIELDS = Object.freeze([
    "key", "kind", "label", "code", "field", "subject", "message", "severity",
    "category", "valid", "status", "state", "summary", "totals", "counts",
    "notes", "issues", "records", "items", "entries", "series", "series_id",
    "entry_id", "series_key", "signature", "provenance", "provenance_id",
    "event_count", "native_ids", "content_hashes", "timestamps",
    "first_timestamp", "last_timestamp", "dated", "undated", "catalog",
    "duplicates", "by_id", "provenance_systems", "identity", "digest", "head",
    "classification", "class", "reason_codes", "reason_code", "reasons",
    "evidence", "evidence_refs", "confidence", "annotations", "statements",
    "sections", "format", "version", "order", "schema", "truncated", "count",
    "total", "section", "checks", "changes", "links", "results", "added",
    "removed", "baseline", "current", "snapshot", "limit", "offset", "before",
    "after", "value", "index", "index_version", "entries_reported", "content",
    "report",
  ]);
  const ALLOWED = new Set(FIELDS);
  const LISTS = Object.freeze([
    "catalog", "series", "undated", "records", "items", "entries", "issues",
    "notes", "reason_codes", "reasons", "checks", "changes", "statements",
    "sections", "links", "results", "evidence", "evidence_refs", "added",
    "removed", "duplicates", "provenance_systems", "keys", "verdicts",
  ]);
  const SUMMARY = Object.freeze([
    "valid", "summary", "totals", "counts", "format", "version", "order",
    "digest", "schema", "truncated", "count", "total", "classification",
    "class", "status", "state", "event_count", "entries_reported",
    "index_version", "confidence", "limit", "offset",
  ]);
  const MAX_ROWS = 80;
  const MAX_COLUMNS = 7;
  const MAX_CHARS = 200;
  const MAX_CONTENT_CHARS = 20000;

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
      return {
        field,
        rows,
        total: value.length,
        scalars: value.filter((item) => !isRecord(item)).slice(0, MAX_ROWS),
      };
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
      nodes.push(
        el(
          "p",
          { class: "tool-limit" },
          `Exibindo ${formatNumber(found.rows.length)} de ${formatNumber(found.total)} registros.`,
        ),
      );
    }
    return nodes;
  }

  function resultPanel(op, data) {
    const parts = [];
    if (typeof data === "string") {
      parts.push(el("pre", { class: "code-block", tabindex: "0" }, data));
      return panel({ eyebrow: "RESULTADO", title: op.label, caption: op.caption }, ...parts);
    }
    if (!isRecord(data)) {
      parts.push(el("p", {}, project(data)));
      return panel({ eyebrow: "RESULTADO", title: op.label, caption: op.caption }, ...parts);
    }
    if (typeof data.content === "string" && data.content) {
      const text = data.content.slice(0, MAX_CONTENT_CHARS);
      parts.push(el("pre", { class: "code-block", tabindex: "0" }, text));
      if (data.content.length > text.length) {
        parts.push(
          el("p", { class: "tool-limit" }, `Conteúdo limitado a ${formatNumber(MAX_CONTENT_CHARS)} caracteres.`),
        );
      }
    }
    if (typeof data.valid === "boolean") {
      parts.push(
        el("p", {}, badge(data.valid ? "Sem questões" : "Com questões", data.valid ? "success" : "warning")),
      );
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
    if (!parts.length) {
      parts.push(el("p", { class: "panel-empty" }, "A resposta não trouxe campos exibíveis."));
    }
    parts.push(
      el(
        "p",
        { class: "tool-limit" },
        "Somente dados fornecidos nesta sessão; nenhum comando é executado e nada é inferido sobre identidades.",
      ),
    );
    return panel({ eyebrow: "RESULTADO", title: op.label, caption: op.caption }, ...parts);
  }

  function parseBody(raw) {
    const text = String(raw || "").trim();
    if (!text) throw new Error("Informe o corpo da consulta como JSON.");
    let body;
    try {
      body = JSON.parse(text);
    } catch (error) {
      throw new Error("O JSON do corpo é inválido.");
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new Error("O corpo deve ser um objeto JSON.");
    }
    return body;
  }

  const DEFAULT_BODY = [
    "{",
    '  "source": [',
    '    {"timestamp": "2026-01-01T00:00:00Z", "event_id": "e1", "provenance": "local"}',
    "  ]",
    "}",
  ].join("\n");

  function renderSeries(root) {
    let active = "inventory";
    const output = el("div");
    const bodyInput = el("textarea", {
      class: "input",
      rows: "8",
      spellcheck: "false",
      placeholder: '{"source": [eventos]}',
      "aria-label": "Corpo da consulta de séries",
    });
    bodyInput.value = DEFAULT_BODY;

    const caption = el("p", { class: "tool-limit" }, OPS[0].caption);
    const tabHost = el("div");

    function syncTabs() {
      const op = OPS.find((item) => item.key === active) || OPS[0];
      tabHost.replaceChildren(
        tabs({
          items: OPS.map((item) => ({ key: item.key, label: item.label })),
          active,
          onSelect: (key) => {
            active = key;
            syncTabs();
          },
        }),
      );
      caption.textContent = `${op.caption} Envie somente os campos documentados da rota.`;
    }

    async function run(event) {
      event.preventDefault();
      output.replaceChildren(loadingBlock("Consultando…"));
      try {
        const body = parseBody(bodyInput.value);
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
      el("span", { class: "field-label" }, "Corpo da consulta (JSON)"),
      bodyInput,
      caption,
      el("button", { class: "button button-primary", type: "submit" }, "Executar"),
    );

    root.replaceChildren(
      pageHeader({ title: "Séries temporais" }),
      panel({ eyebrow: "CONSULTA", title: "Operação", caption: "Somente leitura" }, tabHost, form),
      output,
    );
    syncTabs();
  }

  G.views.series = renderSeries;
})();
