"use strict";

/* Tela Inventário de endpoints — análise offline de exports osquery/Fleet.
 *
 * O analista cola o export (JSON do Fleet, snapshot do osqueryi ou log de
 * resultados do osqueryd em JSON Lines). Nada é coletado: o texto vai no
 * corpo de POST /api/endpoint/* e o servidor nunca abre um caminho nem
 * contata um host. A resposta é mostrada como texto (textContent). Os
 * caminhos abaixo são literais e completos: a montagem por concatenação
 * quebra tests/test_e2e.py::test_every_api_path_called_by_the_interface_has_a_route.
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const { el, api, pageHeader, panel, tabs, inlineError } = G;

  const ROUTES = Object.freeze({
    inventory: "/api/endpoint/inventory",
    validate: "/api/endpoint/validate",
    classify: "/api/endpoint/classify",
    correlate: "/api/endpoint/correlate",
    explain: "/api/endpoint/explain",
    exported: "/api/endpoint/export",
    report: "/api/endpoint/report",
    index: "/api/endpoint/index",
    integrity: "/api/endpoint/integrity",
    compare: "/api/endpoint/compare",
    changes: "/api/endpoint/detect-changes",
    track: "/api/endpoint/track",
  });

  const OPS = Object.freeze([
    { key: "inventory", label: "Inventário" },
    { key: "validate", label: "Validação" },
    { key: "classify", label: "Classificação" },
    { key: "correlate", label: "Correlação" },
    { key: "explain", label: "Explicação" },
    { key: "exported", label: "Exportação" },
    { key: "report", label: "Relatório" },
    { key: "index", label: "Índice" },
    { key: "integrity", label: "Integridade" },
    { key: "compare", label: "Comparação", pair: true },
    { key: "changes", label: "Mudanças", pair: true },
    { key: "track", label: "Rastreio", pair: true },
  ]);
  const FORMATS = Object.freeze(["json", "jsonl", "csv", "markdown", "html"]);

  function renderEndpoint(root) {
    let active = OPS[0];
    const current = el("textarea", {
      class: "input", rows: 12, spellcheck: "false",
      placeholder: "{\"hosts\": [...]} do Fleet, {\"tables\": {...}} do osqueryi ou log JSON Lines do osqueryd",
      "aria-label": "Export de endpoints",
    });
    const previous = el("textarea", {
      class: "input", rows: 8, spellcheck: "false",
      placeholder: "Export anterior (comparação, mudanças e rastreio)",
      "aria-label": "Export anterior de endpoints",
    });
    const format = el("select", { class: "input", "aria-label": "Formato de exportação" },
      ...FORMATS.map((value) => el("option", { value }, value)));
    const digest = el("input", {
      class: "input", spellcheck: "false",
      placeholder: "head (texto) ou item_digests (lista JSON) de uma análise anterior",
      "aria-label": "Digest declarado",
    });
    const output = el("pre", { class: "output" });
    const status = el("div");
    const tabHost = el("div");
    const previousRow = el("label", {}, "Export anterior", previous);
    const formatRow = el("label", {}, "Formato", format);
    const digestRow = el("label", {}, "Digest declarado (opcional)", digest);

    function sync() {
      previousRow.hidden = !active.pair;
      formatRow.hidden = active.key !== "exported";
      digestRow.hidden = active.key !== "integrity";
      tabHost.replaceChildren(tabs({
        items: OPS.map((op) => ({ key: op.key, label: op.label })),
        active: active.key,
        onSelect: (key) => {
          active = OPS.find((op) => op.key === key) || OPS[0];
          output.textContent = "";
          status.replaceChildren();
          sync();
        },
      }));
    }

    async function submit(event) {
      event.preventDefault();
      status.replaceChildren();
      output.textContent = "";
      if (!current.value.trim() || (active.pair && !previous.value.trim())) {
        status.replaceChildren(inlineError(active.pair
          ? "Cole os dois exports: o anterior e o atual."
          : "Cole um export do osquery ou do Fleet."));
        return;
      }
      const payload = active.pair
        ? { left: previous.value, right: current.value }
        : { export: current.value };
      if (active.key === "exported") payload.format = format.value;
      if (active.key === "integrity" && digest.value.trim()) {
        const text = digest.value.trim();
        if (text.startsWith("[")) {
          try {
            payload.declared_digest = JSON.parse(text);
          } catch (_error) {
            status.replaceChildren(inlineError("A lista de digests não é JSON válido."));
            return;
          }
        } else {
          payload.declared_digest = text;
        }
      }
      try {
        const result = await api(ROUTES[active.key], { method: "POST", body: JSON.stringify(payload) });
        output.textContent = active.key === "exported" && result && typeof result.content === "string"
          ? result.content
          : JSON.stringify(result, null, 2);
      } catch (error) {
        status.replaceChildren(inlineError(String(error && error.message ? error.message : error)));
      }
    }

    const form = el("form", { onSubmit: submit },
      el("label", {}, "Export atual", current),
      previousRow,
      formatRow,
      digestRow,
      el("button", { class: "button button-primary", type: "submit" }, "Analisar"));
    sync();
    root.replaceChildren(
      pageHeader({ title: "Inventário de endpoints" }),
      panel({ eyebrow: "ANÁLISE", title: "Operação", caption: "Somente leitura; nenhum host é contatado" },
        tabHost, form, status),
      panel({ eyebrow: "RESULTADO", title: "Saída" }, output),
    );
  }

  G.views.endpoint = renderEndpoint;
})();
