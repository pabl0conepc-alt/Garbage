"use strict";

/* Tela Nmap — análise offline de um export XML fornecido pelo analista.
 *
 * Nenhum scan é executado: o XML vai no corpo de POST /api/nmap/*, e o
 * servidor nunca abre um caminho. A resposta é mostrada como texto
 * (textContent), sem HTML cru. Os caminhos abaixo são literais e completos:
 * a montagem por concatenação quebra
 * tests/test_e2e.py::test_every_api_path_called_by_the_interface_has_a_route.
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const { el, api, pageHeader, panel, tabs, inlineError } = G;

  const ROUTES = Object.freeze({
    inventory: "/api/nmap/inventory",
    validate: "/api/nmap/validate",
    classify: "/api/nmap/classify",
    correlate: "/api/nmap/correlate",
    explain: "/api/nmap/explain",
    exported: "/api/nmap/export",
    report: "/api/nmap/report",
    index: "/api/nmap/index",
    integrity: "/api/nmap/integrity",
    compare: "/api/nmap/compare",
    changes: "/api/nmap/detect-changes",
    track: "/api/nmap/track",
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

  function renderNmap(root) {
    let active = OPS[0];
    const current = el("textarea", {
      class: "input", rows: 12, spellcheck: "false",
      placeholder: "<nmaprun>…</nmaprun> (saída de nmap -oX)",
      "aria-label": "XML do Nmap",
    });
    const previous = el("textarea", {
      class: "input", rows: 8, spellcheck: "false",
      placeholder: "XML anterior (comparação, mudanças e rastreio)",
      "aria-label": "XML anterior do Nmap",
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
    const previousRow = el("label", {}, "XML anterior", previous);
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
          ? "Cole os dois exports XML: o anterior e o atual."
          : "Cole um export XML do Nmap."));
        return;
      }
      const payload = active.pair
        ? { left: previous.value, right: current.value }
        : { xml: current.value };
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
      el("label", {}, "XML atual", current),
      previousRow,
      formatRow,
      digestRow,
      el("button", { class: "button button-primary", type: "submit" }, "Analisar"));
    sync();
    root.replaceChildren(
      pageHeader({ title: "Nmap offline" }),
      panel({ eyebrow: "ANÁLISE", title: "Operação", caption: "Somente leitura; nenhum scan" }, tabHost, form, status),
      panel({ eyebrow: "RESULTADO", title: "Saída" }, output),
    );
  }

  G.views.nmap = renderNmap;
})();
