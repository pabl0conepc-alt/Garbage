"use strict";

/* Fábrica das telas dos domínios offline do backlog (endpoint, banco, ...).
 *
 * Cada domínio tem doze operações sobre um export colado pelo analista. O
 * texto vai no corpo de POST e a resposta é mostrada com textContent, sem
 * HTML cru. As rotas ficam literais em cada views-<domínio>.js: montar o
 * caminho por concatenação quebra
 * tests/test_e2e.py::test_every_api_path_called_by_the_interface_has_a_route.
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const { el, api, pageHeader, panel, tabs, inlineError } = G;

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
  // Binary domains travel as base64 in a 6 MiB body: about 4.4 MiB of image.
  const MAX_BINARY_BYTES = 4 * 1024 * 1024 + 400 * 1024;

  function readBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(",", 2)[1] || "");
      reader.onerror = () => reject(reader.error || new Error("leitura do arquivo falhou"));
      reader.readAsDataURL(file);
    });
  }

  function render(config, root) {
    const ROUTES = config.routes;
    let active = OPS[0];
    const binary = Boolean(config.binary);
    const current = binary
      ? el("input", { class: "input", type: "file", "aria-label": config.inputLabel })
      : el("textarea", {
        class: "input", rows: 12, spellcheck: "false",
        placeholder: config.placeholder,
        "aria-label": config.inputLabel,
      });
    const previous = binary
      ? el("input", { class: "input", type: "file", "aria-label": config.inputLabel + " (anterior)" })
      : el("textarea", {
        class: "input", rows: 8, spellcheck: "false",
        placeholder: "Export anterior (comparação, mudanças e rastreio)",
        "aria-label": config.inputLabel + " (anterior)",
      });
    const filled = (input) => (binary ? Boolean(input.files && input.files.length) : Boolean(input.value.trim()));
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
    const previousRow = el("label", {}, binary ? "Imagem anterior" : "Export anterior", previous);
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
      if (!filled(current) || (active.pair && !filled(previous))) {
        status.replaceChildren(inlineError(active.pair
          ? (binary ? "Escolha as duas imagens: a anterior e a atual." : "Cole os dois exports: o anterior e o atual.")
          : config.missingMessage));
        return;
      }
      let payload;
      if (binary) {
        const files = active.pair ? [previous.files[0], current.files[0]] : [current.files[0]];
        if (files.some((file) => file.size > MAX_BINARY_BYTES)) {
          status.replaceChildren(inlineError("Imagem acima de 4,4 MiB: use a biblioteca Python localmente."));
          return;
        }
        const encoded = await Promise.all(files.map(readBase64));
        payload = active.pair ? { left_b64: encoded[0], right_b64: encoded[1] } : { image_b64: encoded[0] };
      } else {
        payload = active.pair
          ? { left: previous.value, right: current.value }
          : { export: current.value };
      }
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
      el("label", {}, binary ? "Imagem atual" : "Export atual", current),
      previousRow,
      formatRow,
      digestRow,
      el("button", { class: "button button-primary", type: "submit" }, "Analisar"));
    sync();
    root.replaceChildren(
      pageHeader({ title: config.title }),
      panel({ eyebrow: "ANÁLISE", title: "Operação", caption: config.caption },
        tabHost, form, status),
      panel({ eyebrow: "RESULTADO", title: "Saída" }, output),
    );
  }

  G.offlineDomainView = function offlineDomainView(config) {
    return (root) => render(config, root);
  };
})();
