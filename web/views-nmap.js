/* Offline Nmap XML view: read-only, analyst-supplied exports only. */
(function () {
  "use strict";
  const G = window.GARBAGE;
  if (!G) return;
  const ROUTES = [
    "inventory", "validate", "classify", "correlate", "explain",
    "export", "report", "index", "integrity", "compare", "detect-changes", "track"
  ];
  const ONE = new Set(["inventory", "validate", "classify", "correlate", "explain", "export", "report", "index", "integrity"]);
  const view = G.el("section", { class: "view" });
  const title = G.el("h2", {}, "Nmap — análise offline");
  const note = G.el("p", {}, "Cole um export XML do Nmap fornecido pelo analista. Nenhum scan é executado.");
  const tabs = G.el("div", { class: "tabs" });
  const body = G.el("textarea", { rows: 12, placeholder: "<nmaprun>...</nmaprun>" });
  const right = G.el("textarea", { rows: 6, placeholder: "XML anterior (compare/detect/track)" });
  const format = G.el("select", {}, ...["json", "jsonl", "csv", "markdown", "html"].map((v) => G.el("option", { value: v }, v)));
  const run = G.el("button", {}, "Analisar");
  const out = G.el("pre", { class: "output" });
  view.append(title, note, tabs, body, right, format, run, out);

  let current = ROUTES[0];
  ROUTES.forEach((name) => {
    const button = G.el("button", { type: "button" }, name);
    button.addEventListener("click", () => {
      current = name;
      out.textContent = "";
    });
    tabs.append(button);
  });

  run.addEventListener("click", async () => {
    const payload = ONE.has(current)
      ? { xml: body.value }
      : { left: right.value || body.value, right: body.value };
    if (current === "export") payload.format = format.value;
    try {
      const response = await G.api(`/api/nmap/${current}`, { method: "POST", body: JSON.stringify(payload) });
      out.textContent = JSON.stringify(response, null, 2);
    } catch (error) {
      out.textContent = String(error && error.message ? error.message : error);
    }
  });

  G.views = G.views || {};
  G.views.nmap = view;
  if (G.registerView) G.registerView("nmap", view);
})();
