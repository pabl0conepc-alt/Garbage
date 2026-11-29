"use strict";

/* Operational entry points for backend features that had no web route:
   cancelling intel runs, CTI push history, ATT&CK catalog search, image
   evidence previews and live-check detail. All data comes from the local API. */

(function () {
  const G = window.GARBAGE;
  const {
    el, api, toast, pageHeader, panel, table, badge, loadingBlock,
    inlineError, formatDate, formatNumber,
  } = G;
  /* Cada busca recebe um número de sequência; respostas antigas são
     descartadas para não sobrescrever o resultado mais recente. */
  let attackSeq = 0;
  let pushesSeq = 0;
  let checksSeq = 0;

  function button(label, onClick, options = {}) {
    return el(
      "button",
      {
        class: `button ${options.variant || "button-secondary"} button-small`,
        type: "button",
        disabled: Boolean(options.disabled),
        onClick,
      },
      label,
    );
  }

  function hostPanel(eyebrow, title, caption, host) {
    return panel({ eyebrow, title, caption }, host);
  }

  /* --- Intel runs: the backend can cancel a running query. ------------- */

  async function loadRuns(host) {
    try {
      const data = await api("/api/intel/runs?limit=100");
      const rows = data.items || [];
      const running = rows.filter((row) => row.status === "running").length;
      host.replaceChildren(
        table({
          columns: [
            { label: "ARTEFATO", render: (row) => el("code", {}, row.query_value) },
            { label: "TIPO", render: (row) => badge(row.query_type, "neutral") },
            {
              label: "STATUS",
              render: (row) => badge(row.status, row.status === "running" ? "warning" : "neutral"),
            },
            { label: "INÍCIO", render: (row) => formatDate(row.started_at) },
            {
              label: "AÇÃO",
              render: (row) =>
                row.status === "running"
                  ? button("Cancelar", () => cancelRun(host, row))
                  : el("span", { class: "panel-caption" }, "—"),
            },
          ],
          rows: rows.slice(0, 20),
          emptyMessage: "Nenhuma execução registrada.",
        }),
        el(
          "p",
          { class: "field-hint" },
          `${running} execução(ões) em andamento. Cancelar marca as fontes que ainda não responderam como canceladas.`,
        ),
      );
    } catch (error) {
      host.replaceChildren(inlineError(error.message));
    }
  }

  async function cancelRun(host, run) {
    let accepted;
    try {
      accepted = await G.confirm({
        title: "Cancelar esta consulta?",
        message: `A execução de ${run.query_value} será encerrada. Os resultados já recebidos permanecem no registro.`,
        confirmLabel: "Cancelar execução",
        danger: true,
      });
    } catch (error) {
      toast(error.message, "error");
      return;
    }
    if (!accepted) return;
    try {
      await api(`/api/intel/runs/${encodeURIComponent(run.id)}/cancel`, {
        method: "POST",
        body: "{}",
      });
      toast("Execução cancelada.");
      await loadRuns(host);
    } catch (error) {
      toast(error.message, "error");
    }
  }

  /* --- CTI: the backend keeps a push per case and platform. ------------ */

  async function showPushes(host, investigationId) {
    const seq = ++pushesSeq;
    if (!investigationId) {
      host.replaceChildren(el("p", { class: "panel-empty" }, "Selecione um caso."));
      return;
    }
    host.replaceChildren(loadingBlock("Carregando envios…"));
    try {
      const data = await api(
        `/api/investigations/${encodeURIComponent(investigationId)}/pushes`,
      );
      if (seq !== pushesSeq) return;  // a newer selection already won
      host.replaceChildren(
        table({
          columns: [
            { label: "PLATAFORMA", render: (row) => badge(row.platform, "neutral") },
            { label: "ID REMOTO", render: (row) => el("code", {}, row.remote_id) },
            {
              label: "OBJETOS",
              cellClass: "numeric-col",
              render: (row) => formatNumber(row.object_count),
            },
            { label: "QUANDO", render: (row) => formatDate(row.pushed_at) },
            {
              label: "LINK",
              render: (row) =>
                row.link
                  ? el(
                      "a",
                      {
                        class: "table-link",
                        href: row.link,
                        target: "_blank",
                        rel: "noopener noreferrer",
                      },
                      "Abrir",
                    )
                  : el("span", { class: "panel-caption" }, "—"),
            },
          ],
          rows: data.items || [],
          emptyMessage: "Este caso ainda não foi enviado a plataformas CTI.",
        }),
      );
    } catch (error) {
      if (seq === pushesSeq) host.replaceChildren(inlineError(error.message));
    }
  }

  async function loadPushes(host) {
    try {
      const cases = await G.loadInvestigations(true);
      const select = el(
        "select",
        { class: "input compact-select", "aria-label": "Caso para consultar envios CTI" },
        el("option", { value: "" }, "Selecione um caso"),
        ...cases.map((item) => el("option", { value: item.id }, item.name)),
      );
      const result = el("div");
      select.addEventListener("change", () => showPushes(result, select.value));
      host.replaceChildren(select, result);
      if (cases.length) {
        select.value = cases[0].id;
        await showPushes(result, cases[0].id);
      } else {
        result.replaceChildren(el("p", { class: "panel-empty" }, "Abra um caso para consultar seus envios."));
      }
    } catch (error) {
      host.replaceChildren(inlineError(error.message));
    }
  }

  /* --- MITRE ATT&CK: catalog-wide search on top of the matrix view. ---- */

  async function showTechnique(host, techniqueId) {
    host.replaceChildren(loadingBlock("Carregando técnica…"));
    try {
      const item = await api(
        `/api/attack/techniques/${encodeURIComponent(techniqueId)}`,
      );
      host.replaceChildren(
        G.sectionHeading(item.name, item.id),
        G.kvList([
          ["ID", item.id],
          ["Táticas", (item.tactics || []).join(", ")],
          ["Plataformas", (item.platforms || []).join(", ")],
          ["Descrição", item.description],
        ]),
        item.url
          ? el(
              "a",
              { class: "table-link", href: item.url, target: "_blank", rel: "noopener noreferrer" },
              "Referência no MITRE ATT&CK",
            )
          : null,
      );
    } catch (error) {
      host.replaceChildren(inlineError(error.message));
    }
  }

  async function searchAttack(input, results, detail) {
    const seq = ++attackSeq;
    const query = input.value.trim();
    detail.replaceChildren();
    if (!query) {
      results.replaceChildren(
        el("p", { class: "panel-empty" }, "Digite um ID ou nome para buscar no catálogo carregado."),
      );
      return;
    }
    results.replaceChildren(loadingBlock("Buscando…"));
    try {
      const data = await api(`/api/attack/search?q=${encodeURIComponent(query)}`);
      if (seq !== attackSeq) return;
      results.replaceChildren(
        table({
          columns: [
            { label: "ID", render: (row) => el("code", {}, row.id) },
            { label: "NOME", render: (row) => row.name },
            { label: "TIPO", render: (row) => badge(row.kind, "neutral") },
            {
              label: "DETALHE",
              render: (row) =>
                row.kind === "technique"
                  ? button("Ver", () => showTechnique(detail, row.id))
                  : el("span", { class: "panel-caption" }, "—"),
            },
          ],
          rows: data.items || [],
          emptyMessage: "Nada encontrado no catálogo carregado.",
        }),
      );
    } catch (error) {
      if (seq === attackSeq) results.replaceChildren(inlineError(error.message));
    }
  }

  function drawAttack(host) {
    const input = el("input", {
      class: "input",
      type: "search",
      placeholder: "Ex.: T1059, phishing, credential",
      "aria-label": "Buscar técnicas e objetos no catálogo ATT&CK",
    });
    const results = el("div", {}, el("p", { class: "panel-empty" }, "Digite um ID ou nome para buscar no catálogo carregado."));
    const detail = el("div");
    let timer = null;
    input.addEventListener("input", () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => searchAttack(input, results, detail), 250);
    });
    host.replaceChildren(
      el(
        "form",
        {
          class: "query-panel",
          onSubmit: (event) => {
            event.preventDefault();
            window.clearTimeout(timer);
            searchAttack(input, results, detail);
          },
        },
        input,
        el("button", { class: "button button-primary button-small", type: "submit" }, "Buscar"),
      ),
      results,
      detail,
    );
  }

  /* --- Forensics: inline preview of stored image evidence. ------------- */

  function showPreview(host, item) {
    const image = el("img", {
      class: "ops-preview-image",
      src: `/api/evidence/${encodeURIComponent(item.id)}/preview`,
      alt: `Prévia da evidência ${item.title}`,
    });
    image.addEventListener(
      "error",
      () => {
        host.replaceChildren(
          G.sectionHeading(item.title, item.investigation_name || ""),
          inlineError("Não foi possível gerar a prévia desta evidência."),
        );
      },
      { once: true },
    );
    host.replaceChildren(
      G.sectionHeading(item.title, item.investigation_name || ""),
      image,
    );
  }

  async function loadImages(host) {
    try {
      const data = await api("/api/evidence?evidence_type=image&limit=50");
      const rows = (data.items || []).filter((item) => item.has_file);
      const preview = el("div", {}, el("p", { class: "panel-empty" }, "Selecione uma imagem para ver a prévia."));
      host.replaceChildren(
        table({
          columns: [
            { label: "TÍTULO", render: (row) => el("strong", {}, row.title) },
            { label: "CASO", render: (row) => row.investigation_name || "—" },
            { label: "QUANDO", render: (row) => formatDate(row.recorded_at) },
            {
              label: "PRÉVIA",
              render: (row) => button("Ver", () => showPreview(preview, row)),
            },
          ],
          rows: rows,
          emptyMessage: "Nenhuma evidência de imagem com arquivo armazenado.",
        }),
        preview,
      );
    } catch (error) {
      host.replaceChildren(inlineError(error.message));
    }
  }

  /* --- Live checks: the stored detail has hops, flags and screenshot. -- */

  async function showCheck(host, checkId) {
    const seq = ++checksSeq;
    host.replaceChildren(loadingBlock("Carregando verificação…"));
    try {
      const item = await api(
        `/api/intelligence/live-checks/${encodeURIComponent(checkId)}`,
      );
      if (seq !== checksSeq) return;  // a newer selection already won
      const hops = (item.hops || []).map((hop, index) =>
        el(
          "li",
          {},
          el("code", {}, `${index + 1}. ${hop.url}`),
          el(
            "span",
            { class: "panel-caption" },
            hop.status === null || hop.status === undefined
              ? hop.error || "sem resposta"
              : `HTTP ${hop.status}`,
          ),
        ),
      );
      host.replaceChildren(
        G.kvList([
          ["URL", item.url],
          ["URL final", item.final_url],
          ["Status final", item.final_status],
          ["Quando", formatDate(item.created_at)],
          ["Interrompido", item.stopped ? "Sim" : "Não"],
        ]),
        hops.length ? el("ol", { class: "ops-hop-list" }, ...hops) : null,
        item.screenshot && item.screenshot.taken
          ? el("img", {
              class: "ops-preview-image",
              src: `/api/intelligence/live-checks/${encodeURIComponent(checkId)}/screenshot`,
              alt: "Captura da página verificada",
            })
          : el("p", { class: "field-hint" }, "Esta verificação não tem captura de tela."),
      );
    } catch (error) {
      if (seq === checksSeq) host.replaceChildren(inlineError(error.message));
    }
  }

  async function loadChecks(host) {
    try {
      const data = await api("/api/intelligence/live-checks?limit=50");
      const rows = data.items || [];
      const select = el(
        "select",
        { class: "input compact-select", "aria-label": "Verificação ao vivo" },
        el("option", { value: "" }, "Selecione uma verificação"),
        ...rows.map((item) => el("option", { value: item.id }, item.url)),
      );
      const detail = el("div");
      select.addEventListener("change", () => showCheck(detail, select.value));
      host.replaceChildren(select, detail);
      if (rows.length) {
        select.value = rows[0].id;
        await showCheck(detail, rows[0].id);
      } else {
        detail.replaceChildren(el("p", { class: "panel-empty" }, "Nenhuma verificação ao vivo registrada."));
      }
    } catch (error) {
      host.replaceChildren(inlineError(error.message));
    }
  }

  async function renderOps(root) {
    const runsHost = el("div", {}, loadingBlock("Carregando execuções…"));
    const pushesHost = el("div", {}, loadingBlock("Carregando envios…"));
    const attackHost = el("div", {}, loadingBlock("Preparando busca…"));
    const imagesHost = el("div", {}, loadingBlock("Carregando evidências…"));
    const checksHost = el("div", {}, loadingBlock("Carregando verificações…"));

    root.replaceChildren(
      pageHeader({
        title: "Operações e auditoria",
        actions: [button("Atualizar", () => G.refreshView(), { variant: "button-primary" })],
      }),
      el(
        "p",
        { class: "ops-lead" },
        "Entradas para recursos do backend que não tinham tela: cancelar consultas em andamento, consultar o histórico de envios a MISP/OpenCTI, buscar no catálogo MITRE ATT&CK, pré-visualizar evidências de imagem e inspecionar verificações ao vivo. Nada aqui contata terceiros; os dados vêm do workspace local.",
      ),
      hostPanel("INTELIGÊNCIA", "Execuções em andamento", "Pesquisa multifonte", runsHost),
      hostPanel("CTI", "Histórico de envios", "MISP e OpenCTI", pushesHost),
      hostPanel("AMEAÇAS", "Busca no catálogo ATT&CK", "Técnicas e objetos", attackHost),
      hostPanel("EVIDÊNCIAS", "Prévia de imagens", "Somente arquivos armazenados", imagesHost),
      hostPanel("PRESERVAÇÃO", "Detalhe da verificação ao vivo", "Cadeia de redirecionamentos", checksHost),
    );

    loadRuns(runsHost);
    loadPushes(pushesHost);
    drawAttack(attackHost);
    loadImages(imagesHost);
    loadChecks(checksHost);
  }

  G.views.ops = renderOps;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { showPushes, showCheck };
  }
})();
