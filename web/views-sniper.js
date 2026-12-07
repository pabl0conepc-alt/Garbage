"use strict";

/* Sniper: cascade OSINT search with purpose, scope and budget controls,
   live progress, results by category, relationship graph, history,
   connector panel and exports. Routes: #/sniper, #/sniper/<id>,
   #/sniper/history, #/sniper/connectors. */

(function () {
  const G = window.GARBAGE;
  const { el, svgEl, api, pageHeader, panel, badge, table, loadingBlock, formatDate, inlineError, toast } = G;

  const CONFIDENCE = {
    confirmed: ["confirmado", "success"],
    probable: ["provável", "warning"],
    possible: ["possível", "info"],
    unverified: ["não verificado", "neutral"],
    contradictory: ["contraditório", "danger"],
  };
  const NODE_STATUS = {
    queried: "pesquisado", queued: "na fila", running: "pesquisando", "out-of-scope": "fora do escopo",
    "low-relevance": "relevância baixa", limit: "limite por nível", "not-expanded": "não expandido",
    "personal-not-expanded": "dado pessoal (não expandido)", "budget-exhausted": "orçamento esgotado",
    "no-sources": "sem fontes", cancelled: "cancelado", error: "erro",
  };
  const AVAILABILITY = {
    ready: ["✓ ativo", "success"],
    "key-missing": ["⚠ sem chave", "warning"],
    "tool-missing": ["⚠ ferramenta ausente", "warning"],
    "network-disabled": ["○ rede desligada", "neutral"],
    "target-contact-disabled": ["○ contato com alvo desligado", "neutral"],
    "module-disabled": ["○ módulo desligado", "neutral"],
    disabled: ["○ desativado", "neutral"],
  };
  const SEARCH_STATUS = { running: "em andamento", completed: "concluída", cancelled: "cancelada", failed: "falhou", interrupted: "interrompida" };
  const POLL_MS = 1500;

  function confidenceBadge(level) {
    const [label, tone] = CONFIDENCE[level] || [level, "neutral"];
    return el("span", { class: `badge badge-${tone} sniper-conf sniper-conf-${level}` }, label);
  }

  function sniperTabs(active) {
    const items = [["", "Pesquisa"], ["history", "Histórico"], ["connectors", "Conectores"]];
    return el("nav", { class: "sniper-tabs", "aria-label": "Sniper" },
      ...items.map(([path, label]) => el("a", { href: `#/sniper${path ? "/" + path : ""}`, class: `button button-small ${active === path ? "button-primary" : "button-secondary"}`, "aria-current": active === path ? "page" : null }, label)));
  }

  /* ---------------------------------------------------------------- form */

  async function renderForm(root, catalog) {
    const value = el("input", { class: "input sniper-value", required: true, autocomplete: "off", placeholder: "domínio, IP, URL, hash, CVE, CNPJ, org:Empresa, endereço BTC/ETH, user:nome, topic:termos", "aria-label": "Indicador" });
    const detected = el("span", { class: "sniper-detected", "aria-live": "polite" });
    const typeSelect = el("select", { class: "input compact-select", "aria-label": "Tipo (substituir detecção)" },
      el("option", { value: "" }, "Tipo: automático"), ...catalog.types.map((type) => el("option", { value: type }, type)));
    const purpose = el("textarea", { class: "input", rows: 2, placeholder: "Finalidade (opcional)", "aria-label": "Finalidade" });
    const legal = el("input", { class: "input", maxlength: 500, placeholder: "Base legal / autorização (ex.: contrato de pentest nº…, interesse legítimo…)", "aria-label": "Base legal" });
    const caseSelect = el("select", { class: "input compact-select", "aria-label": "Investigação" }, el("option", { value: "" }, "Sem investigação"));
    const cascade = el("input", { type: "checkbox", checked: true });
    const depth = el("input", { type: "range", min: 1, max: 5, value: catalog.defaults.max_depth, "aria-label": "Profundidade" });
    const depthLabel = el("output", {}, String(catalog.defaults.max_depth));
    const scopeLock = el("input", { type: "checkbox", checked: catalog.defaults.scope_lock });
    const dedupCheck = el("input", { type: "checkbox", checked: catalog.defaults.dedup_check !== false });
    const maxQueries = el("input", { class: "input compact-input", type: "number", min: 1, max: 1000, value: catalog.defaults.max_queries, "aria-label": "Máximo de consultas" });
    const maxIndicators = el("input", { class: "input compact-input", type: "number", min: 1, max: 500, value: catalog.defaults.max_indicators, "aria-label": "Indicadores por nível" });
    const minRelevance = el("input", { class: "input compact-input", type: "number", min: 0, max: 1, step: 0.05, value: catalog.defaults.min_relevance, "aria-label": "Relevância mínima" });
    const sourcesBox = el("div", { class: "sniper-sources" });
    const chosen = new Set();
    const error = el("div");
    depth.addEventListener("input", () => (depthLabel.textContent = depth.value));
    cascade.addEventListener("change", () => (depth.disabled = !cascade.checked));

    function currentType() {
      return typeSelect.value || value.dataset.type || "";
    }

    function renderSources() {
      const type = currentType();
      const categories = new Set(catalog.type_categories[type] || []);
      const groups = {};
      for (const item of catalog.connectors) {
        if (type && !item.accepts.includes(type)) continue;
        (groups[item.category] ||= []).push(item);
      }
      chosen.clear();
      sourcesBox.replaceChildren(
        ...Object.entries(groups).map(([category, items]) => {
          const defaultOn = !type || categories.has(category);
          const boxes = items.map((item) => {
            const usable = item.availability === "ready";
            const on = defaultOn && usable;
            if (on) chosen.add(item.connector_id);
            const [label, tone] = AVAILABILITY[item.availability] || [item.availability, "neutral"];
            return el("label", { class: "sniper-source" },
              el("input", { type: "checkbox", checked: on, disabled: !usable, onChange: (event) => (event.target.checked ? chosen.add(item.connector_id) : chosen.delete(item.connector_id)) }),
              el("span", {}, item.name), usable ? null : badge(label, tone));
          });
          return el("details", { class: "sniper-category", open: defaultOn && !!type },
            el("summary", {}, `${catalog.categories[category] || category} (${items.length})`), el("div", { class: "sniper-source-list" }, boxes));
        }),
      );
      if (!Object.keys(groups).length) sourcesBox.append(el("p", { class: "panel-empty" }, "Digite um indicador para ver as fontes aplicáveis."));
    }

    let timer = null;
    value.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(async () => {
        if (!value.value.trim()) {
          detected.replaceChildren();
          delete value.dataset.type;
          renderSources();
          return;
        }
        try {
          const found = await api(`/api/intel/detect?value=${encodeURIComponent(value.value.trim())}`);
          value.dataset.type = found.type;
          detected.replaceChildren(badge(found.label || found.type, "info"), el("span", { class: "muted" }, ` ${found.value}`));
        } catch (err) {
          delete value.dataset.type;
          detected.replaceChildren(el("span", { class: "muted" }, err.message));
        }
        renderSources();
      }, 350);
    });
    typeSelect.addEventListener("change", renderSources);

    async function submit(event) {
      event.preventDefault();
      error.replaceChildren();
      const body = {
        value: value.value.trim(),
        purpose: purpose.value.trim(),
        legal_basis: legal.value.trim(),
        cascade: cascade.checked,
        max_depth: cascade.checked ? Number(depth.value) : 0,
        scope_lock: scopeLock.checked,
        dedup_check: dedupCheck.checked,
        max_queries: Number(maxQueries.value),
        max_indicators: Number(maxIndicators.value),
        min_relevance: Number(minRelevance.value),
        connectors: [...chosen],
      };
      if (typeSelect.value) body.type = typeSelect.value;
      if (caseSelect.value) body.investigation_id = caseSelect.value;
      if (!body.connectors.length) {
        error.replaceChildren(inlineError("Escolha pelo menos uma fonte disponível."));
        return;
      }
      try {
        const search = await api("/api/sniper/searches", { method: "POST", body: JSON.stringify(body) });
        G.go(`sniper/${search.id}`);
      } catch (err) {
        error.replaceChildren(inlineError(err.message));
      }
    }

    const field = (label, control, hint) => el("label", { class: "field" }, el("span", {}, label), control, hint ? el("small", { class: "muted" }, hint) : null);
    root.append(
      panel({ title: "Nova pesquisa" },
        el("form", { class: "sniper-form", onSubmit: submit },
          el("div", { class: "sniper-row" }, field("Indicador", value), field("Tipo", typeSelect)),
          detected,
          el("details", {}, el("summary", {}, "Finalidade e base legal (opcional)"), field("Finalidade", purpose), field("Base legal", legal)),
          el("div", { class: "sniper-row" }, field("Investigação", caseSelect)),
          el("div", { class: "sniper-controls" },
            el("label", { class: "sniper-check" }, cascade, el("span", {}, "Pesquisa em cascata")),
            el("label", { class: "sniper-range" }, el("span", {}, "Profundidade"), depth, depthLabel),
            el("label", { class: "sniper-check" }, scopeLock, el("span", {}, "Travar escopo")),
            el("label", { class: "sniper-check", title: "Não pesquisa de novo um indicador já visto nesta pesquisa" }, dedupCheck, el("span", {}, "Não repetir indicador"))),
          el("details", { class: "sniper-advanced" }, el("summary", {}, "Limites"),
            el("div", { class: "sniper-row" }, field("Máx. consultas", maxQueries), field("Indicadores por nível", maxIndicators), field("Relevância mínima", minRelevance))),
          el("h3", { class: "sniper-subhead" }, "Fontes"),
          sourcesBox,
          error,
          el("div", { class: "sniper-actions" }, el("button", { class: "button button-primary", type: "submit" }, "Pesquisar"))),
        el("p", { class: "tool-limit" }, "Sniper não pesquisa pessoas: CPF, telefone, e-mail e contas são registrados quando aparecem, mas nunca expandidos. Dados pessoais de terceiros encontrados nos resultados são omitidos e listados com o motivo."),
      ),
    );
    renderSources();
    try {
      const cases = await G.loadInvestigations();
      caseSelect.append(...cases.filter((item) => item.status === "open").map((item) => el("option", { value: item.id }, item.name)));
    } catch {
      /* the case list is optional */
    }
  }

  /* --------------------------------------------------------------- graph */

  function graphView(search) {
    const all = search.nodes;
    const types = [...new Set(all.map((node) => node.indicator_type))].sort();
    const typeFilter = el("select", { class: "input compact-select", "aria-label": "Filtrar por tipo" }, el("option", { value: "" }, "Todos os tipos"), ...types.map((type) => el("option", { value: type }, type)));
    const showAll = el("input", { type: "checkbox" });
    const holder = el("div", { class: "sniper-graph-holder" });
    const detail = el("div", { class: "sniper-graph-detail", "aria-live": "polite" }, "Clique em um nó. Arraste para mover, role para ampliar.");

    function draw() {
      const noise = new Set(["out-of-scope", "low-relevance", "limit"]);
      const ranked = [...all].sort((a, b) => a.depth - b.depth || Number(b.relevance) - Number(a.relevance));
      let nodes = ranked
        .filter((node) => showAll.checked || node.depth === 0 || !noise.has(node.status))
        .filter((node) => !typeFilter.value || node.indicator_type === typeFilter.value || node.depth === 0);
      nodes = nodes.slice(0, showAll.checked ? 400 : 150);
      const hidden = all.length - nodes.length;
      const key = (type, value) => `${type}\u0000${value}`;
      const index = new Map(nodes.map((node) => [key(node.indicator_type, node.value), node]));
      const edges = search.edges.filter((edge) => index.has(key(edge.source_type, edge.source_value)) && index.has(key(edge.target_type, edge.target_value)));
      const W = 900, H = 640;
      const rings = {};
      nodes.forEach((node) => (rings[node.depth] ||= []).push(node));
      const maxDepth = Math.max(1, ...Object.keys(rings).map(Number));
      const pos = new Map();
      const angleOf = new Map();
      for (const [depthKey, ring] of Object.entries(rings).sort((a, b) => Number(a[0]) - Number(b[0]))) {
        const d = Number(depthKey);
        // Children sit next to each other, in the order of their parents' angles.
        ring.sort((a, b) => (angleOf.get(a.parent_value) ?? 0) - (angleOf.get(b.parent_value) ?? 0) || a.value.localeCompare(b.value));
        ring.forEach((node, i) => {
          angleOf.set(`${node.indicator_type}:${node.value}`, d === 0 ? 0 : i / ring.length);
          if (d === 0) return pos.set(node, [W / 2, H / 2]);
          const r = (d * (Math.min(W, H) / 2 - 50)) / maxDepth;
          const a = (2 * Math.PI * i) / ring.length - Math.PI / 2;
          pos.set(node, [W / 2 + r * Math.cos(a), H / 2 + r * Math.sin(a)]);
        });
      }
      const view = svgEl("g");
      for (const edge of edges) {
        const [x1, y1] = pos.get(index.get(key(edge.source_type, edge.source_value)));
        const [x2, y2] = pos.get(index.get(key(edge.target_type, edge.target_value)));
        const line = svgEl("line", { x1, y1, x2, y2, class: `sniper-edge sniper-edge-${edge.confidence}` });
        line.append(svgEl("title", { text: `${edge.relation} · ${edge.connector_id} · ${(CONFIDENCE[edge.confidence] || [edge.confidence])[0]}` }));
        view.append(line);
      }
      for (const node of nodes) {
        const [x, y] = pos.get(node);
        const group = svgEl("g", { class: `sniper-node sniper-node-${node.status}`, tabindex: 0, role: "button", "aria-label": `${node.indicator_type} ${node.value}` },
          svgEl("title", { text: `${node.indicator_type} ${node.value} — ${NODE_STATUS[node.status] || node.status}` }),
          svgEl("circle", { cx: x, cy: y, r: node.depth === 0 ? 9 : node.status === "queried" ? 6 : 4 }),
          node.depth <= 1 || node.status === "queried" || nodes.length <= 40
            ? svgEl("text", { x: x + 10, y: y + 4, text: node.value.length > 40 ? node.value.slice(0, 39) + "…" : node.value })
            : null);
        const show = () => {
          const connections = search.edges.filter((edge) => (edge.source_value === node.value && edge.source_type === node.indicator_type) || (edge.target_value === node.value && edge.target_type === node.indicator_type));
          detail.replaceChildren(
            el("strong", {}, `${node.indicator_type} ${node.value}`),
            el("span", {}, ` — profundidade ${node.depth}, ${NODE_STATUS[node.status] || node.status}, relevância ${Number(node.relevance).toFixed(2)}`),
            node.reason ? el("div", { class: "muted" }, node.reason) : null,
            connections.length ? el("ul", {}, ...connections.slice(0, 12).map((edge) => el("li", {}, `${edge.source_value} → ${edge.relation} → ${edge.target_value} (${edge.connector_id}, `, confidenceBadge(edge.confidence), ")"))) : null,
          );
        };
        group.addEventListener("click", show);
        group.addEventListener("keydown", (event) => event.key === "Enter" && show());
        view.append(group);
      }
      const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "sniper-graph", role: "img", "aria-label": "Grafo de relacionamentos" }, view);
      let t = { x: 0, y: 0, k: 1 }, drag = null;
      const apply = () => view.setAttribute("transform", `translate(${t.x} ${t.y}) scale(${t.k})`);
      svg.addEventListener("wheel", (event) => { event.preventDefault(); t.k = Math.max(0.3, Math.min(6, t.k * (event.deltaY < 0 ? 1.15 : 1 / 1.15))); apply(); }, { passive: false });
      svg.addEventListener("pointerdown", (event) => (drag = { x: event.clientX - t.x, y: event.clientY - t.y }));
      svg.addEventListener("pointermove", (event) => { if (drag) { t.x = event.clientX - drag.x; t.y = event.clientY - drag.y; apply(); } });
      svg.addEventListener("pointerup", () => (drag = null));
      svg.addEventListener("pointerleave", () => (drag = null));
      holder.replaceChildren(svg, hidden ? el("p", { class: "muted" }, `${hidden} nós ocultos (fora do escopo, baixa relevância, limite ou filtro).`) : null);
    }
    typeFilter.addEventListener("change", draw);
    showAll.addEventListener("change", draw);
    draw();
    return el("div", {},
      el("div", { class: "sniper-filters" }, typeFilter, el("label", { class: "sniper-check" }, showAll, el("span", {}, "Mostrar também fora do escopo e de baixa relevância"))),
      holder, detail,
      el("p", { class: "tool-limit" }, "Preenchido: pesquisado. Vazado: descoberto. Aresta tracejada: confiança possível, não verificada ou contraditória."));
  }

  /* ------------------------------------------------------------- results */

  function resultsView(search) {
    const sources = [...new Set(search.findings.map((item) => item.source_name))].sort();
    const resultTypes = [...new Set(search.findings.map((item) => item.result_type))].sort();
    const fSource = el("select", { class: "input compact-select", "aria-label": "Fonte" }, el("option", { value: "" }, "Todas as fontes"), ...sources.map((name) => el("option", { value: name }, name)));
    const fConfidence = el("select", { class: "input compact-select", "aria-label": "Confiança" }, el("option", { value: "" }, "Qualquer confiança"), ...Object.entries(CONFIDENCE).map(([key, [label]]) => el("option", { value: key }, label)));
    const fType = el("select", { class: "input compact-select", "aria-label": "Tipo de resultado" }, el("option", { value: "" }, "Todos os tipos"), ...resultTypes.map((type) => el("option", { value: type }, type)));
    const fDate = el("input", { class: "input compact-input", type: "date", "aria-label": "Publicado a partir de" });
    const list = el("div");

    async function details(item, cell) {
      if (cell.dataset.open) {
        cell.replaceChildren();
        delete cell.dataset.open;
        return;
      }
      cell.dataset.open = "1";
      // Cached per search and finding count: a running search keeps adding findings.
      const key = `${search.id}:${search.finding_count}:${search.status}`;
      let full = G.state.sniperRaw?.[key];
      if (!full) {
        try {
          full = await api(`/api/sniper/searches/${search.id}?raw=1`);
        } catch (err) {
          delete cell.dataset.open;
          throw err;
        }
        G.state.sniperRaw = { [key]: full };
      }
      const raw = full.findings.find((row) => row.id === item.id);
      cell.replaceChildren(G.kvList([
        ["Método", item.method], ["Tipo de fonte", item.source_type], ["Motivo da confiança", item.confidence_reason],
        ["Coletado", formatDate(item.collected_at)], ["Publicado", item.published_at || "—"],
        ["SHA-256 da resposta", item.response_sha256 || "—"], ["Hash do conteúdo", item.content_hash],
        ["Indicadores relacionados", item.related_indicators.join(", ") || "—"],
      ]), el("pre", { class: "sniper-raw" }, JSON.stringify(raw?.raw_data || {}, null, 2)));
    }

    function draw() {
      const rows = search.findings.filter((item) =>
        (!fSource.value || item.source_name === fSource.value) &&
        (!fConfidence.value || item.confidence === fConfidence.value) &&
        (!fType.value || item.result_type === fType.value) &&
        (!fDate.value || (item.published_at || item.collected_at) >= fDate.value));
      const groups = {};
      rows.forEach((item) => (groups[item.category] ||= []).push(item));
      const categories = G.state.sniperCatalog?.categories || {};
      list.replaceChildren(
        ...Object.entries(groups).map(([category, items]) =>
          el("details", { class: "sniper-result-group", open: Object.keys(groups).length <= 3 },
            el("summary", {}, `${categories[category] || category} (${items.length})`),
            el("div", { class: "table-wrap" }, el("table", { class: "data-table sniper-results" },
              el("thead", {}, el("tr", {}, ...["Resultado", "Fonte", "Data", "Confiança", ""].map((label) => el("th", { scope: "col" }, label)))),
              el("tbody", {}, ...items.flatMap((item) => {
                const detailCell = el("td", { colspan: 5, class: "sniper-detail-cell" });
                const detailRow = el("tr", { class: "sniper-detail-row" }, detailCell);
                const link = /^https?:\/\//.test(item.source_url) ? el("a", { href: item.source_url, target: "_blank", rel: "noreferrer noopener" }, "original") : null;
                return [
                  el("tr", {},
                    el("td", {}, el("div", { class: "sniper-title" }, item.value), el("small", { class: "muted" }, `${item.node_value} · ${item.result_type}`)),
                    el("td", {}, item.source_name, link ? el("div", {}, link) : null),
                    el("td", {}, formatDate(item.published_at || item.collected_at)),
                    el("td", {}, confidenceBadge(item.confidence)),
                    el("td", {}, el("button", { class: "button button-secondary button-small", type: "button", onClick: () => details(item, detailCell).catch((err) => toast(err.message, "danger")) }, "detalhes"))),
                  detailRow,
                ];
              }))))),
        ),
      );
      if (!rows.length) list.append(el("p", { class: "panel-empty" }, search.findings.length ? "Nenhum resultado com estes filtros." : "Nenhum resultado ainda."));
    }
    [fSource, fConfidence, fType, fDate].forEach((control) => control.addEventListener("change", draw));
    draw();
    return el("div", {}, el("div", { class: "sniper-filters" }, fSource, fConfidence, fType, fDate), list);
  }

  /* ------------------------------------------------------------ a search */

  /* ------------------------------------------------------------ chain */
  /* Each indicator the Sniper finds is a new ball on a snake path
     (→, ↓, ←), in the order it was found. The ring spins only while the
     search runs. Balls already on screen never animate again. */

  const CHAIN_LIMIT = 15;
  const CHAIN_NOISE = new Set(["out-of-scope", "low-relevance", "limit"]);
  const CHAIN_ICON = {
    domain: "globe", url: "link", ipv4: "server", ipv6: "server", cidr: "server", asn: "server",
    email: "mail", phone: "phone", organization: "bank", cnpj: "bank", location: "pin", address: "pin",
    username: "entities", md5: "hash", sha1: "hash", sha256: "hash", cve: "shield",
  };
  const CHAIN_TYPE = {
    domain: "domínio", url: "URL", ipv4: "IP", ipv6: "IPv6", cidr: "faixa", asn: "ASN", email: "e-mail",
    phone: "telefone", organization: "organização", cnpj: "CNPJ", location: "local", address: "endereço",
    username: "username", md5: "MD5", sha1: "SHA-1", sha256: "SHA-256", cve: "CVE",
  };
  const chainSeen = new Map();

  function chainNodes(search) {
    const ordered = [...search.nodes].sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)) || a.depth - b.depth);
    const useful = ordered.filter((node) => node.depth === 0 || !CHAIN_NOISE.has(node.status));
    return { shown: useful.slice(0, CHAIN_LIMIT), extra: ordered.length - Math.min(useful.length, CHAIN_LIMIT) };
  }

  function chainView(search, onPick) {
    const running = search.status === "running";
    const seen = chainSeen.get(search.id) || new Set();
    chainSeen.set(search.id, seen);
    const { shown, extra } = chainNodes(search);
    const host = el("div", { class: `sn-chain${running ? " is-running" : ""}`, role: "list", "aria-label": "Indicadores encontrados, em ordem" });
    // Redraws replace the live ball every poll; a phase taken from the clock
    // keeps its spinning arc and pulse continuous instead of restarting.
    const now = performance.now();
    host.style.setProperty("--sn-spin-phase", `${-Math.round(now % 1100)}ms`);
    host.style.setProperty("--sn-pulse-phase", `${-Math.round(now % 1400)}ms`);
    const perRow = Math.max(2, Math.min(5, Math.floor((host.clientWidth || window.innerWidth - 260) / 270) || 4));
    const items = shown.map((node, index) => ({ node, index }));
    if (extra > 0) items.push({ more: extra, index: items.length });
    let delay = 0;
    const rows = [];
    for (let start = 0; start < items.length; start += perRow) rows.push(items.slice(start, start + perRow));
    const columns = perRow * 2 - 1;
    const template = Array.from({ length: columns }, (_, i) => (i % 2 ? "minmax(28px, 1fr)" : "var(--sn-cell)")).join(" ");
    // Column of the k-th ball (and of the arrow before it) on a row that
    // runs left to right, or right to left on odd rows.
    const colOf = (k, reverse) => (reverse ? columns - 2 * k : 2 * k + 1);
    rows.forEach((row, rowIndex) => {
      const reverse = rowIndex % 2 === 1;
      const line = el("div", { class: "sn-row", role: "presentation" });
      line.style.gridTemplateColumns = template;
      row.forEach((item, i) => {
        if (i) {
          const arrow = el("span", { class: `sn-arrow${reverse ? " is-left" : ""}`, "aria-hidden": "true" });
          arrow.style.gridColumn = String(reverse ? colOf(i, true) + 1 : colOf(i, false) - 1);
          line.append(arrow);
        }
        const key = item.more ? "more" : `${item.node.indicator_type}:${item.node.value}`;
        const fresh = !seen.has(key);
        seen.add(key);
        const ball = item.more
          ? el("button", { type: "button", class: "sn-ball is-more", onClick: () => onPick(null), "aria-label": `Ver todos os indicadores (${item.more} a mais)` }, `+${item.more}`)
          : el("button", {
              type: "button",
              class: `sn-ball${item.node.depth === 0 ? " is-root" : ""}${running && item.index === shown.length - 1 ? " is-live" : ""}${["queued", "running"].includes(item.node.status) ? " is-pending" : ""}`,
              "aria-label": `${CHAIN_TYPE[item.node.indicator_type] || item.node.indicator_type}: ${item.node.value}`,
              onClick: () => onPick(item.node),
            }, G.icon(item.node.depth === 0 ? "star" : CHAIN_ICON[item.node.indicator_type] || "diamond", { size: 26 }));
        const cell = el("div", { class: `sn-node${fresh ? " is-new" : ""}`, role: "listitem" },
          el("span", { class: "sn-type" }, item.more ? "mais" : CHAIN_TYPE[item.node.indicator_type] || item.node.indicator_type),
          ball,
          el("span", { class: "sn-label", title: item.more ? "" : item.node.value }, item.more ? "ver todos" : item.node.value));
        cell.style.gridColumn = String(colOf(i, reverse));
        if (fresh) {
          cell.style.setProperty("--enter-delay", `${Math.min(delay, 10) * 70}ms`);
          delay += 1;
        }
        line.append(cell);
      });
      host.append(line);
      if (rowIndex < rows.length - 1) {
        const turn = el("div", { class: "sn-row sn-turn", "aria-hidden": "true" });
        turn.style.gridTemplateColumns = template;
        const down = el("span", { class: "sn-arrow is-down" });
        down.style.gridColumn = String(reverse ? 1 : columns);
        turn.append(down);
        host.append(turn);
      }
    });
    return host;
  }

  function chainDetail(node, search) {
    if (!node) return el("p", { class: "sn-hint" }, "Clique numa bola para ver de onde ela veio.");
    return el("div", { class: "sn-detail" },
      el("p", { class: "sn-detail-value" }, el("span", { class: "sn-type" }, CHAIN_TYPE[node.indicator_type] || node.indicator_type), " ", node.value),
      G.kvList([
        ["Veio de", node.parent_value || "pesquisa inicial"],
        ["Ligação", node.relation || "—"],
        ["Motivo", node.reason || "—"],
        ["Situação", NODE_STATUS[node.status] || node.status],
        ["Nível", String(node.depth)],
        ["Encontrado em", formatDate(node.created_at)],
      ]),
      el("div", { class: "sn-detail-actions" },
        el("button", { type: "button", class: "button button-secondary button-small", onClick: () => G.multiSearch(node.value) }, "Pesquisar na Pesquisa"),
        search.status !== "running" ? null : el("span", { class: "sn-hint" }, "O Sniper ainda está procurando.")));
  }

  function chainPanel(search, state) {
    const running = search.status === "running";
    const found = Math.max(0, search.nodes.length - 1);
    const lead = running
      ? `${found} ${found === 1 ? "nova info encontrada" : "novas infos encontradas"} até agora a partir de ${search.root_value}`
      : `${found} ${found === 1 ? "nova info foi encontrada" : "novas infos foram encontradas"} a partir de ${search.root_value}`;
    const about = el("details", { class: "sn-about", open: Boolean(state.aboutOpen), onToggle: (event) => { state.aboutOpen = event.currentTarget.open; } },
      el("summary", {}, G.icon("info", { size: 18 }), el("span", {}, "Sobre o Sniper")),
      el("p", {}, "O Sniper parte do indicador que você deu e segue os que as fontes devolvem (domínios, IPs, URLs, organizações, hashes), nível por nível, até acabar o orçamento de consultas. Dados pessoais não são expandidos."));
    const detailHost = el("div", { class: "sn-detail-host", "aria-live": "polite" }, chainDetail(state.picked, search));
    const pick = (node) => {
      if (!node) {
        state.openIndicators();
        return;
      }
      state.picked = node;
      detailHost.replaceChildren(chainDetail(node, search));
    };
    return el("section", { class: "sn-panel", "aria-label": "Sniper" },
      el("header", { class: "sn-head" },
        el("span", { class: "sn-head-icon", "aria-hidden": "true" }, G.icon("crosshair", { size: 34 })),
        el("div", {}, el("h2", { class: "sn-title" }, "SNIPER"), el("p", { class: "sn-lead", "aria-live": "polite" }, lead)),
        about),
      chainView(search, pick),
      detailHost);
  }

  async function renderSearch(root, id) {
    let search = await api(`/api/sniper/searches/${id}`);
    let tab = "results";
    const body = el("div");
    const head = el("div");
    const chainHost = el("div");
    const chainState = { picked: null, openIndicators: () => { tab = "indicators"; draw(); body.scrollIntoView({ behavior: "smooth", block: "start" }); } };
    let timer = null;
    G.cleanupFns.push(() => clearTimeout(timer));

    function progress() {
      const p = search.progress;
      const planned = Math.max(p.queries_planned, p.queries_done, 1);
      const pct = Math.round((100 * p.queries_done) / planned);
      const fill = el("span");
      fill.style.width = `${pct}%`; // CSSOM, allowed by the style-src CSP
      return el("div", { class: "sniper-progress" },
        el("div", { class: "sniper-bar", role: "progressbar", "aria-valuenow": pct, "aria-valuemin": 0, "aria-valuemax": 100, "aria-label": "Progresso" }, fill),
        el("div", { class: "sniper-progress-text" },
          `${p.queries_done} de ${p.queries_planned} consultas · ${p.indicators} indicadores descobertos · ${p.queried} pesquisados${p.queued ? ` · ${p.queued} na fila` : ""}`));
    }

    function exportLinks() {
      return ["json", "csv", "html", "pdf"].map((format) => el("a", { class: "button button-secondary button-small", href: `/api/sniper/searches/${id}/export?format=${format}`, download: "" }, format.toUpperCase()));
    }

    async function promote() {
      const cases = await G.loadInvestigations(true);
      const open = cases.filter((item) => item.status === "open");
      const target = search.investigation_id || (open.length === 1 ? open[0].id : null);
      if (!target) {
        toast("Escolha uma investigação na pesquisa ou mantenha apenas uma aberta.", "warning");
        return;
      }
      const result = await api(`/api/sniper/searches/${id}/promote`, { method: "POST", body: JSON.stringify({ investigation_id: target }) });
      toast(`${result.entities} entidades e ${result.relationships} relações no caso.`);
    }

    async function cancel(control) {
      control.disabled = true;
      try {
        search = await api(`/api/sniper/searches/${id}/cancel`, { method: "POST", body: "{}" });
      } finally {
        control.disabled = false;
      }
      draw();
    }

    async function remove() {
      if (!(await G.confirm({ title: "Excluir pesquisa?", message: "Apaga a pesquisa, os resultados e as consultas que ela fez (exclusão sob demanda, LGPD). Não pode ser desfeito.", confirmLabel: "Excluir", danger: true }))) return;
      await api(`/api/sniper/searches/${id}`, { method: "DELETE" });
      toast("Pesquisa excluída.");
      G.go("sniper/history");
    }

    function draw() {
      const running = search.status === "running";
      const actions = running
        ? [el("button", { class: "button button-secondary", type: "button", onClick: (event) => cancel(event.currentTarget).catch((err) => toast(err.message, "danger")) }, "Cancelar")]
        : [...exportLinks(), el("button", { class: "button button-secondary button-small", type: "button", onClick: () => promote().catch((err) => toast(err.message, "danger")) }, "Adicionar ao caso"),
           el("button", { class: "button button-secondary button-small", type: "button", onClick: () => remove().catch((err) => toast(err.message, "danger")) }, "Excluir")];
      const counts = search.confidence_counts;
      chainHost.replaceChildren(chainPanel(search, chainState));
      G.hydrateIcons(chainHost);
      head.replaceChildren(
        panel({ title: `${search.root_type} · ${search.root_value}`, caption: SEARCH_STATUS[search.status] || search.status, actions },
          G.kvList([["Finalidade", search.purpose], ["Base legal", search.legal_basis || "não informada"], ["Solicitado por", search.requested_by],
                    ["Início", formatDate(search.created_at)], ["Retenção até", formatDate(search.retention_until)]]),
          progress(),
          el("p", { class: "sniper-counts" }, ...Object.keys(CONFIDENCE).map((level) => el("span", {}, confidenceBadge(level), ` ${counts[level] || 0}`))),
          search.suppressed.length
            ? el("details", { class: "sniper-suppressed" }, el("summary", {}, `${search.suppressed.length} itens omitidos pela política de informação`),
                el("ul", {}, ...search.suppressed.map((item) => el("li", {}, `${item.connector_id} · ${item.result_type}: ${item.reason} (${item.value_hint})`))))
            : null,
          search.error ? inlineError(search.error) : null));
      const tabs = [["results", `Resultados (${search.findings.length})`], ["graph", "Grafo"], ["indicators", `Indicadores (${search.nodes.length})`], ["timeline", "Execução"]];
      body.replaceChildren(
        el("div", { class: "sniper-tabs", role: "tablist" }, ...tabs.map(([key, label]) => el("button", { type: "button", role: "tab", "aria-selected": String(tab === key), class: `button button-small ${tab === key ? "button-primary" : "button-secondary"}`, onClick: () => { tab = key; draw(); } }, label))),
        tab === "results" ? resultsView(search)
          : tab === "graph" ? graphView(search)
          : tab === "indicators" ? table({
              columns: [
                { label: "TIPO", render: (n) => n.indicator_type },
                { label: "VALOR", render: (n) => n.value },
                { label: "PROF.", cellClass: "numeric-col", render: (n) => String(n.depth) },
                { label: "STATUS", render: (n) => NODE_STATUS[n.status] || n.status },
                { label: "RELEVÂNCIA", cellClass: "numeric-col", render: (n) => Number(n.relevance).toFixed(2) },
                { label: "MOTIVO", render: (n) => n.reason },
              ],
              rows: search.nodes,
            })
          : table({
              columns: [
                { label: "HORA", render: (e) => formatDate(e.at) },
                { label: "NÍVEL", render: (e) => badge(e.level, e.level === "error" ? "danger" : e.level === "warning" ? "warning" : "neutral") },
                { label: "EVENTO", render: (e) => e.message },
                { label: "TEMPO", cellClass: "numeric-col", render: (e) => (e.elapsed_ms ? `${e.elapsed_ms} ms` : "") },
              ],
              rows: search.events,
            }),
      );
      if (running) {
        clearTimeout(timer);
        timer = setTimeout(async () => {
          try {
            search = await api(`/api/sniper/searches/${id}`);
            if (G.state.currentView === "sniper") draw();
          } catch (err) {
            toast(err.message, "danger");
          }
        }, POLL_MS);
      }
    }
    root.append(chainHost, head, body);
    draw();
  }

  /* ------------------------------------------------------------- history */

  async function renderHistory(root) {
    const data = await api("/api/sniper/searches");
    root.append(panel({ title: "Histórico de pesquisas" }, table({
      columns: [
        { label: "INDICADOR", render: (s) => el("a", { href: `#/sniper/${s.id}` }, `${s.root_type} · ${s.root_value}`) },
        { label: "FINALIDADE", render: (s) => s.purpose },
        { label: "POR", render: (s) => s.requested_by },
        { label: "STATUS", render: (s) => SEARCH_STATUS[s.status] || s.status },
        { label: "RESULTADOS", cellClass: "numeric-col", render: (s) => String(s.finding_count) },
        { label: "INÍCIO", render: (s) => formatDate(s.created_at) },
        { label: "RETENÇÃO", render: (s) => formatDate(s.retention_until) },
      ],
      rows: data.items,
      emptyMessage: "Nenhuma pesquisa ainda.",
      onRowClick: (s) => G.go(`sniper/${s.id}`),
    })));
  }

  /* ---------------------------------------------------------- connectors */

  async function renderConnectors(root) {
    const catalog = await api("/api/sniper/catalog");
    const holder = el("div");
    function draw(items) {
      const byCategory = {};
      items.forEach((item) => (byCategory[item.category] ||= []).push(item));
      holder.replaceChildren(...Object.entries(byCategory).map(([category, rows]) => panel({ title: catalog.categories[category] || category, caption: `${rows.length} fontes` }, table({
        columns: [
          { label: "NOME", render: (c) => el("span", { title: c.description }, c.name) },
          { label: "STATUS", render: (c) => {
            const errored = c.enabled && c.availability === "ready" && c.status && c.status.last_status === "error";
            const [label, tone] = errored ? ["✗ erro", "danger"] : AVAILABILITY[c.availability] || [c.availability, "neutral"];
            return el("span", { title: errored ? c.status.last_error : c.requires_key ? `Variável: SNIPER_${c.key_id.toUpperCase().replace(/[^A-Z0-9]/g, "_")}_API_KEY` : "" }, badge(label, tone));
          } },
          { label: "ÚLTIMA EXECUÇÃO", render: (c) => (c.status ? formatDate(c.status.last_run_at) : "—") },
          { label: "TEMPO MÉDIO", cellClass: "numeric-col", render: (c) => (c.average_ms != null ? `${c.average_ms} ms` : "—") },
          { label: "ATIVO", render: (c) => el("input", { type: "checkbox", checked: c.enabled, "aria-label": `Ativar ${c.name}`, onChange: async (event) => {
            try {
              const updated = await api(`/api/intel/connectors/${c.connector_id}`, { method: "PUT", body: JSON.stringify({ enabled: event.target.checked }) });
              Object.assign(c, updated);
              draw(items);
            } catch (err) {
              event.target.checked = !event.target.checked;
              toast(err.message, "danger");
            }
          } }) },
        ],
        rows,
      }))));
    }
    draw(catalog.connectors.map((item) => ({ ...item })));
    root.append(el("p", { class: "tool-limit" }, "Chaves de API são lidas de variáveis de ambiente (SNIPER_<PROVEDOR>_API_KEY) ao iniciar o GARBAGE; nunca ficam no código nem nos logs."), holder);
  }

  /* --------------------------------------------------------------- entry */

  async function renderSniper(root, params) {
    const [first] = params || [];
    const active = first === "history" || first === "connectors" ? first : "";
    root.replaceChildren(pageHeader({ title: "Sniper" }), sniperTabs(active));
    document.body.classList.add("search-dark");
    G.cleanupFns.push(() => document.body.classList.remove("search-dark"));
    const content = el("div", { class: "sniper" });
    root.append(content);
    content.append(loadingBlock("Carregando…"));
    const catalog = (G.state.sniperCatalog = await api("/api/sniper/catalog"));
    content.replaceChildren();
    if (first === "history") return renderHistory(content);
    if (first === "connectors") return renderConnectors(content);
    if (first) return renderSearch(content, first);
    if (!catalog.network_allowed) content.append(inlineError("Fontes de rede estão desligadas em Configurações; só fontes locais responderão."));
    return renderForm(content, catalog);
  }

  G.views.sniper = renderSniper;
})();
