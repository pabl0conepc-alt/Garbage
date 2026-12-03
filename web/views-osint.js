"use strict";

/* OSINT Investigation: one target, passive sources, one result format.
   Routes: #/osint (new + list), #/osint/<id> (investigation).
   Authorized people registry: #/registry (passphrase, then records).

   Every value from a source reaches the page through el(), which creates
   text nodes; links only open http(s) URLs. Nothing personal is kept in
   localStorage: the registry token lives in this closure and is gone on
   reload. */

(function () {
  const G = window.GARBAGE;
  const { el, svgEl, api, pageHeader, panel, badge, loadingBlock, formatDate, inlineError, toast } = G;

  const STATUS = {
    confirmed: ["✓ confirmado", "success"],
    estimated: ["≈ estimado", "info"],
    inferred: ["? inferido", "warning"],
    unverified: ["○ não verificado", "neutral"],
  };
  const CONFIDENCE = { confirmed: "confirmada", probable: "provável", possible: "possível", unverified: "não verificada", contradictory: "contraditória" };
  const RUN_STATUS = { running: "em andamento", completed: "concluída", cancelled: "cancelada", none: "sem execução", expired: "expirada" };
  const SOURCE_TONE = { ok: "success", empty: "neutral", pending: "info", timeout: "warning", "rate-limited": "warning", "key-missing": "warning", error: "danger", "tool-missing": "warning" };
  const TABS = [
    ["overview", "Visão geral"], ["sources", "Fontes"], ["infrastructure", "Infraestrutura"], ["contacts", "Contatos"],
    ["relations", "Relações"], ["graph", "Grafo"], ["map", "Mapa"], ["files", "Arquivos"], ["diff", "Comparação"], ["timeline", "Notas e linha do tempo"],
  ];
  const POLL_MS = 2000;
  const fmt = (value) => (value ? (formatDate ? formatDate(value) : value) : "—");

  function safeHref(url) {
    try {
      const parsed = new URL(String(url));
      return parsed.protocol === "https:" || parsed.protocol === "http:" ? parsed.href : null;
    } catch {
      return null;
    }
  }

  function extLink(url, text) {
    const href = safeHref(url);
    return href ? el("a", { href, target: "_blank", rel: "noopener noreferrer nofollow", referrerpolicy: "no-referrer" }, text || url) : el("span", {}, text || url || "");
  }

  function statusBadge(status) {
    const [label, tone] = STATUS[status] || [status, "neutral"];
    return el("span", { class: `badge badge-${tone} osint-status osint-status-${status}` }, label);
  }

  /* ------------------------------------------------------------ new form */

  async function renderHome(root) {
    const catalog = await api("/api/osint/catalog");
    const value = el("input", { class: "input osint-target", required: true, autocomplete: "off", spellcheck: "false",
      placeholder: "domínio, URL, IP, bloco CIDR, AS1234, e-mail, telefone, CNPJ, org:Empresa, user:nome, nome:Nome", "aria-label": "Alvo" });
    const typeSelect = el("select", { class: "input compact-select", "aria-label": "Tipo do alvo" },
      el("option", { value: "" }, "Tipo: automático"), ...catalog.types.map((item) => el("option", { value: item.id }, item.label)));
    const detected = el("div", { class: "osint-detected", "aria-live": "polite" });
    const title = el("input", { class: "input", maxlength: 200, "aria-label": "Título", placeholder: "Título (opcional)" });
    const tags = el("input", { class: "input", maxlength: 400, "aria-label": "Etiquetas", placeholder: "etiquetas separadas por vírgula" });
    const depth = el("select", { class: "input compact-select", "aria-label": "Profundidade" },
      ...[0, 1, 2, 3].map((n) => el("option", { value: n, selected: n === catalog.defaults.max_depth }, `profundidade ${n}`)));
    const useCache = el("input", { type: "checkbox", checked: true });
    const error = el("div");
    const modules = el("div", { class: "osint-modules" });
    let detectedType = "";

    function drawModules(type) {
      modules.replaceChildren(...catalog.modules.filter((module) => !type || module.types.includes(type)).map((module) =>
        el("details", { class: "osint-module" },
          el("summary", {}, `${module.label} · ${module.sources.length} fontes`),
          module.sources.length
            ? el("ul", { class: "osint-source-list" }, ...module.sources.map((source) => el("li", {},
                el("span", {}, source.name), " ",
                !source.connector_id ? badge(source.availability, "info")
                  : source.availability === "ready" ? badge("✓ pronta", "success") : badge(`○ ${source.availability}`, "neutral"),
                source.contacts_target ? badge("acessa o alvo", "info") : null,
                source.key_env ? el("small", { class: "muted" }, ` chave: ${source.key_env}`) : null)))
            : el("p", { class: "muted" }, "Análise local, sem consulta externa."))));
    }

    let timer = null;
    async function detect() {
      const raw = value.value.trim();
      if (!raw) {
        detected.replaceChildren();
        detectedType = "";
        drawModules("");
        return;
      }
      try {
        const found = await api("/api/osint/detect", { method: "POST", body: JSON.stringify({ value: raw, type: typeSelect.value || null }) });
        detectedType = found.type === "ambiguous" ? "" : found.type;
        const parts = [];
        if (found.type === "ambiguous") {
          parts.push(badge("tipo ambíguo", "warning"));
          if ((found.candidates || []).length) {
            parts.push(el("span", { class: "muted" }, " escolha: "),
              ...found.candidates.map((kind) => el("button", { type: "button", class: "button button-small button-secondary",
                onClick: () => { typeSelect.value = kind; detect(); } }, (catalog.types.find((item) => item.id === kind) || {}).label || kind)));
          }
        } else {
          parts.push(badge(found.label, "info"), el("code", { class: "osint-normal" }, ` ${found.value}`),
            found.scope === "offline" ? badge("só análise local", "neutral") : null,
            found.scope === "links" ? badge("só links de busca", "neutral") : null);
        }
        detected.replaceChildren(el("div", {}, ...parts),
          ...(found.warnings || []).map((text) => el("p", { class: "osint-warning" }, text)));
        drawModules(detectedType);
      } catch (err) {
        detectedType = "";
        detected.replaceChildren(inlineError(err.message));
      }
    }
    value.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(detect, 350); });
    typeSelect.addEventListener("change", detect);

    async function submit(event) {
      event.preventDefault();
      error.replaceChildren();
      const body = {
        target: value.value.trim(), title: title.value.trim(),
        tags: tags.value.split(",").map((item) => item.trim()).filter(Boolean),
        options: { max_depth: Number(depth.value), use_cache: useCache.checked },
      };
      if (typeSelect.value) body.type = typeSelect.value;
      try {
        const created = await api("/api/osint/investigations", { method: "POST", body: JSON.stringify(body) });
        G.go("osint", created.id);
      } catch (err) {
        error.replaceChildren(inlineError(err.message));
      }
    }

    const field = (label, control) => el("label", { class: "field" }, el("span", {}, label), control);
    root.append(panel({ title: "Nova investigação" },
      el("form", { class: "osint-form", onSubmit: submit },
        el("div", { class: "osint-row" }, field("Alvo", value), field("Tipo", typeSelect)),
        detected,
        el("div", { class: "osint-row" }, field("Título", title), field("Etiquetas", tags)),
        el("div", { class: "osint-row osint-inline" }, depth,
          el("label", { class: "sniper-check" }, useCache, el("span", {}, "Usar cache (desmarque para forçar atualização)"))),
        el("h3", { class: "sniper-subhead" }, "Módulos e fontes"), modules,
        error,
        el("div", { class: "sniper-actions" }, el("button", { class: "button button-primary", type: "submit" }, "Investigar"))),
      el("details", { class: "osint-limits" }, el("summary", {}, "Limites e regras"),
        el("ul", {}, ...catalog.limitations.map((text) => el("li", {}, text))),
        el("p", {}, "CPF é aceito só com a análise local (dígitos e região fiscal). Busca de pessoa física não é feita. Para dados fornecidos por pessoas, use o Cadastro autorizado."))));
    drawModules("");

    const list = await api("/api/osint/investigations");
    root.append(panel({ title: "Investigações", caption: `${list.total}` },
      list.items.length
        ? el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
            el("thead", {}, el("tr", {}, ...["Título", "Alvo", "Situação", "Execuções", "Etiquetas", "Atualizada"].map((h) => el("th", { scope: "col" }, h)))),
            el("tbody", {}, ...list.items.map((item) => el("tr", {},
              el("td", {}, el("a", { href: `#/osint/${item.id}` }, item.title)),
              el("td", {}, el("code", {}, item.target_value)),
              el("td", {}, RUN_STATUS[item.status] || item.status || "—"),
              el("td", {}, String(item.run_count)),
              el("td", {}, item.tags.join(", ")),
              el("td", {}, fmt(item.updated_at)))))))
        : el("p", { class: "panel-empty" }, "Nenhuma investigação ainda.")));
  }

  /* --------------------------------------------------------- results */

  function resultsTable(items, kind) {
    const text = el("input", { class: "input compact-input", type: "search", placeholder: "filtrar", "aria-label": "Filtrar resultados" });
    const statusFilter = el("select", { class: "input compact-select", "aria-label": "Situação" }, el("option", { value: "" }, "Todas as situações"),
      ...Object.entries(STATUS).map(([key, [label]]) => el("option", { value: key }, label)));
    const sourceNames = [...new Set(items.flatMap((item) => item.sources.map((source) => source.source)))].sort();
    const sourceFilter = el("select", { class: "input compact-select", "aria-label": "Fonte" }, el("option", { value: "" }, "Todas as fontes"),
      ...sourceNames.map((name) => el("option", { value: name }, name)));
    const body = el("tbody");
    const count = el("span", { class: "muted", "aria-live": "polite" });

    function draw() {
      const needle = text.value.trim().toLowerCase();
      const rows = items.filter((item) =>
        (!statusFilter.value || item.status === statusFilter.value) &&
        (!sourceFilter.value || item.sources.some((source) => source.source === sourceFilter.value)) &&
        (!needle || `${item.subject} ${item.type} ${item.value}`.toLowerCase().includes(needle)));
      count.textContent = `${rows.length} de ${items.length}`;
      body.replaceChildren(...rows.slice(0, 1000).map((item) => {
        const details = Object.entries(item.details || {}).filter(([, value]) => value !== "" && value !== null && value !== undefined);
        return el("tr", { class: (item.flags || []).length ? "osint-flagged" : null },
          el("td", {}, el("code", {}, item.subject)),
          el("td", {}, item.type),
          el("td", { class: "osint-value" }, item.type === "search-link" ? extLink(item.value, (item.details || {}).label) : item.value,
            (item.flags || []).includes("possivelmente-residencial") ? badge("possivelmente residencial", "warning") : null,
            details.length ? el("details", {}, el("summary", {}, "detalhes"),
              el("dl", { class: "kv-list" }, ...details.flatMap(([key, value]) => [el("dt", {}, key), el("dd", {}, Array.isArray(value) ? value.join(", ") : typeof value === "object" ? JSON.stringify(value) : String(value))]))) : null),
          el("td", {}, statusBadge(item.status), el("br"), el("small", { class: "muted" }, CONFIDENCE[item.confidence] || item.confidence)),
          el("td", {}, ...item.sources.map((source) => el("div", {}, source.url ? extLink(source.url, source.source) : source.source, source.cached ? badge("cache", "neutral") : null))),
          el("td", {}, fmt(item.collected_at)));
      }));
    }
    [text, statusFilter, sourceFilter].forEach((control) => control.addEventListener("input", draw));
    draw();
    if (!items.length) return el("p", { class: "panel-empty" }, kind === "contacts" ? "Nenhum contato institucional encontrado." : "Nenhum resultado nesta aba.");
    return el("div", {}, el("div", { class: "osint-filters" }, text, statusFilter, sourceFilter, count),
      el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
        el("thead", {}, el("tr", {}, ...["Assunto", "Tipo", "Valor", "Situação", "Fontes", "Coletado (UTC)"].map((h) => el("th", { scope: "col" }, h)))), body)));
  }

  function sourcesTable(rows) {
    if (!rows.length) return el("p", { class: "panel-empty" }, "Nenhuma fonte consultada (alvo de análise local).");
    const order = { error: 0, timeout: 1, "rate-limited": 2, "key-missing": 3, "tool-missing": 4, pending: 5, ok: 6, empty: 7 };
    const sorted = [...rows].sort((a, b) => (order[a.status] ?? 8) - (order[b.status] ?? 8) || a.source.localeCompare(b.source));
    const counts = {};
    rows.forEach((row) => (counts[row.state] = (counts[row.state] || 0) + 1));
    return el("div", {},
      el("p", { class: "osint-counts" }, ...Object.entries(counts).map(([state, n]) => badge(`${state}: ${n}`, "neutral"))),
      el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
        el("thead", {}, el("tr", {}, ...["Fonte", "Indicador", "Estado", "Resultados", "Tempo", "Detalhe"].map((h) => el("th", { scope: "col" }, h)))),
        el("tbody", {}, ...sorted.map((row) => el("tr", {},
          el("td", {}, row.source), el("td", {}, el("code", {}, row.indicator)),
          el("td", {}, badge(row.state + (row.cached ? " (cache)" : ""), SOURCE_TONE[row.status] || "neutral")),
          el("td", {}, String(row.count)), el("td", {}, `${row.elapsed_ms} ms`), el("td", { class: "osint-value" }, row.error)))))));
  }

  function relationsView(report, refresh) {
    if (!report.relationships.length) return el("p", { class: "panel-empty" }, "Nenhuma relação registrada.");
    async function decide(relation, decision) {
      const note = decision === "pendente" ? "" : window.prompt(`Nota para "${decision}" (opcional):`, "") ?? null;
      if (note === null) return;
      try {
        await api(`/api/osint/investigations/${report.id}/relations`, { method: "POST", body: JSON.stringify({ key: relation.key, decision, note }) });
        toast(`Relação ${decision}`);
        refresh();
      } catch (err) {
        toast(err.message, "danger");
      }
    }
    return el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
      el("thead", {}, el("tr", {}, ...["Origem", "Relação", "Destino", "Natureza", "Evidência", "Fonte e data", "Decisão"].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, ...report.relationships.map((relation) => el("tr", {},
        el("td", {}, el("code", {}, relation.source)), el("td", {}, relation.relation), el("td", {}, el("code", {}, relation.target)),
        el("td", {}, badge(relation.kind, relation.kind === "documentada" ? "success" : "warning")),
        el("td", { class: "osint-value" }, relation.evidence.length ? relation.evidence.join(" · ") : "—"),
        el("td", {}, relation.source_name, el("br"), el("small", { class: "muted" }, fmt(relation.collected_at))),
        el("td", {}, el("strong", {}, relation.decision),
          relation.kind === "inferida" ? el("div", { class: "osint-decide" },
            el("button", { type: "button", class: "button button-small button-secondary", onClick: () => decide(relation, "confirmada") }, "Confirmar"),
            el("button", { type: "button", class: "button button-small button-secondary", onClick: () => decide(relation, "rejeitada") }, "Rejeitar"),
            relation.decision !== "pendente" ? el("button", { type: "button", class: "button button-small button-ghost", onClick: () => decide(relation, "pendente") }, "Desfazer") : null) : null,
          relation.history.length ? el("details", {}, el("summary", {}, `histórico (${relation.history.length})`),
            el("ul", {}, ...relation.history.map((entry) => el("li", {}, `${fmt(entry.at)} ${entry.actor}: ${entry.from_decision} → ${entry.to_decision}${entry.note ? ` (${entry.note})` : ""}`)))) : null))))));
  }

  /* ------------------------------------------------------------- graph */

  function graphView(graph) {
    if (graph.nodes.length < 2) return el("p", { class: "panel-empty" }, "Sem relações para desenhar.");
    const width = 900;
    const height = 560;
    const neighbours = new Map(graph.nodes.map((node) => [node.id, []]));
    graph.edges.forEach((edge) => { neighbours.get(edge.source)?.push(edge.target); neighbours.get(edge.target)?.push(edge.source); });
    const root = graph.nodes.find((node) => node.root) || graph.nodes[0];
    const level = new Map([[root.id, 0]]);
    const queue = [root.id];
    while (queue.length) {
      const id = queue.shift();
      for (const next of neighbours.get(id) || []) if (!level.has(next)) { level.set(next, level.get(id) + 1); queue.push(next); }
    }
    const rings = {};
    graph.nodes.forEach((node) => (rings[level.get(node.id) ?? 4] ||= []).push(node));
    const pos = new Map();
    Object.entries(rings).forEach(([ring, nodes]) => {
      const radius = Number(ring) * 120;
      nodes.forEach((node, index) => {
        const angle = (2 * Math.PI * index) / nodes.length + Number(ring) * 0.4;
        pos.set(node.id, { x: width / 2 + radius * Math.cos(angle), y: height / 2 + radius * Math.sin(angle) });
      });
    });
    const detail = el("div", { class: "osint-graph-detail", "aria-live": "polite" }, "Selecione um nó ou uma ligação (clique ou Enter).");
    const view = { x: 0, y: 0, w: width, h: height };
    const svg = svgEl("svg", { class: "osint-graph", viewBox: `0 0 ${width} ${height}`, role: "group", "aria-label": `Grafo com ${graph.nodes.length} nós e ${graph.edges.length} ligações` });
    const setView = () => svg.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
    function zoom(factor) {
      const cx = view.x + view.w / 2;
      const cy = view.y + view.h / 2;
      view.w = Math.min(width * 3, Math.max(width / 6, view.w * factor));
      view.h = view.w * (height / width);
      view.x = cx - view.w / 2;
      view.y = cy - view.h / 2;
      setView();
    }
    svg.addEventListener("wheel", (event) => { event.preventDefault(); zoom(event.deltaY < 0 ? 0.8 : 1.25); }, { passive: false });
    graph.edges.forEach((edge) => {
      const a = pos.get(edge.source);
      const b = pos.get(edge.target);
      if (!a || !b) return;
      const line = svgEl("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: `osint-edge osint-edge-${edge.kind === "documentada" ? "doc" : "inf"}`, tabindex: "0", role: "button",
        "aria-label": `${edge.source} ${edge.relation} ${edge.target} (${edge.kind})` });
      const show = () => detail.replaceChildren(el("strong", {}, `${edge.relation} (${edge.kind})`), el("p", {}, `${edge.source} → ${edge.target}`),
        el("p", { class: "muted" }, `${edge.source_name} · ${fmt(edge.collected_at)}`), ...(edge.evidence || []).map((text) => el("p", { class: "osint-value" }, text)));
      line.addEventListener("click", show);
      line.addEventListener("keydown", (event) => { if (event.key === "Enter") show(); });
      svg.append(line);
    });
    graph.nodes.forEach((node) => {
      const p = pos.get(node.id);
      const group = svgEl("g", { class: `osint-node${node.root ? " is-root" : ""}`, transform: `translate(${p.x},${p.y})`, tabindex: "0", role: "button", "aria-label": `${node.type} ${node.label}` },
        svgEl("circle", { r: node.root ? 11 : 7 }),
        svgEl("text", { x: 10, y: 4, text: node.label.length > 32 ? `${node.label.slice(0, 31)}…` : node.label }));
      const show = () => {
        const links = graph.edges.filter((edge) => edge.source === node.id || edge.target === node.id);
        detail.replaceChildren(el("strong", {}, `${node.type}: ${node.label}`),
          el("ul", {}, ...links.slice(0, 30).map((edge) => el("li", {}, `${edge.relation} ${edge.source === node.id ? "→ " + edge.target : "← " + edge.source} (${edge.kind}, ${edge.source_name})`))));
      };
      group.addEventListener("click", show);
      group.addEventListener("keydown", (event) => { if (event.key === "Enter") show(); });
      svg.append(group);
    });
    return el("div", { class: "osint-graph-wrap" },
      el("div", { class: "osint-graph-tools" },
        el("button", { type: "button", class: "button button-small button-secondary", "aria-label": "Aproximar", onClick: () => zoom(0.8) }, "+"),
        el("button", { type: "button", class: "button button-small button-secondary", "aria-label": "Afastar", onClick: () => zoom(1.25) }, "−"),
        el("button", { type: "button", class: "button button-small button-ghost", onClick: () => { Object.assign(view, { x: 0, y: 0, w: width, h: height }); setView(); } }, "Ajustar"),
        el("span", { class: "muted" }, ` ${graph.nodes.length} nós${graph.truncated ? ` (limite de ${graph.limit})` : ""} · linha cheia: documentada · tracejada: inferida · relações rejeitadas não aparecem`)),
      svg, detail);
  }

  /* --------------------------------------------------------------- map */

  function mapView(report) {
    const { points, excluded, tiles_notice: notice } = report.map;
    const items = [];
    if (!points.length) items.push(el("p", { class: "panel-empty" }, "Nenhuma localização aproximada."));
    points.forEach((point) => {
      const holder = el("div");
      items.push(el("div", { class: "osint-map-point" },
        el("p", {}, el("strong", {}, point.label), ` · ${point.kind} · precisão: ${point.accuracy} · raio de incerteza ≈ ${point.radius_km} km`),
        el("p", { class: "muted" }, `${Number(point.lat).toFixed(3)}, ${Number(point.lon).toFixed(3)} · ${point.source} · ${fmt(point.collected_at)}`),
        el("button", { type: "button", class: "button button-small button-secondary", onClick: (event) => {
          event.target.remove();
          const zoom = point.radius_km >= 500 ? 3 : point.radius_km >= 50 ? 6 : 11;
          holder.replaceChildren(G.streetMap({ lat: Number(point.lat), lon: Number(point.lon), zoom, label: point.label, radiusKm: Number(point.radius_km) }));
        } }, "Mostrar no mapa de ruas"),
        holder));
    });
    return el("div", { class: "osint-map" },
      el("p", { class: "tool-limit" }, "A geolocalização indica a rede ou a sede comercial, nunca a residência de uma pessoa. O círculo mostra a margem de erro. ", notice),
      ...items,
      excluded.length ? el("div", {}, el("h3", { class: "sniper-subhead" }, "Fora do mapa"),
        el("ul", {}, ...excluded.map((item) => el("li", {}, `${item.label}: ${item.reason}`)))) : null);
  }

  /* ------------------------------------------------------------- files */

  function filesView(report, refresh) {
    const input = el("input", { type: "file", "aria-label": "Arquivo para analisar" });
    const lookup = el("input", { type: "checkbox" });
    const status = el("p", { class: "muted", "aria-live": "polite" });
    input.addEventListener("change", async () => {
      const file = input.files[0];
      if (!file) return;
      if (file.size > 4 * 1024 * 1024) { status.textContent = "Arquivo maior que 4 MiB."; return; }
      status.textContent = "Calculando hashes…";
      const buffer = new Uint8Array(await file.arrayBuffer());
      let binary = "";
      for (let i = 0; i < buffer.length; i += 0x8000) binary += String.fromCharCode(...buffer.subarray(i, i + 0x8000));
      try {
        await api(`/api/osint/investigations/${report.id}/files`, { method: "POST", body: JSON.stringify({ filename: file.name, content_base64: btoa(binary), lookup: lookup.checked }) });
        toast("Arquivo analisado");
        refresh();
      } catch (err) {
        status.textContent = err.message;
      }
    });
    return el("div", {},
      el("p", { class: "tool-limit" }, "O arquivo é lido só para calcular hashes e extrair metadados (EXIF, PDF, Office); o conteúdo não é guardado nem enviado a nenhuma fonte."),
      el("label", { class: "field" }, el("span", {}, "Enviar arquivo"), input),
      el("label", { class: "sniper-check" }, lookup, el("span", {}, "Consultar o SHA-256 em bases públicas (CIRCL, MalwareBazaar, VirusTotal, OTX, ThreatFox); só o hash sai da máquina")),
      status,
      ...report.files.map((file) => el("details", { class: "osint-file" },
        el("summary", {}, `${file.filename} · ${file.format || "formato desconhecido"} · ${file.size} bytes`),
        el("dl", { class: "kv-list" }, el("dt", {}, "SHA-256"), el("dd", {}, el("code", {}, file.sha256)), el("dt", {}, "SHA-1"), el("dd", {}, el("code", {}, file.sha1)),
          el("dt", {}, "MD5"), el("dd", {}, el("code", {}, file.md5)), el("dt", {}, "Enviado"), el("dd", {}, fmt(file.created_at))),
        file.lookup ? el("div", {},
          el("p", {}, el("strong", {}, "Consulta do hash: "), ...file.lookup.sources.map((source) => badge(`${source.source}: ${source.state}`, "neutral"))),
          file.lookup.results.length
            ? el("ul", {}, ...file.lookup.results.map((item) => el("li", {}, `${item.source} · ${item.type}: ${item.value} `, item.url ? extLink(item.url, "fonte") : null)))
            : el("p", { class: "muted" }, file.lookup.status === "running" ? "consultando…" : "nenhuma base conhece este hash")) : null,
        el("pre", { class: "osint-pre" }, JSON.stringify(file.metadata, null, 2)))));
  }

  function diffView(diff) {
    if (!diff) return el("p", { class: "panel-empty" }, "Reexecute a investigação para comparar com a execução anterior.");
    const list = (items, render) => (items.length ? el("ul", {}, ...items.map((item) => el("li", {}, render(item)))) : el("p", { class: "muted" }, "nada"));
    return el("div", { class: "osint-diff" },
      el("p", {}, `Execução ${diff.from_run} → ${diff.to_run}`),
      el("h3", { class: "sniper-subhead" }, `Novos (${diff.added.length})`), list(diff.added, (item) => `${item.subject} · ${item.type}: ${item.value}`),
      el("h3", { class: "sniper-subhead" }, `Alterados (${diff.changed.length})`), list(diff.changed, (item) => `${item.subject} · ${item.type}: ${item.before.join(", ")} → ${item.after.join(", ")}`),
      el("h3", { class: "sniper-subhead" }, `Removidos (${diff.removed.length})`), list(diff.removed, (item) => `${item.subject} · ${item.type}: ${item.value}`));
  }

  function timelineView(report, refresh) {
    const note = el("textarea", { class: "input", rows: 3, maxlength: 5000, "aria-label": "Nova nota", placeholder: "Nota (fica na linha do tempo e nos exports)" });
    const tags = el("input", { class: "input", value: report.tags.join(", "), "aria-label": "Etiquetas" });
    return el("div", { class: "osint-timeline" },
      el("form", { class: "osint-row", onSubmit: async (event) => {
        event.preventDefault();
        if (!note.value.trim()) return;
        try { await api(`/api/osint/investigations/${report.id}/notes`, { method: "POST", body: JSON.stringify({ body: note.value }) }); refresh(); } catch (err) { toast(err.message, "danger"); }
      } }, note, el("button", { type: "submit", class: "button button-secondary" }, "Adicionar nota")),
      el("form", { class: "osint-row", onSubmit: async (event) => {
        event.preventDefault();
        try {
          await api(`/api/osint/investigations/${report.id}/tags`, { method: "PUT", body: JSON.stringify({ tags: tags.value.split(",").map((item) => item.trim()).filter(Boolean) }) });
          toast("Etiquetas salvas");
          refresh();
        } catch (err) { toast(err.message, "danger"); }
      } }, tags, el("button", { type: "submit", class: "button button-secondary" }, "Salvar etiquetas")),
      el("ol", { class: "osint-events" }, ...[...report.timeline].reverse().map((event) => el("li", {},
        el("time", {}, fmt(event.at)), " ", badge(event.kind, "neutral"), " ", event.text, event.actor ? el("small", { class: "muted" }, ` — ${event.actor}`) : null))));
  }

  /* ------------------------------------------------------- investigation */

  async function renderInvestigation(root, id, tabParam) {
    let active = TABS.some(([key]) => key === tabParam) ? tabParam : "overview";
    let timer = null;
    const head = el("div");
    const tabBar = el("nav", { class: "sniper-tabs", role: "tablist", "aria-label": "Seções da investigação" });
    const body = el("div", { class: "osint-body", role: "tabpanel" });
    root.append(head, tabBar, body);
    G.cleanupFns.push(() => clearTimeout(timer));

    async function refresh() {
      clearTimeout(timer);
      let report;
      try {
        report = await api(`/api/osint/investigations/${id}`);
      } catch (err) {
        body.replaceChildren(inlineError(err.message));
        return;
      }
      draw(report);
      if (report.status === "running") timer = setTimeout(refresh, POLL_MS);
    }

    function draw(report) {
      const running = report.status === "running";
      const progress = report.progress || {};
      const fresh = el("input", { type: "checkbox" });
      head.replaceChildren(panel({ title: report.title },
        el("p", {}, el("code", {}, report.target_value), " ", badge(report.target_type, "info"), " ", badge(RUN_STATUS[report.status] || report.status, running ? "info" : "neutral"),
          ...report.tags.map((tag) => badge(`#${tag}`, "neutral"))),
        report.purpose && report.purpose !== "não informada" ? el("p", { class: "muted" }, `Finalidade: ${report.purpose}`) : null,
        running ? el("div", { class: "osint-progress", role: "status" },
          el("progress", { max: progress.sources_total || 1, value: (progress.sources_total || 0) - (progress.sources_pending || 0) }),
          el("span", {}, ` ${progress.sources_total - progress.sources_pending || 0} de ${progress.sources_total || 0} consultas respondidas; resultados parciais abaixo`)) : null,
        el("div", { class: "osint-actions" },
          running ? el("button", { type: "button", class: "button button-secondary", onClick: async () => { await api(`/api/osint/investigations/${id}/cancel`, { method: "POST", body: "{}" }); refresh(); } }, "Cancelar")
            : el("span", {}, el("button", { type: "button", class: "button button-primary", onClick: async () => {
                try { await api(`/api/osint/investigations/${id}/run`, { method: "POST", body: JSON.stringify({ use_cache: !fresh.checked }) }); refresh(); } catch (err) { toast(err.message, "danger"); }
              } }, "Reexecutar"), el("label", { class: "sniper-check" }, fresh, el("span", {}, "forçar atualização (sem cache)"))),
          ...["json", "csv", "html"].map((format) => el("a", { class: "button button-secondary button-small", href: `/api/osint/investigations/${id}/export?format=${format}`, download: "" }, format.toUpperCase())),
          el("button", { type: "button", class: "button button-danger button-small", onClick: async () => {
            const ok = await G.confirm({ title: "Excluir investigação", message: "Apaga a investigação, todas as execuções, buscas, cache, arquivos, notas e decisões. Não há como desfazer.", confirmLabel: "Excluir", danger: true });
            if (!ok) return;
            await api(`/api/osint/investigations/${id}`, { method: "DELETE" });
            toast("Investigação excluída");
            G.go("osint");
          } }, "Excluir"))));
      const counts = { overview: report.tabs.overview, infrastructure: report.tabs.infrastructure, contacts: report.tabs.contacts, sources: report.sources.length,
        relations: report.relationships.length, files: report.files.length, map: report.map.points.length };
      tabBar.replaceChildren(...TABS.map(([key, label]) => el("button", { type: "button", role: "tab", "aria-selected": key === active ? "true" : "false",
        class: `button button-small ${key === active ? "button-primary" : "button-secondary"}`,
        onClick: () => { active = key; history.replaceState(null, "", `#/osint/${id}/${key}`); draw(report); } },
        counts[key] !== undefined ? `${label} (${counts[key]})` : label)));
      const results = (tab) => report.results.filter((item) => item.tab === tab);
      const sections = {
        overview: () => el("div", {},
          report.address_divergences.length ? el("div", { class: "osint-divergence" }, el("h3", { class: "sniper-subhead" }, "Endereços divergentes"),
            ...report.address_divergences.map((item) => el("div", {}, el("p", { class: "muted" }, item.meaning),
              el("ul", {}, ...item.values.map((entry) => el("li", {}, `${entry.value} — ${entry.sources.join(", ")} (${fmt(entry.collected_at)})`)))))) : null,
          resultsTable(results("overview"), "overview"),
          report.suppressed.length ? el("details", {}, el("summary", {}, `Omitidos pela política de dados pessoais (${report.suppressed.length})`),
            el("ul", {}, ...report.suppressed.slice(0, 200).map((item) => el("li", {}, `${item.result_type}: ${item.reason}`)))) : null,
          el("details", { class: "osint-limits" }, el("summary", {}, "Limitações"), el("ul", {}, ...report.limitations.map((text) => el("li", {}, text))))),
        sources: () => sourcesTable(report.sources),
        infrastructure: () => resultsTable(results("infrastructure"), "infrastructure"),
        contacts: () => resultsTable(results("contacts"), "contacts"),
        relations: () => relationsView(report, refresh),
        graph: () => graphView(report.graph),
        map: () => mapView(report),
        files: () => filesView(report, refresh),
        diff: () => diffView(report.diff),
        timeline: () => timelineView(report, refresh),
      };
      const focused = document.activeElement;
      const keepFocus = body.contains(focused) && focused.tagName === "INPUT";
      if (!(keepFocus && running)) body.replaceChildren(sections[active]());
    }

    head.append(loadingBlock("Carregando…"));
    await refresh();
  }

  async function renderOsint(root, params) {
    const [id, tab] = params || [];
    root.replaceChildren(pageHeader({ title: "OSINT Investigation" }));
    const content = el("div", { class: "osint" });
    root.append(content);
    if (id) return renderInvestigation(content, id, tab);
    return renderHome(content);
  }

  /* --------------------------------------------------- people registry */

  let registryToken = "";

  function registryApi(path, options = {}) {
    return api(path, { ...options, headers: { ...(options.headers || {}), "X-Garbage-Registry-Token": registryToken } }).catch((err) => {
      if (err.status === 401) registryToken = "";
      throw err;
    });
  }

  async function renderRegistry(root, params) {
    root.replaceChildren(pageHeader({ title: "Cadastro autorizado" }));
    const content = el("div", { class: "osint" });
    root.append(content,
      el("p", { class: "tool-limit" }, "Só dados fornecidos pela própria pessoa ou por quem tem autorização para tratá-los, com fonte e finalidade. ",
        "O cadastro não pesquisa nada, não aceita CPF nem endereço residencial e fica fora de correlação, grafo, mapa e busca global."));
    const status = await registryApi("/api/registry/status");
    if (!status.unlocked) return renderUnlock(content, status);
    if (params && params[0]) return renderPerson(content, params[0]);
    return renderPeople(content);
  }

  function renderUnlock(root, status) {
    const pass = el("input", { class: "input", type: "password", autocomplete: status.configured ? "current-password" : "new-password", minlength: 10, required: true, "aria-label": "Senha do cadastro" });
    const confirm = el("input", { class: "input", type: "password", autocomplete: "new-password", minlength: 10, required: true, "aria-label": "Repita a senha" });
    const error = el("div");
    root.append(panel({ title: status.configured ? "Desbloquear" : "Definir senha" },
      el("form", { class: "osint-form", onSubmit: async (event) => {
        event.preventDefault();
        error.replaceChildren();
        if (!status.configured && pass.value !== confirm.value) { error.replaceChildren(inlineError("As senhas não conferem.")); return; }
        try {
          const result = await api(status.configured ? "/api/registry/unlock" : "/api/registry/setup", { method: "POST", body: JSON.stringify({ passphrase: pass.value }) });
          registryToken = result.token;
          pass.value = "";
          confirm.value = "";
          G.go("registry");
        } catch (err) {
          error.replaceChildren(inlineError(err.message));
        }
      } },
        el("label", { class: "field" }, el("span", {}, "Senha"), pass),
        status.configured ? null : el("label", { class: "field" }, el("span", {}, "Repita a senha"), confirm),
        el("p", { class: "muted" }, status.configured ? `A sessão expira após ${status.session_minutes} minutos sem uso.` : "Mínimo de 10 caracteres. A senha é guardada só como hash scrypt; se for perdida, o cadastro não pode ser aberto."),
        error, el("button", { type: "submit", class: "button button-primary" }, status.configured ? "Desbloquear" : "Definir e desbloquear"))));
  }

  function personForm(initial, onSubmit, { creating }) {
    const fields = {};
    const states = {};
    const labels = { name: "Nome informado", email: "E-mail informado", phone: "Telefone informado", organization: "Organização ou vínculo", notes: "Observações" };
    const rows = Object.entries(labels).map(([key, label]) => {
      fields[key] = key === "notes" ? el("textarea", { class: "input", rows: 2, maxlength: 2000 }) : el("input", { class: "input", maxlength: 254, autocomplete: "off" });
      fields[key].value = initial[key] || "";
      states[key] = el("select", { class: "input compact-select", "aria-label": `Situação de ${label}` }, ...["fornecido", "verificado", "inferido"].map((state) => el("option", { value: state }, state)));
      states[key].value = (initial.field_status || {})[key] || "fornecido";
      return el("div", { class: "osint-row" }, el("label", { class: "field" }, el("span", {}, label), fields[key]), key === "notes" ? null : states[key]);
    });
    const source = el("input", { class: "input", required: true, maxlength: 300, value: initial.source || "", placeholder: "ex.: formulário assinado, e-mail da própria pessoa" });
    const obtained = el("input", { class: "input", type: "date", required: creating, value: initial.obtained_at || "" });
    const purpose = el("textarea", { class: "input", required: true, minlength: 10, rows: 2, value: initial.purpose || "" });
    purpose.value = initial.purpose || "";
    const reference = el("input", { class: "input", maxlength: 300, value: initial.authorization_ref || "", placeholder: "nº do termo, contrato ou protocolo" });
    const retention = el("input", { class: "input", type: "date", value: initial.retention_until || "" });
    const authorized = el("input", { type: "checkbox", required: creating, checked: !!initial.authorized });
    const error = el("div");
    return el("form", { class: "osint-form", onSubmit: async (event) => {
      event.preventDefault();
      error.replaceChildren();
      const body = { source: source.value, purpose: purpose.value, retention_until: retention.value || "", field_status: {} };
      for (const key of Object.keys(labels)) {
        body[key] = fields[key].value;
        if (key !== "notes" && fields[key].value) body.field_status[key] = states[key].value;
      }
      if (creating) Object.assign(body, { obtained_at: obtained.value, authorization_ref: reference.value, authorized: authorized.checked });
      try { await onSubmit(body); } catch (err) { error.replaceChildren(inlineError(err.message)); }
    } }, ...rows,
      el("div", { class: "osint-row" }, el("label", { class: "field" }, el("span", {}, "Fonte (obrigatória)"), source),
        creating ? el("label", { class: "field" }, el("span", {}, "Data de obtenção"), obtained) : null),
      el("label", { class: "field" }, el("span", {}, "Finalidade (obrigatória)"), purpose),
      el("div", { class: "osint-row" }, creating ? el("label", { class: "field" }, el("span", {}, "Referência da autorização"), reference) : null,
        el("label", { class: "field" }, el("span", {}, "Reter até"), retention)),
      creating ? el("label", { class: "sniper-check" }, authorized, el("span", {}, "Confirmo que o tratamento destes dados está autorizado")) : null,
      error, el("button", { type: "submit", class: "button button-primary" }, creating ? "Salvar registro" : "Salvar correção"));
  }

  async function renderPeople(root) {
    const list = el("div");
    const query = el("input", { class: "input compact-input", type: "search", placeholder: "buscar no cadastro", "aria-label": "Buscar no cadastro" });
    async function load() {
      const data = query.value.trim()
        ? await registryApi("/api/registry/search", { method: "POST", body: JSON.stringify({ query: query.value.trim() }) })
        : await registryApi("/api/registry/people");
      list.replaceChildren(data.items.length ? el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
        el("thead", {}, el("tr", {}, ...["Nome", "Organização", "Fonte", "Finalidade", "Não verificados", "Retenção"].map((h) => el("th", { scope: "col" }, h)))),
        el("tbody", {}, ...data.items.map((item) => el("tr", {},
          el("td", {}, el("a", { href: `#/registry/${item.id}` }, item.revoked_at ? "(autorização revogada)" : item.name || item.email || item.phone || "—")),
          el("td", {}, item.organization), el("td", {}, item.source), el("td", {}, item.purpose),
          el("td", {}, item.unverified_fields.length ? badge(item.unverified_fields.join(", "), "warning") : badge("todos verificados", "success")),
          el("td", {}, item.retention_until || "—"))))))
        : el("p", { class: "panel-empty" }, "Nenhum registro."));
    }
    let timer = null;
    query.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(load, 300); });
    root.append(panel({ title: "Registros", actions: [query, el("button", { type: "button", class: "button button-secondary button-small", onClick: async () => { await registryApi("/api/registry/lock", { method: "POST", body: "{}" }); registryToken = ""; G.go("registry"); } }, "Bloquear")] }, list),
      panel({ title: "Novo registro" }, personForm({}, async (body) => {
        const created = await registryApi("/api/registry/people", { method: "POST", body: JSON.stringify(body) });
        toast("Registro salvo");
        G.go("registry", created.id);
      }, { creating: true })));
    await load();
  }

  async function renderPerson(root, personId) {
    const person = await registryApi(`/api/registry/people/${personId}`);
    root.append(...[panel({ title: person.revoked_at ? "Registro com autorização revogada" : person.name || person.email || "Registro",
      actions: [el("a", { class: "button button-secondary button-small", href: "#/registry" }, "Voltar")] },
      el("dl", { class: "kv-list" }, ...["name", "email", "phone", "organization", "notes"].filter((key) => person[key]).flatMap((key) =>
        [el("dt", {}, key), el("dd", {}, person[key], " ", badge(person.field_status[key] || "fornecido", person.field_status[key] === "verificado" ? "success" : "warning"))]),
        el("dt", {}, "Fonte"), el("dd", {}, person.source), el("dt", {}, "Obtido em"), el("dd", {}, person.obtained_at),
        el("dt", {}, "Finalidade"), el("dd", {}, person.purpose), el("dt", {}, "Autorização"), el("dd", {}, person.authorization_ref || "confirmada"),
        el("dt", {}, "Reter até"), el("dd", {}, person.retention_until || "—"),
        person.revoked_at ? el("dt", {}, "Revogada em") : null, person.revoked_at ? el("dd", {}, `${fmt(person.revoked_at)} ${person.revocation_note || ""}`) : null),
      el("div", { class: "osint-actions" },
        el("button", { type: "button", class: "button button-secondary button-small", onClick: async () => {
          const response = await fetch(`/api/registry/people/${personId}/export`, { headers: { "X-Garbage-Registry-Token": registryToken } });
          if (!response.ok) { toast("Falha ao exportar", "danger"); return; }
          const url = URL.createObjectURL(await response.blob());
          el("a", { href: url, download: `registro-${personId.slice(0, 8)}.json` }).click();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        } }, "Exportar dados do titular"),
        person.revoked_at ? null : el("button", { type: "button", class: "button button-secondary button-small", onClick: async () => {
          const note = window.prompt("Motivo da revogação (opcional). Os dados pessoais serão apagados agora.", "");
          if (note === null) return;
          await registryApi(`/api/registry/people/${personId}/revoke`, { method: "POST", body: JSON.stringify({ note }) });
          toast("Autorização revogada; dados apagados");
          G.go("registry", personId);
        } }, "Revogar autorização"),
        el("button", { type: "button", class: "button button-danger button-small", onClick: async () => {
          const ok = await G.confirm({ title: "Excluir registro", message: "Apaga o registro e todo o histórico com valores antigos. Fica só um marcador anônimo da exclusão.", confirmLabel: "Excluir", danger: true });
          if (!ok) return;
          await registryApi(`/api/registry/people/${personId}`, { method: "DELETE" });
          toast("Registro excluído");
          G.go("registry");
        } }, "Excluir"))),
    person.revoked_at ? null : panel({ title: "Corrigir" }, personForm(person, async (body) => {
      await registryApi(`/api/registry/people/${personId}`, { method: "PATCH", body: JSON.stringify(body) });
      toast("Correção salva");
      G.go("registry", personId);
    }, { creating: false })),
    panel({ title: "Histórico" }, el("ol", { class: "osint-events" }, ...person.history.map((entry) => el("li", {},
      el("time", {}, fmt(entry.at)), " ", badge(entry.action, "neutral"), ` ${entry.actor} `,
      el("details", {}, el("summary", {}, "alterações"), el("pre", { class: "osint-pre" }, JSON.stringify(entry.changes, null, 2)))))))].filter(Boolean));
  }

  G.views.osint = renderOsint;
  G.views.registry = renderRegistry;
})();
