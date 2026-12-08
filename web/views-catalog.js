"use strict";

/* Catálogo de funções: 2.947 funções candidatas (grupos A–J), 152 funções
   OSINT e 287 fontes (286 ligadas + 1 mapeada, sem conector).
   Rota: #/catalog[/<aba>] — abas: candidatas, osint, fontes.
   Os números do cabeçalho vêm de /api/catalog/stats; as listas são
   paginadas pela API (50 por página) e nunca renderizam tudo de uma vez.
   Fonte mapeada nunca é apresentada como ligada: ela fica na subseção
   própria, marcada "mapeadas — sem conector".

   Valores da API chegam à página por el() (nós de texto); links externos
   só abrem URLs http(s). */

(function () {
  const G = window.GARBAGE;
  const { el, api, pageHeader, panel, badge, loadingBlock, inlineError, tabs, metric, kvList } = G;

  const GROUPS = ["A", "B", "C", "D", "E", "F", "G", "H", "I", "J"];
  const PRIORITY_LABEL = { alta: "alta", media: "média", baixa: "baixa" };
  const PRIORITY_TONE = { alta: "danger", media: "warning", baixa: "neutral" };
  const PAGE_SIZE = 50;
  const fmtNum = (value) => Number(value || 0).toLocaleString("pt-BR");
  const pickDetail = (data) => data.function || data.item || data || {};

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

  function queryString(params) {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value !== "" && value !== null && value !== undefined) query.set(key, String(value));
    }
    const text = query.toString();
    return text ? `?${text}` : "";
  }

  function debounce(fn, ms) {
    let timer = null;
    return (...args) => {
      clearTimeout(timer);
      timer = setTimeout(() => fn(...args), ms);
    };
  }

  function priorityBadge(priority) {
    return badge(PRIORITY_LABEL[priority] || priority || "—", PRIORITY_TONE[priority] || "neutral");
  }

  function detailPanel({ title, caption, onBack, pairs, docstring, docLabel }) {
    return panel({ title, caption, actions: [el("button", { type: "button", class: "button button-secondary button-small", onClick: onBack }, "Voltar à lista")] },
      kvList(pairs),
      docstring ? el("div", {}, el("h3", { class: "sniper-subhead" }, docLabel || "Documentação"), el("pre", { class: "osint-pre" }, docstring)) : null);
  }

  /* ------------------------------------------------- funções candidatas */

  function candidatesSection(host, stats) {
    const state = { q: "", group: "", priority: "", offset: 0 };
    const search = el("input", { class: "input compact-input", type: "search", placeholder: "buscar por nome, módulo ou descrição", "aria-label": "Buscar funções candidatas" });
    const groupSelect = el("select", { class: "input compact-select", "aria-label": "Grupo" },
      el("option", { value: "" }, "Todos os grupos"),
      ...GROUPS.map((group) => el("option", { value: group }, `Grupo ${group}${stats.groups && stats.groups[group] !== undefined ? ` (${fmtNum(stats.groups[group])})` : ""}`)));
    const prioritySelect = el("select", { class: "input compact-select", "aria-label": "Prioridade" },
      el("option", { value: "" }, "Todas as prioridades"),
      ...Object.keys(PRIORITY_LABEL).map((key) => el("option", { value: key }, PRIORITY_LABEL[key])));
    const count = el("span", { class: "muted", "aria-live": "polite" });
    const body = el("div");
    const pager = el("div", { class: "osint-actions" });

    async function load() {
      body.replaceChildren(loadingBlock("Carregando funções candidatas…"));
      pager.replaceChildren();
      let data;
      try {
        data = await api(`/api/catalog/candidates${queryString({ q: state.q, group: state.group, priority: state.priority, limit: PAGE_SIZE, offset: state.offset })}`);
      } catch (err) {
        body.replaceChildren(inlineError(err.message));
        return;
      }
      const items = data.items || [];
      const total = data.total ?? items.length;
      const from = total === 0 ? 0 : state.offset + 1;
      const to = Math.min(state.offset + items.length, total);
      const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
      const page = Math.floor(state.offset / PAGE_SIZE) + 1;
      count.textContent = `${fmtNum(total)} funções`;
      if (!items.length) {
        body.replaceChildren(el("p", { class: "panel-empty" }, "Nenhuma função encontrada com esses filtros."));
      } else {
        body.replaceChildren(el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
          el("thead", {}, el("tr", {}, ...["Função", "Módulo", "Grupo", "Prioridade", "Descrição"].map((h) => el("th", { scope: "col" }, h)))),
          el("tbody", {}, ...items.map((item) => el("tr", {},
            el("td", {}, el("button", { type: "button", class: "button button-small button-ghost", onClick: () => showDetail(item.name) }, el("code", {}, item.name))),
            el("td", {}, el("code", {}, item.module || "—")),
            el("td", {}, item.group || "—"),
            el("td", {}, priorityBadge(item.priority)),
            el("td", { class: "osint-value" }, item.summary || "—")))))));
      }
      pager.replaceChildren(
        el("button", { type: "button", class: "button button-small button-secondary", disabled: state.offset === 0, onClick: () => { state.offset = Math.max(0, state.offset - PAGE_SIZE); load(); } }, "← Anterior"),
        el("span", { class: "muted" }, ` Página ${fmtNum(page)} de ${fmtNum(pages)} · ${fmtNum(from)}–${fmtNum(to)} de ${fmtNum(total)}`),
        el("button", { type: "button", class: "button button-small button-secondary", disabled: state.offset + items.length >= total, onClick: () => { state.offset += PAGE_SIZE; load(); } }, "Próxima →"));
    }

    async function showDetail(name) {
      body.replaceChildren(loadingBlock("Carregando detalhe…"));
      pager.replaceChildren();
      let data;
      try {
        data = await api(`/api/catalog/candidates/${encodeURIComponent(name)}`);
      } catch (err) {
        body.replaceChildren(inlineError(err.message), el("button", { type: "button", class: "button button-secondary button-small", onClick: load }, "Voltar à lista"));
        return;
      }
      const fn = pickDetail(data);
      body.replaceChildren(detailPanel({
        title: fn.name || name,
        caption: fn.group ? `Grupo ${fn.group}` : null,
        onBack: load,
        pairs: [["Módulo", fn.module || "—"], ["Grupo", fn.group || "—"], ["Prioridade", PRIORITY_LABEL[fn.priority] || fn.priority || "—"], ["Resumo", fn.summary || "—"]],
        docstring: fn.docstring || "",
        docLabel: "Docstring completa",
      }));
    }

    const reload = debounce(() => { state.offset = 0; load(); }, 300);
    search.addEventListener("input", reload);
    groupSelect.addEventListener("change", () => { state.group = groupSelect.value; state.offset = 0; load(); });
    prioritySelect.addEventListener("change", () => { state.priority = prioritySelect.value; state.offset = 0; load(); });
    host.replaceChildren(
      el("div", { class: "osint-filters" }, search, groupSelect, prioritySelect, count),
      body, pager);
    load();
  }

  /* ------------------------------------------------------ funções OSINT */

  function osintSection(host) {
    const search = el("input", { class: "input compact-input", type: "search", placeholder: "buscar por nome, módulo ou descrição", "aria-label": "Buscar funções OSINT" });
    const count = el("span", { class: "muted", "aria-live": "polite" });
    const body = el("div");
    let all = [];

    /* Consulta de telefone (phone2_full_hints): só chama a API ao
       clicar — nunca no carregamento da aba. */
    const phoneInput = el("input", { class: "input compact-input", type: "tel", placeholder: "(21) 98251-6781", "aria-label": "Número de telefone para consultar" });
    const phoneButton = el("button", { type: "button", class: "button button-secondary button-small", onClick: lookupPhone }, "Consultar telefone");
    const phoneResult = el("div");
    const phonePanel = panel({ title: "Consultar telefone", caption: "phone2_full_hints: validade, DDD, operadora, variantes, buscas, dorks, reversa, spam, mensageiros, redes sociais e caminhos para o nome" },
      el("div", { class: "osint-filters" }, phoneInput, phoneButton), phoneResult);

    const prettyLabel = (key) => {
      const text = String(key).replace(/_/g, " ");
      return text.charAt(0).toUpperCase() + text.slice(1);
    };
    /* Só entradas cujo valor é URL http(s) viram link; o resto (notas,
       modelos com <placeholder>, esquemas de app) fica como texto. */
    const linkEntries = (obj) => Object.entries(obj || {}).filter(([, url]) => safeHref(url));
    const linkList = (title, entries) => (entries.length
      ? el("div", {}, el("h3", { class: "sniper-subhead" }, title), el("ul", {}, ...entries.map(([label, url]) => el("li", {}, extLink(url, prettyLabel(label))))))
      : null);
    const noteText = (value) => (value ? el("p", { class: "muted" }, value) : null);

    async function lookupPhone() {
      const number = phoneInput.value.trim();
      if (!number) {
        phoneResult.replaceChildren(el("p", { class: "panel-empty" }, "Digite um número de telefone."));
        return;
      }
      phoneResult.replaceChildren(loadingBlock("Consultando telefone…"));
      let data;
      try {
        data = await api("/api/catalog/phone", { method: "POST", body: JSON.stringify({ number }) });
      } catch (err) {
        phoneResult.replaceChildren(inlineError(err.message));
        return;
      }
      const full = data.phone || {};
      /* A base é o phone_owner_hints de antes; o resto é o agregado. */
      const info = full.base || {};
      const valid = info.valid || {};
      const country = info.country || {};
      const carrier = info.carrier || {};
      const company = info.company_lookup || {};
      const links = Object.entries(info.search_links || {});
      const messengers = Object.entries(info.messenger_links || {});
      const paths = info.name_paths || [];
      const variants = full.variants || {};
      const search = full.search || {};
      const reverse = full.reverse || {};
      const messaging = full.messaging || {};
      const companyChain = full.company || {};
      const social = full.social || {};
      const carrierInfo = full.carrier || {};
      const networkSources = full.network_sources || [];
      const requiresInput = full.requires_input || [];
      const counts = full.counts || {};
      const directory = reverse.directory || [];
      const procedures = Object.entries(messaging.procedures || {});
      phoneResult.replaceChildren(
        kvList([
          ["Número", info.e164 || full.e164 || "—"],
          ["Válido", valid.possible ? "sim" : `não — ${(valid.reasons || []).join("; ") || "—"}`],
          ["Tipo", (info.type && info.type.type) || "—"],
          ["País / região", [country.country, country.state_name, country.region].filter(Boolean).join(" · ") || "—"],
          ["Operadora (prefixo)", carrier.carrier || carrier.reason || "—"],
          ["Consulta de empresa", company.url ? extLink(company.url, company.service || company.url) : "—"],
          ["O que a consulta devolve", company.returns || "—"],
        ]),
        links.length ? el("div", {}, el("h3", { class: "sniper-subhead" }, "Buscas por aspas"), el("ul", {}, ...links.map(([label, url]) => el("li", {}, extLink(url, label))))) : null,
        messengers.length ? el("div", {}, el("h3", { class: "sniper-subhead" }, "Mensageiros"), el("ul", {}, ...messengers.map(([label, url]) => el("li", {}, extLink(url, label))))) : null,
        paths.length ? el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
          el("thead", {}, el("tr", {}, ...["Caminho para o nome", "O que revela", "Limite"].map((h) => el("th", { scope: "col" }, h)))),
          el("tbody", {}, ...paths.map((path) => el("tr", {}, el("td", {}, path.path || "—"), el("td", {}, path.reveals || "—"), el("td", {}, path.limit || "—")))))) : null,
        info.hard_limit ? el("p", { class: "muted" }, info.hard_limit) : null,
        Object.keys(variants).length > 1 ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "Variantes do número"),
          kvList(Object.entries(variants).filter(([key]) => key !== "e164").map(([key, value]) => [prettyLabel(key), value || "—"]))) : null,
        linkList("Outros buscadores", linkEntries(search.engines)),
        linkList("Dorks por rede / documento", linkEntries(search.dorks)),
        linkList("Busca por imagens", linkEntries(search.images)),
        linkList("Busca em código público", linkEntries(search.code)),
        linkList("Arquivos e acervos", linkEntries(search.archives && search.archives.search)),
        linkList("Busca reversa", linkEntries(reverse.links)),
        linkList("Verificação de spam", linkEntries(reverse.spam)),
        directory.length ? el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
          el("thead", {}, el("tr", {}, ...["Diretório reverso", "País", "O que revela"].map((h) => el("th", { scope: "col" }, h)))),
          el("tbody", {}, ...directory.map((entry) => el("tr", {},
            el("td", {}, entry.url ? extLink(entry.url, entry.name || entry.url) : entry.name || "—"),
            el("td", {}, entry.country || "—"),
            el("td", {}, entry.reveals || "—")))))) : null,
        messaging.whatsapp ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "WhatsApp"),
          el("ul", {}, ...linkEntries(messaging.whatsapp).map(([label, url]) => el("li", {}, extLink(url, prettyLabel(label))))),
          noteText(messaging.whatsapp.notes)) : null,
        messaging.telegram ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "Telegram"),
          el("ul", {}, ...linkEntries(messaging.telegram).filter(([key]) => !key.endsWith("_template")).map(([label, url]) => el("li", {}, extLink(url, prettyLabel(label))))),
          noteText(messaging.telegram.note)) : null,
        linkList("Signal", linkEntries(messaging.signal)),
        linkList("Viber", linkEntries(messaging.viber)),
        linkList("SMS / FaceTime", linkEntries(messaging.sms)),
        procedures.length ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "Outros mensageiros — passo a passo"),
          ...procedures.map(([name, proc]) => el("details", {},
            el("summary", {}, `${prettyLabel(name)}${proc.requires_account ? " — requer conta" : ""}`),
            el("ol", {}, ...(proc.steps || []).map((step) => el("li", {}, step))),
            noteText(proc.note)))) : null,
        companyChain.abr ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "Cadeia telefone → empresa"),
          kvList([
            ["Portabilidade (ABR)", companyChain.abr.url ? extLink(companyChain.abr.url, companyChain.abr.service || companyChain.abr.url) : "—"],
            ["O que revela", companyChain.abr.reveals || "—"],
          ]),
          noteText(companyChain.abr.note),
          noteText(companyChain.company_lookup_note),
          noteText(companyChain.dados_abertos_note),
          noteText(companyChain.hard_limit)) : null,
        linkList("Redes sociais — buscadores", linkEntries(social.search_links)),
        linkList("Redes sociais — busca nativa", linkEntries(social.native_links)),
        social.ad_library ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "Biblioteca de anúncios"),
          el("ul", {}, el("li", {}, social.ad_library.url ? extLink(social.ad_library.url, "Meta Ad Library") : "—")),
          kvList([["O que revela", social.ad_library.reveals || "—"], ["Limite", social.ad_library.limit || "—"]])) : null,
        carrierInfo.ddd_geo || carrierInfo.special_range ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "Operadora e DDD"),
          kvList([
            ["DDD", carrierInfo.ddd_geo ? `${carrierInfo.ddd_geo.area_code || "—"} · ${carrierInfo.ddd_geo.state_name || ""} ${carrierInfo.ddd_geo.region || ""}`.trim() : "—"],
            ["Faixa", carrierInfo.special_range ? `${carrierInfo.special_range.kind || "—"} — ${carrierInfo.special_range.meaning || ""}` : "—"],
            ["MCC", carrierInfo.mcc_mnc ? `${carrierInfo.mcc_mnc.mcc || "—"} (${carrierInfo.mcc_mnc.country || "—"})` : "—"],
          ]),
          noteText(carrierInfo.mcc_mnc && carrierInfo.mcc_mnc.note)) : null,
        linkList("Consulta de operadora", linkEntries(carrierInfo.links)),
        noteText(carrierInfo.links && carrierInfo.links.notes),
        networkSources.length ? el("div", {},
          el("h3", { class: "sniper-subhead" }, "Fontes de rede — não executadas"),
          el("p", { class: "muted" }, "Estas fontes precisam de rede aberta e não são consultadas aqui: só o modelo da chamada e o que cada uma devolveria."),
          el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
            el("thead", {}, el("tr", {}, ...["Função", "Modelo da chamada", "O que devolve"].map((h) => el("th", { scope: "col" }, h)))),
            el("tbody", {}, ...networkSources.map((source) => el("tr", {},
              el("td", {}, el("code", {}, source.function || "—")),
              el("td", { class: "osint-value" }, source.url_template || "—"),
              el("td", {}, source.returns || "—"))))))) : null,
        requiresInput.length ? el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
          el("thead", {}, el("tr", {}, ...["Função", "Precisa de", "Nota"].map((h) => el("th", { scope: "col" }, h)))),
          el("tbody", {}, ...requiresInput.map((entry) => el("tr", {},
            el("td", {}, el("code", {}, entry.function || "—")),
            el("td", {}, entry.needs || "—"),
            el("td", {}, entry.note || "—")))))) : null,
        counts.sources_total ? el("p", { class: "muted" },
          `${fmtNum(counts.sources_total)} fontes no inventário · ${fmtNum(counts.offline_links)} offline · ${fmtNum(counts.network_sources)} de rede (não executadas)`) : null,
        full.hard_limit ? el("p", { class: "muted" }, full.hard_limit) : null,
      );
    }

    phoneInput.addEventListener("keydown", (event) => { if (event.key === "Enter") lookupPhone(); });

    function draw() {
      const needle = search.value.trim().toLowerCase();
      const filtered = all.filter((item) => !needle || `${item.name} ${item.module} ${item.summary || ""}`.toLowerCase().includes(needle));
      const byModule = new Map();
      filtered.forEach((item) => {
        const list = byModule.get(item.module || "sem módulo") || [];
        list.push(item);
        byModule.set(item.module || "sem módulo", list);
      });
      count.textContent = `${fmtNum(filtered.length)} de ${fmtNum(all.length)} funções`;
      if (!filtered.length) {
        body.replaceChildren(el("p", { class: "panel-empty" }, "Nenhuma função OSINT encontrada com essa busca."));
        return;
      }
      body.replaceChildren(...[...byModule.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([module, items]) =>
        el("details", { class: "osint-module", open: filtered.length <= 20 },
          el("summary", {}, `${module} · ${fmtNum(items.length)} funções`),
          el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
            el("thead", {}, el("tr", {}, ...["Função", "Descrição"].map((h) => el("th", { scope: "col" }, h)))),
            el("tbody", {}, ...items.map((item) => el("tr", {},
              el("td", {}, el("button", { type: "button", class: "button button-small button-ghost", onClick: () => showDetail(item.name) }, el("code", {}, item.name))),
              el("td", { class: "osint-value" }, item.summary || "—")))))))));
    }

    async function showDetail(name) {
      body.replaceChildren(loadingBlock("Carregando detalhe…"));
      let data;
      try {
        data = await api(`/api/catalog/osint/${encodeURIComponent(name)}`);
      } catch (err) {
        body.replaceChildren(inlineError(err.message), el("button", { type: "button", class: "button button-secondary button-small", onClick: draw }, "Voltar à lista"));
        return;
      }
      const fn = pickDetail(data);
      body.replaceChildren(detailPanel({
        title: fn.name || name,
        onBack: draw,
        pairs: [["Módulo", fn.module || "—"], ["Resumo", fn.summary || "—"]],
        docstring: fn.docstring || "",
        docLabel: "Docstring completa",
      }));
    }

    async function load() {
      body.replaceChildren(loadingBlock("Carregando funções OSINT…"));
      try {
        const data = await api(`/api/catalog/osint${queryString({ limit: 200 })}`);
        all = data.items || [];
        if ((data.total ?? all.length) > all.length) {
          const rest = await api(`/api/catalog/osint${queryString({ limit: data.total, offset: all.length })}`);
          all = all.concat(rest.items || []);
        }
      } catch (err) {
        body.replaceChildren(inlineError(err.message));
        return;
      }
      draw();
    }

    search.addEventListener("input", debounce(draw, 300));
    host.replaceChildren(phonePanel, el("div", { class: "osint-filters" }, search, count), body);
    load();
  }

  /* --------------------------------------------------------------- fontes */

  function sourcesSection(host) {
    const search = el("input", { class: "input compact-input", type: "search", placeholder: "buscar por nome ou área", "aria-label": "Buscar fontes" });
    const areaSelect = el("select", { class: "input compact-select", "aria-label": "Área" }, el("option", { value: "" }, "Todas as áreas"));
    const body = el("div");
    let connected = [];
    let mapped = [];

    function matches(item) {
      const needle = search.value.trim().toLowerCase();
      return (!areaSelect.value || item.area === areaSelect.value) &&
        (!needle || `${item.name} ${item.area || ""}`.toLowerCase().includes(needle));
    }

    function sourceTable(items, statusLabel, statusTone) {
      if (!items.length) return el("p", { class: "panel-empty" }, "Nenhuma fonte com esses filtros.");
      return el("div", { class: "table-wrap" }, el("table", { class: "table osint-table" },
        el("thead", {}, el("tr", {}, ...["Fonte", "Área", "URL", "Chave", "Situação"].map((h) => el("th", { scope: "col" }, h)))),
        el("tbody", {}, ...items.map((item) => el("tr", {},
          el("td", {}, el("button", { type: "button", class: "button button-small button-ghost", onClick: () => showDetail(item.name) }, item.name)),
          el("td", {}, item.area || "—"),
          el("td", { class: "osint-value" }, item.url ? extLink(item.url) : "—"),
          el("td", {}, item.needs_key ? badge("precisa de chave", "warning") : badge("sem chave", "neutral")),
          el("td", {}, badge(statusLabel, statusTone)))))));
    }

    function draw() {
      const linked = connected.filter(matches);
      const unlinked = mapped.filter(matches);
      body.replaceChildren(
        panel({ title: "Fontes ligadas", caption: `${fmtNum(linked.length)} de ${fmtNum(connected.length)}` }, sourceTable(linked, "ligada", "success")),
        panel({ title: "Fontes mapeadas — sem conector", caption: `${fmtNum(unlinked.length)} de ${fmtNum(mapped.length)}` },
          el("p", { class: "muted" }, "Fontes levantadas, ainda sem conector: não são consultadas nem aparecem como ligadas."),
          sourceTable(unlinked, "mapeada — sem conector", "warning")));
    }

    async function showDetail(name) {
      body.replaceChildren(loadingBlock("Carregando detalhe…"));
      let data;
      try {
        data = await api(`/api/catalog/sources/${encodeURIComponent(name)}`);
      } catch (err) {
        body.replaceChildren(inlineError(err.message), el("button", { type: "button", class: "button button-secondary button-small", onClick: draw }, "Voltar à lista"));
        return;
      }
      const source = pickDetail(data);
      const status = source.status || "";
      body.replaceChildren(detailPanel({
        title: source.name || name,
        onBack: draw,
        pairs: [
          ["Área", source.area || "—"],
          ["URL", source.url || "—"],
          ["Situação", status === "ligada" ? "ligada" : status === "mapeada" ? "mapeada — sem conector" : status || "—"],
          ["Precisa de chave", source.needs_key ? "sim" : "não"],
          ["Resumo", source.summary || source.description || "—"],
        ],
        docstring: source.docstring || "",
        docLabel: "Detalhes",
      }));
    }

    async function load() {
      body.replaceChildren(loadingBlock("Carregando fontes…"));
      try {
        const [linked, unlinked] = await Promise.all([
          api(`/api/catalog/sources${queryString({ status: "ligada", limit: 500 })}`),
          api(`/api/catalog/sources${queryString({ status: "mapeada", limit: 500 })}`),
        ]);
        connected = linked.items || [];
        mapped = unlinked.items || [];
      } catch (err) {
        body.replaceChildren(inlineError(err.message));
        return;
      }
      const areas = [...new Set([...connected, ...mapped].map((item) => item.area).filter(Boolean))].sort((a, b) => a.localeCompare(b));
      areaSelect.replaceChildren(el("option", { value: "" }, "Todas as áreas"), ...areas.map((area) => el("option", { value: area }, area)));
      draw();
    }

    search.addEventListener("input", debounce(draw, 300));
    areaSelect.addEventListener("change", draw);
    host.replaceChildren(el("div", { class: "osint-filters" }, search, areaSelect), body);
    load();
  }

  /* -------------------------------------------------------------- entrada */

  const TAB_KEYS = ["candidatas", "osint", "fontes"];

  async function renderCatalog(root, params = []) {
    const tab = TAB_KEYS.includes(params[0]) ? params[0] : "candidatas";
    root.replaceChildren(pageHeader({ title: "Catálogo de funções" }));
    const content = el("div", { class: "osint" });
    root.append(content);
    content.append(loadingBlock("Carregando catálogo…"));
    let stats;
    try {
      stats = await api("/api/catalog/stats");
    } catch (err) {
      content.replaceChildren(inlineError(err.message),
        el("button", { type: "button", class: "button button-secondary", onClick: () => renderCatalog(root, params) }, "Tentar novamente"));
      return;
    }
    const host = el("div");
    content.replaceChildren(
      el("div", { class: "metric-grid" },
        metric({ label: "Funções candidatas", value: fmtNum(stats.candidates) }),
        metric({ label: "Funções OSINT", value: fmtNum(stats.osint) }),
        metric({ label: "Fontes ligadas", value: fmtNum(stats.sources) }),
        metric({ label: "Fontes mapeadas", value: fmtNum(stats.sources_mapped) })),
      tabs({
        items: [
          { key: "candidatas", label: "Funções candidatas", count: stats.candidates },
          { key: "osint", label: "Funções OSINT", count: stats.osint },
          { key: "fontes", label: "Fontes", count: (stats.sources ?? 0) + (stats.sources_mapped ?? 0) },
        ],
        active: tab,
        onSelect: (key) => G.go("catalog", key),
      }),
      host);
    if (tab === "osint") osintSection(host);
    else if (tab === "fontes") sourcesSection(host);
    else candidatesSection(host, stats);
  }

  G.views.catalog = renderCatalog;
})();
