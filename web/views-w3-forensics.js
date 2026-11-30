"use strict";

/* Forense W3 — áreas 01 a 04 (aquisição, partições, Windows, Unix).
 *
 * Superfície puramente local: os catálogos vêm de GET /api/w3/<slug>/catalog e
 * toda execução é POST /api/w3/<slug>/<acao> com o envelope consolidado
 *   {"op": "<codigo>:<familia>:<chave>", "args": { ... }}
 * A resposta é projetada antes de virar nó de texto: nenhum campo bruto, dado
 * de pessoa, segredo, `text`, `data` ou `*_b64` recebido volta para a tela.
 *
 * Regras deste arquivo: JavaScript clássico em window.GARBAGE, IIFE, sem
 * módulos ES/CDN/rede externa, sem HTML cru nem eval, sem CSS novo e sem
 * estado persistente. Os caminhos abaixo são literais e completos — montar o prefixo
 * da API por concatenação quebra tests/test_e2e.py::test_every_api_path_called...
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const {
    el, api, toast, pageHeader, panel, table, badge, kvList,
    loadingBlock, inlineError, formatNumber,
  } = G;

  /* 20 rotas canônicas (P07/W5): slug em vez do código numérico. */
  const ROUTES = Object.freeze({
    acquisition: Object.freeze({
      catalog: "/api/w3/acquisition/catalog",
      preflight: "/api/w3/acquisition/preflight",
      inspect: "/api/w3/acquisition/inspect",
      plan: "/api/w3/acquisition/plan",
      verify: "/api/w3/acquisition/verify",
      custody: "/api/w3/acquisition/custody",
    }),
    partitions: Object.freeze({
      catalog: "/api/w3/partitions/catalog",
      inspect: "/api/w3/partitions/inspect",
    }),
    windows: Object.freeze({
      catalog: "/api/w3/windows/catalog",
      events: "/api/w3/windows/events",
      artifacts: "/api/w3/windows/artifacts",
      registry: "/api/w3/windows/registry",
      system: "/api/w3/windows/system",
      coverage: "/api/w3/windows/coverage",
    }),
    unix: Object.freeze({
      catalog: "/api/w3/unix/catalog",
      auth: "/api/w3/unix/auth",
      packages: "/api/w3/unix/packages",
      services: "/api/w3/unix/services",
      network: "/api/w3/unix/network",
      kernel: "/api/w3/unix/kernel",
    }),
  });

  function familiesOf(slug) {
    return Object.keys(ROUTES[slug]).filter((family) => family !== "catalog");
  }

  const AREAS = Object.freeze({
    w3Acq: Object.freeze({
      slug: "acquisition", code: "01", title: "Aquisição forense W3",
      families: Object.freeze(familiesOf("acquisition")),
    }),
    w3Part: Object.freeze({
      slug: "partitions", code: "02", title: "Partições W3",
      families: Object.freeze(familiesOf("partitions")),
    }),
    w3Win: Object.freeze({
      slug: "windows", code: "03", title: "Artefatos Windows W3",
      families: Object.freeze(familiesOf("windows")),
    }),
    w3Unix: Object.freeze({
      slug: "unix", code: "04", title: "Artefatos Unix W3",
      families: Object.freeze(familiesOf("unix")),
    }),
  });

  const AVISO = "Somente dados fornecidos nesta sessão; nada é lido do disco nem enviado à rede.";

  /* Chaves que o cliente nunca deve enviar (W5 §4.3). */
  const DENIED_ARGS = new Set([
    "path", "directory", "base_dir", "output_dir", "root", "database", "file",
    "stream", "reader", "sink", "key", "private_key", "authorized", "sql",
    "params", "url", "uri", "registry", "endpoint", "executor", "clock", "now",
    "as_of", "query_text", "predicate_source", "include_raw", "include_script_text",
    "include_command_text", "include_values", "include_names",
  ]);

  /* Bandeiras de conteúdo bruto: ausentes do formulário e nunca enviadas. */
  const FORCED_FALSE = new Set([
    "include_raw", "include_script_text", "include_command_text",
    "include_values", "include_names",
  ]);

  const OP_RE = /^(\d{2}):([a-z][a-z0-9-]{0,31}):([a-z][a-z0-9_]{0,79})$/;

  /* Projeção defensiva do lado do navegador. A allowlist do servidor é a
     autoritativa; aqui ela é repetida de forma conservadora para que um campo
     inesperado nunca chegue ao DOM. */
  const ALLOW_KEYS = new Set([
    "ok", "error", "code", "status", "state", "reason", "kind", "type",
    "family", "area", "area_code", "op", "id", "index", "offset", "limit",
    "cap", "total", "count", "counts", "truncated", "bytes", "size", "length",
    "duration", "rate", "score", "severity", "version", "unit", "service",
    "host", "channel", "provider", "source", "package", "name", "event_id",
    "serial", "sha256", "sha512", "md5", "digest", "timestamp", "time", "date",
    "start", "end", "difference_bytes", "present", "ignored", "weak",
    "gaps", "overlaps", "partitions", "entries", "items", "checks", "results",
    "items_count", "users_seen", "has_operator", "summary", "operation",
    "offset_bytes", "block_size", "image_size", "mode", "result",
  ]);
  const ALLOW_SHAPE = /^(?:.*_(?:count|counts|total|bytes|size|id|at|ms|rate|status)|has_.+|is_.+|distinct_.+|users_.+|weak_.+)$/i;
  /* Contadores substituem pessoas — `accounts_count`, `distinct_accounts`,
     `users_seen` e `has_operator` são explicitamente permitidos (W4 §3.3). */
  const COUNTER = /^(?:has_.+|is_.+|distinct_.+|users_.+|[a-z][a-z0-9_]*_(?:count|counts|total))$/;
  const DENY_KEY = /(?:^raw$|_raw$|_b64$|(?:^|_)content(?:_|$)|(?:^|_)payload(?:_|$)|(?:^|_)body(?:_|$)|(?:^|_)line(?:_|$)|(?:^|_)message(?:_|$)|(?:^|_)secret(?:_|$)|(?:^|_)token(?:_|$)|(?:^|_)password(?:_|$)|(?:^|_)passwd(?:_|$)|(?:^|_)pwd(?:_|$)|(?:^|_)cookie(?:_|$)|api[_-]?key|authorization|(?:^|_)private[_-]?key(?:_|$)|(?:^|_)recovery[_-]?key(?:_|$)|(?:^|_)credential(?:_|$)|(?:^|_)author(?:_|$)|maintainers|(?:^|_)owner(?:_|$)|(?:^|_)group(?:_|$)|(?:^|_)account(?:_|$)|(?:^|_)username(?:_|$)|(?:^|_)user(?:_|$)|(?:^|_)person(?:_|$)|full[_-]?name|address|phone|birth|geoloc|email|cpf|(?:^|_)rg(?:_|$)|contact|recipient|evidence|fingerprint|operator|notes?)/i;

  const MAX_DEPTH = 5;
  const MAX_ITEMS = 120;
  const MAX_CELLS = 400;
  const MAX_STRING = 240;
  const MAX_JSON_CHARS = 128 * 1024;

  /* Memória de sessão; nada persistido no navegador, nenhum download implícito. */
  const state = { catalogs: Object.create(null) };

  function text(value, fallback = "—") {
    if (value === null || value === undefined || value === "") return fallback;
    return String(value);
  }

  function short(value, limit = 180) {
    const s = text(value, "");
    return s.length > limit ? `${s.slice(0, limit)}…` : s;
  }

  function button(label, onClick, options = {}) {
    return el(
      "button",
      {
        class: `button ${options.variant || "button-secondary"} button-small`,
        type: "button",
        disabled: Boolean(options.disabled),
        "aria-label": options.ariaLabel || label,
        onClick,
      },
      label,
    );
  }

  /* Whitelist de op: forma estrita, código bate com a área, família bate com
     uma rota literal do manifesto. A chave é validada de novo contra o
     catálogo antes do POST; função nova entra no catálogo sem editar este JS. */
  function isAllowedOp(area, id) {
    if (!area || typeof id !== "string") return false;
    const match = OP_RE.exec(id);
    if (!match) return false;
    if (match[1] !== area.code) return false;
    if (area.families.indexOf(match[2]) === -1) return false;
    return true;
  }

  function routeFor(area, id) {
    if (!isAllowedOp(area, id)) return null;
    const family = OP_RE.exec(id)[2];
    return ROUTES[area.slug][family] || null;
  }

  /* Campos vêm dos `args` do catálogo. Tipos desconhecidos caem em texto;
     nomes proibidos e bandeiras de conteúdo bruto são descartados aqui. */
  function normalizeFields(op) {
    if (!op || typeof op !== "object") return [];
    const raw = Array.isArray(op.args)
      ? op.args
      : Object.entries(op.args && typeof op.args === "object" ? op.args : {});
    const fields = [];
    for (const item of raw) {
      let name;
      let spec;
      if (Array.isArray(item)) {
        name = item[0];
        spec = item[1];
      } else {
        name = item && item.name;
        spec = item;
      }
      if (typeof name !== "string" || !/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/.test(name)) continue;
      if (DENIED_ARGS.has(name) || FORCED_FALSE.has(name)) continue;
      const declared = spec && typeof spec === "object" && !Array.isArray(spec) ? spec : {};
      const declaredType = typeof spec === "string" ? spec : declared.type;
      let type = "text";
      if (name.endsWith("_b64") || declaredType === "b64" || declaredType === "binary") type = "b64";
      else if (declaredType === "bool" || declaredType === "boolean") type = "bool";
      else if (declaredType === "int" || declaredType === "integer" || declaredType === "number") type = "int";
      else if (declaredType === "json" || declaredType === "object" || declaredType === "array") type = "json";
      else if (/^(?:max_|min_|limit$|offset$|_ms$|_chars$)/.test(name)) type = "int";

      const declaredMax = Number(declared.max ?? declared.maximum ?? declared.max_length ?? declared.maxLength);
      const max = type === "b64"
        ? Math.min(Number.isFinite(declaredMax) && declaredMax > 0 ? declaredMax : 6 * 1024 * 1024, 6 * 1024 * 1024)
        : type === "json"
          ? MAX_JSON_CHARS
          : type === "int"
            ? Math.min(Number.isFinite(declaredMax) && declaredMax > 0 ? declaredMax : Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER)
            : Math.min(Number.isFinite(declaredMax) && declaredMax > 0 ? declaredMax : 8192, 65536);
      const min = name === "limit" || name === "offset" ? 0
        : typeof declared.min === "number" && Number.isFinite(declared.min) ? declared.min : 0;
      if (name === "limit") max = Math.min(max, 1000);
      if (name === "offset") max = Math.min(max, 1_000_000);

      fields.push({
        name,
        type,
        label: short(declared.label || declared.description || name, 80),
        required: Boolean(declared.required),
        min,
        max,
        placeholder: type === "b64" ? "Base64 — conteúdo fornecido nesta sessão" : "",
      });
      if (fields.length === 24) break;
    }
    return fields;
  }

  /* Constrói `args` sem ecoar valores em mensagens de erro. */
  function buildArgs(fields, controls) {
    const args = Object.create(null);
    for (const field of fields) {
      const control = controls[field.name];
      if (!control) continue;
      const raw = String(control.value === undefined || control.value === null ? "" : control.value).trim();
      if (field.type === "bool") {
        args[field.name] = Boolean(control.checked);
        continue;
      }
      if (!raw) {
        if (field.required) throw new Error(`Campo obrigatório ausente: ${field.name}`);
        continue;
      }
      if (field.type === "int") {
        if (!/^-?\d+$/.test(raw)) throw new Error(`Valor inteiro inválido em ${field.name}`);
        const parsed = Number(raw);
        if (!Number.isSafeInteger(parsed)) throw new Error(`Valor fora do intervalo em ${field.name}`);
        args[field.name] = Math.min(Math.max(parsed, field.min), field.max);
        continue;
      }
      if (raw.length > field.max) throw new Error(`Valor muito longo em ${field.name}`);
      if (field.type === "json") {
        let parsed;
        try {
          parsed = JSON.parse(raw);
        } catch (error) {
          throw new Error(`JSON inválido em ${field.name}`);
        }
        if (!parsed || typeof parsed !== "object") throw new Error(`JSON deve ser objeto ou lista em ${field.name}`);
        args[field.name] = parsed;
        continue;
      }
      args[field.name] = raw;
    }
    return args;
  }

  function allowedKey(key) {
    const lower = String(key).toLowerCase();
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(lower)) return false;
    if (COUNTER.test(lower)) return true;
    if (DENY_KEY.test(lower)) return false;
    return ALLOW_KEYS.has(lower) || ALLOW_SHAPE.test(lower);
  }

  function isPlainObject(value) {
    return Boolean(value) && typeof value === "object" && !Array.isArray(value);
  }

  /* Projeção allowlist + deny-list recursiva, com tetos de profundidade e
     volume. Campos descartados apenas incrementam `dropped` — nunca aparecem. */
  function projectAllowed(result) {
    const budget = { cells: 0, dropped: false };
    function walk(value, depth, key) {
      if (depth > MAX_DEPTH || budget.cells >= MAX_CELLS) {
        budget.dropped = true;
        return undefined;
      }
      if (value === null || typeof value === "boolean") {
        budget.cells += 1;
        return value;
      }
      if (typeof value === "number") {
        if (!Number.isFinite(value)) return undefined;
        budget.cells += 1;
        return value;
      }
      if (typeof value === "string") {
        budget.cells += 1;
        return value.length > MAX_STRING ? `${value.slice(0, MAX_STRING)}…` : value;
      }
      if (Array.isArray(value)) {
        if (key && !allowedKey(key)) {
          budget.dropped = true;
          return undefined;
        }
        const out = [];
        const take = Math.min(value.length, MAX_ITEMS);
        if (take < value.length) budget.dropped = true;
        for (let i = 0; i < take; i += 1) {
          const item = walk(value[i], depth + 1, key);
          if (item !== undefined) out.push(item);
        }
        return out;
      }
      if (isPlainObject(value)) {
        const out = Object.create(null);
        for (const [name, item] of Object.entries(value)) {
          if (!allowedKey(name)) {
            budget.dropped = true;
            continue;
          }
          const projected = walk(item, depth + 1, name);
          if (projected !== undefined) out[name] = projected;
        }
        return out;
      }
      return undefined;
    }
    return { value: walk(result, 0, "result"), dropped: budget.dropped };
  }

  function cellText(value) {
    if (value === null || value === undefined) return "—";
    if (typeof value === "object") {
      const json = JSON.stringify(value);
      return short(json, 160);
    }
    return short(value, MAX_STRING);
  }

  function renderResult(host, area, data) {
    if (!isPlainObject(data)) {
      host.replaceChildren(inlineError("A API local devolveu uma resposta inesperada."));
      return;
    }
    const projected = projectAllowed(data.result);
    const rows = Array.isArray(projected.value)
      ? projected.value.filter(isPlainObject)
      : isPlainObject(projected.value) ? [projected.value] : [];
    const columns = [];
    for (const row of rows) {
      for (const key of Object.keys(row)) {
        if (columns.length >= 8) break;
        if (columns.indexOf(key) === -1) columns.push(key);
      }
    }
    const notes = Array.isArray(data.notes)
      ? data.notes.slice(0, 8).map((note) => short(note, 200))
      : [];
    const total = typeof data.total === "number" && Number.isFinite(data.total) ? data.total : null;
    const cap = typeof data.cap === "number" && Number.isFinite(data.cap) ? data.cap : null;

    const header = kvList([
      ["Área", `${area.code} · ${area.slug}`],
      ["Operação", isAllowedOp(area, data.op) ? data.op : "—"],
      ["Total", total === null ? null : formatNumber(total)],
      ["Limite", cap === null ? null : formatNumber(cap)],
    ]);
    const flags = el(
      "div",
      { class: "panel-actions" },
      data.truncated ? badge("truncado", "warning") : badge("completo", "success"),
      projected.dropped ? badge("projeção filtrada", "neutral") : null,
    );

    if (rows.length && columns.length) {
      host.replaceChildren(
        header,
        flags,
        table({
          columns: columns.map((key) => ({
            label: key.toLocaleUpperCase("pt-BR").slice(0, 24),
            render: (row) => el("code", {}, cellText(row[key])),
          })),
          rows: rows.slice(0, 120),
          emptyMessage: "Nenhum item projetado para esta operação.",
        }),
        notes.length ? el("ul", { class: "field-hint" }, ...notes.map((note) => el("li", {}, note))) : null,
      );
    } else if (projected.value !== null && projected.value !== undefined) {
      host.replaceChildren(
        header,
        flags,
        el("pre", { class: "panel-caption" }, cellText(projected.value)),
        notes.length ? el("ul", { class: "field-hint" }, ...notes.map((note) => el("li", {}, note))) : null,
      );
    } else {
      host.replaceChildren(header, flags, el("p", { class: "panel-empty" }, "Sem resultado projetado."));
    }
  }

  async function loadCatalog(area, host, onLoaded, force) {
    const slug = area.slug;
    if (!force && state.catalogs[slug]) {
      onLoaded(state.catalogs[slug]);
      return;
    }
    host.replaceChildren(loadingBlock("Carregando catálogo…"));
    try {
      const data = await api(ROUTES[slug].catalog);
      const raw = data && Array.isArray(data.ops) ? data.ops : [];
      const ops = raw.filter((op) => isAllowedOp(area, op && op.id) && Boolean(routeFor(area, op.id)));
      state.catalogs[slug] = ops;
      onLoaded(ops);
    } catch (error) {
      /* api() já recebe o erro mascarado pelo backend; só a mensagem é exibida. */
      host.replaceChildren(inlineError(error.message));
    }
  }

  function drawCatalog(host, area, ops, onPick) {
    if (!ops.length) {
      host.replaceChildren(el("p", { class: "panel-empty" }, "Nenhuma operação disponível no catálogo local."));
      return;
    }
    const select = el(
      "select",
      { class: "input compact-select", "aria-label": "Operação W3" },
      el("option", { value: "" }, "Selecione uma operação"),
      ...ops.map((op) => el("option", { value: op.id }, `${op.id} — ${short(op.summary, 90)}`)),
    );
    select.addEventListener("change", () => onPick(ops.find((op) => op.id === select.value) || null));
    host.replaceChildren(
      table({
        columns: [
          { label: "OP", render: (row) => el("code", {}, row.id) },
          { label: "ROTA", render: (row) => el("code", {}, routeFor(area, row.id) || "—") },
          { label: "RESUMO", render: (row) => short(row.summary, 180) },
          { label: "LIMITES", render: (row) => short(JSON.stringify(row.limits || {}), 120) },
        ],
        rows: ops,
        emptyMessage: "Nenhuma operação disponível no catálogo local.",
      }),
      el("p", { class: "field-hint" }, "Selecione uma operação na tabela ou use o seletor do formulário abaixo."),
      select,
    );
  }

  function mount(viewKey, root, params) {
    const area = AREAS[viewKey];
    if (!area || !root) return;

    const catalogHost = el("div", {}, loadingBlock("Carregando catálogo…"));
    const formHost = el("div", {}, el("p", { class: "panel-empty" }, "Carregando operações…"));
    const fieldsHost = el("div");
    const resultHost = el("div", {}, el("p", { class: "panel-empty" }, "Selecione uma operação, informe os dados e execute."));
    const controls = Object.create(null);
    let ops = [];
    let selected = null;
    let fields = [];
    let sequence = 0;

    function renderFields() {
      for (const key of Object.keys(controls)) delete controls[key];
      fieldsHost.replaceChildren();
      fields = selected ? normalizeFields(selected) : [];
      if (!fields.length) {
        fieldsHost.replaceChildren(el("p", { class: "field-hint" }, "Esta operação não precisa de argumentos."));
        return;
      }
      fieldsHost.replaceChildren(
        ...fields.map((field) => {
          let control;
          if (field.type === "bool") {
            /* Nunca expomos bandeiras de conteúdo bruto como verdadeiras. */
            control = el("input", { type: "checkbox", name: field.name, disabled: true, checked: false });
          } else if (field.type === "b64" || field.type === "json" || field.type === "text") {
            control = el("textarea", {
              class: "input",
              name: field.name,
              rows: field.type === "text" ? "4" : "6",
              spellcheck: "false",
              placeholder: field.placeholder,
              maxlength: String(field.max),
            });
          } else {
            control = el("input", {
              class: "input",
              name: field.name,
              type: "number",
              min: String(field.min),
              max: String(field.max),
              step: "1",
            });
          }
          controls[field.name] = control;
          return el(
            "label",
            { class: "field" },
            el("span", { class: "field-label" }, field.label, field.required ? " *" : ""),
            control,
          );
        }),
      );
    }

    function drawForm() {
      const opSelect = el(
        "select",
        { class: "input compact-select", "aria-label": "Operação a executar" },
        el("option", { value: "" }, "Selecione uma operação"),
        ...ops.map((op) => el("option", { value: op.id }, `${op.id} — ${short(op.summary, 90)}`)),
      );
      const runButton = button("Executar", () => execute(), { variant: "button-primary", disabled: !ops.length });
      opSelect.addEventListener("change", () => {
        selected = ops.find((op) => op.id === opSelect.value) || null;
        renderFields();
        resultHost.replaceChildren(el("p", { class: "panel-empty" }, "Pronto para executar."));
      });
      formHost.replaceChildren(
        el("form", {
          class: "query-panel",
          onSubmit: (event) => {
            event.preventDefault();
            execute();
          },
        },
          el("span", { class: "field-label" }, "Operação"),
          opSelect,
          fieldsHost,
          el("div", { class: "panel-actions" }, runButton),
        ),
      );
      function execute() {
        const opId = selected && selected.id;
        const route = routeFor(area, opId);
        if (!route || ops.indexOf(selected) === -1) {
          toast("Escolha uma operação do catálogo.", "error");
          return;
        }
        let args;
        try {
          args = buildArgs(fields, controls);
        } catch (error) {
          resultHost.replaceChildren(inlineError(error.message));
          return;
        }
        const seq = ++sequence;
        resultHost.replaceChildren(loadingBlock("Executando…"));
        api(route, {
          method: "POST",
          body: JSON.stringify({ op: opId, args }),
        }).then((data) => {
          if (seq !== sequence) return;
          /* mask_secrets é implícito: api() devolve apenas error.message. */
          renderResult(resultHost, area, data);
        }).catch((error) => {
          if (seq !== sequence) return;
          resultHost.replaceChildren(inlineError(error.message));
        });
      }
    }

    function onLoaded(nextOps) {
      ops = nextOps;
      const wanted = params && typeof params.op === "string" ? params.op : null;
      const match = wanted ? ops.find((op) => op.id === wanted) : null;
      selected = match || null;
      drawCatalog(catalogHost, area, ops, (op) => {
        selected = op;
        renderFields();
      });
      drawForm();
      renderFields();
    }

    root.replaceChildren(
      pageHeader({
        title: area.title,
        actions: [button("Atualizar catálogo", () => {
          loadCatalog(area, catalogHost, onLoaded, true);
          toast("Catálogo W3 atualizado.");
        })],
      }),
      el("p", { class: "field-hint", role: "note" }, AVISO),
      panel({ eyebrow: "FORENSE W3", title: "Funções expostas", caption: `Área ${area.code}` }, catalogHost),
      panel({ eyebrow: "Execução", title: "Executar função", caption: "Envelope local" }, formHost),
      panel({ eyebrow: "Saída", title: "Resultado projetado", caption: "Sem conteúdo bruto" }, resultHost),
    );

    loadCatalog(area, catalogHost, onLoaded, false);
  }

  /* Atribuições literais: test_e2e procurando `G.views.<Nome> =` precisa vê-las. */
  G.views.w3Acq = (root, params) => mount("w3Acq", root, params);
  G.views.w3Part = (root, params) => mount("w3Part", root, params);
  G.views.w3Win = (root, params) => mount("w3Win", root, params);
  G.views.w3Unix = (root, params) => mount("w3Unix", root, params);

  const apiW3 = {
    ROUTES, AREAS, AVISO, state, isAllowedOp, routeFor, normalizeFields,
    buildArgs, allowedKey, projectAllowed, renderResult, loadCatalog, mount,
  };
  G.W3_FORENSICS = apiW3;
  if (typeof module !== "undefined" && module.exports) module.exports = apiW3;
})();
