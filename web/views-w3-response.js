"use strict";

/* W3 response surfaces (areas 17-24). Classic script, no modules, no network
 * beyond the local API helper, no user-supplied code and no durable state.
 *
 * Contract: docs/W4_WIRE_05.md, docs/W4_WIRE_06.md and the single envelope in
 * docs/W5_VERIFY_12.md. Routes are complete literals (never assembled from a
 * slug); `op` is always a key from the local whitelist; every projection is
 * filtered through the recursive PII deny-list before it reaches the DOM.
 *
 * Deliberately absent: vault mutations, process/executor/clock controls, file
 * paths, `authorized: true`, and any limit coming from the URL query string.
 * The backend routes are declarative until api.py/index.html/app.js wiring
 * lands in a separate mission; see docs/W6_UI_05.md. */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const W3 = (G.W3 = G.W3 || {});

  const {
    el, api, toast, pageHeader, panel, badge, table, kvList,
    loadingBlock, inlineError, formatNumber,
  } = G;

  /* Fixed at the client. The server also forces it to false; there is no
     control anywhere in this file that can turn it on. */
  const AUTHORIZED = false;
  const MAX_PREVIEW = 200;
  const MAX_ITEMS = 50;

  /* Deny-list (case-insensitive, recursive). People become counters only.
     `message`, `owner`, `group`, `author` and `maintainers` are explicit. */
  const DENY_SOURCE = [
    "raw", "_raw", "_b64", "content", "payload", "body", "line", "message",
    "secret", "token", "password", "passwd", "pwd", "cookie", "api_key",
    "api-key", "authorization", "private_key", "private-key",
    "recovery_key", "recovery-key", "credential", "author", "maintainer",
    "maintainers", "owner", "group", "account", "accounts", "username",
    "user", "users", "person", "full_name", "full-name", "address",
    "phone", "birth", "geoloc", "email", "cpf", "rg", "contact",
    "recipient", "evidence", "fingerprint",
  ];
  const DENY_RE = /(^|[_-])(raw|b64|content|payload|body|line|message|secret|token|password|passwd|pwd|cookie|api[_-]?key|authorization|private[_-]?key|recovery[_-]?key|credential|author|maintainers?|owners?|groups?|accounts?|usernames?|users?|person|full[_-]?name|address|phone|birth|geoloc|email|cpf|rg|contact|recipient|evidence|fingerprint)([_-]|$)/i;

  function deniedKey(key) {
    const name = String(key);
    if (/_count$|^count_|^distinct_/i.test(name)) return false;
    return DENY_RE.test(name);
  }

  function clean(value, depth) {
    if (value === null || value === undefined) return null;
    if (typeof value === "string") return value.slice(0, MAX_PREVIEW * 8);
    if (typeof value === "number" || typeof value === "boolean") return value;
    if (depth > 8) return null;
    if (Array.isArray(value)) {
      return value.slice(0, MAX_ITEMS).map((item) => clean(item, depth + 1));
    }
    if (typeof value === "object") {
      const out = {};
      for (const [key, item] of Object.entries(value)) {
        if (deniedKey(key)) continue;
        out[key] = clean(item, depth + 1);
      }
      return out;
    }
    return null;
  }

  function short(value, size) {
    if (value === null || value === undefined) return "—";
    const text = String(value);
    const limit = size || MAX_PREVIEW;
    return text.length > limit ? `${text.slice(0, limit)}…` : text;
  }

  function button(label, onClick, variant) {
    return el(
      "button",
      {
        class: `button button-${variant || "primary"} button-small`,
        type: "button",
        onClick,
      },
      label,
    );
  }

  function notice(text) {
    return el("p", { class: "field-hint", role: "note" }, text);
  }

  const BASE_NOTICE =
    "Somente dados fornecidos nesta sessão. Nada é lido do disco, enviado à rede, executado ou alterado.";
  const MASK_NOTICE =
    "Os valores enviados não são reexibidos. A resposta contém apenas contadores e campos analíticos mascarados.";
  const LOCAL_NOTICE =
    "Contagem local, não persistida e não transmitida. Não é aconselhamento jurídico.";

  /* --- Fields: only fixed keys, fixed caps and closed vocabularies. ----- */

  function f(name, label, type, options) {
    return Object.assign({ name, label, type }, options || {});
  }

  const FIELDS = {
    jsonText: f("json_text", "JSON ou texto declarado", "json", { expect: "any" }),
    b64Header: f("header_b64", "Cabeçalho em base64", "b64", {
      hint: "Somente decodificação estrita no servidor; nada é escrito ou executado.",
    }),
    reference: f("reference", "Referência", "text", { max: 64 }),
    yaraText: f("yara_text", "Fonte YARA", "text", { textarea: true, max: 262144 }),
    rule: f("rule", "Regra (JSON)", "json", { expect: "object" }),
    backend: f("backend", "Backend", "select", { options: ["sql", "sigma", "elastic"] }),
    events: f("events", "Eventos (JSON)", "json", { expect: "array" }),
    predicate: f("predicate", "Predicado por nome", "select", {
      options: ["powershell_image", "dst_ip_in_set", "image_endswith"],
      hint: "Nome de uma tabela fixa do servidor; nenhuma string é compilada.",
    }),
    dossier: f("dossier", "Dossiê (JSON)", "json", { expect: "object" }),
    checklist: f("checklist", "Lista de verificação (JSON)", "json", { expect: "any" }),
    operations: f("operations", "Operações (JSON)", "json", { expect: "any" }),
    exercise: f("exercise", "Exercício (JSON)", "json", { expect: "any" }),
    records: f("records", "Registros estruturais (JSON)", "json", { expect: "array" }),
    manifest: f("manifest", "Manifest do plugin (JSON)", "json", { expect: "object" }),
    pluginId: f("plugin_id", "ID do plugin", "text", { max: 64 }),
    configText: f("config_text", "Texto de configuração", "text", {
      textarea: true,
      max: 262144,
      hint: "A análise exige clique explícito; o texto não volta na resposta.",
    }),
  };

  function opList(area, family, keys) {
    return keys.map((key) => ({
      id: `${area}:${family}:${key}`,
      key,
      summary: String(key).replace(/_/g, " "),
    }));
  }

  /* --- Whitelist: op -> { route, method, fields }. -------------------- */

  const SPECS = {
    malware: {
      key: "w3Malware",
      title: "Triagem de malware",
      area: "17",
      catalog: "/api/w3/malware/catalog",
      notice: `${BASE_NOTICE} Indícios estruturais não são vereditos.`,
      families: [
        {
          key: "strings",
          label: "Strings",
          route: "/api/w3/malware/strings",
          fields: [FIELDS.jsonText],
          ops: opList("17", "strings", [
            "import_floss_json", "associate_offsets_with_sections", "classify_strings",
          ]),
        },
        {
          key: "structure",
          label: "Estrutura",
          route: "/api/w3/malware/structure",
          fields: [FIELDS.b64Header],
          ops: opList("17", "structure", [
            "detect_magic_family", "audit_declared_extensions", "detect_packer_markers",
            "separate_packer_marker", "parse_pe_resources", "extract_build_metadata",
            "analyze_timestamp_anomalies", "parse_pe_imports", "classify_sensitive_imports",
            "group_apis_by_subsystem",
          ]),
        },
        {
          key: "metadata",
          label: "Metadados",
          route: "/api/w3/malware/metadata",
          fields: [FIELDS.jsonText, FIELDS.reference],
          ops: opList("17", "metadata", [
            "import_malwarebazaar_metadata", "import_public_sample_metadata",
            "fuzzy_distance_report",
          ]),
        },
        {
          key: "signals",
          label: "Sinais",
          route: "/api/w3/malware/signals",
          fields: [FIELDS.yaraText],
          ops: opList("17", "signals", [
            "html_event_handlers", "iso_boot_autorun", "yara_rule_metadata",
            "validate_yara_for_bulk", "check_parser_false_positives", "separate_signals",
            "import_clamav_result", "compare_scanner_results", "manual_review_regions",
            "static_coverage_report", "static_indicator_catalog", "open_warnings",
          ]),
        },
      ],
    },

    detection: {
      key: "w3Detection",
      title: "Detecções",
      area: "18",
      catalog: "/api/w3/detection/catalog",
      notice: BASE_NOTICE,
      families: [
        {
          key: "tests",
          label: "Testes",
          route: "/api/w3/detection/tests",
          fields: [FIELDS.jsonText],
          ops: opList("18", "tests", [
            "run_rule_tests", "dataset_balance", "required_log_fields",
            "check_logsource_inventory", "record_expected_false_positives",
            "render_false_positive_doc",
          ]),
        },
        {
          key: "convert",
          label: "Conversão",
          route: "/api/w3/detection/convert",
          fields: [FIELDS.rule, FIELDS.backend],
          ops: opList("18", "convert", [
            "parse_correlation_rule", "correlation_windows", "backend_field_matrix",
            "unsupported_condition_operators", "convert_rule", "diff_conversion",
            "validate_conversion", "attack_mapping",
          ]),
        },
        {
          key: "state",
          label: "Estado",
          route: "/api/w3/detection/state",
          fields: [FIELDS.jsonText],
          ops: opList("18", "state", [
            "rule_state", "list_alerts", "alert_frequency", "rules_without_alerts",
            "noisy_rules", "list_suppressions", "active_suppressions",
          ]),
        },
        {
          key: "content",
          label: "Conteúdo",
          route: "/api/w3/detection/content",
          fields: [FIELDS.jsonText],
          ops: opList("18", "content", [
            "compare_suppressions", "release_notes", "verify_package",
            "build_content_package", "attribution_report", "import_yara_rules",
            "validate_yara_rules", "sigma_coverage_report", "map_controls",
            "parser_catalog", "detect_field_renames", "normalize_fields",
            "map_sensor_fields", "import_ids_alerts", "compare_sensor_alerts",
            "capture_context", "ruleset_drift", "update_checklist",
            "record_rationale", "fork_rule", "normalize_rule_ast",
            "compare_rule_asts", "find_duplicate_rules", "synthetic_log_examples",
            "sigma_compatibility", "export_package",
          ]),
        },
      ],
    },

    hunt: {
      key: "w3Hunt",
      title: "Hunting",
      area: "19",
      catalog: "/api/w3/hunt/catalog",
      notice: `${BASE_NOTICE} Horários vêm apenas de campos declarados pelo operador.`,
      families: [
        {
          key: "timeline",
          label: "Linha do tempo",
          route: "/api/w3/hunt/timeline",
          fields: [FIELDS.events],
          ops: opList("19", "timeline", [
            "coerce_events", "normalize_utc", "uncertainty_interval", "render_timeline",
            "group_by_context", "detect_clock_skew", "create_offset_layer",
            "revert_offset_layer", "process_sequences", "split_process_instances",
            "correlate_network_process",
          ]),
        },
        {
          key: "coverage",
          label: "Cobertura",
          route: "/api/w3/hunt/coverage",
          fields: [FIELDS.events, FIELDS.predicate],
          ops: opList("19", "coverage", [
            "absence_query", "coverage_gap_report", "sliding_window_counts",
          ]),
        },
        {
          key: "temporal",
          label: "Temporal",
          route: "/api/w3/hunt/temporal",
          fields: [FIELDS.events],
          ops: opList("19", "temporal", [
            "detect_frequency_shifts", "compare_task_periodicity", "group_auth_events",
            "compare_windows_logons", "authentication_sequence", "build_execution_chain",
            "telemetry_gaps", "temporal_pivot", "import_plaso_timeline", "filter_plaso",
            "compare_timelines", "import_timesketch_results", "record_parser_versions",
            "annotate_event", "review_timezone_divergence", "detect_event_duplicates",
            "group_by_temporal_signature",
          ]),
        },
        {
          key: "bench",
          label: "Bancada",
          route: "/api/w3/hunt/bench",
          fields: [FIELDS.jsonText],
          ops: opList("19", "bench", [
            "build_heatmap", "compare_equivalent_days", "apply_export_policy",
            "export_hunt_records", "aggregate_export", "list_templates", "get_template",
            "index_from_templates", "search_index", "add_index_entry",
            "make_query_version", "add_query_version", "query_history",
            "diff_query_versions", "compare_parser_results", "format_query_cost",
            "compare_hypothesis",
          ]),
        },
      ],
    },

    incident: {
      key: "w3Incident",
      title: "Incidentes",
      area: "20",
      catalog: "/api/w3/incident/catalog",
      notice: `${BASE_NOTICE} Registro declarativo: não há ação de contenção, isolamento ou encerramento.`,
      families: [
        {
          key: "dossier",
          label: "Dossiê",
          route: "/api/w3/incident/dossier",
          fields: [FIELDS.dossier],
          ops: opList("20", "dossier", [
            "from_json", "render_report", "status_board", "situation_update",
            "critical_services", "service_dependency_map", "uncollected_sources",
            "log_preservation_checklist", "within_retention", "active_isolations",
            "task_order", "ready_tasks", "acquisition_summary",
          ]),
        },
        {
          key: "checks",
          label: "Verificações",
          route: "/api/w3/incident/checks",
          fields: [FIELDS.checklist],
          ops: opList("20", "checks", [
            "preservation_gate", "verify_restore_event", "build_collection_checklist",
            "current_status",
          ]),
        },
        {
          key: "ops",
          label: "Operações",
          route: "/api/w3/incident/ops",
          fields: [FIELDS.operations],
          ops: opList("20", "ops", [
            "from_json", "requirements_for", "pending_requirements",
            "build_recovery_order", "compare_playbook_execution",
            "validate_step_preconditions", "assert_step_ready",
            "classify_playbook_action", "assert_informational",
          ]),
        },
        {
          key: "closure",
          label: "Encerramento",
          route: "/api/w3/incident/closure",
          fields: [FIELDS.exercise],
          ops: opList("20", "closure", [
            "build_closure_report", "create_tabletop", "build_injection_cards",
            "record_exercise_timing",
          ]),
        },
      ],
    },

    privacy: {
      key: "w3Privacy",
      title: "Privacidade",
      area: "21",
      catalog: null,
      notice: `${LOCAL_NOTICE} ${MASK_NOTICE}`,
      families: [
        {
          key: "sharing-policy",
          label: "Política de campos",
          method: "GET",
          route: "/api/w3/privacy/sharing-policy",
          actionLabel: "Consultar",
          ops: opList("21", "privacy", ["sharing-policy"]),
        },
        {
          key: "jurisdictions",
          label: "Jurisdição",
          method: "GET",
          route: "/api/w3/privacy/jurisdictions",
          actionLabel: "Consultar",
          ops: opList("21", "privacy", ["jurisdictions"]),
        },
        {
          key: "telemetry",
          label: "Telemetria local",
          method: "GET",
          route: "/api/w3/privacy/telemetry",
          actionLabel: "Consultar",
          ops: opList("21", "privacy", ["telemetry"]),
        },
        {
          key: "plugin-assess",
          label: "Avaliar plugin",
          route: "/api/w3/privacy/plugin-assess",
          actionLabel: "Avaliar",
          fields: [FIELDS.pluginId, FIELDS.manifest],
          ops: opList("21", "privacy", ["plugin-assess"]),
        },
        {
          /* GET canônico sem parâmetros de cliente: o dataset é determinado
           * no servidor. `seed`/`cases` foram removidos porque o dispatch GET
           * não os enviava (W6_REVIEW_05 P8 / missão W8-UI-01 P7). */
          key: "demo-dataset",
          label: "Dataset sintético",
          method: "GET",
          route: "/api/w3/privacy/demo-dataset",
          actionLabel: "Gerar",
          ops: opList("21", "privacy", ["demo-dataset"]),
        },
      ],
    },

    governance: {
      key: "w3Governance",
      title: "Governança",
      area: "21",
      catalog: null,
      notice: `${MASK_NOTICE} Nenhuma chave é lida, gerada, girada ou apagada por esta tela.`,
      families: [
        {
          key: "retention-check",
          label: "Retenção",
          route: "/api/w3/governance/retention-check",
          fields: [FIELDS.records],
          ops: opList("21", "governance", ["retention-check"]),
        },
        {
          key: "secret-preview",
          label: "Prévia de segredos",
          route: "/api/w3/governance/secret-preview",
          actionLabel: "Analisar texto",
          fields: [FIELDS.configText],
          extraArgs: { authorized: AUTHORIZED },
          ops: opList("21", "governance", ["secret-preview"]),
        },
        {
          key: "vault-status",
          label: "Status do cofre",
          method: "GET",
          route: "/api/w3/governance/vault-status",
          actionLabel: "Consultar estado",
          ops: opList("21", "governance", ["vault-status"]),
        },
      ],
    },

    reliability: {
      key: "w3Reliability",
      title: "Confiabilidade",
      area: "24",
      catalog: null,
      notice: `${BASE_NOTICE} Opt-in: a fila está vazia por padrão e nada é agendado por esta interface.`,
      families: [
        {
          key: "diagnostic",
          label: "Diagnóstico",
          method: "GET",
          route: "/api/w3/reliability/diagnostic",
          actionLabel: "Consultar",
          ops: opList("24", "reliability", ["diagnostic"]),
        },
        {
          key: "integrity",
          label: "Integridade",
          method: "GET",
          route: "/api/w3/reliability/integrity",
          actionLabel: "Verificar",
          routesByValue: {
            sqlite: "/api/w3/reliability/integrity?kind=sqlite",
            zip: "/api/w3/reliability/integrity?kind=zip",
            package: "/api/w3/reliability/integrity?kind=package",
          },
          valueField: "kind",
          fields: [
            f("kind", "Artefato", "select", {
              options: ["sqlite", "zip", "package"],
              hint: "Vocabulário fechado; nenhum caminho é enviado pelo cliente.",
            }),
          ],
          ops: opList("24", "reliability", ["integrity"]),
        },
      ],
    },
  };

  /* Flat whitelist. Only ids present here can ever be sent as `op`. */
  const OPS = {};
  for (const spec of Object.values(SPECS)) {
    for (const family of spec.families) {
      for (const item of family.ops) {
        OPS[item.id] = {
          id: item.id,
          key: item.key,
          view: spec.key,
          family: family.key,
          route: family.route,
          method: family.method === "GET" ? "GET" : "POST",
          fields: (family.fields || []).map((field) => field.name),
        };
      }
    }
  }

  /* --- Rendering ------------------------------------------------------ */

  function scalar(value) {
    if (value === null || value === undefined) return el("span", { class: "muted" }, "—");
    if (typeof value === "boolean") return badge(String(value), value ? "success" : "neutral");
    if (typeof value === "number") return el("code", {}, formatNumber(value));
    if (typeof value === "object") return el("code", {}, short(JSON.stringify(value), 120));
    return el("code", {}, short(value));
  }

  function projectionTable(rows) {
    const keys = [];
    for (const row of rows) {
      if (!row || typeof row !== "object" || Array.isArray(row)) continue;
      for (const key of Object.keys(row)) {
        if (!deniedKey(key) && !keys.includes(key)) keys.push(key);
      }
    }
    const columns = keys.slice(0, 6).map((key) => ({
      label: key.toUpperCase(),
      render: (row) => scalar(row[key]),
    }));
    if (!columns.length) {
      return el("p", { class: "panel-empty" }, "Sem colunas analíticas para exibir.");
    }
    return table({
      columns,
      rows: rows.filter((row) => row && typeof row === "object" && !Array.isArray(row)).slice(0, MAX_ITEMS),
      emptyMessage: "Nenhum registro projetado.",
    });
  }

  function renderResult(host, data) {
    const payload = clean(data, 0);
    if (!payload || typeof payload !== "object") {
      host.replaceChildren(el("p", { class: "panel-empty" }, "Resposta sem projeção analítica."));
      return;
    }
    const meta = el(
      "div",
      { class: "panel-actions" },
      badge(short(payload.area || payload.op || "—", 40)),
      payload.truncated ? badge("truncado", "warning") : badge("completo", "success"),
    );
    const result = payload.result;
    let body;
    if (Array.isArray(result)) {
      body = result.every((item) => item && typeof item === "object" && !Array.isArray(item))
        ? projectionTable(result)
        : el(
            "ul",
            { class: "panel-list" },
            ...result.map((item) => el("li", {}, scalar(item))),
          );
    } else if (result && typeof result === "object") {
      body = kvList(Object.entries(result).map(([key, value]) => [key, scalar(value)]));
    } else {
      body = scalar(result);
    }
    const notes = Array.isArray(payload.notes) && payload.notes.length
      ? el(
          "div",
          {},
          el("h3", {}, "Notas"),
          el(
            "ul",
            { class: "panel-list" },
            ...payload.notes.slice(0, 10).map((note) => el("li", {}, scalar(short(note, MAX_PREVIEW)))),
          ),
        )
      : null;
    host.replaceChildren(meta, body, el("p", { class: "field-hint" }, MASK_NOTICE), notes);
  }

  function renderStaticCatalog(host, spec) {
    const rows = [];
    for (const family of spec.families) {
      for (const item of family.ops) {
        rows.push({ id: item.id, route: family.route, summary: spec.title });
      }
    }
    host.replaceChildren(
      table({
        columns: [
          { label: "OP", render: (row) => el("code", {}, row.id) },
          { label: "ROTA", render: (row) => el("code", {}, row.route) },
          { label: "FINALIDADE", render: (row) => el("span", {}, row.summary) },
        ],
        rows: rows.slice(0, MAX_ITEMS),
        emptyMessage: "Nenhuma operação nesta área.",
      }),
    );
  }

  async function loadCatalog(spec, host) {
    host.replaceChildren(loadingBlock("Carregando catálogo…"));
    try {
      const payload = clean(await api(spec.catalog), 0);
      const ops = payload && Array.isArray(payload.ops) ? payload.ops : [];
      if (!ops.length) {
        host.replaceChildren(
          el("p", { class: "panel-caption" }, "Catálogo vazio; a whitelist local permanece válida."),
        );
        return;
      }
      host.replaceChildren(
        table({
          columns: [
            { label: "OP", render: (row) => el("code", {}, short(row.id || row.op || row.key, 80)) },
            { label: "ROTA", render: (row) => el("code", {}, short(row.route)) },
            { label: "RESUMO", render: (row) => el("span", {}, short(row.summary)) },
            {
              label: "LIMITES",
              render: (row) => el("span", {}, short(JSON.stringify(row.limits || {}), 120)),
            },
          ],
          rows: ops.slice(0, MAX_ITEMS),
          emptyMessage: "Nenhuma operação no catálogo.",
        }),
      );
    } catch (error) {
      host.replaceChildren(
        inlineError("Catálogo indisponível neste servidor; use somente a whitelist local."),
      );
    }
  }

  /* --- Forms and dispatch -------------------------------------------- */

  function controlFor(field) {
    if (field.type === "select") {
      return el(
        "select",
        { class: "input", "aria-label": field.label },
        ...field.options.map((option) => el("option", { value: option }, option)),
      );
    }
    if (field.type === "number") {
      return el("input", {
        class: "input",
        type: "number",
        min: String(field.min),
        max: String(field.max),
        value: String(field.initial === undefined ? field.min : field.initial),
      });
    }
    if (field.textarea) {
      return el("textarea", {
        class: "input",
        rows: "5",
        maxlength: String(field.max || 262144),
        placeholder: "—",
      });
    }
    return el("input", {
      class: "input",
      type: "text",
      maxlength: String(field.max || 256),
      placeholder: "—",
    });
  }

  function collectArgs(fields, inputs) {
    const args = {};
    for (const field of fields || []) {
      const node = inputs.get(field.name);
      const raw = String((node && node.value) || "");
      if (field.type === "json") {
        let parsed;
        try {
          parsed = JSON.parse(raw);
        } catch (error) {
          throw new Error(`JSON inválido em "${field.label}".`);
        }
        if (field.expect === "array" && !Array.isArray(parsed)) {
          throw new Error(`"${field.label}" deve ser uma lista.`);
        }
        if (field.expect === "object" && (!parsed || typeof parsed !== "object" || Array.isArray(parsed))) {
          throw new Error(`"${field.label}" deve ser um objeto.`);
        }
        args[field.name] = parsed;
      } else if (field.type === "number") {
        const parsed = Number(raw);
        if (!Number.isFinite(parsed)) throw new Error(`"${field.label}" deve ser um número.`);
        args[field.name] = Math.min(field.max, Math.max(field.min, Math.floor(parsed)));
      } else if (field.type === "select") {
        if (!field.options.includes(raw)) throw new Error(`"${field.label}" fora da lista fixa.`);
        args[field.name] = raw;
      } else if (field.type === "b64") {
        if (!/^[A-Za-z0-9+/=\s]*$/.test(raw)) {
          throw new Error(`"${field.label}" não é base64 válido.`);
        }
        args[field.name] = raw.replace(/\s+/g, "").slice(0, 6 * 1024 * 1024);
      } else {
        args[field.name] = raw.slice(0, field.max || 256);
      }
    }
    return args;
  }

  function routeFor(family, args) {
    if (!family.routesByValue) return family.route;
    return family.routesByValue[args[family.valueField]] || family.route;
  }

  async function dispatch(spec, family, op, args, host, seq, state) {
    host.replaceChildren(loadingBlock("Processando…"));
    try {
      const route = routeFor(family, args);
      const payload = family.method === "GET"
        ? await api(route)
        : await api(route, {
            method: "POST",
            body: JSON.stringify({
              op: op.id,
              args: Object.assign({}, args, family.extraArgs || {}),
            }),
          });
      if (seq !== state.seq) return;
      renderResult(host, payload);
    } catch (error) {
      if (seq !== state.seq) return;
      host.replaceChildren(inlineError(error.message));
      toast(error.message, "error");
    }
  }

  function renderForm(spec, family, state, formHost, resultHost) {
    const opSelect = el(
      "select",
      { class: "input", "aria-label": "Operação" },
      ...family.ops.map((item) => el("option", { value: item.id }, item.id)),
    );
    const inputs = new Map();
    const fieldRows = (family.fields || []).map((field) => {
      const control = controlFor(field);
      inputs.set(field.name, control);
      return el(
        "label",
        { class: "field" },
        el("span", { class: "field-label" }, field.label),
        control,
        field.hint ? el("span", { class: "field-hint" }, field.hint) : null,
      );
    });
    const runButton = button(family.actionLabel || "Executar", () => {
      const op = family.ops.find((item) => item.id === opSelect.value) || family.ops[0];
      if (!OPS[op.id]) {
        resultHost.replaceChildren(inlineError("Operação fora da whitelist."));
        return;
      }
      let args;
      try {
        args = collectArgs(family.fields, inputs);
      } catch (error) {
        resultHost.replaceChildren(inlineError(error.message));
        return;
      }
      const seq = ++state.seq;
      dispatch(spec, family, op, args, resultHost, seq, state);
    });
    formHost.replaceChildren(
      el(
        "div",
        { class: "form-grid" },
        el(
          "label",
          { class: "field" },
          el("span", { class: "field-label" }, "Operação"),
          opSelect,
          el("span", { class: "field-hint" }, "Somente ids da whitelist local."),
        ),
        ...fieldRows,
      ),
      el("div", { class: "form-actions" }, runButton),
    );
    resultHost.replaceChildren(el("p", { class: "panel-empty" }, "Nenhuma execução nesta sessão."));
  }

  function mount(host, spec) {
    const state = { family: spec.families[0].key, seq: 0 };
    const catalogHost = el("div", {});
    const tabsHost = el("div", {});
    const formHost = el("div", {});
    const resultHost = el("div", {});

    host.replaceChildren(
      pageHeader({ title: spec.title }),
      notice(spec.notice || BASE_NOTICE),
      panel({ eyebrow: "Superfície", title: "Funções expostas", caption: `Área ${spec.area}` }, catalogHost),
      panel({ eyebrow: "Entrada", title: "Operação" }, tabsHost, formHost),
      panel({ eyebrow: "Saída", title: "Resultado projetado", caption: "PII removida" }, resultHost),
    );

    if (spec.catalog) loadCatalog(spec, catalogHost);
    else renderStaticCatalog(catalogHost, spec);

    const drawTabs = () => {
      tabsHost.replaceChildren(
        G.tabs({
          items: spec.families.map((family) => ({ key: family.key, label: family.label })),
          active: state.family,
          onSelect: (key) => {
            if (state.family === key) return;
            state.family = key;
            ++state.seq;
            const family = spec.families.find((item) => item.key === key) || spec.families[0];
            drawTabs();
            renderForm(spec, family, state, formHost, resultHost);
          },
        }),
      );
    };

    drawTabs();
    renderForm(spec, spec.families[0], state, formHost, resultHost);
  }

  /* Areas 22 (ingestão) and 23 (UX): no new W3 module, therefore no new
     route and no execution form. Informational view only. */
  function mountIngest(host) {
    host.replaceChildren(
      pageHeader({ title: "Ingestão e UX · áreas 22–23" }),
      notice(
        "Áreas 22 (ingestão) e 23 (UX) não têm módulo novo na Onda 3: zero rotas e zero superfícies de execução adicionais.",
      ),
      panel(
        { eyebrow: "Superfície existente", title: "O que já serve a aplicação" },
        kvList([
          ["Importação de casos", el("code", {}, "/api/cases/import")],
          ["Importação de grafo", el("code", {}, "/api/graph/import")],
          ["Utilitários de UX", el("span", {}, "views-utilities.js · a11y.js · keyboard.js · hexview.js")],
        ]),
        el("p", { class: "field-hint" }, "Nenhuma destas rotas é chamada por esta tela."),
      ),
      panel(
        { eyebrow: "Limites", title: "O que esta tela não faz" },
        el(
          "ul",
          { class: "panel-list" },
          el("li", {}, "Não envia arquivo, não lê caminho e não grava no banco."),
          el("li", {}, "Não executa processo, predicado ou texto fornecido pelo operador."),
          el("li", {}, "Não aceita limites vindos da query string."),
        ),
      ),
    );
  }

  /* Literal renderers — required by the e2e navigation renderer gate. */
  G.views.w3Malware = function w3Malware(host) { return mount(host, SPECS.malware); };
  G.views.w3Detection = function w3Detection(host) { return mount(host, SPECS.detection); };
  G.views.w3Hunt = function w3Hunt(host) { return mount(host, SPECS.hunt); };
  G.views.w3Incident = function w3Incident(host) { return mount(host, SPECS.incident); };
  G.views.w3Privacy = function w3Privacy(host) { return mount(host, SPECS.privacy); };
  G.views.w3Governance = function w3Governance(host) { return mount(host, SPECS.governance); };
  G.views.w3Reliability = function w3Reliability(host) { return mount(host, SPECS.reliability); };
  G.views.w3Ingest = mountIngest;

  /* Exposed for static verification by the harness. Adds keys only: a second
     W3 view file can share the same namespace without overwriting this one. */
  W3.response = {
    authorized: AUTHORIZED,
    denyList: DENY_SOURCE.slice(),
    whitelist: OPS,
    views: Object.keys(SPECS).map((key) => SPECS[key].key).concat("w3Ingest"),
  };
  G.W3_RESPONSE = W3.response;
})();
