"use strict";

/* Telas das áreas W3 05–08 (macOS, navegadores, móveis e documentos).
 *
 * Contrato (docs/W4_WIRE_02.md + envelope consolidado de docs/W5_VERIFY_12.md):
 *   POST /api/w3/<slug>/<acao>  {"op":"<area>:<family>:<key>","args":{...}}
 *   GET  /api/w3/<slug>/catalog?section=<whitelist>
 *   ok   {"area","area_code","op","result","notes","truncated","limits",...}
 *   erro {"error","code"}
 *
 * Nenhum caminho do servidor, SQL, subprocesso, rede ou descriptografia é
 * solicitado aqui. `op` é whitelist fechada por rota; `args` só aceita as
 * chaves de entrada listadas em ALLOWED_ARGS; a saída passa por projeção
 * allowlist antes de virar DOM. Nenhuma das funções vetadas em W4_WIRE_02 §7
 * aparece em rotas, operações ou textos desta tela.
 *
 * Arquivo isolado: registro em _STATIC_FILES/index.html/app.js é feito na
 * fiação, fora deste commit. Sem CSS novo, sem módulos ES, sem injeção de HTML.
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};

  const {
    el, panel, pageHeader, api, toast, inlineError, loadingBlock,
    table, metric, badge, kvList, tabs, formatBytes, formatNumber,
  } = G;

  const MiB = 1024 * 1024;
  const MAX_TEXT_CHARS = MiB;
  const MAX_FILE_BYTES = 6 * MiB;
  const MAX_ROWS = 40;
  const MAX_DEPTH = 4;
  const MAX_TEXT_OUT = 240;

  /* Caminhos canônicos e literais. Nunca montar o prefixo /api/ por
     concatenação: o gate de rotas do e2e lê literais direto do arquivo. */
  const ROUTES = Object.freeze({
    macosParse: "/api/w3/macos/parse",
    macosCompare: "/api/w3/macos/compare",
    macosCopy: "/api/w3/macos/inspect-copy",
    macosCatalog: "/api/w3/macos/catalog",
    browserParse: "/api/w3/browser/parse",
    browserCompare: "/api/w3/browser/compare",
    browserCopy: "/api/w3/browser/inspect-copy",
    browserBundle: "/api/w3/browser/bundle",
    browserCatalog: "/api/w3/browser/catalog",
    mobileParse: "/api/w3/mobile/parse",
    mobileCompare: "/api/w3/mobile/compare",
    mobileCopy: "/api/w3/mobile/inspect-copy",
    mobileMask: "/api/w3/mobile/mask",
    mobileCatalog: "/api/w3/mobile/catalog",
    documentsClassify: "/api/w3/documents/classify",
    documentsPdf: "/api/w3/documents/pdf",
    documentsOoxml: "/api/w3/documents/ooxml",
    documentsOdf: "/api/w3/documents/odf",
  });

  const AREA_CODE = Object.freeze({ macos: "05", browser: "06", mobile: "07", documents: "08" });

  function opList(area, family, entries) {
    return Object.freeze(
      entries.map((entry) => [area + ":" + family + ":" + entry[0], entry[1]]),
    );
  }

  /* Whitelist por rota. Fora daqui, nenhum op é enviado. */
  const OPS = Object.freeze({
    "/api/w3/macos/parse": opList("05", "parse", [
      ["plist", "Plist"], ["quarantine", "Quarentena"],
      ["quarantine_attr", "Atributo de quarentena"], ["launch_item", "Item de inicialização"],
      ["pkg_log", "Log de pacotes"], ["pkg_receipts", "Recibos de pacotes"],
      ["gatekeeper", "Gatekeeper"], ["notarization", "Notarização"],
      ["timemachine", "Time Machine"], ["extension_log", "Log de extensões"],
      ["config_profiles", "Perfis de configuração"], ["filevault_status", "Status do FileVault"],
      ["system_profiler", "Relatório do System Profiler"], ["crash_groups", "Agrupamento de falhas"],
      ["diagnostics", "Diagnósticos"], ["softwareupdate", "Log de atualizações"],
      ["xattr", "Atributos estendidos"], ["nfsv4_acl", "ACL NFSv4"],
      ["network", "Exportação de rede"], ["wifi", "Diagnóstico Wi-Fi"],
      ["vpn", "Configurações de VPN"], ["browser_extensions", "Extensões do navegador"],
      ["tcc", "Exportação TCC"], ["login_items", "Itens de login"],
      ["rosetta", "Artefatos Rosetta"], ["signature_report", "Relatório de assinaturas"],
      ["apfs_volumes", "Volumes APFS"], ["apfs_snapshots", "Snapshots APFS"],
      ["boot", "Indicadores de inicialização"], ["mdm", "Inventário MDM"],
      ["cups", "Registros CUPS"], ["completeness", "Completude de artefatos"],
      ["classify", "Classificação de achados"], ["macho", "Arquitetura Mach-O"],
      ["appledouble", "AppleDouble"], ["metadata_name", "Classificação por nome"],
      ["safe_path", "Caminho seguro"], ["redact", "Redação de segredos"],
    ]),
    "/api/w3/macos/compare": opList("05", "compare", [
      ["fsevents", "Correlacionar FSEvents"], ["launch_items", "Itens de inicialização"],
      ["tm_snapshots", "Snapshots do Time Machine"], ["firmware", "Inventário de firmware"],
      ["tcc", "Snapshots TCC"], ["code_signatures", "Assinaturas de código"],
      ["filevault", "Políticas FileVault"], ["file_sharing", "Compartilhamento de arquivos"],
    ]),
    "/api/w3/macos/inspect-copy": opList("05", "inspect-copy", [
      ["spotlight_schema", "Esquema do Spotlight"], ["spotlight_attrs", "Atributos do Spotlight"],
      ["sqlite_artifacts", "Artefatos SQLite"], ["launch_items", "Itens de inicialização"],
    ]),
    "/api/w3/browser/parse": opList("06", "parse", [
      ["protocol_handlers", "Handlers de protocolo"], ["aggregate", "Agregado"],
      ["statistics", "Estatísticas"], ["mask", "Máscara técnica"],
    ]),
    "/api/w3/browser/compare": opList("06", "compare", [
      ["extension_permissions", "Permissões de extensões"],
      ["schema_migrations", "Migrações de schema"],
      ["favicon_inventories", "Inventário de favicons"],
    ]),
    "/api/w3/browser/inspect-copy": opList("06", "inspect-copy", [
      ["autofill", "Preenchimento automático"], ["password_counts", "Contagem de senhas"],
      ["web_data_schema", "Schema de dados web"], ["profile_integrity", "Integridade do perfil"],
      ["wal_shm", "Estado WAL/SHM"], ["favicon_origins", "Origens de favicons"],
      ["vpn_config", "Configuração de VPN"], ["diagnostics", "Diagnósticos importados"],
      ["update_history", "Histórico de atualizações"], ["vpn_logs", "Logs de VPN"],
      ["enterprise_policies", "Políticas corporativas"], ["sync", "Log de sincronização"],
      ["git", "Log do Git"], ["package", "Cache de pacotes"], ["proxy", "Exportação de proxy"],
      ["email", "Log de e-mail"], ["sqlite_schema", "Schema SQLite"],
      ["sqlite_integrity", "Integridade SQLite"], ["detect_family", "Detecção de família"],
      ["clock_skew", "Desvio de relógio"], ["analyze", "Análise consolidada"],
    ]),
    "/api/w3/browser/bundle": opList("06", "bundle", [
      ["discover_profiles", "Descobrir perfis"], ["profile_visits", "Visitas do perfil"],
      ["redirect_chains", "Cadeias de redirecionamento"],
      ["installed_extensions", "Extensões instaladas"],
      ["extension_manifest_divergence", "Divergência de manifestos"],
      ["service_workers", "Service workers"], ["cache_storage", "Cache Storage"],
      ["indexeddb_databases", "Bancos IndexedDB"], ["storage_metadata", "Metadados de armazenamento"],
      ["origin_permissions", "Permissões por origem"],
      ["certificate_preferences", "Preferências de certificados"], ["secure_dns", "DNS seguro"],
      ["proxy_configuration", "Configuração de proxy"],
      ["encrypted_credential_stores", "Armazenamento de credenciais"],
      ["portable_profiles", "Perfis portáteis"], ["session_files", "Arquivos de sessão"],
      ["synced_session_metadata", "Metadados de sessão sincronizada"],
      ["relevant_apps_report", "Aplicativos relevantes"], ["read_browser_history", "Histórico do navegador"],
    ]),
    "/api/w3/mobile/parse": opList("07", "parse", [
      ["manifest", "Manifesto Android"], ["permission_audit", "Auditoria de permissões"],
      ["split_apks", "APKs divididos"], ["update_log", "Log de atualizações"],
      ["crash", "Relatório de falha"], ["crash_groups", "Agrupamento de falhas"],
      ["security_log", "Log de segurança"], ["cert_inventory", "Inventário de certificados"],
      ["work_profile", "Perfil de trabalho"], ["bootloader", "Estado do bootloader"],
      ["ios_analytics", "Analytics iOS"], ["backup_info", "Informações de backup"],
      ["sqlite_bundle", "Pacote SQLite"], ["connectivity", "Conectividade"],
      ["mdm_log", "Log de MDM"], ["app_inventory", "Inventário de aplicativos"],
      ["mobileconfig", "Validação mobileconfig"], ["sys_extensions", "Extensões do sistema"],
      ["vpn_profiles", "Perfis de VPN"], ["certificates", "Certificados"],
      ["install_records", "Registros de instalação"], ["locale_timezone", "Localidade e fuso"],
      ["coverage", "Cobertura"], ["context", "Contexto do parser"],
      ["network_config", "Configuração de rede"], ["sim", "SIM"],
      ["device_identity", "Identidade do dispositivo"],
    ]),
    "/api/w3/mobile/compare": opList("07", "compare", [
      ["apk_manifests", "Manifestos APK"], ["permission_snapshots", "Snapshots de permissões"],
      ["backups", "Backups"], ["mdm_policies", "Políticas MDM"], ["access", "Classificação de acesso"],
    ]),
    "/api/w3/mobile/inspect-copy": opList("07", "inspect-copy", [
      ["android_backup", "Backup Android"], ["backup_index", "Índice do backup"],
      ["ota", "Pacote OTA"], ["sysdiagnose", "Sysdiagnose"],
      ["manifest_schema", "Schema do Manifest.db"], ["manifest_encrypted", "Itens criptografados"],
      ["backup_domains", "Domínios do backup"], ["apk", "APK"],
    ]),
    "/api/w3/mobile/mask": opList("07", "mask", [
      ["identifier", "Identificador"], ["report", "Relatório"],
    ]),
    "/api/w3/documents/classify": opList("08", "classify", [
      ["bytes", "Classificar bytes"],
    ]),
    "/api/w3/documents/pdf": opList("08", "pdf", [
      ["orphans", "Objetos órfãos"], ["tree", "Árvore de objetos"],
      ["tree_text", "Árvore com texto"], ["actions", "Ações"], ["acroform", "AcroForm"],
      ["xfa", "XFA"], ["signatures", "Assinaturas"], ["embedded", "Arquivo incorporado"],
      ["hybrid", "Estruturas híbridas"], ["layers", "Camadas opcionais"], ["fonts", "Fontes"],
      ["obfuscation", "Ofuscação"], ["metadata", "Comparação de metadados"],
    ]),
    "/api/w3/documents/ooxml": opList("08", "ooxml", [
      ["relationships", "Relacionamentos"], ["revisions", "Revisões"],
      ["remote", "Referências remotas"], ["ole", "Objetos OLE"], ["signatures", "Assinaturas"],
    ]),
    "/api/w3/documents/odf": opList("08", "odf", [
      ["manifest", "Manifesto"], ["package", "Verificações do pacote"],
    ]),
  });

  /* Cada seção tem sua rota literal completa: `?section=` nunca é montado
     por concatenação, nem mesmo a partir de um <select> fechado. */
  const SECTIONS = Object.freeze({
    "/api/w3/macos/catalog": Object.freeze([
      ["fixtures", "Fixtures", "/api/w3/macos/catalog?section=fixtures"],
      ["compatibility", "Compatibilidade", "/api/w3/macos/catalog?section=compatibility"],
      ["validation", "Validação", "/api/w3/macos/catalog?section=validation"],
      ["ops", "Operações", "/api/w3/macos/catalog?section=ops"],
    ]),
    "/api/w3/browser/catalog": Object.freeze([
      ["adapters", "Adaptadores", "/api/w3/browser/catalog?section=adapters"],
      ["limits", "Limites", "/api/w3/browser/catalog?section=limits"],
      ["ops", "Operações", "/api/w3/browser/catalog?section=ops"],
    ]),
    "/api/w3/mobile/catalog": Object.freeze([
      ["formats", "Formatos", "/api/w3/mobile/catalog?section=formats"],
      ["limits", "Limites", "/api/w3/mobile/catalog?section=limits"],
      ["ops", "Operações", "/api/w3/mobile/catalog?section=ops"],
    ]),
  });

  /* Únicas chaves de entrada aceitas no corpo. Qualquer outra — inclusive
     path, database, sql, params, authorized e include_* — é descartada. */
  const ALLOWED_ARGS = Object.freeze([
    "text", "data", "before", "after", "content_base64", "bundle", "report", "declared_mime",
  ]);

  /* Allowlist de saída: só contagens, hashes, rótulos, estados e estruturas.
     Chaves de localização, conteúdo bruto e identidade não passam. */
  const SAFE_KEYS = new Set([
    "area", "area_code", "op", "route", "id", "kind", "type", "family", "label",
    "status", "state", "level", "severity", "score", "count", "total", "cap",
    "offset", "limit", "size", "size_bytes", "bytes", "length", "sha256", "hash",
    "digest", "version", "timestamp", "created_at", "modified_at", "mtime",
    "ok", "truncated", "skipped", "allowed", "detected", "present", "observed",
    "summary", "notes", "warnings", "limits", "metrics", "result", "results",
    "items", "records", "details", "entries", "groups", "ops", "view", "value",
  ]);

  const SECRET_RE = /(?:senha|password|passwd|pwd|secret|token|api[_-]?key|authorization|private[_-]?key|credential)\s*[:=]\s*\S+/gi;
  const EMAIL_RE = /[\w.+-]+@[\w-]+\.[\w.-]+/g;
  const FS_PATH_RE = /(?:^|[\s:=])((?:\/[A-Za-z0-9._-]+){2,}|[A-Za-z]:\\[^\s]+|~[^\s]*\/[^\s]*)/g;

  function safeText(value) {
    let text = String(value);
    text = text.replace(SECRET_RE, "[redigido]").replace(EMAIL_RE, "[email omitido]");
    if (!/^\/api\//.test(text)) text = text.replace(FS_PATH_RE, "[caminho omitido]");
    return text.length > MAX_TEXT_OUT ? text.slice(0, MAX_TEXT_OUT) + "…" : text;
  }

  function project(value, depth, flags) {
    const state = flags || { truncated: false };
    if (value === null || value === undefined) return null;
    const kind = typeof value;
    if (kind === "number" || kind === "boolean") return value;
    if (kind === "string") return safeText(value);
    if (depth >= MAX_DEPTH) return "[detalhes omitidos]";
    if (Array.isArray(value)) {
      if (value.length > MAX_ROWS) state.truncated = true;
      return value.slice(0, MAX_ROWS).map((item) => project(item, depth + 1, state));
    }
    if (kind === "object") {
      const out = {};
      for (const [key, child] of Object.entries(value)) {
        if (!SAFE_KEYS.has(key.toLowerCase())) continue;
        out[key] = project(child, depth + 1, state);
      }
      return out;
    }
    return null;
  }

  function sanitizeArgs(args) {
    const out = {};
    if (!args || typeof args !== "object" || Array.isArray(args)) return out;
    for (const key of ALLOWED_ARGS) {
      if (!Object.prototype.hasOwnProperty.call(args, key)) continue;
      const value = args[key];
      if (typeof value === "string") {
        if (value.length <= MAX_TEXT_CHARS) out[key] = value;
      } else if (value !== null && typeof value === "object") {
        out[key] = value;
      }
    }
    return out;
  }

  function isAllowedOp(route, id) {
    const list = OPS[route];
    return Boolean(list && list.some((entry) => entry[0] === id));
  }

  function assertOp(route, id) {
    if (!isAllowedOp(route, id)) throw new Error("Operação não disponível nesta rota.");
  }

  function display(value) {
    if (value === true) return "Sim";
    if (value === false) return "Não";
    if (typeof value === "number") return formatNumber(value);
    if (value === null || value === undefined) return "—";
    return safeText(value);
  }

  function renderValue(value, depth) {
    if (depth > 2) return el("span", { class: "muted" }, "…");
    if (value === null || value === undefined) return el("span", { class: "muted" }, "—");
    if (Array.isArray(value)) {
      if (!value.length) return el("p", { class: "panel-empty" }, "Nenhum item.");
      if (value.every((item) => item === null || typeof item !== "object")) {
        return el("ul", {}, ...value.map((item) => el("li", {}, display(item))));
      }
      const first = value.find((item) => item && typeof item === "object") || {};
      const columns = Object.keys(first).slice(0, 6).map((key) => ({
        label: key.toUpperCase(),
        render: (row) => display(row && row[key]),
      }));
      return table({ columns, rows: value, emptyMessage: "Nenhum item." });
    }
    if (typeof value === "object") {
      const pairs = Object.entries(value).map(([key, child]) => [
        key,
        child && typeof child === "object" ? renderValue(child, depth + 1) : display(child),
      ]);
      return kvList(pairs);
    }
    return el("span", {}, display(value));
  }

  function provenanceFooter() {
    return el(
      "div",
      { class: "tool-limit" },
      el("p", {}, "Indício de evidência exportada, não veredito. Interpretação é responsabilidade do operador."),
      kvList([
        ["verified", "false"],
        ["cryptographically_verified", "false"],
        ["network_used", "false"],
        ["conclusion", "null"],
        ["allowed", "valor registrado pelo analisador"],
        ["not_observed", "não fornecido (não significa ausente no sistema)"],
      ]),
    );
  }

  function renderEnvelope(host, envelope) {
    if (!envelope || typeof envelope !== "object") {
      host.replaceChildren(inlineError("Resposta inesperada."));
      return;
    }
    if (envelope.error) {
      host.replaceChildren(inlineError("A análise foi recusada: " + safeText(envelope.code || "erro") + "."));
      return;
    }
    const flags = { truncated: envelope.truncated === true };
    const projected = project(envelope.result, 0, flags);
    const notes = Array.isArray(envelope.notes) ? envelope.notes.slice(0, 20) : [];
    const parts = [
      el(
        "div",
        { class: "metric-grid" },
        metric({ label: "Operação", value: safeText(envelope.op || "—") }),
        metric({ label: "Área", value: safeText(envelope.area_code || envelope.area || "—") }),
        metric({ label: "Limites", value: envelope.limits ? "aplicados" : "padrão" }),
        metric({ label: "Truncado", value: flags.truncated ? "Sim" : "Não" }),
      ),
      renderValue(projected, 0),
    ];
    if (notes.length) parts.push(el("p", { class: "tool-limit" }, "Avisos: " + notes.map(safeText).join(" · ")));
    if (typeof envelope.total === "number") {
      parts.push(el("p", { class: "field-hint" }, "Total informado: " + formatNumber(envelope.total) + (typeof envelope.cap === "number" ? " · teto: " + formatNumber(envelope.cap) : "")));
    }
    parts.push(provenanceFooter());
    host.replaceChildren(...parts);
  }

  function opSelect(options, label) {
    return el(
      "select",
      { class: "input compact-select", "aria-label": label },
      ...options.map((entry) => el("option", { value: entry[0] }, entry[1])),
    );
  }

  function fileField(accept, label) {
    return el("input", { type: "file", class: "input", accept: accept || "", "aria-label": label || "Arquivo exportado" });
  }

  function textField(label, placeholder) {
    return el("textarea", {
      class: "input", rows: "8", spellcheck: "false",
      "aria-label": label, placeholder: placeholder,
    });
  }

  function assertText(value) {
    if (typeof value !== "string" || !value.trim()) throw new Error("Informe o conteúdo ou selecione um arquivo.");
    if (value.length > MAX_TEXT_CHARS) throw new Error("Texto acima de 1 MiB.");
  }

  function asData(value) {
    assertText(value);
    try {
      return JSON.parse(value);
    } catch (error) {
      return value;
    }
  }

  function readBase64(file) {
    if (!file) return Promise.reject(new Error("Selecione um arquivo exportado."));
    if (typeof file.size === "number" && file.size > MAX_FILE_BYTES) {
      return Promise.reject(new Error("Arquivo acima do limite de 6 MiB decodificados."));
    }
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("Não foi possível ler o arquivo selecionado."));
      reader.onload = () => {
        const result = String(reader.result || "");
        const comma = result.indexOf(",");
        resolve(comma >= 0 ? result.slice(comma + 1) : result);
      };
      reader.readAsDataURL(file);
    });
  }

  function limitNote() {
    return el("p", { class: "tool-limit" }, "Texto até 1 MiB; arquivo até 6 MiB decodificados; no máximo 40 linhas por tabela. Nada é lido do disco do servidor: o arquivo vai em base64 e o analisador trabalha sobre cópia temporária.");
  }

  async function post(route, op, args, host) {
    assertOp(route, op);
    host.replaceChildren(loadingBlock("Analisando…"));
    try {
      const envelope = await api(route, {
        method: "POST",
        body: JSON.stringify({ op: op, args: sanitizeArgs(args) }),
      });
      renderEnvelope(host, envelope);
    } catch (error) {
      host.replaceChildren(inlineError(error && error.message ? error.message : "Falha na análise."));
    }
  }

  function artifactsView(root, config) {
    let active = config.tabs[0].key;
    const host = el("div");
    async function draw() {
      host.replaceChildren(loadingBlock("Preparando…"));
      const tab = config.tabs.find((item) => item.key === active) || config.tabs[0];
      try {
        await tab.render(host);
      } catch (error) {
        host.replaceChildren(inlineError(error && error.message ? error.message : "Falha."));
      }
    }
    root.replaceChildren(
      pageHeader({ title: config.title }),
      el("p", { class: "ops-lead" }, config.description),
      tabs({
        items: config.tabs.map((item) => ({ key: item.key, label: item.label })),
        active: active,
        onSelect: (key) => { active = key; draw(); },
      }),
      host,
    );
    return draw();
  }

  function parseTab(route, options, accept) {
    return async function renderParse(host) {
      const select = opSelect(options, "Operação de análise");
      const kind = el(
        "select", { class: "input compact-select", "aria-label": "Formato de entrada" },
        el("option", { value: "text" }, "Texto"),
        el("option", { value: "data" }, "JSON já exportado"),
        el("option", { value: "file" }, "Arquivo copiado"),
      );
      const text = textField("Texto exportado", "Cole aqui o texto exportado");
      const data = textField("JSON exportado", "Cole aqui o JSON exportado");
      const file = fileField(accept);
      const textWrap = el("div", {}, text);
      const dataWrap = el("div", { hidden: true }, data);
      const fileWrap = el("div", { hidden: true }, file);
      function sync() {
        textWrap.hidden = kind.value !== "text";
        dataWrap.hidden = kind.value !== "data";
        fileWrap.hidden = kind.value !== "file";
      }
      kind.addEventListener("change", sync);
      const out = el("div");
      const form = el(
        "form",
        {
          class: "query-panel",
          onSubmit: async (event) => {
            event.preventDefault();
            const args = {};
            try {
              if (kind.value === "data") {
                args.data = asData(data.value);
              } else if (kind.value === "file") {
                args.content_base64 = await readBase64(file.files && file.files[0]);
              } else {
                assertText(text.value);
                args.text = text.value;
              }
            } catch (error) {
              out.replaceChildren(inlineError(error && error.message ? error.message : "Entrada inválida."));
              return;
            }
            await post(route, select.value, args, out);
          },
        },
        select, kind, textWrap, dataWrap, fileWrap,
        el("button", { class: "button button-primary", type: "submit" }, "Analisar"),
      );
      host.replaceChildren(
        panel({ eyebrow: "ENTRADA", title: "Texto, JSON ou arquivo", caption: "Um campo por vez" }, form),
        out,
        limitNote(),
      );
    };
  }

  function compareTab(route, options) {
    return async function renderCompare(host) {
      const select = opSelect(options, "Operação de comparação");
      const before = textField("Estado anterior", "Cole aqui o texto ou JSON anterior");
      const after = textField("Estado posterior", "Cole aqui o texto ou JSON posterior");
      const out = el("div");
      const form = el(
        "form",
        {
          class: "query-panel",
          onSubmit: async (event) => {
            event.preventDefault();
            try {
              await post(route, select.value, { before: asData(before.value), after: asData(after.value) }, out);
            } catch (error) {
              out.replaceChildren(inlineError(error && error.message ? error.message : "Entrada inválida."));
            }
          },
        },
        select, before, after,
        el("button", { class: "button button-primary", type: "submit" }, "Comparar"),
      );
      host.replaceChildren(
        panel({ eyebrow: "COMPARAÇÃO", title: "Dois estados exportados", caption: "Antes e depois" }, form),
        out,
        limitNote(),
      );
    };
  }

  function copyTab(route, options, accept, allowText) {
    return async function renderCopy(host) {
      const select = opSelect(options, "Operação sobre a cópia");
      const file = fileField(accept);
      const text = allowText ? textField("Texto exportado", "Alternativamente, cole aqui o texto exportado") : null;
      const out = el("div");
      const form = el(
        "form",
        {
          class: "query-panel",
          onSubmit: async (event) => {
            event.preventDefault();
            const args = {};
            try {
              if (allowText && text.value.trim()) {
                assertText(text.value);
                args.text = text.value;
              } else {
                args.content_base64 = await readBase64(file.files && file.files[0]);
              }
            } catch (error) {
              out.replaceChildren(inlineError(error && error.message ? error.message : "Entrada inválida."));
              return;
            }
            await post(route, select.value, args, out);
          },
        },
        select, file, text,
        el("button", { class: "button button-primary", type: "submit" }, "Inspecionar"),
      );
      host.replaceChildren(
        panel({ eyebrow: "CÓPIA ÚNICA", title: "Arquivo copiado pelo operador", caption: "Origem: cópia local" }, form),
        out,
        limitNote(),
      );
    };
  }

  function maskTab(route, options) {
    return async function renderMask(host) {
      const select = opSelect(options, "Operação de máscara");
      const report = textField("Relatório", "Cole aqui o relatório a mascarar");
      const out = el("div");
      const form = el(
        "form",
        {
          class: "query-panel",
          onSubmit: async (event) => {
            event.preventDefault();
            try {
              assertText(report.value);
              await post(route, select.value, { report: report.value }, out);
            } catch (error) {
              out.replaceChildren(inlineError(error && error.message ? error.message : "Entrada inválida."));
            }
          },
        },
        select, report,
        el("button", { class: "button button-primary", type: "submit" }, "Mascarar"),
      );
      host.replaceChildren(
        panel({ eyebrow: "PRIVACIDADE", title: "Máscara aplicada no servidor", caption: "mask fixo em true" }, form),
        out,
        limitNote(),
      );
    };
  }

  function bundleTab(route, options) {
    return async function renderBundle(host) {
      const select = opSelect(options, "Operação sobre o perfil exportado");
      const file = fileField(".zip,application/zip");
      const out = el("div");
      const form = el(
        "form",
        {
          class: "query-panel",
          onSubmit: async (event) => {
            event.preventDefault();
            try {
              await post(route, select.value, { bundle: await readBase64(file.files && file.files[0]) }, out);
            } catch (error) {
              out.replaceChildren(inlineError(error && error.message ? error.message : "Entrada inválida."));
            }
          },
        },
        select, file,
        el("button", { class: "button button-primary", type: "submit" }, "Analisar perfil"),
      );
      host.replaceChildren(
        panel({ eyebrow: "PERFIL EXPORTADO", title: "ZIP de uma única cópia", caption: "Sem caminhos do cliente" }, form),
        out,
        el("p", { class: "tool-limit" }, "O arquivo é um ZIP exportado pelo operador. A validação do diretório central, de entradas e de symlinks é feita no servidor; nenhum nome de arquivo do cliente é devolvido."),
        limitNote(),
      );
    };
  }

  function catalogTab(areaCode, sections) {
    return async function renderCatalog(host) {
      const select = el(
        "select", { class: "input compact-select", "aria-label": "Seção do catálogo" },
        ...sections.map((entry) => el("option", { value: entry[0] }, entry[1])),
      );
      const out = el("div");
      async function load() {
        out.replaceChildren(loadingBlock("Carregando o catálogo…"));
        const selected = sections.find((entry) => entry[0] === select.value);
        if (!selected) {
          out.replaceChildren(inlineError("Seção fora da lista fixa."));
          return;
        }
        try {
          const data = await api(selected[2]);
          renderEnvelope(out, {
            area: data && data.area,
            area_code: (data && data.area_code) || areaCode,
            op: areaCode + ":catalog:" + select.value,
            result: data,
            notes: [],
            truncated: false,
          });
        } catch (error) {
          out.replaceChildren(inlineError(error && error.message ? error.message : "Falha ao carregar o catálogo."));
        }
      }
      select.addEventListener("change", load);
      host.replaceChildren(
        panel(
          { eyebrow: "CATÁLOGO", title: "Operações e limites" },
          el("div", { class: "query-panel" }, select,
            el("button", { class: "button button-secondary button-small", type: "button", onClick: load }, "Atualizar")),
        ),
        out,
      );
      await load();
    };
  }

  const DOCUMENT_FORMATS = Object.freeze([
    ["pdf", "PDF", ROUTES.documentsPdf, OPS[ROUTES.documentsPdf]],
    ["ooxml", "OOXML", ROUTES.documentsOoxml, OPS[ROUTES.documentsOoxml]],
    ["odf", "ODF", ROUTES.documentsOdf, OPS[ROUTES.documentsOdf]],
  ]);

  const DECLARED_MIMES = Object.freeze([
    "application/pdf",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
    "application/octet-stream",
  ]);

  async function documentsView(root) {
    const format = el(
      "select", { class: "input compact-select", "aria-label": "Formato do documento" },
      ...DOCUMENT_FORMATS.map((item) => el("option", { value: item[0] }, item[1])),
    );
    const mime = el(
      "select", { class: "input compact-select", "aria-label": "MIME declarado" },
      ...DECLARED_MIMES.map((value) => el("option", { value: value }, value)),
    );
    const operation = opSelect(DOCUMENT_FORMATS[0][3], "Operação sobre o documento");
    const file = fileField(".pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.odt,.ods,.odp");
    const out = el("div");

    function sync() {
      const chosen = DOCUMENT_FORMATS.find((item) => item[0] === format.value) || DOCUMENT_FORMATS[0];
      operation.replaceChildren(...chosen[3].map((entry) => el("option", { value: entry[0] }, entry[1])));
    }
    format.addEventListener("change", sync);

    async function run() {
      const chosen = DOCUMENT_FORMATS.find((item) => item[0] === format.value) || DOCUMENT_FORMATS[0];
      try {
        const content_base64 = await readBase64(file.files && file.files[0]);
        await post(chosen[2], operation.value, { content_base64: content_base64, declared_mime: mime.value }, out);
      } catch (error) {
        out.replaceChildren(inlineError(error && error.message ? error.message : "Entrada inválida."));
      }
    }

    async function classify() {
      try {
        const content_base64 = await readBase64(file.files && file.files[0]);
        await post(ROUTES.documentsClassify, OPS[ROUTES.documentsClassify][0][0], {
          content_base64: content_base64, declared_mime: mime.value,
        }, out);
      } catch (error) {
        out.replaceChildren(inlineError(error && error.message ? error.message : "Entrada inválida."));
      }
    }

    root.replaceChildren(
      pageHeader({ title: "Documentos — recipientes de arquivos (W3-08)" }),
      el("p", { class: "ops-lead" }, "Inspeção offline de PDF, OOXML e ODF sobre uma cópia enviada em base64. O tipo declarado é escolhido pelo operador; nenhum nome de arquivo do cliente é transmitido."),
      panel(
        { eyebrow: "DOCUMENTO", title: "Formato e operação", caption: "Cópia local" },
        el("div", { class: "query-panel" }, format, operation, mime, file,
          el("button", { class: "button button-primary", type: "button", onClick: run }, "Analisar"),
          el("button", { class: "button button-secondary", type: "button", onClick: classify }, "Classificar")),
      ),
      out,
      el("p", { class: "tool-limit" }, "Sem verificação criptográfica e sem abertura de anexos, JavaScript ou OLE em disco. Resultados são indícios sobre bytes enviados; a validação de entidades XML é responsabilidade do analisador no servidor."),
      provenanceFooter(),
      limitNote(),
    );
  }

  /* Superfície de teste estável; não registra view nova nem muda a navegação. */
  G.w3Artifacts = Object.freeze({
    routes: ROUTES,
    ops: OPS,
    sections: SECTIONS,
    allowedArgs: ALLOWED_ARGS,
    maxFileBytes: MAX_FILE_BYTES,
    maxTextChars: MAX_TEXT_CHARS,
    isAllowedOp: isAllowedOp,
    sanitizeArgs: sanitizeArgs,
    project: project,
    renderEnvelope: renderEnvelope,
  });

  G.views.w3Macos = function w3Macos(root) {
    return artifactsView(root, {
      title: "Artefatos macOS (W3-05)",
      description: "Análise offline de texto, plist e cópias exportadas de macOS. Tudo vem do que o operador cola ou copia; nenhum caminho do sistema é consultado.",
      tabs: [
        { key: "parse", label: "Texto/Plist", render: parseTab(ROUTES.macosParse, OPS[ROUTES.macosParse], ".plist,.json,.log,.txt,.xml") },
        { key: "compare", label: "Comparar", render: compareTab(ROUTES.macosCompare, OPS[ROUTES.macosCompare]) },
        { key: "copy", label: "Cópia", render: copyTab(ROUTES.macosCopy, OPS[ROUTES.macosCopy], ".db,.sqlite,.plist", false) },
        { key: "catalog", label: "Catálogo", render: catalogTab(AREA_CODE.macos, SECTIONS[ROUTES.macosCatalog]) },
      ],
    });
  };

  G.views.w3Browser = function w3Browser(root) {
    return artifactsView(root, {
      title: "Artefatos de navegadores (W3-06)",
      description: "Relatórios, arquivos únicos e perfis exportados de navegadores locais. Adaptadores e limites são estáticos; não há execução de aplicativos nem leitura de diretórios do operador.",
      tabs: [
        { key: "parse", label: "Relatórios", render: parseTab(ROUTES.browserParse, OPS[ROUTES.browserParse], ".json,.log,.txt") },
        { key: "compare", label: "Comparar", render: compareTab(ROUTES.browserCompare, OPS[ROUTES.browserCompare]) },
        { key: "copy", label: "Arquivo único", render: copyTab(ROUTES.browserCopy, OPS[ROUTES.browserCopy], ".db,.sqlite,.json,.log,.txt", true) },
        { key: "bundle", label: "Perfil exportado", render: bundleTab(ROUTES.browserBundle, OPS[ROUTES.browserBundle]) },
        { key: "catalog", label: "Catálogo", render: catalogTab(AREA_CODE.browser, SECTIONS[ROUTES.browserCatalog]) },
      ],
    });
  };

  G.views.w3Mobile = function w3Mobile(root) {
    return artifactsView(root, {
      title: "Artefatos móveis (W3-07)",
      description: "Relatórios Android e iOS, backups de arquivo único e máscara de identificadores. Nenhuma raiz de diretório, nenhuma leitura de backup local e nenhuma verificação criptográfica.",
      tabs: [
        { key: "parse", label: "Relatórios", render: parseTab(ROUTES.mobileParse, OPS[ROUTES.mobileParse], ".json,.log,.txt,.xml") },
        { key: "compare", label: "Comparar", render: compareTab(ROUTES.mobileCompare, OPS[ROUTES.mobileCompare]) },
        { key: "copy", label: "Arquivo", render: copyTab(ROUTES.mobileCopy, OPS[ROUTES.mobileCopy], ".ab,.tar,.zip,.db,.xml", false) },
        { key: "mask", label: "Máscara", render: maskTab(ROUTES.mobileMask, OPS[ROUTES.mobileMask]) },
        { key: "catalog", label: "Catálogo", render: catalogTab(AREA_CODE.mobile, SECTIONS[ROUTES.mobileCatalog]) },
      ],
    });
  };

  G.views.w3Documents = function w3Documents(root) {
    return documentsView(root);
  };
})();
