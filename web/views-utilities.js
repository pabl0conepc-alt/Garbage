"use strict";

/* Screens for three local utilities that already live in the backend:
 * schema audit, deletion verification and the parser cache.
 *
 * The HTTP contract is documented in docs/UI_UTILITIES_VIEWS.md. Paths can be
 * overridden with window.GARBAGE_UTILITY_ENDPOINTS without editing this file.
 * Only hashes, counters and timestamps are rendered: no parser payloads,
 * cache keys with query values, actor names or other personal data. */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const {
    el, api, toast, pageHeader, panel, badge, table, metric, kvList,
    loadingBlock, inlineError, formatDate, formatBytes, formatNumber,
  } = G;

  const ENDPOINTS = Object.assign(
    {
      schema: "/api/utilities/schema-audit",
      migrations: "/api/utilities/schema-audit/migrations",
      wal: "/api/utilities/schema-audit/wal",
      deletionVerify: "/api/utilities/deletion-audit/verify",
      deletionReport: "/api/utilities/deletion-audit",
      parserCache: "/api/utilities/parser-cache",
    },
    window.GARBAGE_UTILITY_ENDPOINTS || {},
  );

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

  function asList(value) {
    return Array.isArray(value) ? value : [];
  }

  function digest(value, length = 12) {
    if (!value || typeof value !== "string") return el("span", { class: "muted" }, "—");
    return el("code", { title: value }, `${value.slice(0, length)}…`);
  }

  function joined(value) {
    const items = asList(value);
    return items.length ? items.join(", ") : null;
  }

  function count(value) {
    return asList(value).length;
  }

  /* The backend returns a { table: [columns] } map; tolerate a flat list too. */
  function missingColumns(value) {
    if (Array.isArray(value)) {
      return value.map((item) => (typeof item === "string" ? item : `${item.table || "?"}: ${joined(item.columns) || "—"}`)).join(" · ") || null;
    }
    if (value && typeof value === "object") {
      return Object.entries(value).map(([table, columns]) => `${table}: ${joined(columns) || "—"}`).join(" · ") || null;
    }
    return null;
  }

  async function run(host, message, path, options, draw) {
    host.replaceChildren(loadingBlock(message));
    try {
      draw(host, await api(path, options));
    } catch (error) {
      host.replaceChildren(inlineError(error.message));
    }
  }

  /* --- Schema audit -------------------------------------------------- */

  function drawSchema(host, data) {
    data = data || {};
    const consistent = data && data.consistent === true;
    host.replaceChildren(
      el(
        "div",
        { class: "metric-grid" },
        metric({
          label: "Consistência",
          value: consistent ? "Consistente" : "Divergências",
        }),
        metric({
          label: "Tabelas (reais / esperadas)",
          value: `${count(data.actual_tables)} / ${count(data.expected_tables)}`,
        }),
        metric({
          label: "Índices (reais / esperados)",
          value: `${count(data.actual_indexes)} / ${count(data.expected_indexes)}`,
        }),
      ),
      el("p", {}, badge(consistent ? "Nenhuma estrutura ausente" : "Estrutura ausente", consistent ? "success" : "warning")),
      kvList([
        ["Tabelas ausentes", joined(data.missing_tables)],
        ["Índices ausentes", joined(data.missing_indexes)],
        ["Colunas ausentes", missingColumns(data.missing_columns)],
        ["Tabelas que o SQL atual não cria mais", joined(data.reference_missing_tables)],
        ["Tabelas extras", joined(data.unexpected_tables)],
        ["Índices extras", joined(data.unexpected_indexes)],
      ]),
      table({
        columns: [
          { label: "MODELO DA API", render: (row) => el("code", {}, row.model || row.name || "—") },
          { label: "TABELA", render: (row) => el("code", {}, row.table || "—") },
          { label: "CAMPOS AUSENTES", render: (row) => joined(row.missing_fields) || "—" },
        ],
        rows: Object.entries(data.api_model_issues || {}).map(([name, issue]) =>
          Object.assign({ model: name }, issue && typeof issue === "object" ? issue : {}),
        ),
        emptyMessage: "Nenhum campo de modelo ausente.",
      }),
      el("p", { class: "tool-limit" }, "Auditoria somente leitura, feita sobre cópias temporárias. Tabelas e índices extras não tornam o schema inconsistente: o schema é aditivo por projeto."),
    );
  }

  function drawMigrations(host, data) {
    data = data || {};
    const consistent = data && data.consistent === true;
    host.replaceChildren(
      el(
        "div",
        { class: "metric-grid" },
        metric({ label: "Idempotência", value: consistent ? "Estável" : "Mudanças" }),
        metric({ label: "Migrações registradas", value: formatNumber(data.migration_count || 0) }),
        metric({ label: "Descrições duplicadas", value: formatNumber(data.duplicate_migration_descriptions || 0) }),
      ),
      el("p", {}, badge(consistent ? "Segunda execução sem alterações" : "Segunda execução alterou a estrutura", consistent ? "success" : "warning")),
      kvList([
        ["Mudanças na primeira execução", String(count(data.first_run_differences))],
        ["Tabelas no snapshot final", String(count(data.tables))],
        ["Índices no snapshot final", String(count(data.indexes))],
      ]),
      asList(data.second_run_differences).length
        ? el(
            "div",
            {},
            el("h3", {}, "Mudanças na segunda execução"),
            el("ul", {}, ...asList(data.second_run_differences).map((item) => el("li", {}, String(item)))),
          )
        : el("p", { class: "panel-empty" }, "A segunda execução das migrações não mudou a estrutura."),
      el("p", { class: "tool-limit" }, "O teste usa uma cópia do banco, incluindo o WAL. O banco real nunca é alterado."),
    );
  }

  function drawWal(host, data) {
    data = data || {};
    const checkpoint = data.checkpoint && typeof data.checkpoint === "object" ? data.checkpoint : {};
    host.replaceChildren(
      el(
        "div",
        { class: "metric-grid" },
        metric({ label: "Modo do diário", value: String(data.journal_mode || "—") }),
        metric({ label: "Páginas", value: formatNumber(data.page_count || 0) }),
        metric({ label: "Tamanho do banco", value: formatBytes(data.database_size_bytes) }),
      ),
      kvList([
        ["Tamanho da página", formatBytes(data.page_size)],
        ["Páginas livres (freelist)", formatNumber(data.freelist_count || 0)],
        ["WAL antes do checkpoint", formatBytes(data.wal_size_before_bytes)],
        ["WAL depois do checkpoint", formatBytes(data.wal_size_after_bytes)],
        ["Arquivo -shm", formatBytes(data.shm_size_bytes)],
        ["Modo do checkpoint", checkpoint.mode || "—"],
        ["Checkpoint executado", checkpoint.performed === true ? "Sim" : "Não"],
        ["Páginas no log / pageadas", checkpoint.log_pages != null ? `${formatNumber(checkpoint.log_pages)} / ${formatNumber(checkpoint.checkpointed_pages || 0)}` : null],
        ["Ocupado", checkpoint.busy === true ? "Sim" : "Não"],
      ]),
      el("p", { class: "tool-limit" }, "O relatório pede no máximo um checkpoint PASSIVE: ele não bloqueia leitores e pode não encurtar o arquivo WAL, que é reaproveitado. O sinal útil em sessões longas é pages logadas versus pageadas, com page_count e tamanho do arquivo limitados."),
    );
  }

  async function renderSchemaAudit(root) {
    const schemaHost = el("div");
    const migrationsHost = el("div");
    const walHost = el("div");

    async function refresh() {
      await Promise.all([
        run(schemaHost, "Auditando o schema…", ENDPOINTS.schema, undefined, drawSchema),
        run(migrationsHost, "Testando as migrações…", ENDPOINTS.migrations, undefined, drawMigrations),
        run(walHost, "Lendo o WAL…", ENDPOINTS.wal, undefined, drawWal),
      ]);
    }

    root.replaceChildren(
      pageHeader({
        title: "Auditoria de schema",
        actions: [button("Executar auditorias", refresh, { variant: "button-primary" })],
      }),
      el("p", { class: "ops-lead" }, "Três diagnósticos do banco local: schema esperado versus real, migrações repetidas sem duplicar estruturas e estado do WAL após sessões longas. Nenhum deles modifica o banco da aplicação."),
      panel({ eyebrow: "ESTRUTURA", title: "Schema esperado versus real", caption: "Tabelas, índices, colunas e campos da API" }, schemaHost),
      panel({ eyebrow: "MIGRAÇÕES", title: "Idempotência das migrações", caption: "Duas execuções sobre uma cópia" }, migrationsHost),
      panel({ eyebrow: "DESEMPENHO", title: "WAL e tamanho do arquivo", caption: "Checkpoint passivo" }, walHost),
    );
    await refresh();
  }

  /* --- Deletion verification ----------------------------------------- */

  function drawVerification(host, report, result) {
    const valid = result && (result.valid === true || result.ok === true);
    const summary = (report && report.summary) || {};
    const preserved = (report && report.evidence_preserved) || {};
    const artifacts = asList(report && report.artifacts);

    host.replaceChildren(
      el("p", {}, badge(valid ? "Relatório íntegro" : "Verificação falhou", valid ? "success" : "danger")),
      asList(result && result.reasons).length
        ? el("ul", {}, ...asList(result.reasons).map((reason) => el("li", {}, String(reason))))
        : null,
      el(
        "div",
        { class: "metric-grid" },
        metric({ label: "Linhas removidas", value: formatNumber(summary.total || 0) }),
        metric({ label: "Cache / derivados / resultados", value: `${formatNumber(summary.cache || 0)} / ${formatNumber(summary.derived || 0)} / ${formatNumber(summary.result || 0)}` }),
        metric({ label: "Evidências preservadas", value: formatNumber(preserved.count || 0) }),
      ),
      kvList([
        ["Gerado em", formatDate(report && report.generated_at, { time: true })],
        ["Investigação", report && report.investigation_id ? el("code", {}, String(report.investigation_id)) : null],
        ["Resumo de evidências", preserved.sha256 ? digest(String(preserved.sha256)) : null],
        ["Digest do relatório", report && report.digest ? digest(String(report.digest), 16) : null],
      ]),
      table({
        columns: [
          { label: "ALVO", render: (row) => el("code", {}, row.target || "—") },
          { label: "TIPO", render: (row) => String(row.type || "—") },
          { label: "QUANTIDADE", className: "numeric-col", cellClass: "numeric-col", render: (row) => formatNumber(row.quantity || 0) },
          { label: "CONTEÚDO", render: (row) => digest(row.content_sha256) },
          { label: "PROVA", render: (row) => digest(row.proof_hash) },
        ],
        rows: artifacts,
        emptyMessage: "O relatório não registra artefatos removidos.",
      }),
      el("p", { class: "tool-limit" }, "A verificação prova apenas a consistência interna da cadeia de provas e do digest, além da ausência das linhas no banco quando a API também consulta o workspace. Não é assinatura digital nem prova sobre dados fora das tabelas listadas. Chaves de consulta e o nome de quem emitiu o relatório não são exibidos nesta tela."),
    );
  }

  async function renderDeletionAudit(root) {
    const reportArea = el("textarea", {
      class: "input",
      rows: "8",
      spellcheck: "false",
      "aria-label": "Relatório de exclusão em JSON",
      placeholder: "Cole aqui o JSON do relatório de exclusão",
    });
    const verifyHost = el("div", {}, el("p", { class: "panel-empty" }, "Cole um relatório e selecione “Verificar”."));
    const caseSelect = el("select", { class: "input compact-select", "aria-label": "Investigação" });
    const issueHost = el("div", {}, el("p", { class: "panel-empty" }, "Escolha uma investigação para emitir um relatório."));

    async function verify(report) {
      verifyHost.replaceChildren(loadingBlock("Verificando o relatório…"));
      try {
        const result = await api(ENDPOINTS.deletionVerify, {
          method: "POST",
          body: JSON.stringify({ report }),
        });
        drawVerification(verifyHost, report, result);
      } catch (error) {
        verifyHost.replaceChildren(inlineError(error.message));
      }
    }

    async function verifyPasted() {
      let report;
      try {
        report = JSON.parse(reportArea.value);
      } catch (error) {
        verifyHost.replaceChildren(inlineError("O texto não é um JSON válido."));
        return;
      }
      await verify(report);
    }

    async function issueReport() {
      const investigationId = caseSelect.value;
      if (!investigationId) {
        issueHost.replaceChildren(inlineError("Escolha uma investigação."));
        return;
      }
      const accepted = await G.confirm({
        title: "Emitir relatório de exclusão?",
        message: "Os caches ligados a esta investigação, as análises derivadas e os resultados das consultas serão removidos em definitivo. Evidências, notas e registros do caso permanecem. O relatório com os hashes será exibido para verificação.",
        confirmLabel: "Remover e emitir relatório",
        danger: true,
      });
      if (!accepted) return;
      issueHost.replaceChildren(loadingBlock("Emitindo o relatório…"));
      try {
        const report = await api(ENDPOINTS.deletionReport, {
          method: "POST",
          body: JSON.stringify({ investigation_id: investigationId, actor: "interface" }),
        });
        reportArea.value = JSON.stringify(report, null, 2);
        toast("Relatório emitido.");
        await verify(report);
      } catch (error) {
        issueHost.replaceChildren(inlineError(error.message));
        return;
      }
      issueHost.replaceChildren(
        el("p", { class: "panel-empty" }, `Relatório emitido para a investigação ${investigationId}.`),
      );
    }

    root.replaceChildren(
      pageHeader({ title: "Auditoria de exclusão" }),
      el("p", { class: "ops-lead" }, "Verificação de relatórios de exclusão local: cadeia de provas, digest e contagens por tipo de artefato. A emissão de um relatório remove somente caches, análises derivadas e resultados; as evidências são preservadas."),
      panel(
        { eyebrow: "VERIFICAÇÃO", title: "Verificar um relatório", caption: "JSON colado ou recém-emitido" },
        el("div", { class: "query-panel" }, reportArea, el("div", { class: "inline-actions" }, button("Verificar", verifyPasted, { variant: "button-primary" }))),
        verifyHost,
      ),
      panel(
        { eyebrow: "EMISSÃO", title: "Emitir relatório de exclusão", caption: "Ação permanente" },
        caseSelect,
        el("p", { class: "field-hint" }, "Identificadores de investigação são exibidos em vez de nomes. O ator registrado é genérico (“interface”), sem dados pessoais."),
        el("div", { class: "inline-actions" }, button("Emitir e verificar", issueReport)),
        issueHost,
      ),
    );

    try {
      const investigations = await G.loadInvestigations();
      caseSelect.replaceChildren(
        el("option", { value: "" }, "Selecione uma investigação"),
        ...investigations
          .filter((item) => !item.archived_at)
          .map((item) => el("option", { value: item.id }, item.id)),
      );
    } catch (error) {
      issueHost.replaceChildren(inlineError(error.message));
    }
  }

  /* --- Parser cache -------------------------------------------------- */

  function drawCacheStats(host, data) {
    data = data || {};
    host.replaceChildren(
      el(
        "div",
        { class: "metric-grid" },
        metric({ label: "Entradas", value: formatNumber(data.entries || 0) }),
        metric({ label: "Bytes serializados", value: formatBytes(data.total_bytes) }),
        metric({ label: "Limite de entradas", value: formatNumber(data.max_entries || 0) }),
        metric({ label: "Limite de bytes", value: formatBytes(data.max_size_bytes) }),
      ),
      kvList([["Diretório", data.directory ? el("code", {}, String(data.directory)) : null]]),
    );
  }

  function drawCacheKeys(host, keys, onInvalidate) {
    host.replaceChildren(
      table({
        columns: [
          { label: "IDENTIFICADOR", render: (row) => digest(row.identifier, 16) },
          { label: "VERSÃO DO PARSER", render: (row) => el("code", {}, String(row.parser_version || "—")) },
          { label: "ENTRADA", render: (row) => digest(row.input_sha256) },
          { label: "OPÇÕES", render: (row) => digest(row.options_sha256) },
          { label: "CRIADO", render: (row) => formatDate(row.created_at, { time: true }) },
          { label: "ÚLTIMO ACESSO", render: (row) => formatDate(row.last_access, { time: true }) },
          { label: "TAMANHO", className: "numeric-col", cellClass: "numeric-col", render: (row) => formatBytes(row.size_bytes) },
          {
            label: "AÇÃO",
            render: (row) => button("Invalidar", () => onInvalidate(row), {
              ariaLabel: `Invalidar entrada ${String(row.identifier || "").slice(0, 12)}`,
            }),
          },
        ],
        rows: keys,
        emptyMessage: "Nenhuma entrada em cache.",
      }),
      el("p", { class: "tool-limit" }, "A tela mostra apenas hashes, versões, datas e tamanhos. O resultado cacheado nunca é lido ou exibido; a chave muda quando os bytes de entrada, as opções ou a versão do parser mudam."),
    );
  }

  async function renderParserCache(root) {
    const host = el("div");

    async function load() {
      const statsHost = el("div", {}, loadingBlock("Lendo o cache…"));
      const keysHost = el("div", {}, loadingBlock("Lendo o cache…"));
      host.replaceChildren(
        panel({ eyebrow: "CACHE", title: "Uso e limites" }, statsHost),
        panel({ eyebrow: "ENTRADAS", title: "Ordem de menor para maior uso recente" }, keysHost),
      );
      async function invalidate(key) {
        const accepted = await G.confirm({
          title: "Invalidar esta entrada?",
          message: "O resultado em cache deste identificador será removido. O parser não é alterado e a próxima execução recalcula o resultado.",
          confirmLabel: "Invalidar",
          danger: true,
        });
        if (!accepted) return;
        try {
          await api(`${ENDPOINTS.parserCache}?identifier=${encodeURIComponent(key.identifier)}`, { method: "DELETE" });
          toast("Entrada invalidada.");
          await load();
        } catch (error) {
          toast(error.message, "error");
        }
      }
      try {
        const data = await api(ENDPOINTS.parserCache);
        drawCacheStats(statsHost, data);
        drawCacheKeys(keysHost, asList(data.keys), invalidate);
      } catch (error) {
        statsHost.replaceChildren(inlineError(error.message));
        keysHost.replaceChildren(inlineError("Não foi possível carregar as entradas."));
      }
    }

    async function clearAll() {
      const accepted = await G.confirm({
        title: "Limpar todo o cache de parser?",
        message: "Todas as entradas serão removidas. Os arquivos de entrada e os parsers não são alterados; os resultados serão recalculados na próxima execução.",
        confirmLabel: "Limpar cache",
        danger: true,
      });
      if (!accepted) return;
      try {
        const result = await api(ENDPOINTS.parserCache, { method: "DELETE" });
        toast(`${formatNumber(result.removed || 0)} entrada(s) removida(s).`);
        await load();
      } catch (error) {
        toast(error.message, "error");
      }
    }

    root.replaceChildren(
      pageHeader({
        title: "Cache de parser",
        actions: [
          button("Limpar tudo", clearAll),
          button("Atualizar", load, { variant: "button-primary" }),
        ],
      }),
      el("p", { class: "ops-lead" }, "Diagnóstico do cache local de resultados de parser: contadores, limites, ordem de uso e invalidação de entradas específicas. Nada aqui executa um parser sobre dados de investigação."),
      host,
    );
    await load();
  }

  G.views.schemaAudit = renderSchemaAudit;
  G.views.deletionAudit = renderDeletionAudit;
  G.views.parserCache = renderParserCache;
})();
