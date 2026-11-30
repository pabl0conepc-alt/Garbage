"use strict";

/* W3 attack surface (areas 13–16): vulnerability context and lifecycle,
 * SBOM/supply chain, code and IaC audit, static reverse engineering.
 *
 * Contract: docs/W4_WIRE_04.md (literal local routes) and the single envelope
 * of docs/W5_VERIFY_12.md (POST {"op","args"}, response with result/notes/
 * truncated/limits, error {"error","code"}). The third segment of an op id is
 * a closed mode enum drawn from the frozen table below: the interface never
 * invents an operation, never dispatches by a caller-supplied name and never
 * sends paths, executable content, fixtures or raw sample bytes.
 */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  const { el, api, toast, pageHeader, panel, badge, loadingBlock, inlineError } = G;

  /* Literal loopback routes. No concatenation and no dynamic prefix. */
  const ROUTES = Object.freeze({
    vulnStatus: "/api/w3/vuln-context/status",
    vulnIdentifiers: "/api/w3/vuln-context/identifiers",
    vulnScoring: "/api/w3/vuln-context/scoring",
    vulnDecisions: "/api/w3/vuln-context/decisions",
    lifecycleStatus: "/api/w3/vuln-lifecycle/status",
    lifecycleImports: "/api/w3/vuln-lifecycle/imports",
    lifecycleMatching: "/api/w3/vuln-lifecycle/matching",
    lifecycleRemediation: "/api/w3/vuln-lifecycle/remediation",
    lifecycleReview: "/api/w3/vuln-lifecycle/review",
    sbomStatus: "/api/w3/sbom/status",
    sbomInventory: "/api/w3/sbom/inventory",
    sbomLicenses: "/api/w3/sbom/licenses",
    sbomTrust: "/api/w3/sbom/trust",
    supplyStatus: "/api/w3/supply-chain/status",
    supplyWorkflows: "/api/w3/supply-chain/workflows",
    supplyManifests: "/api/w3/supply-chain/manifests",
    supplyDependencies: "/api/w3/supply-chain/dependencies",
    supplyNotices: "/api/w3/supply-chain/notices",
    supplyOrigins: "/api/w3/supply-chain/origins",
    supplyInventories: "/api/w3/supply-chain/inventories",
    codeStatus: "/api/w3/code-audit/status",
    codeImport: "/api/w3/code-audit/import",
    codeBaseline: "/api/w3/code-audit/baseline",
    codeTerraform: "/api/w3/code-audit/terraform",
    codeCloud: "/api/w3/code-audit/cloud",
    iacStatus: "/api/w3/iac-audit/status",
    iacManifests: "/api/w3/iac-audit/manifests",
    iacDependencies: "/api/w3/iac-audit/dependencies",
    iacSecrets: "/api/w3/iac-audit/secrets",
    iacReview: "/api/w3/iac-audit/review",
    reverseStatus: "/api/w3/reverse-static/status",
    reverseAnnotations: "/api/w3/reverse-static/annotations",
    reverseFunctions: "/api/w3/reverse-static/functions",
    reverseBinaries: "/api/w3/reverse-static/binaries",
  });

  const VIEWS = Object.freeze({
    w3VulnContext: Object.freeze({
      area: "13", title: "Contexto de vulnerabilidades", status: ROUTES.vulnStatus,
      summary: "CPE, PURL, CVSS, EPSS, VEX, intervalos de versão e advisories.",
    }),
    w3VulnLifecycle: Object.freeze({
      area: "13", title: "Ciclo de vida de vulnerabilidades", status: ROUTES.lifecycleStatus,
      summary: "Importação, correspondência, remediação e revisão de achados.",
    }),
    w3Sbom: Object.freeze({
      area: "14", title: "Análise de SBOM", status: ROUTES.sbomStatus,
      summary: "Inventário, licenças e confiança a partir de documentos enviados.",
    }),
    w3SupplyChain: Object.freeze({
      area: "14", title: "Cadeia de suprimentos", status: ROUTES.supplyStatus,
      summary: "Workflows, manifestos, dependências, origens e inventários.",
    }),
    w3CodeAudit: Object.freeze({
      area: "15", title: "Auditoria de código", status: ROUTES.codeStatus,
      summary: "Importadores de relatórios locais, baseline e infraestrutura como código.",
    }),
    w3IacAudit: Object.freeze({
      area: "15", title: "Auditoria de IaC", status: ROUTES.iacStatus,
      summary: "Manifestos, dependências, segredos e revisão segura de mudanças.",
    }),
    w3ReverseStatic: Object.freeze({
      area: "16", title: "Engenharia reversa estática", status: ROUTES.reverseStatus,
      summary: "Anotações, funções e metadados de binários — somente dados estruturados.",
    }),
  });

  /* Whitelist: [area, family, view, route key, mode, input, label].
     A row is the only way an operation reaches the wire. */
  const TABLE = Object.freeze([
    /* 13 · contexto */
    ["13", "identifiers", "w3VulnContext", "vulnIdentifiers", "cpe", "text", "CPE: interpretar e validar"],
    ["13", "identifiers", "w3VulnContext", "vulnIdentifiers", "purl", "text", "PURL: interpretar e mapear"],
    ["13", "scoring", "w3VulnContext", "vulnScoring", "cvss", "text", "CVSS: vetor e severidade"],
    ["13", "scoring", "w3VulnContext", "vulnScoring", "compare", "json", "Comparar pontuações CVSS"],
    ["13", "scoring", "w3VulnContext", "vulnScoring", "review", "json", "Revisar interpretação"],
    ["13", "scoring", "w3VulnContext", "vulnScoring", "epss", "json", "EPSS: contexto e ranking"],
    ["13", "decisions", "w3VulnContext", "vulnDecisions", "vex", "json", "VEX: analisar declarações"],
    ["13", "decisions", "w3VulnContext", "vulnDecisions", "versions", "text", "Intervalos de versão afetada"],
    ["13", "decisions", "w3VulnContext", "vulnDecisions", "advisories", "json", "Advisories e status de correção"],
    ["13", "decisions", "w3VulnContext", "vulnDecisions", "eol", "json", "Fim de vida e inventário"],

    /* 13 · ciclo de vida */
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "osv", "json", "Importar OSV"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "ghsa", "text", "Interpretar GHSA"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "npm", "json", "Importar dependências npm"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "pypi", "json", "Importar dependências PyPI"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "maven", "json", "Importar dependências Maven"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "go", "json", "Importar dependências Go"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "cargo", "json", "Importar dependências Cargo"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "gem", "json", "Importar dependências Gem"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "nuget", "json", "Importar dependências NuGet"],
    ["13", "imports", "w3VulnLifecycle", "lifecycleImports", "auto", "json", "Detectar ecossistema"],
    ["13", "matching", "w3VulnLifecycle", "lifecycleMatching", "versions", "json", "Comparar versões"],
    ["13", "matching", "w3VulnLifecycle", "lifecycleMatching", "matches", "json", "Classificar correspondências"],
    ["13", "matching", "w3VulnLifecycle", "lifecycleMatching", "filters", "json", "Aplicar filtros"],
    ["13", "remediation", "w3VulnLifecycle", "lifecycleRemediation", "fix", "json", "Classificar correção"],
    ["13", "remediation", "w3VulnLifecycle", "lifecycleRemediation", "backports", "json", "Detectar backports"],
    ["13", "remediation", "w3VulnLifecycle", "lifecycleRemediation", "patches", "json", "Status de patches"],
    ["13", "remediation", "w3VulnLifecycle", "lifecycleRemediation", "risk", "json", "Risco de mudança incompatível"],
    ["13", "remediation", "w3VulnLifecycle", "lifecycleRemediation", "plan", "json", "Plano de remediação"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "reachability", "json", "Alcançabilidade"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "scope", "json", "Escopo"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "coverage", "json", "Cobertura e lacunas"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "triage", "json", "Agrupar achados"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "exceptions", "json", "Reavaliar exceções"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "timeline", "json", "Linha do tempo e recorrência"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "scans", "json", "Comparar scans"],
    ["13", "review", "w3VulnLifecycle", "lifecycleReview", "export", "json", "Exportar VEX/VDR"],

    /* 14 · SBOM */
    ["14", "inventory", "w3Sbom", "sbomInventory", "compare", "json", "Comparar SBOMs"],
    ["14", "inventory", "w3Sbom", "sbomInventory", "graph", "json", "Grafo de dependências"],
    ["14", "inventory", "w3Sbom", "sbomInventory", "completeness", "json", "Completude e metadados"],
    ["14", "inventory", "w3Sbom", "sbomInventory", "identifiers", "json", "Normalizar identificadores"],
    ["14", "inventory", "w3Sbom", "sbomInventory", "hashes", "json", "Verificar digests declarados"],
    ["14", "licenses", "w3Sbom", "sbomLicenses", "expression", "text", "Expressão de licença"],
    ["14", "licenses", "w3Sbom", "sbomLicenses", "policy", "json", "Política de licenças"],
    ["14", "licenses", "w3Sbom", "sbomLicenses", "unknown", "json", "Licenças desconhecidas"],
    ["14", "licenses", "w3Sbom", "sbomLicenses", "obligations", "json", "Obrigações"],
    ["14", "trust", "w3Sbom", "sbomTrust", "vex", "json", "Importar VEX"],
    ["14", "trust", "w3Sbom", "sbomTrust", "vdr", "json", "Importar VDR"],
    ["14", "trust", "w3Sbom", "sbomTrust", "attestations", "json", "Atestações"],
    ["14", "trust", "w3Sbom", "sbomTrust", "provenance", "json", "Proveniência"],
    ["14", "trust", "w3Sbom", "sbomTrust", "signature", "json", "Verificar assinatura"],
    ["14", "trust", "w3Sbom", "sbomTrust", "materials", "json", "Comparar materiais"],
    ["14", "trust", "w3Sbom", "sbomTrust", "steps", "json", "Etapas sem evidência"],

    /* 14 · cadeia de suprimentos */
    ["14", "workflows", "w3SupplyChain", "supplyWorkflows", "refs", "json", "Referências de actions"],
    ["14", "workflows", "w3SupplyChain", "supplyWorkflows", "mutable", "json", "Referências mutáveis"],
    ["14", "workflows", "w3SupplyChain", "supplyWorkflows", "permissions", "json", "Permissões de workflow"],
    ["14", "workflows", "w3SupplyChain", "supplyWorkflows", "sha", "json", "Fixação por SHA"],
    ["14", "workflows", "w3SupplyChain", "supplyWorkflows", "catalog", "text", "Catalogar workflows (texto)"],
    ["14", "manifests", "w3SupplyChain", "supplyManifests", "import", "files", "Importar manifestos inline"],
    ["14", "manifests", "w3SupplyChain", "supplyManifests", "lockfile-diff", "json", "Comparar lockfiles"],
    ["14", "dependencies", "w3SupplyChain", "supplyDependencies", "git-refs", "json", "Dependências sem ref imutável"],
    ["14", "dependencies", "w3SupplyChain", "supplyDependencies", "registries", "json", "Inventário de registros"],
    ["14", "dependencies", "w3SupplyChain", "supplyDependencies", "private-registries", "json", "Registros privados"],
    ["14", "dependencies", "w3SupplyChain", "supplyDependencies", "metadata", "json", "Comparar metadados"],
    ["14", "notices", "w3SupplyChain", "supplyNotices", "notices", "text", "Reconhecer avisos (texto)"],
    ["14", "origins", "w3SupplyChain", "supplyOrigins", "origin", "json", "Origem do componente"],
    ["14", "origins", "w3SupplyChain", "supplyOrigins", "annotate", "json", "Anotar origens"],
    ["14", "origins", "w3SupplyChain", "supplyOrigins", "unverifiable", "json", "Origem não verificável"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "hardware", "json", "Hardware BOM"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "service", "json", "Service BOM"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "crypto", "json", "Crypto BOM"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "ml", "json", "ML BOM"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "compare", "json", "Comparar BOMs"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "signature-policy", "json", "Política de assinatura"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "transparency", "json", "Transparência de proveniência"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "scope", "json", "Filtrar por escopo"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "index", "json", "Índice de componentes"],
    ["14", "inventories", "w3SupplyChain", "supplyInventories", "diff-text", "json", "Diff textual de SBOM"],

    /* 15 · auditoria de código */
    ["15", "import", "w3CodeAudit", "codeImport", "semgrep", "json", "Importar Semgrep"],
    ["15", "import", "w3CodeAudit", "codeImport", "codeql", "json", "Importar CodeQL SARIF"],
    ["15", "import", "w3CodeAudit", "codeImport", "cpp-sarif", "json", "Importar SARIF C/C++"],
    ["15", "import", "w3CodeAudit", "codeImport", "bandit", "json", "Importar Bandit"],
    ["15", "import", "w3CodeAudit", "codeImport", "gosec", "json", "Importar gosec"],
    ["15", "import", "w3CodeAudit", "codeImport", "cargo-audit", "json", "Importar cargo-audit"],
    ["15", "import", "w3CodeAudit", "codeImport", "eslint", "json", "Importar ESLint"],
    ["15", "baseline", "w3CodeAudit", "codeBaseline", "moved", "json", "Duplicatas movidas"],
    ["15", "baseline", "w3CodeAudit", "codeBaseline", "compare", "json", "Comparar achados"],
    ["15", "baseline", "w3CodeAudit", "codeBaseline", "create", "json", "Criar baseline"],
    ["15", "baseline", "w3CodeAudit", "codeBaseline", "validate", "json", "Validar baseline"],
    ["15", "baseline", "w3CodeAudit", "codeBaseline", "apply", "json", "Aplicar baseline"],
    ["15", "terraform", "w3CodeAudit", "codeTerraform", "inventory", "json", "Inventário Terraform"],
    ["15", "terraform", "w3CodeAudit", "codeTerraform", "plan", "json", "Comparar plano Terraform"],
    ["15", "terraform", "w3CodeAudit", "codeTerraform", "plan-summary", "json", "Resumo do plano"],
    ["15", "terraform", "w3CodeAudit", "codeTerraform", "tags", "json", "Tags ausentes"],
    ["15", "terraform", "w3CodeAudit", "codeTerraform", "modules", "json", "Módulos"],
    ["15", "terraform", "w3CodeAudit", "codeTerraform", "providers", "json", "Restrições de providers"],
    ["15", "cloud", "w3CodeAudit", "codeCloud", "pulumi", "json", "Importar manifesto Pulumi"],
    ["15", "cloud", "w3CodeAudit", "codeCloud", "cloudformation", "json", "Analisar CloudFormation"],
    ["15", "cloud", "w3CodeAudit", "codeCloud", "cdk", "json", "Importar template CDK"],
    ["15", "cloud", "w3CodeAudit", "codeCloud", "ansible", "json", "Analisar Ansible"],
    ["15", "cloud", "w3CodeAudit", "codeCloud", "ansible-deps", "json", "Dependências Ansible"],

    /* 15 · auditoria de IaC */
    ["15", "manifests", "w3IacAudit", "iacManifests", "files", "files", "Arquivos inline"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "playbooks", "files", "Playbooks"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "ansible-lint", "json", "Importar ansible-lint"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "k8s", "json", "Validar manifesto Kubernetes"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "helm", "json", "Comparar releases Helm"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "rego", "text", "Analisar Rego"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "conftest", "json", "Importar Conftest"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "dockerfile", "text", "Políticas de Dockerfile"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "hadolint", "json", "Importar Hadolint"],
    ["15", "manifests", "w3IacAudit", "iacManifests", "compose", "json", "Analisar Compose"],
    ["15", "dependencies", "w3IacAudit", "iacDependencies", "deps", "json", "Dependências IaC"],
    ["15", "dependencies", "w3IacAudit", "iacDependencies", "drift", "json", "Mapa de drift"],
    ["15", "dependencies", "w3IacAudit", "iacDependencies", "licenses", "json", "Relatório de licenças"],
    ["15", "dependencies", "w3IacAudit", "iacDependencies", "endpoints", "json", "Endpoints externos (somente leitura)"],
    ["15", "dependencies", "w3IacAudit", "iacDependencies", "headers", "json", "Políticas de cabeçalho"],
    ["15", "secrets", "w3IacAudit", "iacSecrets", "scan", "files", "Localizar segredos (saída oculta)"],
    ["15", "secrets", "w3IacAudit", "iacSecrets", "export", "json", "Exportar achados ocultos"],
    ["15", "secrets", "w3IacAudit", "iacSecrets", "import", "json", "Importar relatório"],
    ["15", "secrets", "w3IacAudit", "iacSecrets", "compare", "json", "Comparar achados"],
    ["15", "review", "w3IacAudit", "iacReview", "asvs", "json", "Mapear ASVS"],
    ["15", "review", "w3IacAudit", "iacReview", "pr", "json", "Visão de PR"],
    ["15", "review", "w3IacAudit", "iacReview", "diff", "text", "Analisar diff"],
    ["15", "review", "w3IacAudit", "iacReview", "findings-in-diff", "json", "Achados no diff"],
    ["15", "review", "w3IacAudit", "iacReview", "ci", "json", "Analisar workflow de CI"],
    ["15", "review", "w3IacAudit", "iacReview", "downloads", "json", "Downloads sem fixação"],
    ["15", "review", "w3IacAudit", "iacReview", "images", "json", "Imagens mutáveis em CI"],

    /* 16 · engenharia reversa estática (metadados, nunca bytes) */
    ["16", "annotations", "w3ReverseStatic", "reverseAnnotations", "xrefs", "json", "Importar referências cruzadas"],
    ["16", "annotations", "w3ReverseStatic", "reverseAnnotations", "xrefs-function", "text", "Referências de uma função"],
    ["16", "annotations", "w3ReverseStatic", "reverseAnnotations", "annotations", "json", "Importar anotações"],
    ["16", "functions", "w3ReverseStatic", "reverseFunctions", "import-diff", "json", "Importar diff (metadados)"],
    ["16", "functions", "w3ReverseStatic", "reverseFunctions", "compare-maps", "json", "Comparar mapas de funções"],
    ["16", "functions", "w3ReverseStatic", "reverseFunctions", "layout", "json", "Mudanças de layout"],
    ["16", "functions", "w3ReverseStatic", "reverseFunctions", "summary", "json", "Resumo do diff"],
    ["16", "functions", "w3ReverseStatic", "reverseFunctions", "symbols", "json", "Indexar símbolos"],
    ["16", "functions", "w3ReverseStatic", "reverseFunctions", "imports", "json", "Comparar importações"],
    ["16", "binaries", "w3ReverseStatic", "reverseBinaries", "elf-relocations", "json", "Relocações ELF"],
    ["16", "binaries", "w3ReverseStatic", "reverseBinaries", "elf-security", "json", "Seções de segurança ELF"],
    ["16", "binaries", "w3ReverseStatic", "reverseBinaries", "elf-dynamic", "json", "Seção dinâmica ELF"],
    ["16", "binaries", "w3ReverseStatic", "reverseBinaries", "elf-anomalies", "json", "Anomalias de segmento ELF"],
    ["16", "binaries", "w3ReverseStatic", "reverseBinaries", "elf-notes", "json", "Notas ELF"],
    ["16", "binaries", "w3ReverseStatic", "reverseBinaries", "pe-directories", "json", "Diretórios de dados PE"],
    ["16", "binaries", "w3ReverseStatic", "reverseBinaries", "authenticode", "json", "Authenticode (metadados)"],
  ]);

  const HINT = Object.freeze({
    text: "Texto simples ou objeto JSON com o campo text.",
    json: "Objeto JSON com dados estruturados já produzidos localmente.",
    files: 'Objeto JSON com files: [{name, content}], somente texto inline.',
    none: "Sem entrada.",
  });
  const PLACEHOLDER = Object.freeze({
    text: 'texto ou {"text": "..."}',
    json: '{"items": [...]}',
    files: '{"files": [{"name": "exemplo.txt", "content": "..."}]}',
    none: "{}",
  });

  /* Input keys accepted by the client. Anything else is rejected before a
     request is made; the server still applies its own whitelist. */
  const FIELDS = Object.freeze({
    text: Object.freeze(["text", "limit", "offset"]),
    json: Object.freeze([
      "text", "document", "documents", "items", "files", "left", "right",
      "artifacts", "digests", "baseline", "report", "findings", "sbom",
      "manifest", "symbols", "mappings", "annotations", "xrefs", "options",
      "limit", "offset",
    ]),
    files: Object.freeze(["files", "limit", "offset"]),
    none: Object.freeze([]),
  });

  const DENY = Object.freeze([
    /^(?:actor|analyst|owner|author|maintainers|email|contact|person|username|user|full[_-]?name|address|phone|birth|geoloc|cpf|rg|recipient)$/i,
    /^(?:path|directory|base_dir|output_dir|root|stream|reader|sink|executor|database|sql|params|sql|query_text|predicate_source|now|as_of|clock)$/i,
    /^(?:url|uri|feed|registry|endpoint|key|private_key|authorized|secret|token|password|passwd|pwd|cookie|api[_-]?key|authorization|credential|recovery[_-]?key)$/i,
    /^(?:include_raw|include_names|include_values|include_script_text|include_command_text|evidence|fingerprint|raw|bytes|binary|__proto__|constructor|prototype)$/i,
    /(?:^|_)(?:raw|b64|base64|bytes|binary)(?:$|_)/i,
  ]);

  const MAX_TEXT = 2000;
  const MAX_ITEMS = 200;
  const MAX_KEYS = 100;
  const MAX_DEPTH = 12;

  function denied(key) {
    const name = String(key);
    return DENY.some((pattern) => pattern.test(name));
  }

  const ops = {};
  const byView = {};
  TABLE.forEach(([area, family, view, routeKey, mode, input, label]) => {
    const op = area + ":" + family + ":" + mode;
    const route = ROUTES[routeKey];
    if (!route || ops[op] || !VIEWS[view] || !FIELDS[input]) {
      throw new Error("Catálogo W3 inválido: " + op);
    }
    ops[op] = Object.freeze({
      op, area, family, view, mode, route, input, label,
      summary: VIEWS[view].summary,
    });
    if (!byView[view]) byView[view] = [];
    byView[view].push(ops[op]);
  });
  const OPS = Object.freeze(ops);
  const BY_VIEW = Object.freeze(
    Object.fromEntries(Object.entries(byView).map(([key, list]) => [key, Object.freeze(list)])),
  );
  const modeSets = Object.values(OPS).reduce((map, spec) => {
    if (!map[spec.family]) map[spec.family] = new Set();
    map[spec.family].add(spec.mode);
    return map;
  }, {});
  const MODE_ENUM = Object.freeze(
    Object.fromEntries(
      Object.entries(modeSets).map(([family, set]) => [family, Object.freeze(Array.from(set).sort())]),
    ),
  );

  /* The enum is closed: even a tampered select value cannot name a new op. */
  function buildOp(area, family, mode) {
    if (!/^\d{2}$/.test(String(area))) throw new Error("Área inválida.");
    const allowed = MODE_ENUM[family];
    if (!allowed || allowed.indexOf(mode) < 0) throw new Error("Modo não permitido.");
    const op = area + ":" + family + ":" + mode;
    if (!OPS[op]) throw new Error("Operação não cadastrada.");
    return op;
  }

  function parseJson(text) {
    let value;
    try {
      value = JSON.parse(text);
    } catch (error) {
      throw new Error("JSON inválido na entrada.");
    }
    return value;
  }

  function walkInput(value, depth) {
    if (depth > MAX_DEPTH) throw new Error("Entrada muito profunda.");
    if (Array.isArray(value)) {
      if (value.length > 1000) throw new Error("Muitos itens na entrada.");
      value.forEach((item) => walkInput(item, depth + 1));
      return;
    }
    if (value && typeof value === "object") {
      const keys = Object.keys(value);
      if (keys.length > MAX_KEYS) throw new Error("Muitos campos na entrada.");
      keys.forEach((key) => {
        if (denied(key)) throw new Error("Campo não permitido: " + key);
        walkInput(value[key], depth + 1);
      });
    }
  }

  function checkInlineFiles(files) {
    if (!Array.isArray(files)) throw new Error("files deve ser uma lista.");
    if (files.length > 100) throw new Error("Muitos arquivos inline.");
    files.forEach((file) => {
      if (!file || typeof file !== "object" || Array.isArray(file)) throw new Error("Arquivo inválido.");
      Object.keys(file).forEach((key) => {
        if (key !== "name" && key !== "content") throw new Error("Campo não permitido: " + key);
      });
      if (typeof file.name !== "string" || !/^[A-Za-z0-9._-]{1,300}$/.test(file.name) || file.name.indexOf("..") >= 0) {
        throw new Error("Nome de arquivo inválido.");
      }
      if (typeof file.content !== "string" || file.content.length > 262144) {
        throw new Error("Conteúdo inline excede o limite.");
      }
    });
  }

  function checkDigests(value) {
    Object.keys(value).forEach((name) => {
      const digest = value[name];
      if (name.length > 300 || typeof digest !== "string" ||
          !/^(?:sha256|sha1|md5):[0-9a-fA-F]{8,128}$/.test(digest)) {
        throw new Error("Digest declarado inválido.");
      }
    });
  }

  function validateArgs(spec, text) {
    const raw = String(text == null ? "" : text).trim();
    let parsed;
    if (spec.input === "text") {
      parsed = raw.indexOf("{") === 0 ? parseJson(raw) : { text: raw };
    } else if (spec.input === "none") {
      parsed = {};
    } else {
      parsed = parseJson(raw || "{}");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("A entrada deve ser um objeto JSON.");
    }
    const allowed = FIELDS[spec.input];
    Object.keys(parsed).forEach((key) => {
      if (denied(key)) throw new Error("Campo não permitido: " + key);
      if (allowed.indexOf(key) < 0) throw new Error("Campo desconhecido: " + key);
    });
    walkInput(parsed, 0);
    if (JSON.stringify(parsed).length > 1000000) throw new Error("Entrada muito grande.");
    if (parsed.files) checkInlineFiles(parsed.files);
    if (parsed.artifacts) checkDigests(parsed.artifacts);
    if (parsed.digests) checkDigests(parsed.digests);
    if (typeof parsed.text === "string" && parsed.text.length > 100000) {
      throw new Error("Texto excede o limite.");
    }
    return Object.freeze(parsed);
  }

  function redactText(text) {
    let value = String(text);
    if (value.length > MAX_TEXT) value = value.slice(0, MAX_TEXT) + "…";
    value = value.replace(/https?:\/\/[^/\s:@]+:[^/\s@]+@/gi, "https://");
    value = value.replace(/\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b/g, "[endereço]");
    value = value.replace(/\b(?:token|secret|password|api[_-]?key)\b\s*[:=]\s*\S+/gi, "[REDACTED]");
    return value;
  }

  function project(value, depth, seen) {
    depth = depth || 0;
    seen = seen || new WeakSet();
    if (value === null || typeof value === "number" || typeof value === "boolean") return value;
    if (typeof value === "string") return redactText(value);
    if (depth >= MAX_DEPTH) return "[profundidade limitada]";
    if (Array.isArray(value)) {
      if (seen.has(value)) return "[referência cíclica]";
      seen.add(value);
      const out = value.slice(0, MAX_ITEMS).map((item) => project(item, depth + 1, seen));
      if (value.length > MAX_ITEMS) out.push("[+ " + (value.length - MAX_ITEMS) + " itens omitidos]");
      seen.delete(value);
      return out;
    }
    if (typeof value === "object") {
      if (seen.has(value)) return "[referência cíclica]";
      seen.add(value);
      const out = {};
      let count = 0;
      Object.keys(value).forEach((key) => {
        if (denied(key)) return;
        if (count >= MAX_KEYS) {
          out["[+ campos omitidos]"] = true;
          return;
        }
        out[key] = project(value[key], depth + 1, seen);
        count += 1;
      });
      seen.delete(value);
      return out;
    }
    return redactText(String(value));
  }

  function button(label, onClick, variant) {
    return el(
      "button",
      {
        type: "button",
        class: "button " + (variant || "button-secondary") + " button-small",
        onClick,
      },
      label,
    );
  }

  function output(text, label) {
    return el("pre", { class: "w3-output", "aria-label": label || "Resultado" }, text);
  }

  function drawEnvelope(host, spec, payload) {
    const data = payload && typeof payload === "object" && !Array.isArray(payload) ? payload : {};
    const head = el(
      "div",
      { class: "w3-envelope-head" },
      el("span", {}, "Área " + (data.area_code || spec.area) + " · " + spec.op),
      data.truncated === true ? badge("Truncado", "warning") : null,
      data.total == null ? null : el("span", {}, "Total: " + data.total),
      data.cap == null ? null : el("span", {}, "Limite: " + data.cap),
    );
    const notes = Array.isArray(data.notes) && data.notes.length
      ? el("p", { class: "panel-note" }, "Notas: " + redactText(data.notes.join(" · ")))
      : null;
    const result = Object.prototype.hasOwnProperty.call(data, "result") ? data.result : data;
    host.replaceChildren(head, notes, output(JSON.stringify(project(result, 0, new WeakSet()), null, 2)));
  }

  async function renderSurface(root, viewKey) {
    const meta = VIEWS[viewKey];
    const entries = BY_VIEW[viewKey] || [];
    const statusHost = el("div", { class: "w3-status" });
    const resultHost = el("div", { class: "w3-result" });
    const groups = new Map();

    entries.forEach((spec) => {
      if (!groups.has(spec.family)) groups.set(spec.family, []);
      groups.get(spec.family).push(spec);
    });

    const select = el(
      "select",
      { class: "input", "aria-label": "Operação" },
      ...Array.from(groups, ([family, specs]) =>
        el("optgroup", { label: family }, ...specs.map((spec) =>
          el("option", { value: spec.op }, spec.label)))),
    );
    select.value = entries.length ? entries[0].op : "";
    const input = el("textarea", {
      class: "input", rows: "10", spellcheck: "false", "aria-label": "Entrada",
    });
    const hint = el("p", { class: "panel-note" });

    function updateHint() {
      const spec = OPS[select.value];
      hint.textContent = spec ? spec.summary + " · " + HINT[spec.input] : "";
      input.setAttribute("placeholder", PLACEHOLDER[spec ? spec.input : "json"]);
    }
    select.addEventListener("change", updateHint);
    updateHint();

    let generation = 0;
    async function loadStatus() {
      try {
        const data = await api(meta.status);
        statusHost.replaceChildren(output(JSON.stringify(project(data, 0, new WeakSet()), null, 2), "Estado"));
      } catch (error) {
        statusHost.replaceChildren(inlineError(error.message || "Falha ao ler o estado."));
      }
    }

    async function execute() {
      const ticket = ++generation;
      const spec = OPS[select.value];
      if (!spec || spec.view !== viewKey) {
        resultHost.replaceChildren(inlineError("Operação não cadastrada."));
        return;
      }
      let args;
      try {
        args = validateArgs(spec, input.value);
      } catch (error) {
        resultHost.replaceChildren(inlineError(error.message));
        return;
      }
      resultHost.replaceChildren(loadingBlock("Executando…"));
      try {
        const payload = await api(spec.route, {
          method: "POST",
          body: JSON.stringify({ op: spec.op, args }),
        });
        if (ticket !== generation) return;
        drawEnvelope(resultHost, spec, payload);
      } catch (error) {
        if (ticket !== generation) return;
        resultHost.replaceChildren(inlineError(error.message || "A solicitação falhou."));
      }
    }

    root.replaceChildren(
      pageHeader({ title: meta.title }),
      panel({ eyebrow: "W3 · ÁREA " + meta.area, title: "Estado do módulo" }, statusHost),
      panel(
        { eyebrow: "OPERAÇÕES", title: "Análise offline" },
        el("div", { class: "w3-controls" }, select, button("Executar", execute, "button-primary")),
        hint,
        input,
        resultHost,
        el(
          "p",
          { class: "tool-limit" },
          "Somente dados enviados no formulário são analisados. Nenhum arquivo do servidor é lido, " +
            "nenhuma amostra é executada e nenhum conteúdo binário é enviado ou devolvido.",
        ),
      ),
    );
    await loadStatus();
  }

  G.views.w3VulnContext = function w3VulnContext(root) { return renderSurface(root, "w3VulnContext"); };
  G.views.w3VulnLifecycle = function w3VulnLifecycle(root) { return renderSurface(root, "w3VulnLifecycle"); };
  G.views.w3Sbom = function w3Sbom(root) { return renderSurface(root, "w3Sbom"); };
  G.views.w3SupplyChain = function w3SupplyChain(root) { return renderSurface(root, "w3SupplyChain"); };
  G.views.w3CodeAudit = function w3CodeAudit(root) { return renderSurface(root, "w3CodeAudit"); };
  G.views.w3IacAudit = function w3IacAudit(root) { return renderSurface(root, "w3IacAudit"); };
  G.views.w3ReverseStatic = function w3ReverseStatic(root) { return renderSurface(root, "w3ReverseStatic"); };

  G.w3Attack = Object.freeze({
    routes: ROUTES,
    views: VIEWS,
    ops: OPS,
    byView: BY_VIEW,
    modeEnum: MODE_ENUM,
    buildOp: buildOp,
    validateArgs: validateArgs,
    project: project,
  });
})();
