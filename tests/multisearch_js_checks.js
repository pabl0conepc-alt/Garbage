"use strict";

/* Teste de fumaça de web/views-multisearch.js: painel "Menções ao número
   na web" (tela de Pesquisa multifonte). Sem navegador, rede ou
   dependências: roda com node, igual a tests/catalog_js_checks.js.
   Executado por tests/test_multisearch_js.py.

   A view segue o padrão das demais views-*.js: IIFE que usa window.GARBAGE
   e registra G.views.multisearch. O G aqui é um Proxy: qualquer helper que
   a view desestruture e que não esteja no alvo vira um stub que devolve um
   nó falso, então o teste não quebra se a view usar helpers diferentes dos
   previstos. Os helpers que o painel novo usa (el, panel, badge, table,
   loadingBlock, inlineError) têm implementação real mínima para que o
   texto renderizado possa ser conferido. */

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const WEB = path.join(__dirname, "..", "web");
const VIEW = path.join(WEB, "views-multisearch.js");

const EXPECTED_SOURCES = [
  "qwant", "grep.app", "bluesky", "temphone", "brave-search", "crossref",
  "exa", "gdelt-news", "google-cse", "hackernews", "openalex", "tavily", "wikipedia",
];

function stubNode(tag) {
  const node = {
    tag: tag || "div",
    children: [],
    attrs: {},
    dataset: {},
    style: {},
    textContent: "",
    value: "",
    checked: false,
    classList: {
      add() {}, remove() {}, toggle() {}, contains: () => false,
    },
    append(...children) { this.children.push(...children); return this; },
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren(...children) { this.children = children; },
    addEventListener() {},
    removeEventListener() {},
    setAttribute(name, value) { this.attrs[name] = value; },
    getAttribute: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    focus() {},
    click() {},
  };
  return node;
}

function stubEl(tag, attrs, ...children) {
  const node = stubNode(tag);
  if (attrs && typeof attrs === "object") node.attrs = attrs;
  node.children.push(...children);
  return node;
}

const collectTexts = (node, out = []) => {
  if (!node || typeof node !== "object") return out;
  for (const child of node.children || []) {
    if (typeof child === "string") out.push(child);
    else collectTexts(child, out);
  }
  return out;
};
const findNode = (node, pred) => {
  if (!node || typeof node !== "object") return null;
  if (pred(node)) return node;
  for (const child of node.children || []) {
    const found = findNode(child, pred);
    if (found) return found;
  }
  return null;
};
const tick = (ms = 25) => new Promise((resolve) => setTimeout(resolve, ms));

async function main() {
  /* Checagem estática: painel, endpoint, POST com o número no corpo e
     guarda só-para-telefone existem no fonte da view. */
  const source = fs.readFileSync(VIEW, "utf8");
  assert.ok(source.includes("Menções ao número na web"), "título do painel ausente em views-multisearch.js");
  assert.ok(source.includes("/api/intel/phone-mentions"), "fetch para /api/intel/phone-mentions ausente");
  assert.ok(source.includes('method: "POST"'), "chamada a phone-mentions não é POST");
  assert.ok(
    source.includes('JSON.stringify({ number: run.query_value })'),
    "número não vai no corpo POST de phone-mentions",
  );
  assert.ok(source.includes('run.query_type !== "phone"'), "guarda só-para-telefone ausente");
  const orderMatch = source.match(/const PHONE_MENTION_SOURCES = \[([\s\S]*?)\];/);
  assert.ok(orderMatch, "lista PHONE_MENTION_SOURCES ausente");
  const listed = [...orderMatch[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  assert.deepStrictEqual(listed, EXPECTED_SOURCES, `ordem das fontes divergente: ${listed.join(", ")}`);

  const calls = [];
  const mentionsPayload = {
    ok: true,
    e164: "+5521900000000",
    quoted: '"(21) 90000-0000"',
    sources: [
      { id: "qwant", name: "Qwant", kind: "phone-network", status: "ok", items: [
        { title: "Anúncio com o número", url: "https://example.com/anuncio", snippet: "trecho citando o número" },
        { title: "Menção sem link", url: "", snippet: "só texto, sem URL" },
      ], error: "" },
      { id: "grep.app", name: "grep.app", kind: "phone-network", status: "ok", items: [
        { title: "Código com o número", url: "https://grep.app/search?q=x", snippet: "trecho de código" },
      ], error: "" },
      { id: "bluesky", name: "Bluesky", kind: "phone-network", status: "empty", items: [], error: "" },
      { id: "temphone", name: "TemPhone", kind: "phone-network", status: "error", items: [], error: "tempo esgotado" },
      { id: "brave-search", name: "Brave Search", kind: "topic", status: "key-missing", items: [], error: "" },
      { id: "crossref", name: "Crossref", kind: "topic", status: "ok", items: [], error: "" },
      { id: "exa", name: "Exa", kind: "topic", status: "network-disabled", items: [], error: "" },
      { id: "gdelt-news", name: "GDELT (notícias)", kind: "topic", status: "ok", items: [
        { title: "Notícia citando o número", url: "https://example.com/noticia", snippet: "trecho da notícia" },
      ], error: "" },
      { id: "google-cse", name: "Google (busca personalizada)", kind: "topic", status: "empty", items: [], error: "" },
      { id: "hackernews", name: "Hacker News", kind: "topic", status: "ok", items: [], error: "" },
      { id: "openalex", name: "OpenAlex", kind: "topic", status: "empty", items: [], error: "" },
      { id: "tavily", name: "Tavily", kind: "topic", status: "error", items: [], error: "chave inválida" },
      { id: "wikipedia", name: "Wikipedia", kind: "topic", status: "ok", items: [
        { title: "Artigo com o número", url: "https://example.com/wiki", snippet: "trecho do artigo" },
      ], error: "" },
    ],
  };

  const target = {
    views: {},
    api: async (apiPath, options = {}) => {
      calls.push({ path: apiPath, method: options.method || "GET", body: options.body || null });
      if (apiPath === "/api/intel/connectors") {
        return { network_allowed: true, items: [{ connector_id: "br-documents", accepts: ["phone", "cpf", "cnpj"], name: "Documentos e telefones" }] };
      }
      if (apiPath.startsWith("/api/intel/detect")) {
        const value = decodeURIComponent(apiPath.split("value=")[1] || "");
        if (value === "example.com") return { type: "domain", value };
        return { type: "phone", value };
      }
      if (apiPath === "/api/intel/runs" && options.method === "POST") {
        const body = JSON.parse(options.body);
        return {
          id: "11111111-2222-3333-4444-555555555555",
          query_value: body.value,
          query_type: "phone",
          status: "done",
          started_at: null,
          investigation_id: null,
          results: [],
          sources: [{ connector_id: "br-documents", status: "ok", count: 0, elapsed_ms: 12 }],
          progress: { total: 1, pending: 0 },
          dossier: null,
        };
      }
      if (apiPath.startsWith("/api/intel/runs?limit=")) return { items: [] };
      if (apiPath === "/api/intel/phone-mentions") {
        const body = JSON.parse(options.body || "{}");
        if (body.number === "(21) 91111-1111") throw new Error("falha de rede simulada");
        assert.strictEqual(body.number, "(21) 90000-0000", `phone-mentions recebeu número inesperado: ${body.number}`);
        return mentionsPayload;
      }
      throw new Error(`rota inesperada no mock: ${apiPath}`);
    },
    el: stubEl,
    badge: (label, tone) => stubEl("span", { class: `badge badge-${tone || "neutral"}` }, String(label)),
    panel: ({ title }, ...children) =>
      stubEl("section", { class: "panel" }, title ? stubEl("h2", null, title) : null, ...children),
    table: ({ columns = [], rows = [], emptyMessage }) => {
      const node = stubEl("table", null);
      if (!rows.length && emptyMessage) node.children.push(emptyMessage);
      for (const row of rows) {
        for (const col of columns) {
          const cell = col.render ? col.render(row) : null;
          if (cell) node.children.push(cell);
        }
      }
      return node;
    },
    loadingBlock: (message) => stubEl("div", null, message),
    inlineError: (message) => stubEl("div", null, String(message)),
    pageHeader: ({ title, description }) =>
      stubEl("header", null, stubEl("h1", null, title), description ? stubEl("p", null, description) : null),
    emptyState: (message) => stubEl("div", null, String(message)),
    formatNumber: (n) => String(n),
    formatDate: () => "",
    formatBytes: (n) => String(n),
    relativeTime: () => "",
    shortId: (id) => String(id).slice(0, 8),
    translateError: (error) => String(error),
    translateText: (text) => String(text),
    icon: () => stubEl("span", null),
    svgEl: stubEl,
    toast() {},
    go() {},
    refreshView() {},
    hydrateIcons() {},
    confirm: async () => false,
    moduleEnabled: () => false,
    loadInvestigations: async () => {},
    cleanupFns: [],
    state: { investigations: [], settings: {} },
  };
  const genericStub = (...args) => stubEl("div", null, ...args);
  const G = new Proxy(target, {
    get(obj, prop) {
      if (prop in obj) return obj[prop];
      return genericStub;
    },
  });

  const locationStub = { hash: "#/multisearch" };
  global.window = {
    GARBAGE: G,
    localStorage: { getItem: () => null, setItem() {} },
    location: locationStub,
    history: { pushState() {} },
    addEventListener() {},
    setTimeout,
    clearTimeout,
  };
  global.location = locationStub;
  global.history = { pushState() {} };
  global.document = {
    createElement: (tag) => stubNode(tag),
    documentElement: { dataset: {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false } },
    body: stubNode("body"),
    activeElement: null,
    querySelector: () => null,
    querySelectorAll: () => [],
  };

  require(VIEW);
  assert.strictEqual(
    typeof G.views.multisearch, "function",
    "views-multisearch.js não registrou G.views.multisearch",
  );

  const search = async (root, value) => {
    const input = findNode(root, (node) => node.attrs && node.attrs.id === "multisearch-input");
    assert.ok(input, "input da pesquisa não renderizou");
    input.value = value;
    const form = findNode(root, (node) => node.tag === "form" && node.attrs && typeof node.attrs.onSubmit === "function");
    assert.ok(form, "formulário da pesquisa não renderizou");
    await form.attrs.onSubmit({ preventDefault() {} });
    await tick(100);
    await tick(100);
  };

  /* Caminho feliz: telefone com menções em algumas fontes. */
  const root = stubNode("main");
  await G.views.multisearch(root, []);
  await tick();
  await search(root, "(21) 90000-0000");
  const mentionsCalls = calls.filter((call) => call.path === "/api/intel/phone-mentions");
  assert.strictEqual(mentionsCalls.length, 1, `esperava 1 chamada a phone-mentions, houve ${mentionsCalls.length}`);
  assert.strictEqual(mentionsCalls[0].method, "POST", "phone-mentions não foi POST");
  assert.deepStrictEqual(
    JSON.parse(mentionsCalls[0].body), { number: "(21) 90000-0000" },
    "corpo de phone-mentions divergente (número fora do corpo ou na URL)",
  );
  const texts = collectTexts(root).join(" | ");
  for (const expected of [
    "Menções ao número na web",
    "não identifica o dono da linha",
    '"(21) 90000-0000"',
    "Qwant", "grep.app", "Bluesky", "TemPhone", "Brave Search", "Crossref", "Exa",
    "GDELT (notícias)", "Google (busca personalizada)", "Hacker News", "OpenAlex", "Tavily", "Wikipedia",
    "2 menções", "1 menção",
    "Sem ocorrência",
    "Chave não configurada",
    "Rede desativada",
    "Erro",
    "tempo esgotado",
    "chave inválida",
    "Anúncio com o número",
    "trecho citando o número",
    "Menção sem link",
    "Código com o número",
    "Notícia citando o número",
    "Artigo com o número",
  ]) {
    assert.ok(texts.includes(expected), `painel de menções não mostrou "${expected}"`);
  }

  /* Erro no endpoint: painel aparece com nota de erro e fontes indisponíveis,
     sem derrubar os resultados principais. */
  const errorRoot = stubNode("main");
  await G.views.multisearch(errorRoot, []);
  await tick();
  await search(errorRoot, "(21) 91111-1111");
  const errorTexts = collectTexts(errorRoot).join(" | ");
  assert.ok(errorTexts.includes("Menções ao número na web"), "painel de menções sumiu no erro do endpoint");
  assert.ok(errorTexts.includes("falha de rede simulada"), "nota de erro do endpoint não apareceu");
  assert.ok(errorTexts.includes("Indisponível"), "fontes não foram marcadas como indisponíveis no erro");
  assert.ok(errorTexts.includes("Nenhuma fonte encontrou dados"), "resultados principais sumiram no erro do endpoint");

  /* Não-telefone: o endpoint não é chamado. */
  const domainRoot = stubNode("main");
  await G.views.multisearch(domainRoot, []);
  await tick();
  await search(domainRoot, "example.com");
  assert.strictEqual(
    calls.filter((call) => call.path === "/api/intel/phone-mentions").length, 2,
    "phone-mentions foi chamado para um artefato que não é telefone",
  );
  assert.ok(
    !collectTexts(domainRoot).join(" | ").includes("Menções ao número na web"),
    "painel de menções apareceu para um domínio",
  );

  console.log("multisearch_js_checks: OK");
}

main().catch((error) => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
