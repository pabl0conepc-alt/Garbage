"use strict";

/* Teste de fumaça de web/views-catalog.js (tela de catálogo do Garbeige).
   Sem navegador, rede ou dependências: roda com node, igual a
   tests/pending_fixes_js_checks.js. Executado por tests/test_catalog_js.py.

   A view segue o padrão das demais views-*.js: IIFE que usa window.GARBAGE,
   registra G.views.catalog = renderCatalog e chama G.api("/api/catalog/...").
   O G aqui é um Proxy: qualquer helper que a view desestruture e que não
   esteja no alvo vira um stub que devolve um nó falso, então o teste não
   quebra se a view usar helpers diferentes dos previstos. */

const assert = require("assert");
const path = require("path");

const WEB = path.join(__dirname, "..", "web");
const VIEW = path.join(WEB, "views-catalog.js");

function stubNode(tag) {
  const node = {
    tag: tag || "div",
    children: [],
    attrs: {},
    dataset: {},
    style: {},
    textContent: "",
    value: "",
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
  };
  return node;
}

function stubEl(tag, attrs, ...children) {
  const node = stubNode(tag);
  if (attrs && typeof attrs === "object") node.attrs = attrs;
  node.children.push(...children);
  return node;
}

async function main() {
  const calls = [];
  const statsPayload = {
    ok: true,
    candidates: 2947,
    osint: 152,
    sources: 286,
    sources_mapped: 1,
    groups: { A: 300, B: 300, C: 350, D: 300, E: 300, F: 299, G: 249, H: 249, I: 250, J: 350 },
  };
  const emptyList = { ok: true, total: 0, limit: 50, offset: 0, items: [] };

  const phonePayload = {
    ok: true,
    phone: {
      e164: "+5521982516781",
      base: {
        e164: "+5521982516781",
        valid: { possible: true, reasons: [] },
        type: { type: "mobile" },
        country: { country: "Brasil", state_name: "Rio de Janeiro", region: "Sudeste" },
        carrier: { carrier: null, reason: "prefixo portável" },
        company_lookup: { url: "https://example.com/empresa", service: "Qual Empresa Me Ligou", applies: true, returns: "CNPJ" },
        search_links: { google_formatado: "https://www.google.com/search?q=x" },
        messenger_links: { whatsapp: "https://wa.me/5521982516781" },
        name_paths: [{ path: "busca por aspas", reveals: "nome", limit: "só se indexado" }],
        hard_limit: "LGPD",
      },
      variants: { e164: "+5521982516781", national_formatted: "(21) 98251-6781", digits: "21982516781", digits_with_cc: "5521982516781", international_00: "005521982516781", trunk_0: "021982516781", tel_uri: "tel:+5521982516781" },
      search: {
        engines: { yandex: "https://yandex.com/search/?text=x" },
        dorks: { google_linkedin: "https://www.google.com/search?q=x" },
        images: { google_images: "https://images.google.com/search?q=x" },
        code: { grep_app_web: "https://grep.app/search?q=x" },
        archives: { search: { arquivo_pt: "https://arquivo.pt/search?q=x" } },
      },
      reverse: {
        links: { tellows_br: "https://www.tellows.com.br/num/21982516781" },
        directory: [{ name: "tellows_br", url: "https://www.tellows.com.br/num/21982516781", country: "BR", reveals: "reputação" }],
        spam: { tellows_br: "https://www.tellows.com.br/num/21982516781" },
      },
      messaging: {
        whatsapp: { api_send: "https://api.whatsapp.com/send?phone=5521982516781", notes: "nota wa" },
        telegram: { number_link: "https://t.me/5521982516781", note: "nota tg" },
        signal: { app_scheme: "sgnl://signal.me/#p/+5521982516781" },
        viber: { chat: "https://example.com/viber" },
        sms: { sms: "sms:+5521982516781" },
        procedures: { wechat: { steps: ["1. Abra o WeChat."], requires_account: true, note: "nota wc" } },
      },
      company: {
        abr: { url: "https://consultanumero.abrtelecom.com.br/", service: "ABR", reveals: "portabilidade", note: "CAPTCHA" },
        company_lookup_note: "nota empresa",
        dados_abertos_note: "nota dados",
        hard_limit: "limite empresa",
      },
      social: {
        search_links: { google_facebook: "https://www.google.com/search?q=x" },
        native_links: { youtube_search: "https://www.youtube.com/results?search_query=x" },
        ad_library: { url: "https://www.facebook.com/ads/library/?q=x", reveals: "anúncio", limit: "só anunciantes" },
      },
      carrier: {
        ddd_geo: { area_code: "21", state_name: "Rio de Janeiro", region: "Sudeste" },
        special_range: { kind: "mobile", meaning: "móvel" },
        links: { abr_consulta: "https://consultanumero.abrtelecom.com.br/", notes: "nota operadora" },
        mcc_mnc: { mcc: "724", country: "Brasil", note: "nota mcc" },
      },
      network_sources: [{ function: "phone2_qwant_search", url_template: "https://api.qwant.com/v3/search/web?q=<número>", returns: "resultados web" }],
      requires_input: [{ function: "phone2_cnpj_links", needs: "CNPJ", note: "requer CNPJ" }],
      counts: { sources_total: 178, offline_links: 171, network_sources: 7 },
      hard_limit: "LGPD",
    },
  };

  const target = {
    views: {},
    api: async (path) => {
      calls.push(path);
      if (path.startsWith("/api/catalog/stats")) return statsPayload;
      if (path.startsWith("/api/catalog/phone")) return phonePayload;
      if (path.startsWith("/api/catalog/candidates")) return emptyList;
      if (path.startsWith("/api/catalog/osint")) return { ok: true, total: 0, items: [] };
      if (path.startsWith("/api/catalog/sources")) return { ok: true, total: 0, items: [] };
      throw new Error(`rota inesperada no mock: ${path}`);
    },
    el: stubEl,
    state: {},
  };
  const genericStub = (...args) => stubEl("div", null, ...args);
  const G = new Proxy(target, {
    get(obj, prop) {
      if (prop in obj) return obj[prop];
      return genericStub;
    },
  });

  global.window = {
    GARBAGE: G,
    localStorage: { getItem: () => null, setItem() {} },
    location: { hash: "#/catalog" },
    addEventListener() {},
    setTimeout,
    clearTimeout,
  };
  global.document = {
    createElement: (tag) => stubNode(tag),
    documentElement: { dataset: {}, classList: { add() {}, remove() {}, toggle() {}, contains: () => false } },
    body: stubNode("body"),
    querySelector: () => null,
    querySelectorAll: () => [],
  };

  require(VIEW);
  assert.strictEqual(
    typeof G.views.catalog, "function",
    "views-catalog.js não registrou G.views.catalog",
  );

  const root = stubNode("main");
  await G.views.catalog(root, {});
  assert.ok(
    calls.some((call) => call.includes("/api/catalog/stats")),
    `render não chamou /api/catalog/stats (chamadas: ${calls.join(", ") || "nenhuma"})`,
  );

  /* Painel "Consultar telefone": renderiza a aba osint, digita o número,
     clica e confere se as seções novas do phone2_full_hints aparecem. */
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
  const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

  const osintRoot = stubNode("main");
  await G.views.catalog(osintRoot, ["osint"]);
  await tick();
  const phoneInput = findNode(osintRoot, (node) => node.attrs && node.attrs.placeholder === "(21) 98251-6781");
  assert.ok(phoneInput, "painel de telefone não renderizou o input");
  const phoneButton = findNode(osintRoot, (node) =>
    node.attrs && typeof node.attrs.onClick === "function"
    && (node.children || []).includes("Consultar telefone"));
  assert.ok(phoneButton, "painel de telefone não renderizou o botão");
  phoneInput.value = "+55 21 98251-6781";
  await phoneButton.attrs.onClick();
  await tick();
  await tick();
  assert.ok(
    calls.includes("/api/catalog/phone"),
    `lookup não chamou /api/catalog/phone (chamadas: ${calls.join(", ")})`,
  );
  const texts = collectTexts(osintRoot).join(" | ");
  for (const section of [
    "Variantes do número",
    "Outros buscadores",
    "Dorks por rede / documento",
    "Busca por imagens",
    "Busca em código público",
    "Busca reversa",
    "Verificação de spam",
    "Diretório reverso",
    "WhatsApp",
    "Telegram",
    "Outros mensageiros — passo a passo",
    "Cadeia telefone → empresa",
    "Redes sociais — buscadores",
    "Biblioteca de anúncios",
    "Operadora e DDD",
    "Fontes de rede — não executadas",
    "phone2_qwant_search",
    "phone2_cnpj_links",
    "178 fontes no inventário",
  ]) {
    assert.ok(texts.includes(section), `painel de telefone não mostrou a seção "${section}"`);
  }
  console.log("catalog_js_checks: OK");
}

main().catch((error) => {
  console.error(error && error.stack ? error.stack : error);
  process.exit(1);
});
