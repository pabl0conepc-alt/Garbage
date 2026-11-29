"use strict";

/* Regressões de UI confirmadas pelas revisões R4-04, R4-05 e R4-08.
   Executado por tests/test_pending_fixes.py; sem navegador, rede ou dependências. */

const assert = require("assert");
const path = require("path");

const WEB = path.join(__dirname, "..", "web");

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function host() {
  return {
    children: [],
    replaceChildren(...nodes) {
      this.children = nodes;
    },
  };
}

function stubElement(tag) {
  return { tag, children: [], classList: { contains: () => false, toggle() {}, add() {} },
    attrs: {}, append(...children) { this.children.push(...children); } };
}

function csvRegression() {
  global.window = {
    GARBAGE: {},
    localStorage: { getItem: () => null, setItem() {} },
  };
  global.document = {
    documentElement: {
      classList: { contains: () => false, toggle() {}, add() {} },
      getAttribute: () => null,
      setAttribute() {},
      removeAttribute() {},
    },
  };
  require(path.join(WEB, "a11y.js"));
  const csv = global.window.GARBAGE.a11y.csvFrom([{
    label: "=1+1",
    issues: [{ type: "@import", severity: "-high", code: "x", message: "ok",
      selector: "=HYPERLINK(1)", details: "", hint: "" }],
  }]);
  assert(csv.includes('"\'=1+1"'), " rótulo com '=' precisa ser neutralizado no CSV");
  assert(csv.includes('"\'@import"'), " valor com '@' precisa ser neutralizado no CSV");
  assert(csv.includes('"\'=HYPERLINK(1)"'), " seletor com fórmula precisa ser neutralizado");
  delete global.window;
  delete global.document;
}

function classifyRunsRegression() {
  const api = require(path.join(WEB, "hexview.js"));
  const runs = api.classifyRuns(new Uint8Array([0, 65]), 1);
  assert.deepStrictEqual(runs, [{ start: 0, end: 2, kind: api.KIND.mixed }]);
  assert.deepStrictEqual(api.classifyRuns(new Uint8Array([0, 65]), 2).length, 2);
}

async function opsRegression() {
  const responses = [];
  const G = {
    el: stubElement,
    api: () => responses.shift() || deferred().promise,
    toast() {},
    pageHeader: stubElement,
    panel: stubElement,
    table: (options) => ({ rows: options.rows }),
    badge: stubElement,
    loadingBlock: stubElement,
    inlineError: (message) => ({ error: message }),
    formatDate: (value) => value,
    formatNumber: (value) => value,
    kvList: (rows) => ({ rows }),
    views: {},
    loadInvestigations: async () => [],
    confirm: async () => true,
  };
  global.window = { GARBAGE: G };
  const ops = require(path.join(WEB, "views-ops.js"));

  // A stale successful response must not overwrite the newer CTI panel.
  const pushes = host();
  const oldPushes = deferred();
  const newPushes = deferred();
  responses.push(oldPushes.promise, newPushes.promise);
  const pendingOld = ops.showPushes(pushes, "case-1");
  const pendingNew = ops.showPushes(pushes, "case-2");
  newPushes.resolve({ items: [{ platform: "new" }] });
  await pendingNew;
  oldPushes.resolve({ items: [{ platform: "old" }] });
  await pendingOld;
  assert.strictEqual(pushes.children[0].rows[0].platform, "new",
    "resposta antiga não pode sobrescrever o painel de pushes atual");

  // A stale failed response must not show an error over the newer live check.
  const checks = host();
  const staleCheck = deferred();
  const freshCheck = deferred();
  responses.push(staleCheck.promise, freshCheck.promise);
  const pendingStale = ops.showCheck(checks, "check-old");
  const pendingFresh = ops.showCheck(checks, "check-new");
  freshCheck.resolve({ hops: [], final_url: "https://new.example", created_at: "now" });
  await pendingFresh;
  staleCheck.reject(new Error("stale request failed"));
  await pendingStale.catch(() => {});
  const panel = checks.children[0];
  assert(!("error" in panel), "erro defasado não pode sobrescrever o painel");
  assert(panel.rows.some((row) => row[1] === "https://new.example"),
    "o painel deve mostrar a verificação mais recente");
  delete global.window;
}

async function run() {
  csvRegression();
  classifyRunsRegression();
  await opsRegression();
  console.log("pending_fixes_js_checks: OK");
}

run().catch((error) => {
  console.error("pending_fixes_js_checks: FAIL");
  console.error(error && error.stack ? error.stack : String(error));
  process.exit(1);
});
