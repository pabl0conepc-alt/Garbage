"use strict";

/* Tela Inventário de endpoints — exports osquery/Fleet colados pelo analista.
 * Nenhum host é contatado; o servidor nunca abre um caminho.
 * A fábrica está em views-offline-domain.js. */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  G.views.endpoint = G.offlineDomainView({
    title: "Inventário de endpoints",
    caption: "Somente leitura; nenhum host é contatado",
    inputLabel: "Export de endpoints",
    placeholder: "{\"hosts\": [...]} do Fleet, {\"tables\": {...}} do osqueryi ou log JSON Lines do osqueryd",
    missingMessage: "Cole um export do osquery ou do Fleet.",
    routes: Object.freeze({
      inventory: "/api/endpoint/inventory",
      validate: "/api/endpoint/validate",
      classify: "/api/endpoint/classify",
      correlate: "/api/endpoint/correlate",
      explain: "/api/endpoint/explain",
      exported: "/api/endpoint/export",
      report: "/api/endpoint/report",
      index: "/api/endpoint/index",
      integrity: "/api/endpoint/integrity",
      compare: "/api/endpoint/compare",
      changes: "/api/endpoint/detect-changes",
      track: "/api/endpoint/track",
    }),
  });
})();
