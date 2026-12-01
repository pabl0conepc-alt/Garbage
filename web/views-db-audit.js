"use strict";

/* Tela Auditoria de banco — export de consultas de catálogo (colunas,
 * privilégios, papéis, sqlite_master) colado pelo analista. Nenhum banco é
 * contatado; dados de colunas nunca são lidos.
 * A fábrica está em views-offline-domain.js. */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  G.views.dbAudit = G.offlineDomainView({
    title: "Auditoria de banco",
    caption: "Somente leitura; nenhum banco é contatado",
    inputLabel: "Export do catálogo",
    placeholder: "{\"columns\": [...], \"table_privileges\": [...], \"roles\": [...]} ou {\"sqlite_master\": [...]}",
    missingMessage: "Cole o export JSON das consultas de catálogo.",
    routes: Object.freeze({
      inventory: "/api/db-audit/inventory",
      validate: "/api/db-audit/validate",
      classify: "/api/db-audit/classify",
      correlate: "/api/db-audit/correlate",
      explain: "/api/db-audit/explain",
      exported: "/api/db-audit/export",
      report: "/api/db-audit/report",
      index: "/api/db-audit/index",
      integrity: "/api/db-audit/integrity",
      compare: "/api/db-audit/compare",
      changes: "/api/db-audit/detect-changes",
      track: "/api/db-audit/track",
    }),
  });
})();
