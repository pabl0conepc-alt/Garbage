"use strict";

/* Tela Firmware — partições e strings de uma imagem escolhida pelo analista.
 * A imagem vai em base64 no corpo; nada é descompactado, montado ou
 * executado. A fábrica está em views-offline-domain.js. */

(function () {
  const G = window.GARBAGE;
  G.views = G.views || {};
  G.views.firmware = G.offlineDomainView({
    title: "Firmware",
    caption: "Somente leitura; nada é descompactado nem executado",
    inputLabel: "Imagem de firmware",
    binary: true,
    missingMessage: "Escolha uma imagem de firmware (até 4,4 MiB).",
    routes: Object.freeze({
      inventory: "/api/firmware/inventory",
      validate: "/api/firmware/validate",
      classify: "/api/firmware/classify",
      correlate: "/api/firmware/correlate",
      explain: "/api/firmware/explain",
      exported: "/api/firmware/export",
      report: "/api/firmware/report",
      index: "/api/firmware/index",
      integrity: "/api/firmware/integrity",
      compare: "/api/firmware/compare",
      changes: "/api/firmware/detect-changes",
      track: "/api/firmware/track",
    }),
  });
})();
