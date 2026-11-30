"use strict";

/* Ferramentas offline do operador (G-1113, G-1114, G-1115).
 * Nada aqui faz requisições: datas vêm de Intl/Date, sub-redes de aritmética
 * inteira (BigInt) e JSON é apenas analisado e desenhado no navegador.
 * A lógica pura também é exportada para Node, para verificação sem navegador.
 */

(function () {
  const G = typeof window !== "undefined" ? (window.GARBAGE = window.GARBAGE || {}) : {};
  const BILLION = 1000000000n;
  const MAX128 = (1n << 128n) - 1n;
  const MAX_JSON_NODES = 3000;
  const MAX_JSON_DEPTH = 32;
  const MAX_FILE_BYTES = 5 * 1024 * 1024;

  function floorDiv(a, b) {
    let quotient = a / b;
    if (a % b !== 0n && (a < 0n) !== (b < 0n)) quotient -= 1n;
    return quotient;
  }

  function groupDigits(value) {
    return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, " ");
  }

  function pad(value, length) {
    return String(value).padStart(length, "0");
  }

  /* ---------------------------------------------------------------- */
  /* G-1113 — conversor de timestamp                                  */
  /* ---------------------------------------------------------------- */

  const UNITS = {
    s: { label: "segundos", nanos: 1000000000n },
    ms: { label: "milissegundos", nanos: 1000000n },
    us: { label: "microssegundos", nanos: 1000n },
    ns: { label: "nanossegundos", nanos: 1n },
  };
  const ZONE_NAMES = [
    "UTC",
    "America/Sao_Paulo",
    "America/New_York",
    "Europe/London",
    "Europe/Berlin",
    "Asia/Tokyo",
    "Australia/Sydney",
  ];

  function detectUnit(digits) {
    if (digits <= 10) return "s";
    if (digits <= 13) return "ms";
    if (digits <= 16) return "us";
    return "ns";
  }

  function localZone() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "fuso local";
    } catch {
      return "fuso local";
    }
  }

  function zonePreview(dateMs, zone) {
    const date = new Date(dateMs);
    const base = {
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
    };
    function parts(extra) {
      try {
        return new Intl.DateTimeFormat("pt-BR", { ...base, ...extra, timeZone: zone || undefined }).formatToParts(date);
      } catch {
        return null;
      }
    }
    const formatted =
      parts({ fractionalSecondDigits: 3, timeZoneName: "shortOffset" }) ||
      parts({ fractionalSecondDigits: 3, timeZoneName: "short" }) ||
      parts({ timeZoneName: "short" });
    if (!formatted) return null;
    const name = formatted.find((part) => part.type === "timeZoneName");
    return {
      zone: zone || "Local",
      label: zone || `${localZone()} (local)`,
      value: formatted.map((part) => part.value).join(""),
      offset: name ? name.value : "",
    };
  }

  const timestamp = {
    units: UNITS,

    /* Prévia de fusos encontrada apenas no ICU do navegador. */
    zones(dateMs) {
      return [null, ...ZONE_NAMES].map((zone) => zonePreview(dateMs, zone)).filter(Boolean);
    },

    /* Converte epoch (s/ms/us/ns) ou ISO 8601 mantendo a fração em BigInt. */
    convert(rawInput, options = {}) {
      const input = String(rawInput === null || rawInput === undefined ? "" : rawInput).trim();
      const warnings = [];
      if (!input) return { ok: false, error: "Informe um timestamp numérico ou uma data ISO 8601." };

      let nanos;
      let source;
      let unitUsed = null;
      if (/^[+-]?\d+(?:\.\d+)?$/.test(input)) {
        const match = /^([+-]?)(\d+)(?:\.(\d+))?$/.exec(input);
        const significant = match[2].replace(/^0+/, "") || "0";
        const unit = !options.unit || options.unit === "auto" ? detectUnit(significant.length) : options.unit;
        if (!UNITS[unit]) return { ok: false, error: `Unidade desconhecida: ${unit}.` };
        unitUsed = unit;
        const fullFraction = match[3] || "";
        const fraction = fullFraction.slice(0, 30);
        if (fullFraction.length > fraction.length) warnings.push("Fração limitada a 30 casas para evitar contas excessivas.");
        if (fraction.length > 9) warnings.push("A fração tem mais de 9 casas: apenas nanossegundos são preservados.");
        const sign = match[1] === "-" ? -1n : 1n;
        const denominator = 10n ** BigInt(fraction.length || 1);
        const numerator = BigInt(match[2]) * denominator + (fraction ? BigInt(fraction) : 0n);
        nanos = sign * ((numerator * UNITS[unit].nanos) / denominator);
        source = "epoch";
      } else {
        const date = new Date(input);
        if (Number.isNaN(date.getTime())) {
          return { ok: false, error: "Valor não reconhecido. Use epoch numérico ou ISO 8601 (ex.: 2026-11-29T18:54:32Z)." };
        }
        nanos = BigInt(date.getTime()) * 1000000n;
        source = "iso";
        warnings.push("Texto ISO 8601 interpretado com precisão de milissegundos.");
        if (!/[zZ]|[+-]\d{2}:?\d{2}$/.test(input)) {
          warnings.push("Sem fuso explícito, o texto é interpretado no fuso local do navegador.");
        }
      }

      const seconds = floorDiv(nanos, BILLION);
      const remainder = nanos - seconds * BILLION;
      const millis = floorDiv(nanos, 1000000n);
      const dateMs = Number(millis);
      const inRange = dateMs >= -8640000000000000 && dateMs <= 8640000000000000;
      const magnitude = nanos < 0n ? -nanos : nanos;
      if (magnitude > 9007199254740991n && source === "epoch" && unitUsed !== "ms") {
        warnings.push("Valor acima de 2^53: os campos exatos em BigInt são confiáveis; o navegador trabalha com números de 53 bits.");
      }
      if (remainder % 1000000n !== 0n) {
        warnings.push("Há fração abaixo de 1 ms: a prévia mostra milissegundos; os campos exatos preservam a fração.");
      }
      const date = inRange ? new Date(dateMs) : null;
      return {
        ok: true,
        source,
        unitUsed,
        input,
        utc: date ? date.toISOString() : null,
        local: date ? date.toString() : null,
        epoch: {
          seconds: seconds.toString(),
          millis: millis.toString(),
          micros: floorDiv(nanos, 1000n).toString(),
          nanos: nanos.toString(),
          fraction: pad(remainder, 9),
        },
        dateMs,
        inRange,
        warnings,
        previews: date ? timestamp.zones(dateMs) : [],
      };
    },
  };

  /* ---------------------------------------------------------------- */
  /* G-1114 — calculadora de sub-redes                                 */
  /* ---------------------------------------------------------------- */

  function parseIPv4(text) {
    const parts = String(text).trim().split(".");
    if (parts.length !== 4) throw new Error("IPv4 deve ter 4 octetos (ex.: 192.168.1.10).");
    let value = 0;
    for (const part of parts) {
      if (!/^\d{1,3}$/.test(part)) throw new Error(`Octeto inválido: "${part}".`);
      const octet = Number(part);
      if (octet > 255) throw new Error(`Octeto fora da faixa: "${part}".`);
      value = ((value << 8) + octet) >>> 0;
    }
    return value;
  }

  function formatIPv4(value) {
    return [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join(".");
  }

  function bitsIPv4(value) {
    return value.toString(2).padStart(32, "0").replace(/(.{4})(?=.)/g, "$1 ");
  }

  function readPrefix(text, max) {
    const token = String(text).trim();
    if (!/^\d{1,3}$/.test(token)) throw new Error("Prefixo inválido: use um número inteiro.");
    const prefix = Number(token);
    if (prefix > max) throw new Error(`Prefixo fora da faixa (0–${max}).`);
    return prefix;
  }

  function splitNetwork(input, max, parser) {
    const raw = String(input === null || input === undefined ? "" : input).trim();
    if (!raw) throw new Error("Informe um endereço ou bloco em notação CIDR.");
    const slash = raw.indexOf("/");
    const addressText = slash === -1 ? raw : raw.slice(0, slash);
    const prefix = slash === -1 ? max : readPrefix(raw.slice(slash + 1), max);
    return { address: parser(addressText), prefix, assumedHost: slash === -1 };
  }

  function scopeIPv4(value) {
    const a = (value >>> 24) & 255;
    const b = (value >>> 16) & 255;
    if (a === 127) return "Loopback";
    if (a === 10) return "Privado (RFC 1918)";
    if (a === 172 && b >= 16 && b <= 31) return "Privado (RFC 1918)";
    if (a === 192 && b === 168) return "Privado (RFC 1918)";
    if (a === 100 && b >= 64 && b <= 127) return "CGNAT (RFC 6598)";
    if (a === 169 && b === 254) return "Link-local";
    if (a >= 224 && a <= 239) return "Multicast";
    if (a >= 240) return "Reservado";
    if (a === 0) return "Rede atual (não utilizável)";
    return "Público (global)";
  }

  function parseIPv6(rawText) {
    let text = String(rawText).trim();
    if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1);
    if (text.includes("%")) throw new Error("Identificadores de zona (%) não são suportados.");
    if (!text) throw new Error("Informe um endereço IPv6.");

    /* IPv4 embutido nos últimos 32 bits: ::ffff:192.0.2.1 */
    if (text.includes(".")) {
      const colon = text.lastIndexOf(":");
      if (colon < 0) throw new Error("Endereço IPv6 inválido.");
      const embedded = parseIPv4(text.slice(colon + 1));
      text = `${text.slice(0, colon + 1)}${(embedded >>> 16).toString(16)}:${(embedded & 0xffff).toString(16)}`;
    }

    const pieces = text.split("::");
    if (pieces.length > 2) throw new Error("Endereço IPv6 inválido: '::' só pode aparecer uma vez.");
    let groups;
    if (pieces.length === 2) {
      const left = pieces[0] ? pieces[0].split(":") : [];
      const right = pieces[1] ? pieces[1].split(":") : [];
      const missing = 8 - left.length - right.length;
      if (missing < 1) throw new Error("Endereço IPv6 inválido: grupos demais.");
      groups = [...left, ...new Array(missing).fill("0"), ...right];
    } else {
      groups = text.split(":");
      if (groups.length !== 8) throw new Error("Endereço IPv6 inválido: use 8 grupos ou '::'.");
    }
    let value = 0n;
    for (const group of groups) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(group)) throw new Error(`Grupo IPv6 inválido: "${group}".`);
      value = (value << 16n) | BigInt(`0x${group}`);
    }
    return value;
  }

  function groupsIPv6(value) {
    const groups = [];
    for (let shift = 112n; shift >= 0n; shift -= 16n) {
      groups.push(Number((value >> shift) & 0xffffn).toString(16));
    }
    return groups;
  }

  function formatIPv6(value) {
    const groups = groupsIPv6(value);
    let bestStart = -1;
    let bestLength = 0;
    let start = -1;
    for (let index = 0; index < groups.length; index += 1) {
      if (groups[index] === "0") {
        if (start < 0) start = index;
        const length = index - start + 1;
        if (length > bestLength) {
          bestLength = length;
          bestStart = start;
        }
      } else {
        start = -1;
      }
    }
    if (bestLength < 2) return groups.join(":");
    const left = groups.slice(0, bestStart).join(":");
    const right = groups.slice(bestStart + bestLength).join(":");
    return `${left}::${right}`;
  }

  function expandIPv6(value) {
    return groupsIPv6(value).map((group) => pad(group, 4)).join(":");
  }

  function scopeIPv6(value) {
    if (value === 0n) return "Não especificado (::)";
    if (value === 1n) return "Loopback (::1)";
    if ((value >> 118n) === 0x3fan) return "Link-local (fe80::/10)";
    if ((value >> 121n) === 0x7en) return "Unique local (fc00::/7)";
    if ((value >> 120n) === 0xffn) return "Multicast (ff00::/8)";
    if ((value >> 96n) === 0x20010db8n) return "Documentação (2001:db8::/32)";
    return "Global (público)";
  }

  const subnet = {
    parseIPv4,
    parseIPv6,
    formatIPv4,
    formatIPv6,

    /* Bloco IPv4: máscara, wildcard, intervalo de hosts e escopo. */
    ipv4(input) {
      const { address, prefix, assumedHost } = splitNetwork(input, 32, parseIPv4);
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const network = (address & mask) >>> 0;
      const last = (network | (~mask >>> 0)) >>> 0;
      const total = 2 ** (32 - prefix);
      const first = prefix >= 31 ? network : ((network + 1) >>> 0);
      const lastUsable = prefix >= 31 ? last : ((last - 1) >>> 0);
      const notes = [];
      if (assumedHost) notes.push("Sem prefixo: assumido /32 (um único endereço).");
      if (prefix >= 31) notes.push("Em /31 e /32 não há rede/broadcast reservados.");
      return {
        family: "IPv4",
        input: String(input).trim(),
        address: formatIPv4(address),
        prefix: String(prefix),
        mask: formatIPv4(mask),
        wildcard: formatIPv4(~mask >>> 0),
        network: formatIPv4(network),
        first: formatIPv4(first),
        last: formatIPv4(lastUsable),
        broadcast: formatIPv4(last),
        total: groupDigits(total),
        usable: groupDigits(prefix >= 31 ? total : total - 2),
        scope: scopeIPv4(network),
        binary: { address: bitsIPv4(address), mask: bitsIPv4(mask) },
        notes,
      };
    },

    /* Bloco IPv6: mesma aritmética em 128 bits, sem broadcast. */
    ipv6(input) {
      const raw = String(input === null || input === undefined ? "" : input).trim();
      if (!raw) throw new Error("Informe um endereço ou bloco IPv6.");
      const slash = raw.indexOf("/");
      const address = parseIPv6(slash === -1 ? raw : raw.slice(0, slash));
      const prefix = slash === -1 ? 128 : readPrefix(raw.slice(slash + 1), 128);
      const hostBits = 128n - BigInt(prefix);
      const hostMask = (1n << hostBits) - 1n;
      const mask = MAX128 ^ hostMask;
      const network = address & mask;
      const last = network | hostMask;
      const first = prefix >= 127 ? network : network + 1n;
      const lastUsable = prefix >= 127 ? last : last - 1n;
      const notes = ["IPv6 não tem broadcast: o último endereço é apenas o fim do bloco."];
      if (slash === -1) notes.push("Sem prefixo: assumido /128 (um único endereço).");
      return {
        family: "IPv6",
        input: raw,
        address: formatIPv6(address),
        expanded: expandIPv6(address),
        prefix: String(prefix),
        mask: formatIPv6(mask),
        network: formatIPv6(network),
        first: formatIPv6(first),
        last: formatIPv6(lastUsable),
        total: groupDigits(1n << hostBits),
        scope: scopeIPv6(network),
        notes,
      };
    },
  };

  /* ---------------------------------------------------------------- */
  /* G-1115 — visualizador de JSON                                    */
  /* ---------------------------------------------------------------- */

  const json = {
    MAX_NODES: MAX_JSON_NODES,

    parse(text) {
      const source = String(text === null || text === undefined ? "" : text);
      if (!source.trim()) throw new Error("Cole um JSON ou carregue um arquivo local.");
      try {
        return JSON.parse(source);
      } catch (error) {
        throw new Error(`JSON inválido: ${error.message}`);
      }
    },

    /* Chave com caracteres especiais usa notação entre colchetes. */
    pathSegment(key) {
      return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? `.${key}` : `[${JSON.stringify(key)}]`;
    },

    primitiveText(value) {
      if (value === null) return "null";
      if (typeof value === "string") return value;
      return String(value);
    },

    /* Árvore achatada em modelo, já filtrada, com caminhos e contagens. */
    index(root, query = "") {
      const needle = String(query || "").trim().toLocaleLowerCase("pt-BR");
      const nodes = [];
      let truncated = false;
      const matches = (text) => needle !== "" && String(text).toLocaleLowerCase("pt-BR").includes(needle);

      function make(key, value, path, depth) {
        if (nodes.length >= MAX_JSON_NODES || depth > MAX_JSON_DEPTH) {
          truncated = true;
          return null;
        }
        const kind = Array.isArray(value) ? "array" : value && typeof value === "object" ? "object" : "leaf";
        const node = { key, value, path, depth, kind, children: [], match: false, descendantMatch: false, visible: true, open: false };
        nodes.push(node);
        if (kind === "array") {
          value.forEach((child, position) => {
            const built = make(String(position), child, `${path}[${position}]`, depth + 1);
            if (built) node.children.push(built);
          });
        } else if (kind === "object") {
          for (const [childKey, child] of Object.entries(value)) {
            const built = make(childKey, child, path + json.pathSegment(childKey), depth + 1);
            if (built) node.children.push(built);
          }
        }
        return node;
      }

      const roots = [];
      if (Array.isArray(root)) {
        root.forEach((child, position) => {
          const built = make(String(position), child, `$[${position}]`, 0);
          if (built) roots.push(built);
        });
      } else if (root && typeof root === "object") {
        for (const [key, value] of Object.entries(root)) {
          const built = make(key, value, "$" + json.pathSegment(key), 0);
          if (built) roots.push(built);
        }
      } else {
        const built = make("valor", root, "$", 0);
        if (built) roots.push(built);
      }

      let matchCount = 0;
      function mark(node) {
        const self = matches(node.key) || (node.kind === "leaf" && matches(json.primitiveText(node.value)));
        if (self) matchCount += 1;
        let childMatch = false;
        for (const child of node.children) childMatch = mark(child) || childMatch;
        node.match = self;
        node.descendantMatch = self || childMatch;
        node.visible = !needle || node.descendantMatch;
        node.open = needle ? node.descendantMatch : node.depth < 1;
        return node.descendantMatch;
      }
      roots.forEach(mark);
      return { roots, stats: { total: nodes.length, matches: matchCount, truncated } };
    },
  };

  /* ---------------------------------------------------------------- */
  /* helpers de interface                                              */
  /* ---------------------------------------------------------------- */

  async function copyText(text) {
    const value = String(text === null || text === undefined ? "" : text);
    try {
      if (
        typeof navigator !== "undefined" && navigator.clipboard &&
        typeof window !== "undefined" && window.isSecureContext
      ) {
        await navigator.clipboard.writeText(value);
        return true;
      }
    } catch {
      /* navegador sem permissão: tenta o caminho antigo abaixo */
    }
    let area = null;
    try {
      area = document.createElement("textarea");
      area.value = value;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.append(area);
      area.select();
      return Boolean(document.execCommand("copy"));
    } catch {
      return false;
    } finally {
      /* execCommand pode lançar: nunca deixe o textarea oculto no DOM. */
      area?.remove();
    }
  }

  function copyButton(text, label, ariaLabel) {
    return G.el(
      "button",
      {
        class: "button button-secondary button-small tool-copy",
        type: "button",
        title: ariaLabel,
        "aria-label": ariaLabel,
        onClick: async () => {
          const copied = await copyText(text);
          if (G.toast) {
            G.toast(copied ? "Copiado para a área de transferência." : "Não foi possível copiar; selecione o texto manualmente.", copied ? "success" : "error");
          }
        },
      },
      label,
    );
  }

  function resultRow(label, value) {
    return G.el(
      "div",
      { class: "tool-result-row" },
      G.el("span", { class: "tool-result-label" }, label),
      G.el("code", { class: "tool-result-code" }, value),
      copyButton(value, "Copiar", `Copiar ${label}`),
    );
  }

  function hint(text) {
    return G.el("p", { class: "tool-hint" }, text);
  }

  /* ---------------------------------------------------------------- */
  /* G-1113 — tela                                                     */
  /* ---------------------------------------------------------------- */

  function renderTimestamp(root) {
    const input = G.el("input", {
      class: "input", type: "text", id: "tool-ts-input", autocomplete: "off", spellcheck: "false",
      placeholder: "1700000000 ou 2026-11-29T18:54:32Z", "aria-describedby": "tool-ts-hint",
    });
    const unit = G.el("select", { class: "input", id: "tool-ts-unit", "aria-label": "Unidade do timestamp" });
    for (const [value, label] of [["auto", "Automática"], ["s", "Segundos (s)"], ["ms", "Milissegundos (ms)"], ["us", "Microssegundos (µs)"], ["ns", "Nanossegundos (ns)"]]) {
      unit.append(G.el("option", { value }, label));
    }
    const output = G.el("div", { class: "tool-output" });

    function run(event) {
      if (event) event.preventDefault();
      const result = timestamp.convert(input.value, { unit: unit.value });
      if (!result.ok) {
        output.replaceChildren(G.inlineError(result.error));
        return;
      }
      const rows = [
        ["UTC (ISO 8601)", result.utc],
        ["Horário local", result.local],
        ["Epoch em segundos", result.epoch.seconds],
        ["Epoch em milissegundos", result.epoch.millis],
        ["Epoch em microssegundos", result.epoch.micros],
        ["Epoch em nanossegundos", result.epoch.nanos],
        ["Fração do segundo (ns)", result.epoch.fraction],
      ];
      const blocks = [
        G.panel(
          { eyebrow: "RESULTADO", title: "Conversão exata", caption: result.source === "epoch" ? `Entrada: ${result.unitUsed}` : "Entrada: ISO 8601" },
          G.el("div", { class: "tool-result-list" }, ...rows.filter((row) => row[1]).map((row) => resultRow(row[0], row[1]))),
          ...result.warnings.map((warning) => G.el("p", { class: "tool-warning", role: "status" }, warning)),
        ),
        G.panel(
          { eyebrow: "FUSOS", title: "Prévia por timezone", caption: "Intl local" },
          result.inRange
            ? G.table({
                columns: [
                  { label: "ZONA", render: (row) => G.el("span", { class: "tool-preview-zone" }, row.label) },
                  { label: "DATA E HORA", render: (row) => row.value },
                  { label: "DESLOCAMENTO", render: (row) => row.offset },
                  { label: "AÇÃO", render: (row) => copyButton(row.value, "Copiar", `Copiar horário em ${row.label}`) },
                ],
                rows: result.previews,
                emptyMessage: "Nenhum fuso disponível neste navegador.",
              })
            : G.el("p", { class: "tool-warning", role: "status" }, "Data fora da faixa suportada por Date; apenas os valores exatos em BigInt são exibidos."),
        ),
        G.panel(
          { eyebrow: "NOTA", title: "Precisão" },
          hint("A unidade automática usa a quantidade de dígitos (≤10 s, 11–13 ms, 14–16 µs, ≥17 ns). A conversão é feita no navegador com BigInt; os fusos vêm dos dados ICU locais. Nenhuma rede é consultada."),
        ),
      ];
      output.replaceChildren(...blocks);
    }

    root.replaceChildren(
      G.pageHeader({ title: "Conversor de timestamp" }),
      G.panel(
        { eyebrow: "ENTRADA", title: "Valor" },
        G.el(
          "form",
          { class: "tool-form", onSubmit: run },
          G.el("div", { class: "tool-row" },
            G.el("label", { class: "field", for: "tool-ts-input" }, G.el("span", {}, "Timestamp ou data ISO 8601"), input),
            G.el("label", { class: "field", for: "tool-ts-unit" }, G.el("span", {}, "Unidade"), unit),
          ),
          G.el("div", { class: "tool-actions" },
            G.el("button", { class: "button button-primary", type: "submit" }, "Converter"),
            G.el("button", {
              class: "button button-secondary", type: "button",
              onClick: () => { input.value = String(Date.now()); unit.value = "ms"; run(); },
            }, "Usar agora"),
          ),
          G.el("p", { class: "tool-hint", id: "tool-ts-hint" }, "Exemplos: 1700000000 (s), 1700000000123 (ms), 2026-11-29T18:54:32Z. Datas sem fuso são lidas no horário local."),
        ),
      ),
      output,
    );
  }

  /* ---------------------------------------------------------------- */
  /* G-1114 — tela                                                     */
  /* ---------------------------------------------------------------- */

  function renderSubnet(root) {
    let family = "v4";
    const remembered = { v4: "192.168.10.42/24", v6: "2001:db8:1::42/64" };
    let addressInput = null;
    const tabsHost = G.el("div", { class: "tool-tabs" });
    const formHost = G.el("div");
    const output = G.el("div", { class: "tool-output" });

    function drawTabs() {
      tabsHost.replaceChildren(G.tabs({
        items: [{ key: "v4", label: "IPv4" }, { key: "v6", label: "IPv6" }],
        active: family,
        onSelect(key) {
          family = key;
          output.replaceChildren();
          drawTabs();
          drawForm();
        },
      }));
    }

    function drawForm() {
      addressInput = G.el("input", {
        class: "input", type: "text", id: "tool-subnet-input", autocomplete: "off", spellcheck: "false",
        placeholder: family === "v4" ? "192.168.10.42/24" : "2001:db8:1::42/64",
        "aria-describedby": "tool-subnet-hint",
      });
      addressInput.value = remembered[family];
      addressInput.addEventListener("input", () => { remembered[family] = addressInput.value; });
      formHost.replaceChildren(
        G.el(
          "form",
          { class: "tool-form", onSubmit: calculate },
          G.el("label", { class: "field", for: "tool-subnet-input" },
            G.el("span", {}, "Endereço ou bloco (CIDR)"), addressInput),
          G.el("div", { class: "tool-actions" },
            G.el("button", { class: "button button-primary", type: "submit" }, "Calcular"),
            G.el("button", {
              class: "button button-secondary", type: "button",
              onClick: () => { addressInput.value = family === "v4" ? "10.0.0.1/8" : "fe80::1/64"; remembered[family] = addressInput.value; calculate(); },
            }, "Exemplo"),
          ),
          G.el("p", { class: "tool-hint", id: "tool-subnet-hint" }, "Aceita IP com prefixo ou apenas o IP (assumido /32 em IPv4 e /128 em IPv6). Cálculo aritmético local; nenhum endereço é contatado."),
        ),
      );
    }

    function calculate(event) {
      if (event) event.preventDefault();
      let data;
      try {
        data = family === "v4" ? subnet.ipv4(addressInput.value) : subnet.ipv6(addressInput.value);
      } catch (error) {
        output.replaceChildren(G.inlineError(error.message));
        return;
      }
      const rows = family === "v4"
        ? [
            ["Endereço", data.address],
            ["Prefixo", `/${data.prefix}`],
            ["Máscara", data.mask],
            ["Wildcard", data.wildcard],
            ["Rede", data.network],
            ["Primeiro utilizável", data.first],
            ["Último utilizável", data.last],
            ["Broadcast", data.broadcast],
            ["Total de endereços", data.total],
            ["Utilizáveis", data.usable],
          ]
        : [
            ["Endereço (comprimido)", data.address],
            ["Endereço expandido", data.expanded],
            ["Prefixo", `/${data.prefix}`],
            ["Máscara", data.mask],
            ["Rede", data.network],
            ["Primeiro endereço", data.first],
            ["Último endereço", data.last],
            ["Total de endereços", data.total],
          ];
      const extra = family === "v4"
        ? G.el("details", { class: "tool-details" },
            G.el("summary", {}, "Representação binária"),
            G.el("pre", { class: "tool-mono" }, `Endereço: ${data.binary.address}\nMáscara:   ${data.binary.mask}`))
        : null;
      output.replaceChildren(
        G.panel(
          { eyebrow: "RESULTADO", title: `${data.family} · ${data.address}/${data.prefix}`, caption: data.scope },
          G.el("div", { class: "tool-result-list" }, ...rows.map((row) => resultRow(row[0], row[1]))),
          ...data.notes.map((note) => G.el("p", { class: "tool-hint", role: "status" }, note)),
          extra,
          hint("Escopo inferido por intervalos conhecidos (RFC 1918, fe80::/10 etc.); não é uma consulta a registros."),
        ),
      );
    }

    drawTabs();
    drawForm();
    root.replaceChildren(
      G.pageHeader({ title: "Calculadora de sub-redes" }),
      G.panel({ eyebrow: "ENTRADA", title: "Bloco de endereços" }, tabsHost, formHost),
      output,
    );
  }

  /* ---------------------------------------------------------------- */
  /* G-1115 — tela                                                     */
  /* ---------------------------------------------------------------- */

  const JSON_SAMPLE = JSON.stringify({
    caso: "exemplo-offline",
    timestamp: "2026-11-29T18:54:32Z",
    pools: [{ cidr: "192.168.10.0/24", ativo: true, tags: ["interno", "lab"] }],
    metricas: { total: 42, medio: 3.5, vazio: null },
  }, null, 2);

  function highlighted(text, active) {
    return active ? G.el("mark", { class: "tool-json-mark" }, text) : text;
  }

  function renderJsonNode(node, container) {
    if (!node.visible) return;
    if (node.kind !== "leaf") {
      const summary = G.el("summary", {},
        highlighted(String(node.key), node.match),
        G.el("span", { class: "tool-json-type" }, node.kind === "array" ? `[ ${node.value.length} ]` : `{ ${Object.keys(node.value).length} }`),
        copyButton(node.path, "Caminho", `Copiar caminho ${node.path}`),
      );
      const children = G.el("div", { class: "tool-json-children" });
      for (const child of node.children) renderJsonNode(child, children);
      container.append(G.el("details", { class: "tool-json-node", open: node.open }, summary, children));
      return;
    }
    const valueText = json.primitiveText(node.value);
    const valueClass = node.value === null ? "tool-json-null"
      : typeof node.value === "number" ? "tool-json-number"
      : typeof node.value === "boolean" ? "tool-json-boolean" : "tool-json-string";
    container.append(
      G.el("div", { class: "tool-json-leaf" },
        highlighted(String(node.key), node.match),
        G.el("span", { class: "tool-json-colon" }, ": "),
        G.el("span", { class: valueClass }, highlighted(valueText, node.match)),
        copyButton(node.path, "Caminho", `Copiar caminho ${node.path}`),
        copyButton(valueText, "Valor", `Copiar valor em ${node.path}`),
      ),
    );
  }

  function renderJsonTools(root) {
    const source = G.el("textarea", {
      class: "input tool-json-source", rows: "12", spellcheck: "false",
      "aria-label": "JSON de entrada", placeholder: '{ "exemplo": true }',
    });
    const fileInput = G.el("input", {
      class: "tool-file", type: "file", accept: "application/json,.json", "aria-label": "Carregar arquivo JSON local",
    });
    const filter = G.el("input", {
      class: "input", type: "search", disabled: true, autocomplete: "off",
      placeholder: "Filtrar chaves e valores…", "aria-label": "Filtrar chaves e valores",
    });
    const expandAll = G.el("button", { class: "button button-secondary button-small", type: "button", disabled: true }, "Expandir tudo");
    const collapseAll = G.el("button", { class: "button button-secondary button-small", type: "button", disabled: true }, "Recolher tudo");
    const copyAll = G.el("button", { class: "button button-secondary button-small", type: "button", disabled: true }, "Copiar JSON");
    const status = G.el("p", { class: "tool-hint", role: "status", "aria-live": "polite" }, "Cole um JSON ou carregue um arquivo local.");
    const messages = G.el("div", { class: "tool-messages" });
    const treeHost = G.el("div", { class: "tool-json-tree" });
    let parsed = null;

    function refresh() {
      if (parsed === null) return;
      const result = json.index(parsed, filter.value);
      treeHost.replaceChildren(...result.roots.map((node) => {
        const holder = G.el("div");
        renderJsonNode(node, holder);
        return holder;
      }));
      if (!result.roots.length) treeHost.replaceChildren(G.el("p", { class: "panel-empty" }, "O JSON não contém nós para exibir."));
      status.textContent = `${result.stats.total} nó(s) · ${result.stats.matches} correspondência(s) · caminhos no formato $.chave[0]`;
      messages.replaceChildren();
      if (result.stats.truncated) {
        messages.replaceChildren(G.el("p", { class: "tool-warning", role: "status" },
          `Árvore limitada a ${MAX_JSON_NODES} nós e ${MAX_JSON_DEPTH} níveis; o restante não foi exibido.`));
      }
    }

    function enableTools(enabled) {
      filter.disabled = !enabled;
      expandAll.disabled = !enabled;
      collapseAll.disabled = !enabled;
      copyAll.disabled = !enabled;
    }

    function analyze(event) {
      if (event) event.preventDefault();
      try {
        parsed = json.parse(source.value);
      } catch (error) {
        parsed = null;
        treeHost.replaceChildren();
        status.textContent = "Nenhum JSON analisado.";
        messages.replaceChildren(G.inlineError(error.message));
        enableTools(false);
        return;
      }
      /* Um documento novo começa sem filtro: um filtro antigo deixaria a
         árvore vazia sem explicação ao carregar outro arquivo. */
      filter.value = "";
      enableTools(true);
      refresh();
    }

    filter.addEventListener("input", refresh);
    expandAll.addEventListener("click", () => {
      treeHost.querySelectorAll("details.tool-json-node").forEach((node) => { node.open = true; });
    });
    collapseAll.addEventListener("click", () => {
      treeHost.querySelectorAll("details.tool-json-node").forEach((node) => { node.open = false; });
    });
    copyAll.addEventListener("click", async () => {
      if (parsed === null) return;
      const copied = await copyText(JSON.stringify(parsed, null, 2));
      if (G.toast) G.toast(copied ? "JSON copiado." : "Não foi possível copiar; selecione o texto manualmente.", copied ? "success" : "error");
    });
    fileInput.addEventListener("change", async () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      if (file.size > MAX_FILE_BYTES) {
        messages.replaceChildren(G.inlineError("Arquivo maior que 5 MB; use um JSON menor."));
        return;
      }
      try {
        const text = typeof file.text === "function"
          ? await file.text()
          : await new Promise((resolve, reject) => {
              const reader = new FileReader();
              reader.onload = () => resolve(reader.result);
              reader.onerror = () => reject(reader.error);
              reader.readAsText(file);
            });
        source.value = text;
        analyze();
      } catch (error) {
        messages.replaceChildren(G.inlineError(`Não foi possível ler o arquivo: ${error.message}`));
      }
    });

    root.replaceChildren(
      G.pageHeader({ title: "Visualizador de JSON" }),
      G.panel(
        { eyebrow: "ENTRADA", title: "JSON" },
        G.el("form", { class: "tool-form", onSubmit: analyze },
          G.el("label", { class: "field" }, G.el("span", {}, "Texto JSON"), source),
          G.el("div", { class: "tool-actions" },
            G.el("button", { class: "button button-primary", type: "submit" }, "Analisar"),
            G.el("button", {
              class: "button button-secondary", type: "button",
              onClick: () => { source.value = JSON_SAMPLE; analyze(); },
            }, "Carregar exemplo"),
            fileInput,
          ),
        ),
      ),
      G.panel(
        { eyebrow: "EXPLORAÇÃO", title: "Árvore e caminhos" },
        G.el("div", { class: "tool-row" },
          G.el("label", { class: "field" }, G.el("span", {}, "Filtro"), filter),
          G.el("div", { class: "tool-actions tool-filter-actions" }, expandAll, collapseAll, copyAll),
        ),
        status,
        messages,
        treeHost,
        hint("Cada nó expõe o caminho em notação $ ($.chave[0][\"chave com espaço\"]). Botões “Caminho” e “Valor” copiam sem sair da página; arquivos são lidos localmente."),
      ),
    );
  }

  /* ---------------------------------------------------------------- */
  /* namespace público                                                 */
  /* ---------------------------------------------------------------- */

  const tools = { timestamp, subnet, json, copyText };
  G.tools = tools;
  if (G.views) {
    G.views.toolsTimestamp = renderTimestamp;
    G.views.toolsSubnet = renderSubnet;
    G.views.toolsJson = renderJsonTools;
  }
  if (typeof module !== "undefined" && module.exports) module.exports = tools;
})();
