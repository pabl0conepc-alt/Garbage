"use strict";

/* Catálogo centralizado de rótulos/usos em pt-BR das telas locais.
 *
 * JS clássico (IIFE), sem módulos, sem CDN, sem fetch e sem tradução
 * automática. Este arquivo não altera nenhuma view existente: apenas
 * registra G.I18N, G.t(chave, params) e os utilitários de auditoria em
 * G.i18n. A integração gradual está documentada em docs/UI_I18N.md.
 *
 * O namespace é window.GARBAGE (o mesmo de app.js). Usamos root em vez de
 * uma declaração `const G` global para não colidir com a de app.js e para
 * funcionar tanto antes como depois dele, e também em Node (testes).
 */

(function (root) {
  "use strict";

  const DEFAULT_LOCALE = "pt-BR";

  /* Chaves em árvore, separadas por ponto. Textos entre {chaves} são
     preenchidos por params; arrays de duas posições são plural por
     params.count (índice 0 para 1, índice 1 para 0 ou > 1). */
  const catalog = {
    "pt-BR": {
      utilities: {
        nav: {
          areaTools: "Ferramentas",
          areaSettings: "Configurações",
          ops: "Operações e auditoria",
          opsTab: "Operações",
          toolsTimestamp: "Conversor de timestamp",
          toolsTimestampTab: "Timestamp",
          toolsSubnet: "Calculadora de sub-redes",
          toolsSubnetTab: "Sub-redes",
          toolsJson: "Visualizador de JSON",
          toolsJsonTab: "JSON",
          hexview: "Visualizador hexadecimal",
          hexviewTab: "Hex",
          a11y: "Acessibilidade",
          a11yTab: "Acessibilidade",
        },
        action: {
          refresh: "Atualizar",
          cancel: "Cancelar",
          copy: "Copiar",
          search: "Buscar",
          view: "Ver",
          open: "Abrir",
        },
        status: {
          loading: "Carregando…",
          loadingRuns: "Carregando execuções…",
          loadingPushes: "Carregando envios…",
          loadingAttack: "Preparando busca…",
          loadingEvidence: "Carregando evidências…",
          loadingChecks: "Carregando verificações…",
          searching: "Buscando…",
          ready: "Pronto",
        },
        empty: {
          dash: "—",
          selectCase: "Selecione um caso.",
          noRuns: "Nenhuma execução registrada.",
          noPushes: "Este caso ainda não foi enviado a plataformas CTI.",
          openCase: "Abra um caso para consultar seus envios.",
          typeToSearch: "Digite um ID ou nome para buscar no catálogo carregado.",
          noCatalogMatch: "Nada encontrado no catálogo carregado.",
          selectImage: "Selecione uma imagem para ver a prévia.",
          noImages: "Nenhuma evidência de imagem com arquivo armazenado.",
          noChecks: "Nenhuma verificação ao vivo registrada.",
          selectCheck: "Selecione uma verificação",
          noFile: "Nenhum arquivo carregado.",
          noSelection: "Nenhuma posição selecionada.",
          noJsonParsed: "Nenhum JSON analisado.",
          noJsonNodes: "O JSON não contém nós para exibir.",
        },
        copy: {
          success: "Copiado para a área de transferência.",
          failure: "Não foi possível copiar; selecione o texto manualmente.",
          path: "Caminho",
          value: "Valor",
          pathAria: "Copiar caminho {path}",
          valueAria: "Copiar valor em {path}",
          labelAria: "Copiar {label}",
        },
        notice: {
          localOnly: "Somente local — os dados permanecem nesta máquina.",
          noNetwork: "Nenhuma rede é consultada.",
          localFile: "O arquivo é lido nesta máquina; nada é enviado.",
          noExternalLookup: "Não é uma consulta a registros externos.",
        },
        error: {
          wrapped: "Erro: {message}",
        },
      },

      ops: {
        title: "Operações e auditoria",
        lead: "Entradas para recursos do backend que não tinham tela: cancelar consultas em andamento, consultar o histórico de envios a MISP/OpenCTI, buscar no catálogo MITRE ATT&CK, pré-visualizar evidências de imagem e inspecionar verificações ao vivo. Nada aqui contata terceiros; os dados vêm do workspace local.",
        sections: {
          intel: { eyebrow: "INTELIGÊNCIA", title: "Execuções em andamento", caption: "Pesquisa multifonte" },
          cti: { eyebrow: "CTI", title: "Histórico de envios", caption: "MISP e OpenCTI" },
          threats: { eyebrow: "AMEAÇAS", title: "Busca no catálogo ATT&CK", caption: "Técnicas e objetos" },
          evidence: { eyebrow: "EVIDÊNCIAS", title: "Prévia de imagens", caption: "Somente arquivos armazenados" },
          preservation: { eyebrow: "PRESERVAÇÃO", title: "Detalhe da verificação ao vivo", caption: "Cadeia de redirecionamentos" },
        },
        runs: {
          columns: { artifact: "ARTEFATO", type: "TIPO", status: "STATUS", start: "INÍCIO", action: "AÇÃO" },
          cancel: "Cancelar",
          running: ["{count} execução em andamento.", "{count} execuções em andamento."],
          cancelHint: "Cancelar marca as fontes que ainda não responderam como canceladas.",
          confirmTitle: "Cancelar esta consulta?",
          confirmMessage: "A execução de {value} será encerrada. Os resultados já recebidos permanecem no registro.",
          confirmLabel: "Cancelar execução",
          cancelled: "Execução cancelada.",
        },
        cti: {
          selectAria: "Caso para consultar envios CTI",
          columns: { platform: "PLATAFORMA", remoteId: "ID REMOTO", objects: "OBJETOS", when: "QUANDO", link: "LINK" },
        },
        attack: {
          placeholder: "Ex.: T1059, phishing, credential",
          searchAria: "Buscar técnicas e objetos no catálogo ATT&CK",
          columns: { id: "ID", name: "NOME", type: "TIPO", detail: "DETALHE" },
          detail: {
            id: "ID",
            tactics: "Táticas",
            platforms: "Plataformas",
            description: "Descrição",
            reference: "Referência no MITRE ATT&CK",
          },
        },
        evidence: {
          columns: { title: "TÍTULO", case: "CASO", when: "QUANDO", preview: "PRÉVIA" },
          previewAlt: "Prévia da evidência {title}",
          previewError: "Não foi possível gerar a prévia desta evidência.",
        },
        checks: {
          selectAria: "Verificação ao vivo",
          columns: { url: "URL", finalUrl: "URL final", finalStatus: "Status final", when: "Quando", stopped: "Interrompido" },
          noResponse: "sem resposta",
          screenshotAlt: "Captura da página verificada",
          noScreenshot: "Esta verificação não tem captura de tela.",
        },
      },

      tools: {
        units: { s: "segundos", ms: "milissegundos", us: "microssegundos", ns: "nanossegundos" },
        timestamp: {
          title: "Conversor de timestamp",
          input: {
            eyebrow: "ENTRADA",
            title: "Valor",
            label: "Timestamp ou data ISO 8601",
            unitLabel: "Unidade",
            unitAria: "Unidade do timestamp",
            placeholder: "1700000000 ou 2026-11-29T18:54:32Z",
            hint: "Exemplos: 1700000000 (s), 1700000000123 (ms), 2026-11-29T18:54:32Z. Datas sem fuso são lidas no horário local.",
            units: {
              auto: "Automática",
              s: "Segundos (s)",
              ms: "Milissegundos (ms)",
              us: "Microssegundos (µs)",
              ns: "Nanossegundos (ns)",
            },
            convert: "Converter",
            useNow: "Usar agora",
          },
          result: {
            eyebrow: "RESULTADO",
            title: "Conversão exata",
            captionEpoch: "Entrada: {unit}",
            captionIso: "Entrada: ISO 8601",
            rows: {
              utc: "UTC (ISO 8601)",
              local: "Horário local",
              seconds: "Epoch em segundos",
              millis: "Epoch em milissegundos",
              micros: "Epoch em microssegundos",
              nanos: "Epoch em nanossegundos",
              fraction: "Fração do segundo (ns)",
            },
          },
          zones: {
            eyebrow: "FUSOS",
            title: "Prévia por timezone",
            caption: "Intl local",
            columns: { zone: "ZONA", date: "DATA E HORA", offset: "DESLOCAMENTO", action: "AÇÃO" },
            copyAria: "Copiar horário em {zone}",
            empty: "Nenhum fuso disponível neste navegador.",
            outOfRange: "Data fora da faixa suportada por Date; apenas os valores exatos em BigInt são exibidos.",
          },
          precision: {
            eyebrow: "NOTA",
            title: "Precisão",
            hint: "A unidade automática usa a quantidade de dígitos (≤10 s, 11–13 ms, 14–16 µs, ≥17 ns). A conversão é feita no navegador com BigInt; os fusos vêm dos dados ICU locais. Nenhuma rede é consultada.",
          },
          errors: {
            empty: "Informe um timestamp numérico ou uma data ISO 8601.",
            unknownUnit: "Unidade desconhecida: {unit}.",
            unrecognized: "Valor não reconhecido. Use epoch numérico ou ISO 8601 (ex.: 2026-11-29T18:54:32Z).",
          },
          warnings: {
            fractionLimit: "Fração limitada a 30 casas para evitar contas excessivas.",
            fractionNanos: "A fração tem mais de 9 casas: apenas nanossegundos são preservados.",
            isoMillis: "Texto ISO 8601 interpretado com precisão de milissegundos.",
            isoLocal: "Sem fuso explícito, o texto é interpretado no fuso local do navegador.",
            aboveSafeInteger: "Valor acima de 2^53: os campos exatos em BigInt são confiáveis; o navegador trabalha com números de 53 bits.",
            subMillisecond: "Há fração abaixo de 1 ms: a prévia mostra milissegundos; os campos exatos preservam a fração.",
          },
        },
        subnet: {
          title: "Calculadora de sub-redes",
          input: {
            eyebrow: "ENTRADA",
            title: "Bloco de endereços",
            label: "Endereço ou bloco (CIDR)",
            placeholderV4: "192.168.10.42/24",
            placeholderV6: "2001:db8:1::42/64",
            hint: "Aceita IP com prefixo ou apenas o IP (assumido /32 em IPv4 e /128 em IPv6). Cálculo aritmético local; nenhum endereço é contatado.",
            calculate: "Calcular",
            example: "Exemplo",
            families: { v4: "IPv4", v6: "IPv6" },
          },
          result: {
            eyebrow: "RESULTADO",
            title: "{family} · {address}/{prefix}",
            rows: {
              address: "Endereço",
              addressCompressed: "Endereço (comprimido)",
              addressExpanded: "Endereço expandido",
              prefix: "Prefixo",
              mask: "Máscara",
              wildcard: "Wildcard",
              network: "Rede",
              first: "Primeiro utilizável",
              firstAddress: "Primeiro endereço",
              last: "Último utilizável",
              lastAddress: "Último endereço",
              broadcast: "Broadcast",
              total: "Total de endereços",
              usable: "Utilizáveis",
            },
            binary: {
              summary: "Representação binária",
              address: "Endereço: {value}",
              mask: "Máscara:   {value}",
            },
            scopeHint: "Escopo inferido por intervalos conhecidos (RFC 1918, fe80::/10 etc.); não é uma consulta a registros.",
            scopes: {
              loopback: "Loopback",
              private: "Privado (RFC 1918)",
              cgnat: "CGNAT (RFC 6598)",
              linkLocal: "Link-local",
              multicast: "Multicast",
              reserved: "Reservado",
              currentNetwork: "Rede atual (não utilizável)",
              public: "Público (global)",
            },
            notes: {
              assumed32: "Sem prefixo: assumido /32 (um único endereço).",
              narrowNetwork: "Em /31 e /32 não há rede/broadcast reservados.",
              assumed128: "Sem prefixo: assumido /128 (um único endereço).",
            },
          },
          errors: {
            emptyV4: "Informe um endereço ou bloco em notação CIDR.",
            emptyV6: "Informe um endereço ou bloco IPv6.",
            octets: "IPv4 deve ter 4 octetos (ex.: 192.168.1.10).",
            invalidOctet: "Octeto inválido: \"{value}\".",
            octetRange: "Octeto fora da faixa: \"{value}\".",
            invalidPrefix: "Prefixo inválido: use um número inteiro.",
            prefixRange: "Prefixo fora da faixa (0–{max}).",
            zoneId: "Identificadores de zona (%) não são suportados.",
            invalidIpv6: "Endereço IPv6 inválido.",
            doubleCompression: "Endereço IPv6 inválido: '::' só pode aparecer uma vez.",
            tooManyGroups: "Endereço IPv6 inválido: grupos demais.",
            groupCount: "Endereço IPv6 inválido: use 8 grupos ou '::'.",
            invalidGroup: "Grupo IPv6 inválido: \"{value}\".",
          },
        },
        json: {
          title: "Visualizador de JSON",
          input: {
            eyebrow: "ENTRADA",
            title: "JSON",
            label: "Texto JSON",
            placeholder: "{ \"exemplo\": true }",
            sourceAria: "JSON de entrada",
            fileAria: "Carregar arquivo JSON local",
            analyze: "Analisar",
            loadExample: "Carregar exemplo",
            initialStatus: "Cole um JSON ou carregue um arquivo local.",
          },
          explore: {
            eyebrow: "EXPLORAÇÃO",
            title: "Árvore e caminhos",
            filterLabel: "Filtro",
            filterPlaceholder: "Filtrar chaves e valores…",
            filterAria: "Filtrar chaves e valores",
            expandAll: "Expandir tudo",
            collapseAll: "Recolher tudo",
            copyJson: "Copiar JSON",
            copied: "JSON copiado.",
            nodeCount: "{total} nó(s) · {matches} correspondência(s) · caminhos no formato $.chave[0]",
            truncated: "Árvore limitada a {maxNodes} nós e {maxDepth} níveis; o restante não foi exibido.",
            fileTooLarge: "Arquivo maior que {maxMb} MB; use um JSON menor.",
            readError: "Não foi possível ler o arquivo: {message}",
            hint: "Cada nó expõe o caminho em notação $ ($.chave[0][\"chave com espaço\"]). Botões “Caminho” e “Valor” copiam sem sair da página; arquivos são lidos localmente.",
          },
          errors: {
            empty: "Cole um JSON ou carregue um arquivo local.",
            invalid: "JSON inválido: {message}",
          },
        },
      },

      a11y: {
        eyebrow: "ACESSIBILIDADE",
        title: "Painel de acessibilidade",
        lead: "Falhas por tela da interface atual, calculadas no navegador. Sem rede, sem envio de dados e sem busca de pessoas.",
        controls: {
          groupAria: "Controles da auditoria",
          run: "Executar auditoria",
          downloadCsv: "Baixar CSV",
          semantic: "Gerar leitura semântica",
          includeCsv: "Incluir CSV no relatório",
          highContrast: "Alto contraste monocromático",
          csvTitle: "CSV opcional",
          csvHint: "Delimitador ponto e vírgula e BOM UTF-8 para abrir em planilhas. O arquivo é gerado nesta máquina.",
          csvPreviewAria: "Prévia do CSV gerado localmente",
        },
        status: {
          initial: "Auditoria ainda não executada.",
          done: "Auditoria concluída às {time}: {count} problema(s) em {screens} tela(s). Nenhum dado saiu desta máquina.",
          none: "Nenhuma falha detectada nas telas examinadas nesta auditoria.",
          note: "Verificações: imagens sem alt, botões sem nome, campos sem rótulo, contraste calculado por luminância relativa, títulos fora de ordem e alvos de toque abaixo de 24 px. Fundos com imagem ou gradiente são ignorados no cálculo de contraste, para não inventar um resultado.",
        },
        severity: { high: "alta", medium: "média" },
        issues: {
          imgAlt: {
            label: "Imagem sem texto alternativo",
            hint: "Adicione alt descritivo à imagem, ou alt=\"\" quando ela for decorativa.",
            message: "Imagem sem atributo alt; leitores de tela não conseguem anunciar o conteúdo.",
          },
          buttonName: {
            label: "Botão sem nome acessível",
            hint: "Inclua texto visível, aria-label ou aria-labelledby no botão.",
            message: "Botão sem nome acessível; o operador ouve apenas 'botão'.",
          },
          fieldLabel: {
            label: "Campo sem rótulo",
            hint: "Associe um <label for=\"id\">, envolva o campo em <label> ou use aria-label.",
            message: "Campo de formulário sem rótulo associado; placeholder não substitui rótulo.",
          },
          contrast: {
            label: "Contraste insuficiente",
            hint: "Escolha cores com ratio suficiente ou ative o alto contraste monocromático.",
            message: "Texto com contraste {ratio}:1; o mínimo local é {required}:1 (fonte de {size} px).",
          },
          headingOrder: {
            label: "Título fora de ordem",
            hint: "Use h1 para o título da tela e avance um nível por vez (h1 → h2 → h3).",
            messageFirst: "Primeiro título da tela é h{found}; o esperado é h{expected}.",
            messageJump: "Título h{found} aparece logo após h{previous}; esperava-se no máximo h{max}.",
          },
          targetSize: {
            label: "Alvo de toque pequeno",
            hint: "Amplie a área clicável para pelo menos 24 x 24 px sem sobrepor controles.",
            message: "Alvo de {width} x {height} px; o mínimo é {min} x {min} px.",
          },
        },
        screens: {
          navigation: "Navegação",
          dialog: "Janela de comandos",
          general: "Geral",
        },
        semantic: {
          title: "Leitura semântica de evidências",
          hint: "Tabelas e listas são narradas com cabeçalhos e posição explícita, na ordem do DOM.",
        },
      },

      hexview: {
        title: "Visualizador hexadecimal",
        intro: "Inspeção somente leitura de um arquivo local. O conteúdo é lido no navegador e nunca é enviado ao servidor.",
        sections: {
          fileAndSearch: "Arquivo e busca",
          bytes: "Bytes",
          structure: "Estrutura do arquivo",
        },
        fields: {
          file: "Arquivo local",
          pattern: "Padrão",
          mode: "Modo",
          display: "Exibição",
          offset: "Offset",
          ignoreCase: "Ignorar maiúsculas",
          fileAria: "Arquivo local para inspeção hexadecimal",
          searchPlaceholder: "Buscar bytes: 48 65 6C 6C 6F ou texto",
          searchAria: "Buscar bytes ou texto ASCII",
          modeAria: "Modo da busca",
          ignoreCaseAria: "Ignorar maiúsculas e minúsculas na busca ASCII",
          bprAria: "Bytes por linha",
          baseAria: "Base dos offsets",
          viewportAria: "Bytes do arquivo. Use as setas para navegar e Shift para selecionar.",
        },
        options: {
          modeAuto: "Automático",
          modeHex: "Hexadecimal",
          modeAscii: "ASCII",
          bpr: ["{count} bytes/linha"],
          offsetHex: "Offsets em hex",
          offsetDec: "Offsets em decimal",
        },
        actions: {
          previous: "‹ Anterior",
          next: "Próxima ›",
          copyOffset: "Copiar offset",
          copyHex: "Copiar hex",
          copyAscii: "Copiar ASCII",
        },
        legend: { printable: "Imprimível", zero: "Zero", other: "Binário" },
        headers: { offset: "OFFSET", ascii: "ASCII" },
        status: {
          searchDisabled: "Busca por bytes desativada.",
          matches: "{index} / {total}{extra} ocorrências",
          noMatches: "Nenhuma ocorrência.",
          noMatchesTruncated: "Nenhuma ocorrência (limite atingido).",
          meta: "{name} · {count} bytes · {rows} {rowsLabel} · {bpr} bytes por linha",
          row: ["linha", "linhas"],
          selection: "{start} – {end} · {count} bytes · {preview}",
          emptyViewport: "Selecione um arquivo local para exibir os bytes.",
          limit: "Somente uma visão de bytes: nenhum arquivo é executado, descompactado ou enviado. A busca é limitada a 20.000 ocorrências e ignora maiúsculas apenas em ASCII.",
        },
        kinds: {
          zero: "bytes zero",
          printable: "texto imprimível",
          other: "dados binários",
          mixed: "região mista (detalhes agrupados)",
        },
        messages: {
          readError: "Não foi possível ler o arquivo selecionado.",
          readAborted: "Leitura do arquivo cancelada.",
          wrongBuffer: "O navegador não devolveu os bytes do arquivo.",
          loaded: "{name} carregado localmente ({count} bytes).",
          nothingToCopy: "Nada para copiar.",
          copyFallback: "Cópia automática indisponível — selecione o texto manualmente.",
          loadBeforeCopy: "Carregue um arquivo antes de copiar.",
        },
      },
    },
  };

  const options = {
    locale: DEFAULT_LOCALE,
    warnOnMissing: true,
    missingMarker: "⟦{key}⟧",
  };

  /* Chaves ausentes ficam registradas para a auditoria da migração. */
  const missingKeys = new Set();

  function tableFor(locale) {
    return catalog[locale] || catalog[DEFAULT_LOCALE] || {};
  }

  function lookup(table, key) {
    let node = table;
    for (const part of String(key).split(".")) {
      if (!part || node === null || typeof node !== "object" ||
          !Object.prototype.hasOwnProperty.call(node, part)) return undefined;
      node = node[part];
    }
    return node;
  }

  function selectText(entry, params) {
    if (typeof entry === "string") return entry;
    if (Array.isArray(entry) && entry.length) {
      const count = params ? params.count : undefined;
      if (typeof count !== "number" || count === 1 || entry.length === 1) return String(entry[0]);
      return String(entry[Math.min(1, entry.length - 1)]);
    }
    return undefined;
  }

  function interpolate(text, params) {
    if (!params) return text;
    return text.replace(/\{([A-Za-z0-9_]+)\}/g, (whole, name) =>
      Object.prototype.hasOwnProperty.call(params, name) &&
      params[name] !== null && params[name] !== undefined
        ? String(params[name])
        : whole);
  }

  function formatMissing(key) {
    return String(options.missingMarker).replace(/\{key\}/g, key);
  }

  /* G.t("ops.runs.running", { count: 3 })
     G.t("tools.timestamp.result.captionEpoch", { unit: "s" }) */
  function t(key, params) {
    const text = selectText(lookup(tableFor(options.locale), key), params);
    if (text === undefined) {
      const name = String(key);
      if (!missingKeys.has(name)) {
        missingKeys.add(name);
        if (options.warnOnMissing && typeof console !== "undefined" && console.warn) {
          console.warn(`[i18n] chave ausente (${options.locale}): ${name}`);
        }
      }
      return formatMissing(name);
    }
    return interpolate(text, params);
  }

  function keys(prefix) {
    const base = prefix ? lookup(tableFor(options.locale), prefix) : tableFor(options.locale);
    const found = [];
    (function walk(node, path) {
      if (typeof node === "string" || Array.isArray(node)) {
        found.push(path);
        return;
      }
      if (!node || typeof node !== "object") return;
      for (const [part, value] of Object.entries(node)) {
        walk(value, path ? `${path}.${part}` : part);
      }
    })(base, prefix ? String(prefix) : "");
    return found.sort();
  }

  const G = (root.GARBAGE = root.GARBAGE || {});
  G.I18N = catalog;
  G.I18N_OPTIONS = options;
  G.i18nMissing = missingKeys;

  G.t = t;
  G.i18n = {
    t,
    keys,
    has(key) {
      return selectText(lookup(tableFor(options.locale), key), null) !== undefined;
    },
    missing() {
      return Array.from(missingKeys).sort();
    },
    clearMissing() {
      missingKeys.clear();
    },
    locale() {
      return options.locale;
    },
    /* Só troca para um catálogo já presente: nunca traduz ou busca na rede. */
    setLocale(locale) {
      if (!catalog[locale]) return false;
      options.locale = locale;
      return true;
    },
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { catalog, options, t, i18n: G.i18n };
  }
})(typeof window !== "undefined" ? window : globalThis);
