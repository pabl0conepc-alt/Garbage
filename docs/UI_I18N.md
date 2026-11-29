# Catálogo de interface (i18n local)

`web/i18n.js` centraliza os rótulos e textos de uso da interface em **pt-BR** e
expõe a função `G.t(chave, params)`. É um arquivo novo, autocontido, em JS
clássico (IIFE): sem módulos ES, sem CDN, sem `fetch` e sem tradução
automática. Nenhuma view existente foi alterada neste passe — a adoção é
gradual, conforme a seção [Migração](#migração-gradual).

O catálogo cobre as telas mais novas, organizadas em cinco namespaces:
`ops`, `tools`, `a11y`, `hexview` e `utilities` (textos compartilhados).

## Estado atual

O arquivo existe e é validado com `node --check web/i18n.js`, mas **ainda não
está incluído em `web/index.html`**. Incluí-lo é o primeiro passo da migração;
assim nenhuma tela muda de comportamento sem uma decisão explícita.

Para carregar, adicione a linha abaixo ao `<head>` de `web/index.html`, com
`defer`, antes ou depois de `app.js` (a ordem não importa: o arquivo usa
`window.GARBAGE` diretamente e não redeclara o `const G` global de `app.js`):

```html
<script src="/i18n.js" defer></script>
```

## API

| Acesso | Descrição |
| --- | --- |
| `G.t(chave, params)` | Retorna o texto do catálogo. `params` é opcional. |
| `G.I18N` | Catálogo bruto (`G.I18N["pt-BR"]`). Leitura; não edite em runtime. |
| `G.I18N_OPTIONS` | `{ locale, warnOnMissing, missingMarker }`. |
| `G.i18n.keys(prefix?)` | Lista chaves-folha, opcionalmente sob um prefixo. |
| `G.i18n.has(chave)` | Indica se a chave existe no catálogo ativo. |
| `G.i18n.missing()` | Chaves ausentes vistas até agora (auditoria da migração). |
| `G.i18n.clearMissing()` | Zera o registro de chaves ausentes. |
| `G.i18n.locale()` / `G.i18n.setLocale(locale)` | Consulta/troca o locale **somente se** o catálogo já existir. |
| `G.i18nMissing` | `Set` com as chaves ausentes. |

Chaves usam pontos para navegar nos objetos:

```js
G.t("ops.title");
// "Operações e auditoria"

G.t("tools.timestamp.result.captionEpoch", { unit: "s" });
// "Entrada: s"

G.t("ops.runs.running", { count: 1 });
// "1 execução em andamento."

G.t("ops.runs.running", { count: 3 });
// "3 execuções em andamento."
```

### Interpolação e plural

- `{nome}` é substituído pelo valor de `params.nome`. Valores `null` ou
  `undefined` mantêm o marcador visível, para não esconder um dado faltando.
- Placeholders sem parâmetro correspondente também permanecem visíveis.
- Um valor do catálogo pode ser um array de duas posições: a primeira é
  usada quando `params.count === 1` (ou quando não há `count`); a segunda,
  para `0` ou `> 1`. Isso cobre o padrão `nó(s)` já presente nas telas sem
  introduzir regras de plural completas.
- Textos devolvidos são **strings simples**, nunca HTML. Continue usando
  `G.el(..., { text: valor })` ou `textContent` — nunca `innerHTML` com
  resultado de `G.t`.

### Chave ausente

`G.t` não inventa texto nem busca tradução: se a chave não existe, registra-a
em `G.i18nMissing`, avisa no console uma única vez (`warnOnMissing`) e devolve
`⟦chave⟧` (`missingMarker`). Isso torna evidente qualquer lacuna durante a
migração. Valores dinâmicos devem ser sempre parâmetros, nunca concatenados
na chave.

## Namespaces

| Namespace | Conteúdo | Origem dos rótulos |
| --- | --- | --- |
| `utilities` | Navegação das telas novas, ações comuns, estados de carregamento/vazio, cópia, avisos locais | `G.NAV` e textos repetidos entre telas |
| `ops` | Operações e auditoria: execuções, envios CTI, ATT&CK, evidências, verificações ao vivo | `web/views-ops.js` |
| `tools` | Timestamp, sub-redes, JSON e avisos/erros das três ferramentas | `web/tools.js` |
| `a11y` | Painel, tipos de problema, dicas, status da auditoria e leitura semântica | `web/a11y.js` |
| `hexview` | Cabeçalho, campos, opções, legenda, status e mensagens do inspetor de bytes | `web/hexview.js` |

Exemplos de chaves: `utilities.nav.ops`, `ops.sections.threats.title`,
`tools.subnet.errors.prefixRange`, `a11y.issues.contrast.message`,
`hexview.kinds.printable`, `hexview.status.meta`.

## Migração gradual

1. **Incluir o script.** Adicione `<script src="/i18n.js" defer></script>` ao
   `web/index.html`. Nada mais muda: views antigas continuam com seus textos
   literais.
2. **Migrar uma tela por vez.** Comece pelas telas novas. Em cada uma, troque
   um grupo pequeno de literais por `G.t(...)`, mantendo a mesma estrutura de
   DOM. Textos com valor dinâmico viram `{parâmetro}`; contagens viram arrays
   com `params.count`.
3. **Checar a cobertura.** Depois de cada tela, inspecione
   `G.i18n.keys("ops")` e `G.i18n.missing()`. O marcador `⟦…⟧` na interface ou
   o aviso no console indicam chave errada ou esquecida.
4. **Repetir até esvaziar o namespace.** Só então remova o literal antigo.
   Não faça "tradução automática" de strings: a substituição é manual e
   revisável, com a chave nomeada a partir do contexto de uso.
5. **Novos idiomas (opcional, futuro).** Adicione outro objeto em `G.I18N`
   com o mesmo formato e use `G.i18n.setLocale(locale)`. Sem catálogo
   carregado, `setLocale` retorna `false` e nada muda.

### Exemplo ilustrativo (não aplicado neste passe)

Antes, em uma view:

```js
pageHeader({ title: "Operações e auditoria" });
```

Depois da migração daquela tela:

```js
pageHeader({ title: G.t("ops.title") });
```

A mesma regra vale para `aria-label`, `placeholder`, estados vazios, mensagens
de erro e textos de botão. Prefira chaves descritivas do que genéricas
(`ops.cti.selectAria` em vez de `ops.select`).

## Regras e não-objetivos

- JS clássico, sem bundler, sem CDN e sem dependências externas.
- Sem `fetch`, `XMLHttpRequest`, websockets ou qualquer saída de rede.
- Sem tradução automática, sem serviço de tradução e sem detecção de idioma
  do navegador: o locale padrão é `pt-BR` e o catálogo é escrito à mão.
- Sem alteração de views neste passe; sem edição de documentação protegida
  (`TESTING`, `ARCHITECTURE`, `API_REFERENCE`, `ROADMAP`, `DATABASE_SCHEMA`,
  `INSTALLATION`, `PLANO_OSINT`).
- `G.t` devolve texto, não marcação; a segurança do DOM continua responsabilidade
  de quem insere o texto.
- Chaves são contrato estável: renomeie com cuidado e atualize os usos juntos.
  Não use dado do usuário como parte da chave.

## Validação

```sh
node --check web/i18n.js
```

Verificação rápida de comportamento em Node (o arquivo também exporta
`catalog`, `t`, `i18n` e `options` via `module.exports`):

```sh
node -e 'const i=require("./web/i18n.js"); console.log(i.t("ops.title"), "|", i.t("ops.runs.running",{count:3}), "|", i.i18n.keys("hexview").length)'
```
