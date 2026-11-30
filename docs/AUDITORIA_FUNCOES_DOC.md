# Auditoria: funções, módulos, classes, rotas e ferramentas citados nos docs

Data: 2026-11-29. Worktree: `w2-audit-doc-functions`, branch
`orchestration/wave2-audit-doc-functions`. Escopo: **somente leitura**; nenhum
arquivo de código ou documento protegido foi alterado.

## 1. Metodologia

1. Extraí todos os trechos entre backticks e as células de tabelas de
   `README.md`, `DEVELOPMENT_STATUS.md` e `docs/*.md` (112 arquivos Markdown,
   9.856 trechos entre backticks).
2. Construí um índice do código com AST (`ast.parse`) para `def`, `async def`,
   `class` e constantes Python; regex para `function`, `const/let/var`,
   `G.views.X =`, `root.X =`, métodos abreviados e chaves de objeto em
   JavaScript; assinaturas em C/C++/Rust; arquivos em disco; chaves de
   `_STATIC_FILES`; aliases do CLI; e as 190 rotas registradas em
   `garbage_intel/api.py`.
3. Para cada referência que afirma existência, verifiquei a definição no
   código (`def`/`class`, arquivo, rota registrada, chave em `_STATIC_FILES`,
   view registrada, alias registrado).
4. Classifiquei em `EXISTE`, `FALTANDO`, `DOC-DESATUALIZADO` ou `AMBÍGUO`.
   Referências claramente marcadas como plano futuro, histórico de bug já
   corrigido, catálogo externo de ideias, dados de exemplo, chaves de coluna,
   APIs da biblioteca padrão/DOM e nomes de fixture não foram contadas como
   promessas de código.
5. Os catálogos de ideias em `/home/pablo/Downloads/` foram usados apenas como
   contexto; nenhuma função neles proposta foi tratada como implementada.

## 2. Resumo

| Classe | Referências verificadas | Resultado |
| --- | --- | --- |
| Arquivos/módulos e ferramentas (`*.py`, `*.js`, `*.sh`, `tools/…`, `web/…`) | 465 | 465 `EXISTE` (48 eram falsos positivos do extrator: tags HTML, referências `arquivo:linha` e nomes de fixture/dado, todos conferidos; nenhum prometido como arquivo de código ausente) |
| Chamadas de função (`nome(...)`) | 689 | 689 `EXISTE` (definições de projeto, biblioteca padrão ou API DOM) |
| Rotas HTTP (`METHOD /api/...`) | 190 | 190 `EXISTE` (unicamente deduplicadas; 190 rotas registradas em `api.py`) |
| Views registradas (`G.views.nome`) | 35 | 35 `EXISTE` — todas as referências em docs correspondem a views registradas |
| Aliases do CLI (`docs/CLI_UX.md`) | 22 | 22 `EXISTE` em `garbage_intel/cli.py` |
| Ativos web em `_STATIC_FILES` | 48 | 48 `EXISTE` — nenhum arquivo de `web/` fora do registro e nenhuma entrada órfã |
| Símbolos em primeira coluna de tabelas de API/ferramentas | 73 | 73 `EXISTE` |
| **Total de referências de alto sinal** | **1.522** | **1.522 `EXISTE`; 0 `FALTANDO`; 0 `DOC-DESATUALIZADO`** |

Os demais trechos entre backticks (a maior parte dos 9.856) são literais de dados (colunas de
banco, chaves de JSON, valores de configuração, rótulos, comandos de shell,
URLs e termos de domínio), não nomes de funções/módulos/classes/rotas.

## 3. `FALTANDO` e `DOC-DESATUALIZADO`

Nenhuma referência que afirme implementação deixou de ser encontrada no
código. Não há linhas para a tabela abaixo.

| Arquivo:linha do doc | Nome citado | Classe | Evidência da busca | Sugestão |
| --- | --- | --- | --- | --- |
| — | — | — | Nenhum resultado: todas as referências com alegação de existência foram localizadas no código | Nenhuma correção necessária |

## 4. Referências `AMBÍGUO` (excluídas com motivo)

Estas foram encontradas, mas **não** classificadas como promessa de código:

| Arquivo:linha do doc | Referência | Motivo da exclusão |
| --- | --- | --- |
| `docs/CATALOGO_FERRAMENTAS.md:3` | `Ferramentas.md` | Catálogo externo de 1.716 itens, não arquivo do repositório. |
| `docs/DEBUG_network.md:67` | `PLANO_OSINT.md` | Menção histórica; o arquivo vigente é `docs/PLANO_OSINT_CSINT.md`. Não é função/módulo/rota. |
| `docs/DEBUG_core.md:11`, `docs/DEBUG_ui_b.md:13,38` | `GET /hexview.css` | Bug histórico já corrigido; `hexview.css` está em `_STATIC_FILES` e serve 200. |
| `docs/DEBUG_core.md:19` | `SCHEMA_VERSION = 17` | Valor histórico; o valor atual é 20. Não é nome de símbolo. |
| `docs/PENDING_FIXES.md`, `docs/PLANO_OSINT_CSINT.md` e demais `*IMPROVEMENTS.md` | várias | Itens marcados como plano/proposta/pendente — fora do critério da auditoria. |
| `docs/BAGIT.md`, `docs/EVIDENCE_EXPORT_TOOL.md`, `docs/WORLD_MAP_TOOL.md` e afins | `bagit.txt`, `fetch.txt`, `synthetic.json`, `data/export.json`, `*.manifest.json` | Nomes de dados/fixtures de exemplo, não módulos de código. |
| `DEVELOPMENT_STATUS.md:58`, `docs/PLANO_OSINT_CSINT.md` | módulos `planned` | Explicitamente marcados como não implementados. |
| Vários docs de debug | `make_chunk()`, `table_entry()`, `ascii_at()`, `fits()` | Código de depuração descrito em relatório histórico de correção, não API exposta. |

## 5. Prioridade de correção

Não há funções faltantes. Não há itens para implementar nem documentação a
corrigir por divergência de nome, classe, rota ou ferramenta.

## 6. Verificações de apoio (evidências)

- 190 rotas extraídas de `garbage_intel/api.py` (94 GET, 62 POST, 8 PATCH,
  20 DELETE, 6 PUT); 190 referências de rota únicas (155 células de tabela em
  `docs/API_REFERENCE.md` mais trechos explícitos `METHOD /caminho`,
  deduplicadas) conferidas uma a uma. As quatro
  aparentes divergências eram `\|` escaped em tabela Markdown
  (`/api/cti-platforms/{misp\|opencti}`), registradas no código.
- 35 views em `G.views` registradas contra a navegação de `web/app.js`: zero
  views prometidas e não registradas e zero views registradas sem nav.
- 48 chaves de `_STATIC_FILES` contra o conteúdo de `web/`: zero arquivos
  órfãos dos dois lados.
- 22 aliases documentados em `docs/CLI_UX.md` confirmados em
  `garbage_intel/cli.py` (`i`, `doc`, `ti`, `inv`, `case`, `new`, `ls`, `get`,
  `tl`, `status`, `obs`, `log`, `rep`, `bk`, `imp`, `update`, `show`, `fx`,
  `hash`, `metadata`, `web`, `desktop`).
- Ferramentas citadas: `tools/a11y_audit.js` (`garbageA11yAudit`, `…Page`,
  `…Screens`, `…Report`, `…CSV`, `…DownloadCSV`, `utils.csvCell`,
  `utils.contrast`, `utils.luminance`, `utils.parseColor`,
  `utils.normalizeRoute`, `utils.accessibleName`, `utils.hasFieldLabel`,
  `utils.screenFromHash`), `web/i18n.js` (`G.i18n.has`, `missing`,
  `clearMissing`, `locale`, `setLocale`), `web/forms.js`
  (`G.forms.validators.cleanText`, `choice`, `safeReference`, `boundedInt`),
  helpers nativos (`gi_domain_distance`, `gi_domain_skeleton`,
  `gi_signature_scan`) e os módulos `garbage_intel/sniper/*.py` e
  `garbage_intel/modules/*.py`: todos presentes.

## 7. Limitações

A auditoria cobre nomes e símbolos, não a semântica completa de cada
implementação. Não foi executada a suíte de testes (conforme instrução, há
suíte final rodando em paralelo). Nenhuma modificação de código foi feita.
