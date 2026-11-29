# Fiação final da interface (wave 2)

Este documento registra o passe de integração que liga os módulos web criados
isoladamente ao shell da aplicação e à API local. Nada aqui adiciona rede, CDN,
fontes remotas, módulos ES ou `innerHTML`: os arquivos continuam sendo JavaScript
clássico em `window.GARBAGE`, servidos pelo próprio `garbage_intel.api` sob CSP
`script-src 'self'`.

## 1. Ordem de carregamento (`web/index.html`)

Estilos, da base para as camadas suplementares:

1. `/style.css`
2. `/a11y.css`
3. `/responsive.css`
4. `/print.css` (inerte em tela; só produz efeito na mídia de impressão)

Scripts (todos `defer`, na ordem em que o namespace precisa existir):

- núcleo e views já existentes (`app.js`, `charts.js`, `views*.js`, grafo, etc.);
- bibliotecas de apoio adicionadas neste passe: `i18n.js`, `forms.js`;
- ferramentas e views novas: `tools.js`, `a11y.js`, `hexview.js`,
  `views-utilities.js`, `keyboard.js`;
- `assistant.js` por último.

`views-utilities.js` e `keyboard.js` vêm depois de `app.js` e das views antigas:
suas funções usam os ajudantes de DOM e o roteador já registrados. O módulo de
teclado instala seus atalhos no carregamento; `app.js`, em `DOMContentLoaded`,
chama `G.keyboard.declareExternal()` para proteger `Ctrl+K`, `?` e `/`, que já
pertencem à aplicação.

## 2. Assets registrados (`garbage_intel.api._STATIC_FILES`)

Todos os arquivos presentes em `web/` estão no registro, com MIME correto. Os
que entraram neste passe:

| Arquivo | MIME |
| --- | --- |
| `i18n.js`, `forms.js`, `keyboard.js`, `views-utilities.js` | `text/javascript; charset=utf-8` |
| `responsive.css`, `print.css` | `text/css; charset=utf-8` |

Os demais módulos citados no pedido (`a11y.css`, `a11y.js`, `hexview.css`,
`hexview.js`, `tools.js`, `views-ops.js`) já estavam registrados e foram apenas
conferidos; a entrada duplicada de `hexview.css` foi removida. O teste
`tests.test_ui_assets` continua exigindo que todo arquivo de `web/` e todo
`<script src>` do HTML estejam no registro.

## 3. Navegação e rotas do frontend (`web/app.js`)

- `G.NAV` (área Ferramentas): `hexview`, `a11y` e `keyboard`, além de
  `toolsTimestamp`, `toolsSubnet` e `toolsJson` já existentes.
- `G.NAV` (área Configurações): `ops` já existia.
- `G.EXTRA_VIEWS`: `schemaAudit`, `deletionAudit` e `parserCache`, com
  `home: "ops"`, `group: "Configurações"` e `module: "settings"`. Assim aparecem
  como abas da área de operações e também na paleta de comandos.
- `G.ALL_VIEWS` continua sendo a união de `G.NAV` com `G.EXTRA_VIEWS`, então os
  rótulos, grupos e a paleta acompanham automaticamente as novas entradas.
- `parseRoute()` resolve qualquer uma dessas views porque os renderizadores são
  registrados em `G.views` por seus respectivos arquivos.

## 4. Rotas da API (`garbage_intel/api.py`)

Todas exigem origem loopback (como o restante da API), são protegidas pelo módulo
`settings` e seguem o mesmo envelope de erro das rotas vizinhas.

| Método | Caminho | Handler | Origem |
| --- | --- | --- | --- |
| GET | `/api/utilities/schema-audit` | `api_utilities_schema_audit` | `schema_audit.audit_schema()` |
| GET | `/api/utilities/schema-audit/migrations` | `api_utilities_schema_migrations` | `schema_audit.check_idempotent_migrations()` |
| GET | `/api/utilities/schema-audit/wal` | `api_utilities_schema_wal` | `schema_audit.wal_report()` |
| POST | `/api/utilities/deletion-audit/verify` | `api_utilities_deletion_verify` | `deletion_audit.verify_deletion_report()` |
| POST | `/api/utilities/deletion-audit` | `api_utilities_deletion_report` | `deletion_audit.deletion_report()` |
| GET | `/api/utilities/parser-cache` | `api_utilities_parser_cache_get` | `ParserCache.stats()/keys()/metadata()` |
| DELETE | `/api/utilities/parser-cache?identifier=<sha256>` | `api_utilities_parser_cache_delete` | `ParserCache.invalidate()` |
| DELETE | `/api/utilities/parser-cache` | `api_utilities_parser_cache_delete` | `ParserCache.clear()` |

Validações e limites:

- campos JSON desconhecidos são recusados com `VALIDATION_ERROR`;
- a emissão do relatório exige `investigation_id` e aceita somente o ator
  genérico `interface` — nenhum nome informado pelo chamador é registrado;
- `verify` exige o campo `report` e devolve `{"valid": bool, "reasons": [...]}`;
- o identificador do cache precisa ser um SHA-256 hexadecimal de 64 caracteres,
  o que impede qualquer traversal de caminho; sem `identifier`, a rota limpa o
  cache inteiro e devolve `{"removed": n}`;
- os relatórios de diagnóstico não incluem o caminho absoluto do banco local;
- o cache usado pela API é uma instância por servidor, em diretório
  `garbage-intel-parser-cache` ao lado do banco (modo `0700`), e nenhuma rota lê
  ou devolve o payload cacheado — só hashes, versões, datas e tamanhos.

## 5. Privacidade e não-objetivos

Nenhuma rota nova lista pessoas, contatos, nomes ou valores de consulta. As
telas mostram apenas contagens, hashes, identificadores, tabelas, índices e
colunas. O relatório de exclusão devolvido ao operador contém as chaves que a
verificação de integridade exige, mas a view não as renderiza (mostra só os
hashes derivados) e registra o ator fixo `interface`. Não há chamadas externas,
busca de pessoas nem alteração de módulos proibidos (`TESTING.md`,
`ARCHITECTURE.md`, `API_REFERENCE.md`, `ROADMAP.md`, `DATABASE_SCHEMA.md`,
`INSTALLATION.md`, `PLANO_OSINT_CSINT.md`).

## 6. Validação executada

```sh
for f in web/*.js; do node --check "$f"; done
python3 -m unittest tests.test_ui_assets tests.test_api_routes_improvements tests.test_ui_wiring -v
```

`tests/test_ui_wiring.py` cobre a ordem dos assets, o registro das views, as
sete rotas novas (incluindo validação, verificação de relatório, ciclo de vida
do cache e bloqueio por módulo). O catálogo de rotas passou de 183 para 190.
