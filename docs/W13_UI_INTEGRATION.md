# W13_UI_INTEGRATION — integração da UI W3 em wave-3

**Branch:** `orchestration/w13-ui-merge` (base `e7a26bd` = `wave-3`, sem UI W3).
**Fontes (branches irmãs, não mescladas, base `ac7e764`):**
`orchestration/w8-ui-01` @ `6d782ff` (views canônicas),
`orchestration/w8-ui-02` @ `079db81` (backend 107 rotas),
`orchestration/w8-ui-03` @ `3a42697` (fiação, 7 handlers *fail-closed*).
**Referência:** `docs/W12_REVIEW_05.md` (branch `orchestration/w12-review-05`).

## Decisões de conflito

- **297 vs 197 rotas:** prevalecem as **297** reais (`190` rotas já existentes em
  wave-3 + `107` rotas canônicas `/api/w3/`). Nenhuma rota existente foi
  removida; os 7 handlers `api_w3_declared_only` (501) e as 30 rotas legadas
  mascaradas de `w8-ui-03` **não** foram trazidos. Guard de contagem atualizado
  de 190 para 297 (`26 GET + 81 POST`).
- **Views:** versão canônica de `w8-ui-01` (nomes `w3CloudAudit`,
  `w3ContainerAudit`, `w3NetworkReview`, `w3ProtocolReview`; 0 rotas legadas),
  não as cópias antigas de `w8-ui-03`.
- **`w3Ingest`:** mantido apenas como renderer associado por hash
  (`G.views.w3Ingest`, 27º renderer), **sem entrada de navegação** (decisão P4).

## Arquivo / fonte / conflito / resolução / testes

| Arquivo | Fonte | Conflito | Resolução | Testes |
| --- | --- | --- | --- | --- |
| `web/views-w3-forensics.js` | `w8-ui-01` | `w8-ui-03` trazia cópia antiga | Copiada a versão canônica; 0 rotas legadas | `node --check`; `test_e2e` (literais de rota) |
| `web/views-w3-artifacts.js` | `w8-ui-01` | Cópia antiga em `w8-ui-03`; literal `"/api/"` de prefixo era lido como rota pelo gate do e2e | Versão canônica; 2 ajustes semânticos: comentário sem aspas e `startsWith("/api/")` → `/^\/api\//.test(text)`, evitando falso positivo sem enfraquecer o gate | `node --check`; `test_e2e.test_every_api_path_called_by_the_interface_has_a_route` |
| `web/views-w3-infra.js` | `w8-ui-01` | Cópia antiga em `w8-ui-03` | Copiada a versão canônica (nomes canonizados) | `node --check`; `test_e2e` |
| `web/views-w3-attack.js` | `w8-ui-01` | Cópia antiga em `w8-ui-03` | Copiada a versão canônica | `node --check`; `test_e2e` |
| `web/views-w3-response.js` | `w8-ui-01` | Cópia antiga em `w8-ui-03` | Copiada a versão canônica | `node --check`; `test_e2e` |
| `web/index.html` | `w8-ui-03` | wave-3 não carregava nenhuma view W3 | 5 `<script defer>` após `views-utilities.js`, na ordem forensics/artifacts/infra/attack/response | `test_ui_assets`; `test_ui_wiring`; `test_e2e.test_every_script_is_served_and_exists` |
| `garbage_intel/api.py` — `_STATIC_FILES` | `w8-ui-03` | 5 assets W3 não registrados | 5 entradas `text/javascript; charset=utf-8` (total 53 assets) | `test_ui_assets.test_every_web_asset_is_registered`; `test_api_routes_improvements.test_static_file_registry_is_complete_and_served` |
| `web/app.js` | `w8-ui-03` | Sem grupo W3 em wave-3; fusão não pode duplicar IDs | 1 grupo `w3` no dock (6 itens) + 20 em `G.EXTRA_VIEWS` (`group: "Análises W3"`, `home` por bloco); `w3Ingest` fora da nav | `test_ui_wiring.test_view_registry_has_every_new_route`; `test_e2e.test_navigation_entries_have_views_icons_and_modules` |
| `garbage_intel/api.py` — backend W3 | `w8-ui-02` | 297 rotas reais vs 197 fail-closed; risco de remover rotas de wave-3 | `import hashlib`, bloco estático (97 grupos / 936 ops em whitelist), 107 aliases de handler e 107 entradas em `ROUTES`; 190 rotas anteriores preservadas; nenhum handler 501, nenhuma rota legada | `test_api_routes_improvements` (guard 297, 107/26/81, guard `settings`, envelope/whitelist); `test_api`; `test_e2e` |
| `tests/test_e2e.py` | `w8-ui-02` | Guard ausente; gate de literais das views | Importa `RequestHandler`; novo teste `test_route_catalogue_includes_all_107_w3_routes` (297 / 107 / 26 GET / 81 POST / handlers existentes) | ele próprio |
| `tests/test_api_routes_improvements.py` | `w8-ui-02` | Guard 190 (wave-3) vs 197 (w8-ui-03) vs 297 (w8-ui-02) | Guard 297 + contagens W3; testes de guard `settings` e envelope/whitelist | ele próprio |
| `docs/W13_UI_INTEGRATION.md` | novo | Sem documento de integração | Registro deste merge | — |

## Verificação

- `node --check web/*.js`: **40/40 OK** (35 anteriores + 5 views W3).
- `TMPDIR=/var/tmp/opencode-w13 python3 -m unittest tests.test_ui_assets
  tests.test_ui_wiring tests.test_e2e tests.test_api_routes_improvements
  tests.test_api`: **42 testes OK** (TMPDIR em disco, não tmpfs).
- Rotas: **297** no total, **107** `/api/w3/` (26 GET + 81 POST), 107 handlers
  distintos; 190 rotas pré-existentes intactas.
- Navegação: 6 entradas no dock + 20 em `G.EXTRA_VIEWS` = 26 views; 27
  renderers `G.views.w3*` (26 navegáveis + `w3Ingest` por hash).
- Não-objetivos preservados: JS clássico, CSP `script-src 'self'`, sem CDN;
  backend sem subprocess/SQL/path do cliente e com projeção deny-list de PII;
  nenhum documento protegido alterado.

## Hashes SHA-256 (estado integrado)

```
garbage_intel/api.py                  81666a66cbafad70f418a66b730c207ac63ef6c6e14b7acf2222e4663fe4fa31
web/app.js                            96691fb5d6998bb0597c96b74352ff691fed99fcf8eee7319aa26dc320b691da
web/index.html                        148d291433d390e36a401acb68ab52f3ecdb1f07d7fa1c4797239d195ee74cb2
web/views-w3-artifacts.js             852a0c5c4f7cd3f683aa283516b727dc19b801a284c69011e1642cca66e100a7
web/views-w3-attack.js                820de8d837f11460177ddead54a00ffe74d4ce10f09205798bd556d4b7245930
web/views-w3-forensics.js             e150d879db8d4df6996bea0949dacaa683e65bb9e8075c295c9fb67d9d78fc2e
web/views-w3-infra.js                 03376b4c90eebcad6a1d3c212a46a3c0e86211dbab6a7d5a7e31d8a916b2a614
web/views-w3-response.js              f26c4304aa8c15d134a24573747c679aa299a615d5fe3e01e1216c30b1d99703
tests/test_e2e.py                     d1ec1e5e38e6c8a133e674e575830ef2aed5de3e8357b446ddb5e00296c88e8d
tests/test_api_routes_improvements.py a1c4efd3e7f050ba9daf5b8c01886feaf1e5f2987ec52bfd871b72dcd6754606
```
