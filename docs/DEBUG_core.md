# DEBUG_core — depuração da integração (branch consolidado)

Escopo: integração de `garbage_intel/api.py`, `cli.py`, `modules/file_intel.py`,
imports cruzados dos módulos novos, `_STATIC_FILES`, rotas, migrações e docs.
Foram executados apenas testes focados (ver abaixo), não a suíte inteira.

## Bugs confirmados

| # | Bug | Severidade | Reprodução mínima | Causa | Correção | Teste de regressão | Arquivos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `GET /hexview.css` responde **404**; o visualizador hexadecimal injeta `<link rel="stylesheet" href="/hexview.css">` em runtime e fica sem estilo | **Média** | Servidor local + `GET /hexview.css` (com `Origin` loopback) → `404`, 39 bytes. Antes da correção `"hexview.css" in _STATIC_FILES == False`. | `api.py` registrou `views-ops.js`, `tools.js`, `a11y.js`, `hexview.js` e `a11y.css` no mapa estático, mas esqueceu `hexview.css`. O teste existente `test_ui_assets.py` só varria tags `<script src>` do `index.html`, e `hexview.css` é injetado por JS, não declarado no HTML. `docs/HEX_VIEWER.md` explicitly documenta a injeção. | Adicionado `"hexview.css": "text/css; charset=utf-8"` a `_STATIC_FILES`. | `tests.test_ui_assets.WebAssetTests.test_every_web_asset_is_registered` (todo arquivo em `web/` precisa estar no mapa) e `test_dynamically_injected_hexview_css_is_served` (GET real ao servidor: status 200, `Content-Type: text/css`, corpo contém `.hv-panel`). | `garbage_intel/api.py`, `tests/test_ui_assets.py` |
| 2 | Contagem global de testes divergente: documentação afirma **505** testes, mas o branch consolidado descobre **915** (`unittest.defaultTestLoader.discover("tests")`) | **Baixa** | `python3 - <<'PY' ... discover("tests") ...` → 915; `git grep -h "def test_" main` → 505, `HEAD` → 915. README e `TESTING.md` dizem 505. | Os números foram congelados quando o wave de testes tinha 505 casos; a consolidação juntou os testes dos demais waves sem atualizar os totais globais. `ROADMAP.md` também está em 295 (herdado de `main`). | **Não aplicado neste branch**: `TESTING.md`, `ARCHITECTURE.md`, `API_REFERENCE.md`, `ROADMAP.md`, `DATABASE_SCHEMA.md`, `INSTALLATION.md` e `PLANO_OSINT_CSINT.md` são documentos proibidos para edição nesta missão; `README.md` isolado ficaria divergente de `TESTING.md`. Registrado para a sessão integradora atualizar o trio em conjunto. | Nenhum teste automatizado (não é comportamento de código). Verificação: contagem de `def test_` via AST e via loader. | `README.md`, `docs/TESTING.md`, `docs/ROADMAP.md` (somente leitura) |

## Verificações sem bug encontrado

- **Imports/ciclos**: todos os módulos `garbage_intel.*` importam sem erro; o único `__main__` que chama `argparse` na importação é comportamento pré-existente. Grafo estático só tem os ciclos já presentes em `main` (`db↔custody`, `intel↔cti_platforms`, `intel↔intel_br_connectors`, todos com imports tardios deliberados). Nenhum módulo novo importa outro módulo novo.
- **Nomes duplicados**: nenhuma definição duplicada de top level nos módulos; 183 rotas sem padrão ou handler repetido; nenhuma view de navegação repetida; nenhum path `/api/` ambíguo entre métodos.
- **Rotas**: todas as chamadas `api()` em `views-ops.js`, `tools.js`, `hexview.js` e `a11y.js` correspondem a rotas existentes; todos os handlers referenciados em `ROUTES` existem. Os 29 módulos Python adicionados no diff são bibliotecas puras, sem endpoints novos — nenhuma rota faltante foi identificada.
- **Migrações**: `MIGRATIONS` tem 20 entradas em ordem e sem duplicatas; `SCHEMA_VERSION = 17` e a divergência com 20 está documentada explicitamente em `DATABASE_SCHEMA.md` (intencional).
- **Compatibilidade Python 3.10+**: `parser_limits.py` usa `dataclass(slots=True)` (3.10+); `acquisition.py` usa `zoneinfo` (3.9+); nenhum uso de `tomllib`, `typing.Self`, `except*`, `type` statement ou `slots` em versão superior.
- **Comportamento de funções públicas**: `analyse_partition_table()` é aditiva; `_gzip_structure` produz preview/flag idênticos ao algoritmo antigo para tamanhos 0…2 MiB (comparação direta); `net.fetch` só muda quando o modo offline é ativado explicitamente (padrão desligado); `cti_export` mudou a política de TLP conforme `docs/CTI_EXPORT.md`, sem regressão nos testes existentes.

## Testes focados executados

```
python3 -m unittest -q tests.test_ui_assets tests.test_api tests.test_offline_guard \
  tests.test_net tests.test_parser_limits tests.test_file_intel tests.test_intel \
  tests.test_redaction tests.test_sniper_engine tests.test_cti_export \
  tests.test_assistant tests.test_cti_platforms tests.test_monitoring tests.test_cli
# Ran 133 tests — OK

python3 -m unittest -q tests.test_acquisition tests.test_bagit ... tests.test_windows_artifacts
# Ran 368 tests — OK
```

`node --check` passou para todo `web/*.js`. Nenhuma dependência ou acesso à rede foi adicionado.
