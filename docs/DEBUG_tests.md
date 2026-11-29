# Depuração da qualidade dos testes (branch consolidada wave-1)

Escopo: `orchestration/wave1-dbg-tests` (base `main`, 73 commits consolidados,
31 arquivos de teste novos/alterados). Nenhuma dependência, rede ou suíte
completa foi usada: apenas os testes alterados foram executados.

## Medições reproduzíveis

| Medição | Valor |
| --- | --- |
| Testes coletados (`unittest.TestLoader().discover('tests')`) | **915** |
| Skips estáticos (9+2 `test_native`, 1 `test_embedded_scan`, 1 `test_fuzzy_hash`, 1 `test_typosquat`) | **14** |
| Testes executados | **901** |
| Testes em `main` (baseline dos docs) | 505 |

## Problemas

| # | Problema | Severidade | Repro | Causa | Correção | Arquivo |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Contagem documentada divergente: `README.md` e `docs/TESTING.md` anunciam 505 testes (491 executados + 14 skips); a branch consolidada tem 915 (901 + 14). | Alta | `python3 -c "import unittest; s=unittest.TestLoader().discover('tests'); ..."` → 915; `git show main:docs/TESTING.md` → 505. | Documentação escrita no baseline `main`/`w1-test-suite` e não reatualizada após os 31 módulos de teste mesclados. | **Registrado para correção centralizada**: atualizar para 915 testes, 901 executados, 14 skips. Não editei os docs protegidos. | `README.md:295`, `docs/TESTING.md:24` (não alterados) |
| 2 | Teste com efeito colateral no pool global `intel._BACKGROUND` e no registro global `_CANCEL_EVENTS`. Submetia 5 bloqueadores de 10 s aos 4 workers compartilhados, dependia da contagem privada de workers e deixava o job real da consulta enfileirado para rodar após o `tearDown` (banco temporário já removido). | Alta | Rodar só `RuntimeTests.test_cancel_run_when_background_pool_is_saturated`: 5,5 s para 3 testes de cancelamento; inspecionar `intel._BACKGROUND.submit` mostra os 5 bloqueadores no pool do processo. | O teste usava o executor do módulo como dispositivo de sincronização em vez de isolar a dependência. | Substituído por `NeverStartsPool` local (registra jobs, nunca executa) + `_CANCEL_EVENTS` e relógio isolados por `patch.object`. Novos asserts: job permanece enfileirado, nenhum job executado, nenhum evento de cancelamento vazado. Tempo dos 3 testes: 5,5 s → ~0,8 s. | `tests/test_sniper_engine.py:267` |
| 3 | Flakiness de timing: `time.sleep(0.5)` e `time.sleep(0.3)` usados como sincronização para o estado `running`. O estado já é gravado sincronamente por `start_search`/`run_query`, então o sleep é desnecessário e, sob carga, não garante nada. O próprio `TESTING.md` registra uma falha intermitente em `test_cancel_run`. | Média | `time.sleep` nas linhas 180 e 248 (versão original); falha intermitente documentada em `docs/TESTING.md:26`. | Sincronização por tempo em vez de verificação de pré-condição. | Sleeps removidos; pré-condição explicitamente afirmada (`status == "running"`). 3 execuções repetidas dos testes alterados: OK estável. | `tests/test_sniper_engine.py:190`, `:260` |
| 4 | Teste de auditoria de fixtures que passa sem auditar nada: `scan_paths([DEFAULT_FIXTURES]) == []` também vale quando o diretório não existe ou está vazio. | Média | Deletar/esvaziar `tests/fixtures` → `test_current_repository_fixtures_are_clean` continua passando. | Ausência de assert de que há arquivos para varrer. | Acrescentado `assertTrue(files)` sobre o conteúdo de `DEFAULT_FIXTURES` antes do scan. | `tests/test_fixture_audit.py:82` |
| 5 | O teste chamava `123.456.789-09` de "exemplo sintético bem conhecido" e, no mesmo arquivo, esperava que o scanner o sinalizasse como `valid-looking cpf`. A lista de permitidos do módulo não inclui esse valor, então a expectativa contradiz o próprio comentário. | Média | `CPF = "123.456.789-09"` + `self.assertTrue(is_valid_cpf(CPF))` + `assertEqual(..., ["valid-looking cpf", ...])`; `garbage_intel/fixture_audit.py` → `_SYNTHETIC_DOCUMENTS` não contém `12345678909`. | Allow-list incompleta em relação aos valores sintéticos documentados. | Dado de teste trocado por CPF válido não documentado como sintético (`135.792.468-28`). **Pendência registrada para correção centralizada**: incluir `12345678909` em `_SYNTHETIC_DOCUMENTS` se a intenção for tratá-lo como sintético. | `tests/test_fixture_audit.py:20` (teste) / `garbage_intel/fixture_audit.py:29` (não alterado) |
| 6 | Um CNPJ com aparência de empresa real (`33.000.167/0001-01`, presente em `docs/SNIPER.md` e em `tests/test_br_search.py`) nunca é examinado pelo auditor padrão, que só varre `tests/fixtures`. | Média | `scan_paths([DEFAULT_FIXTURES])` ignora arquivos `.py`/`.md` fora do diretório de fixtures; `test_br_search.py:50` usa o valor como exemplo "válido". | Escopo do auditor limitado a `tests/fixtures`. | Novo teste de regressão confirma que um CNPJ dessa forma é sinalizado se copiado para um fixture compartilhável; cobertura do padrão real de dados mantida. | `tests/test_fixture_audit.py:59` |
| 7 | Assert fraco: `test_defaults_are_permissive_for_existing_parsers` chamava quatro funções sem nenhum `assert`; uma implementação no-op passaria. | Baixa | Método continha somente `check_depth(64)`, `check_item(100_000)`, `check_string(...)`, `check_number(...)`. | Teste verificava apenas ausência de exceção, não os limites. | Afirmados os valores exatos de `Limits()` e o comportamento em `limite` e `limite+1` para profundidade, itens e dígitos. | `tests/test_parser_limits.py:48` |
| 8 | Assert fraco de substring no wiring da nova view `ops`: `assertIn("G.views.ops", view)` e `assertIn('{ view: "ops"', app)` passam se as strings estiverem em comentário ou código morto. | Baixa | Inserir as duas strings em comentário manteria o teste verde. | Verificação textual em vez de verificar a entrada completa de navegação e o renderer disparado por `route()`. | Expressão regular exige entrada NAV completa (view/label/tab/icon), `async function renderOps(` e `G.views.ops = renderOps;`, além da inclusão do script no `index.html`. | `tests/test_ui_assets.py:25` |
| 9 | Cobertura ausente em módulo novo: `intel_research_connectors._openalex` trocou o `replace()` literal por `mask_secrets()` para chave devolvida codificada em URL de redirecionamento; o teste existente cobria apenas a forma literal. | Média | Reverter para `.replace(f"api_key={key}", ...)` deixaria `&echo=oa%2Dkey%2D1234` vazar em `Finding.source_url` sem que nenhum teste falhasse. | Mudança de produção sem teste correspondente. | Novo teste com `FETCH` falso devolvendo `final_url` com a chave codificada; afirma que nem a chave nem sua forma codificada aparecem na proveniência. | `tests/test_research.py:69` |

## Não alterado / pendente de correção centralizada

- `README.md`, `docs/TESTING.md` — item 1 (números 505 → 915).
- `garbage_intel/fixture_audit.py` — item 5 (allow-list de CPF sintético).
- `docs/SNIPER.md`, `tests/test_br_search.py` — item 6 (CNPJ com aparência real em exemplo público); avaliar substituição por `#00000000000191`.
- `docs/ROADMAP.md:24` (295 testes) e `docs/AUDITORIA_PLATAFORMA.md:20` (226 testes/30 arquivos) são marcos históricos datados, não divergências da branch atual. Contagens por módulo (`BULK_IMPORT` 18, `CAPA_IMPORT` 8, `LINUX_ARTIFACTS` 9, `REVERSE_EXPORT` 19, `SBOM` 14, `SMB_PARSER` 9) foram conferidas e conferem.

## O que não foi encontrado

- Nenhum teste novo depende da ordem de execução entre classes: os estados globais encontrados (registro de conectores em `test_sniper_engine`, singleton do guard offline, diretório de trabalho em `test_sigma_validator`) são limpos em `setUp`/`tearDown` ou em `finally`.
- Nenhum outro `sleep` de sincronização nos 31 arquivos novos; os testes de concorrência usam apenas `ThreadPoolExecutor` local.
- Nenhum fixture sob `tests/fixtures` contém CPF/CNPJ com dígitos verificadores válidos fora da lista sintética (varredura local, somente leitura).
