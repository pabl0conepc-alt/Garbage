# W8 FIX 03 — sync da contagem de testes e repair do guard

Data: 2026-11-29. Branch: `orchestration/w8-fix-03` (base `ac7e764`,
`orchestration/wave-4`). Nenhum merge foi realizado.

## Objetivo

Aplicar o resultado medido em `docs/W7_SCAN_08.md` (branch
`orchestration/w7-scan-08`) aos documentos que trazem o resultado *corrente* da
suíte: **3193 testes / 5 skips / 3188 executados e aprovados** (medição em
`orchestration/wave-3`, `9105383`, com `OK (skipped=5)` e exit 0).

## Arquivos alterados e contagens aplicadas

| Arquivo | Antes | Depois |
| --- | --- | --- |
| `README.md` (§ Testing) | 1517 run / 5 skips / 1512 passed | **3193 run / 5 skips / 3188 passed** |
| `DEVELOPMENT_STATUS.md` (linha 10) | 1517 / 5 / 1512 | **3193 / 5 / 3188** |
| `docs/TESTING.md` (§ 2, Current result) | 1517 / 5 / 1512 | **3193 / 5 / 3188** |
| `docs/TESTING.md` (§ Skipped tests) | "All 14 skips" + tabela com 14 entradas nativas | **"All 5 skips" + tabela com as 5 entradas reais** |
| `docs/ROADMAP.md` (fase 10) | 1517 / 5 / 1512; "(295 tests at phase completion)" | **3193 / 5 / 3188**; "(295 ...)" mantido como marco histórico da fase |
| `docs/AUDITORIA_PLATAFORMA.md` (linha 20) | "30 arquivos, 226 testes ... 1517 testes (5 pulados, 1512 ...)" | snapshot "30 arquivos, 226 testes na data da auditoria" preservado; parte consolidada de 2026-11-29 passa a **193 arquivos, 3193 testes (5 pulados, 3188 aprovados)** |

O texto que atribuía os skips a bibliotecas nativas ausentes foi substituído
pelos 5 skips observados. Os snapshots datados (ROADMAP fase 1, auditoria "na
data da auditoria") permanecem como registros históricos.

## Como os 5 skips foram identificados

O relatório W7 trazia apenas a contagem (5), não os nomes. A suíte completa
foi iniciada no worktree de `wave-3` (`/home/pablo/Documentos/Projeto Padrão/Garbage`,
com `native/build` presente) e interrompida antes de listar os skips; em
seguida, os módulos com decorators de skip foram executados de forma focada:

```
python3 -m unittest -v tests.test_native tests.test_native_fallbacks \
  tests.test_analytics_graph tests.test_embedded_scan tests.test_fuzzy_hash \
  tests.test_typosquat tests.test_run_scripts tests.test_ui_assets \
  tests.test_pending_fixes tests.test_plugin_sandbox \
  tests.test_document_metadata tests.test_forensics tests.test_sigma_validator
# Ran 159 tests in 19.307s — OK (skipped=5)
```

Os 5 skips são todos `test_run_scripts.PowerShellLauncherTests`
(`PowerShell is not available`): `test_spaces_and_unicode_survive`,
`test_database_and_port_from_environment`,
`test_explicit_flags_win_over_environment`,
`test_port_environment_is_scoped_to_serve_and_app`,
`test_missing_python_message`. Com as bibliotecas nativas compiladas e Node
disponível, os testes nativos e de UI executam e passam; o equivalente POSIX
dos launchers também passa.

## Guard de contagem (`tools/check_test_count_docs.py`)

Antes: comparava só README × TESTING, aceitava qualquer `N` e retornava 0 com
números defasados (falso positivo de +1676 testes), além de carregar o
comentário stale "505 ... 14 skipped".

Depois:

- Baseline medida embutida (`MEASURED_RUN = 3193`, `MEASURED_SKIPPED = 5`),
  com referência a `docs/W7_SCAN_08.md` no cabeçalho; comentário stale removido.
- Três documentos verificados por padrão:
  `README.md`, `DEVELOPMENT_STATUS.md` e `docs/TESTING.md`.
- Novas opções `--expected N` e `--skipped N` para migrar o baseline após uma
  nova medição; valores impossíveis são rejeitados com exit 2.
- Validação por arquivo: claim única `**N tests run, OK (M skipped)**`,
  `N/M` igual ao baseline, `passed + skipped == run` com claim de passed única
  (aceita quebra de linha entre "executed" e "and passed"), e consistência
  mútua entre os três documentos.
- Saída de sucesso explicita o baseline:
  `Documented test counts agree (...); matches measured 3193 run / 5 skipped.`

## Testes do guard

Novo arquivo `tests/test_check_test_count_docs.py` (9 testes): baseline e os 3
arquivos default, parsing de claims, três documentos coerentes aprovados,
regressão 1517/1517/1517 reprovada com "expected 3193 run / 5 skipped",
override via `--expected/--skipped`, divergência entre arquivos, aritmética e
claims ausentes/duplicadas, exit codes e output da CLI, baseline impossível.

```
python3 -m unittest tests.test_check_test_count_docs -v
# Ran 9 tests in 0.052s — OK

python3 tools/check_test_count_docs.py
# Documented test counts agree (README.md: 3193 run / 5 skipped,
# DEVELOPMENT_STATUS.md: 3193 run / 5 skipped, TESTING.md: 3193 run / 5 skipped);
# matches measured 3193 run / 5 skipped.  EXIT=0
```

Observação: os 9 testes novos entram na descoberta da suíte; uma próxima
medição completa poderá reportar 3193 + 9 testes. Os documentos e o baseline
do guard seguem a medição W7 (3193), conforme o escopo desta missão; a
atualização para uma nova medição pode ser feita com `--expected`.

Nenhum merge, nenhuma alteração de código de produção e nenhum documento
protegido fora da exceção autorizada nesta missão.
