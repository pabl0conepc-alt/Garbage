# W13_COUNTS — re-sincronização das contagens de testes

Branch: `orchestration/w13-counts` (base `orchestration/wave-3` @
`e7a26bd5af8c61c55eb7c8cf1e1f2d56794d62b6`). Documentação e guard apenas;
nenhum código de produção, nenhuma rede, nenhuma dependência, nenhum merge.

## Evidência da medição

Fonte: `docs/W12_REVIEW_04.md` (revisor 4, worktree
`orchestration/w12-review-04` @ `e608953`, snapshot `orchestration/wave-3` @
`3cbf71e0085e94028d16dcab04d9a0c4583f4811`, 2026-11-29).

- `python3 -m unittest discover -s tests` →
  `Ran 3723 tests in 275.225s` —
  `FAILED (failures=5, errors=696, skipped=34)`.
- Rerun com `-f` parou no primeiro erro após 696 testes
  (`Ran 696 tests in 1129.385s`, `FAILED (errors=1, skipped=7)`) em
  `test_intel_runtime_improvements.CancellationTests.test_cancel_queued_run_when_pool_is_saturated`:
  o `tearDown` falhou em `tempfile.TemporaryDirectory.cleanup()` com
  `OSError [Errno 39] Directory not empty` (threads em segundo plano ainda
  escrevem no diretório; Python 3.14). Os erros de limpeza são do ambiente,
  não defeitos funcionais.
- Contagem adotada: **3723 rodados, 34 pulados, 3689 executados e aprovados**
  (3723 − 34 = 3689).
- Arquivos de teste: **221** `tests/test_*.py` no snapshot medido
  (`find tests -maxdepth 1 -name 'test_*.py' -type f | wc -l` → 221), contra
  os `193` documentados. Nota de base: o tronco continuou recebendo merges de
  módulos wave-3 após essa medição; o valor documentado segue a medição do
  revisor 4, conforme escopo desta tarefa.

Proveniência das baselines antigas: `3193 / 5 / 3188` vinha de guard que só
comparava documentos entre si e citava `docs/W7_SCAN_08.md` (inexistente em
wave-3); `3193 / 34 / 3159` vinha de `docs/W7_SCAN_13.md` e
`docs/W3_INDEX.md:239`. Ambas foram superadas pela medição acima.

## Arquivo / antes / depois

| Arquivo | Antes | Depois |
| --- | --- | --- |
| `README.md:331` (Testing) | 3193 run / 5 skipped / 3188 passed | 3723 run / 34 skipped / 3689 passed |
| `docs/TESTING.md:31` (Current result) | 3193 run / 5 skipped / 3188 passed | 3723 run / 34 skipped / 3689 passed |
| `DEVELOPMENT_STATUS.md:10` (Test suite) | 3193 run / 5 skipped / 3188 passed | 3723 run / 34 skipped / 3689 passed |
| `DEVELOPMENT_STATUS.md:1-13` (escopo) | wave-1 e wave-2 | wave-1, wave-2 e wave-3 (+ índice W3 e bullet dos 60 módulos) |
| `docs/ROADMAP.md:25` (fase 10) | 3193 / 5 skips / 3188 passed | 3723 / 34 skips / 3689 passed |
| `docs/ROADMAP.md:172` (Phase 10 — tests) | 915 testes (marco histórico) | 915 mantido como marco histórico + nota do consolidado 3723/34/3689 |
| `docs/AUDITORIA_PLATAFORMA.md:20` | 193 arquivos, 3193 / 5 / 3188 | 221 arquivos, 3723 / 34 / 3689 |
| `docs/W3_INDEX.md:239` | 3193 testes, 34 skipped, 3159 aprovados | 3723 testes, 34 skipped, 3689 aprovados |
| `docs/W7_SCAN_13.md:42-57` | medição 3193/34/3159 (447.684s) e linhas propostas antigas | medição 3723/34/3689 (275.225s) com evidência do revisor 4 e linhas propostas atualizadas |
| `tools/check_test_count_docs.py` | baseline `MEASURED_RUN=3193`, `MEASURED_SKIPPED=5`; comentários citando `docs/W7_SCAN_08.md` | baseline `3723` / `34`; comentários e mensagens citando `docs/W12_REVIEW_04.md` |

As únicas ocorrências restantes de `3193` estão em `docs/W7_SCAN_13.md`,
explicitamente marcadas como medição anterior superada (proveniência).
Nenhum código de produção foi alterado.

## Guard

```
$ python3 tools/check_test_count_docs.py
Documented test counts agree (README.md: 3723 run / 34 skipped,
DEVELOPMENT_STATUS.md: 3723 run / 34 skipped, TESTING.md: 3723 run / 34
skipped); matches measured 3723 run / 34 skipped.
exit=0
```

`python3 -m py_compile tools/check_test_count_docs.py` também passou.

## Hashes (SHA-256, após edição)

- `README.md` `1f6a73a325e424da3e223b7ee14ec924b9793c75434c3270c16be7c748c30414`
- `DEVELOPMENT_STATUS.md` `312baedb4a5ae4668968d0820c8ba0a78ec9e8f9a2a39108d898a41d83232bda`
- `docs/TESTING.md` `1118e16caea392e512d925daf77fc70acfcaa9474918f8b698d40a6f39410cfc`
- `docs/ROADMAP.md` `28287592cb71b10316d059bec2ce397b731534cc8703c748caec5575ff226a6c`
- `docs/AUDITORIA_PLATAFORMA.md` `82b68c0f31ebd24239a37ed1119995a07c4721235af58106521f6dfcb5c4f103`
- `docs/W3_INDEX.md` `b6d6dea42236378fe47aa16cf6d2d6234c7f3816a9cbafc121224b84e8d0d4a6`
- `docs/W7_SCAN_13.md` `d43d155b46c6c603aec285766ad8c9683ec3fe478eda7d15a714a9f01850a7c2`
- `tools/check_test_count_docs.py` `8861e0411385d12a3efd4fdeadf22cbfbe3be02a0abbf62d1619167111548156`

## Não-objetivos

Sem rede, sem dependências de terceiros, sem alteração de código de produção,
sem merge e sem reexecução completa da suíte (a evidência é a medição do
revisor 4).
