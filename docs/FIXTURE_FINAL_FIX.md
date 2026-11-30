# Correção final do auditor de fixtures

Data: 2026-11-29. Branch: `orchestration/wave2-fix-fixture-final`
(worktree `.worktrees/w2-fix-fixture-final`). Stdlib-only, sem rede, sem merge.

## Causa raiz

Quatro intenções legítimas entraram em colisão:

1. `c8ab4ba`/`5c5c181` (privacidade): falha de leitura deixou de ser engolida e
   `zlib.error` passou a propagar quando o membro corrompido não tem payload
   utilizável.
2. `e60409f` (hardening): orçamento único de expansão gzip
   (`MAX_EXPANDED_BYTES`/`MAX_DECOMPRESSED_BYTES`) e rótulos de credencial com
   limites de palavra (`\b`) e formato fixo por tipo.
3. `7bee1ec` (`fix-docs`): `12345678909` (o exemplo canônico
   `123.456.789-09`) foi acrescentado a `_SYNTHETIC_DOCUMENTS`, e apenas
   `tests/test_fixture_audit.py` foi ajustado para ignorá-lo.
4. `e60409f` também criou `tests/test_fixture_check_tool.py` e
   `1bd410e` criou `tests/test_edge_fixture_audit.py` usando **o mesmo valor**
   como CPF válido "deliberadamente não allowlisted".

Como a allow-list compara os dígitos normalizados, um mesmo valor passou a ser
exigido como finding em dois módulos e como "synthético, ignorado" em outro.
Daí as quatro falhas: os dois testes de contagem/CLI, o teste de gzip dentro do
limite e o teste de múltiplos documentos por linha.

## Correção (somente `garbage_intel/fixture_audit.py`)

- `_SYNTHETIC_DOCUMENTS` mantém os cinco valores, incluindo `12345678909`.
- O exemplo canônico de ensino é suprimido apenas em fixtures que se declaram
  explicitamente como amostras sintéticas: algum componente do caminho contém
  `synthetic` (`synthetic.json` em `test_fixture_audit`, `synthetic.txt` em
  `test_edge_fixture_audit`). Em fixtures realistas o mesmo valor continua sendo
  sinalizado normalmente, como exigem `test_fixture_check_tool.py` e
  `test_edge_fixture_audit.py`. Os outros quatro valores permanecem
  incondicionalmente allowlisted.
- Nenhum teste foi alterado ou enfraquecido; nenhuma asserção foi removida.

Invariantes preservados: orçamento compartilhado de expansão gzip, propagação
de `zlib.error` em membro sem payload, nenhuma impressão de valores, allow-list
documentada do CPF sintético e contagens por tipo (`format_summary`,
`summarize_findings`, `format_report`).

## Verificação

Comandos executados (somente os módulos permitidos):

```sh
python3 -m unittest tests.test_fixture_check_tool tests.test_edge_fixture_audit tests.test_fixture_audit tests.test_ci_docs
```

Resultado: **40 testes, OK**.
