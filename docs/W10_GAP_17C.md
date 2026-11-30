# W10_GAP_17C — fechamento de lacunas G-0835..G-0850 (wave-3)

Branch `orchestration/w10-w3-17c`, base `orchestration/wave-3` @ `9105383`.
Escopo: bloco 17C (triagem estática de amostras locais) do catálogo.
Referência: `git show orchestration/w3-17c:docs/W3_17C.md`,
`...:garbage_intel/static_triage.py` e `...:tests/test_w3_17c.py`
(commit `6f51bda`).

Para cada ID foram conferidos **(a)** implementação, **(b)** documento/docstring,
**(c)** teste nominal, **(d)** módulo offline/somente leitura e **(e)**
não-objetivos (sem execução, detonação, montagem, rede, veredito ou dados
pessoais). **Nenhuma amostra foi executada**: todas as entradas são bytes
sintéticos construídos em memória pelos testes.

## Diagnóstico

O merge `6c49e9f` trouxe os três arquivos de 17C e a unificação `97d94ff`
incorporou o bloco em `garbage_intel/static_triage.py` com os renames de
colisão `__w3_17c`. Comparação normalizada (aplicando os renames
`MAX_INPUT_BYTES__w3_17c`, `_bytes__w3_17c`, `_text__w3_17c`,
`_sha256__w3_17c`) contra a referência: **sem diferenças funcionais** — apenas
linhas em branco e aspas em `__all__`. `docs/W3_17C.md` e
`tests/test_w3_17c.py` estavam byte-idênticos à referência. Não havia módulo
duplicado nem perda de funções.

**Lacunas encontradas:**

1. **G-0840 (documentação)** — a tabela de `docs/W3_17C.md` afirmava que
   corpus benigno vazio produzia `allowed=false`. O código rejeita corpus
   vazio/inválido com `ValidationError` e o teste canônico
   `test_requires_non_empty_corpus` já impunha esse contrato. Documento
   corrigido.
2. **G-0835 (cobertura de teste)** — `srcdoc`/`inline_documents` e o limite de
   200 caracteres dos previews não tinham cenário dedicado na suíte canônica.
   Cobertura acrescentada no teste de regressão.
3. **Auditoria (cobertura de teste)** — não existia teste que guardasse, após a
   unificação, a presença dos 16 IDs, a preservação dos renames de colisão, o
   AST offline e os marcadores estruturais de não-objetivos.

Nenhuma lacuna de **implementação**, **offline** ou **não-objetivos** foi
encontrada nas 15 funções do bloco; G-0836 permanece deliberadamente
delegado a `modules/legacy_formats.analyse_lnk`.

## Auditoria por ID

`I` = implementação, `D` = doc/docstring, `T` = teste, `O` = offline,
`N` = não-objetivos. `corr.` = corrigido/ampliado neste commit.

| ID | Função pública | I | D | T | O | N |
| --- | --- | --- | --- | --- | --- | --- |
| G-0835 | `html_event_handlers` | ok | ok | corr. | ok | ok (`not_executed`) |
| G-0836 | `analyse_lnk` (já existente, não duplicado) | ok | ok | ok | ok | ok |
| G-0837 | `iso_boot_autorun` | ok | ok | ok | ok | ok (`not_executed`) |
| G-0838 | `yara_rule_metadata` | ok | ok | ok | ok | ok (hash da fonte, sem bytes) |
| G-0839 | `approved_yara_scan` | ok | ok | ok | ok | ok (`not_executed`, only-approved) |
| G-0840 | `validate_yara_for_bulk` | ok | corr. | corr. | ok | ok (`allowed` explícito) |
| G-0841 | `separate_signals` | ok | ok | ok | ok | ok (campos separados, sem veredito) |
| G-0842 | `import_clamav_result` | ok | ok | ok | ok | ok (versões ≠ veredito) |
| G-0843 | `compare_scanner_results` | ok | ok | ok | ok | ok (`winner=None`) |
| G-0844 | `static_indicator_catalog` / `STATIC_INDICATOR_CATALOG` | ok | ok | ok | ok | ok (`code`/`meaning`/`signal`/`not`) |
| G-0845 | `manual_review_regions` | ok | ok | ok | ok | ok (nenhuma ferramenta executada) |
| G-0846 | `static_coverage_report` | ok | ok | ok | ok | ok (`not_examined` explícito) |
| G-0847 | `store_sample` | ok | ok | ok | ok | ok (dir explícito, `O_EXCL`, `0600`) |
| G-0848 | `hash_reference` | ok | ok | ok | ok | ok (`bytes_stored=false`) |
| G-0849 | `benign_corpus` / `check_parser_false_positives` | ok | ok | ok | ok | ok (corpus sintético em memória) |
| G-0850 | `open_warnings` | ok | ok | ok | ok | ok (`not_opened=true`) |

## Evidência de offline e não-objetivos

AST de `garbage_intel/static_triage.py`: imports apenas stdlib e auxiliares
locais (`errors`, `modules.fuzzy_hash`, `modules.yara_engine`,
`modules.legacy_formats`, `modules.x509`); nenhum de `http`,
`http.client`, `requests`, `socket`, `subprocess` ou `urllib.request`, e
nenhuma chamada a `eval`, `exec`, `system`, `popen`, `urlopen` ou
`__import__`. O único uso de `os` no bloco é `store_sample` (`os.open` com
`O_CREAT|O_EXCL` e modo `0600`, `os.fdopen`, `realpath`, `isdir`, `join`,
`unlink` no rollback), sempre em diretório escolhido explicitamente pelo
chamador. `yara_engine` é local e em memória; nenhum binário externo é
invocado. Nenhuma saída contém pessoas, identidades ou veredito de malware.

## Correções e teste de regressão

- `docs/W3_17C.md`: linha de G-0840 passa a distinguir `allowed=false`
  (match em amostra benigna) de `ValidationError` (corpus vazio/inválido).
- `tests/test_w10_gap_17c.py` (9 testes): presença e docstring com o ID das
  15 funções; skip intencional de G-0836; cobertura dos 16 IDs no doc e na
  suíte canônica; renames `__w3_17c` e entradas de `__all__`; AST offline;
  marcadores de não-objetivos; contrato de corpus vazio de G-0840; `srcdoc`
  e preview limitado de G-0835; serialização nominal dos relatórios.

Arquivos canônicos `garbage_intel/static_triage.py` e
`tests/test_w3_17c.py` não foram alterados. Nenhum módulo foi duplicado.

## Execução (somente testes afetados)

```
python3 -m unittest tests.test_w3_17c tests.test_w10_gap_17c
# Ran 41 tests — OK (32 canônicos + 9 de regressão)
```

## Hashes SHA-256 dos arquivos alterados

```
bf3f81004dfe3c4a7c1d2ca8386c8c3aa9360132a3208863ef9b66df157437a3  docs/W3_17C.md
bb123842e36f71de4b1b4e0f335848941b7a38d50c42c06868e3df44c8dc7c26  tests/test_w10_gap_17c.py
```

Documentos protegidos (README, TESTING, ARCHITECTURE, API_REFERENCE, ROADMAP,
DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) não foram
editados. `api.py`, `web/`, `db.py` e demais módulos/testes não foram tocados.
Commit sem merge.
