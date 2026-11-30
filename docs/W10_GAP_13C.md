# W10 — fechamento de lacunas G-0635..G-0650 (wave-3 / 13c)

Auditoria do bloco de ciclo de vida de vulnerabilidades implementado em
`garbage_intel/vuln_lifecycle.py`. Referência comparada com
`git show orchestration/w3-13c:docs/W3_13C.md`,
`git show orchestration/w3-13c:garbage_intel/vuln_lifecycle.py` e
`git show orchestration/w3-13c:tests/test_w3_13c.py`.

**Nenhum módulo foi duplicado.** O bloco G-0635..G-0650 permanece apenas na
seção dedicada de `garbage_intel/vuln_lifecycle.py` (módulo unificado que
também abriga G-0618..G-0634); nenhum arquivo novo de implementação foi criado.
As 16 funções públicas do bloco continuam exportadas em `__all__`.

## Verificação por ID

| ID | Função | Implementação | Doc | Teste | Offline | Não-objetivos |
| --- | --- | --- | --- | --- | --- | --- |
| G-0635 | `parse_ghsa()` | ok | ok | ok | ok | ok |
| G-0636 | `import_osv()`, `validate_affected_range()` | **lacuna 1** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-0637 | `native_identifier()` | **lacuna 2** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-0638 | `classify_matches()` | ok | ok | ok | ok | ok |
| G-0639 | `version_status()`, `needs_manual_review()` | ok | ok | ok | ok | ok |
| G-0640 | `apply_filters()` | ok | ok | ok | ok | ok |
| G-0641 | `remediation_plan()` | ok | ok | ok | ok | ok |
| G-0642 | `breaking_change_risk()` | ok | ok | ok | ok | ok |
| G-0643 | `record_regression_test()` | ok | ok | ok | ok | ok |
| G-0644 | `import_patch_status()` | ok | ok | ok | ok | ok |
| G-0645 | `compare_patch_baseline()` | **lacuna 3** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-0646 | `coverage_matrix()` | ok | ok | ok | ok | ok |
| G-0647 | `register_false_positive()`, `is_valid()` | ok | ok | ok | ok | ok |
| G-0648 | `reevaluate_exceptions()` | ok | ok | ok | ok | ok |
| G-0649 | `export_vex()`, `export_cdx_vdr()`, `validate_schema()` | **lacuna 4** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-0650 | `build_fixtures()`, `validate_fixtures()` | ok | ok | ok | ok | ok |

## Lacunas corrigidas

1. **G-0636 (implementação)** — `import_osv()` aceitava somente IDs do tipo
   `PYSEC-2024-42` / `GO-2024-7` / `RUSTSEC-2024-1` e rejeitava registros OSV
   cujo `id` é um `GHSA-xxxx-xxxx-xxxx` (forma comum na própria base OSV).
   Novo `_OSV_ID_RE` aceita as duas formas sem inventar identificadores;
   `source_id` continua integralmente preservado.
2. **G-0637 (implementação)** — `native_identifier()` lido de um mapeamento
   bruto ignorava um CVE fornecido apenas em `aliases` e devolvia o ID nativo.
   Passa a procurar o CVE em `cves` e, na ausência, em `aliases`; o fallback
   para `source_id`/`id`/`ghsa_id` permanece quando não há CVE.
3. **G-0645 (implementação)** — a docstring prometia chaves de baseline
   `"pacote|SO"`, mas `compare_patch_baseline()` só consultava `pacote` e
   `pacote|any`: um baseline `{"openssl|linux": "installed"}` era
   silenciosamente ignorado (nem conforme, nem desvio). Agora a chave
   qualificada é honrada e o status comparado é o daquele SO; chaves nuas
   mantêm o comportamento anterior (último SO visto).
4. **G-0649 (implementação)** — `validate_schema()` não reconhecia `minItems`
   e `export_vex()`/`export_cdx_vdr()` emitiam documentos válidos segundo o
   subconjunto de schema mesmo com `products`/`affects` vazios, ou seja,
   afirmações que não identificam nenhum produto. O validador passa a suportar
   `minItems`; `products` (VEX) e `affects` (VDR) exigem ao menos um item.
   Nenhum documento inválido é devolvido; entradas inválidas levantam
   `ValidationError`.

`docs/W3_13C.md` foi ajustado para refletir os quatro comportamentos e a nova
contagem de testes. Nenhum documento proibido
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/INSTALLATION/
PLANO_OSINT/DEVELOPMENT_STATUS) foi alterado.

## Offline e não-objetivos

O módulo continua `stdlib-only` (`copy`, `hashlib`, `json`, `re`, `collections`,
`dataclasses`, `datetime`, `statistics`, `typing`) e não importa `socket`,
`urllib`, `requests`, `subprocess`, `os` ou `pathlib`. Os 19 pontos de entrada
do bloco foram exercitados com `pathlib.Path` e com um objeto com `.read()`:
nenhum abriu arquivo, chamou `.read()` ou tocou rede/credenciais/banco; os
valores são apenas classificados ou rejeitados com `ValidationError`.
Nenhuma API pública, `api.py`, `web/` ou `db.py` foi alterada e nenhum conteúdo
de documento é executado.

## Testes de regressão

Adicionados 4 testes em `tests/test_w3_13c.py` (22 → 26), classe
`TestGapClosures`:

- `test_osv_ghsa_identifier_0636`
- `test_native_identifier_alias_in_mapping_0637`
- `test_baseline_os_qualified_keys_0645`
- `test_export_requires_products_0649`

Execução isolada (única suíte afetada):

```
python -m unittest tests.test_w3_13c   # Ran 26 tests — OK
```

