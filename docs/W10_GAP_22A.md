# W10-GAP-22A — fechamento de lacunas G-1051..G-1075 (wave-3)

Branch `orchestration/w10-w3-22a`, base `orchestration/wave-3` @ `9105383`.
Escopo: bloco 22 (importação/normalização local) do catálogo. Para cada ID
foram conferidos **(a)** implementação, **(b)** documento/docstring da API
pública citando o ID, **(c)** cenário nominal em teste, **(d)** presença do
código/doc/testes no tronco após os merges e módulo offline/stdlib, e
**(e)** não-objetivos (somente leitura da origem, nenhum banco/API/rede).

## Diagnóstico

Os merges `26f879d` (w3-22a) e `9105383` (w3-22b) em `wave-3` foram feitos
com `-s ours`: nenhum conteúdo do bloco 22A chegou ao tronco. O conteúdo
canônico foi recuperado de `git show orchestration/w3-22a:...` (doc e teste) e
de `git show orchestration/w7-restore-lost:garbage_intel/ingest_pipeline.py`
(módulo, conforme `docs/W7_RESTORE_LOST.md`, hash
`1495b182247a098628245854bf1f269bc20920b9d9ea9afc6024f37338646e52`).
Nenhum arquivo foi reescrito do zero e nenhum módulo foi duplicado: G-1051 a
G-1053 continuam apenas em `bulk_import.py` e G-1054 a G-1075 apenas em
`ingest_pipeline.py`.

**Lacunas encontradas:**

1. `garbage_intel/ingest_pipeline.py`, `docs/W3_22A.md` e
   `tests/test_w3_22a.py` (26 testes) ausentes em `wave-3` — restaurados.
2. **(b)** 37 símbolos públicos das duas áreas 22 citavam o ID apenas no
   cabeçalho do módulo/doc, não na própria docstring (`iter_jsonl`,
   `read_parquet_metadata`, `IncrementalReader`, `canonical_json`,
   `canonical_hash`, `SchemaDefinition`, `SchemaCatalog`, `EncodingInfo`,
   `map_record`, `TransformRegistry`, `RawFragment`, `Quarantine`,
   `NormalizedRecord`, `ImportPipeline.run`, ...). Tags adicionadas e
   protegidas por meta-teste.
3. **(c)** os 3 IDs de `bulk_import.py` não tinham um *teste de auditoria*
   explícito por ID; `tests/test_w10_gap_22a.py` acrescenta um cenário de
   sucesso para cada um dos 25 IDs.
4. **(e) bug real em G-1073:** `reprocess_quarantine()` removia do arquivo de
   saída **todas** as entradas que compartilhavam o mesmo número de linha com
   uma entrada selecionada. Em uma fila com registros de dois lotes/fontes,
   uma entrada intocada era descartada e a rejeitada permanecia. A seleção
   agora usa identidade `(batch_id, linha, offset, digest)`; o bug tem teste
   de regressão.

## Auditoria por ID

`I` = implementação, `D` = doc/docstring, `T` = teste nominal, `O` = offline,
`N` = não-objetivos. `rest.` = arquivo restaurado neste commit.

| ID | API principal | I | D | T | O | N |
| --- | --- | --- | --- | --- | --- | --- |
| G-1051 | `bulk_import.iter_jsonl` | OK | tag + doc | OK | OK | OK |
| G-1052 | `bulk_import.read_parquet_metadata` | OK | tag + doc | OK | OK | OK (só footer) |
| G-1053 | `bulk_import.IncrementalReader` | OK | tag + doc | OK | OK | OK |
| G-1054 | `detect_encoding`, `EncodingInfo` | rest. | tag | rest. | OK | OK |
| G-1055 | `decode_bytes`, `DecodedLine`, `RawFragmentStore` | rest. | tag | rest. | OK | OK |
| G-1056 | `SchemaDefinition`, `SchemaCatalog` | rest. | tag | rest. | OK | OK |
| G-1057 | `validate_json_schema`, `preflight_dataset` | rest. | tag | rest. | OK | OK |
| G-1058 | `map_record`, `MappingResult` | rest. | tag | rest. | OK | OK |
| G-1059 | `read_csv_header`, `positional_key`, `resolve_mapping` | rest. | tag | rest. | OK | OK |
| G-1060 | `ColumnMapping`, `MappingStore` | rest. | tag | rest. | OK | OK |
| G-1061 | `preview_dataset`, `Preview` | rest. | tag | rest. | OK | OK |
| G-1062 | `ImportReport`, `ImportPipeline.run` | rest. | tag | rest. | OK | OK |
| G-1063 | `write_error_report` | rest. | tag | rest. | OK | OK |
| G-1064 | `ImportPipeline.run`, `snapshot()`, `batches_path` | rest. | tag | rest. | OK | OK |
| G-1065 | hashes canônicos no estado, `resume=False` | rest. | tag | rest. | OK | OK |
| G-1066 | `manifest()`, `stable_batch_id()` | rest. | tag | rest. | OK | OK |
| G-1067 | `NormalizedRecord.provenance` | rest. | tag | rest. | OK | OK |
| G-1068 | `NormalizedRecord.fragment`, `RawFragment` | rest. | tag | rest. | OK | OK |
| G-1069 | `UnknownStore` | rest. | tag | rest. | OK | OK |
| G-1070 | `NormalizedRecord.warnings` | rest. | tag | rest. | OK | OK |
| G-1071 | `Quarantine`, `QuarantineEntry` | rest. | tag | rest. | OK | OK |
| G-1072 | `inspect_quarantine`, `Quarantine.inspect` | rest. | tag | rest. | OK | OK |
| G-1073 | `reprocess_quarantine` | rest. + **bug corrigido** | tag | rest. + regressão | OK | OK |
| G-1074 | `Transform`, `TransformRegistry`, `compare_transforms` | rest. | tag | rest. | OK | OK |
| G-1075 | `canonical_json`, `canonical_hash` | rest. | tag | rest. | OK | OK |

Evidência comum de `O`/`N` (AST de `bulk_import.py` e `ingest_pipeline.py`):
sem imports de `http`, `requests`, `socket`, `subprocess`, `urllib.request`
nem `pyarrow`, e sem chamadas a `exec`, `eval`, `system`, `popen`, `urlopen`.
`os`/`pathlib` aparecem somente para os artefatos locais explícitos do
chamador; o arquivo de origem nunca é escrito. O Parquet permanece limitado ao
footer, o validador JSON Schema é um subconjunto documentado e nenhum veredito
de confiança é inventado.

## Correções aplicadas

1. **Restauração (lacuna 1):** os três arquivos perdidos voltaram ao tronco
   com o conteúdo canônico, sem duplicar módulos nem alterar APIs de 16b/22b.
2. **Docstrings (lacuna 2):** todas as APIs públicas que realizam as 25 ideias
   agora citam o ID correspondente, incluindo classes de dados e métodos
   (`ImportPipeline.run`/`manifest`/`snapshot`, `Quarantine.inspect`). Um
   meta-teste falha se qualquer tag for removida e outro exige que a união das
   tags cubra G-1051..G-1075.
3. **Nominais (lacuna 3):** `tests/test_w10_gap_22a.py` contém um cenário de
   sucesso por ID (25 testes), quatro checagens de contrato e um teste de
   regressão.
4. **Bug G-1073 (lacuna 4):** `selected_ids` substitui `selected_lines` na
   remoção da fila; entradas não afetadas com o mesmo número de linha são
   preservadas no `output_path`.

## Verificação (somente testes afetados)

```
python3 -m unittest tests.test_bulk_import tests.test_w3_22a tests.test_w10_gap_22a
# Ran 76 tests — OK (20 + 26 + 30)
```

Hashes SHA-256 dos arquivos alterados/adicionados:

```
0053363fba152faec38b794ee1c7ad58e96e61d2f5df31ad3eb0b718307ea56c  garbage_intel/bulk_import.py
4b5a9f9f14c2b8b8d18477b96bbb3b5c659050827464fcefc7ce2cfb815ad1c7  garbage_intel/ingest_pipeline.py
468cd44b0e4b77c32c68244833c18b3251612589d514ec5dbf52f9066733dbee  docs/W3_22A.md
d1999a7dbd95964bcedb3139f9cc9b96749aadcd0baf96cac69a65ee3c88e62b  tests/test_w3_22a.py
cb545a75d1a38b189692a9551f942766672bdd69bf9bcfe53b308e03dba41697  tests/test_w10_gap_22a.py
```

Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`,
`DEVELOPMENT_STATUS`) não foram editados. `api.py`, `web/`, `db.py` e demais
módulos/testes não foram tocados. Commit sem merge.
