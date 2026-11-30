# W10_GAP_24B — fechamento de lacunas G-1168..G-1184 (wave-3)

Branch `orchestration/w10-w3-24b`, base `9105383`, sem merge. Referência
canônica obtida com `git show orchestration/w3-24b:docs/W3_24B.md`,
`...:garbage_intel/resilience_checks.py` e `...:tests/test_w3_24b.py` (commit
`ab7e3a2`). Para cada ID foram conferidas cinco dimensões: **I**mplementação,
**D**ocumentação/docstring, **T**este, **O**ffline e **N**ão-objetivos.

## Comparação com a origem

Os três artefatos publicados por `w3-24b` estavam byte a byte idênticos em
`wave-3` e no branch de trabalho. Não houve perda por merge, duplicação de
módulo ou reimplementação das cinco ideias já publicadas em outros módulos.
Nenhuma assinatura pública existente, `api.py`, `web/`, `db.py` ou documento
protegido foi alterado.

## Auditoria por ID

`rest.` indica restauração; `ok` indica conferência; `reforçado` indica guarda
acrescentada neste commit. `I/D/T/O/N` = implementação, doc, teste, offline,
não-objetivos.

| ID | Símbolo / módulo | I | D | T | O | N | Situação |
| --- | --- | :-: | :-: | :-: | :-: | :-: | --- |
| G-1168 | `check_python_version`, `python_compatibility_report`, `syntax_compatibility` | ok | ok | ok | reforçado | ok | Janela 3.10–3.14, sondas stdlib e AST sem importar código |
| G-1169 | `missing_dependency_report`, `OPTIONAL_ENGINES` | ok | ok | ok | reforçado | ok | Simulação declarativa; backend Python sempre presente |
| G-1170 | `normalize_architecture`, `host_architecture`, `architecture_support`, `platform_matrix` | ok | ok | ok | reforçado | ok | Nenhuma plataforma estranha é executada |
| G-1171 | `benchmark_sqlite`, `_median` | ok | ok | ok | reforçado | ok | Bancos sintéticos em temporário, 1–16 tamanhos, 1–5 repetições |
| G-1172 | `schema_audit.wal_report` | ok | ok | ok | ok | ok | Pulado: já publicado em `w3-02a`, não duplicado |
| G-1173 | `validate_backup`, `compact_after_backup` | ok | ok | ok | reforçado | ok | `VACUUM INTO` exige backup íntegro e contagens iguais |
| G-1174 | `storage_footprint`, `_directory_footprint` | ok | ok | ok | reforçado | ok | `scandir`/`stat`, sem ler conteúdo, sem seguir symlinks |
| G-1175 | `plan_evidence_move`, `verify_evidence_plan`, `execute_evidence_move` | ok | ok | ok | reforçado | ok | Plano com SHA-256, staging, verificação antes/depois |
| G-1176 | `ExternalVolume`, `VolumeSnapshot`, `external_volume_status` | ok | ok | ok | reforçado | ok | Somente `stat` do diretório e do marcador; sem mount/rede |
| G-1177 | `read_preserving_state`, `GuardedRead` | **lacuna 1** | reforçado | **amplificado** | reforçado | **lacuna 1** | Symlink no volume podia ler arquivo pessoal fora dele |
| G-1178 | `parser_cache.ParserCache`, `CacheKey` | ok | ok | ok | ok | ok | Pulado: chave composta por hash/versão/opções |
| G-1179 | `parser_cache.ParserCache.invalidate` | ok | ok | ok | ok | ok | Pulado: invalidação exata por `CacheKey` |
| G-1180 | `isolated_parse`, `_RUNNER_SOURCE` | ok | ok | ok | reforçado | ok | Subprocesso `-I`, socket bloqueado, stdout limitado |
| G-1181 | `PARSER_TIMEOUTS`, `timeout_for`, `Deadline`, `parser_deadline`, `timeout_policy_report` | ok | ok | ok | reforçado | ok | Cooperative; nenhum timer forçado em threads |
| G-1182 | `parser_limits.Limits`, `check_depth`, `check_item` | ok | ok | ok | ok | ok | Pulado: profundidade e itens separados |
| G-1183 | `parser_limits.Budget`, `read_bounded` | ok | ok | ok | ok | ok | Pulado: orçamento cumulativo |
| G-1184 | `detect_reference_loops`, `detect_json_ref_loops`, `ReferenceLoopError` | **lacuna 2** | reforçado | **amplificado** | reforçado | ok | Cadeia `$ref` longa estourava recursão em vez de respeitar `max_depth` |

Evidência comum de `O`/`N` (AST de `resilience_checks.py`): imports apenas
`ast`, `base64`, `hashlib`, `json`, `os`, `platform`, `random`, `shutil`,
`sqlite3`, `subprocess`, `sys`, `tempfile`, `time`, `collections`,
`dataclasses`, `datetime`, `pathlib`, `typing` e, localmente, `signal`,
`threading` e `resource`; nenhum de `socket`, `urllib`, `http`, `requests`,
`ftplib` ou `smtplib`. Nenhuma chamada a `urlopen`, `create_connection`,
`getaddrinfo`, `os.system`, `popen`, `Popen`, `eval` ou `exec` no corpo do
módulo. `platform.system()` é sonda local, não `os.system()`. O único
subprocesso é o runner inerte de `isolated_parse()`, explicitamente documentado
e testado.

## Lacunas encontradas e corrigidas

1. **Rastreabilidade por ID (todos os 17).** Os testes de `test_w3_24b.py` usam
   nomes descritivos, sem prefixo `test_gNNNN`, e o documento não era
   verificável por ID. Fechado com mapas explícitos ID → símbolo, ID → arquivo
   de teste e ID → método de teste em `tests/test_w10_gap_24b.py`, cobrindo
   também os cinco IDs pulados onde foram publicados.
2. **Contrato offline sem guarda.** Nenhum teste bloqueava rede nem verificava
   estaticamente os imports/chamadas proibidos. Fechado com varredura AST +
   execução das funções puras com `socket.socket`, `create_connection`,
   `getaddrinfo` e `urlopen` substituídos.
3. **Não-objetivos e limites sem verificação consolidada.** Janela de Python,
   famílias de timeout, tetos de benchmark/volume/loops, prazo cooperativo e
   exigência de backup estavam só documentados ou espalhados. Agora são
   checados em um único lugar.
4. **G-1177 — implementação / não-objetivo.** `read_preserving_state()` aceitava
   um nome relativo lexicalmente seguro, mas `target.open("rb")` seguia
   symlinks: `volume/link.bin → /tmp/personal.txt` devolvia dados de fora da
   pasta escolhida pelo operador, violando "apenas caminhos dentro do volume"
   e o não-objetivo "sem acesso a arquivos do usuário". Agora o alvo é resolvido
   e precisa estar dentro de `volume.root.resolve()`; o próprio alvo não pode
   ser symlink. Leituras legítimas dentro do volume continuam iguais.
5. **G-1184 — implementação.** `detect_json_ref_loops()` era recursivo, embora
   aceite `max_depth` até 4096: uma cadeia `$ref` acíclica de ~1200 elos
   levantava `RecursionError` (não `LimitsError`) antes do limite declarado. A
   caminhada passou a ser iterativa com pilha explícita, preservando ordem de
   travessia, contagem de refs, detecção de ciclo e `raise_on_loop=False`.

`docs/W3_24B.md` registrou as duas garantias (walk iterativo e recusa de
symlinks) sem alterar os não-objetivos. Nenhum módulo foi duplicado e as cinco
ideias puladas não foram reimplementadas.

## Teste de regressão

`tests/test_w10_gap_24b.py` (15 testes) guarda: cobertura por ID (doc,
implementação chamável, teste e não duplicação), varredura AST offline,
execução com rede bloqueada, limites/não-objetivos, e os dois casos de
regressão acima — symlink direto e intermediário recusados com leitura válida
ainda funcionando, e cadeia de 1199 `$ref` com `max_depth=4096` sem
`RecursionError` mais limite `max_depth=100` ainda aplicado.

## Execução (somente testes afetados)

```
python3 -m unittest tests.test_w3_24b tests.test_w10_gap_24b \
    tests.test_schema_audit tests.test_parser_cache tests.test_parser_limits
# 27 + 15 + 13 + 17 + 10 = 82 testes — OK
```

Os quatro módulos adicionais são exatamente os que contêm os cinco IDs pulados
verificados pela matriz; nenhum outro teste foi executado.

Hashes SHA-256 dos arquivos alterados:

```
97d3d8320f8c18dbd363aa4ef2960902dfb392db2b3618456672fb97c5c6e00a  garbage_intel/resilience_checks.py
6227d94d2b9e94e3fa24a9ce024359003aa4bd841be1061dc7f3e755736c7808  docs/W3_24B.md
ad581fb73a11d307885332c849a8e973cfd2b1e22c69ba7a896a9fa1a02dfc14  tests/test_w10_gap_24b.py
```

Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT_CSINT`,
`DEVELOPMENT_STATUS`) não foram editados. `api.py`, `web/`, `db.py` e demais
módulos/testes não foram tocados. Commit sem merge.
