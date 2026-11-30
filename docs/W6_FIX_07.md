# W6 — Correção 07: colisões de API e lacunas de cobertura ainda abertas

Branch: `orchestration/w6-fix-07`. Base: `9105383` (já contém a unificação dos
7 módulos duplicados feita em `orchestration/w3-fix-conflicts`).

## Escopo e método

Fontes consultadas (somente leitura, via `git show` de branches irmãs, pois os
documentos ainda não estão mesclados neste worktree):

- `docs/W5_VERIFY_09.md` (`orchestration/w5-verify-09`) — 16 colisões e
  38 renomes recomendados.
- `docs/W4_AUDIT_10.md` (`orchestration/w4-audit-10`) — lacunas de cobertura.
- `docs/W3_CONFLICT_RESOLUTION.md` — o que a unificação wave-3 já resolveu.

Análise estática com `ast` (stdlib): nomes públicos definidos em cada módulo,
conteúdo de `__all__`, referências nominais em `tests/test_*.py` e contagem de
`assertRaises`. Nenhuma dependência externa, nenhuma rede, nenhum documento
protegido alterado, nenhum merge realizado.

## Estado herdado (não refeito)

- As 4 colisões de caminho (`cloud_posture`, `vuln_lifecycle`, `supply_chain`,
  `detection_lifecycle`) **não** foram resolvidas por rename de arquivo: a
  unificação wave-3 concentrou as 17 versões em 7 arquivos com 33 sufixos
  `__w3_XXy` e 768 funções preservadas. Isso foi mantido intacto, conforme a
  missão.
- `ComponentChange` (14a/14b) já estava desambiguado como `ComponentChange` e
  `ComponentChange__w3_14b`; `export_package` (18a/18b) já tinha dispatcher
  público com as variantes `export_package__w3_18a` /
  `export_package__w3_18b`.
- `Component` possui uma única definição (`garbage_intel/sbom.py`); 
  `supply_chain.Component` é exatamente essa classe importada. Não havia
  colisão aberta para `Component`.

## (a) Colisões de nomes corrigidas — 9 símbolos em 7 módulos

Todos os nomes antigos foram removidos das definições, anotações, docstrings e
`__all__`; as referências internas e os testes que os usavam foram atualizados.
Não foram deixados aliases: manter o nome antigo preservaria a ambiguidade.

| Módulo | Nome antigo | Nome novo | Crítica (W5) |
|---|---|---|---|
| `vuln_context.py` (13a) | `Advisory` | `ProductAdvisory` | esquema por produto/CVE/status |
| `vuln_lifecycle.py` (13c) | `Advisory` | `NormalizedAdvisory` | esquema normalizado com `identifier` |
| `supply_chain.py` (14b) | `Dependency` | `SbomDependency` | `name/version/ecosystem/scope/source/raw_spec` |
| `ir_dossier.py` (20a) | `Dependency` | `OperationalDependency` | `id/kind/declared_by_role/required_by` |
| `incident_ops.py` (20b) | `Dependency` | `ServiceDependency` | `service/depends_on/criticality` |
| `hunt_timeline.py` (19a) | `HuntEvent` | `TimelineEvent` | timestamp polimórfico + `precision` |
| `hunt_workbench.py` (19c) | `HuntEvent` | `WorkbenchEvent` | timestamp com offset/zona validados |
| `ir_dossier.py` (20a) | `Statement` | `DossierStatement` | fato/hipótese com `evidence_refs` |
| `incident_ops.py` (20b) | `Statement` | `ApprovedStatement` | texto aprovado por papel |

Verificação pós-correção: nenhuma definição pública de `Advisory`,
`Dependency`, `HuntEvent` ou `Statement` permanece em `garbage_intel/`;
`Component` continua apenas em `sbom.py`. Testes: `tests/test_w6_fix_07.py`
(classe `PublicNameCollisionTests`) e `tests/test_w3_14b.py` /
`tests/test_w3_19c.py` atualizados.

## (b) Funções de `__all__` sem teste nominal — 23 corrigidas

Varredura AST comparando cada função pública de `__all__` com os nomes
referenciados em `tests/test_*.py`. Todas as 23 funções órfãs passaram a ter
chamada direta e asserção de contrato em `tests/test_w6_fix_07.py`
(`OrphanApiTests`):

- `acquisition_ops`: `human_bytes`, `measured_rate` (2)
- `detection_lifecycle`: `render_false_positive_doc`, `export_package__w3_18b` (2)
- `fs_structures`: `detect_filesystem` (1)
- `hunt_timeline`: `coerce_events`, `parse_event` (2)
- `hunt_workbench`: `make_query_version` (1)
- `supply_chain`: `as_sbom_document`, `component_label` (2)
- `unix_artifacts_ext`: `parse_kernel_cmdline`, `parse_sudoers_text`,
  `compare_snapshot_items` (3)
- `vuln_lifecycle`: `reachable_vulnerabilities` e
  `import_{npm,pypi,maven,go,cargo,gem,nuget}_dependencies` (8)
- `windows_forensics`: `parse_custom_destinations` (1)
- `resilience_checks`: `parser_deadline` (1, órfão documentado em G-1181)

Revarredura após a alteração: **0 funções de `__all__` sem referência nominal**
nos testes.

## (c) `assertRaises` ausentes — 12 novos testes de erro

`macos_forensics_extra` (`MacosForensicsErrorTests`, 5 testes / 6
`assertRaises`): plist inválido (`ValueError`), tipo de origem inválido
(`TypeError`), store ausente (`FileNotFoundError`), store não-SQLite
(`ValueError`), atributos/launch items ausentes (`FileNotFoundError`).

`container_formats/*` (`ContainerFormatErrorTests`, 7 testes / 7
`assertRaises`): `analyse_parquet` e `analyse_arrow_ipc` com não-bytes
(`ValidationError`), `_CompactReader._varint()` truncado (`_FormatError`),
`safe_xml` com DOCTYPE (`ValidationError`), `as_bytes(123)` (`ValidationError`),
GeoPackage ausente, shapefile symlink e Maildir ausente (`ValidationError`).

## Verificação

Comando executado (somente testes afetados, isto é, módulos que importam os
19 módulos de produção tocados ou modificados):

```sh
python3 -m unittest tests.test_w3_01c tests.test_w3_02b tests.test_w3_03a \
  tests.test_w3_04b tests.test_w3_05a tests.test_w3_08b tests.test_w3_13a \
  tests.test_w3_13b tests.test_w3_13c tests.test_w3_14a tests.test_w3_14b \
  tests.test_w3_18a tests.test_w3_18b tests.test_w3_19a tests.test_w3_19c \
  tests.test_w3_20a tests.test_w3_20b tests.test_w3_24b tests.test_w6_fix_07
```

Resultado: **543 testes, OK**.

## Itens que permanecem em aberto (fora do escopo desta correção)

Da W5_VERIFY_09, restam 8 colisões de nome não tratadas aqui (provavelmente
escopo dos branches `w6-fix-08` a `w6-fix-10`): `RetentionPolicy`,
`DependencyNode`, `IndexEntry`, `to_json`, `verify_package`, `analyze_compose`,
`coverage_report` e `sqlite_integrity`. Também não foram extraídos os helpers
`json_records()` / `JsonRecordMixin.to_json()` sugeridos na recomendação R1/R2.
As renomeações de arquivo sugeridas para as 4 colisões de caminho seguem sem
aplicação deliberada: o objetivo era preservar a unificação wave-3.

## Hashes SHA-256 dos arquivos alterados

```
59edb0624ffd78049a0e06efd5cea62fb310c50976aaa19b689cb65669cf7b5b  garbage_intel/vuln_context.py
9a53710fbae742c6dd062502c8eb47e88be3d735163dc9564e1b98a6b7cf880c  garbage_intel/vuln_lifecycle.py
b9396a24b312b8859061bdc5f15b2b8972865243f8dc53c6832c59362f17fefb  garbage_intel/supply_chain.py
d0be8731e7f93d0e2ba6d28a9a158d2dc1042fb501d812d3fb5c0c84cd7151b5  garbage_intel/ir_dossier.py
1b66579b83bd657720c82d20362e5750098ce4cd77d6d94ef3fc85cb08929f79  garbage_intel/incident_ops.py
f7ebc7509a01ed3db201d0173c08559450a4de90fd6bb6cc42ca5f4797c896f0  garbage_intel/hunt_timeline.py
d6be0d48b99aca4a0a7003f3daa7a074c7edd922ffb231a9c7e9e3e8ac67491e  garbage_intel/hunt_workbench.py
e2c7995043c27579330b01eacc94ceeee70a17aae6747474143a87589f2fe4aa  tests/test_w3_14b.py
0cf134aa143df658fffe48be0b1bd848591c602f13872a4ecd5f41f9cb6f71b8  tests/test_w3_19c.py
b62a150bcf47d9e88af671e2f1f3b7460ec6c6747877686b4ba73fa0db290dfc  tests/test_w6_fix_07.py
```
