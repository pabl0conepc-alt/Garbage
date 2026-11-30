# W10 GAP 13B — lacunas do bloco G-0618..G-0634

Branch `orchestration/w10-w3-13b`, base `orchestration/wave-3`, sem merge.
Fonte conferida com `git show orchestration/w3-13b:garbage_intel/vuln_lifecycle.py`,
`git show orchestration/w3-13b:tests/test_w3_13b.py` e
`git show orchestration/w3-13b:docs/W3_13B.md`. As 17 ideias continuam em
`garbage_intel/vuln_lifecycle.py` (módulo único, compartilhado com G-0635..G-0650
da área 13); nenhum módulo paralelo foi criado e nenhuma API pública mudou de
assinatura. Documentos protegidos não foram editados.

## Auditoria por ID

Para cada ID foram conferidos **(a)** implementação, **(b)** documentação em
`docs/W3_13B.md`, **(c)** docstring do símbolo público citando o ID, **(d)** cenário
nominal em memória e **(e)** operação offline/somente stdlib com os não-objetivos
respeitados (sem rede, banco, arquivos, subprocessos, pessoas contatadas,
gerenciadores de pacote ou palpite a partir de versão).

| ID | API principal | (a) Impl. | (b) Doc | (c) Docstring | (d) Nominal | (e) Offline / não-objetivos | Ajuste |
| --- | --- | --- | --- | --- | --- | --- | --- |
| G-0618 | `classify_fix`, `detect_backports` | ok | ok | faltava | ok | ok — texto explícito, nunca só versão | (c) + nominal |
| G-0619 | `FixEvidenceStore`, `FixEvidence`, `record_fix_evidence` | ok | ok | faltava em 2 símbolos | ok | ok — índice em memória, entrada copiada | (c) + nominal |
| G-0620 | `build_dependency_map`, `DependencyMap.paths` | ok | ok | faltava | ok | ok — sem I/O; ciclos limitados a `MAX_DEPTH` | (c) + nominal |
| G-0621 | `analyze_reachability`, `reachable_vulnerabilities` | ok | ok | faltava | ok | ok — só caminho documentado; ausente em `missing_components` | (c) + nominal |
| G-0622 | `classify_scope`, `scope_report` | ok | ok | faltava | ok | **corrigido** — nome suspeito continua `unknown` | (c) + bug do qualificador `dev` |
| G-0623 | `group_findings`, `version_range_key` | ok | ok | faltava | ok | ok — membros e `raw_ref` preservados | (c) + nominal |
| G-0624 | `TriageQueue`, `TriageDecision` | ok | ok | faltava | ok | ok — justificativa obrigatória; `actor` é rótulo | (c) + nominal |
| G-0625 | `TemporaryException`, `ExceptionRegistry.grant` | ok | ok | faltava | ok | ok — responsável nunca contatado | (c) + nominal |
| G-0626 | `ExceptionRegistry.flags`, `flags_for_case_review` | ok | ok | faltava | ok | ok — apenas marcador para a revisão existente | (c) + nominal |
| G-0627 | `vulnerability_age`, `age_report` | ok | ok | faltava | ok | ok — relógio explícito; data futura dá `None` | (c) + nominal |
| G-0628 | `lifecycle_timeline`, `summarize_timelines` | ok | ok | faltava | ok | ok — intervalo invertido vira `out_of_order` | (c) + nominal |
| G-0629 | `recurring_report`, `RecurringEntry` | ok | ok | faltava | ok | ok — apenas famílias declaradas | (c) + nominal |
| G-0630 | `reappearing_findings`, `VersionObservation` | ok | ok | faltava | ok | ok — versão é rótulo comparado por igualdade | (c) + nominal |
| G-0631 | `compare_scans`, `StateChange` | ok | ok | faltava | ok | ok — nenhuma causa inferida para inclusão/remoção | (c) + nominal |
| G-0632 | `coverage_report`, `coverage_gaps` | ok | ok | faltava | ok | ok — `stale_after_days` validado | (c) + nominal |
| G-0633 | `ImportLedger`, `record_import` | ok | ok | faltava | ok | **corrigido** — chaves com hífen vazavam segredos | (c) + bug de redação |
| G-0634 | `import_dependency_analysis` + 7 adaptadores | ok | ok | faltava | ok | **corrigido** — auto-detecção não alcançava 3 formatos válidos | (c) + bug de detecção |

`docs/W3_13B.md` já descrevia os 17 IDs e suas decisões explícitas; a lacuna
sistemática estava nas docstrings: só `record_fix_evidence` citava o ID, o resto
dependia do cabeçalho do módulo. Isso foi corrigido para 55 símbolos públicos e
3 métodos (`DependencyMap.paths`, `ExceptionRegistry.flags`, `ImportLedger.record`),
com um teste que falha se qualquer marcação for removida.

## Lacunas corrigidas

1. **G-0633 — segredos em chaves com hífen.** `_sanitize_config` comparava
   `_norm(chave).replace("_", "")` com `_SENSITIVE_CONFIG_KEYS`, mas o conjunto
   usa nomes canônicos sem separadores. Assim `api-key`, `secret-key`,
   `access-key`, `private-key`, `session-key`, `connection-string` e
   `auth-token` passavam com o valor bruto para `ScannerRun.config`. Agora
   `_canonical_config_key()` remove `_`, `-` e espaços, e a chave é descartada
   tanto pelo conjunto canônico quanto por partes sensíveis compostas (`token`,
   `secret`, `apikey`, …). Campos públicos (`profile`, `depth`) permanecem.
2. **G-0622 — qualificador `dev` em purl.** `?scope=dev` funcionava, mas
   `?dev=true` (forma usual do npm) caía em `unknown`. Agora `dev=true|1|yes`
   produz `development` com evidência `purl:dev=<valor>`; nomes suspeitos sem
   evidência continuam `unknown`.
3. **G-0634 — auto-detecção.** (i) um `package-lock` sem flag `dev` e sem
   `lockfileVersion` não era detectado; (ii) `str(packages)[:2000]` continha
   `"dev"` em qualquer lugar, então metadados Cargo com um pacote chamado
   `dev-dep` eram roteados para o adaptador npm e falhavam; (iii) um `go.mod`
   com `require` de linha única (aceito pelo adaptador) não era detectado.
   A detecção agora usa a *forma* do documento (mapa `packages` = npm, lista
   `packages` = Cargo) e reconhece `require` isolado, cobrindo os 7 ecossistemas.
4. **Documentação de API (todos os IDs).** Docstrings de funções, classes e
   métodos passaram a citar explicitamente o ID implementado; `__all__` já
   continha todos os símbolos do intervalo.

## Testes de regressão

Arquivo novo: `tests/test_w10_gap_13b.py` (24 testes).

- `GapClosureTests` (4): docstrings por ID, ausência de módulo duplicado e
  `__all__` completo, AST sem imports proibidos/chamadas a `open`/`exec`/`eval`,
  e `socket.socket`/`create_connection` substituídos por funções que falham.
- `NominalByIdTests` (17): um cenário de sucesso em memória por ID
  (G-0618..G-0634), incluindo os 7 ecossistemas do G-0634.
- `RegressionTests` (3): G-0622 `purl dev=true`, G-0633 chaves com hífen e
  compostas (nenhum segredo em `ScannerRun.as_dict()`), G-0634 auto-detecção
  dos três formatos antes inalcançáveis.

Comando executado (somente testes afetados):

```
python3 -m unittest tests.test_w3_13b tests.test_w3_13c tests.test_w10_gap_13b
# Ran 87 tests — OK (63 originais + 24 de regressão)
```

A suíte completa não foi executada. Nenhuma api/web/db foi tocada; nenhum
documento protegido (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`,
`DEVELOPMENT_STATUS`) foi alterado.

Hashes SHA-256 dos arquivos alterados:

```
701ba6863b0658bd8b84c987260336f2f7524076bad2cceeaceb1f2336f8d81f  garbage_intel/vuln_lifecycle.py
0ef9da4313e0c70c7fd4d8795dea3b6d95680f0ea53e41f926fec6e4bad3d273  tests/test_w10_gap_13b.py
```
