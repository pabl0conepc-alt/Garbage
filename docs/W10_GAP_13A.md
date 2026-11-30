# W10_GAP_13A — fechamento de lacunas do bloco G-0601..G-0617

Branch `orchestration/w10-w3-13a`, base `orchestration/wave-3` (`9105383`,
idêntica a `orchestration/w3-13a` nos arquivos deste bloco, conferido com
`git show orchestration/w3-13a:garbage_intel/vuln_context.py`,
`...:tests/test_w3_13a.py` e `...:docs/W3_13A.md`). Nenhum merge foi criado.

Para cada ID foram conferidos: **(a)** implementação, **(b)** documentação,
**(c)** teste nominal, **(d)** operação offline/stdlib e respeito aos
não-objetivos (sem rede, credenciais, pessoas, execução de amostras, arquivos
fora dos argumentos ou subprocessos). Nenhum módulo foi duplicado: G-0601..G-0603
continuam apenas em `garbage_intel/vuln_import.py` e G-0604..G-0617 apenas em
`garbage_intel/vuln_context.py`.

## Auditoria por ID

| ID | (a) Implementação | (b) Doc | (c) Teste nominal | (d) Offline / não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- |
| G-0601 | `import_sarif` | `VULN_IMPORT.md` | `test_vuln_import` + novo | Somente JSON recebido; ferramenta preservada, segredos removidos | OK (não duplicado) |
| G-0602 | `import_gvm_xml` | `VULN_IMPORT.md` | `test_vuln_import` + novo | XML em texto, `DOCTYPE` recusado, credenciais descartadas | OK (não duplicado) |
| G-0603 | `import_nessus` | `VULN_IMPORT.md` | `test_vuln_import` + novo | XML em texto, sem execução do export | OK (não duplicado) |
| G-0604 | `parse_cpe`, `validate_cpe`, `associate_cpe`, `CPEDictionary` | `W3_13A.md` + tags | novo + `test_w3_13a` | Dicionário local fornecido pelo operador; sem download | **Lacuna W4-05-06 corrigida** (escapes canônicos) |
| G-0605 | `parse_purl`, `purl_to_package`, `is_known_purl_type` | `W3_13A.md` + tags | novo + `test_w3_13a` | `urllib.parse.unquote` puro, sem resolução de pacote | OK + tags de docstring |
| G-0606 | `parse_cvss`, `compare_cvss`, `severity_from_score` | `W3_13A.md` + tags | novo + `test_w3_13a` | Tabelas FIRST embutidas; vetores 3.1/4.0 separados | **Lacunas W4-05-02/03/04, R02-N1/N4/N6 corrigidas** |
| G-0607 | `cvss_components`, `review_interpretation` | `W3_13A.md` + tags | novo + `test_w3_13a` | Revisão não muta o vetor original | OK + tag de docstring |
| G-0608 | `record_epss`, `epss_context`, `rank_epss` | `W3_13A.md` + tags | novo + `test_w3_13a` | Probabilidade nunca convertida em severidade | OK |
| G-0609 | `parse_vex`, `apply_vex`, `VEXStatement` | `W3_13A.md` + tags | novo + `test_w3_13a` | Documento local; nenhuma declaração é executada | OK |
| G-0610 | `validate_vex_statement`, `is_valid_vex` | `W3_13A.md` + tags | novo + `test_w3_13a` | Justificativa documentada obrigatória para `not_affected` | OK |
| G-0611 | `parse_version_range`, `is_version_affected`, `link_cve_to_versions` | `W3_13A.md` + tags | novo + `test_w3_13a` | Intervalos explícitos; limites nunca inventados | OK |
| G-0612 | `build_version_evidence`, `reconcile_versions` | `W3_13A.md` + tags | novo + `test_w3_13a` | Canais detectado/declarado/inferido preservados | OK |
| G-0613 | `record_advisory`, `resolve_fix_status` | `W3_13A.md` + tags | novo + `test_w3_13a` | Fornecedor é fonte primária; sem consulta externa | **Lacuna R02-N3 corrigida** (precedência determinística) |
| G-0614 | `detect_advisory_conflicts` | `W3_13A.md` + tags | novo + `test_w3_13a` | Divergências apenas relatadas, nunca silenciadas | OK |
| G-0615 | `parse_eol_catalog`, `is_end_of_life`, `highlight_eol` | `W3_13A.md` + tags | novo + `test_w3_13a` | Catálogo local; datas ISO e `reference_date` determinístico | OK |
| G-0616 | `build_eol_calendar` | `W3_13A.md` + tags | novo + `test_w3_13a` | Sem relógio implícito quando `reference_date` é fornecido | **Lacuna W4-05-10 corrigida** (fronteira do dia EOL) |
| G-0617 | `compare_inventory_to_advisories` | `W3_13A.md` + tags | novo + `test_w3_13a` | Junção em memória; VEX por (produto, CVE) | **Lacunas W4-05-07/08 corrigidas** |

## Lacunas corrigidas

Todas as correções foram feitas no módulo existente; a fonte de referência das
versões já revisadas foi consultada somente leitura
(`git show orchestration/w6-fix-03:...` e
`git show orchestration/w8-fix-02:...`).

1. **W4-05-02 (G-0606):** derivação do macrovetor passou a ser tabelada para
   toda combinação das EQs (Tabelas 24–29 da spec FIRST) e `MSI`/`MSA` ausentes
   herdam `SI`/`SA`. A inclusão de `AV:L/PR:N/UI:N` no nível 1 (R02-N4) foi
   mantida conforme a Tabela 24 — os três vetores da coluna direita são apenas
   os de maior severidade da classe, não todos os membros.
2. **W4-05-03 (G-0606):** score v4.0 agora usa `Roundup` (teto em uma casa
   decimal, §7.6 FIRST), não arredondamento half-up.
3. **W4-05-04 (G-0606):** domínio validado para **todos** os métricos v3.1/v4.0;
   `MAV:Z`, `CR:Z`, `E:Z` etc. são rejeitados antes do lookup de níveis.
4. **W4-05-06 (G-0604):** `_canonical_cpe()` reescapa `:` e `\`, preservando os
   11 atributos do CPE normalizado.
5. **W4-05-07 (G-0617):** VEX indexado por (produto, CVE), com normalização de
   PURL/CPE ao nome do produto; uma declaração de outro produto não afeta o
   achado.
6. **W4-05-08 (G-0617):** inventário materializado uma vez, para que um gerador
   de `eol_records` não o consuma antes do join.
7. **W4-05-10 (G-0616):** `out_of_maintenance` usa `days <= 0` e `approaching`
   usa `0 < days <= 180`, alinhados a `is_end_of_life()`.
8. **R02-N1 (G-0606):** `E:X`/`CR:X`/métricos modificados `X` (*Not Defined*)
   não rotulam mais um score base como `CVSS-BTE`.
9. **R02-N3 (G-0613):** entre advisories vendor do mesmo CVE/produto prevalece
   o mais recente (`published`); sem data, o desempate é `advisory_id`/`source`,
   independente da ordem de entrada. Aggregators continuam sem prevalecer.
10. **R02-N6 (G-0606):** `SI:S`/`SA:S` voltam a ser rejeitados em vetor base;
    `MSI:S`/`MSA:S` (Safety) continuam válidos.

Além disso, **todos os 43 símbolos públicos chamáveis de `__all__`** passaram a
citar o respectivo ID na docstring (antes, 35 não citavam) e
`tests/test_w10_gap_13a.py` acrescenta
um cenário nominal por ID, um teste por achado acima e meta-testes de tag,
offline/stdlib, não-objetivos e não-duplicação. Nenhuma assinatura pública
mudou; a única exceção de comportamento são as correções listadas.

## Verificação

Comando executado (somente testes afetados — os dois módulos que importam
`vuln_context` e o módulo de importação do bloco):

```
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -q \
  tests.test_w3_13a tests.test_vuln_import tests.test_w10_gap_13a
# Ran 76 tests in 1.460s — OK
```

`python3 -m py_compile garbage_intel/vuln_context.py \
tests/test_w10_gap_13a.py` também passou. Nenhuma suíte completa foi executada.

Hashes SHA-256 dos arquivos alterados:

```
ea79837522b7d686114fcc3cd7aaa03d6e2ddfab7b29edc9e2321dc0accc34b9  garbage_intel/vuln_context.py
491258ffefdf76eb056a1c0c3dba1a9e392e90a96fc4fc902db2286ac185eb99  tests/test_w10_gap_13a.py
```

Documentos protegidos (README, TESTING, ARCHITECTURE, API_REFERENCE, ROADMAP,
DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) não foram
editados. Nenhuma api/web/db foi tocada.
