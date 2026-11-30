# W10 — fechamento de lacunas do bloco G-0651..G-0675 (wave-3)

Auditoria por ID de implementação, documentação, teste, operação offline e
não-objetivos. Referência de origem:
`git show orchestration/w3-14a:garbage_intel/supply_chain.py`,
`git show orchestration/w3-14a:tests/test_w3_14a.py`,
`git show orchestration/w3-14a:docs/W3_14A.md` e `docs/SBOM.md`.

O merge em `orchestration/wave-3` preservou integralmente as funções
G-0654..G-0675 (as diferenças são cabeçalho, imports e posição de `__all__`).
**Nenhum módulo duplicado foi criado**; as correções ficaram em
`garbage_intel/supply_chain.py` e os testes em `tests/test_w3_14a.py`.

## Auditoria por ID

| ID | Implementação | Doc | Teste | Offline / não-objetivos | Lacuna encerrada |
| --- | --- | --- | --- | --- | --- |
| G-0651 | OK (`sbom.py`: validação contra `CYCLONEDX_JSON_SCHEMA`) | `docs/SBOM.md` | `tests.test_sbom` | OK | Não implementado de novo (pulado) |
| G-0652 | OK (`sbom.py`: XML normalizado com `extra`) | `docs/SBOM.md` | `tests.test_sbom` | OK | Não implementado de novo (pulado) |
| G-0653 | OK (`sbom.py`: JSON/tag-value/RDF) | `docs/SBOM.md` | `tests.test_sbom` | OK | Não implementado de novo (pulado) |
| G-0654 | OK (`compare_sboms`) | `W3_14A.md` | OK | OK | — |
| G-0655 | OK (`build_dependency_graph`) | `W3_14A.md` | OK | OK | — |
| G-0656 | OK (`find_unidentified_components`) | `W3_14A.md` | OK | OK | — |
| G-0657 | OK (`completeness`) | `W3_14A.md` | OK | OK | — |
| G-0658 | OK (`find_components_missing_metadata`) | `W3_14A.md` | OK | OK | — |
| G-0659 | OK (`normalize_identifier`, `component_identifiers`) | `W3_14A.md` | OK + novo | OK | Chave purl canonicalizada: tipo em minúsculas e qualificadores ordenados |
| G-0660 | OK (`verify_component_hashes`) | `W3_14A.md` | OK + novo | OK | Estado `invalid-artifact` coberto; algoritmo desconhecido continua `unsupported` |
| G-0661 | OK (`find_multi_identifier_components`) | `W3_14A.md` | OK | OK | Sem fusão de identificadores |
| G-0662 | OK (`check_license_policy`) | `W3_14A.md` | OK | OK | Sem `eval`; `deny` prevalece |
| G-0663 | OK (`unknown_license_components`) | `W3_14A.md` | OK | OK | Desconhecida nunca `denied` |
| G-0664 | OK (`license_obligations`) | `W3_14A.md` | OK + novo | OK | `MIT+` e `MIT WITH ...` passaram a resolver obrigações conhecidas |
| G-0665 | OK (`import_cyclonedx_vex`, `associate_vex`) | `W3_14A.md` | OK + novo | OK | XML com uma única vulnerabilidade era rejeitado |
| G-0666 | OK (`import_cyclonedx_vdr`) | `W3_14A.md` | OK + novo | OK | XML com uma única vulnerabilidade era rejeitado |
| G-0667 | OK (`import_cyclonedx_attestations`) | `W3_14A.md` | OK + novo | OK | XML com uma única atestação era rejeitado |
| G-0668 | OK (`import_slsa_provenance`) | `W3_14A.md` | OK | OK | — |
| G-0669 | OK (`verify_provenance_subject`) | `W3_14A.md` | OK + novo | OK | Estado `invalid-artifact` coberto |
| G-0670 | OK (`classify_provenance`) | `W3_14A.md` | OK | OK | Assinatura não implica confiança |
| G-0671 | OK (`verify_attestation_signature`) | `W3_14A.md` | OK | OK | Somente RSA PKCS#1 v1.5/SHA-256 com chave do operador |
| G-0672 | OK (`import_intoto_attestation`) | `W3_14A.md` | OK + novo | OK | Formato `signed` (link in-toto) coberto |
| G-0673 | OK (`compare_attestation_materials`) | `W3_14A.md` | OK + novo | OK | `sha256` (in-toto) e `SHA-256` (SBOM) agora casam por digest |
| G-0674 | OK (`find_unsubstantiated_build_steps`) | `W3_14A.md` | OK | OK | Ausência de evidência não prova ausência da etapa |
| G-0675 | OK (`compare_build_release`) | `W3_14A.md` | OK + novo | OK | Divergência de `builder_id`/`source_uri` coberta |

## Correções aplicadas

1. **`_digest_key` (G-0673)**: normaliza o algoritmo do digest via
   `_hash_algorithm` antes de comparar materiais in-toto com hashes do SBOM.
   Antes, um material com outro nome e o mesmo digest não era casado.
2. **`_xml_records` (G-0665/G-0666/G-0667)**: desembrulha o container
   singular que `import_cyclonedx_xml` devolve (`{"vulnerability": ...}`,
   `{"attestation": ...}`, `{"target": ...}`), preservando listas JSON.
   Entradas XML com um único elemento deixaram de ser rejeitadas.
3. **`license_obligations` (G-0664)**: usa o mesmo `_license_lookup` de
   `unknown_license_components`, resolvendo sufixos `+` e `WITH` em IDs
   conhecidos; `LicenseRef-*` continua em `unrecognized`.
4. **`normalize_identifier` (G-0659)**: a chave canônica do purl passou a
   usar tipo em minúsculas e qualificadores ordenados; namespace, nome e
   versão mantêm a caixa, e `parts["identity"]` continua sem versão.

## Testes de regressão

`tests/test_w3_14a.py::GapRegressionTests` (8 testes) cobre cada correção,
além de estados `invalid-artifact`, link in-toto, divergência de metadados e
uma guarda que executa as 22 APIs públicas com `socket.socket`,
`socket.create_connection`, `urllib.request.urlopen` e `subprocess.Popen`
bloqueados, comparando as entradas antes/depois (nenhuma mutação).

## Verificação

```sh
python -m unittest tests.test_w3_14a -v   # 38 testes
python -m unittest tests.test_sbom        # 18 testes (G-0651..G-0653)
```

Apenas os testes afetados pelo bloco foram executados: 56 no total, todos OK.
Nenhum documento proibido foi editado e nenhum merge foi realizado.
