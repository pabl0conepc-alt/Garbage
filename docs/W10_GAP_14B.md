# W10 GAP 14B — lacunas do bloco G-0676..G-0700

Branch `orchestration/w10-w3-14b`, base `orchestration/wave-3`. Auditoria feita
com `git show orchestration/w3-14b:...` como fonte de verdade do bloco. Para
cada ID foram conferidos: **(a)** implementação, **(b)** docstring da API
pública citando o ID, **(c)** cenário nominal, **(d)** fronteira offline/stdlib
e não-objetivos.

`docs/W3_14B.md` e `tests/test_w3_14b.py` são byte-idênticos a
`orchestration/w3-14b` (ambos `git hash-object` conferidos). O módulo
`garbage_intel/supply_chain.py` difere apenas porque é o arquivo unificado de
`w3-14a` + `w3-14b` (`orchestration/w3-fix-conflicts`); nenhuma função do bloco
foi removida ou duplicada. Não houve criação de módulo espelho.

Legenda: **OK** = verificado; **corrigido** = lacuna encontrada e fechada.
"Offline" = somente biblioteca padrão, dados já fornecidos pelo operador, sem
rede, subprocess, carregamento de módulo ou execução de código analisado.

## Matriz por ID

| ID | (a) Implementação | (b) Docstring | (c) Nominal | (d) Offline / não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- |
| G-0676 | `catalog_ci_workflows` | faltava ID em `WorkflowFile`/`WorkflowRevision`/`WorkflowRepo`/`WorkflowCatalog` | `test_w3_14b` + novo teste | OK — exportação fornecida, sem consultar repositório remoto | **corrigido**: 4 docstrings + nominal |
| G-0677 | `analyze_workflow_permissions` | faltava ID em `PermissionEntry`/`PermissionReport` | OK | OK — texto de workflow, nunca executado | **corrigido**: 2 docstrings + nominal |
| G-0678 | `list_action_refs` / `find_mutable_action_refs` | **`list_action_refs` sem o ID**; `ActionRef` sem ID | OK | OK — só `uses:` declarados; `git`/`npm` nunca invocados | **corrigido**: 2 docstrings + nominal |
| G-0679 | `compare_pinned_action_sha` | faltava ID em `ShaComparison` | OK | OK — compara SHAs *fornecidos*, não consulta fornecedor | **corrigido**: docstring + nominal |
| G-0680 | `import_dependency_manifests` | faltava ID em `Dependency`/`ManifestFile`/`ManifestImport` | OK | OK — manifests em memória, formato detectado pelo nome | **corrigido**: 3 docstrings + nominal |
| G-0681 | `diff_lockfiles` | faltava ID em `DependencyChange`/`LockfileDiff` | OK | OK — dois textos fornecidos, sem consultar commits | **corrigido**: 2 docstrings + nominal |
| G-0682 | `find_git_dependencies_without_immutable_ref` | faltava ID em `GitDependencyFinding` | OK | OK — só padrões de URL; nenhum `git` executado | **corrigido**: docstring + nominal |
| G-0683 | `inventory_package_registries` | faltava ID em `RegistryEntry`/`RegistryInventory`/`KNOWN_PUBLIC_REGISTRIES` | OK | OK — `urllib.parse` apenas sobre URLs já dadas | **corrigido**: 2 docstrings + comentário na constante + nominal |
| G-0684 | `find_undocumented_private_registries` | faltava ID em `RegistryFinding` | OK | OK — lista documentada é fornecida; aceita `*.suffix` | **corrigido**: docstring + nominal |
| G-0685 | `compare_package_metadata` | faltava ID em `MetadataDifference`/`MetadataComparison` | OK | OK — não publica nem consulta metadados | **corrigido**: 2 docstrings + nominal |
| G-0686 | `recognize_license_notices` | faltava ID em `LicenseNotice` | OK | OK — diretório do operador, ≤128 KiB/arquivo, ignora symlinks | **corrigido**: docstring + nominal |
| G-0687 | `scan_source_sbom` | OK (`G-0687/G-0688`) | OK | OK — `ast.parse`, nunca executa; limita `max_files` | Nominal independente no novo teste |
| G-0688 | `annotate_component_origins` / `component_origin` | OK | OK | OK — `declared`/`inferred`/`unknown` explícitos, sem inferir confiança | Nominal no novo teste |
| G-0689 | `report_components_without_verifiable_origin` | faltava ID em `OriginFinding`/`OriginReport` | OK | OK — ausência de evidência não é acusação de fraude | **corrigido**: 2 docstrings + nominal |
| G-0690 | `import_hardware_inventory` | faltava ID em `BomComponent`/`BomDocument` | OK | OK — inventário local fornecido; nenhum `stat`/sysfs | **corrigido**: 2 docstrings + nominal |
| G-0691 | `import_service_inventory` | faltava ID em `BomComponent`/`BomDocument` (compartilhados) | OK | OK — inventário de serviços fornecido | **corrigido**: 2 docstrings + nominal |
| G-0692 | `catalog_crypto_bom` | faltava ID em `CryptoAsset`/`CryptoCatalog` | OK | OK — lê CBOM declarado, não julga força criptográfica | **corrigido**: 2 docstrings + nominal |
| G-0693 | `import_ml_bom` | faltava ID em `MlModel`/`MlDataset`/`MlBom` | OK | OK — modelos/datasets declarados, sem treinar nada | **corrigido**: 3 docstrings + nominal |
| G-0694 | `compare_boms` | faltava ID em `ComponentChange__w3_14b`/`BomComparison` | OK | OK — `release` é o estado posterior; identidade sem versão | **corrigido**: 2 docstrings + nominal |
| G-0695 | `check_signature_policy` | faltava ID em `SignatureCheck`/`SignaturePolicyReport` | OK | OK — **não** verifica criptografia; só política declarada | **corrigido**: 2 docstrings + nominal |
| G-0696 | `assess_provenance_transparency` | faltava ID em `TransparencyAssessment`/`TRANSPARENCY_FIELDS`/`TRANSPARENCY_CLAIM` | OK | OK — `claim` afirma explicitamente que não implica segurança | **corrigido**: docstring + 2 comentários + nominal |
| G-0697 | `filter_sbom_by_scope` | OK | OK | OK — regras de escopo documentadas, sem tocar a entrada | Nominal no novo teste |
| G-0698 | `build_component_index` | faltava ID em `IndexEntry`/`ComponentIndex` | OK | OK — índice local de projetos fornecidos | **corrigido**: 2 docstrings + nominal |
| G-0699 | `sbom_diff_text` | faltava ID em `SbomTextDiff` | OK | OK — diff textual para revisão de PR | **corrigido**: docstring + nominal |
| G-0700 | `schema_fixtures` | OK | OK | OK — fixtures sintéticos locais, validados pelos importadores de `sbom.py` | Nominal no novo teste |

## Lacunas encontradas e correções

1. **(b) Docstring incompleta em `list_action_refs` (G-0678).** Era a única
   função pública do bloco cuja docstring não citava o ID; `find_mutable_action_refs`
   e todas as demais já citavam. Agora começa com `G-0678:`. Regressão:
   `test_public_api_docstrings_cite_their_ids`.
2. **(b) 37 classes de dados públicas sem tag de ID.** Todas são exportadas em
   `__all__` e são o tipo de retorno documentado em `W3_14B.md`, mas só tinham
   a docstring automática do `@dataclass` (a assinatura). Receberam docstrings
   explícitas com `G-xxxx`, sem alterar campos, ordem, imutabilidade, `as_dict()`
   ou acesso por chave. Regressão: a mesma metatestagem acima, que cobre as
   27 funções e as 37 classes.
3. **(b) Constantes públicas sem procedência.** `KNOWN_PUBLIC_REGISTRIES`
   (G-0683/G-0684) e `TRANSPARENCY_FIELDS`/`TRANSPARENCY_CLAIM` (G-0696)
   receberam comentários com o ID. Constantes não aceitam docstring; a
   metatestagem `test_non_goals_are_declared_in_the_api` verifica seus valores
   e as declarações de não-objetivo.
4. **(c) Cobertura nominal independente.** `tests/test_w3_14b.py` já trazia
   um cenário por ID (28 testes). `tests/test_w10_gap_14b.py` acrescenta um
   segundo cenário de sucesso por ID (25 testes) e cinco metatestes, de modo
   que as quatro dimensões da auditoria ficam verificáveis sem depender dos
   testes de implementação original.

## Hipóteses refutadas (sem alteração)

- **Duplicação de módulo:** `garbage_intel/supply_chain.py` é o único arquivo
  do pacote que define as 27 funções do bloco; a unificação com `w3-14a`
  preservou `ComponentChange` como `ComponentChange__w3_14b`, documentado em
  `W3_CONFLICT_RESOLUTION.md`. Nenhum módulo foi criado ou restaurado.
- **Rede/processo/execução:** AST do módulo não importa `socket`, `http`,
  `urllib.request`, `subprocess`, `requests`, `httpx`, `asyncio` ou módulos de
  protocolo; não há chamadas `open`/`exec`/`eval`/`__import__`. `pathlib` e
  `urllib.parse` aparecem apenas para ler diretórios e analisar URLs já
  fornecidos. `scan_source_sbom` usa `ast.parse`, nunca `exec`/`import`.
- **Alegações indevidas:** G-0695 avalia metadados de assinatura declarados,
  não faz verificação criptográfica; G-0696 mede transparência declarada e seu
  `claim` nega segurança do build; G-0689 não inverte "sem evidência" em
  "fraude"; G-0700 não baixa esquemas oficiais.
- **Mudança de comportamento:** nenhuma assinatura pública, resultado ou
  mensagem de erro foi alterado; só docstrings, comentários e testes novos.

## Verificação

Comandos executados (somente testes afetados):

```
python3 -m unittest tests.test_w3_14b tests.test_w10_gap_14b   # 58 testes — OK
python3 -m unittest tests.test_w3_14a tests.test_sbom          # 48 testes — OK
```

O segundo comando confirma que a unificação em `supply_chain.py` (mesmo
arquivo editado) não regrediu os itens G-0651..G-0675 nem os importadores de
`sbom.py`. Nenhuma suíte ampla foi rodada.

Hashes SHA-256 dos arquivos alterados/novos:

```
8fb196050b55c390847363abe98e9f9c0a1e3db432b2fefecdb4d472736564c6  garbage_intel/supply_chain.py
79d1b1787a1565d259ba8e65efce7a2e68ce41477b6cd9f0f9eae3220938eaa5  tests/test_w10_gap_14b.py
```

Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`,
`DEVELOPMENT_STATUS`) não foram editados. Nenhuma API/web/db foi tocada e não
houve merge.
