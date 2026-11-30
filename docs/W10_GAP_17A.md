# W10 — fechamento de lacunas do bloco G-0801..G-0817 (W3-17A)

Auditoria feita sobre `orchestration/wave-3`. Os três arquivos do bloco
(`garbage_intel/malware_triage.py`, `tests/test_w3_17a.py`, `docs/W3_17A.md`)
foram conferidos com `git show orchestration/w3-17a:...`: são idênticos aos
publicados na branch de origem. Nenhum módulo foi duplicado. G-0801..G-0803
continuam apenas em `garbage_intel/capa_import.py` e G-0810 apenas em
`garbage_intel/modules/fuzzy_hash.py` + `file_intel.similar_file_analyses`.
As funções do bloco também vivem na versão unificada
`garbage_intel/static_triage.py` (G-0801..G-0850); os ajustes abaixo foram
aplicados de forma idêntica nos dois arquivos para manter o módulo unificado
consistente — nenhum arquivo novo de implementação foi criado.

Nenhuma amostra foi executada, descompactada, desofuscada, emulada, aberta do
disco ou buscada em rede. Todos os cenários usam bytes e JSON sintéticos em
memória. Documentos protegidos (`README`, `TESTING`, `ARCHITECTURE`,
`API_REFERENCE`, `ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`,
`DEVELOPMENT_STATUS`) não foram editados; `api.py`, `web/` e `db.py` também não.

## Matriz por ID

Legenda: **OK** = verificado; **corrigido** = lacuna encontrada e fechada
neste commit. "Offline" = somente biblioteca padrão e auxiliares locais
somente-leitura, dados já em memória, sem rede, processo, sistema de arquivos
ou execução de amostra. "Não-objetivo" = cada saída declara limitação e nunca
afirma intenção, autoria, família, data real de criação ou uso de API.

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0801 | `capa_import.import_capa_json` | `CAPA_IMPORT.md`, `W3_17A.md` | `test_capa_import.py`, `test_w3_17a_gaps.py` | OK | regra CAPA é indício, nunca confirmação | OK (não reimplementado) |
| G-0802 | `capa_import.capability_evidence` | idem | idem | OK | `confirmed=False`, `is_confirmation=False` | OK (não reimplementado) |
| G-0803 | `capa_import.compare_capa` | idem | idem | OK | diff só de relatórios exportados | OK (não reimplementado) |
| G-0804 | `import_floss_json`, `associate_offsets_with_sections` | `W3_17A.md` + docstring | `test_w3_17a.py`, `test_w3_17a_gaps.py` | OK | offsets ausentes nunca inventados | **corrigido** (aviso de truncamento) |
| G-0805 | `classify_strings` | idem | idem | OK | `decode_attempted=False`, `bytes` rejeitados | OK |
| G-0806 | `detect_packer_markers`, `PACKER_SIGNATURES` | idem | idem | OK | 13 assinaturas, sem descompactação | OK |
| G-0807 | `separate_packer_marker` | idem | idem | OK | `intent=None`, `intent_inference=not_inferred` | OK |
| G-0808 | `import_malwarebazaar_metadata` | idem | idem | OK | `reference` obrigatório, sem rede/download | OK |
| G-0809 | `import_public_sample_metadata` | idem | idem | OK | metadados transcritos, nada baixado | OK |
| G-0810 | `fuzzy_hash` + `file_intel.similar_file_analyses` | `W3_17A.md`, docstring de `fuzzy_hash` | `test_fuzzy_hash.py`, `test_w3_17a_gaps.py` | OK | digest parecido não implica mesma origem | OK (não reimplementado) |
| G-0811 | `fuzzy_distance_report` | `W3_17A.md` + docstring | `test_w3_17a.py`, `test_w3_17a_gaps.py` | OK | `sample_executed=False`, erro em vez de exceção | OK |
| G-0812 | `detect_magic_family`, `audit_declared_extensions` | idem | idem | OK | `mismatch` é indício, sem extração | **corrigido** (assinatura PE) |
| G-0813 | `parse_pe_resources` | idem | idem | OK | `xml_loaded=False`, hash em vez de conteúdo | OK |
| G-0814 | `extract_build_metadata` | idem | idem | OK | `creation_date_inferred=False` | OK |
| G-0815 | `analyze_timestamp_anomalies` | idem | idem | OK | anomalia estrutural explicada, sem acusação | OK |
| G-0816 | `parse_pe_imports`, `classify_sensitive_imports` | idem | idem | OK | `is_indicator_only=True`, nenhuma DLL carregada | **corrigido** (API em duas categorias) |
| G-0817 | `group_apis_by_subsystem`, `DLL_SUBSYSTEMS` | idem | idem | OK | DLL desconhecida vai para `ungrouped` | **corrigido** (todas as categorias) |

## Lacunas encontradas e correções

1. **Documentação por ID (b) — 16 símbolos públicos.** Nenhuma docstring das
   funções implementadas citava o ID do catálogo (o cabeçalho do módulo e
   `docs/W3_17A.md` citavam, mas as docstrings não). Agora cada uma das 16
   entradas públicas de `malware_triage.py` e da cópia unificada em
   `static_triage.py` começa com `G-xxxx:`. Um teste de AST/`inspect` falha se
   alguma tag for removida.
2. **G-0804 — truncamento silencioso.** `_flatten_strings()` limitava listas a
   500 itens antes de `import_floss_json()` verificar o total, de modo que um
   relatório com 600 strings era cortado sem aviso (o aviso documentado em
   `docs/W3_17A.md` nunca disparava). O contador de truncamento agora é
   propagado pela recursão e o relatório passa a conter
   `strings truncadas a 500 itens`.
3. **G-0812 — assinatura PE ilegível.** `MAGIC_SIGNATURES` trazia o padrão
   `"MZ"` (ASCII) onde a tabela usa hexadecimal; `bytes.fromhex("MZ")` falhava
   e a exceção era engolida pelo `continue`, de modo que nenhum PE era
   detectado e um `.pdf`/`.exe` com cabeçalho MZ escapava de `mismatch`. O
   padrão agora é `"4d5a"` nos dois módulos e um teste valida todas as 25
   assinaturas da tabela.
4. **G-0816/G-0817 — API documentada em duas categorias.**
   `RegSetValueExW` aparece em `registry` e em `persistence`, mas
   `_API_TO_CATEGORY` (dicionário de string → categoria) mantinha apenas a
   última (`persistence`). Agora `_API_TO_CATEGORIES` mapeia cada API a todas
   as categorias em que foi documentada; `matches[].categories` expõe a lista,
   `groups` recebe a API em todas as categorias e
   `group_apis_by_subsystem().declared_functionalities` inclui todas. O campo
   singular `category`/`declared_functionality` continua presente (primeira
   categoria), preservando a API pública existente.

As verificações (a) implementação, (c) cenário nominal, (d) offline e os
não-objetivos passaram para os 17 IDs; as quatro lacunas acima foram fechadas.
Nenhuma assinatura pública mudou.

## Testes de regressão

`tests/test_w3_17a_gaps.py` cobre as cinco dimensões:

- os 17 IDs aparecem em `docs/W3_17A.md` e neste documento;
- as 16 docstrings públicas citam o ID nos dois módulos;
- os IDs pulados conservam o módulo canônico e não são reimplementados;
- AST de `malware_triage.py`: apenas biblioteca padrão e auxiliares locais,
  nenhuma chamada a `open`, rede, subprocesso, `exec`/`eval`;
- nenhuma flag de não-objetivo é `True` em 16 resultados sintéticos;
- um cenário nominal por ID e um teste por lacuna corrigida
  (G-0804, G-0812, G-0816, G-0817), além da equivalência entre os dois módulos.

Comando executado (somente suítes afetadas):

```
python3 -m unittest tests.test_w3_17a tests.test_w3_17b tests.test_w3_17c tests.test_w3_17a_gaps -v
```

Resultado: **108 testes, OK** (26 + 21 + 32 originais + 29 de regressão), sem
amostras reais, sem rede e sem gravação de artefatos.

## Hashes SHA-256 dos arquivos alterados

```
f174f58ecc678d04b2012116d5a07352ead47fb5936f35b25e39c453cfeb4419  garbage_intel/malware_triage.py
c2eb3822c9142c10fa984845ae45e4b61cab99d85860050c64fb52b18e50e0d2  garbage_intel/static_triage.py
4bee85e310331722dda2990de5c3c1d1496754386b2bb8a542f2199116db06b4  tests/test_w3_17a_gaps.py
```
