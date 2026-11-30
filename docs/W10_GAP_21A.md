# W10 — fechamento de lacunas G-1001..G-1017 (wave-3 / 21a)

Auditoria do bloco de privacidade e governança local implementado em
`garbage_intel/data_governance.py`, no estado atual de `orchestration/wave-3`.
Referência comparada com `git show orchestration/w3-21a:...` para os três
artefatos de origem (`docs/W3_21A.md`, `garbage_intel/data_governance.py`,
`tests/test_w3_21a.py`).

**Nenhum módulo foi duplicado.** O bloco permanece apenas na seção G-1001..G-1017
de `garbage_intel/data_governance.py`, que também abriga G-1018..G-1034 (21b).
Doc e teste originais são idênticos à origem; a implementação é um superconjunto
(21a + 21b, sem remoções). Nenhuma API pública existente foi removida: pelo
contrário, a fusão havia *perdido* os símbolos de 21a de `__all__` (lacuna 4).

## Verificação por ID

Legenda: **I** = implementação chamável; **D** = linha na tabela de cobertura de
`docs/W3_21A.md`; **T** = método em `tests/test_w3_21a.py`; **O** = offline
(sem socket/HTTP, exercitado com rede bloqueada); **N** = não-objetivos
respeitados. As colunas O/N são reforçadas por `tests/test_w10_gap_21a.py`.

| ID | Símbolos | I | D | T | O | N |
|----|----------|:-:|:-:|:-:|:-:|:-:|
| G-1001 | `ExportPolicy`, `FieldRule`, `FieldDecision` | **lacuna 1** (fechada) | ok | ok (amplificado) | ok | ok |
| G-1002 | `mask_internal_ips`, `mask_internal_ips_in` | ok | ok | ok | ok | ok |
| G-1003 | `mask_device_identifiers`, `is_device_field`, `mask_sensitive_text` | ok | ok | ok | ok | ok |
| G-1004 | `detect_category`, `scan_personal_data` | ok | ok | ok | ok | ok |
| G-1005 | `CaseTokenizer`, `pseudonymize` | ok (API restaurada) | ok | ok | ok | ok |
| G-1006 | `personal_data_report`, `package_fingerprint` | ok | ok | ok | ok | ok |
| G-1007 | `ReviewRegistry`, `ReviewRequiredError` | **lacuna 2** (fechada) | ok | ok (amplificado) | ok | ok |
| G-1008 | `ClassificationRegistry`, `ClassificationCategory` | ok | ok | ok | ok | ok |
| G-1009 | `LabelRegistry`, `ClassificationLabel`, `classify_item` | ok | ok | ok | ok | ok |
| G-1010 | `derive_classification`, `apply_report_classification` | ok | ok | ok | ok | ok |
| G-1011 | `ConnectorControl.restricted_targets/assert_no_restricted` | ok | ok | ok | ok | ok |
| G-1012 | `DomainAllowlist`, `normalize_host` | ok | ok | ok | ok | ok |
| G-1013 | `build_payload_preview`, `PreviewField` | ok | ok | ok | ok | ok |
| G-1014 | `ConnectorControl.disable/enable/disable_all/enable_all` | **lacuna 3** (fechada) | ok | ok (amplificado) | ok | ok |
| G-1015 | `PrivacyPolicyLedger`, `PrivacyPolicySnapshot` | ok | ok | ok | ok | ok |
| G-1016 | `assess_connector_impact`, `ImpactAssessment`, `ImpactLedger` | ok | ok | ok | ok | ok |
| G-1017 | `PurposeLedger`, `ProcessingPurpose` | ok | ok | ok | ok | ok |

`CATALOGUE_IDS` continua com os 17 IDs contíguos (G-1001…G-1017) e o teste de
cobertura original permanece válido.

## Lacunas corrigidas

1. **G-1001 (implementação)** — `ExportPolicy.apply()` só consultava a decisão
   da política para folhas. Uma regra que nomeava um *container* (por exemplo
   `a.creds`, com `a.creds` sendo um dicionário) era ignorada e seus filhos
   seguiam sem filtro: um `deny` podia ser burlado apenas aninhando o valor mais
   um nível. Agora o caminho do container também é avaliado: `deny` remove o
   subtree inteiro (dicionário: chave omitida; lista: `<removido>`), `mask`
   devolve `<mascarado>` e `tokenize` usa o caso/tokenizador, tudo registrado em
   `decisions`. A cópia de saída continua sem mutar a entrada.
2. **G-1007 (implementação)** — `assert_export_allowed()` confiava no relatório
   fornecido pelo chamador: `report={"review_required": False}` (ou com
   fingerprint forjado) aprovava qualquer pacote sensível sem revisão. O
   fingerprint e a necessidade de revisão agora são sempre recalculados a partir
   do pacote; um fingerprint informado divergente levantava `ReviewRequiredError`
   e a flag do relatório nunca pode silenciar um pacote sensível. Relatórios
   íntegros (inclusive o derivado de classificação do `GovernanceEngine`)
   continuam funcionando.
3. **G-1014 (implementação)** — após `disable_all(case)`, um `enable(case,
   conector)` específico era ignorado porque o wildcard `_off` vencia primeiro,
   contrariando a precedência documentada. Agora o re-enable por conector é uma
   exceção explícita ao `disable_all`; outros conectores permanecem desativados,
   `disable()` volta a desativar a exceção e `enable_all()` limpa tudo. O
   `snapshot()` passa a expor `re_enabled_connectors` para auditoria.
4. **Bloco inteiro (API pública após o merge)** — o `__all__` do módulo unificado
   vinha apenas de 21b e não continha nenhum símbolo de G-1001..G-1017, de modo
   que `from garbage_intel.data_governance import *` perdia todo o bloco (os
   testes importavam nominalmente e não detectavam isso). Os símbolos públicos
   e constantes de 21a foram reintroduzidos, preservando integralmente os de
   21b. Ordem e conteúdo são verificados pelo teste de regressão.

Adicionalmente, havia lacunas de *teste* (cobertura offline exercitava poucas
funções e não bloqueava `socket.socket`/`create_connection`/`urlopen`; não havia
mapa ID → símbolo/teste nem guarda estática dos não-objetivos). Elas foram
fechadas em `tests/test_w10_gap_21a.py`, sem alterar os testes originais.

## Offline e não-objetivos

A seção auditada continua stdlib-only: `fnmatch`, `hashlib`, `hmac`,
`ipaddress`, `json`, `re`, `secrets`, `threading`, `time` e
`urllib.parse.urlsplit` (somente análise de URL, sem `urlopen`). A verificação
estática por AST da seção G-1001..G-1017 não encontra chamadas de rede, arquivo,
subprocesso, `eval`/`exec` ou `connect`. Os 17 IDs foram exercitados em um único
fluxo com `socket.socket`, `socket.create_connection` e `urllib.request.urlopen`
substituídos por armadilhas: nenhuma foi acionada.

Confirmados os não-objetivos documentados em `docs/W3_21A.md`: nada é enviado,
nenhum serviço externo é consultado, nenhum documento é validado, nenhuma
pessoa é identificada a partir de identificador (sem CPF→identidade), não há
persistência em `db.py`, alteração em `api.py`/`web/` ou firewall de sistema
operacional; os hooks são consultivos e exigem invocação explícita do chamador.

## Testes de regressão

`tests/test_w10_gap_21a.py` (12 testes, novo) — classes:

- `GapClosureTests`: `test_container_field_rules_are_enforced_1001`,
  `test_reported_review_cannot_be_spoofed_1007`,
  `test_specific_enable_overrides_disable_all_1014`,
  `test_area_21a_public_api_survives_the_merge`;
- `CoverageMatrixTests`: ids contíguos/mapeamento completo, doc por ID, teste por
  ID no arquivo original;
- `OfflineContractTests`: imports locais, ausência de chamadas de rede/arquivo,
  não-objetivos documentados, fluxo dos 17 IDs com rede bloqueada, limites que
  falham fechados.

Execução isolada (somente suítes afetadas):

```
python3 -m unittest tests.test_w10_gap_21a tests.test_w3_21a tests.test_w3_21b
# Ran 95 tests — OK
```

Nenhum documento proibido
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/INSTALLATION/
PLANO_OSINT/DEVELOPMENT_STATUS) foi alterado.

## Hash SHA-256 do módulo final

```
1eece2bb0cd5b72c5d3eeaa104b67ca1f6016ba6e62c8e2f43d4548adf839caa  garbage_intel/data_governance.py
```
