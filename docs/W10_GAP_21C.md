# W10 — fechamento de lacunas do bloco G-1035..G-1050 (W3-21C)

Escopo: `orchestration/wave-3` (base `9105383db004739b5937dcc0fcab69a887e0d873`).
A fonte original `orchestration/w3-21c` foi conferida com `git show` e os três
arquivos do bloco (`garbage_intel/privacy_governance.py`,
`tests/test_w3_21c.py`, `docs/W3_21C.md`) são idênticos aos de `HEAD` — o merge
do wave-3 absorveu o commit `3580d76` sem conflito. Nenhum módulo foi duplicado
e nenhum documento protegido (README/TESTING/ARCHITECTURE/API_REFERENCE/
ROADMAP/DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi
editado. Sem merge.

## Método

Para cada ID foram conferidos: **(a)** implementação no módulo de origem,
**(b)** descrição no documento do bloco, **(c)** teste nominal/de erro,
**(d)** fronteira offline (stdlib + ajudantes locais, sem socket, DNS,
subprocesso, SDK, credencial, serviço remoto ou dado real) e **(e)**
não-objetivos (o que o item expressamente *não* faz). As quatro lacunas de
implementação abaixo foram reproduzidas localmente com dados sintéticos antes
da correção. Os IDs já implementados em outros módulos foram apenas auditados:
não foram reimplementados.

## Matriz por ID

Legenda: **OK** = verificado; **corrigido** = lacuna fechada neste commit;
**pulado** = implementação existente, preservada sem duplicação.

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-1035 | `offline_guard.assert_network_allowed`, `enable` | `OFFLINE_GUARD.md` (pulado em `W3_21C.md`) | `test_offline_guard.py` | OK — hook local antes de DNS/HTTP | não é firewall do SO; exige chamadores | **pulado** |
| G-1036 | `offline_guard.capability_labels` | idem | idem | OK — rótulos congelados | dados para UI futura, sem mudança de UI | **pulado** |
| G-1037 | `offline_guard.egress_log`, `egress_report` | idem | idem | OK — memória, host/campos sanitizados | não é packet capture nem telemetria | **pulado** |
| G-1038 | `format_egress_report`, `export_egress_log` | `W3_21C.md` | `test_w3_21c.py` + `test_w3_21c_gaps.py` | OK — único `open()` do módulo, arquivo local; symlink recusado | snapshot do que o chamador reportou, não captura de rede | OK |
| G-1039 | `cti_export.normalize_tlp`, `build_stix` | `CTI_EXPORT.md`, `W3_21C.md` (pulado) | `test_cti_export.py` | OK — só dados | nada é publicado | **pulado** |
| G-1040 | `cti_export.marking_definition`, `build_misp` | idem | idem | OK — só dados | nenhum envio a MISP/OpenCTI | **pulado** |
| G-1041 | `cti_export.is_restricted`, `filter_restricted` | idem | idem | OK — filtro em memória | restritos nunca saem por padrão | **pulado** |
| G-1042 | `share_case_fields`, `sharing_policy_snapshot` | `W3_21C.md` | `test_w3_21c.py` + gaps | OK — cópia destacada, sem arquivo/rede | só estruturas em memória; exportadores intactos | **corrigido**: `policy` customizada ampliava autoria/contato/classificação |
| G-1043 | `strip_author_metadata`, `validate_demo_document` | `W3_21C.md` | idem | OK — objeto/JSON/texto/ZIP em memória | achados só com categoria e caminho, sem valor ou identidade | **corrigido**: chaves qualificadas (`author_name`, `contact_email`) passavam |
| G-1044 | `synthetic_demo_dataset`, `render_demo_markdown` | `W3_21C.md` | idem | OK — SHA-256 da semente, domínios `.example`, RFC 5737 | nenhum nome/e-mail/documento real | OK |
| G-1045 | `fixture_audit`, `tools/check_fixtures.py` | `FIXTURE_CHECK_TOOL.md` (pulado em `W3_21C.md`) | `test_fixture_audit.py`, `test_fixture_check_tool.py` | OK — leitura limitada, nada escrito | sem resolução de identidade, sem redação automática | **pulado** |
| G-1046 | `aggregate_usage` | `W3_21C.md` | `test_w3_21c.py` + gaps | OK — apenas `feature`, `outcome`, `at` | nenhum campo de conteúdo é guardado | OK |
| G-1047 | `LocalUsage`, `enable/disable_local_telemetry`, `usage_report` | `W3_21C.md` | idem | OK — singleton em memória, sem transporte/arquivo | desligado por padrão; **corrigido**: chamadas inválidas agora são no-op quando desligado | **corrigido** |
| G-1048 | `assess_plugin_privacy` | `W3_21C.md` | idem | OK — lê só o manifest, nunca executa o plugin | ajuda de revisão, não veredito; `author` não é lido | **corrigido**: `outputs` malformado era pontuado como `low` |
| G-1049 | `PluginReviewRegistry`, `review_plugin`, `activation_gate` | `W3_21C.md` | idem | OK — token opaco local, nada consultado | registro não habilita plugin; substitui aviso do `plugins.py` | OK |
| G-1050 | `configure_jurisdiction_limits`, `jurisdiction_limits`, `legal_disclaimer` | `W3_21C.md` | idem | OK — texto do operador, em memória, limitado | sempre `is_legal_advice: False`; nada é inventado ou buscado | OK |

## Lacunas encontradas e correções

1. **G-1042 (política por campo, fail-closed)** — `share_case_fields(..., policy=...)`
   aceitava `"author": "public"` (ou `email`, `phone`, `classification`) e
   devolvia esses valores no resultado, contrariando a regra documentada de
   que autoria, contato e classificação falham fechado. Agora
   `NEVER_SHARE_FIELDS` fixa o teto `none` para os campos que já são `none` na
   política padrão; a política customizada continua livre para definir campos
   novos e reduzir audiências.
2. **G-1043 (metadados de autor)** — `AUTHOR_KEYS` só casava chaves exatas.
   `author_name`, `contact_email`, `owner_team` e `last_modified_by_id` eram
   considerados documentos limpos. O nome normalizado agora é comparado por
   fronteira de token (`_AUTHOR_KEY`), cobrindo variantes qualificadas sem
   confundir `authorization`. Nenhum valor suspeito entra no achado.
3. **G-1047 (telemetria desligada)** — `LocalUsage.record()` validava
   `feature`/`outcome` antes de verificar o estado do coletor, então uma
   chamada com dados inválidos levantava `ValidationError` mesmo com a
   telemetria desativada. O estado agora é verificado primeiro: desligado é
   no-op silencioso; ligado continua validando.
4. **G-1048 (risco de plugin)** — `outputs` como dicionário ou texto era
   iterado como chaves/caracteres; um output `entity_type: person` ficava
   invisível, o manifest era classificado como `low` e uma revisão podia ser
   aprovada. `_declared_outputs()` agora exige lista de objetos e é usado
   tanto na pontuação quanto no `_scope_digest()`, fail-closed em ambos.

Nenhuma lacuna de implementação duplicada, importação de terceiros, acesso a
credenciais, rede, processo externo ou escrita não declarada foi encontrada
nas demais dimensões/IDs.

## Testes de regressão

`tests/test_w3_21c_gaps.py` cobre as quatro dimensões da auditoria (documentação
por ID e não-objetivos, não duplicação dos IDs pulados, fronteira offline por
AST e em tempo de execução, e não-objetivos por ID) e os quatro defeitos
corrigidos. Todos os dados são sintéticos, em memória e sem rede.

Comandos executados (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w3_21c tests.test_w3_21c_gaps \
    tests.test_offline_guard tests.test_cti_export tests.test_fixture_audit \
    tests.test_fixture_check_tool tests.test_edge_fixture_audit -v
```

O hash do commit desta correção é informado no relatório final da subtarefa.
