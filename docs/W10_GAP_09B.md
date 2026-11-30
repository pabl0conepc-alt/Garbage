# W10 — fechamento de lacunas: bloco G-0418..G-0434 (09b)

Branch: `orchestration/w10-w3-09b`. Base: `9105383db004739b5937dcc0fcab69a887e0d873`
(`orchestration/wave-3`). Referência: `orchestration/w3-09b`
(`c7cc0e5bcb590ea4983978cbfb2a1aa778497439`), lida via `git show`.
Nenhum merge; nenhum documento protegido alterado; nenhum módulo duplicado.

## Método

Para cada ID do bloco foi verificada a presença de (a) implementação pública em
`garbage_intel/cloud_posture.py` (blob unificado de `w3-09a`/`09b`/`09c`, sem
módulo novo), (b) descrição em `docs/W3_09B.md`, (c) teste nominal em
`tests/test_w3_09b.py`, (d) ausência de SDK/rede/credencial/subprocesso e
(e) aderência aos não-objetivos (sem adivinhação de referências, sem consulta
externa, sem identificadores pessoais, sem decisão automática). Os corpos das
17 funções públicas no blob atual são idênticos aos da branch de referência
após a normalização dos sufixos `__w3_09b`: as lacunas abaixo são do próprio
bloco, não divergência de merge. Hipóteses levantadas pela leitura do código
foram reproduzidas com dados sintéticos antes de qualquer alteração.

## Auditoria por ID

| ID | Implementação | Doc | Teste | Offline / não-objetivos | Lacuna |
| --- | --- | --- | --- | --- | --- |
| G-0418 (`map_load_balancer_relations`) | ok | ok | ok | ok (só ARNs declarados) | nenhuma própria; ver carga comum |
| G-0419 (`inventory_cloudfront`) | ok | ok | ok | ok (políticas ausentes ficam `unresolved`) | nenhuma própria; ver carga comum |
| G-0420 (`assess_cloudwatch_retention`) | ok | ok | ok | ok (nenhuma API Describe* chamada) | nenhuma própria; ver carga comum |
| G-0421 (`import_azure_activity_logs`) | ok | ok | ok | ok (`caller_present`, sem chamador) | nenhuma própria; ver carga comum |
| G-0422 (`interpret_entra_signins`) | ok | ok | ok | **parcial**: `extra_mask_fields` não redigia valores emitidos | **corrigida (1)** |
| G-0423 (`review_conditional_access`) | ok | ok | ok | ok (sem avaliação de sign-in) | nenhuma |
| G-0424 (`catalog_service_principals`) | ok | ok | ok | ok (dica estática, não veredito) | nenhuma |
| G-0425 (`compare_azure_role_assignments`) | **diff incompleto** | ok | **sem teste do caso** | ok (snapshots não mutados) | **corrigida (2)** |
| G-0426 (`analyze_nsg_rules`) | ok | ok | ok | ok (`review_flags` como pergunta) | nenhuma |
| G-0427 (`import_resource_graph_csv`) | ok | ok | ok | ok (arestas só declaradas) | nenhuma |
| G-0428 (`check_activity_log_retention`) | ok | ok | ok | ok (sem alteração de config) | nenhuma |
| G-0429 (`import_gcp_audit_logs`) | ok | ok | ok | ok (só presença de `principalEmail`) | nenhuma própria; ver carga |
| G-0430 (`analyze_gcp_iam_bindings`) | ok | ok | ok | ok (herança documentada, sem lookup) | nenhuma |
| G-0431 (`inactive_gcp_service_accounts`) | ok | ok | ok | ok (`status: unknown` sem métrica) | nenhuma |
| G-0432 (`compare_org_policies`) | ok | ok | ok | ok (escopos vêm do export) | nenhuma |
| G-0433 (`inventory_gcp_firewall`) | ok | ok | ok | ok (`review_flags` como pergunta) | nenhuma |
| G-0434 (`analyze_cloud_storage_iam`) | ok | ok | ok | ok (uniform/ACL apenas declarados) | nenhuma própria; ver carga |

Carga (leitor comum das 17 funções): `.ndjson` multilinha rejeitado e limites
de profundidade/nós silenciosamente truncados — **corrigido (3 e 4)**.

## Lacunas confirmadas e correções

1. **G-0422 — `extra_mask_fields` não era aplicado aos valores do relatório.**
   `interpret_entra_signins(..., extra_mask_fields=[...]`) registrava os nomes
   em `masked_field_names`, mas montava `events`/`by_application` lendo o
   registro original. Um campo pessoal extra declarado pelo chamador (por
   exemplo `appDisplayName` ou `clientAppUsed`) continuava vazando no JSON
   devolvido, contrariando "emite apenas agregados técnicos". Cada registro
   agora passa por `mask_sensitive_fields` antes de qualquer leitura; os nomes
   mascarados e o comportamento padrão (sem campos extras) permanecem iguais.
   Regressão: `test_g0422_extra_mask_fields_are_applied_to_emitted_values` e
   `test_g0422_default_report_keeps_technical_aggregates`.
2. **G-0425 — mudança apenas em `conditionVersion` era reportada como
   inalterada.** O snapshot guardava `condition_version`, mas a tupla
   `comparable` do diff não o incluía. Agora `added`/`removed`/`changed` e
   `summary` refletem também essa alteração, com os dois lados preservados em
   `changed`. Regressão: `test_g0425_condition_version_only_change_is_reported`
   e `test_g0425_identical_snapshots_stay_unchanged`.
3. **Carga — `.ndjson` com várias linhas era rejeitado.** `docs/W3_09B.md`
   lista `.ndjson` entre os formatos aceitos, mas `_parse_document` chamava
   `json.loads` no arquivo inteiro, gerando `ValidationError: Extra data` a
   partir da segunda linha. Agora um objeto JSON único continua sendo lido
   normalmente; quando há várias linhas, cada uma é analisada como um
   documento separado (`JSON Lines`), com o mesmo limite de itens. Também
   vale para `.ndjson.gz` (gzip detectado pelo magic byte). Regressão:
   `test_ndjson_export_with_multiple_lines_is_accepted` e
   `test_gzipped_ndjson_export_is_accepted`.
4. **Carga — limites de aninhamento/nós truncavam em silêncio.**
   `_collect_grouped` retornava sem coletar quando `depth > 6` ou
   `nodes >= 200_000`, produzindo relatório vazio e `findings=[]` para um
   export válido mas profundo; a doc promete `ValidationError` em estouro de
   limite. Agora esses dois casos levantam `ValidationError`. Folhas escalares
   não consomem orçamento de profundidade (um array de `members`, por exemplo,
   não dispara o limite). Regressão:
   `test_deeply_nested_export_raises_validation_error`.

## Hipóteses refutadas (sem alteração)

- G-0418/0419/0427: todas as referências não declaradas já viram `unresolved`,
  `missing_references` ou `findings`; nenhum ARN/ID é inventado nem buscado.
- G-0420/0428: estados `never_expires`, `invalid`, `indefinite` e `unknown`
  já distinguem ausência de configuração de configuração inválida.
- G-0423/0426/0433/0434: `review_flags`/`findings` existem e são textos de
  revisão, não afirmações de exposição real; listas e agregados são ordenados.
- G-0430/0431: apenas papéis primitivos documentados são expandidos; uma
  conta sem data de uso exportada permanece `status: unknown`.
- G-0429: `principalEmail` aparece somente como `principal_present`; nenhum
  e-mail, IP, agente de usuário ou nome de dispositivo é copiado do export.
- Não-objetivos gerais: único acesso a arquivos é leitura de exports locais
  fornecidos pelo chamador; nenhum import de SDK, socket, subprocess, banco,
  API ou web; nenhum documento protegido modificado; nenhum módulo duplicado
  (`cloud_posture.py` continua sendo o único módulo deste bloco).

## Testes de regressão

Novo arquivo: `tests/test_w10_gap_09b.py` (7 testes). Nenhum teste
preexistente foi alterado; `tests/test_w3_09b.py` permanece com seus 21 testes
originais. Comando executado (somente suítes afetadas):

```sh
python -m unittest tests.test_w10_gap_09b tests.test_w3_09b -v
```

Resultado: **28 testes, OK** (antes das correções: 5 falhas/erros nos testes
de regressão). Nenhuma suíte não afetada foi executada; nenhum export real foi
lido e nenhum artefato foi gravado fora de diretórios temporários.

## Hashes SHA-256 dos arquivos alterados

```
garbage_intel/cloud_posture.py   9fca42d08479b28446b475544aaac4835c35c1d6af3733580f5826753ceaa6f5
tests/test_w10_gap_09b.py        aeccaaaeb2c3ce1781ac7877d35301ae2d44ee50e403a8d90f62bcc8acb7f7fb
```
