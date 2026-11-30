# W10 — fechamento de lacunas do bloco G-0401..G-0417 (W3-09A)

Escopo: `orchestration/wave-3` (`9105383db004739b5937dcc0fcab69a887e0d873`),
bloco da área 09 coberto por `docs/CLOUD_AUDIT.md` (G-0401..G-0403) e
`docs/W3_09A.md` (G-0404..G-0417). A referência original
`orchestration/w3-09a` foi lida com `git show`; a região G-0404..G-0417 de
`garbage_intel/cloud_posture.py`, `tests/test_w3_09a.py` e `docs/W3_09A.md` é
igual à de `HEAD` (o merge `0e5e587` acrescentou apenas G-0418..G-0450).
Nenhum módulo foi duplicado e nenhum documento protegido
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado. Sem merge.

## Método

Para cada ID foram conferidos: (a) implementação no módulo de origem,
(b) descrição no documento do bloco, (c) teste nominal/de erro,
(d) fronteira offline (stdlib + `errors.ValidationError`; apenas leitura de
arquivos locais; sem socket, SDK, credenciais ou API de nuvem) e
(e) não-objetivos (somente dados exportados; nada é aplicado à conta; valores
ausentes viram `unknown`/`INFORMATIONAL`; metadados livres e material sensível
não são copiados). As três lacunas abaixo foram reproduzidas localmente com
dados sintéticos antes da correção.

## Matriz por ID

Legenda: **OK** = verificado; **corrigido** = lacuna fechada neste commit.

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0401 | `cloud_audit.load_cloudtrail`, `group_by_service` | `CLOUD_AUDIT.md`, `W3_09A.md` (pulado) | `test_cloud_audit.py` | OK | export local, sem consulta | **pulado** — sem duplicação |
| G-0402 | `cloud_audit.iam_change_sequence` | idem | idem | OK | sequência declarada, não auditoria de conta | **pulado** — sem duplicação |
| G-0403 | `cloud_audit.expand_iam_policy` | idem | idem | OK | catálogo embutido é sinalizado | **pulado** — sem duplicação |
| G-0404 | `default_wildcard_rules`, `detect_broad_wildcards` | `W3_09A.md` | `test_w3_09a.py` + `test_w3_09a_gaps.py` | OK | `Deny` amplo é intencional (INFORMATIONAL) | OK |
| G-0405 | `compare_iam_policies` | `W3_09A.md` | idem | OK | delta nunca é aplicado à conta | OK |
| G-0406 | `audit_s3_buckets` | `W3_09A.md` | idem | OK | nenhuma flag de bucket é consultada/alterada | OK |
| G-0407 | `audit_s3_retention` | `W3_09A.md` | idem | OK | retenção ausente não é presumida conforme | OK |
| G-0408 | `check_lifecycle_retention` | `W3_09A.md` | idem | OK | sem fonte de retenção → `NO_EXPECTED_RETENTION` | OK |
| G-0409 | `load_config_report`, `compare_config_baseline` | `W3_09A.md` | idem | OK | nada é buscado no AWS Config | **corrigido**: status explícito era sobrescrito e uma entrada `NON_COMPLIANT` podia ser mascarada por `COMPLIANT` em `Compliance` (lista) |
| G-0410 | `summarize_securityhub_findings` | `W3_09A.md` | idem | OK | detalhes livres/identidades descartados | OK |
| G-0411 | `analyze_access_findings` | `W3_09A.md` | idem | OK | escopo insuficiente permanece `unknown` | OK |
| G-0412 | `catalog_kms_keys` | `W3_09A.md` | idem | OK | sem material criptográfico nem operação KMS | OK |
| G-0413 | `check_key_rotation` | `W3_09A.md` | idem | OK | status ausente é `unknown` | OK |
| G-0414 | `audit_security_groups` | `W3_09A.md` | idem | OK | egress fora de escopo (documentado) | OK |
| G-0415 | `compare_network_acls` | `W3_09A.md` | idem | OK | nenhuma ACL é consultada/modificada | OK |
| G-0416 | `audit_ec2_tags` | `W3_09A.md` | idem | OK | nenhuma tag é gravada | **corrigido**: >20 000 recursos achatados eram truncados em silêncio; agora `ValidationError` |
| G-0417 | `load_vpc_flow_logs`, `summarize_flows` | `W3_09A.md` | idem | OK | nada é transmitido do CloudWatch/rede | **corrigido**: uma linha única em texto (sem `\n`) e texto com cabeçalho `#` eram tratados como caminho e recusados |

## Lacunas encontradas e correções

1. **G-0409 (status de compliance)** — `load_config_report` aceitava
   `Compliance` como lista e escolhia o status alfabeticamente primeiro; com
   `["NON_COMPLIANT", "COMPLIANT"]` o resultado era `COMPLIANT`, e um
   `ComplianceStatus` explícito no topo era sobrescrito. Agora o status
   explícito prevalece; na lista, qualquer valor não-COMPLIANT vence (ordem
   determinística) e `ComplianceStatus` dentro da entrada também é aceito.
   `compare_config_baseline` volta a emitir `NON_COMPLIANT`.
2. **G-0416 (limite de inventário)** — `Reservations[].Instances` era achatado
   e cortado em 20 000 itens sem aviso, contrariando a convenção comum de que
   estouro de limite gera `ValidationError`. O limite agora é verificado antes
   de devolver a lista.
3. **G-0417 (linha de log em memória)** — `load_vpc_flow_logs` só reconhecia
   texto com mais de uma linha; uma única linha ou um bloco iniciado por `#`
   caía na leitura de caminho e falhava como "file not found". O texto de uma
   linha com versão numérica é agora reconhecido, e blocos com comentário no
   início são aceitos. Caminhos locais existentes e URLs continuam com o
   comportamento anterior (URLs são recusadas).

Nenhuma lacuna de implementação, importação de terceiros, acesso a credenciais,
rede ou escrita foi encontrada nas demais dimensões/IDs.

## Testes de regressão

`tests/test_w3_09a_gaps.py` cobre as quatro dimensões da auditoria (documentação
por ID, não duplicação de G-0401..G-0403 e das funções G-0404..G-0417,
fronteira offline por AST e em tempo de execução, não-objetivos por ID) e os
três defeitos corrigidos.

Comando executado (somente suítes afetadas):

```bash
python -m unittest tests.test_cloud_audit tests.test_w3_09a \
    tests.test_w3_09a_gaps tests.test_w3_09b tests.test_w3_09c -v
```

O hash do commit desta correção é informado no relatório final da subtarefa.
