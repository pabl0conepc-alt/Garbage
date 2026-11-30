# Fechamento de lacunas do bloco G-0476..G-0500 (W10, wave-3)

Origem auditada: `orchestration/w3-10b` (`94acd32`, commit que introduziu
`garbage_intel/k8s_audit.py`, `tests/test_w3_10b.py` e `docs/W3_10B.md`).
Integração verificada em `orchestration/wave-3` (`9105383`): os três arquivos
estão presentes e idênticos à origem; **nenhum módulo foi duplicado**.

Objeto da auditoria: para cada ID do catálogo, verificar implementação,
documentação, teste, offline (sem rede/SDK/cluster/arquivos) e não-objetivos
(sem valores de Secrets, sem PyYAML, sem Rego, sem DNS/resolução ao vivo).
Não houve alteração de README, TESTING, ARCHITECTURE, API_REFERENCE, ROADMAP,
DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT/PLANO_OSINT_CSINT ou
DEVELOPMENT_STATUS.

## Matriz por ID

Legenda: **OK** = já presente na origem; **OK+** = confirmado e reforçado com
teste de regressão neste fechamento.

| ID | Função / artefato | Impl. | Doc | Teste | Offline | Não-objetivos |
| --- | --- | --- | --- | --- | --- | --- |
| G-0476 | `audit_security_context` | OK | OK | OK | OK+ | OK+ |
| G-0477 | `find_host_usage` | OK | OK | OK | OK+ | OK+ |
| G-0478 | `audit_service_account_tokens` | OK | OK | OK+ (`serviceAccountToken` direto) | OK+ | OK+ |
| G-0479 | `validate_resources` | OK | OK | OK | OK+ | OK+ |
| G-0480 | `compare_resources_with_metrics` | OK | OK | OK | OK+ | OK+ |
| G-0481 | `analyze_probes` | OK | OK | OK | OK+ | OK+ |
| G-0482 | `find_unpinned_images` | OK | OK | OK+ (`invalid`) | OK+ | OK+ |
| G-0483 | `helm_release_report` | OK | OK | OK+ (`tls.key` redact) | OK+ | OK+ |
| G-0484 | `compare_helm_charts` | OK | OK | OK+ (valores) | OK+ | OK+ |
| G-0485 | `kustomize_report` | OK | OK | OK | OK+ | OK+ |
| G-0486 | `argo_inventory` | OK | OK | OK | OK+ | OK+ |
| G-0487 | `argo_sync_report` | OK | OK | OK | OK+ | OK+ |
| G-0488 | `flux_events_report` | OK | OK | OK | OK+ | OK+ |
| G-0489 | `validate_gatekeeper` | OK | OK | OK | OK+ | OK+ (Rego não executado) |
| G-0490 | `kyverno_report` | OK | OK | OK+ (`error`) | OK+ | OK+ |
| G-0491 | `crd_catalog` | OK | OK | OK | OK+ | OK+ |
| G-0492 | `compare_crds` | OK | OK | OK+ (propriedade/enum) | OK+ | OK+ |
| G-0493 | `ingress_report` | OK | OK | OK | OK+ | OK+ |
| G-0494 | `tls_secret_inventory` | OK | OK | OK+ (`certificateRefs`) | OK+ | OK+ |
| G-0495 | `secret_rotation_report` | OK | OK | OK | OK+ | OK+ |
| G-0496 | `etcd_config_audit` | OK | OK | OK+ (Sem `data`) | OK+ | **corrigido** (L2) |
| G-0497 | `service_dependencies` | OK | OK | OK | OK+ | OK+ (sem DNS) |
| G-0498 | `correlate_metrics_events` | OK | OK | OK+ (`memory_ratio`) | OK+ | OK+ |
| G-0499 | `collection_checklist` | OK | OK | OK | OK+ | OK+ |
| G-0500 | fixtures malformados + `parse_manifests` | OK | OK | OK+ (chave duplicada em fluxo, bloco `>`) | OK+ | **corrigido** (L1) |

Offline e não-objetivos passaram a ser verificados para **todas** as funções
públicas (`__all__`) em `test_all_public_functions_are_offline` (socket bloqueado)
e `test_no_network_file_or_cloud_dependencies` (varredura estática do código:
sem imports de `socket`/`subprocess`/`requests`/`urllib`/`http`/`yaml`/
`kubernetes`, sem `open(`/`urlopen(`/`popen(`).

## Lacunas encontradas e correções

- **L1 — G-0500: chave duplicada em coleção fluxo não era rejeitada.**
  `docs/W3_10B.md` afirma que chaves duplicadas são rejeitadas e os fixtures
  malformados cobrem esse limite, mas `_flow()` aceitava
  `{name: x, name: y}` (último valor sobrescrevia o primeiro). Corrigido em
  `_flow.collection` com `ManifestParseError(line, "chave duplicada: ...")`.
  Regressão: fixture `duplicate_flow_key` em `MALFORMED_FIXTURES`.
- **L2 — G-0496: `data`/`stringData` de Secret eram lidos.**
  `_etcd_text` convertia `data.values()` de *qualquer* documento em texto e,
  quando o próprio export era um Secret, serializava o mapa `data`. Isso
  contraria o não-objetivo "nem leitura de valores de Secrets" e podia fazer
  uma flag falsa aparecer em `declared`. Corrigido: documentos `Secret` são
  ignorados e `data`/`stringData` nunca entram no texto. Regressão:
  `test_g496_secret_data_values_are_not_read`.
- **L3 — G-0483: valor de chave privada `tls.key` não era omitido.**
  `_SENSITIVE_KEY` cobria `password`, `secret`, `token`, `apiKey`,
  `cert_key`, `private`, mas não `tls.key` (chave privada TLS). Corrigido com
  `tls[._-]?key`; o valor agora aparece apenas em `redacted_keys`.
  Regressão: `test_g483_private_key_values_are_redacted`.
- **L4 — Cobertura documental sem teste (comportamento já implementado).**
  Reforçados: bloco dobrado `>` (G-0500), volume `serviceAccountToken`
  direto (G-0478), status `invalid` de imagem (G-0482), mudanças de valores
  em charts (G-0484), resultado `error` do Kyverno (G-0490), remoção de
  propriedade/enum em CRDs (G-0492), `certificateRefs` de Gateway (G-0494) e
  `memory_ratio` na correlação (G-0498). Nenhuma mudança de API pública.

Não foram encontradas lacunas de implementação ou documentação para os demais
IDs: função, linha na tabela de `docs/W3_10B.md` e teste nominal já existiam
na origem.

## Testes executados

Somente o suite afetado, `tests/test_w3_10b.py` (único importador de
`garbage_intel.k8s_audit`; `garbage_intel/__init__.py` não importa o módulo):

```
python -m unittest tests.test_w3_10b -v
Ran 59 tests ... OK
```

Antes das correções: 47 testes, OK. Depois: 59 testes, OK (12 regressões
adicionadas). Nenhum outro arquivo de teste foi alterado ou executado.

## Arquivos alterados neste fechamento

- `garbage_intel/k8s_audit.py` — L1, L2, L3.
- `tests/test_w3_10b.py` — L1..L4 e verificações offline/não-objetivos.
- `docs/W10_GAP_10B.md` — este relatório.
