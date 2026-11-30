# W10-GAP-06A — fechamento de lacunas do bloco G-0251..G-0267

Auditoria por ID do bloco já entregue em `orchestration/w3-06a` (conferido com
`git show orchestration/w3-06a:docs/W3_06A.md` e
`git show orchestration/w3-06a:garbage_intel/browser_local_artifacts.py`).
Nenhum módulo foi duplicado: as correções ficam em
`garbage_intel/browser_local_artifacts.py`, que já continha o bloco G-0254..G-0267.
Nenhum documento proibido foi editado e não houve merge.

## Auditoria por ID

| ID | Implementação | Doc. | Teste | Offline / não-objetivos | Resultado |
| --- | --- | --- | --- | --- | --- |
| G-0251 | `browser_artifacts.chromium_history()` + `validate_schema()` | `BROWSER_ARTIFACTS.md` | `tests.test_browser_artifacts` | `mode=ro&immutable=1` + `query_only`; sem rede/pessoas | OK (já existente) |
| G-0252 | `browser_artifacts.firefox_places()` (origem pelo schema) | idem | idem | idem | OK (já existente) |
| G-0253 | `browser_artifacts.browser_downloads()` | idem | idem | idem; caminho/estado/timestamps sem segredos | OK (já existente) |
| G-0254 | `discover_profiles()`, `profile_visits()` | `W3_06A.md` | `test_w3_06a` | rótulos opacos; sem busca implícita em `$HOME` | OK |
| G-0255 | `redirect_chains()` | idem | idem | apenas arestas registradas; janelas Chromium marcadas `partial` | OK |
| G-0256 | `installed_extensions()` | idem | idem | nomes ocultos por padrão; sem resolvedor de pessoas | OK |
| G-0257 | `compare_extension_permissions()` | idem | idem | comparação pura, sem escrita | OK |
| G-0258 | `service_workers()` | idem | idem | LevelDB varrido como indício; nenhum banco aberto | OK |
| G-0259 | `cache_storage()` | idem | idem | `content_read=False`, sem reconstruir sessões privadas | OK |
| G-0260 | `indexeddb_databases()` | idem | idem | versão `None` quando não há fonte; sem inventar valor | OK (cobertura de somente-leitura ampliada) |
| G-0261 | `storage_metadata()` | idem | idem | `values_read=False`; chaves só com `include_keys=True` | OK (cobertura de somente-leitura ampliada) |
| G-0262 | `extension_manifest_divergence()` | idem | idem | XPI lido com `zipfile`, sem extrair para disco | **lacuna corrigida** abaixo |
| G-0263 | `enterprise_policies()` | idem | idem | valores sanitizados; só com `include_values=True` | OK |
| G-0264 | `origin_permissions()` | idem | idem | nenhuma permissão é exercida ou alterada | **lacuna corrigida** abaixo |
| G-0265 | `certificate_preferences()` | idem | idem | blob do certificado nunca emitido | OK |
| G-0266 | `secure_dns()` | idem | idem | `network_access=False`, nenhuma resolução | **lacuna corrigida** abaixo |
| G-0267 | `proxy_configuration()` | idem | idem | credenciais/query/fragmento removidos; nenhum proxy contactado | OK |

## Lacunas corrigidas

* **G-0264 — `origin_permissions()`**: `moz_perms.capability = 3` (PROMPT,
  Firefox) era devolvido como `unknown`, embora a doc e a ideia do ID exijam
  `allow`/`block`/`ask`. Mapeado para `ask`; valores realmente desconhecidos
  continuam `unknown`.
* **G-0262 — `extension_manifest_divergence()`**: com vários diretórios
  `Extensions/<id>/<versão>/`, era escolhido o primeiro manifesto para o ID,
  comparando a versão instalada com um manifesto alheio e gerando divergência
  falsa. Agora os manifestos são indexados por `(id, versão)`; usa-se o da
  versão instalada, com fallback apenas quando há um único manifesto. Sem
  correspondência entre vários, o status é `manifest_unavailable` com aviso —
  nunca um valor inventado.
* **G-0266 — `secure_dns()`**: o agrupamento usava `bootstrap` e
  `firefox_trr_mode`, mas `configurations` só emitia `mode`/`templates`.
  Perfis que diferiam apenas nesses campos eram marcados `divergent` com
  configurações aparentemente idênticas. Todos os campos da assinatura passam
  a ser emitidos.

## Cobertura de teste acrescentada

Em `tests/test_w3_06a.py` (5 testes novos):

1. `test_origin_permissions_firefox_prompt_capability_is_ask` (G-0264).
2. `test_manifest_divergence_uses_manifest_of_installed_version` (G-0262).
3. `test_manifest_divergence_without_matching_version_is_unavailable` (G-0262).
4. `test_secure_dns_configuration_exposes_every_divergence_dimension` (G-0266).
5. `test_all_sqlite_readers_leave_sources_unchanged` — estende a garantia de
   somente-leitura (hash idêntico e nenhum `-wal`/`-shm`/`-journal`) a
   `indexeddb_databases()`, `storage_metadata()`, `origin_permissions()` e
   `extension_manifest_divergence()` (G-0260..G-0264), antes restrita a
   histórico/downloads.

Os quatro testes de correção falham com o módulo original de
`orchestration/w3-06a`, confirmando as lacunas.

## Validação

```sh
python3 -m unittest tests.test_w3_06a tests.test_browser_artifacts
# Ran 43 tests — OK
```

Apenas os testes afetados pelo bloco foram executados; a suíte completa não
foi rodada.

## Preservação dos limites

As correções não introduzem rede, subprocesso, escrita em disco, leitura de
diretórios de usuário, resolução de pessoas, descriptografia nem leitura de
valores de Local/Session Storage, Cache Storage ou certificados. Nenhuma API
pública existente foi alterada e nenhum módulo novo foi criado.
