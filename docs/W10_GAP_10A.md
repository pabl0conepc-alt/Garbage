# W3-10A — fechamento de lacunas (G-0451..G-0475)

Verificação do bloco da área 10 do catálogo no estado atual de
`orchestration/wave-3`. Referência: `git show orchestration/w3-10a:...`.

## Resultado da comparação com a origem

Os três artefatos introduzidos por `w3-10a` — `garbage_intel/cloud_native_audit.py`,
`tests/test_w3_10a.py` e `docs/W3_10A.md` — estão **byte a byte idênticos** em
`orchestration/wave-3` e na ponta `orchestration/w10-w3-10a`. Não houve perda
de arquivo, modificação ou deleção durante os merges do wave 3
(`git diff --name-status orchestration/w3-10a HEAD` contém apenas inclusões de
outros blocos). Nenhum código de produção precisou ser reescrito e nenhum módulo
foi duplicado: G-0451..G-0453 continuam exclusivamente em
`garbage_intel/oci_inventory.py`; G-0454..G-0475, em
`garbage_intel/cloud_native_audit.py`.

## Lacunas encontradas e fechadas

1. **Cobertura offline por ID incompleta.** O teste original
   `tests/test_w3_10a.py::OfflineAndLimitsTests::test_no_socket_or_url_fetch_is_used`
   bloqueia apenas `socket.create_connection` e `urllib.request.urlopen`, e
   exercita 4 das 22 funções. Um acesso direto a `socket.socket` ou uma chamada
   de rede em outra função passaria despercebido. Fechado com
   `tests/test_w10_gap_10a.py`, que bloqueia `socket.socket`,
   `socket.create_connection` e `urllib.request.urlopen` e executa as 22 funções
   públicas do bloco (mais as 4 do inventário OCI), inclusive os carregadores
   por caminho local.
2. **Rastreabilidade dos testes de G-0451..G-0453.** Os testes desses IDs
   precedem a convenção `test_gNNNN_*` e não podiam ser localizados por ID.
   Fechado com um mapa explícito ID → método no teste de regressão.
3. **Ausência de guarda de deriva após merges.** Não havia verificação
   automática de que cada ID continua com implementação, linha de documentação
   e teste. Fechado com checagem estável por AST/texto: doc, símbolo chamável,
   `__all__` e método de teste para cada um dos 25 IDs, além da proibição de
   duplicar funções entre os dois módulos.
4. **Não-objetivos sem verificação consolidada.** Os limites (8 MiB, 10.000
   itens, 50.000 linhas YAML), a recusa de URLs/UNC, a redação de usuários/IPs,
   o caráter apenas consultivo de tags mutáveis e a rejeição de YAML ambíguo
   agora são verificados em um único lugar.

## Matriz por ID

Legenda: **I** = implementação chamável; **D** = documentação; **T** = teste;
**O** = offline (sem socket/urlopen, apenas exportações locais); **N** =
não-objetivos respeitados. Todas as células foram confirmadas; as colunas O/N
são agora reforçadas pelo teste de regressão.

| ID | Função / módulo | I | D | T | O | N |
| --- | --- | :-: | :-: | :-: | :-: | :-: |
| G-0451 | `validate_manifest` · `oci_inventory.py` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0452 | `compare_digests` · `oci_inventory.py` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0453 | `layer_report` · `oci_inventory.py` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0454 | `inspect_image_config` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0455 | `detect_root_user` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0456 | `label_inventory` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0457 | `image_inventory` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0458 | `mutable_tag_findings` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0459 | `analyze_compose` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0460 | `compare_compose` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0461 | `normalize_docker_inspect` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0462 | `group_docker_events` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0463 | `volume_usage` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0464 | `detect_host_mounts` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0465 | `capability_report` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0466 | `isolation_modes`, `compare_isolation` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0467 | `seccomp_report` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0468 | `validate_apparmor` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0469 | `load_kubernetes_audit`, `group_audit_events` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0470 | `rbac_changes` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0471 | `broad_cluster_bindings` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0472 | `compare_rbac` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0473 | `network_policy_map` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0474 | `namespaces_without_policy` | ✓ | ✓ | ✓ | ✓ | ✓ |
| G-0475 | `pod_security_admission` | ✓ | ✓ | ✓ | ✓ | ✓ |

G-0451..G-0453 são documentados em `docs/OCI_INVENTORY.md` e G-0454..G-0475
em `docs/W3_10A.md`; nenhuma linha da tabela de cobertura foi removida.

## Não-objetivos confirmados

- **Sem rede:** os dois módulos importam somente biblioteca padrão e
  `ValidationError`, não contêm chamadas de socket/HTTP/exec, recusam URLs e
  caminhos UNC e leem apenas arquivos locais exportados (≤ 8 MiB após
  descompressão, ≤ 10.000 itens/eventos, ≤ 50.000 linhas YAML).
- **Sem execução:** nenhuma imagem, contêiner, binário ou perfil é executado;
  metadados de seccomp/AppArmor são apenas interpretados como texto.
- **Sem perfilamento de pessoas:** `user.username` e `sourceIPs` não aparecem
  nos relatórios de auditoria/RBAC; sujeitos do tipo `User` são redacionados
  para `<redacted>`.
- **Sem adivinhação:** âncoras, aliases, tags, diretrizes, tabs na indentação e
  chaves duplicadas levantam `ValidationError`.
- **Aviso apenas:** tags mutáveis são sinalizadas; nada é bloqueado, reescrito
  ou implantado.
- **Sem duplicação:** as quatro funções de `oci_inventory.py` não existem em
  `cloud_native_audit.py`, e as 24 funções do bloco de auditoria não existem em
  `oci_inventory.py`.

## Testes executados

Somente os módulos afetados pelo bloco:

```sh
python3 -m unittest tests.test_w10_gap_10a tests.test_w3_10a tests.test_oci_inventory
```

Resultado: **61 testes, 0 falhas** (14 novos + 27 + 20). Nenhum outro módulo de
teste foi executado. Nenhum documento proibido foi alterado.

Nota de ambiente: o teste de limite existente escreve um arquivo de 8 MiB em
`tempfile.TemporaryDirectory()`. Nesta sessão o `/tmp` (tmpfs) estava sem
quota, então a verificação foi repetida com
`TMPDIR=/home/pablo/.cache/w10-gap-tmp`; o resultado é o mesmo.
