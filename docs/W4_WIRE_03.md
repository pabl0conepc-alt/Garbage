# W4-WIRE-03 — exposição HTML das funções da Onda 3, áreas 09–12

Data: 2026-11-29. Worktree: `.worktrees/w4-wire-03`, branch
`orchestration/w4-wire-03`. **Somente planejamento**: nenhum código foi escrito
em `garbage_intel/api.py`, `web/`, módulos ou testes. Nenhum documento protegido
foi alterado; este é o único arquivo desta tarefa.

## 1. Base de análise (git diff)

A base desta worktree é `0af25b5`. Durante a análise,
`orchestration/wave-3` avançou de `0af25b5` para `f03398a`; o diff
`git diff orchestration/wave-3 HEAD` passou a mostrar os artefatos da Onda 3
como **ausentes na base**, que é exatamente o material a ser exposto.

| Área | Tema | Documentos | Módulos (origem nas branches) | Funções públicas |
| --- | --- | --- | --- | --- |
| 09 | cloud | `W3_09A/B/C`, `CLOUD_AUDIT` | `cloud_posture.py` (17+19+19), `cloud_audit.py` (5) | 60 |
| 10 | contêineres | `W3_10A/B`, `OCI_INVENTORY` | `cloud_native_audit.py` (25), `k8s_audit.py` (26), `oci_inventory.py` (4) | 55 |
| 11 | redes | `W3_11A/B/C`, `PCAP_OFFLINE` | `network_packets.py` (15), `net_protocol_forensics.py` (15), `capture_review.py` (16), `pcap_offline.py` (4) | 50 |
| 12 | protocolos | `W3_12A/B`, `SMB_PARSER` | `corporate_protocols.py` (14), `industrial_protocols.py` (11), `industrial_net.py` (59), `smb_parser.py` (3) | 87 |

**Total: 252 funções públicas, 10 módulos.** Contagem por `grep '^def '`
excluindo auxiliares privados (`_`/`__`). `cloud_posture.py` é o caso de
atenção: as branches `w3-09a`, `w3-09b` e `w3-09c` adicionam conjuntos
**distintos** de funções ao mesmo arquivo; a versão mesclada em `wave-3`
contém apenas o conjunto A. O registro (§2) deve ser reconciliado após a
mesclagem final das branches B/C, sem duplicar IDs.

Todos os módulos são offline por construção: stdlib, sem socket, SDK,
subprocess, leitura de segredos ou escrita em banco. A exposição deve
preservar essa propriedade — a interface é apenas um frontend para funções
já puras.

## 2. Formato da exposição

Não haverá uma rota por função (252 rotas) nem um RPC genérico por nome.
A proposta é um **registro fixo de checagens allowlistadas** e quatro rotas de
área que executam somente IDs desse registro:

- `id = "<area>:<modulo>:<funcao>"`, por exemplo `09:cloud_posture:detect_broad_wildcards`.
- O registro é um módulo stdlib novo (`garbage_intel/local_checks.py`, fora
  desta tarefa) com `{id: {area, modulo, funcao, input_kind, params, limites}}`.
- Os módulos são importados de uma tupla fixa de nomes; **nenhum nome de
  módulo/função vem do cliente**. Sem `eval`, `getattr` sobre nomes livres ou
  `importlib` com entrada do usuário.
- Cada checagem declara o formato de entrada (`export`, `policy`, `manifest`,
  `capture`, `logs`, `messages`, `metrics`) e os parâmetros extras aceitos
  (`expected_*`, `before`/`after`, `interval`, `top_n`, `criteria`, …), todos
  validados antes da chamada.

### 2.1 Rotas propostas (5)

| Método | Rota | Handler | Limite de corpo |
| --- | --- | --- | --- |
| GET | `/api/local/checks?area=09\|10\|11\|12` | `api_local_checks` | — |
| POST | `/api/local/cloud/analyze` | `api_local_cloud_analyze` | 8 MiB |
| POST | `/api/local/containers/analyze` | `api_local_containers_analyze` | 8 MiB |
| POST | `/api/local/network/analyze` | `api_local_network_analyze` | 8 MiB |
| POST | `/api/local/protocols/analyze` | `api_local_protocols_analyze` | 8 MiB |

Envelope comum de entrada das quatro rotas de área:

```json
{
  "checks": ["09:cloud_posture:detect_broad_wildcards", "..."],
  "source": { ... },
  "options": { "max_results": 200, "expected_min_days": 30 }
}
```

`source` pode ser objeto/lista JSON, texto JSON, ou `{files: [{name, content_base64}]}`.
A resposta é sempre
`{"area": "09", "results": [{"id": ..., "ok": true, "value": ...} | {"id": ..., "ok": false, "error": {...}}], "truncated": false}`.
Uma checagem inválida não aborta as demais; o erro é o mesmo envelope da API
(`error` mascarado + `code`). As rotas são somente leitura, protegidas pela
mesma checagem de origem loopback de `_dispatch` e pelo módulo `settings`
(convênio das rotas `/api/utilities/*`).

### 2.2 Views propostas (4)

| View | Área | Arquivo | Conteúdo |
| --- | --- | --- | --- |
| `cloudAudit` | 09 | `web/views-local-analysis.js` | achados AWS/Azure/GCP/OCI, delta IAM, cobertura de logs |
| `containerAudit` | 10 | `web/views-local-analysis.js` | imagem/config, RBAC, securityContext, manifests, camadas OCI |
| `networkReview` | 11 | `web/views-local-analysis.js` | captura, TLS/DNS/HTTP, Zeek/EVE, lacunas e proveniência |
| `protocolReview` | 12 | `web/views-local-analysis.js` | SMB2, NFS/Kerberos/LDAP, Modbus/DNP3/OPC UA, inventário industrial |

Registro: `G.views.<nome>` no arquivo único; entradas em `G.EXTRA_VIEWS` com
`group: "Configurações"`, `home: "ops"`, `module: "settings"` — mesmo padrão de
`schemaAudit`, `deletionAudit` e `parserCache`. `G.ALL_VIEWS` e o roteador já
herdam as quatro entradas. Nenhum módulo ES, CDN, `innerHTML` ou dependência
nova: os dados são desenhados com `el()` e `textContent`, como em
`views-utilities.js`. O único ativo novo é `views-local-analysis.js`
(`text/javascript; charset=utf-8` em `_STATIC_FILES`); nenhum CSS novo.

Cada view usa um renderizador genérico de **tabela de achados**
(`code`, `severity`, `resource`, `detail`), contadores e painel de erros, com
formulário montado a partir dos metadados de `/api/local/checks`. Nenhuma view
recebe payload bruto, bytes de captura ou corpo de mensagem.

## 3. Validação e limites

**Regras comuns a todas as rotas**

1. `_reject_unknown_fields` no corpo; `checks` é lista não vazia de 1–20 IDs,
   sem duplicatas, todos presentes no registro e da área da rota; ID desconhecido
   → 400 `INVALID_CHECK`. Nunca aceitar `module`/`function` soltos.
2. Nenhum caminho de sistema de arquivos fornecido pelo cliente chega às
   funções. `source` é sempre inline. Para exportações com vários arquivos,
   aceitar `files: [{name, content_base64}]` com no máximo 8 itens, 4 MiB
   decodificados por item e 8 MiB no total; `name` é reduzido ao componente
   final, com `..`, absoluto, `\\`, NUL e caracteres de controle recusados,
   extensões limitadas a `.json/.json.gz/.ndjson/.csv/.csv.gz/.log/.txt`.
   Se alguma checagem exigir `str`/`Path`, materializar em
   `tempfile.TemporaryDirectory` com modo `0o700` por requisição e remover em
   `finally`. `safe_path`/`existing_file` de `validation.py` continuam sendo
   apenas para caminhos **do servidor**, nunca do cliente.
3. Corpo JSON: `8 MiB` nas quatro rotas (`MAX_LOCAL_ANALYSIS_BODY`); base64 é
   validado com `b64decode(..., validate=True)` antes de qualquer uso. Limites
   dos módulos (64 MiB por arquivo, 10 000 arquivos, 20 000–200 000 registros)
   permanecem como teto interno; o limite da API é deliberadamente menor e
   isso é documentado na interface ("exportações grandes: use o módulo local").
   O teto de descompressão é imposto pelo próprio módulo — não descomprimir
   fora dele.
4. Parâmetros tipados com `parse_integer`, `bounded_int`, `bounded_list`,
   `require_string`, `boolean_value`, `safe_reference` (`validation.py`) e
   `_query_int`/`_query_text`. `max_results` padrão 200, teto 1000; `limit` e
   `offset` seguem `MAX_LIST_LIMIT`/`MAX_LIST_OFFSET`. Resultados com mais itens
   são cortados e sinalizam `truncated: true`.
5. Texto de saída limitado a 4096 caracteres por campo; `bytes` são
   convertidos a hash/hex curto ou omitidos — nunca devolvidos em bruto.
   Resultados não serializáveis (`dataclass`, `Path`, `set`) são normalizados
   antes de `json.dumps`. Nenhuma função da área 09–12 recebe parâmetro que
   dispare rede, subprocess ou escrita.
6. Erros: `ValidationError` (inclui `ManifestParseError`, `InvalidPathError`,
   `PayloadTooLargeError`) → 400/413 com `code`; `NetworkPolicyError` e
   `NetworkError` de `net.py` são `ValueError` simples → 400 via
   `_handle_value_error` (a rota nunca chama `fetch`, então 502 não ocorre);
   exceção inesperada → 500 genérico, sem texto bruto.

**Limites por área**

| Área | Limite adicional |
| --- | --- |
| 09 | ≤ 1000 statements/política, ≤ 20 000 registros/export, ≤ 5000 findings retornados; `known_actions`/`known_resources` ≤ 5000 entradas cada |
| 10 | ≤ 50 000 linhas YAML, ≤ 10 000 objetos/manifests, 8 MiB por arquivo descomprimido; blobs base64 por manifesto ≤ 8 |
| 11 | ≤ 20 000 pacotes/tuplas por requisição, captura ≤ 8 MiB, ≤ 10 000 resultados por consulta; `criteria` validado antes da leitura |
| 12 | ≤ 5000 mensagens/registros por requisição, ≤ 4096 caracteres por campo de texto; nenhum corpo de protocolo é lido |

## 4. Mascaramento de credenciais

- **Limite de erro**: `_error()` já aplica `mask_secrets(message)` e
  `_handle_value_error` também. Manter e, quando a mensagem ecoar valores
  fornecidos pelo operador (URL com `?token=…`, ARN com segredo, cabeçalho),
  passá-los explicitamente como `secrets` extras. Nenhuma mensagem de erro
  trazendo `authorization`, `cookie`, `api_key` ou bearer token volta sem
  `***`.
- **Limite de resultado**: aplicar um redutor recursivo a todas as strings do
  resultado antes do JSON: `mask_secrets(s)` + truncamento a 4096 caracteres.
  Chaves sensíveis são removidas ou substituídas por `<redacted>`:
  `authorization`, `cookie`, `set-cookie`, `proxy-authorization`, `x-api-key`,
  `api_key`, `token`, `secret`, `password`, `passwd`, `pwd`, `private_key`,
  `credential`, `stringData`, `Secret.data`, `raw`, `body`, `payload` quando
  carregam conteúdo, e assinaturas/corpos binários.
- **Não desfazer** as proteções já implementadas: `net_protocol_forensics`
  troca cabeçalhos credenciais por `<redacted>`; `k8s_audit` substitui nomes
  `User` em `subjects` e nunca devolve `data`/`stringData`;
  `corporate_protocols` não copia valores, DNs, filtros ou certificados;
  `industrial_net.mask_identifiers` e `capture_review.mask_private_addresses`
  produzem identificadores estáveis. As views renderizam esses marcadores
  como texto, sem tentar reconstruir o valor original.
- IPs privados e hostnames internos são exibidos por padrão como pseudônimos
  (`mask_private_addresses`) nas telas de rede/protocolos; ARNs, IDs de conta e
  digests são mantidos quando necessários à revisão, mas campos com formato de
  credencial são sempre mascarados.
- Não registrar corpo de requisição nem payload em log; `sanitize_log` para
  qualquer diagnóstico local (uma linha, no máximo 600 caracteres).

## 5. O que NÃO expor (v1)

| Item | Motivo |
| --- | --- |
| `net.fetch`, `tls_peer_certificate`, `tls_context`, `_resolve_public`, `_PinnedHTTPConnection` | Saída de rede/SSRF; a regra desta tarefa é sem rede. Apenas `validate_url` e `is_public_address` (puros) poderiam entrar depois, com allowlist. |
| Conectores de intel, `taxii`, `live_check`, `ai_agent`, `llm`, `assistant` | Fora das áreas 09–12 e com efeitos externos/de gravação. |
| `cloud_posture.build_evidence_package`, `run_demo`/`demo_exports` | `build_evidence_package` copia arquivos para disco; `demo` só tem valor de exemplo. |
| `capture_review.export_flow_metadata(..., destination=...)`, `build_sanitized_capture` | Escrita em disco e saída binária sintética; apenas a variante em memória é elegível, e ainda assim sem download pela API nesta versão. |
| Construtores de PDU/comando (S7comm, CIP, DCP, NTP etc.) | Os módulos só decodificam; gerar comando de controle seria uma capacidade nova e perigosa. |
| Corpos de SMB/HTTP/NFS/LDAP, valores de Kerberos, conteúdo de Secret, certificados completos | Nunca lidos/decodificados pelos módulos; não podem aparecer na view. |
| Atribuição de pessoas, autoria ou intenção | Fora do escopo técnico dos módulos; apenas metadados observáveis. |
| Caminhos absolutos/relativos do cliente, `file://`, UNC, `s3://`, `https://` como `source` | Leitura local arbitrária e SSRF. |
| Persistência de exports, novas tabelas/migrações, download do export original | Nenhum dado do operador deve ser armazenado pelo servidor nesta versão. |
| RPC por nome de função, `eval`, import dinâmico de entrada do usuário | Quebra o allowlist e permite chamar funções de efeito colateral. |

## 6. Riscos e mitigações

| Risco | Mitigação |
| --- | --- |
| `wave-3` é alvo móvel; branches 09B/09C e 12A/12B ainda não mescladas | Gerar o registro a partir da árvore mesclada final; testar que cada ID existe; falhar fechado se um módulo não importar. |
| Colisão de nomes entre módulos (`parse_s7comm` em dois módulos; `cloud_posture` com três autores) | ID sempre namespaced por área+módulo+função; reconciliação pós-merge. |
| Bomba de base64/gzip: 8 MiB comprimidos expandindo para 64 MiB | Decompressão apenas dentro do módulo, com o teto dele; limite de corpo antes do decode. |
| TOCTOU em arquivos temporários | Diretório `0o700` por requisição, nomes de arquivo saneados, remoção em `finally`, sem symlinks. |
| Eco de segredo em erro/resultado | `mask_secrets` na fronteira de erro e redutor recursivo no resultado; testes com valores canário. |
| XSS/DOM massivo a partir de achados | `el()`/`textContent`, nunca `innerHTML`; contadores limitados; nenhum HTML vindo do dado. |
| Divergência de limites UI × módulo | Interface mostra os limites reais e o sinalizador `truncated`. |

**Não-objetivos**: chamadas de rede, novas dependências, execução de imagens ou
capturas ao vivo, escrita em banco/disco pelo servidor, persistência de
exports, alteração de `api.py`/`web/` nesta tarefa, edição de docs protegidos.

## 7. Verificação sugerida (para a implementação posterior)

`tests/test_w4_wire_03.py` (não escrito aqui) deve cobrir: registro completo
contra os módulos mesclados; rejeição de ID desconhecido, de `checks` vazio e
de campo extra; rejeição de caminho cliente (`/etc/passwd`, `..`, UNC, `s3://`);
limites de corpo e de `max_results`; `truncated: true`; masking com valor
canário em erro e em resultado; presença dos 4 renderizadores em `G.views` e
dos 5 padrões de rota em `ROUTES`. A suíte existente
(`python -m unittest discover -s tests`) continua como gate.

---

Resumo para o orquestrador: **5 rotas**, **4 views**, **1 ativo JS**, **252
funções elegíveis** em 10 módulos; riscos altos concentrados em limite de
corpo/descompressão, masking de erro e estabilidade do registro pós-merge.
