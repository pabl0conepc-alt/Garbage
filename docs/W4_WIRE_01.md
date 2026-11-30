# W4-WIRE-01 — Exposição HTML das funções da Onda 3 (áreas 01–04)

**Status:** plano apenas. Nenhuma linha de `garbage_intel/api.py` ou `web/` foi alterada neste documento.
**Branch:** `orchestration/w4-wire-01` (worktree `.worktrees/w4-wire-01`).
**Origem:** requisito do usuário — "sempre atualize as novas funções no HTML".

## 1. Escopo e não-objetivos

Expor, na interface local, as funções públicas introduzidas pela Onda 3 nas quatro áreas:

| Área | Prefixo | Branches inspecionadas | Módulos |
| --- | --- | --- | --- |
| 01 — aquisição | `01` | `w3-01a`, `w3-01b`, `w3-01c` | `forensic_acquisition.py`, `acquisition_workflow.py`, `acquisition_ops.py` |
| 02 — partições | `02` | `w3-02a`, `w3-02b` (diff vazio vs. `wave-3`) | `partition_tables.py` (já presente na baseline; é o módulo da área) |
| 03 — Windows | `03` | `w3-03a`, `w3-03b`, `w3-03c` | `windows_forensics.py`, `windows_artifacts_ext.py`, `windows_artifacts_advanced.py` |
| 04 — Unix | `04` | `w3-04a`, `w3-04b` | `unix_artifacts.py`, `unix_artifacts_ext.py` |

Comando de inventário usado (uma chamada por sub-branch):

```sh
git -C "…/Garbage" diff orchestration/wave-3..orchestration/w3-01a --name-only
# …repete para 01b, 01c, 02a, 02b, 03a, 03b, 03c, 04a, 04b
```

**Não-objetivos:** rede, dependências externas, subprocess, montagem, leitura/escrita de arquivos por caminho, persistência em banco, migração de schema, novos `module_id`, alteração em `README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS`, e implementação de código em `api.py`/`web/` nesta tarefa.

## 2. Arquitetura proposta

### 2.1 Contrato HTTP único

Todas as rotas seguem o envelope já usado pelo `RequestHandler`:

- Sucesso: `{"area": "01", "op": "...", "result": <projeção JSON>, "notes": [...], "truncated": false, "limits": {...}}`, HTTP 200.
- Erro: `{"error": "***", "code": "VALIDATION_ERROR|FORBIDDEN|404|413|500"}`, via `_error()` → `mask_secrets()`.
- Somente loopback (`_allowed_local_request`), sem `Cache-Control`, com `nosniff`/CSP atuais.
- Nenhuma rota grava no banco nem chama `record_activity`.

Envelope de chamada (sempre `POST` para execução):

```json
{
  "op": "<nome estável do catálogo>",
  "args": { "text": "<conteúdo fornecido pelo operador>", "max_events": 5000 }
}
```

Regra de ouro: `op` é uma **chave de tabela whitelist**, nunca um nome de função importado dinamicamente. Um despachante comum:

```
dispatch_w3(area, family, op, args) -> projection
  1. choice(op, OPS[area][family])            # 400 se desconhecido
  2. _reject_unknown_fields(args, ARGS[area][op])
  3. valida/normaliza args (texto, b64, ints, bools, rótulos)
  4. chama a função pura do módulo W3 com os args nomeados
  5. project(result, PROJECTION[op])          # allowlist + deny-list
  6. devolve {result, notes, truncated}
```

Assinatura dos handlers (a adicionar depois, pelo implementador):

```
api_w3_01_catalog(self, match, query, payload)   # GET
api_w3_01_preflight(self, match, query, payload) # POST
... um handler por linha da tabela de rotas
```

### 2.2 Arquivos a tocar na implementação (fora deste plano)

| Arquivo | Mudança |
| --- | --- |
| `garbage_intel/api.py` | imports dos módulos W3, 4 entradas em `_STATIC_FILES`, handlers, 20 entradas em `ROUTES`, tabelas `OPS/ARGS/PROJECTION`. |
| `web/index.html` | 4 tags `<script … defer>` para os view files. |
| `web/app.js` | 1 grupo em `G.NAV` com 4 itens; nenhum css novo. |
| `web/views-w3-{acq,part,win,unix}.js` | novos, um por área, registrando `G.views.*`. |
| `tests/test_w4_wire_01.py` | novo: cobertura de rotas, whitelist, limites, projeção. |

### 2.3 Navegação

Um único grupo, posicionado entre `records` e `analysis` em `G.NAV`:

```js
{
  key: "forensics-w3", label: "Forense W3", icon: "evidence",
  items: [
    { view: "w3Acq",   label: "Aquisição",  tab: "Aquisição",  icon: "evidence" },
    { view: "w3Part",  label: "Partições",  tab: "Partições",  icon: "list" },
    { view: "w3Win",   label: "Windows",    tab: "Windows",    icon: "files" },
    { view: "w3Unix",  label: "Unix",       tab: "Unix",       icon: "files" },
  ],
}
```

Sem campo `module`: as funções são puras e offline, não dependem do gerenciador de módulos. Cada view registra `G.views.w3Acq`, `G.views.w3Part`, `G.views.w3Win`, `G.views.w3Unix`.

### 2.4 Views (4 arquivos, 4 funções)

Cada view segue exatamente o padrão de `web/views-ops.js`: `pageHeader` + `panel`/`table` + `inlineError`/`toast`, usando `el()` com nós de texto (nunca HTML cru). Estrutura comum das quatro views:

1. **Painel "Funções expostas"** — carrega `GET /api/w3/<area>/catalog` e renderiza a lista `ops` com `route`, `summary` e `limits`. É este painel que garante o requisito "atualize as novas funções no HTML": nova função ⇒ nova entrada no catálogo ⇒ aparece na tela sem mudança de layout.
2. **Formulário único** — `<select>` do `op`, campos dinâmicos derivados de `args` do catálogo (texto, `b64`, inteiros, booleanos), botão "Executar".
3. **Painel de resultado** — tabela/colunas permitidas pela projeção; contadores e `notes`; badge de `truncated`. Nunca renderiza o conteúdo de entrada.
4. **Aviso fixo** no topo: "Somente dados fornecidos nesta sessão; nada é lido do disco nem enviado à rede."

Responsabilidade por área:

| View file | `G.views.*` | Famílias renderizadas |
| --- | --- | --- |
| `web/views-w3-acq.js` | `w3Acq` | catalog, preflight, inspect, plan, verify, custody |
| `web/views-w3-part.js` | `w3Part` | catalog, inspect |
| `web/views-w3-win.js` | `w3Win` | catalog, events, artifacts, registry, system, coverage |
| `web/views-w3-unix.js` | `w3Unix` | catalog, auth, packages, services, network, kernel |

## 3. Validação, limites e mascaramento

### 3.1 Validação de entrada

- `op`: `choice(op, OPS[area][family])`. Qualquer outro valor → 400 `VALIDATION_ERROR`, sem `importlib`, sem `getattr` dinâmico.
- `args`: obrigatoriamente objeto; `_reject_unknown_fields(args, ARGS[area][op])`.
- Texto: `require_string`/`clean_text` com `max_length` por campo; caracteres de controle rejeitados; rótulos (`source`, `name`, `label`, `stream_name`, `hive_name`, `photo_id`) opacos, sem resolução de caminho (`/`, `..`, `~`, letra de unidade e `file://` rejeitados em rótulos).
- Binários: apenas chaves terminadas em `_b64`; decodificação estrita (`base64.b64decode(..., validate=True)`), tamanho **decodificado** limitado; entrada inválida → 400.
- Inteiros: `parse_integer` com limites por op, nunca confiando no valor enviado para aumentar o limite do módulo (`min(valor, limite_do_módulo)`).
- Booleanos: `isinstance(bool)` obrigatório. `include_script_text`, `include_command_text`, `include_raw` e `include_empty` (quando aplicável a conteúdo) são **forçados a `false`**; `true` → 400.
- Chaves proibidas em `args` (mesmo que a função aceite): `path`, `directory`, `file`, `stream`, `reader`, `sink`, `key`, `private_key`, `authorization_key`.
- `limit`/`offset` de listagens: `_query_int` com `MAX_LIST_LIMIT=1000`, `MAX_LIST_OFFSET=1_000_000`, `_page_items` — mantendo o mesmo envelope.

### 3.2 Limites efetivos

| Origem | Constante do módulo/API | Limite efetivo na rota |
| --- | --- | --- |
| API | `MAX_BODY_BYTES` = 1 MiB | text ops |
| API | `MAX_FILE_BODY_BYTES` = 6 MiB | ops com `_b64` (≈4,5 MiB decodificados) |
| 01 | 128 MiB inspecionados, 64 MiB/segmento, 4096 segmentos, 2048 componentes AFF4 | limitado pelo body (6 MiB); segmentos ≤ 512 por chamada |
| 02 | sem constante própria | 16 MiB decodificados por chamada (MBR/GPT só precisam do cabeçalho) |
| 03 | `MAX_TEXT_CHARS` 8 M, `MAX_LINES` 50 k, `MAX_ITEMS` 20 k (ext); `MAX_ITEMS` 20 k, `MAX_NOTES` 40 (forensics) | `min(body, módulo)`; truncamento com `notes` |
| 04 | 100 k linhas, 100 k eventos, 500 fontes, 50 notas, 20 k chars/campo (base); 20 k itens (ext); 1000 chaves | `min(body, módulo)`; truncamento com `notes` |

Truncamento nunca é silencioso: a resposta traz `truncated: true` e as `notes` do próprio módulo. Paginação de coleções grandes usa `?limit=&offset=` com `_page_items`.

### 3.3 Mascaramento e projeção de saída

- Erros: caminho existente `_handle_app_error()` / `_handle_value_error()` já chama `mask_secrets`; logs passam por `sanitize_log` em `log_message`. Nenhuma exceção de parser é devolvida sem esse filtro.
- Projeção obrigatória por op (`PROJECTION[op]`): allowlist de campos analíticos; o resto é descartado. Deny-list adicional, case-insensitive, aplicada a qualquer profundidade:
  `(^raw$|_raw$|content|payload|line|secret|token|password|passwd|pwd|cookie|api[_-]?key|authorization|private[_-]?key|recovery[_-]?key|credential|cpf|rg|email|person|operator|account|username|user|full[_-]?name|address|phone|birth|geoloc)`.
- Exceções explícitas da allowlist (identificadores técnicos, não pessoais): `source`, `package`, `name` (de pacote/unidade/serviço), `version`, `unit`, `service`, `host` (máquina técnica), `channel`, `provider`, `event_id`, `serial`, `sha256`, `sha512`, `md5`, `digest`, `status`, `counts`.
- Dados de pessoas são substituídos por **contadores**, nunca por pseudônimo reversível: `accounts_count`, `distinct_accounts`, `users_seen`. `operator_id`, mesmo sendo token opaco no módulo, sai da resposta (mantém-se só `has_operator: bool`).
- Chaves privadas, chaves de recuperação BitLocker, senhas e tokens são descartados pelos parsers; a resposta expõe apenas `present`/`ignored`/`weak` e contagens.
- Nenhuma resposta devolve o `text`, `data` ou `*_b64` recebido, nem campos `raw`/`line` dos parsers. Nenhuma view usa `innerHTML` com conteúdo de resultado.

## 4. Rotas planejadas

Legenda: `→` indica a função pública chamada. `ARGS` é a whitelist de `args`; todos os exemplos usam `Content-Type: application/json`.

### 4.1 Área 01 — aquisição (`web/views-w3-acq.js`, `G.views.w3Acq`)

| # | Rota | Assinatura do handler | Ops (whitelist) → funções |
| --- | --- | --- | --- |
| 1 | `GET /api/w3/01/catalog` | `api_w3_01_catalog` | — (metadados estáticos: ops, args, limites, excluídos) |
| 2 | `POST /api/w3/01/preflight` | `api_w3_01_preflight` | `preflight_source`→`preflight_source`; `validate_image_size`→`validate_image_size`; `preflight_image`→`preflight_image`; `preflight_bytes`→`preflight_bytes`; `assert_parseable`→`assert_parseable`; `check_destination`→`check_destination`; `assert_separate_destination`→`assert_separate_destination`; `check_destination_capacity`→`check_destination_capacity`; `review_retention`→`review_retention`; `check_destruction`→`check_destruction` |
| 3 | `POST /api/w3/01/inspect` | `api_w3_01_inspect` | `describe_segment`→`describe_segment`; `inspect_raw_segments`→`inspect_raw_segments`; `inspect_e01`→`inspect_e01`; `inspect_aff4`→`inspect_aff4`; `rebuild_from_manifest`→`rebuild_from_manifest`; `hash_segments`→`hash_segments`; `hash_stream`→`hash_stream` (bytes em memória); `digest_set_from_segments`→`digest_set_from_segments`; `build_unreadable_report`→`build_unreadable_report`; `parse_timestamp_token`→`parse_timestamp_token`; `human_bytes`→`human_bytes` |
| 4 | `POST /api/w3/01/plan` | `api_w3_01_plan` | `measured_rate`→`measured_rate`; `estimate_duration`→`estimate_duration`; `plan_storage`→`plan_storage`; `render_storage_plan`→`render_storage_plan`; `build_block_map`→`build_block_map`; `resume_plan`→`resume_plan`; `config_snapshot`→`config_snapshot`; `diff_config_snapshots`→`diff_config_snapshots`; `compare_image_blocks`→`compare_image_blocks`; `authorize_destruction`→`authorize_destruction`; `authorize_mount`→`authorize_mount`; `render_mount_command`→`render_mount_command`; `build_mount_record`→`build_mount_record`; `timestamp_request_record`→`timestamp_request_record`; `time_provenance`→`time_provenance`; `record_validation_copy`→`record_validation_copy`; `build_media_checklist`/`update_media_checklist`/`checklist_status`→ homônimas; `adapter_inventory`→`adapter_inventory`; `seal_inventory`→`seal_inventory`; `compare_inspections`→`compare_inspections` |
| 5 | `POST /api/w3/01/verify` | `api_w3_01_verify` | `verify_block_hashes`→`verify_block_hashes` (reader substituído por bytes); `verify_export_receipt`→`verify_export_receipt`; `verify_receipt`→`verify_receipt`; `verify_timestamp_token`→`verify_timestamp_token`; `verify_detached_signature`→`verify_detached_signature` (**somente** `key` ausente) |
| 6 | `POST /api/w3/01/custody` | `api_w3_01_custody` | `build_export_receipt`→`build_export_receipt`; `render_export_receipt`→`render_export_receipt`; `hash_photo`→`hash_photo`; `photo_inventory`→`photo_inventory`; `manifest_from_json`→`from_json`; `manifest_to_json`→`to_json`; `verifier_script`→`verifier_script`; `render_package_verification`→`render_package_verification` |

Exemplo — `POST /api/w3/01/preflight`:

```json
{"op":"preflight_image","args":{"actual_bytes":1048576,"declared_bytes":1048576,"internal_bytes":0}}
```

Resposta: `{"area":"01","op":"preflight_image","result":{"ok":true,"difference_bytes":0},"notes":[],"truncated":false,"limits":{"max_body_bytes":6291456}}`.

Exemplo — `POST /api/w3/01/inspect` (binário):

```json
{"op":"describe_segment","args":{"name_b64":"TVVJRC0wMS4wMDE=","data_b64":"AAECAwQFBgc=","index":1}}
```

View: `w3Acq` desenha os seis painéis, com o formulário de `op` e a tabela de `result`.

### 4.2 Área 02 — partições (`web/views-w3-part.js`, `G.views.w3Part`)

| # | Rota | Assinatura do handler | Ops (whitelist) → funções |
| --- | --- | --- | --- |
| 7 | `GET /api/w3/02/catalog` | `api_w3_02_catalog` | — (metadados) |
| 8 | `POST /api/w3/02/inspect` | `api_w3_02_inspect` | `parse_mbr`→`parse_mbr`; `parse_gpt`→`parse_gpt`; `partition_report`→`partition_report` |

Exemplo — `POST /api/w3/02/inspect`:

```json
{"op":"partition_report","args":{"data_b64":"<até 16 MiB decodificados>","image_size":104857600,"block_size":512}}
```

`block_size` aceito apenas em `{512,1024,2048,4096}`; `image_size` ∈ [0, 2^63). Resposta contém tabelas/somas e `overlaps`, sem bytes do setor. View: `w3Part` com seletor MBR/GPT/relatório e tabela de partições.

### 4.3 Área 03 — Windows (`web/views-w3-win.js`, `G.views.w3Win`)

| # | Rota | Assinatura do handler | Ops (whitelist) → funções |
| --- | --- | --- | --- |
| 9 | `GET /api/w3/03/catalog` | `api_w3_03_catalog` | — (metadados) |
| 10 | `POST /api/w3/03/events` | `api_w3_03_events` | `detect_record_gaps`; `analyse_log_clearing`; `categorise_defender_events`; `parse_firewall_w3c`; `summarize_firewall`; `parse_srum_export`; `summarize_srum`; `parse_powershell_operational` (texto desligado); `parse_psreadline_history` (texto desligado); `parse_rdp_sessions`; `group_process_events`; `parse_wef_subscriptions`; `analyse_forwarded_events`; `parse_service_logs` (via ext, sem conteúdo de comando) |
| 11 | `POST /api/w3/03/artifacts` | `api_w3_03_artifacts` | `parse_prefetch`; `compare_prefetch_inventory`; `parse_amcache`; `parse_appcompat_cache`; `parse_destlist`; `parse_custom_destinations`; `parse_jump_list`; `parse_lnk`; `parse_shell_item_list`; `reconstruct_shellbags`; `parse_shellbags_from_hive`; `inspect_usb_devices`; `correlate_usb_drive_letters`; `parse_userassist`; `parse_bam_dam` |
| 12 | `POST /api/w3/03/registry` | `api_w3_03_registry` | `read_hive`; `list_run_keys`; `compare_hive_snapshots`; `parse_reg_export`; `parse_audit_policy_snapshot`; `diff_audit_policy`; `compare_execution_policies`; `inspect_wmi_repository` |
| 13 | `POST /api/w3/03/system` | `api_w3_03_system` | `analyse_service_changes`; `compare_service_image_paths`; `parse_task_definition`; `compare_task_definitions`; `parse_msi_install_log`; `parse_converted_etl`; `parse_cbs_log`; `parse_setupapi_log`; `import_bitlocker_inventory` (só presença/força); `inspect_paging_files`; `parse_wer_reports`; `group_wer_failures`; `parse_reliability_report`; `analyse_secure_boot`; `parse_appx_inventory`; `diff_appx_inventories`; `analyse_notification_metadata`; `load_export`; `normalise_secure_boot_state` |
| 14 | `POST /api/w3/03/coverage` | `api_w3_03_coverage` | `parser_versions`; `stamp_parser_version`; `build_completeness_profile`; `list_uncollected_sources`; `render_xpath_query`; `build_evtx_triage_queries`; `import_evtx_bookmarks`; `export_evtx_bookmarks`; `build_synthetic_evtx`; `synthetic_evtx_corpus` |

Exemplo — `POST /api/w3/03/events`:

```json
{"op":"detect_record_gaps","args":{"records":[{"event_id":10},{"event_id":13}],"channel":"Security","max_ids":10}}
```

Exemplo — `POST /api/w3/03/artifacts` (binário):

```json
{"op":"parse_prefetch","args":{"data_b64":"<≤4,5 MiB>","name":"APP.EXE-1234.pf"}}
```

View: `w3Win` com abas internas por família (events/artifacts/registry/system/coverage), cada uma com o seletor de `op` alimentado pelo catálogo.

### 4.4 Área 04 — Unix (`web/views-w3-unix.js`, `G.views.w3Unix`)

| # | Rota | Assinatura do handler | Ops (whitelist) → funções |
| --- | --- | --- | --- |
| 15 | `GET /api/w3/04/catalog` | `api_w3_04_catalog` | — (metadados) |
| 16 | `POST /api/w3/04/auth` | `api_w3_04_auth` | `parse_auth_log`; `parse_audit_log`; `group_audit_by_serial`; `parse_sudo_log`; `parse_ssh_auth_log`; `group_ssh_by_method`; `analyze_sshd_config`; `parse_authorized_keys`; `summarize_authorized_keys`; `parse_known_hosts`; `compare_known_hosts`; `parse_pam_config`; `check_pam_baseline`; `parse_sudoers_text`; `map_sudoers`; `find_setid_files`; `parse_selinux_avc`; `group_avc_denials`; `parse_apparmor_logs`; `parse_extended_attributes`; `parse_posix_acl`; `compare_directory_snapshots` |
| 17 | `POST /api/w3/04/packages` | `api_w3_04_packages` | `parse_dpkg_log`; `parse_apt_history`; `parse_unattended_upgrades`; `parse_apt_log`; `parse_rpm_log`; `parse_dnf_log`; `parse_pacman_log`; `parse_pacman_desc`; `parse_zypper_log`; `parse_apk_history`; `parse_pkg_add_log`; `parse_openbsd_pkg_meta`; `parse_freebsd_pkg_log`; `parse_pkg_info` |
| 18 | `POST /api/w3/04/services` | `api_w3_04_services` | `inventory_openrc`; `inventory_systemd_units`; `systemd_dependency_graph`; `describe_calendar`; `parse_systemd_timers`; `parse_crontab`; `parse_anacron`; `inventory_cron_sources`; `parse_at_queue`; `parse_at_log`; `parse_logrotate_config`; `associate_logrotate_rules`; `parse_log_rotations`; `parse_service_logs` |
| 19 | `POST /api/w3/04/network` | `api_w3_04_network` | `parse_udev_inventory`; `parse_network_declarations`; `compare_network_configs`; `parse_ip_routes`; `parse_ip_rules`; `compare_ip_snapshots`; `parse_ip_interfaces`; `compare_interface_snapshots`; `parse_nftables_ruleset`; `parse_iptables_save`; `parse_pf_config`; `parse_dns_resolver_config`; `compare_resolver_snapshots`; `compare_snapshot_items` |
| 20 | `POST /api/w3/04/kernel` | `api_w3_04_kernel` | `parse_kernel_modules`; `parse_kernel_cmdline`; `compare_kernel_cmdlines`; `parse_sysctl_config`; `check_sysctl_baseline`; `parse_dmesg`; `build_crash_debug_plan`; `classify_core_dump`; `inspect_core_dumps`; `parse_coredumpctl_info`; `checklist_for_family`; `build_artifact_checklist` |

Exemplo — `POST /api/w3/04/auth`:

```json
{"op":"parse_auth_log","args":{"text":"<texto do log colado>","profile":"auto","max_events":5000}}
```

Exemplo — `POST /api/w3/04/kernel`:

```json
{"op":"check_sysctl_baseline","args":{"data":"net.ipv4.ip_forward = 1\n","baseline":{}}}
```

View: `w3Unix` com abas internas (auth/packages/services/network/kernel), resultado sempre em tabela de campos projetados.

## 5. Funções deliberadamente NÃO expostas

| Função | Motivo |
| --- | --- |
| `acquire_bitwise` | Grava em `sink` fornecido pelo chamador; a web não deve adquirir mídia. |
| `hash_readable`, `compare_validation_streams` | Exigem `BinaryIO`; apenas bytes já em memória são aceitos. |
| `sample_throughput` | Recebe callback do chamador; não é serializável em JSON. |
| `probe_volume_id`, `assert_no_original_write`, `assert_analyzer_target_allowed`, `build_package_manifest`, `verify_package` | Operam sobre `Path`/diretório; violation da regra "sem leitura/escrita de arquivo". |
| `detach_sign_manifest` | Exige chave privada como entrada; segredo nunca entra na web. |
| `verify_detached_signature` com `key` | Só a forma `key=None` (sem material secreto) é exposta. |
| `include_script_text=true`, `include_command_text=true`, `include_raw=true` | Devolvem conteúdo bruto de comandos/scripts; forçados a `false`. |
| Qualquer campo `raw`/`line` de parsers | Conteúdo bruto de evidência; removido pela projeção. |

## 6. Riscos de exposição e mitigação

| Risco | Mitigação |
| --- | --- |
| Dados de pessoas em logs (auth/sudo/ssh/SELinux, `account`, `username`, e-mail, CPF) | Projeção allowlist + deny-list; substituição por `*_count`; nenhum `raw`/`line`. |
| Segredos em erros/eco (API key em mensagem de exceção, bearer, header) | `mask_secrets` no `_error`, `sanitize_log` no stderr, mesmo envelope de erro atual. |
| Chaves privadas / recuperação BitLocker / fingerprints de senha nos parsers de Windows e `authorized_keys` | Parsers já as ignoram; projeção expõe só presença/força; `key` proibido em `args`. |
| Conteúdo bruto de evidência devolvido ao navegador (prefetch, hive, E01, AFF4, texto colado) | Nenhum field `*_b64` volta na resposta; views renderizam nós de texto, nunca `innerHTML`. |
| Replays/persistência indevida de evidência no workspace | Rotas puras: sem DB, sem `record_activity`, sem download de arquivo; `no-store` já presente. |
| DoS por payload grande / loop de parser | Body 1/6 MiB, limites por op `min(cliente, módulo)`, `limit`/`offset` com tetos da API, truncamento anotado. |
| Execução arbitrária por nome de função (`op` controlado pelo cliente) | Whitelist estática por família; sem import/getattr dinâmico. |
| Acesso ao filesystem via rótulos (`source`, `name`) | Rótulos opacos validados contra `/`, `..`, `~`, `file://`; nenhuma chamada de `open`/`Path`. |
| Superfície maior que a necessária (todas as funções de uma vez) | 20 rotas estáveis, 4 views, grupo único; catálogo descreve exatamente o que é aceito. |

## 7. Checklist para o implementador (próxima tarefa)

1. Adicionar os 4 arquivos `_STATIC_FILES` e as 4 tags em `index.html`.
2. Adicionar o grupo `forensics-w3` em `G.NAV` com os 4 itens e registrar as 4 funções `G.views.*`.
3. Implementar `dispatch_w3`, as tabelas `OPS/ARGS/PROJECTION` e os 20 handlers/rotas.
4. Escrever `tests/test_w4_wire_01.py`: toda função pública não-excluída aparece em alguma `OPS`; nenhuma função excluída aparece; `op` desconhecido → 400; `key`/`path` → 400; `*_b64` inválido → 400; deny-list aplicada; `truncated` presente quando aplicável.
5. Rodar a suíte local (`python3 -m unittest discover -s tests`) antes de qualquer commit de código.

## 8. Resumo

- **Rotas planejadas:** 20 (4 `GET catalog` + 16 `POST` de execução), todas sob `/api/w3/<area>/<acao>`.
- **Views:** 4 (`w3Acq`, `w3Part`, `w3Win`, `w3Unix`), uma por área, em 4 arquivos `web/views-w3-*.js`; 1 grupo de navegação `forensics-w3`.
- **Riscos de exposição:** 9 categorias mapeadas na seção 6; os críticos são dados de pessoas, conteúdo bruto de evidência e segredos — mitigados por projeção allowlist/deny-list e pelo caminho de erro já existente.
- Nenhum código de produção foi alterado; este arquivo é o único artefato criado.
