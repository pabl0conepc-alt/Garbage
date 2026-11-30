# W4-WIRE-05 — Exposição HTML das funções da Onda 3 (áreas 17–20)

**Status:** plano apenas. Nenhuma linha de `garbage_intel/api.py` ou `web/` foi alterada neste documento.
**Branch:** `orchestration/w4-wire-05` (worktree `.worktrees/w4-wire-05`).
**Origem:** requisito do usuário — "sempre atualize as novas funções no HTML".
**Base de comparação:** `orchestration/wave-3` (commit `0af25b5`); as quatro áreas vivem nas sub-branches `w3-17*..w3-20*` e ainda **não** estão consolidadas na baseline.

## 1. Escopo e não-objetivos

Expor, na interface local, as funções públicas introduzidas pela Onda 3 nas áreas 17–20:

| Área | Prefixo | Branches inspecionadas (`git diff orchestration/wave-3...<branch>`) | Módulos |
| --- | --- | --- | --- |
| 17 — triagem de malware | `17` | `w3-17a` (1518 linhas), `w3-17b` (diff vazio), `w3-17c` (1046 linhas) | `malware_triage.py`, `static_triage.py` |
| 18 — detecções | `18` | `w3-18a` (1888 linhas), `w3-18b` (2172 linhas) | `detection_lifecycle.py` — **dois conteúdos distintos com o mesmo nome** (ver risco R1) |
| 19 — hunting | `19` | `w3-19a` (1280), `w3-19b` (1494), `w3-19c` (1301) | `hunt_timeline.py`, `temporal_hunt.py`, `hunt_workbench.py` |
| 20 — incidentes | `20` | `w3-20a` (1568), `w3-20b` (1939) | `ir_dossier.py`, `incident_ops.py` |

Comando de inventário (uma chamada por sub-branch):

```sh
git -C "…/Garbage" diff orchestration/wave-3...orchestration/w3-17a --name-only
# …repete para 17b, 17c, 18a, 18b, 19a, 19b, 19c, 20a, 20b
```

**Não-objetivos:** rede, dependências externas, subprocess, execução/deton-emulação de amostra, leitura ou escrita de arquivo por caminho, persistência em banco, migração de schema, novos `module_id`, relógio do servidor, avaliação de texto de consulta, alteração em `README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS`, e implementação de código em `api.py`/`web/` nesta tarefa.

## 2. Arquitetura proposta

### 2.1 Contrato HTTP único

Todas as rotas seguem o envelope já usado pelo `RequestHandler`:

- Sucesso: `{"area": "17", "op": "strings", "result": <projeção JSON>, "notes": [...], "truncated": false, "limits": {...}}`, HTTP 200.
- Erro: `{"error": "***", "code": "VALIDATION_ERROR|FORBIDDEN|404|413|500"}`, via `_error()` → `mask_secrets()`.
- Somente loopback (`_allowed_local_request`), `Cache-Control: no-store`, `nosniff` e CSP atuais.
- Nenhuma rota grava no banco, chama `record_activity`, lê arquivo, usa relógio ou faz rede.

Envelope de chamada (sempre `POST` para execução):

```json
{
  "op": "<chave estável do catálogo>",
  "args": { "data": "<texto/JSON/declarado pelo operador>", "max_events": 5000 }
}
```

Regra de ouro: `op` é chave de tabela whitelist, nunca nome de função importado dinamicamente. Um despachante comum:

```
dispatch_w3(area, family, op, args) -> projection
  1. choice(op, OPS[area][family])            # 400 se desconhecido
  2. _reject_unknown_fields(args, ARGS[area][op])
  3. valida/normaliza args (texto, _b64, ints, bools, rótulos opacos)
  4. chama a função pura do módulo W3 com args nomeados
  5. project(result, PROJECTION[op])          # allowlist + deny-list
  6. devolve {result, notes, truncated}
```

Assinatura dos handlers (a adicionar depois, pelo implementador):

```
api_w3_17_catalog(self, match, query, payload)   # GET
api_w3_17_strings(self, match, query, payload)   # POST
… um handler por linha da tabela de rotas
```

Cada `catalog` devolve `ops` com `route`, `summary`, `args` e `limits`. É a fonte da verdade que faz nova função aparecer na tela sem mudança de layout.

### 2.2 Arquivos a tocar na implementação (fora deste plano)

| Arquivo | Mudança |
| --- | --- |
| `garbage_intel/api.py` | imports dos módulos W3 (após consolidação de 18), 4 entradas em `_STATIC_FILES`, 20 handlers/rotas, tabelas `OPS/ARGS/PROJECTION`. |
| `web/index.html` | 4 tags `<script … defer>` para os view files. |
| `web/app.js` | 1 grupo em `G.NAV` com 4 itens; nenhum CSS novo. |
| `web/views-w3-{malware,detection,hunt,incident}.js` | novos, um por área, registrando `G.views.*`. |
| `tests/test_w4_wire_05.py` | novo: whitelist de `op`, limites, projeção, ausência de chamadas de arquivo/rede/replay. |

### 2.3 Navegação

Um único grupo, posicionado entre `threats` e `reports` em `G.NAV`:

```js
{
  key: "response-w3", label: "Resposta W3", icon: "radar",
  items: [
    { view: "w3Malware",   label: "Triagem de malware", tab: "Triagem",    icon: "files" },
    { view: "w3Detection", label: "Detecções",          tab: "Detecções",  icon: "activity" },
    { view: "w3Hunt",      label: "Hunting",            tab: "Hunting",    icon: "radar" },
    { view: "w3Incident",  label: "Incidentes",         tab: "Incidentes", icon: "reports" },
  ],
}
```

Sem campo `module`: as funções são puras e offline, não dependem do gerenciador de módulos.

### 2.4 Views (4 arquivos, 4 funções)

Cada view segue o padrão de `web/views-ops.js`: `pageHeader` + `panel`/`table` + `inlineError`/`toast`, usando `el()` com nós de texto (nunca `innerHTML`). Estrutura comum:

1. **Painel "Funções expostas"** — `GET /api/w3/<area>/catalog`, lista `ops` com `route`, `summary`, `limits`.
2. **Formulário único** — `<select>` do `op`, campos dinâmicos derivados de `args`, botão "Executar".
3. **Painel de resultado** — tabela com colunas da projeção, contadores, `notes` e badge de `truncated`. Nunca renderiza a entrada recebida.
4. **Aviso fixo no topo:** "Somente dados fornecidos nesta sessão. Nada é lido do disco, enviado à rede, executado ou alterado."

| View file | `G.views.*` | Abas (famílias) |
| --- | --- | --- |
| `web/views-w3-malware.js` | `w3Malware` | strings, structure, metadata, signals |
| `web/views-w3-detection.js` | `w3Detection` | tests, convert, state, content |
| `web/views-w3-hunt.js` | `w3Hunt` | timeline, coverage, temporal, bench |
| `web/views-w3-incident.js` | `w3Incident` | dossier, checks, ops, closure |

## 3. Validação, limites e mascaramento

### 3.1 Validação de entrada

- `op`: `choice(op, OPS[area][family])`. Qualquer outro valor → 400, sem `importlib`/`getattr` dinâmico.
- `args`: objeto obrigatório; `_reject_unknown_fields(args, ARGS[area][op])`.
- Texto: `require_string`/`clean_text` com `max_length` por campo; caracteres de controle rejeitados; rótulos (`source`, `name`, `label`, `template_id`, `role`, `case_id`, `session_id`) opacos, sem resolução de caminho (`/`, `..`, `~`, `file://`).
- Binários: apenas chaves terminadas em `_b64`; `base64.b64decode(..., validate=True)`; limite aplicado ao **tamanho decodificado**; entrada inválida → 400. Nenhum `*_b64` volta na resposta.
- Inteiros: `parse_integer` com `min(valor, limite_do_módulo)`; o cliente nunca aumenta o teto. Booleanos exigem `isinstance(bool)`.
- Chaves proibidas em `args`: `path`, `directory`, `file`, `output_dir`, `base_dir`, `registry`, `fixture`, `sink`, `stream`, `reader`, `key`, `private_key`, `query_text`, `predicate_source`, `executor`, `clock`, `now`, `as_of` (horário vem só de campo declarado `*_at`/`*_date` do operador, nunca de relógio do servidor).
- Executores/predicados: `predicate` é **nome** resolvido em tabela fixa do servidor (`powershell_image`, `dst_ip_in_set`, `image_endswith`), nunca string compilada; `executor`/`clock` não são aceitos.
- `limit`/`offset`: `_query_int` com `MAX_LIST_LIMIT=1000`, `MAX_LIST_OFFSET=1_000_000`, `_page_items`.

### 3.2 Limites efetivos

| Origem | Constante do módulo | Limite efetivo na rota |
| --- | --- | --- |
| API | `MAX_BODY_BYTES` = 1 MiB / `MAX_FILE_BODY_BYTES` = 6 MiB | text ops / ops com `_b64` (≈4,5 MiB decod.) |
| 17a | 64 MiB/blob, 500 itens, 500 strings, 200 offsets, 2000 imports, 96 seções | `min(body, módulo)`: 1 MiB structural; 500 itens; 96 seções |
| 17c | 8 MiB entrada, 2 MiB fonte YARA, 1 MiB scan, 100 registros, 200 chars de preview | 1 MiB/`_b64`; 256 KiB para fonte YARA; `preview=200` |
| 18a | 500 regras, 1000 eventos, 5000 alertas, registry 4 MiB, 30 dias | 500 regras, 1000 eventos, 500 alertas por chamada; **registry não exposto** |
| 18b | 5000 itens, 1 MiB amostra, 8 MiB arquivo, 20 exemplos | 500 itens, 256 KiB por amostra; 20 exemplos; sem `output_dir`/`base_dir` |
| 19a | 5000 eventos, 64 campos, 500 evidências, 1000 janelas/grupos/relatórios, 500 chars | 5000 eventos, 64 campos, 500 janelas (módulo permite 1000) |
| 19b | 20 000 eventos, 2000 itens por lista | **2000 eventos** e 500 itens por lista na web |
| 19c | 10 000 registros, 5000 linhas, 1 MiB serializado, 8000 chars de consulta | 2000 registros, 1000 linhas, 256 KiB serializado |
| 20a/20b | 500 registros/coleção, 200 itens/campo, 100 alterações de retenção | 200 registros, 100 itens/campo, body 1 MiB |

Truncamento nunca é silencioso: resposta traz `truncated: true` + `notes`. Coleções grandes usam `?limit=&offset=` com `_page_items`.

### 3.3 Mascaramento e projeção de saída

- Erros: `_handle_app_error()` / `_handle_value_error()` já chamam `mask_secrets`; `sanitize_log` no stderr. Nenhuma mensagem de parser volta sem filtro.
- Projeção por op via `PROJECTION[op]`: allowlist de campos analíticos; o resto descartado. Deny-list case-insensitive em qualquer profundidade:
  `(^raw$|_raw$|content|payload|line|secret|token|password|passwd|pwd|cookie|api[_-]?key|authorization|private[_-]?key|recovery[_-]?key|credential|cpf|rg|email|person|operator|account|username|user|full[_-]?name|address|phone|birth|geoloc|contact|recipient)`.
- Exceções técnicas permitidas: `event_id`, `source`, `kind`, `precision`, `timezone`, `timestamp`, `status`, `direction`, `counts`, `score`, `code`, `meaning`, `signal`, `rule_id`, `sha256`, `digest`, `marker`, `version`, `reference`.
- Dados de pessoas viram **contadores** (`accounts_count`, `distinct_roles`), nunca pseudônimo reversível. `ROLES`/`STATUSES` são vocabulários fechados; nomes, e-mails e contatos são descartados.
- `19b` mantém `raw` e `provenance` por evento: a projeção remove `raw` antes de devolver listas; `provenance` fica só como `source`/`parser`/`version`.
- `19c`: toda exportação passa por `apply_export_policy` (`DEFAULT_HIDDEN_FIELDS`) e a rota de download usa `aggregate_export()` — `raw_payload_included=false` sempre.
- Nenhuma resposta devolve `text`, `data`, `*_b64`, bytes de amostra, comando bruto ou `query_text` recebidos.
- Marcadores de packer, APIs sensíveis, fuzzy e anomalias de timestamp são **indícios estruturais**: a projeção preserva `limitation`, `is_confirmation=False`, `decode_attempted=False`, `network_access=False`, `downloaded=False`, `sample_executed=False`. Nenhuma view renderiza esses campos como veredito.

## 4. Rotas planejadas

Prefixo comum: `/api/w3/<area>/...`. 4 `GET catalog` + 16 `POST` = 20 rotas.

### 4.1 Área 17 — triagem (`web/views-w3-malware.js`, `G.views.w3Malware`)

| # | Rota | Handler | `op` / funções agrupadas |
| --- | --- | --- | --- |
| 1 | `GET /api/w3/17/catalog` | `api_w3_17_catalog` | catálogo (ops, args, limits) |
| 2 | `POST /api/w3/17/strings` | `api_w3_17_strings` | `import_floss_json`; `associate_offsets_with_sections`; `classify_strings` |
| 3 | `POST /api/w3/17/structure` | `api_w3_17_structure` | `detect_magic_family`; `audit_declared_extensions`; `detect_packer_markers`; `separate_packer_marker`; `parse_pe_resources`; `extract_build_metadata`; `analyze_timestamp_anomalies`; `parse_pe_imports`; `classify_sensitive_imports`; `group_apis_by_subsystem` |
| 4 | `POST /api/w3/17/metadata` | `api_w3_17_metadata` | `import_malwarebazaar_metadata`; `import_public_sample_metadata`; `fuzzy_distance_report` |
| 5 | `POST /api/w3/17/signals` | `api_w3_17_signals` | `html_event_handlers`; `iso_boot_autorun`; `yara_rule_metadata`; `validate_yara_for_bulk`; `check_parser_false_positives`; `separate_signals`; `import_clamav_result`; `compare_scanner_results`; `manual_review_regions`; `static_coverage_report`; `static_indicator_catalog`; `open_warnings` |

Exemplo — `POST /api/w3/17/strings`:

```json
{"op":"import_floss_json","args":{"json_text":"{\"strings\":[]}","sections":[]}}
```

`structure` aceita somente `*_b64` (cabeçalhos PE e assinaturas de início de arquivo); `metadata` aceita apenas hashes e metadados declarados, com `reference` obrigatório.

### 4.2 Área 18 — detecções (`web/views-w3-detection.js`, `G.views.w3Detection`)

| # | Rota | Handler | `op` / funções agrupadas |
| --- | --- | --- | --- |
| 6 | `GET /api/w3/18/catalog` | `api_w3_18_catalog` | catálogo; sinaliza `content` como pendente de R1 |
| 7 | `POST /api/w3/18/tests` | `api_w3_18_tests` | `run_rule_tests`; `dataset_balance`; `required_log_fields`; `check_logsource_inventory`; `record_expected_false_positives`; `render_false_positive_doc` |
| 8 | `POST /api/w3/18/convert` | `api_w3_18_convert` | `parse_correlation_rule`; `correlation_windows`; `backend_field_matrix`; `unsupported_condition_operators`; `convert_rule`; `diff_conversion`; `validate_conversion`; `attack_mapping` |
| 9 | `POST /api/w3/18/state` | `api_w3_18_state` | `rule_state`; `list_alerts`; `alert_frequency`; `rules_without_alerts`; `noisy_rules`; `list_suppressions`; `active_suppressions` (**somente leitura**) |
| 10 | `POST /api/w3/18/content` | `api_w3_18_content` | `compare_suppressions`; `release_notes`; `verify_package`; `build_content_package`; `attribution_report`; `import_yara_rules`; `validate_yara_rules`; `sigma_coverage_report`; `map_controls`; `parser_catalog`; `detect_field_renames`; `normalize_fields`; `map_sensor_fields`; `import_ids_alerts`; `compare_sensor_alerts`; `capture_context`; `ruleset_drift`; `update_checklist`; `record_rationale`; `fork_rule`; `normalize_rule_ast`; `compare_rule_asts`; `find_duplicate_rules`; `synthetic_log_examples`; `sigma_compatibility`; `export_package` (**só estrutura, sem `output_dir`**) |

Exemplo — `POST /api/w3/18/convert`:

```json
{"op":"convert_rule","args":{"rule":{},"backend":"sql"}}
```

`convert_rule` produz texto para revisão; nenhuma consulta é executada. `find_duplicate_rules` não funde regras; `update_checklist` não aprova pacote; `verify_package` sem `base_dir` devolve apenas `unverifiable`.

### 4.3 Área 19 — hunting (`web/views-w3-hunt.js`, `G.views.w3Hunt`)

| # | Rota | Handler | `op` / funções agrupadas |
| --- | --- | --- | --- |
| 11 | `GET /api/w3/19/catalog` | `api_w3_19_catalog` | catálogo; inclui predicates allowlisted |
| 12 | `POST /api/w3/19/timeline` | `api_w3_19_timeline` | `coerce_events`; `normalize_utc`; `uncertainty_interval`; `render_timeline`; `group_by_context`; `detect_clock_skew`; `create_offset_layer`; `revert_offset_layer`; `process_sequences`; `split_process_instances`; `correlate_network_process` |
| 13 | `POST /api/w3/19/coverage` | `api_w3_19_coverage` | `absence_query`; `coverage_gap_report`; `sliding_window_counts` (predicate por nome allowlisted) |
| 14 | `POST /api/w3/19/temporal` | `api_w3_19_temporal` | `detect_frequency_shifts`; `compare_task_periodicity`; `group_auth_events`; `compare_windows_logons`; `authentication_sequence`; `build_execution_chain`; `telemetry_gaps`; `temporal_pivot`; `import_plaso_timeline`; `filter_plaso`; `compare_timelines`; `import_timesketch_results`; `record_parser_versions`; `annotate_event`; `review_timezone_divergence`; `detect_event_duplicates`; `group_by_temporal_signature` |
| 15 | `POST /api/w3/19/bench` | `api_w3_19_bench` | `build_heatmap`; `compare_equivalent_days`; `apply_export_policy`; `export_hunt_records`; `aggregate_export`; `list_templates`; `get_template`; `index_from_templates`; `search_index`; `add_index_entry`; `make_query_version`; `add_query_version`; `query_history`; `diff_query_versions`; `compare_parser_results`; `format_query_cost`; `compare_hypothesis` |

`heatmap` usa `resolve_timezone` com `zoneinfo` local e nomes IANA validados; nenhuma fonte remota. `index`/`versions` são stateless: o chamador devolve o JSON do store, sem gravação em disco.

### 4.4 Área 20 — incidentes (`web/views-w3-incident.js`, `G.views.w3Incident`)

| # | Rota | Handler | `op` / funções agrupadas |
| --- | --- | --- | --- |
| 16 | `GET /api/w3/20/catalog` | `api_w3_20_catalog` | catálogo; aviso "registro declarativo" |
| 17 | `POST /api/w3/20/dossier` | `api_w3_20_dossier` | `IRDossier.from_json`; `render_report`; `status_board`; `situation_update`; `critical_services`; `service_dependency_map`; `uncollected_sources`; `log_preservation_checklist`; `within_retention`; `active_isolations`; `task_order`; `ready_tasks`; `acquisition_summary` |
| 18 | `POST /api/w3/20/checks` | `api_w3_20_checks` | `preservation_gate`; `verify_restore_event`; `build_collection_checklist`; `current_status` |
| 19 | `POST /api/w3/20/ops` | `api_w3_20_ops` | `IncidentOperations.from_json`; `requirements_for`; `pending_requirements`; `build_recovery_order`; `compare_playbook_execution`; `validate_step_preconditions`; `assert_step_ready`; `classify_playbook_action`; `assert_informational` |
| 20 | `POST /api/w3/20/closure` | `api_w3_20_closure` | `build_closure_report`; `create_tabletop`; `build_injection_cards`; `record_exercise_timing` (todos `fictional-local`) |

Todas as rotas de incidente são **visualizadores declarativos**: o operador cola o JSON do dossiê, a rota reconstrói o objeto com `from_json`, aplica apenas funções de leitura/cálculo e devolve a projeção. Nenhuma botão "executar contenção/isolar/encerrar".

## 5. Funções deliberadamente NÃO expostas

| Função / recurso | Motivo |
| --- | --- |
| `store_sample` (17c) | Grava bytes em disco; única função de escrita do módulo. |
| `approved_yara_scan` (17c) | Fase 2: aceita bytes de amostra; nesta onda só metadados/validação de regra. |
| `verify_package(base_dir=…)`, `export_package(output_dir=…)`, `hash_fixture(path)`, `replay_on_fixture(…)` | Operam sobre `Path`/diretório e executam callable do operador; violam "sem arquivo, sem execução". |
| `measure_query_cost`, `replay_on_fixture` (`executor`, `clock`) | Recebem chamáveis; não são serializáveis em JSON e medem relógio real. |
| `absence_query`/`coverage_gap_report` com `predicate` textual | Nenhuma string é compilada/avaliada; só nomes de uma tabela fixa do servidor. |
| `compare_session` (19a) | Exige objeto `HuntSession` de `hunt_notebook` (replay com relógio de parede); exposto apenas `compare_hypothesis` com evidência explícita. |
| `approve_rule`, `change_state`, `retire_rule`, `register_dataset`, `register_suppression`, `import_siem_alerts` (18a) | Escrevem `.garbage/detection_lifecycle/records.json`; sem modelo de autorização/auditoria na web. Fase futura, com caminho fixo no servidor e confirmação. |
| `isolate_service`, `close_incident`, `add_action`, `record_restore`, `mark_backup_verification`, `add_communication`, `attach_statement`, `add_contact`, `import_provider_status` (20a/20b) | Registram ações externas como declaradas; a web não deve parecer executar contenção, envio ou contato. Somente leitura das seções correspondentes. |
| `now`/`as_of` vindos do servidor | Determinismo: horários só como campos declarados pelo operador; nenhum `datetime.now()`/`time.perf_counter()` nos handlers. |
| `importlib`/`getattr` dinâmicos por `op` | `op` é chave whitelist; qualquer outro valor → 400. |
| Campos `raw`, `line`, `payload`, `*_b64`, `query_text`, `recipient`, `contact` | Conteúdo bruto/pessoal; removidos pela projeção. |
| `module_id`, escrita em DB, `record_activity`, migração de schema | Fora do escopo destas funções puras/offline. |

## 6. Riscos de exposição e mitigação

| ID | Risco | Mitigação |
| --- | --- | --- |
| R1 | **Colisão em 18:** `w3-18a` e `w3-18b` definem `garbage_intel/detection_lifecycle.py` com conteúdos distintos (G-0851..0875 vs G-0876..0900); importar os dois sob o mesmo nome é ambíguo. | Pré-requisito bloqueante: consolidar num único módulo ou renomear o segundo (p.ex. `detection_content.py`) antes de implementar; `catalog` de 18 marca `content` como pendente até a resolução. |
| R2 | Módulos ainda não estão na baseline `wave-3`; rotas não têm o que chamar. | Integrar as sub-branches `w3-17a/17c/18a/18b/19a/19b/19c/20a/20b` em `wave-3` (ou mesclá-las no branch de implementação) antes de escrever `api.py`/`web/`. |
| R3 | `op` controlado pelo cliente usado para executar função arbitrária. | Whitelist estática `OPS/ARGS/PROJECTION`, `choice()`, sem import dinâmico. |
| R4 | Binário de amostra enviado por HTML ser tratado como detonação/decodificação. | Só `*_b64` com decoding estrito e teto decodificado; nenhuma escrita, nenhuma execução, nenhum eco de bytes; aviso fixo na view; flags `sample_executed=False`/`decode_attempted=False`. |
| R5 | String de consulta ou predicado virar código. | Predicados por nome allowlisted; `query_text`/`predicate_source`/`executor` proibidos em `args`; funções de replay/custo não expostas. |
| R6 | Escrita em registry local de detecções sem autorização ou auditoria. | Funções de mutação não expostas; `registry`/`output_dir` proibidos; se expostas no futuro, caminho fixo no servidor + confirmação + log. |
| R7 | Dados de pessoas em dossiê IR, comunicações e contatos. | Deny-list de PII, substituição por contadores, apenas `ROLES` fechados; `STATEMENT_FORBIDDEN_FIELDS` já rejeita destinatários. |
| R8 | `raw`/`provenance` de 19b e exportações de 19c vazarem conteúdo bruto. | Projeção remove `raw`; exportações passam por `apply_export_policy` e `aggregate_export` com `raw_payload_included=false`. |
| R9 | DoS de CPU/memória (até 20 000 eventos em 19b, 5000 regras em 18b). | Tetos menores que os do módulo (seção 3.2), body 1/6 MiB, `limit`/`offset`, `truncated: true` e `notes`. |
| R10 | Relógio/fuso inventado gerando conclusão temporal errada. | `as_of`/`now` só do operador; `timezone_known=false` preservado; offsets são camadas reversíveis; nenhum horário de parede nos handlers. |
| R11 | Leitura de arquivo por rótulo (`path`, `base_dir`, `fixture`, `directory`). | Chaves proibidas; rótulos opacos validados contra `/`, `..`, `~`, `file://`; rotas puras. |
| R12 | Erros com segredos/credenciais do operador. | `mask_secrets` no envelope, `sanitize_log` no stderr, mesmo padrão de erro da API. |
| R13 | Superfície maior que a necessária. | 20 rotas estáveis, 4 views, 1 grupo de nav; catálogo é a única lista de funções expostas. |

## 7. Checklist para o implementador (próxima tarefa)

1. Resolver R1 (consolidação/renomeação de `detection_lifecycle.py`) e R2 (integração das sub-branches em `wave-3`).
2. Adicionar os 4 arquivos `_STATIC_FILES` e as 4 tags em `index.html`.
3. Adicionar o grupo `response-w3` em `G.NAV` e registrar `G.views.w3Malware/w3Detection/w3Hunt/w3Incident`.
4. Implementar `dispatch_w3`, as tabelas `OPS/ARGS/PROJECTION/PREDICATES` e os 20 handlers/rotas.
5. Escrever `tests/test_w4_wire_05.py`: toda função não-excluída aparece em algum `OPS`; nenhuma função excluída aparece; `op` desconhecido → 400; `path`/`output_dir`/`executor`/`predicate_source` → 400; `*_b64` inválido → 400; deny-list aplicada; `truncated` presente quando aplicável; nenhuma rota chama `open`/`subprocess`/`socket`/`datetime.now()`.
6. Rodar a suíte local (`python3 -m unittest discover -s tests`) antes de qualquer commit de código.

## 8. Resumo

- **Rotas planejadas:** 20 (4 `GET catalog` + 16 `POST`), todas sob `/api/w3/17|18|19|20/<acao>`.
- **Views:** 4 (`w3Malware`, `w3Detection`, `w3Hunt`, `w3Incident`), uma por área, em `web/views-w3-*.js`; 1 grupo de navegação `response-w3` com 16 abas.
- **Riscos mapeados:** 13 (seção 6); críticos: R1 (colisão de módulos em 18), R2 (módulos fora da baseline), R5 (código por string) e R6 (escrita em registry) — todos com mitigação explícita.
- **Não expostos:** escrita de amostra, paths de arquivo, executores/predicados arbitrários, mutações de registry, ações externas de IR e PII — lista completa na seção 5.
- Nenhum código de produção foi alterado; este arquivo é o único artefato criado.
