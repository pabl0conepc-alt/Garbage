# Correção das regressões da fusão Onda 1 + Onda 2

Branch: `orchestration/wave2-fix-regressions` (worktree isolado). Stdlib-only, sem rede,
sem alteração de testes e sem merge. Comando de verificação usado (a partir de `tests/`):

```
PYTHONPATH=.. python3 -m unittest discover -v
```

Resultado: **1500 testes, 5 falhas** — todas pertencem ao conjunto explicitamente
fora do escopo desta tarefa (assets/rotas estáticas, contratos de frontend e cache do YARA).

## Falhas corrigidas

| Falha | Causa raiz da colisão | Correção no código | Teste de verificação |
|---|---|---|---|
| `test_plugin_sandbox.ExecutionTests.test_duplicate_request_id_is_rejected` (ERROR) e `test_net.FetchTests.test_header_injection_and_methods_are_refused` (ERROR) | O endurecimento do cliente HTTP (`net.py`) removeu `_system_resolver`, mas manteve as chamadas `resolver or _system_resolver` em `fetch()` e `tls_peer_certificate()`. | Restaurado `_system_resolver()` com `socket.getaddrinfo`, convertendo `socket.gaierror` em `NetworkError`; a validação SSRF continua centralizada em `_resolve_public()`. | `test_net` e `test_plugin_sandbox` (37 testes, OK) |
| `test_sniper_engine.CascadeTests.test_cascade_scope_dedup_policy_and_confidence` | A Onda 2 passou a descartar duplicatas dentro do próprio `intel.run_query` (`_limit_findings`), antes do Sniper; o contador `duplicates` do `_process()` ficou sempre em zero e o evento "duplicados descartados" desapareceu. | `run_query()` aceita `dedup=False` (padrão continua `True`), propagado por `_execute()`/`_write_outcome()`; o Sniper pede os resultados brutos e continua deduplicando por hash de conteúdo, registrando o evento. O limite por resultado é preservado. | `test_sniper_engine` (19), `test_intel_runtime_improvements` e `test_intel` (OK) |
| `test_validation_layer.ConsistencyTests.test_cli_uses_shared_path_rules_for_archives` | A validação antecipada do CLI fazia `is_symlink() or not is_file()` e devolvia sempre a mensagem genérica "existing regular file", enquanto `existing_file()`/`safe_path()` já diferenciava symbolic link. | `validate_args()` passou a chamar `safe_path(..., must_exist=True, expect_file=True)`; `InvalidPathError` é convertido em erro do CLI preservando a mensagem histórica apenas para arquivo inexistente. `existing_file()` continua limitando o tamanho no momento da leitura. | `test_validation_layer`, `test_cli_ux` e `test_cli` (OK, exceto a falha de CSV tratada abaixo) |
| `test_edge_fixture_audit.ScanEdgeTests.test_corrupt_deflate_stream_propagates_zlib_error`, `...test_missing_path_raises_instead_of_scanning_nothing`, `...test_read_text_rejects_non_bytes_like_input` | O limite de expansão gzip da Onda 2 embrulhava `zlib.error`/`OSError` e devolvia `b""`/`[]`, e `scan_paths()` tratava caminho inexistente como "nada para varrer". | Mantido o limite de expansão em chunks; `EOFError` e membros estruturalmente completos com deflate corrompido continuam sendo ignorados, mas `zlib.error` sem payload utilizável é propagado. `read_bytes()` voltou a propagar `OSError`; `scan_paths()` levanta `FileNotFoundError` para caminho ausente. | `test_edge_fixture_audit`, `test_fixture_audit` e `test_fixture_check_tool` (35 testes, OK) |
| `test_edge_deletion_audit.DeletionEdgeTests.test_key_truncation_keeps_the_report_bounded_and_verifiable` | A correção de debug passou a dividir grupos grandes em vários registros com `quantity == len(keys)`, enquanto o teste de borda espera um registro limitado a `MAX_KEYS` chaves com `quantity` igual ao total. | Adicionado `keys_digest` (hash de todas as chaves) coberto por `proof_hash`; o verificador aceita `quantity > len(keys)` apenas quando as chaves visíveis estão no limite e o digest existe. Grupos com mais de um excedente continuam sendo divididos em registros encadeados. | `test_edge_deletion_audit` e `test_deletion_audit` (12 testes, OK) |
| `test_edge_linux_artifacts.BinaryReaderEdgeTests.test_non_default_record_size_and_limits` | A correção de debug proibia decodificar qualquer `record_size` diferente do layout glibc, mas um stride maior que o struct é seguro. | Decodificação permitida quando `record_size >= _UTMP_STRUCT.size`; strides menores continuam sem decodificação e com aviso, evitando leitura cruzada entre registros. | `test_edge_linux_artifacts` e `test_linux_artifacts` (22 testes, OK) |
| `test_cli.CommandLineTests.test_investigation_lifecycle_and_csv_html_exports` | O renderizador endurecido da Onda 2 sempre escreve uma linha "investigation", enquanto o contrato histórico do CSV do CLI é uma linha por observação. | `render_csv_report()` ganhou `include_investigation_row=True`; o CLI passa `False`, mantendo a linha de fallback quando não há observações. API e demais renderizadores preservam o comportamento enriquecido. | `test_cli`, `test_reporting_improvements` e `test_api` (OK) |

## Falhas restantes (fora do escopo, outros agentes)

- `test_yara_engine_improvements...cache` — cache do compilador YARA.
- `test_ui_assets...asset` e `test_api_routes_improvements...static_file_registry` — registro de assets estáticos.
- `test_e2e.FrontendContractTests.test_every_script_is_served_and_exists` e
  `test_e2e.FrontendContractTests.test_every_api_path_called_by_the_interface_has_a_route` — contratos de frontend.
