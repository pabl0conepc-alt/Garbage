# Depuração de privacidade — G-1026/1027, G-1035/1036/1037, cancel_run

Branch: `orchestration/wave1-dbg-privacy`. Base auditada: `048c1fe` (merge wave-1/sbom).
Commit destas correções: ver `git log -1 --format=%H` neste branch (um commit não pode conter o próprio hash).

Foram encontrados **10 bugs reais**: 2 altos, 7 médios, 1 baixo. Nenhuma dependência ou rede foi usada; só os quatro módulos de teste permitidos foram executados.

## Bugs

| # | Bug | Sev. | Reprodução mínima | Causa | Correção | Teste de regressão | Arquivos |
|---|-----|------|-------------------|-------|----------|--------------------|----------|
| 1 | Log forging: separadores de linha Unicode/C0/C1 sobrevivem ao `sanitize_log` | Média | `sanitize_log("GET /api\u2028injected: alert\vsecondary\x00")` devolve `\u2028`, `\v` e `\x00` | `_CONTROL_CHARS` só cobria `\r\n\t`, embora a doc afirme que newlines são achatados | Substituído por `[\x00-\x1f\x7f-\x9f\u2028\u2029]+` | `test_all_line_breaking_controls_are_flattened` | `redaction.py`, `test_redaction.py` |
| 2 | Chave conhecida escapa quando o serviço a devolve com outra caixa | Alta | `mask_secrets(f"rejected {SECRET.upper()}", SECRET)` → chave intacta (sem rótulo `api_key=`) | `str.replace` era sensível a caixa | `_mask_known` compara texto normalizado (case-folded) e devolve o span original | `test_key_echoed_with_different_casing_is_masked` | `redaction.py`, `test_redaction.py` |
| 3 | Chave particionada por newline/controle escapa do masking | Alta | `mask_secrets(f"{SECRET[:12]}\n{SECRET[12:]}", SECRET)` deixa ambos os pedaços; `sanitize_log` depois achata o `\n` | Substituição exigia ocorrência contígua; o achatamento ocorria depois do masking | Casamento em cópia sem whitespace/controles, com mapeamento de posições e substituição do span | `test_key_split_across_lines_or_control_chars_is_masked` | `redaction.py`, `test_redaction.py` |
| 4 | Percent-encoding em minúsculas não é masking | Média | `mask_secrets("invalid " + quote("s3cr3t+/=value").lower(), secret)` → valor intacto | `quote()` gera hex maiúsculo e o `replace` era literal | `_fold` minúscula mensagem e variantes | `test_lower_case_percent_encoding_and_urlsafe_base64_are_masked` | `redaction.py`, `test_redaction.py` |
| 5 | Base64 URL-safe (tokens em path/query) não é gerado como variante | Média | `mask_secrets("bad Pz8_Pz8_Pz8=", "????????")` → token intacto | `_variants` só adicionava `base64.b64encode` | Adicionado `base64.urlsafe_b64encode` | `test_lower_case_percent_encoding_and_urlsafe_base64_are_masked` | `redaction.py`, `test_redaction.py` |
| 6 | Linha de log com 601 caracteres, apesar da doc dizer 600 | Baixa | `len(sanitize_log("x"*1000)) == 601` | `result[:MAX] + "…"` soma um caractere | Truncamento em `MAX_LOG_CHARS - 1` | `test_bound_includes_the_truncation_marker` | `redaction.py`, `test_redaction.py` |
| 7 | Bomba de gzip: arquivo compactado de 32 KiB aloca ~77 MiB antes da checagem de tamanho | Média | `gzip.compress(b"a"*(32*1024*1024),9)` → pico de 77,4 MiB em `tracemalloc` | `gzip.decompress(data)` expande tudo antes de `len(data) > MAX` | `gzip.GzipFile(...).read(MAX_FIXTURE_BYTES + 1)` (leitura limitada) | `test_gzip_bomb_is_read_with_a_bounded_allocation` | `fixture_audit.py`, `test_fixture_audit.py` |
| 8 | Gzip corrompido derruba a auditoria com `zlib.error` não capturado | Média | Inverter o byte 10 de um `.json.gz` válido → `scan_file` levanta `zlib.error` | `except (OSError, EOFError)` não cobre `zlib.error` (deflate corrompido) | `zlib.error` incluído no `except` | `test_corrupt_gzip_is_skipped_instead_of_crashing` | `fixture_audit.py`, `test_fixture_audit.py` |
| 9 | Cancelamento com job na fila deixa duas linhas `intel_results` para o mesmo conector | Média | 5 `blocker`s no pool de 4; `run_query(wait=False)` + `cancel_run`; soltar os blockers → 2 linhas `cancelled` | `cancel_run` já havia mudado `pending`→`cancelled`; `store` só apagava linhas `pending` | `store` apaga todas as linhas do conector no run | `test_queued_cancel_does_not_leave_duplicate_result_rows` | `intel.py`, `test_sniper_engine.py` |
| 10 | Corrida no cancel: `_execute` remove o evento antes de comitar o estado final, e `cancel_run` pode devolver `running` | Média | Com `_finish_run` bloqueado, `cancel_run` retorna enquanto o status ainda é `running` (flaky em `test_cancel_run`) | `pop(_CANCEL_EVENTS)` ocorria antes da transação final; `cancel_run` usa a remoção como sinal | `pop` movido para um `finally` **após** o commit (e executa mesmo se a transação falhar) | `test_cancel_waits_for_the_committed_final_state` | `intel.py`, `test_sniper_engine.py` |

## Verificado sem bug

- **Egress log com URL/payload**: `_clean_host` remove `scheme`, userinfo (`@`), path, query, fragment e porta; testado com `https://user:secret@api.example/v1?key=abc` — apenas `api.example` é registrado. `purpose` e `label` são constantes nos chamadores de `net.py`.
- **Fail-open do guard**: `fetch()` e `tls_peer_certificate()` chamam `assert_network_allowed` antes de resolver ou abrir socket; os testes com resolver fictício confirmam zero chamadas de DNS/HTTP quando offline.
- **Regex catastófico**: `_HEADER_SECRET`, `_FIELD_SECRET`, `_QUERY_SECRET`, `_CREDENTIAL` e `_LABELLED_DOCUMENT` não têm quantificadores aninhados; a nova máscara de chaves usa `str.find` linear em vez de regex retroativa.
- **Dupla finalização com atividade duplicada**: `cancel_run` não chama `_finish_run`; a trabalho que inicia depois registra uma única atividade. O problema observado era de linhas de resultado duplicadas (bug 9).

## Execução

```
python3 -m unittest tests.test_redaction tests.test_fixture_audit \
    tests.test_offline_guard tests.test_sniper_engine
```

55 testes, OK (executado três vezes para checar a corrida do bug 10).
