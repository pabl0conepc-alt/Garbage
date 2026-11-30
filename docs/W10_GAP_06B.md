# W10-GAP-06B — fechamento de lacunas de G-0268..G-0284

Auditoria do bloco 06B (`orchestration/w3-06b`) no contexto de
`orchestration/wave-3`. Commit neste branch (`orchestration/w10-w3-06b`),
sem merge. Nenhum módulo foi duplicado: as 17 funções continuam
em `garbage_intel/browser_profile_artifacts.py`, exatamente como no commit de
origem. Nenhum documento proibido foi alterado.

## Verificação por ID

Todos os IDs possuem: implementação, linha em `docs/W3_06B.md`, teste em
`tests/test_w3_06b.py`, operação estritamente offline (somente stdlib; sem
rede, subprocessos ou serviços) e observância dos não-objetivos (sem pessoas,
sem segredos, escopo explícito, somente leitura). A tabela registra as
exceções encontradas.

| ID | Função | Impl. | Doc | Teste | Offline | Não-objetivos | Lacuna |
| --- | --- | --- | --- | --- | --- | --- | --- |
| G-0268 | `autofill_presence` | ok | ok | ok | ok | ok | não |
| G-0269 | `password_entries` | ok | ok | ok | ok | ok | não |
| G-0270 | `encrypted_credential_stores` | ok | ok | ok | ok | ok | não |
| G-0271 | `portable_profiles` | ok | ok | ok | ok | ok | não |
| G-0272 | `session_files` | ok | ok | ok | ok | ok | não |
| G-0273 | `synced_session_metadata` | ok | ok | ok | ok | ok | não |
| G-0274 | `web_data_schema` | ok | ok | ok | ok | ok | não |
| G-0275 | `import_browser_diagnostics` | ok | ok | ok | ok | **corrigido** | **sim** |
| G-0276 | `favicon_origins` | ok | ok | ok | ok | **corrigido** | **sim** |
| G-0277 | `compare_favicon_inventories` | ok | ok | ok | ok | ok | não |
| G-0278 | `profile_integrity` | ok | ok | ok | ok | ok | não |
| G-0279 | `schema_migrations` | ok | ok | ok | ok | ok | não |
| G-0280 | `wal_shm_state` | ok | ok | ok | ok | ok | não |
| G-0281 | `browser_update_history` | ok | ok | ok | ok | ok | não |
| G-0282 | `protocol_handlers` | ok | ok | ok | ok | ok | não |
| G-0283 | `vpn_config_profile` | ok | ok | ok | ok | **corrigido** | **sim** |
| G-0284 | `vpn_connection_logs` | ok | ok | ok | ok | ok | não |

## Lacunas corrigidas

1. **G-0276 — credenciais em origens de favicon.** `_origin()` devolvia
   `scheme://netloc`; como `netloc` inclui `usuario:senha@`, uma `page_url` com
   autenticação básica publicava a senha no inventário. Agora a origem é
   `scheme://host[:port]` (IPv6 entre colchetes), com userinfo, caminho e query
   descartados.
2. **G-0283 — diretivas secretas de VPN vazavam.** `_normalise_field()`
   remove `_`/`-`, mas `_SECRET_KEYS` usava underscores; assim
   `auth-user-pass`, `http-proxy-user`, `http-proxy-pass`, `remote-cert-tls`,
   `tls-crypt-v1` e `pkcs12` nunca casavam e seus valores iam para `settings`
   com `redacted_fields` vazio. Criado `_SECRET_DIRECTIVES` canônico a partir
   de `_SECRET_KEYS | _SECRET_BLOCKS`, usado nos dois ramos do parser
   (`=` e separado por espaço). Metadados públicos (remotos, DNS, rotas,
   endpoints, IPs permitidos, chaves públicas presentes) permanecem intactos.
3. **G-0275 — whitelist de diagnósticos inconsistente.** O ramo texto aceitava
   valores com `/` ou `\` sob chaves permitidas (por exemplo
   `Version: /home/alice/...`), enquanto o ramo JSON já os rejeitava. Agora
   ambos aplicam o mesmo filtro, além da rejeição de `@` e de valores longos.

## Testes de regressão

Arquivo novo: `tests/test_w10_gap_06b.py` (4 testes).

- `test_g0276_favicon_origins_discard_userinfo` — origem sem userinfo,
  nenhum segredo no dump, banco inalterado e nenhum sidecar criado.
- `test_g0283_vpn_identity_directives_are_redacted` — diretivas redacionadas,
  nenhum valor secreto no dump, metadados esperados preservados.
- `test_g0283_public_metadata_is_still_reported` — WireGuard continua
  informando chaves públicas, endpoint, DNS e AllowedIPs.
- `test_g0275_diagnostic_path_values_are_not_published` — caminhos não são
  publicados em relatórios de texto nem JSON; campos técnicos seguem válidos.

Comando executado (somente testes afetados):

```sh
python3 -m unittest tests.test_w3_06b tests.test_w10_gap_06b -v
```

Resultado: **25 testes, 0 falhas** (21 originais + 4 de regressão). A suíte
completa não foi executada.

## Arquivos alterados

- `garbage_intel/browser_profile_artifacts.py` — três correções cirurgicais.
- `tests/test_w10_gap_06b.py` — novo arquivo de regressão.
- `docs/W10_GAP_06B.md` — este documento.
