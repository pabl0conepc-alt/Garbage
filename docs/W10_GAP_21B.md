# W10 — fechamento de lacunas G-1018..G-1034 (wave-3 / 21b)

Branch `orchestration/w10-w3-21b`, base `orchestration/wave-3` @ `9105383`.
Escopo: bloco 21b (governança de dados local) do catálogo. Para cada ID foram
conferidos **(a)** implementação, **(b)** documento/docstring, **(c)** teste,
**(d)** comportamento offline e **(e)** não-objetivos (sem enriquecimento,
identificação de pessoas, rede, banco, rotas/UI ou alteração de APIs existentes).

Referência canônica: `git show orchestration/w3-21b:docs/W3_21B.md`,
`git show orchestration/w3-21b:garbage_intel/data_governance.py` e
`git show orchestration/w3-21b:tests/test_w3_21b.py`.

## Diagnóstico

O merge `271456a` absorveu o bloco 21b no módulo unificado
`garbage_intel/data_governance.py` (que também abriga 21a). Comparação
normalizada (renomes de colisão `_text__w3_21b` / `_canonical__w3_21b`,
constantes movidas para o topo) confirma que as 13 ideias e os 4 IDs pulados
sobreviveram ao merge: **nenhum módulo foi duplicado e nenhum símbolo público
foi removido**. Doc e suíte originais estavam idênticos à referência. As lacunas
abaixo são divergências reais entre comportamento, doc e garantias de prova,
encontradas pela auditoria — não perda de merge.

## Verificação por ID

`I` = implementação, `D` = doc/docstring, `T` = teste, `O` = offline,
`N` = não-objetivos. IDs pulados são atendidos nos módulos de origem.

| ID | Símbolo | I | D | T | O | N |
| --- | --- | --- | --- | --- | --- | --- |
| G-1018 | `require_import_justification`, `find_sensitive_fields`, `justification_required` | ok | ok | ok | ok | ok |
| G-1019 | `CacheExpiryPolicy`, `prune_expired_cache` | **lacuna 4** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-1020 | `deletion_audit.purge_investigation_caches` | ok (pulado) | ok | ok (outro módulo) | ok | ok |
| G-1021 | `deletion_audit.deletion_report` | ok (pulado) | ok | ok (outro módulo) | ok | ok |
| G-1022 | `build_case_inventory` | ok | ok | ok | ok | ok |
| G-1023 | `RetentionPolicy` | **lacuna 5** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-1024 | `retention_alerts`, `retention_summary` | **lacuna 3** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-1025 | `find_temp_files`, `secure_cleanup` | ok | ok | ok | ok | ok |
| G-1026 | `redaction.sanitize_log` | ok (pulado) | ok | ok (outro módulo) | ok | ok |
| G-1027 | `redaction.mask_error` | ok (pulado) | ok | ok (outro módulo) | ok | ok |
| G-1028 | `scan_config_for_secrets` | **lacuna 1** (fechada) | ok | ok (amplificado) | ok | ok |
| G-1029 | `SecretFinding.as_dict`, `preview_secret_findings` | ok | ok | ok | ok | ok |
| G-1030 | `LocalKeyVault`, `keyring_available` | ok | ok | ok | ok | ok |
| G-1031 | `LocalKeyVault.unlock` / `.lock` | ok | ok | ok | ok | ok |
| G-1032 | `LocalKeyVault.rotate_key` | ok | ok | ok | ok | ok |
| G-1033 | `CredentialMetadata`, `LocalKeyVault.list_credentials` | **lacuna 2** (fechada) | ok (atualizada) | ok (amplificado) | ok | ok |
| G-1034 | `LocalKeyVault.delete_all_credentials` | ok | ok | ok | ok | ok |

## Lacunas corrigidas

1. **G-1028 (implementação)** — `vendor_token` aceitava apenas separador `-`,
   deixando fora tokens reais com `_` (`ghp_…` do GitHub, `sk_live_…` da Stripe)
   quando não havia uma atribuição rotulada. O próprio G-1018 já reconhece
   `[-_]` para api tokens. Regex passa a usar `[-_]`; nenhum valor é exposto
   (`fingerprint`, `masked()` e prévia continuam sem o segredo).
2. **G-1033 (implementação)** — `LocalKeyVault.set_key()` em um provedor já
   existente resetava `rotation_count` para 0 e apagava `rotated_at` e
   `previous_fingerprint`. Após `set_key → rotate_key → set_key`, o histórico de
   rotações desaparecia. Agora o `set_key` preserva `created_at` e metadados de
   rotação; `rotate_key` continua sendo a única operação que incrementa o
   contador e registra a impressão anterior.
3. **G-1024 (implementação)** — `retention_summary()` derivava `critical` de
   `retention_alerts()`, cujo `limit` padrão é 500. Com 600 registros vencidos,
   o resumo reportava `overdue=600` e `critical=500`. A contagem agora é feita
   no mesmo laço dos totais, com a mesma regra de severidade, sem limite.
4. **G-1019 (prova)** — `prune_expired_cache()` calculava `expired_digest`
   somente sobre as primeiras `limit` entradas expiradas. Um resultado
   truncado tinha digest diferente de uma execução completa sobre os mesmos
   dados. O digest passa a cobrir todas as entradas expiradas; apenas a tupla
   `expired` é limitada e `truncated` continua sinalizando o corte.
5. **G-1023 (exportação)** — `RetentionPolicy` é documentada, usada no exemplo
   de `docs/W3_21B.md` e em `retention_summary()`, mas faltava em `__all__`
   (inclusive na versão canônica `orchestration/w3-21b`). Agora é exportada,
   junto com os demais símbolos públicos do bloco.

`docs/W3_21B.md` foi ajustado para 28 testes e para descrever os quatro
comportamentos corrigidos. Nenhum documento proibido
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/INSTALLATION/
PLANO_OSINT_CSINT/DEVELOPMENT_STATUS) foi alterado.

## Offline e não-objetivos

Varredura AST de `garbage_intel/data_governance.py` em
`tests/test_w10_gap_21b.py`: nenhum import de `socket`, `requests`,
`urllib.request`, `http.client`, `subprocess`, `ftplib`, `smtplib` ou
`asyncio`; nenhuma chamada a `urlopen`, `exec`, `eval`, `socket.*`,
`requests.*`, `urllib.request.*` ou `subprocess.*`. O `import keyring` ocorre
apenas dentro de `_keyring_store`/`_keyring_read`, após `find_spec` em
`keyring_available`; não há import de keyring no nível do módulo. O
`urllib.parse.urlsplit` presente no módulo pertence ao bloco 21a e é parsing
local, sem abertura de conexão. Arquivos são tocados apenas por `pathlib` e
`os.open/unlink/fchmod`, com substituição atômica e modo `0o600`.

Não há imports de `.api`, `.db`, `.intel_keys` ou `.web`, nem SQL/DDL, rotas ou
botões; nenhum módulo paralelo (`data_governance_21b.py`,
`data_governance_w3_21b.py`) foi criado. IDs pulados foram conferidos por
presença de símbolo e documento nos módulos de origem, sem executar suas suítes.

## Testes de regressão

`tests/test_w3_21b.py` (24 → 28), classe `GapClosureTests`:

- `test_vendor_token_with_underscore_separator` (G-1028)
- `test_set_key_preserves_rotation_history` (G-1033)
- `test_summary_counts_all_critical_records` (G-1024)
- `test_expired_digest_covers_truncated_entries` (G-1019)

`tests/test_w10_gap_21b.py` (5 testes) guarda: símbolos e `__all__` dos 13 IDs
(inclusive `RetentionPolicy`), presença dos 4 IDs pulados e de seus testes nos
módulos de origem, cobertura dos 17 IDs em doc e suíte, varredura AST
offline e não-objetivos/ausência de duplicação.

Execução isolada (somente suítes afetadas):

```
python -m unittest tests.test_w3_21b tests.test_w10_gap_21b
Ran 33 tests — OK
```

Hashes SHA-256 dos arquivos alterados (exceto este relatório):

```
364a4a14a691d966cbeb10d2006187c104fe0190b13d2791e2bac0f30ea48dab  garbage_intel/data_governance.py
5898d0eff46912c02cf8bca46024b02ad5348d1a41790a18148439678d7ad994  docs/W3_21B.md
26a61e37a500d4c680d6a6c1cc1dd867f3980623d299b284a1ed2860004db328  tests/test_w3_21b.py
d511254008a5c750eed1dbaed004369bfcd410d8f13297ff837d3713fb26d7ab  tests/test_w10_gap_21b.py
```

`api.py`, `web/`, `db.py`, `intel_keys.py` e demais módulos/testes não foram
tocados. Commit único, sem merge.
