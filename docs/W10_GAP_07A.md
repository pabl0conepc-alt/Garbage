# W10-GAP-07A — fechamento de lacunas G-0301..G-0325 (wave-3)

Escopo: verificação por ID do bloco de dispositivos móveis já incorporado em
`orchestration/wave-3`. Fontes comparadas com `git show orchestration/w3-07a:...`
(`docs/W3_07A.md`, `garbage_intel/mobile_diagnostics.py`, `tests/test_w3_07a.py`):
os três arquivos estavam idênticos aos da origem, ou seja, nada foi perdido nos
merges. As lacunas abaixo eram defeitos de comportamento/robustez, não perda de
código. Nenhum módulo foi duplicado.

## Verificação por ID

`I` = implementação, `D` = documento, `T` = teste, `O` = offline/somente leitura,
`N` = não-objetivos (sem descriptografia, extração, escrita, rede ou dados pessoais).

| ID | I | D | T | O | N | Onde |
| --- | --- | --- | --- | --- | --- | --- |
| G-0301 | ok | ok | ok | ok | ok | `mobile_artifacts.py` / `docs/MOBILE_ARTIFACTS.md` / `test_mobile_artifacts.py` |
| G-0302 | ok | ok | ok | ok | ok | idem |
| G-0303 | ok | ok | ok | ok | ok | idem |
| G-0304 | ok | ok | ok | ok | ok | `mobile_diagnostics.py` / `docs/W3_07A.md` / `test_w3_07a.py` |
| G-0305 | ok | ok | ok | ok | ok | idem |
| G-0306 | ok | ok | ok | ok | ok | idem |
| G-0307 | ok | ok | ok | ok | ok | idem |
| G-0308 | ok | ok | ok | ok | ok | idem |
| G-0309 | ok | ok | ok | ok | ok | idem |
| G-0310 | ok | ok | ok | ok | ok | idem |
| G-0311 | **corrigido** | ok | **reforçado** | ok | ok | idem |
| G-0312 | **corrigido** | ok | **reforçado** | ok | ok | idem |
| G-0313 | ok | ok | ok | ok | ok | idem |
| G-0314 | ok | ok | ok | ok | ok | idem |
| G-0315 | ok | ok | ok | ok | ok | idem |
| G-0316 | ok | ok | ok | ok | ok | idem |
| G-0317 | ok | ok | ok | ok | ok | idem |
| G-0318 | ok | ok | ok | ok | ok | idem |
| G-0319 | ok | ok | ok | ok | ok | idem |
| G-0320 | ok | ok | ok | ok | ok | idem |
| G-0321 | ok | ok | ok | ok | ok | idem |
| G-0322 | **corrigido** | ok | **reforçado** | ok | ok | idem |
| G-0323 | **corrigido** | ok | **reforçado** | ok | ok | idem |
| G-0324 | ok | ok | ok | ok | ok | idem (já reportava `integrity=failed`) |
| G-0325 | **corrigido** | ok | **reforçado** | ok | ok | idem |

Evidência comum de `O`/`N`: apenas biblioteca padrão (sem `socket`, `urllib`,
`http` ou `subprocess`); ZIP/tar lidos só pelo cabeçalho, sem extração;
`Manifest.db` via URI SQLite `mode=ro` + `query_only=ON`, sem `relativePath` nem
descrição de domínio; `DOCTYPE` recusado; nomes de membro inseguros rejeitados;
redação de e-mail/telefone/coordenada/IPv4/MAC/IMEI/diretório pessoal; chaves
privadas ignoradas; AXML binário marcado `supported=False`; limites fixos com
`truncated`/`ValidationError`. Nenhum teste grava fora de diretórios temporários.

## Lacunas encontradas e correções

1. **G-0311 / G-0312 — fingerprint de relatório de texto nunca extraído.**
   `_FINGERPRINT_LINE` era reatribuído no nível do módulo pelo regex de
   certificados (G-0314), que somava todos os casos em tempo de execução.
   `parse_android_crash_report()` devolvia `fingerprint=None` e `group_crashes()`
   agrupava relatórios textuais como `unknown`, contrariando `docs/W3_07A.md`.
   Correção: rename do regex de certificado para `_CERT_FINGERPRINT_LINE`
   (mantido o uso em `audit_certificate_inventory`). Nenhuma nova função ou
   módulo criado.
2. **G-0322 / G-0323 / G-0325 — `Manifest.db` malformado vazava exceção bruta.**
   Um banco sem a tabela `Files` fazia `sqlite3.OperationalError` escapar em vez
   de degradar para contagens zero/aviso. Correção: helper interno único
   `_query_rows()` (compartilhado, sem duplicação) usado por `_manifest_summary`,
   `find_encrypted_backup_items` e `catalog_backup_domains`; G-0322 passa a
   avisar em `warnings`, G-0323/G-0325 devolvem zero, e G-0324 continua reportando
   `integrity=failed`.
3. **Documentação — comportamento acima não estava declarado.** Acrescentado
   bullet em `docs/W3_07A.md` (`Limitações documentadas`).

## Testes de regressão

- `tests/test_w3_07a.py::AndroidLogTests::test_crash_fingerprint_from_text_is_used_for_grouping`
  (G-0311 + G-0312): fingerprint extraído do texto e agrupamento por fingerprint
  + versão da aplicação.
- `tests/test_w3_07a.py::SysdiagnoseAndIosTests::test_malformed_manifest_db_degrades_without_raw_sqlite_error`
  (G-0322 + G-0323 + G-0325 + G-0324): esquema ausente sem exceção SQLite.

Documentos proibidos não foram editados; `api.py`, `web/`, `db.py` e a API pública
permanecem intocados.

## Execução (somente testes afetados)

```
python3 -m unittest discover -s tests -p 'test_w3_07a.py' -v      # 29 testes, OK
python3 -m unittest discover -s tests -p 'test_mobile_artifacts.py'  # 10 testes, OK
```
