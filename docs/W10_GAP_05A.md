# W10 — fechamento de lacunas do bloco G-0201..G-0225 (W3-05A)

Branch: `orchestration/w10-w3-05a`. Base: `9105383db004739b5937dcc0fcab69a887e0d873`
(`orchestration/wave-3`). Referência: `orchestration/w3-05a`
(`06b1b00`), lida via `git show orchestration/w3-05a:...`.

Antes da alteração, os seis arquivos do bloco estavam **idênticos** entre
`HEAD`, `orchestration/wave-3` e `orchestration/w3-05a`
(`docs/W3_05A.md`, `garbage_intel/macos_forensics_extra.py`,
`tests/test_w3_05a.py`, `docs/MACOS_ARTIFACTS.md`,
`garbage_intel/macos_artifacts.py`, `tests/test_macos_artifacts.py`). As
lacunas abaixo são, portanto, do próprio bloco — não divergência de merge.
Nenhum módulo foi duplicado: G-0201..G-0203 continuam em
`garbage_intel/macos_artifacts.py`; G-0204..G-0225 continuam em
`garbage_intel/macos_forensics_extra.py`. Não houve merge e nenhum documento
protegido (README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/
DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado.

## Método

Para cada ID foram conferidos: (a) implementação, (b) documentação em
`docs/W3_05A.md` ou `docs/MACOS_ARTIFACTS.md`, (c) teste nominal em
`tests/test_w3_05a.py` ou `tests/test_macos_artifacts.py`, (d) fronteira
offline (somente biblioteca padrão, sem rede, subprocesso, escrita em disco ou
execução de amostra; SQLite aberto como `mode=ro&immutable=1`) e (e) os
não-objetivos — sem pessoas, somente evidência exportada, nenhum veredito
reavaliado e nenhum material criptográfico acessado.

## Matriz por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0201 | `parse_log_export`, `group_by_subsystem`, `summarize_subsystems` | `MACOS_ARTIFACTS.md` | `test_macos_artifacts.py` | ok | timestamps preservados | OK |
| G-0202 | `parse_logarchive_plist`, `read_logarchive_metadata` | idem | idem | ok | datas UTC com `Z`, sem fuso local | OK |
| G-0203 | `decode_flags`, `parse_fsevents`, `directory_changes` | idem | idem | ok | flags canônicas, sem reconstrução de renomes | OK |
| G-0204 | `correlate_fsevents` | `W3_05A.md` | `test_w3_05a.py` | ok | imagem nunca aberta; home reduzida | OK |
| G-0205 | `inspect_spotlight_store` | idem | idem | ok | nenhum valor de linha lido | OK |
| G-0206 | `extract_spotlight_attributes` | idem | idem | ok | `kMDItemTextContent` recusado; `content_indexed=False` | OK |
| G-0207 | `parse_quarantine_attribute`, `parse_quarantine_events` | idem | idem | ok | nenhuma correlação de contas | OK |
| G-0208 | `parse_launch_item`, `read_launch_items` | idem | idem | ok | plist nunca executado | OK |
| G-0209 | `compare_launch_items` | idem | idem | ok | items enviados pelo chamador vazavam `/Users/...` | **corrigido** |
| G-0210 | `parse_pkg_install_log` | idem | idem | ok | somente log exportado | OK |
| G-0211 | `parse_pkg_receipts` | idem | idem | ok | paths absolutos declarados | OK |
| G-0212 | `parse_gatekeeper_assessment` | idem | idem | ok | `re_evaluated=False` | OK |
| G-0213 | `parse_notarization_report` | idem | idem | ok | `network_used=False` | OK |
| G-0214 | `parse_timemachine_metadata` | idem | idem | ok | datas preservadas | OK |
| G-0215 | `compare_tm_snapshots` | idem | idem | ok | diff declarativo, sem IO de snapshot | OK |
| G-0216 | `parse_plist_document` | idem | idem | ok | `raw_values` corrompido em `<true/>`/`<false/>` | **corrigido** |
| G-0217 | `inspect_sqlite_artifacts` | idem | idem | ok | somente cabeçalho, nenhuma conexão | OK |
| G-0218 | `parse_extension_log` | idem | idem | ok | estado informado, não reavaliado | OK |
| G-0219 | `inventory_configuration_profiles` | idem | idem | ok | valores de `PayloadContent` nunca emitidos | OK |
| G-0220 | `compare_filevault_policies` | idem | idem | ok | material criptográfico excluído | OK |
| G-0221 | `read_filevault_status` | idem | idem | ok | `crypto_material_accessed=False`, mas valor vazava em linha composta | **corrigido** |
| G-0222 | `parse_system_profiler_report` | idem | idem | ok | chaves de usuário em `ignored_keys` | OK |
| G-0223 | `group_crash_reports` | idem | idem | ok | agrupamento sem identificar pessoa | OK |
| G-0224 | `analyze_diagnostic_reports` | idem | idem | ok | resumo sem autoria | OK |
| G-0225 | `parse_softwareupdate_log` | idem | idem | ok | catálogo preservado, nenhum download | OK |

## Lacunas confirmadas e correções

1. **G-0209 — diff de launch items devolvia dados brutos do chamador.**
   `compare_launch_items()` aceita listas de items de snapshots anteriores e
   copiava cada mapping sem sanitização. Um item com
   `program_arguments: ["/Users/alice/tool"]` reaparecia em `added`/`changed`
   com o diretório home, contrariando o limite comum "sem pessoas" de
   `docs/W3_05A.md`. `_redact_text_tree()` agora copia a árvore recursivamente
   e aplica `_safe_text()` a todas as strings antes do diff; a API e o formato
   de retorno não mudam (items vindos de `read_launch_items()` já eram
   redutados). Regressão: `test_g0209_diff_redacts_caller_supplied_home_paths`.
2. **G-0216 — `raw_values` corrompido e booleans ausentes.**
   O regex único exigia `</tag>` para todos os escalares XML. Como `<true/>`
   e `<false/>` são auto-fechadas, a expressão avançava até um valor posterior
   e capturava uma chave composta (por exemplo
   `"Enabled</key><true/><key>Disabled</key><false/><key>Count"`), além de
   não registrar aviso de chave duplicada booleana. `_xml_scalar_values()`
   separa as duas formas, preserva a ordem do documento e limita a captura da
   chave a `[^<]*?`. `raw_values` agora traz
   `{"type": "true", "text": "true"}` (e o correspondente `false`) e os
   duplicados são avisados. Regressões:
   `test_g0216_boolean_scalars_keep_original_text_without_corruption` e
   `test_g0216_duplicate_boolean_keys_are_warned`.
3. **G-0221 — vazamento de credencial em linha composta.**
   `read_filevault_status()` considerava apenas o primeiro `:` da linha. Em
   `"Decrypting: 42% RecoveryKey: ABCDEF"` a chave vista era `Decrypting`,
   então o valor de `RecoveryKey` era publicado em `reported` — violando o
   não-objetivo "valores sob chaves com aparência de credencial são
   descartados". `_redact_inline_credentials()` localiza todos os pares
   `chave: valor`, redacta cada valor e mantém os campos não sensíveis; o
   estado e o percentual continuam sendo inferidos do texto restante.
   Regressão: `test_g0221_every_credential_pair_on_a_line_is_redacted`.
4. **Dimensões de auditoria sem regressão automatizada.** Os suítes originais
   testavam os parsers, mas não garantiam cobertura documental por ID,
   fronteira offline por AST, não duplicação entre os dois módulos e um
   não-objetivo verificável por ID. `tests/test_w3_05a_gaps.py` cobre essas
   quatro dimensões.

## Hipóteses refutadas (sem alteração)

- G-0201/G-0203: formato detectado por registro, `UNKNOWN_SUBSYSTEM`
  determinístico, cópia dos eventos e flags de item com `ItemCloned` já
  incluída em `_ITEM_MARKER_MASK`.
- G-0202/G-0216: plist binário não tem texto-fonte; `raw_values` vazio é
  intencional, e datas plist são `Z` sem conversão para fuso local.
- G-0204/G-0205/G-0217: nenhuma imagem, linha de banco ou conexão de banco é
  aberta; `inspect_spotlight_store` lê só esquema e `COUNT(*)` limitado.
- G-0210/G-0218/G-0225: `by_result`/`by_state` ordenados; entradas
  incompreendidas viram `skipped`/`warnings`, nunca erro silencioso.
- G-0212/G-0213/G-0220/G-0221: os marcadores `re_evaluated`, `network_used` e
  `crypto_material_accessed` permanecem `False`; nenhuma assinatura,
  notarização ou chave é reavaliada.
- G-0223/G-0224: agrupamento e resumo usam somente bundle/versão, bug type,
  motivo de término e versão do SO fornecidos; nenhuma autoria é inferida.
- Não-objetivos gerais: os dois módulos importam apenas biblioteca padrão,
  não chamam rede/subprocesso, não gravam arquivos e não executam amostras.

## Testes de regressão

Novo arquivo: `tests/test_w3_05a_gaps.py` (15 testes). Verifica cobertura dos
25 IDs na documentação, marcação explícita de G-0201..G-0203 como já
implementadas, ausência de duplicação entre os dois módulos, imports e chamadas
permitidos por AST, sentineles de não-objetivo, ausência de dados pessoais ou
segredos nas saídas e os três casos corrigidos.

Comando executado (somente suítes afetadas):

```sh
python3 -m unittest tests.test_macos_artifacts tests.test_w3_05a tests.test_w3_05a_gaps -v
```

Resultado: **51 testes, OK** (36 pré-existentes + 15 de regressão), sem rede,
sem artefatos reais e sem gravação de evidência.

`docs/W3_05A.md` teve apenas a seção de verificação atualizada para citar o
módulo de regressão e a nova contagem.
