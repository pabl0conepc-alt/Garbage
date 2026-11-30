# W4 AUDIT 01 — auditoria das branches W3-01a/01b/01c/02a/02b

Escopo: `git diff orchestration/wave-3..<branch>` e leitura direta do código nos worktrees das
branches. Base comum: `0af25b5`. Nenhum código de produção foi modificado.

## Resultado

**12 bugs** confirmados por reprodução: **3 altos, 5 médios, 4 baixos**
(w3-01a: 3; w3-01b: 2; w3-01c: 7; w3-02a/w3-02b: 0 — branches vazias, ver abaixo).

As três suítes específicas passam integralmente (54 + 28 + 28 = 110 testes OK),
portanto **nenhum dos bugs abaixo é detectado pelos testes existentes**.
Fuzz local (sem rede/dependências): 3000 entradas E01 e 6000 AFF4 mutadas; 20000 blobs DER.

## Tabela de bugs

| # | Bug | Sev. | Branch | Arquivo:linha | Repro | Sugestão |
|---|-----|------|--------|---------------|-------|----------|
| 1 | Porteiro G-0043 é burlado por *hardlink*: escrever via segundo caminho modifica os bytes do original, embora os paths sejam diferentes. | **Alta** | w3-01c | `garbage_intel/acquisition_ops.py:1284-1325` | `os.link(orig, alias)`; `assert_no_original_write(orig, alias, mode="write")` retorna `alias` sem erro (mesmo `st_ino` confirmado). | Comparar também `(st_dev, st_ino)` via `os.stat(..., follow_symlinks=True)` quando ambos existem; recusar escrita se o inode alvo for o do original. Documentar que hardlinks são bloqueados. |
| 2 | Verificador autônomo (`verify.py`) diverge de `verify_package()`: aceita arquivos extras, symlinks e caminhos absolutos no manifesto, retornando exit 0/`checked... 0 problem(s)` onde a API reporta `valid=False`. | **Alta** | w3-01c | `garbage_intel/acquisition_ops.py:2131-2194` (especialmente 2157-2191) | Criar pacote válido, acrescentar `malware.exe`: `verify_package` → `False`; `python3 verify.py` → exit `0`. Repetido com symlink e com entrada `path` absoluta. | Reimplementar o script com as mesmas regras da API: listar `os.walk` e marcar extras; rejeitar symlinks; rejeitar absolutos/travessia; validar `size_bytes`/`sha256` com tipos; comparar contagem de entradas processadas. |
| 3 | Allow-list de opções de montagem usa correspondência exata: `-o rw` e `RW` passam, gerando `allowed=True` com opção gravável no argv. | **Alta** | w3-01c | `garbage_intel/acquisition_ops.py:136-138,1444-1459` | `MountRequest(h,"imager",("--read-only","-o rw"),...)` → `authorize_mount(...).allowed == True`, `reasons == ()`; `render_mount_command` devolve `('imager','--read-only','-o rw','/mnt/case')`. | Normalizar opções antes de comparar (`casefold`, dividir tokens em espaço/`=`), detectar padrões `rw` em `-o ...`, e recusar múltiplas flags contraditórias; testar variantes ofuscadas. |
| 4 | `verify_package()` lê o manifesto através de symlink apontando para fora do pacote, sem `_file_in`; aceita manifesto externo como válido. | Média | w3-01c | `garbage_intel/acquisition_ops.py:2035-2041` | `os.symlink('/tmp/outside/manifest.json', root/'alt-manifest.json')`; `verify_package(root, manifest_name='alt-manifest.json')` → `valid=True`, `package_id` do arquivo externo. | Aplicar `_file_in(root, name)` (e checar `is_symlink()`) ao manifesto antes de `read_text`, ou documentar explicitamente que manifestos externos são permitidos. |
| 5 | `verify_package()` remove silenciosamente diretórios symlink do `os.walk` — conteúdo inocente ou hostil fora do pacote não é relatado como `unexpected` nem vira `issue`. | Média | w3-01c | `garbage_intel/acquisition_ops.py:2100-2105` | `os.symlink(outside_dir, root/'linked_dir')`; `verify_package(root)` → `valid=True`, `unexpected=()`, `issues=()`. | Registrar `issues.append("unexpected symlink dir: ...")` ao podar diretórios symlink, em vez de descartá-los sem rastro. |
| 6 | `build_mount_record()` não verifica se a ferramenta recebida é a autorizada: grava outra ferramenta/versão e argv divergentes da decisão. | Média | w3-01c | `garbage_intel/acquisition_ops.py:1502-1525` | Autorizar `imager` e chamar `build_mount_record(auth, req, ApprovedMountTool("othertool","9.9",...))` → `record.tool_name == 'othertool'`. | Validar `tool.name == authorization.tool_name == request.tool_name` e `tool.version == authorization.tool_version` antes de construir o registro. |
| 7 | `inspect_aff4()` converte apenas `BadZipFile/OSError/ValueError` na abertura; streams de componentes e leituras vazam `BadZipFile`, `NotImplementedError`, `ValueError`, `RuntimeError` crus, quebrando o contrato "erros de estrutura → ValidationError" do doc. | Média | w3-01a | `garbage_intel/forensic_acquisition.py:1418-1423,1443,1558` | Fuzz de 6000 mutações de um ZIP AFF4 válido: exceções não capturadas em 1422 (`zip_file.open`), 1423 (`stream.read`) e 1443 (`ZipFile(...)`), ex.: `NotImplementedError: zip file version 7.3`, `BadZipFile: Bad CRC-32`, `ValueError: negative seek value`. | Capturar `(zipfile.BadZipFile, NotImplementedError, ValueError, RuntimeError, OSError, EOFError)` em `_aff4_read`, na abertura e no loop de componentes, convertendo em `ValidationError` (ou em `reasons` para problemas de conteúdo). |
| 8 | `verify_detached_signature()` devolve `status="verified"` enquanto `valid=False` quando o registro não traz `manifest_sha256` (ou traz vazio) — o HMAC é verificável mas o status contradiz o resultado. | Média | w3-01b | `garbage_intel/acquisition_workflow.py:947-961` | `rec=detach_sign_manifest(m,key=...,signer=...)`; remover `manifest_sha256`; `verify_detached_signature(m, rec, key=...)` → `valid=False`, `status='verified'`, `issues=[]`. | Status `verified` só quando `signature_valid is True and declared == digest and not core_problem`; caso contrário `status='key_missing'` ou `'manifest_digest_missing'`/`'invalid'`. Adicionar issue explícito para digest ausente. |
| 9 | Vários `from_dict()` públicos lançam `KeyError`/`TypeError` em dicionários incompletos em vez de `ValidationError` (falha de contrato de erro; padrão também presente em `acquisition.py`, por isso baixo). | Baixa | w3-01a | `garbage_intel/forensic_acquisition.py:488,543,654,776,848,998,1155-1159,1216-1227` | `UnreadableSectors.from_dict({})` → `KeyError 'sector_bytes'`; `ImageSegment.from_dict({})` → `TypeError missing 5 required positional arguments`; `E01Metadata.from_dict({})` → `KeyError 'segments'`. | Exigir chaves obrigatórias explicitamente e levantar `ValidationError` (helper `_required(raw, key, label)`), como já faz `_object` para chaves desconhecidas. |
| 10 | `validate_image_size()` afirma "logical copy is smaller than the source capacity" mesmo quando a imagem lógica é **maior** que a capacidade declarada — razão fabricada/invertida no relatório. | Baixa | w3-01a | `garbage_intel/forensic_acquisition.py:377-380` | `validate_image_size(200, declared_size_bytes=150, kind='logical')` → `difference_bytes=50` e a razão diz "smaller". | Gerar a razão conforme o sinal de `observed - declared` (smaller/larger) e manter `status='not_applicable'` para lógico. |
| 11 | `update_media_checklist()` usa `json.loads(json.dumps(checklist))` e vaza `TypeError` cru para valores não serializáveis; inconsistentemente ignora itens não-dict ao calcular `known`. | Baixa | w3-01b | `garbage_intel/acquisition_workflow.py:1420-1441` | `c=build_media_checklist(); c['items'][0]['notes']=object(); update_media_checklist(c,{'power':'done'})` → `TypeError: Object of type object is not JSON serializable`. | Validar os itens com `_object`/`_text` antes de copiar, ou usar `copy.deepcopy` com validação explícita; capturar `(TypeError, ValueError)` e levantar `ValidationError`. |
| 12 | `human_bytes()` e `measured_rate()` são públicos e não têm testes diretos (cobertos apenas indiretamente por `render_storage_plan`/`estimate_duration`). | Baixa | w3-01c | `garbage_intel/acquisition_ops.py:300,383` | `grep` dos nomes em `tests/test_w3_01c.py` não encontra referência alguma. | Adicionar testes diretos de arredondamento/unidades de `human_bytes` e do peso por bytes/tempos de `measured_rate` (incluindo entradas inválidas). |

## Módulos/áreas sem bugs confirmados

- **`orchestration/w3-02a` e `orchestration/w3-02b`**: `git diff orchestration/wave-3..<branch>` está
  vazio; branches apontam para o mesmo commit da base (`0af25b5`). Não há módulos para auditar
  (nenhum bug, nenhum teste novo).
- Em `forensic_acquisition.py` (w3-01a): `inspect_e01()` — 3000 entradas mutadas sem exceção não
  capturada; `acquire_bitwise()`, `hash_stream()`, `hash_segments()`, `verify_block_hashes()`,
  `inspect_raw_segments()`, `rebuild_from_manifest()` e os round-trips de manifesto não apresentaram
  falhas além das listadas.
- Em `acquisition_workflow.py` (w3-01b): `parse_timestamp_token()`, `verify_timestamp_token()` e
  `_describe_chain()` — 20000 blobs aleatórios sem exceção escapada; `resume_plan()`,
  `build_block_map()`, `config_snapshot()/diff_config_snapshots()`, inventários e recibos
  (exceto o item 8) estão corretos.
- Em `acquisition_ops.py` (w3-01c): `plan_storage()`, `probe_volume_id()/check_destination()`,
  `DeduplicatedBlockStore`, `compare_image_blocks()`, `review_retention()/authorize_destruction()/
  check_destruction()`, `EvidenceLineage`, `preflight_image()/assert_parseable()`,
  `hash_readable()/compare_validation_streams()` e `build_export_receipt()/verify_export_receipt()`
  não mostraram defeitos nas verificações realizadas.

## Notas metodológicas

- Comandos-base: `git -C "/home/pablo/Documentos/Projeto Padrão/Garbage" diff orchestration/wave-3..orchestration/<branch>`
  e leitura nos worktrees `w3-01a`, `w3-01b`, `w3-01c`.
- Testes executados **apenas** das branches citadas: `python3 -m unittest tests.test_w3_01a`
  (54), `tests.test_w3_01b` (28), `tests.test_w3_01c` (28). A suíte completa não foi rodada.
- Comparação de padrões: `garbage_intel/acquisition.py`, `garbage_intel/partition_tables.py`,
  `garbage_intel/bagit.py`. O item 9 é atenuado porque `acquisition.py` apresenta a mesma falha
  (`AcquisitionSource.from_dict({})` → `TypeError`); os itens 1, 2, 3, 4, 5 e 8 são divergências
  reais em relação ao comportamento documentado.
- Sem rede, sem dependências de terceiros, sem modificações em código de produção e sem merge.
