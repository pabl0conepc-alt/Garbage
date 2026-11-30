# Fechamento de lacunas W10 — bloco G-0351..G-0375 (wave-3)

Auditoria por ID de implementação, documentação, teste, offline e
não-objetivos. Baseline conferida com `git show orchestration/w3-08a:` para
`garbage_intel/document_containers.py`, `tests/test_w3_08a.py` e
`docs/W3_08A.md`: os três arquivos eram byte-idênticos ao HEAD deste worktree
(sha256 `a319fd1f…`, `a088a85d…`, `3768f050…`). Nenhum módulo foi duplicado:
as correções ficaram no módulo já existente.

## Verificação por ID

Legenda: **I** implementação, **D** documentação, **T** teste, **O** offline
(sem rede, sem escrita em disco, somente stdlib), **N** não-objetivos (sem
execução de código/ações, sem extração, sem verificação criptográfica, sem
reconstrução de identidade de pessoas).

| ID | I | D | T | O | N | Observação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0351 | OK | OK (`PDF_REVISIONS.md`) | OK (`test_pdf_revisions`) | OK | OK | `pdf_revisions.list_revisions`, xref clássica/stream |
| G-0352 | OK | OK | OK | OK | OK | Cadeia incremental; bytes de entrada intactos |
| G-0353 | OK | OK | OK | OK | OK | `diff_revisions` (adicionados/removidos/alterados) |
| G-0354 | OK | OK | OK | OK | OK | **Lacuna corrigida**: sem xref válida, nenhum órfão afirmado |
| G-0355 | OK | OK | OK | OK | OK | `triggered=false`; JS apenas tamanho + SHA-256 |
| G-0356 | OK | OK | OK | OK | OK | Nomes técnicos/tipos; valores de campo omitidos |
| G-0357 | OK | OK | OK | OK | OK | `rendered=false`; raiz XML + hash do packet |
| G-0358 | OK | OK | OK | OK | OK | **Lacuna corrigida**: o intervalo excluído deve conter o `/Contents` |
| G-0359 | OK | OK | OK | OK | OK | Cadeia por DN; sem verificação criptográfica |
| G-0360 | OK | OK | OK | OK | OK | `/M` × `signingTime` × `genTime`, tolerância de 60 s |
| G-0361 | OK | OK | OK | OK | OK | Hash dos bytes brutos; `extracted_to_disk=false` |
| G-0362 | OK | OK | OK | OK | OK | Marcadores apenas listados; nada é aberto |
| G-0363 | OK | OK | OK | OK | OK | OCGs por nome técnico |
| G-0364 | OK | OK | OK | OK | OK | `subset` inferido de `+`; sem busca de fonte |
| G-0365 | OK | OK | OK | OK | OK | Indícios estruturais, não intenção |
| G-0366 | OK | OK | OK | OK | OK | Árvore limitada por profundidade/nós, ciclos cortados |
| G-0367 | OK | OK | OK | OK | OK | `/Author` e `dc:creator` ignorados |
| G-0368 | OK | OK | OK | OK | OK | **Lacuna corrigida**: divergência de MIME/extensão em OOXML/ODF/EPUB |
| G-0369 | OK | OK | OK | OK | OK | `accessed_targets=false` |
| G-0370 | OK | OK | OK | OK | OK | `authors_reconstructed=false` |
| G-0371 | OK | OK | OK | OK | OK | `accessed=false`; nenhum URL/UNC buscado |
| G-0372 | OK | OK | OK | OK | OK | OLE não decodificado nem executado |
| G-0373 | OK | OK | OK | OK | OK | `cryptographically_verified=false` |
| G-0374 | OK | OK | OK | OK | OK | **Lacuna corrigida**: `mimetype` comprimido invalida o pacote |
| G-0375 | OK | OK | OK | OK | OK | Manifest × entradas ZIP; exclusões documentadas |

## Lacunas fechadas

1. **G-0354** (`pdf_orphan_objects`): com objetos físicos mas sem cadeia de
   xref, `live` ficava vazio e todos os objetos eram devolvidos como órfãos,
   contradizendo a própria limitação publicada. Agora `orphan_objects` fica
   vazio quando `final_xref_found=false`, com aviso em `issues`.
   Regressão: `test_physical_objects_are_not_called_orphans_without_xref`.
2. **G-0358** (`pdf_signatures`): a validação aceitava qualquer `<...>` no
   intervalo excluído (um dicionário `<< >>`, por exemplo). Agora exige que o
   prefixo/sufixo hexadecimal de `/Contents` esteja nesse intervalo, tolerando
   espaços entre dígitos.
   Regressão: `test_byte_range_gap_must_contain_contents_not_any_dictionary`.
3. **G-0368** (`classify_bytes`): a isenção para `ooxml`/`odf`/`epub` era
   aplicada com base apenas no MIME detectado, silenciando qualquer
   divergência de MIME declarado ou de extensão (`text/plain`, `.ods` etc.).
   Agora a isenção cobre somente o MIME genérico OOXML × seus MIME types
   específicos; ODF/EPUB exigem correspondência exata.
   Regressões: `test_ooxml_declaration_and_extension_mismatches_are_reported`,
   `test_odf_media_type_mismatch_is_reported`,
   `test_specific_ooxml_declaration_stays_consistent`.
4. **G-0374** (`odf_package_checks`): `mimetype_stored=false` era informado mas
   não participava de `valid`. Agora `mimetype` comprimido gera issue e
   invalida o pacote, conforme a documentação.
   Regressão: `test_compressed_mimetype_invalidates_package`.

`docs/W3_08A.md` teve apenas a contagem de testes atualizada (27 → 33) e os
casos de regressão listados. Nenhum dos documentos vetados foi alterado.

## Testes

```sh
python3 -m unittest tests.test_w3_08a tests.test_pdf_revisions -v
```

48 testes, 0 falhas, 0 erros (33 em `test_w3_08a`, 15 em `test_pdf_revisions`).
Apenas os testes afetados pelo bloco foram executados.

Commit: `ver git log -1 --format=%H` (hash também reportado no fechamento).
