# Debug forense B — browser / mobile / pdf / bagit

Escopo: `garbage_intel/browser_artifacts.py`, `mobile_artifacts.py`,
`pdf_revisions.py`, `bagit.py`, testes e docs correspondentes. Sem dependências,
rede, amostras reais ou dados de pessoas. Foram encontrados **2 bugs reais**;
os módulos de navegador e móvel foram revisados sem achado confirmado (detalhes
abaixo).

| # | Bug | Severidade | Reprodução mínima | Causa | Correção | Teste de regressão | Arquivos |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Xref stream com `/Predictor 2` (TIFF) era decodificado como PNG: linhas deslocadas, entradas vazias e `valid=True` (falso negativo silencioso em revisão forense) | **Alta** | PDF sintético com xref stream `/Filter /FlateDecode /DecodeParms <</Predictor 2 /Columns 5>>`, dados com differencing TIFF; `list_revisions()` devolvia `object_ids=[]`, `issues=[]`, `valid=True` | `_undo_predictor` só rejeitava `predictor > 15`; valores 2–9 caíam no laço PNG que consome 1 byte de filtro por linha | Aceitar somente `Predictor == 1` (sem preditor) ou 10–15; demais valores geram `issues: "unsupported xref stream predictor"` (a revisão passa a `valid=False`) e não são decodificados; limite documentado em `_LIMITATIONS` e no doc | `tests.test_pdf_revisions.PdfRevisionTests.test_tiff_predictor_is_reported_instead_of_silently_misdecoded` — falha no código antigo, passa no novo | `garbage_intel/pdf_revisions.py`, `tests/test_pdf_revisions.py`, `docs/PDF_REVISIONS.md` |
| 2 | `create_bag` aceitava nome de arquivo com `\n`/`\r` e reportava `valid=True`, mas o manifest quebrava em duas linhas e `verify_bag` rejeitava o bag (SAZ: pacote "válido" que não pode ser aceito) | **Média** | Criar `source/bad\nname.txt`, chamar `create_bag()` → sucesso; `manifest-sha256.txt` contém `digest  data/bad` + linha órfã `name.txt`; `verify_bag()` → `INVALID_MANIFEST_LINE`, `missing` | `_CONTROL = [\x00-\x08\x0b\x0c\x0e-\x1f\x7f]` exclui deliberadamente tab/CR/LF (necessário em valores de tag e URLs), e era reusado em `_validate_path_text` para caminhos de manifest/fetch | Novo `_PATH_CONTROL = [\x00-\x1f\x7f]` usado apenas em `_validate_path_text`, antes de qualquer escrita; caminhos com tab/CR/LF agora geram `BagItError` e nenhum bag é criado; doc esclarece o motivo | `tests.test_bagit.BagItTests.test_create_refuses_filenames_that_break_manifest_lines` — falha no código antigo, passa no novo | `garbage_intel/bagit.py`, `tests/test_bagit.py`, `docs/BAGIT.md` |

## Verificado sem bug confirmado

- **`browser_artifacts.py`**: conexão `mode=ro&immutable=1` + `query_only` (teste de
  bytes/hash/`mtime`/ausência de sidecars já existente); paths com `?`, `#`, `%`,
  `%20`, espaço abrem corretamente via `Path.as_uri()`; conversões Chromium
  (1601, µs) e Firefox (1970, µs/s), incluindo nulos, negativos e overflow,
  retornam `""` conforme doc; `_transition` mascara corretamente o tipo base
  (`& 0x0F`); `_check_limit`, detecção de schema e ambiguidade, e fallback
  `urls`/`moz_places` quando não há visitas, todos coerentes com
  `docs/BROWSER_ARTIFACTS.md`. Nenhuma escrita na origem reproduzida.
- **`mobile_artifacts.py`**: `_safe_member` rejeita travessia, absolutos, UNC,
  drive, `..`, componentes vazios e controles; só o diretório central do ZIP é
  lido; `parse_dumpsys` descarta seções sensíveis e redacta chaves sensíveis
  (o teste serializa o resultado e procura os segredos sintéticos);
  `parse_pm_packages` valida nomes, deduplica permissões e respeita os limites
  `MAX_*`. Fuzz sintético dos testes não produziu exceção nem vazamento.
- **`pdf_revisions.py`** (demais pontos): xref clássica com subsections e contagens
  erradas, offsets corrigidos em ±32, cadeia `/Prev`, `/XRefStm` híbrido,
  `/Index`, tipo de entrada 0/1/2, ASCIIHex/ASCII85, filtros não suportados e
  limites (256/64/200000/8MiB/1MiB/1000) — todos alinhados ao doc. A dedupe de
  revisões por offset de seção (`found[key]`) é intencional para marcadores
  redundantes que apontam à mesma xref; não foi alterada.
- **`bagit.py`** (demais pontos): manifestos SHA-256/SHA-512, inconsistência,
  duplicatas, arquivos faltando/extra, corrupção de hash, `fetch.txt` nunca
  seguido, symlinks, `..`/absolutos/percent-encoding, `%` em nomes de arquivo e
  imutabilidade da origem — todos cobertos e coerentes com `docs/BAGIT.md`.

## Validação

Somente os quatro módulos foram testados:

```
python3 -m unittest tests.test_browser_artifacts tests.test_mobile_artifacts \
    tests.test_pdf_revisions tests.test_bagit
# Ran 53 tests — OK
```
