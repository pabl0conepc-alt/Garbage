# W10_GAP_08B — fechamento de lacunas do bloco G-0376..G-0400

Verificação e fechamento de lacunas da faixa 08 da wave-3. Nenhum módulo foi
duplicado: os nove arquivos de `garbage_intel/container_formats/` e o teste
`tests/test_w3_08b.py` já existiam em `orchestration/w3-08b` e em
`orchestration/wave-3` (confirmado com `git show orchestration/w3-08b:...`);
as correções foram feitas nesses mesmos arquivos.

## Método

Para cada ID foram conferidos: (1) implementação, (2) documentação em
`docs/W3_08B.md`, (3) teste em `tests/test_w3_08b.py`, (4) execução offline e
(5) não-objetivos (somente leitura, nenhuma execução, nenhuma resolução
remota, nenhum dado pessoal emitido). O pacote usa apenas a biblioteca
padrão; o único acesso a arquivo é `sqlite3.connect(uri, uri=True)` com
`mode=ro&immutable=1` e `PRAGMA query_only=ON` em G-0397.

## Lacunas encontradas e corrigidas

| ID | Lacuna | Correção | Teste de regressão |
| --- | --- | --- | --- |
| G-0377 | Um EPUB 2 com `toc.ncx` era classificado como `epub3-nav`: o fallback de candidato comparava o caminho inteiro (`EPUB/toc.ncx`) com o nome `toc.ncx` | Filtro por `posixpath.basename(...)` | `test_g0377_epub2_ncx_navigation` |
| G-0380 | UUID válido era sempre marcado como inválido (hífens removidos antes da validação do formato); prefixos `DOI:`/`UUID:` em maiúsculas não eram reconhecidos | Validação canônica 8-4-4-4-12 com prefixos `urn:uuid:`/`uuid:` case-insensitive e remoção de `doi:` case-insensitive | `test_g0380_uuid_and_doi_identifiers` |
| G-0382, G-0397, G-0398 | Entrypoints por caminho lançavam `TypeError` para tipo inválido (contrato exige `ValidationError`); `analyse_shapefiles` aceitava caminho inexistente em silêncio | Helper `as_path` em `_common.py` (sem módulo novo) e verificação de existência em `analyse_shapefiles` | `test_path_entrypoints_reject_invalid_input` |

Confirmação: executados os novos testes contra o código original obtido com
`git show orchestration/w3-08b:garbage_intel/container_formats/...`; 8 falhas
e 3 erros. Após as correções: 34 testes, todos OK.

## Cobertura adicional fechada (código já correto)

- G-0377 (NCX EPUB 2), G-0380 (UUID/DOI), G-0384 (quoted-printable),
  G-0390 (`DURATION`/`TZID`), G-0399 (assinatura IGES): comportamentos
  documentados que não tinham teste próprio.
- G-0376 e G-0377..G-0380: `DOCTYPE`/entidades em membros ZIP são recusados
  e relatados em `notes`, sem exceção e sem execução.
- Bloco inteiro: guarda estática contra importos de rede/subprocesso e
  `eval`/`exec` nos módulos do pacote.
- `docs/W3_08B.md`: contagem de testes atualizada de 26 para 34.

## Verificação por ID

`I` = implementação, `D` = documentação, `T` = teste, `O` = offline, `N` =
não-objetivos.

| ID | I | D | T | O | N | Observação |
| --- | :-: | :-: | :-: | :-: | :-: | --- |
| G-0376 | ✓ | ✓ | ✓ | ✓ | ✓ | Declarações ODF; nada executado |
| G-0377 | ✓ | ✓ | ✓ | ✓ | ✓ | Nav 3 e NCX 2; sem fetch |
| G-0378 | ✓ | ✓ | ✓ | ✓ | ✓ | Órfãos são candidatos estáticos |
| G-0379 | ✓ | ✓ | ✓ | ✓ | ✓ | URLs apenas declaradas |
| G-0380 | ✓ | ✓ | ✓ | ✓ | ✓ | UUID/DOI corrigidos; sem resolução online |
| G-0381 | ✓ | ✓ | ✓ | ✓ | ✓ | Offsets em bytes originais |
| G-0382 | ✓ | ✓ | ✓ | ✓ | ✓ | `as_path`; somente leitura |
| G-0383 | ✓ | ✓ | ✓ | ✓ | ✓ | Anexos em memória |
| G-0384 | ✓ | ✓ | ✓ | ✓ | ✓ | base64 e QP validados |
| G-0385 | ✓ | ✓ | ✓ | ✓ | ✓ | Nomes de cabeçalho, sem valores pessoais |
| G-0386 | ✓ | ✓ | ✓ | ✓ | ✓ | Hash normalizado é dica |
| G-0387 | ✓ | ✓ | ✓ | ✓ | ✓ | Parcial por contrato (sem parser proprietário) |
| G-0388 | ✓ | ✓ | ✓ | ✓ | ✓ | Parcial por contrato; licença/read-only |
| G-0389 | ✓ | ✓ | ✓ | ✓ | ✓ | Parcial por contrato; detecção apenas |
| G-0390 | ✓ | ✓ | ✓ | ✓ | ✓ | Sem banco de fusos do sistema |
| G-0391 | ✓ | ✓ | ✓ | ✓ | ✓ | Valores pessoais não emitidos |
| G-0392 | ✓ | ✓ | ✓ | ✓ | ✓ | Origem nunca reescrita |
| G-0393 | ✓ | ✓ | ✓ | ✓ | ✓ | Nenhuma fórmula recalculada |
| G-0394 | ✓ | ✓ | ✓ | ✓ | ✓ | Credenciais redactadas |
| G-0395 | ✓ | ✓ | ✓ | ✓ | ✓ | Somente footer Thrift-compact |
| G-0396 | ✓ | ✓ | ✓ | ✓ | ✓ | Somente metadados FlatBuffers |
| G-0397 | ✓ | ✓ | ✓ | ✓ | ✓ | `as_path`; SQLite read-only |
| G-0398 | ✓ | ✓ | ✓ | ✓ | ✓ | `as_path`; amostragem de 200 registros |
| G-0399 | ✓ | ✓ | ✓ | ✓ | ✓ | DWG/DXF/STEP/IGES detectados |
| G-0400 | ✓ | ✓ | ✓ | ✓ | ✓ | Detecção é dica, não prova |

## Testes executados

```
python3 -m unittest tests.test_w3_08b
Ran 34 tests in 0.160s
OK
```

Somente o módulo afetado foi executado. Nenhum documento proibido
(README, TESTING, ARCHITECTURE, API_REFERENCE, ROADMAP, DATABASE_SCHEMA,
INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) foi alterado.
