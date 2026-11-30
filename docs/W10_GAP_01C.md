# W10 — fechamento de lacunas: G-0035..G-0050 (wave-3, área 01)

Escopo: `garbage_intel/acquisition_ops.py`, `tests/test_w3_01c.py` e
`docs/W3_01C.md`. Nenhum módulo foi duplicado: antes da alteração,
`git show orchestration/w3-01c:<arquivo>` e `HEAD` eram idênticos para esses
três arquivos; as lacunas abaixo são do próprio bloco, não divergência de
merge. Nenhum documento proibido (README/TESTING/ARCHITECTURE/API_REFERENCE/
ROADMAP/DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi
editado e não houve merge.

## Metodologia

Para cada ID foram conferidos: implementação, documentação em `docs/W3_01C.md`,
teste nominal e de erro, ausência de rede/subprocesso/plugin/banco no módulo e
respeito aos não-objetivos (não gravar no original, sem pessoas, sem executar
montagem/destruição/aquisição, sem tocar em `api.py`, `db.py` ou `web/`).
O módulo importa apenas biblioteca padrão mais `errors.ValidationError`; as
únicas ocorrências de `socket`/`subprocess` no arquivo estão no docstring que
nega seu uso. O `subprocess` em `tests/test_w3_01c.py` serve apenas para
executar o `verify.py` autônomo em diretório temporário.

## Verificação por ID

| ID | Impl. | Doc | Teste | Offline | Não-objetivos | Resultado |
| --- | --- | --- | --- | --- | --- | --- |
| G-0035 | ✓ amostragem por callback | ✓ | ✓ 4 | ✓ | ✓ | sem lacuna |
| G-0036 | ✓ plano de indexação/verificação | ✓ | ✓ 2 | ✓ | ✓ | sem lacuna |
| G-0037 | ✓ `st_dev` observado, sem criar dir | ✓ | ✓ 2 | ✓ | ✓ | sem lacuna |
| G-0038 | ✓ refs imutáveis por caso | ✓ | ✓ 2 | ✓ | ✓ | sem lacuna |
| G-0039 | ✓ comparação estrutural | ✓ | ✓ 1 | ✓ | ✓ | sem lacuna |
| G-0040 | ✓ política configurável/pausável | ✓ | ✓ 3 | ✓ | ✓ | sem lacuna |
| G-0041 | ✓ autorização sem pessoa, nunca `original` | ✓ | ✓ 1 | ✓ | ✓ | sem lacuna |
| G-0042 | ✓ original/cópia/derivado separados | ✓ | ✓ 1 | ✓ | ✓ | sem lacuna |
| G-0043 | ✓ porteiro com paths normalizados | ✓ | ✓ 1 | ✓ | ✓ | sem lacuna |
| G-0044 | ✓ allow-list, nada executado | ✓ | ✓ 1 | ✓ | ✓ | sem lacuna |
| G-0045 | registro aceitava request divergente | ✓ | ✓ 1 | ✓ | ✓ violava integridade da decisão | **lacuna 1** |
| G-0046 | ✓ preflight antes de parsers | ✓ | ✓ 1 | ✓ | ✓ | sem lacuna |
| G-0047 | ✓ delta declarado/interno | ✓ | ✓ 1 | ✓ | ✓ | sem lacuna |
| G-0048 | `ValidationCopy` só aceitava SHA-256 | ✓ | ✓ 2 | ✓ | ✓ | **lacuna 2** |
| G-0049 | itens observados duplicados silenciosos | ✓ | ✓ 2 | ✓ | ✓ | **lacuna 3** |
| G-0050 | symlink intermediário e script divergente | ✓ | ✓ 3 | ✓ | ✓ | **lacunas 4 e 5** |

## Lacunas confirmadas e correções

1. **G-0045 — registro de montagem não conferia a autorização.**
   `build_mount_record()` aceitava outro `MountRequest` com o mesmo
   `authorization_id` (imagem, opções, ponto de montagem ou versão diferentes),
   podendo registrar um comando `--rw` nunca aprovado. Agora exige imagem,
   ferramenta, versão, opções e ponto de montagem iguais aos autorizados e
   revalida a flag de somente leitura. `MountAuthorization` passou a carregar
   `mount_point`; campo novo com default, sem quebrar chamadores existentes.
   Regressão: `test_g0045_record_must_match_authorization`.
2. **G-0048 — cópia de validação SHA-512 rejeitada.**
   `ValidationCopy`/`record_validation_copy(algorithm="sha512")` chamavam
   `_digest` com o algoritmo padrão (SHA-256) e recusavam dígestos de 128
   caracteres, embora `hash_readable` suporte SHA-512. O tamanho do dígito
   agora segue o algoritmo declarado. Regressão:
   `test_g0048_sha512_validation_record_is_supported`.
3. **G-0049 — duplicatas nos itens observados.**
   `verify_export_receipt()` transformava a lista em dicionário e considerava
   duas entradas idênticas como uma correspondência exata. `ExportReceiptCheck`
   agora traz `duplicates` (campo novo com default) e `match=False` quando há
   repetição. Regressão: `test_g0049_duplicate_observed_items_are_reported`.
4. **G-0050 — symlink intermediário aceito na biblioteca.**
   `_file_in()` verificava somente o componente final; um diretório-atalho
   dentro do pacote permitia listar `alias/f.txt` no manifesto, contrariando a
   política documentada. Todos os componentes são verificados e `os.walk`
   passa a relatar diretórios-atalho ignorados. Regressão:
   `test_g0050_symlinked_parent_directory_is_rejected`.
5. **G-0050 — `verifier_script()` divergia da política da biblioteca.**
   O `verify.py` autônomo aceitava links simbólicos, unidades Windows
   (`C:...`) e travessia `sub/../a.txt`, e não relatar arquivos inesperados —
   todos recusados pelo `verify_package()`. O script agora aplica as mesmas
   regras de caminho, duplicatas e `os.walk` sem seguir links, continuando
   somente com biblioteca padrão e sem importar `garbage_intel`. Regressão:
   `test_g0050_standalone_script_aligns_with_library_policy`.

## Hipóteses refutadas (sem alteração)

- G-0035/G-0036: amostra curta e percentuais já são validados; arredondamento
  é por cima (`_percent`) e limites são explícitos.
- G-0037: `declared_separate=False` é opt-out explícito do chamador, não
  afirmação de separação; volume desconhecido não é tido como separado.
- G-0038/G-0039: não há API pública de remoção/substituição e a comparação é
  somente leitura.
- G-0040/G-0041: `original` nunca é alvo; revisão e autorização apenas decidem,
  sem apagar arquivo ou linha do banco.
- G-0042/G-0043: caminhos são resolvidos antes da comparação; `read` é
  permitido e modos de escrita contra o original levantam
  `OriginalEvidenceWriteError`.
- G-0044/G-0046/G-0047: `render_mount_command` devolve argv (nunca linha de
  shell) e o preflight apenas compara números fornecidos, sem ler tabelas de
  partição.
- Não-objetivos gerais: nenhuma chamada de rede/subprocesso no módulo, nenhum
  identificador de pessoa nos registros e nenhuma alteração em `api.py`,
  `db.py`, `web/` ou em outro módulo/teste do repositório.

## Testes executados

Somente o módulo afetado:

```
python3 -m unittest tests.test_w3_01c -v
Ran 33 tests ... OK
```

28 testes pré-existentes + 5 de regressão. `docs/W3_01C.md` teve apenas a
contagem da suíte e a referência a este documento atualizadas.
