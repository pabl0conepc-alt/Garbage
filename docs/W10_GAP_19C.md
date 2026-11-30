# W10-GAP-19C — fechamento de lacunas G-0935..G-0950 (wave-3)

Escopo: verificação por ID do bloco de bancada de hunting offline já incorporado
em `orchestration/wave-3`. As três fontes comparadas com
`git show orchestration/w3-19c:...` (`docs/W3_19C.md`,
`garbage_intel/hunt_workbench.py`, `tests/test_w3_19c.py`) estavam idênticas à
origem: nada foi perdido nos merges. As lacunas abaixo são defeitos de
comportamento/limite, não perda de código. Nenhum módulo foi duplicado e nenhum
documento protegido foi editado.

## Verificação por ID

`I` = implementação, `D` = documento, `T` = teste, `O` = offline/somente leitura,
`N` = não-objetivos (sem rede, processo, banco, execução de consulta, atribuição
a pessoas ou alteração de API pública).

| ID | I | D | T | O | N | Onde |
| --- | --- | --- | --- | --- | --- | --- |
| G-0935 | ok | ok | ok | ok | ok | `hunt_workbench.py` / `docs/W3_19C.md` / `test_w3_19c.py` |
| G-0936 | ok | ok | ok | ok | ok | idem |
| G-0937 | **corrigido** (limite 1 MiB) | ok | **reforçado** | ok | ok | idem |
| G-0938 | ok | ok | ok | ok | ok | idem |
| G-0939 | ok | ok | ok | ok | ok | idem |
| G-0940 | ok | ok | ok | ok | ok | idem |
| G-0941 | ok | ok | ok | ok | ok | idem |
| G-0942 | ok | ok | ok | ok | ok | idem |
| G-0943 | ok | ok | ok | ok | ok | idem |
| G-0944 | ok | ok | ok | ok | ok | idem |
| G-0945 | **corrigido** (JSON validado) | ok | **reforçado** | ok | ok | idem |
| G-0946 | **corrigido** (digest fixado) | ok | **reforçado** | ok | ok | idem |
| G-0947 | ok | ok | ok | ok | ok | idem |
| G-0948 | ok | ok | ok | ok | ok | idem |
| G-0949 | **corrigido** (5 000 linhas) | ok | **reforçado** | ok | ok | idem |
| G-0950 | **corrigido** (JSON validado) | ok | **reforçado** | ok | ok | idem |

Evidência comum de `O`/`N`: apenas biblioteca padrão (AST confere os imports);
sem `socket`, `urllib`, `http`, `subprocess`, `sqlite3`, `eval`, `exec` ou
`compile`; o único `open()` é `open(path, "rb")` em `hash_fixture()`; texto de
consulta permanece inerte em `TEMPLATES` e no caderno Markdown; o executor só é
chamado por `replay_on_fixture()` / `measure_query_cost()` e é fornecido pelo
operador; mascaramento por nome normalizado remove `user_name`, `UserName`,
`dst_ip` etc. Nenhuma função infere identidade, autoria ou Routine. API pública
do bloco preservada (`HuntEvent`, `IndexEntry` e todos os símbolos de `__all__`
continuam presentes).

## Lacunas encontradas e correções

1. **G-0946 — digest da fixture não era fixado quando omitido.**
   `add_query_version(..., fixture_digest="")` criava uma versão sem pin; nesse
   caso `replay_on_fixture()` calculava `expected = fixture.sha256` a cada
   chamada, então uma fixture alterada era aceita silenciosamente e o executor
   rodava sobre bytes diferentes — contrariando "`digest da fixture fixado na
   versão`" e "`executor não chamado se os bytes mudarem`". Correção: no primeiro
   replay sem pin, o digest observado é gravado de volta na versão armazenada
   (objeto `QueryVersion` substituído no store, imutável; store permanece
   mutável) e passa a ser a expectativa das replay seguintes, inclusive após
   `to_json()`/`from_json()`.
2. **G-0937 — limite de 1 MiB não valia para exportações.**
   `export_hunt_records()` limitava registros (10 000), mas não o tamanho
   serializado: um único campo não identificador com 2 MiB era emitido.
   Correção: medir o JSON compacto e recusar acima de `MAX_RESULT_BYTES`.
3. **G-0949 — limite de 5 000 linhas não valia para agregações.**
   `aggregate_export()` podia devolver 8 000+ linhas. Correção: checar
   `len(rows) > MAX_ROWS` depois de aplicar `min_count`.
4. **G-0945 — `VersionedQuery.from_json()` aceitava histórico adulterado.**
   Não validava tipo/contiguidade das versões nem conferia o SHA-256 contra a
   sentença, e uma chave ausente vazava `TypeError` cru. Agora exige lista de
   objetos, numeração contígua, `QueryVersion` válido e `digest == _digest(
   statement)`; erros são normalizados para `WorkbenchError`. Histórico vazio
   continua round-tripando (estado legítimo de um store recém-criado).
5. **G-0950 — `HuntIndex.from_json()` aceitava entradas malformadas.**
   Entrada não-dicionário ou com campos ausentes levantava `TypeError` cru.
   Agora valida cada item e envolve falhas em `WorkbenchError`; índice vazio
   continua round-tripando.

Nenhuma assinatura pública, `__all__`, estrutura de retorno ou documento
protegido foi alterado. `docs/W3_19C.md` permanece como especificação do bloco;
este arquivo registra apenas o fechamento das lacunas.

## Testes de regressão

Novo módulo `tests/test_w10_gap_19c.py`:

- `CoverageAuditTests`: presença dos 16 IDs em `W3_19C.md` e neste documento,
  cobertura nominal por ID nos dois suítes (inclui intervalos
  `test_g0938_to_g0941`) e registro das cinco colunas de verificação.
- `OfflineBoundaryTests`: imports somente stdlib, ausência de chamadas de
  rede/processo/banco/execução dinâmica, `open()` apenas leitura e consultas
  inertes.
- `NonGoalTests`: `__all__` preservado e nenhum identificador bruto em
  exportações/mascaramento.
- `GapRegressionTests`:
  `test_g0937_export_honours_the_documented_one_mib_cap`,
  `test_g0949_aggregate_honours_the_five_thousand_row_cap`,
  `test_g0945_from_json_rejects_tampered_or_malformed_history`,
  `test_g0946_first_replay_pins_the_fixture_digest`,
  `test_g0950_from_json_rejects_malformed_entries`.

Comando executado (somente testes afetados):

```sh
python3 -m unittest tests.test_w3_19c tests.test_w10_gap_19c -v
```
