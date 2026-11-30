# W10 — fechamento de lacunas do bloco G-0901..G-0917 (W3-19A)

Base `orchestration/wave-3` (`6228002d79774dd3081b722989d34114edc22b64`),
referência original `orchestration/w3-19a` (`11407b52`). Os arquivos deste
bloco (`hunt_notebook.py`, `hunt_timeline.py`, `docs/HUNT_NOTEBOOK.md`,
`docs/W3_19A.md` e suas suítes) são idênticos nas duas referências, conferido
com `git show orchestration/w3-19a:...` e `git diff`. Nenhum módulo foi
duplicado e nenhum documento protegido (README/TESTING/ARCHITECTURE/
API_REFERENCE/ROADMAP/DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/
DEVELOPMENT_STATUS) foi editado. Sem merge.

## Método

Para cada ID foram conferidos: **(a)** implementação no módulo de origem,
**(b)** documentação por ID (`HUNT_NOTEBOOK.md` para G-0901..G-0903;
`W3_19A.md` para G-0904..G-0917; tags nas docstrings da API pública),
**(c)** teste nominal e de erro, **(d)** fronteira offline (somente `stdlib`;
sem socket, subprocess, banco, API/web ou execução de texto de consulta) e
**(e)** não-objetivos (nenhuma atribuição a pessoas, nenhuma inferência de
fuso/cobertura/autoria, offsets apenas relativos). As seis lacunas abaixo
foram reproduzidas com dados sintéticos antes da correção.

## Matriz por ID

Legenda: **OK** = verificado; **corrigido** = lacuna fechada neste commit.

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0901 | `HuntSession`, `new_session`, `add_query` | `HUNT_NOTEBOOK.md`; tags ausentes nas docstrings | `test_hunt_notebook.py` | OK | texto inerte, sem avaliação | **corrigido**:tags G-0901 |
| G-0902 | `replay_query`, `HuntReplay` | idem; tag ausente na API | `test_hunt_notebook.py`, `test_edge_hunt_notebook.py` | OK | executor fornecido pelo operador; digest confere | **corrigido**: tag G-0902 |
| G-0903 | `hash_file`, `dataset_manifest`, `HuntFile` | idem; tags ausentes | idem + `test_hash_file_streams_across_chunk_boundaries` | OK | bytes dos logs não são guardados | **corrigido**: tags G-0903 |
| G-0904 | `compare_hypothesis`, `compare_session` | `W3_19A.md`, docstring | `test_w3_19a.py` | OK | conclusão não sobrepõe direção da evidência | OK |
| G-0905 | `Evidence(direction="contradicts")`, `contradicting_evidence` | idem | idem | OK | campo explícito mesmo vazio | OK |
| G-0906 | `group_by_context` | idem | idem + `test_w10_gap_19a.py` | OK | só identificadores presentes | **corrigido**: limite de 1000 grupos |
| G-0907 | `render_timeline` | idem | idem | OK | precisão declarada, sem inventar fuso | **corrigido**: ordem/`display` com camada |
| G-0908 | `normalize_utc`, `parse_timestamp` | idem | idem | OK | ingênuo marcado `timezone_known=False` | OK |
| G-0909 | `detect_clock_skew` | idem (doc ampliada) | idem | OK | somente relativo | **corrigido**: ID ambíguo em `skipped` |
| G-0910 | `create_offset_layer`, `revert_offset_layer` | idem (doc ampliada) | idem | OK | original preservado; reversível | **corrigido**: efeito visível na timeline |
| G-0911 | `uncertainty_interval` | idem | idem | OK | intervalo semiaberto; nota para <1 µs | OK |
| G-0912 | `process_sequences` | idem | idem | OK | agrupa por fonte/boot/sessão/PID | **corrigido**: limite de instâncias |
| G-0913 | `split_process_instances` | idem | idem | OK | gap/contexto/pai/marcador | **corrigido**: limite de instâncias |
| G-0914 | `correlate_network_process` | idem | idem | OK | PID/flow_id + host + tolerância | **corrigido**: `matched_on` após fusão |
| G-0915 | `absence_query` | idem | idem | OK | `allowed=False` sem cobertura completa | OK |
| G-0916 | `coverage_gap_report` | idem | idem | OK | `not_collected` ≠ `not_observed` | **corrigido**: `truncated` no limite exato |
| G-0917 | `sliding_window_counts` | idem | idem | OK | fila/contadores; janelas limitadas | OK |

## Lacunas corrigidas

1. **G-0901..G-0903 (doc)** — a API de `hunt_notebook.py` não citava os IDs,
   embora `HUNT_NOTEBOOK.md` os documentasse. `HuntSession`/`new_session`/
   `add_query` (G-0901), `HuntReplay`/`replay_query` (G-0902) e
   `HuntFile`/`hash_file`/`add_dataset_file`/`dataset_manifest` (G-0903) agora
   trazem a tag na docstring; um teste falha se alguma for removida.
2. **G-0907/G-0910 (ordem da timeline)** — `render_timeline(events,
   layer=layer)` ordenava pelo epoch original e mantinha `display` sem o
   offset, enquanto `display_utc` já era corrigido: com host-a em `10s` e
   offset `+5s` e host-b em `12s`, a saída mostrava `a` antes de `b` e
   `display` de `a` em `10s`. Agora ordem e `display` usam o tempo corrigido;
   `utc`, `original` e o resumo por fonte permanecem intactos.
3. **G-0909 (pulo informado)** — `skipped` reportava `event_id` do primeiro
   elemento do par mesmo quando o segundo era o de fuso desconhecido. Foi
   acrescentado `unknown_event_id`, mantendo `event_id` por compatibilidade.
4. **G-0914 (`matched_on`)** — com fusões transitivas (pid e flow_id no mesmo
   grupo), chaves casadas antes da última união ficavam presas a uma raiz
   antiga e desapareciam do grupo. As correspondências agora são atribuídas
   depois de todas as uniões.
5. **G-0916 (`truncated`)** — com exatamente `max_reports` linhas, o relatório
   sinalizava corte mesmo sem registro excedente. `truncated` só é `True`
   quando existe uma linha além do limite.
6. **G-0906/G-0912/G-0913 (limite documentado)** — o teto de 1000 grupos/
   instâncias não era aplicado nesses geradores. Agora estouro levanta
   `ValueError`, como o restante do bloco.

`docs/W3_19A.md` foi ajustado para descrever a ordem corrigida da timeline,
o `unknown_event_id`, o limite de grupos e o significado real de `truncated`.

## Offline e não-objetivos

AST e testes confirmam que `hunt_timeline.py` usa apenas `stdlib` e não abre
arquivos; em `hunt_notebook.py` o único `open()` está em `hash_file()` (hash de
caminho local declarado). Não há socket, subprocess, download, banco,
credenciais, alteração em `api.py`/`web/`/`db.py` nem execução de texto de
consulta. Nenhuma função atribui conduta, autoria ou fuso a pessoas; skew é
sempre relativo e ausência exige cobertura declarada.

## Testes de regressão

`tests/test_w10_gap_19a.py` (10 testes) cobre documentação/tags por ID, limite
offline por AST, não-objetivos, fluxo nominal G-0901..G-0903 e as seis lacunas.

Comando executado (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w10_gap_19a tests.test_w3_19a \
    tests.test_hunt_notebook tests.test_edge_hunt_notebook -v
# Ran 64 tests — OK
```
