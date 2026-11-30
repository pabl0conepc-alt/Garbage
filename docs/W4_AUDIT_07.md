# W4-AUDIT-07 — audição das branches W3-18/19/20

Escopo: `orchestration/w3-18a/b`, `w3-19a/b/c`, `w3-20a/b` contra a base
comum `0af25b567e9cecc0d50fe49abbda4c9b3eced9ef` (`orchestration/wave-3` no
início da auditoria). Quatro branches não continham commits próprios naquele
instante e foram reavaliadas quando passaram a conter os commits listados
abaixo. Nenhum código de produção foi alterado.

| Branch | Commit auditado | Arquivos novos |
| --- | --- | --- |
| w3-18a | `923203c5e2e935bf443587d2ea813c49845d4026` | `detection_lifecycle.py`, `docs/W3_18A.md`, `tests/test_w3_18a.py` |
| w3-18b | `e95cf8f2aae7acc2437c4bf65f3149544a4dedc2` | `detection_lifecycle.py`, `docs/W3_18B.md`, `tests/test_w3_18b.py` |
| w3-19a | `11407b52190c81d5aca157051b8df190887c8b04` | `hunt_timeline.py`, `docs/W3_19A.md`, `tests/test_w3_19a.py` |
| w3-19b | `1899449944017611360e65a23341c199f2825cd8` | `temporal_hunt.py`, `docs/W3_19B.md`, `tests/test_w3_19b.py` |
| w3-19c | `dc9bf2e0503c471d5e9cfbda8584c612450f45ee` | `hunt_workbench.py`, `docs/W3_19C.md`, `tests/test_w3_19c.py` |
| w3-20a | `bb3d91738142ebf36f2664e5dedcc02bb2615b0f` | `ir_dossier.py`, `docs/W3_20A.md`, `tests/test_w3_20a.py` |
| w3-20b | `904fb86823aca5f063266fbcd2e223fa3d1d8eca` | `incident_ops.py`, `docs/W3_20B.md`, `tests/test_w3_20b.py` |

Testes focados executados isoladamente por branch: 24 + 40 + 33 + 20 + 16 +
19 + 28 = **180 testes, todos OK**. As falhas abaixo não são cobertas pela
suíte de cada branch.

## Resultado

**17 bugs: 3 altos, 5 médios, 9 baixos.** As descobertas foram reproduzidas com
scripts locais (sem rede/dependências) a partir do conteúdo exato dos commits.

### Top 5

1. **ALTO — colisão de módulo entre w3-18a e w3-18b.** Ambos criam
   `garbage_intel/detection_lifecycle.py` com conteúdo incompatível (1888 vs.
   2172 linhas; apenas `_text`, `_digest` e `export_package` coincidem, com
   semânticas distintas). Juntar as duas branches gera conflito ou perda
   silenciosa de 22 ou 25 IDs do catálogo.
2. **ALTO — w3-20a: histórico de retenção cresce exponencialmente.**
   `set_retention_window()` (`ir_dossier.py:1072-1095`) anexa
   `dossier.retention.to_dict()`, que já contém o próprio `history`, a cada
   chamada. Cada snapshot incorpora todos os anteriores: o JSON passa de 113 B
   para 1,8 MB em 15 alterações e dobra a cada chamada (~2^n). O limite
   documentado de 100 alterações é inalcançável em prática (travamento/DoS).
3. **ALTO — w3-19c: fixação da fixture no replay não é persistida.**
   `replay_on_fixture()` (`hunt_workbench.py:977-991`) usa
   `recorded.fixture_digest or fixture.sha256`. Quando `add_query_version()` é
   chamado sem `fixture_digest` (o caminho comum, cuja docstring promete
   "the first replay adopts the digest it actually saw"), o digest esperado é
   recalculado a cada chamada: bytes modificados continuam sendo aceitos e o
   executor é chamado. Reprodução: gravar `f1`, re gravar o arquivo com bytes
   diferentes e replayar — `ok=True`, `same_bytes=True`, 2 chamadas ao executor.
4. **MÉDIO — w3-18a: `validate_conversion` é tautológica.** A validação
   (`detection_lifecycle.py:1343-1391`) reavalia os *predicados originais*
   guardados em `conversion["predicates"]`, inclusive cláusulas descartadas por
   modificador não suportado (`re` em `elasticsearch`): uma conversão
   reconhecidamente lossy retorna `valid=True`, `mismatches=0`. Com
   `field_aliases`, a avaliação usa o nome aliasado (`process_path`) contra
   eventos que contêm só o campo original (`Image`) e reporta falsamente
   `valid=False`. A query renderizada nunca é avaliada.
5. **MÉDIO — w3-20b: dependências ausentes não bloqueiam a recuperação.**
   `build_recovery_order()` (`incident_ops.py:554-584`) conta apenas arestas
   cujo destino existe, então um serviço que depende de serviço não declarado
   entra em `order`, com `blocked=[]` e `cyclic=False`. A doc (G-0980) exige o
   contrário: "ciclos/dependências ausentes aparecem em `blocked`".

### Demais achados

| # | Branch | Sev. | Achado |
| --- | --- | --- | --- |
| 6 | w3-18a | Médio | Registro local corrompido gera exceções cruas: `import_siem_alerts` com `alerts=[{}]` → `KeyError: 'timestamp'` (`detection_lifecycle.py:1629`); `approve_rule` com `states[rid]` não-dict → `AttributeError` (:1438), em vez de `DetectionLifecycleError`. |
| 7 | w3-19c | Médio | Limites documentados não aplicados às exportações: `export_hunt_records` aceita 1,5 MB de saída (doc: 1 MiB) e `aggregate_export` não limita linhas (doc: 5000); `MAX_RESULT_BYTES`/`MAX_ROWS` só são usados em replay e `ParserResult`. |
| 8 | w3-18a | Médio | Modificador `|all` da Sigma avaliado como "todos os valores esperados casam com algum valor real" (`_eval_clause`, :413-429); com um único valor esperado, um campo multivalorado contendo um valor divergente ainda casa — oposto à semântica Sigma de "todos os valores do campo devem casar". |
| 9 | w3-20b | Médio | `confirm_root_cause()` (:802-820) aceita causa confirmada sem nenhuma hipótese declarada; a doc exige "hipótese validada". Só rejeita quando existe hipótese com descrição idêntica ainda em `unvalidated`. |
| 10 | w3-19a | Baixo | `render_timeline()` (:472) calcula `display` com o epoch original mesmo quando recebe um `OffsetLayer`, enquanto `display_utc` usa o offset — a mesma linha mostra `display=00:00:10Z` e `display_utc=00:00:15Z`, e `create_offset_layer` já gera `display=00:00:15Z`. |
| 11 | w3-19c | Baixo | `VersionedQuery.from_json` aceita `versions` com tipo incorreto (`{}` vira histórico vazio, `[1]` gera `TypeError`) e não verifica se `digest` confere com `statement`; um JSON adulterado com digest `000...` é aceito. Mesmo padrão em `HuntIndex.from_json`. |
| 12 | w3-20a | Baixo | `to_json()` não emite `format`/`version`, embora `from_json()` os valide (`ir_dossier.py:656-659,669-672`). |
| 13 | w3-20a | Baixo | `preservation_gate()` (:764-807) não valida os booleanos `evidence_present`/`volatile_at_risk`; strings como `"yes"`/`"no"` são aceitas silenciosamente. |
| 14 | w3-18b | Baixo | `verify_package()` lê `files`/`manifest` apenas no topo; aplicado ao resultado de `export_package()` (onde estão sob `export`) retorna `integrity=True` com 0 arquivos e 0 checagens verificados. |
| 15 | w3-19a | Baixo | Timestamp numérico float tem precisão inferida como `ms`: `_derive_precision(repr(1700000000.0))` vê ".0" e retorna `ms`, enquanto o equivalente inteiro retorna `second`, afetando `uncertainty_interval` e `display`. |
| 16 | w3-18a | Baixo | `_write_records()` não verifica o tamanho do resultado (doc: limite de 4 MiB); o limite só é checado na leitura, permitindo gravar um registro que a próxima leitura rejeita. |
| 17 | w3-18a | Baixo | `_registry_path()` trata qualquer argumento não-string/não-PathLike como ausente e usa silenciosamente o registro padrão `.garbage/...`, em vez de rejeitar o tipo inválido. |

## Não-objetivos / limites

Sem acesso à rede, sem instalação de dependências, sem execução da suíte
completa e sem alteração em `api.py`, `web/`, `db.py` ou em qualquer doc
protegido. Os testes focados foram executados em cópias isoladas/worktrees das
branches; o branch de auditoria permanece sem código de produção modificado.
