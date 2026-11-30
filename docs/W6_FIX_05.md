# W6-FIX-05 — correção dos bugs confirmados de detecções, hunting e incidentes

Branch: `orchestration/w6-fix-05` (worktree isolado, sem merge). Stdlib-only, sem
rede, sem alteração em `api.py`, `web/`, `db.py` e sem edição de documentos
protegidos. Nenhum teste existente foi enfraquecido: as regressões foram
acrescentadas em `tests/test_w6_fix_05.py`.

Escopo desta missão: os quatro achados confirmados em `docs/W4_AUDIT_07.md`
listados na designação (os do "Top 5" que são correções de código; a colisão de
módulo w3-18a/w3-18b já foi absorvida pelos merges da branch base).

## Bugs corrigidos

| # | Achado (relatório) | Causa raiz | Correção | Arquivo |
|---|---|---|---|---|
| 1 | ALTO — w3-20a: histórico de retenção cresce 2ⁿ (`set_retention_window`) | `RetentionWindow.to_dict()` usa `asdict()` e já inclui o próprio `history`; cada chamada anexava esse dict ao histórico, então cada snapshot incorporava todos os anteriores (113 B → 1,8 MB em 15 alterações). | Novo `_retention_snapshot()` emite apenas `start`, `end`, `reason` e `declared_at`. O histórico passa a crescer linearmente, sem `history` aninhado; o limite de 100 alterações continua sendo aplicado. | `garbage_intel/ir_dossier.py` |
| 2 | ALTO — w3-19c: digest da fixture nunca fixado no replay | `replay_on_fixture()` calculava `recorded.fixture_digest or fixture.sha256` a cada chamada. Como `QueryVersion` é imutável e `add_query_version()` omite o digest no caminho comum, os bytes modificados continuavam sendo aceitos e o executor era chamado de novo. | Na primeira replay sem `expected_digest` e sem digest registrado, a versão é reconstruída com `fixture.sha256` e substituída em `store.versions` (o store é mutável). O digest passa a persistir em `to_json()`/`from_json()`. Um `expected_digest` explícito não dispara adoção. | `garbage_intel/hunt_workbench.py` |
| 3 | MÉDIO — w3-18a: `validate_conversion` reavalia predicados errados | A validação reavaliava os valores/predicados originais (inclusive cláusulas descartadas por modificador não suportado) e fazia lookup pelo nome aliasado (`process_path`) contra eventos com o campo original (`Image`). A query renderizada nunca era avaliada: conversão lossy retornava `valid=True` e aliases geravam `valid=False` falso. | Novos `_eval_rendered_clause()` / `_eval_rendered_selection()`: só avaliam cláusulas com `expression` (as que de fato entraram na query), usando `original_field` para o lookup e os modificadores renderizados. Cláusulas descartadas não casam, então conversões lossy passam a reportar mismatch; aliases deixam de gerar falsos negativos. Warnings dos drops permanecem. | `garbage_intel/detection_lifecycle.py` |
| 4 | MÉDIO — w3-20b: dependências ausentes não bloqueiam a recuperação | `build_recovery_order()` contava apenas arestas cujo destino existia em `services`; um serviço que dependia de serviço não declarado entrava em `order` com `blocked=[]` e `cyclic=False`. | `indegree` conta todas as dependências declaradas. Como um nome não declarado nunca fica "pronto", seus dependentes permanecem em `blocked` (e `cyclic=True`). Ciclos e a ordenação por criticidade/nome foram preservados. | `garbage_intel/incident_ops.py` |

## Verificação

Reprodução local antes da correção (scripts sem rede/dependências):

- retenção: 14 entradas e **1 884 174 bytes** de JSON; depois: **1 531 bytes**;
- replay: `ok=True`, `same_bytes=True`, 2 chamadas ao executor e digest vazio;
  depois: `ok=False`, `same_bytes=False`, 1 chamada e digest fixado;
- conversão lossy: `valid=True`, `mismatches=0`; depois: `valid=False`,
  `mismatches=1`; conversão com alias: `valid=False`; depois: `valid=True`;
- recuperação: `order=['db','web']`, `blocked=[]`; depois:
  `order=[]`, `blocked=['db','web']`, `cyclic=True`.

Testes executados (somente os afetados):

```
python3 -m unittest tests.test_w6_fix_05 tests.test_w3_18a \
    tests.test_w3_19c tests.test_w3_20a tests.test_w3_20b
```

**94 testes, todos OK** (7 regressões novas + 87 testes existentes dos quatro
módulos afetados). Nenhuma suíte completa foi executada, conforme o limite da
missão.

## Fora do escopo

Os demais achados confirmados do `W4_AUDIT_07.md` (w3-18a #6/#8/#16/#17,
w3-18b #14, w3-19a #10/#15, w3-19c #7/#11, w3-20a #12/#13, w3-20b #9) não
foram tratados nesta branch; permanecem para as demais linhas de correção.
