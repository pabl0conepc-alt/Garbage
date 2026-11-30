# W8-FIX-04 — correção das ressalvas de W6-REVIEW-03 e dos 5 achados confirmados

Baseline desta branch: `ac7e764b20f66b788bd1c4ba0805769bc0c7349f` (linhagem
wave-4). Fonte lida via `git show`: `docs/W6_REVIEW_03.md` no branch
`orchestration/w6-review-03`. Data: 2026-11-29.

**Nota de topologia.** Os módulos auditados por W6-REVIEW-03
(`iac_code_audit.py`, `code_iac_audit.py`, `privacy_governance.py`,
`operator_workbench.py`, `data_workbench.py`, `data_governance.py`) foram
introduzidos na linhagem wave-3 (tip `9105383`) e não existiam nesta branch,
cuja base é a linhagem wave-4. Foram trazidos para cá os estados já corrigidos
dos commits `6be6e0f` (`orchestration/w6-fix-04`) e `4e49ed1`
(`orchestration/w6-fix-06`) — exatamente os arquivos verificados como
"corrigidos/confirmados" por W6-REVIEW-03 — e, sobre eles, aplicadas as duas
ressalvas residuais. Nenhum merge foi feito.

## Correções

### 1. Ressalva 1 — `regex_search` reportava `steps = max_steps + 1`

`garbage_intel/data_workbench.py`, `_bounded_match`: o contador era
incrementado antes da comparação com `budget`, de modo que a aresta recusada
já era contabilizada. Agora a verificação `if steps >= budget` acontece antes
do incremento; o número de arestas efetivamente avaliadas é idêntico, mas o
teto reporta `steps == max_steps` exatamente. Como o orçamento é global e
`regex_search` retorna imediatamente quando `matched is None`, a mudança não
permite continuar após o teto.

Sondas: `max_steps` 1, 2, 5, 10, 100, 10 000 com
`"(a|a){50}z"` sobre `"a" * 4000` → `steps` 1, 2, 5, 10, 100, 10 000;
`limited=True`, `reason='step_budget'`.

### 2. Ressalva 2 — `characters_hidden` somava 15 + 13 para 15 caracteres

`garbage_intel/operator_workbench.py`, `apply_field_masks`: cada regra
reportava `characters_hidden` em relação ao texto que recebia, de modo que
`all` + `prefix keep=2` sobre uma chave de 15 caracteres gerava 28. Após o
loop, o indicador é normalizado por campo: compara-se o valor original com a
máscara final e o total de caracteres distintos ocultos é atribuído à primeira
entrada do campo (entradas posteriores recebem 0, pois só removem informação).
O conteúdo mascarado permanece idêntico — apenas o indicador deixa de ser
enganoso.

Sonda: `{"secret": "SENSITIVE123456"}` com `all` + `prefix keep=2` →
`'•••••••••••••••'` e `characters_hidden` 15 + 0 = 15.

### 3. Os 5 achados confirmados por W6-REVIEW-03

| # | Achado | Estado nesta branch |
| --- | --- | --- |
| 1 | `redact_text` deixava o valor intacto | Corrigido: `redact_text("password=password")` → `'password=pa****rd'` (substituição por span do grupo capturado); `code_iac_audit.py` e `scan_secrets` também mascaram. |
| 2 | `share_case_fields` publicava e-mail/telefone | Corrigido: `CONTACT_ENTITY_TYPES` ampliado e heurística local em folhas; `audience='public'` com contatos → `shared={'cases':[]}`, `dropped` preenchido. |
| 3 | `apply_field_masks` reexpunha prefixo | Corrigido: regras leem de `masked_record`; uma regra posterior só remove informação. |
| 4 | teto do `regex_search` era por posição | Corrigido: `steps_total` acumulado e `budget=remaining` compartilhado; teto global, execução em ~0,06 s. |
| 5 | `entity_type`/`type` com `email` era publicado | Corrigido pela mesma raiz de #2 (mesmo `dropped` acima). |

## Testes

Somente testes afetados, com `unittest` (stdlib), sem rede e sem suíte completa:

```
python3 -m unittest tests.test_w8_fix_04 -v
Ran 10 tests ... OK
```

`tests/test_w8_fix_04.py` cobre: o teto exato para seis valores de `max_steps`,
a invariante `steps <= max_steps`, `_bounded_match` direto, o indicador de 15
caracteres nas duas ordens de regras, indicadores de regra única inalterados,
a não reexposição do prefixo e os 5 achados (redação, contatos, prefixo, teto
global). Os testes de W6 importados não foram incluídos porque dependem de
módulos de outras linhagens (`ingest_pipeline`, `workbench`, etc.) ausentes
nesta base; a cobertura equivalente está no arquivo novo.

## Não-objetivos

Sem rede, sem instalação de dependências, sem suíte completa, sem alteração de
código fora dos 6 módulos listados, sem edição de README/TESTING/
ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/INSTALLATION/
PLANO_OSINT/DEVELOPMENT_STATUS, sem merge.

## Hashes (SHA-256 do conteúdo final)

- `garbage_intel/iac_code_audit.py`: `03232ab988f036e009602100f955ab625e93d263f4fd58e00a694dda8b72007f`
- `garbage_intel/code_iac_audit.py`: `1ad5d0486891e15aa9a2449c843974c870f57c01aa36e528e3d3a221e6adecfe`
- `garbage_intel/privacy_governance.py`: `e22e260e29f2d967aae4ead05a4cb0ae0eb2381ab7845f41bc1f8919dd34fdeb`
- `garbage_intel/operator_workbench.py`: `4d4491f91c04d707502bf85d71d20e22f065801f8fd16b22527f6fc24678d9c7`
- `garbage_intel/data_workbench.py`: `f1001999bc918689a130301f9f9c56efaa9dcd4ebe2c5af2a7a2286c0eaa02ec`
- `garbage_intel/data_governance.py`: `6e6f81e3a550e64c1e0c7edf7aedd3e0e125a151f9222c1b124bd27abd18d1c8`
- `tests/test_w8_fix_04.py`: `cfa526af50847e669356cfb20a5055a1bf6d8ee07c61f882ac284a49d9228f56`
