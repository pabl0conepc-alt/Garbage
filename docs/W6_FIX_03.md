# Correções W6 — achados confirmados em `docs/W5_VERIFY_05.md`

## Escopo

Ramo `orchestration/w6-fix-03` (base `9105383`). Módulos alterados:
`garbage_intel/vuln_context.py`, `garbage_intel/vuln_lifecycle.py`,
`garbage_intel/net_protocol_forensics.py`. Testes novos:
`tests/test_w6_fix_03.py`. Nenhuma dependência externa, nenhuma rede em
produção, nenhum documento proibido alterado.

## Resultado

| ID | Estado | Correção |
| --- | --- | --- |
| W4-05-01 | resolvido | `vuln_lifecycle.py` já contém as duas linhagens unificadas (`TriageQueue`, `compare_patch_baseline`); regressão importa as duas APIs. |
| W4-05-02 | resolvido | Derivação do macrovetor agora é **tabelada** (todas as combinações das Tabelas 24–29 da especificação FIRST), com defaults corretos de `MSI`/`MSA`; `SI:S`/`SA:S` passam a ser aceitos. |
| W4-05-03 | resolvido | `_cvss40_score()` finaliza com `Roundup` (teto em uma decimal), não com `_round1` (half-up). |
| W4-05-04 | resolvido | Validação de domínio cobre todos os métricos v3.1/v4.0; `MAV:Z`, `CR:Z`, `E:Z` são rejeitados antes do lookup de níveis. |
| W4-05-05 | resolvido | `_hpack_entry()` limita índices dinâmicos; bloco malformado é descartado e contado em `undecodable_blocks`, sem `IndexError`. |
| W4-05-06 | resolvido | `_canonical_cpe()` reescapa `:` e `\`, preservando 11 atributos e a validade do CPE normalizado. |
| W4-05-07 | resolvido | VEX indexado por (produto, CVE) em `compare_inventory_to_advisories()`; declaração de outro produto não afeta o achado. Identificadores PURL/CPE são reduzidos ao nome do produto. |
| W4-05-08 | resolvido | Inventário é materializado uma vez; geradores de `eol_records` não consomem o inventário antes do join. |
| W4-05-09 | resolvido | Baseline agrupa status por `(pacote, SO)`; todo SO observado deve atender ao baseline do pacote. Ordem de entrada não altera o veredito. |
| W4-05-10 | resolvido | Calendário usa `days <= 0` para `out_of_maintenance` e `0 < days <= 180` para `approaching`, alinhado a `is_end_of_life()`. |
| W4-05-11 | resolvido | Limite DHCP verificado **antes** de criar o grupo: 10001 transações produzem exatamente 10000 grupos, todos com mensagens. O subachado ARP permanece refutado na auditoria de origem (`>` já está correto). |
| W4-05-12 | resolvido | Chaves de configuração são normalizadas removendo todo separador: `API-KEY` → `apikey` e é removida do `ImportLedger`. |

**Contagem: 12/12 corrigidos, 0 restantes.**

## Detalhe CVSS v4.0

A tabela de lookup de 270 macrovetores no módulo é idêntica à referência
FIRST `cvss_lookup.js` (comparação canonical JSON, SHA-256 abaixo). As tabelas
de vetores de maior severidade e de profundidade também foram mantidas e agora
são acompanhadas das tabelas de pertinência das EQs, pré-computadas para toda
combinação de métricos — a derivação deixou de ser uma cadeia de condições
ad-hoc.

Observação sobre W4-05-02: a auditoria interpretou
`_CVSS40_MAX_COMPOSED["eq1"]["1"]` (apenas os **vetores de maior severidade**
do nível 1) como se fosse a lista de membros do nível. Pela Tabela 24 da
especificação, `AV:L/PR:N/UI:N` **pertence** ao nível 1 pois `PR:N` e `UI:N`;
o macrovetor `100200` e o score 8.6 são os corretos segundo o calculador de
referência. Forçar `eq1=2` produziria 7.0, um valor incorreto. O que foi
corrigido, portanto, é a forma da derivação (tabelas explícitas + defaults
`MSI`/`MSA`) e a validação de domínio, preservando a semântica FIRST.

A rodada final usa `Roundup` conforme a especificação FIRST (§7.6). Isso
aumenta em 0.1 o score de **44454 dos 104976** vetores base em relação ao
arredondamento half-up — exatamente a divergência relatada em W4-05-03.
Exemplo: `.../VC:H/VI:H/VA:H/SC:H/SI:H/SA:N` passa de 9.9 para **10.0**.

### Hashes de validação (SHA-256, hex)

| Artefato | Hash |
| --- | --- |
| Tabela de lookup (canonical JSON, igual a `cvss_lookup.js` FIRST) | `7ab1516bd2244a0293ae21a38238c38fa53ae25e7c97e85953b2681502ed389f` |
| Tabelas de macrovetor (EQs + composed + severidade; canonical JSON) | `f0731501deba0c99cd4e69d4e942dd6481e22f614bf97d2dda0beef102b441f3` |
| 104976 vetores base → score Roundup (`vetor|score`, ordenados) | `8f7129215d0e0a075e7bb69eac34fd808c9563b4033141665c876b85f59fa0a4` |
| 6 vetores conhecidos → score (`vetor|score`, ordenados) | `a46b9a2421b35fdd9c15b2d280b5c9bb6e0f1527559803fc014feaa862283ed3` |

Vetores conhecidos (score após `Roundup`):

| Vetor (base `CVSS:4.0/`) | Score |
| --- | --- |
| `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 9.3 |
| `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H` | 10.0 |
| `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N` | 10.0 |
| `AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 8.6 |
| `AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N` | 1.0 |
| `AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:S/SA:N` | 10.0 |

## Testes

Somente os módulos afetados foram executados:

```
python3 -m unittest tests.test_w6_fix_03 tests.test_w3_13a tests.test_w3_13b \
    tests.test_w3_13c tests.test_w3_11b
Ran 160 tests ... OK
```

`tests/test_w6_fix_03.py` contém 18 testes de regressão, um por achado
(alguns com casos adicionais). Nenhuma suíte completa foi rodada neste ramo.
