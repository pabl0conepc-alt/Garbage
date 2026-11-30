# Auditoria W4 — ramos w3-11a/b/c, w3-12a/b, w3-13a/b/c

## Escopo e método

Diff `orchestration/wave-3..orchestration/<ramo>` (two-dot; o three-dot não
mostra os ramos já absorvidos). Somente leitura: nenhum arquivo de produção
foi alterado. Testes focados, executados em cópias exportadas via `git archive`
em `/tmp/opencode/w4a05/` (sem rede, sem dependências novas, sem suíte inteira).

| Ramo | Delta vs `wave-3` | Testes focados |
| --- | --- | --- |
| `w3-11a` | nenhum (0 commits à frente; já incorporado) | n/a |
| `w3-11b` | `net_protocol_forensics.py`, `docs/W3_11B.md`, 45 testes | 45/45 OK |
| `w3-11c` | `capture_review.py`, `docs/W3_11C.md`, 37 testes | 37/37 OK |
| `w3-12a` | nenhum (0 commits à frente; já incorporado) | n/a |
| `w3-12b` | nenhum (0 commits à frente; já incorporado) | n/a |
| `w3-13a` | `vuln_context.py`, `docs/W3_13A.md`, 34 testes | 34/34 OK |
| `w3-13b` | `vuln_lifecycle.py`, `docs/W3_13B.md`, 41 testes | 41/41 OK |
| `w3-13c` | `vuln_lifecycle.py`, `docs/W3_13C.md`, 22 testes | 22/22 OK |

Os testes existentes passam; todos os achados abaixo são Lacunas não cobertas
pelos testes, confirmadas por reprodução mínima.

## Resumo

**12 bugs: 3 alto, 6 médio, 3 baixo.** Divergência doc↔código relevante em
`W3_13A.md` (scores "exatos" FIRST) e `W3_11B.md` (entradas malformadas
"ignoradas"). Nenhum arquivo proibido foi tocado pelos ramos auditados.

## Achados

| ID | Sev. | Ramo / local | Bug e evidência |
| --- | --- | --- | --- |
| W4-05-01 | **Alto** | `w3-13b` + `w3-13c` — `garbage_intel/vuln_lifecycle.py` | Os dois ramos **criam o mesmo arquivo** com implementações distintas e incompatíveis (13b: `TriageQueue`, `ExceptionRegistry`, `ImportLedger`, 2171 linhas; 13c: `parse_ghsa`, `version_status`, `export_cdx_vdr`, 1234 linhas). Merge gera conflito de arquivo novo; `test_w3_13b.py` e `test_w3_13c.py` importam o mesmo módulo e um dos conjuntos quebra. Reprodução: em `w3-13c`, `hasattr(vl, "TriageQueue") == False`. |
| W4-05-02 | **Alto** | `w3-13a` — `_cvss40_macrovector()` (linhas 592-599) | EQ1 é calculado por heurística larga `((av=="N" or pr=="N" or ui=="N") and av!="P")`; a spec FIRST reserva EQ1=1 apenas para `AV:A/PR:N/UI:N`, `AV:N/PR:L/UI:N`, `AV:N/PR:N/UI:P` (ver `_CVSS40_MAX_COMPOSED["eq1"]`). Ex.: `AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` → macro `100200`, score **8.6**; o correto é EQ1=2 (`200200`, lookup 7.0). O mesmo erro afeta `AV:A/PR:L/UI:N` e `AV:N/PR:H/UI:N`. `W3_13A.md` afirma "scores exatos v4.0". |
| W4-05-03 | **Alto** | `w3-13a` — `_round1()` (linha 554) usada em `_cvss40_score()` | CVSS v4.0 exige `Roundup` (teto), não arredondamento "half up". `_round1(4.02)=4.0`, `_roundup(4.02)=4.1`. Varredura de 432 vetores encontrou **39 divergências** de 0.1 (ex.: `AV:N/AC:L/AT:N/PR:N/UI:P/VC:H/VI:L/VA:N/...` → 7.1 em vez de 7.2). Impacto direto em ratings e filtros de severidade. |
| W4-05-04 | **Médio** | `w3-13a` — `parse_cvss()` / `_cvss40_score()` | Métricas temporais/ambientais/modificadas não têm valores validados. `MAV:Z` e `CR:Z` chegam a `_CVSS40_LEVELS[name][valor]` e levantam `KeyError` (crash), contrariando a promessa de `VulnContextError`. `E:Z` é aceito silenciosamente e tratado como `E:A`. Reprodução: `parse_cvss(V40_MAX + "/MAV:Z")`. |
| W4-05-05 | **Médio** | `w3-11b` — `_hpack_decode()` (linhas 918, 929, 961) | Índice de entrada dinâmica fora do intervalo não é verificado: `dynamic[index - len(static) - 1]` levanta `IndexError` quando o bloco HPACK referencia uma entrada inexistente. `http2_metadata()` não captura a exceção, então um frame HTTP/2 malformado de uma captura não confiável encerra a análise. Reprodução: preface + HEADERS com `block=b"\xff\x00"` (índice 127, tabela dinâmica vazia) → `IndexError: list index out of range`. `W3_11B.md` diz que pacotes malformados são ignorados. |
| W4-05-06 | **Médio** | `w3-13a` — `_canonical_cpe()` / `associate_cpe()` | `_unescape_cpe()` remove o escape de `\:`, e `_canonical_cpe()` rejoins os campos com `:` sem reescapar. Ex.: `cpe:2.3:a:acme:my\:product:1.0:...` vira `cpe:2.3:a:acme:my:product:1.0:...`, que `validate_cpe()` rejeita ("deve conter exatamente onze atributos"). `associate_cpe()` devolve um CPE inválido como se validado estivesse. |
| W4-05-07 | **Médio** | `w3-13a` — `compare_inventory_to_advisories()` (linhas 1555-1559, 1574) | `vex_by_cve` é indexado **somente por CVE**; o `product` da declaração VEX é ignorado. Uma declaração `not_affected` para produto A é aplicada a achados do produto B com o mesmo CVE. Reprodução: VEX `not_affected` para `other-product` + advisory de `lib` → `vex_status = "not_affected"`. |
| W4-05-08 | **Médio** | `w3-13a` — `compare_inventory_to_advisories()` (linhas 1560, 1565) | `inventory` é `Iterable`: quando `eol_records` é fornecido, `_build_calendar()` consome o gerador e o loop seguinte não encontra nada. Reprodução com gerador: com `eol_records` → `[]`; sem `eol_records` → 1 resultado. |
| W4-05-09 | **Médio** | `w3-13c` — `compare_patch_baseline()` (linhas 808-826) | `statuses[str(package)]` é sobrescrito pelo último SO encontrado. Com `openssl/linux=installed` e `openssl/windows=missing`, o baseline `installed` resulta em `drifted` — invertendo a ordem de entrada, resulta em `compliant`. Conformidade depende da ordem do inventário. |
| W4-05-10 | **Baixo** | `w3-13a` — `is_end_of_life()` vs `_build_calendar()` | Na data exata do EOL, `is_end_of_life()` retorna `True` (<=) enquanto o calendário marca `out_of_maintenance=False` e `approaching=True` (`days < 0`). Duas APIs contraditórias para o mesmo fato. |
| W4-05-11 | **Baixo** | `w3-11b` — `dhcp_transactions()` (linha 1639) e `arp_analysis()` (linha 1781) | Limites com `>` em vez de `>=`: aceitam `MAX_DHCP_TRANSACTIONS+1` groups e `MAX_ARP_RECORDS+1` registros antes de falhar. Off-by-one nos limites documentados. |
| W4-05-12 | **Baixo** | `w3-13b` — `_sanitize_config()` (linha 1726) | A chave é normalizada com `_norm(...).replace("_","")`, que não remove hífens nem trata prefixos comuns. `{"API-KEY": "supersecret123"}` aparece em claro no `ImportLedger` (confirmado por reprodução), contrariando a garantia de redação de segredos. |

## Top 5

1. **W4-05-01** — colisão de `vuln_lifecycle.py` entre 13b e 13c: bloqueia integração dos dois ramos.
2. **W4-05-02** — EQ1 do CVSS v4.0 calculado com heurística errada: scores incorretos.
3. **W4-05-03** — arredondamento do CVSS v4.0 difere do `Roundup` da spec: 39/432 vetores errados.
4. **W4-05-04** — `KeyError` em métricas CVSS v4.0 inválidas: crash em vez de erro validado.
5. **W4-05-05** — `IndexError` em HPACK malformado: crash de `http2_metadata()` com captura hostil.

## Verificação executada

```
python3 -m unittest tests.test_w3_11b   # 45 OK
python3 -m unittest tests.test_w3_11c   # 37 OK
python3 -m unittest tests.test_w3_13a   # 34 OK
python3 -m unittest tests.test_w3_13b   # 41 OK
python3 -m unittest tests.test_w3_13c   # 22 OK
```

Reproduções pontuais (fora do repositório, em `/tmp/opencode/w4a05/`) cobrem
cada achado acima. Não houve alteração de código de produção nem de docs
proibidos (`README`, `TESTING`, `ARCHITECTURE`, `API_REFERENCE`, `ROADMAP`,
`DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`, `DEVELOPMENT_STATUS`).
