# W10 — fechamento de lacunas do bloco G-0101..G-0117 (W3-03A)

Auditoria feita sobre `orchestration/wave-3` (árvore igual a `orchestration/w3-03a`
para `windows_forensics.py`, `tests/test_w3_03a.py` e `docs/W3_03A.md`,
conferido com `git show orchestration/w3-03a:...`). Nenhum módulo foi duplicado:
G-0101..G-0103 continuam em `garbage_intel/windows_artifacts.py`; G-0104..G-0117
continuam em `garbage_intel/windows_forensics.py`.

## Matriz por ID

Legenda: **OK** = verificado; **corrigido** = lacuna encontrada e fechada neste
commit. "Offline" significa somente biblioteca padrão, bytes/texto já em memória,
sem rede, processo, sistema de arquivos ou execução de amostra.

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0101 | `windows_artifacts.extract_event_records` (preserva `EventRecordID`) | `docs/WINDOWS_ARTIFACTS.md`, `docs/W3_03A.md` (pulado) | `tests/test_windows_artifacts.py` | OK | BinXML não inflado | OK — sem duplicação |
| G-0102 | `windows_artifacts.channel_from_filename` | idem | idem | OK | nome de arquivo é dica, não estado do canal | OK — sem duplicação |
| G-0103 | `windows_artifacts.correlate_boot_events` | idem | idem | OK | restart é inferência, não evento observado | OK — sem duplicação |
| G-0104 | `detect_record_gaps` | `W3_03A.md` | `test_w3_03a.py` | OK | lacuna ≠ limpeza; wrap-around anotado | OK |
| G-0105 | `analyse_log_clearing` | `W3_03A.md` | `test_w3_03a.py` | OK | ausência não prova ausência de limpeza | OK |
| G-0106 | `categorise_defender_events` | `W3_03A.md` | `test_w3_03a.py` | OK | categorias indicativas | OK |
| G-0107 | `parse_firewall_w3c`, `summarize_firewall` | `W3_03A.md` | `test_w3_03a.py` + `test_w3_03a_gaps.py` | OK | contagem não é prova de comprometimento | **corrigido**: `summarize_firewall` não devolvia `notes`, contrariando a regra comum da doc; linhas sem ação/protocolo agora são explicitadas |
| G-0108 | `parse_prefetch` | `W3_03A.md` | `test_w3_03a.py` | OK | MAM comprimido não expandido; horário ≠ autoria | OK |
| G-0109 | `compare_prefetch_inventory` | `W3_03A.md` | `test_w3_03a.py` | OK | correspondência por nome é fraca | OK |
| G-0110 | `parse_amcache` (`read_hive`) | `W3_03A.md` | `test_w3_03a.py` | OK | inventário histórico, não execução | OK |
| G-0111 | `parse_appcompat_cache` | `W3_03A.md` | `test_w3_03a.py` | OK | horários podem vir de metadados do alvo | OK |
| G-0112 | `parse_srum_export`, `summarize_srum` | `W3_03A.md` | `test_w3_03a.py` | OK | ESE não parseado; linha ausente ≠ consumo zero | OK |
| G-0113 | `parse_destlist`, `parse_custom_destinations`, `parse_jump_list` | `W3_03A.md` | `test_w3_03a.py` | OK | destino não prova abertura por pessoa | OK |
| G-0114 | `parse_lnk` | `W3_03A.md` | `test_w3_03a.py` | OK | metadados do atalho não provam execução | OK |
| G-0115 | `parse_shell_item_list`, `reconstruct_shellbags`, `parse_shellbags_from_hive` | `W3_03A.md` | `test_w3_03a.py` + `test_w3_03a_gaps.py` | OK | estado persistido ≠ horário/navegação | **corrigido**: `parse_shell_item_list` não declarava o não-objetivo diretamente |
| G-0116 | `compare_hive_snapshots` | `W3_03A.md` | `test_w3_03a.py` | OK | mudança não identifica processo | OK |
| G-0117 | `list_run_keys` | `W3_03A.md` | `test_w3_03a.py` | OK | configuração de autostart ≠ execução | OK |

## Lacunas encontradas e correções

1. **G-0107 (contrato de `notes`)** — `docs/W3_03A.md` afirma que toda função
   pública devolve `dict` com `notes`, mas `summarize_firewall()` não continha a
   chave. Agora devolve notas sobre linhas ausentes, sobre o significado das
   contagens e sobre agrupamento `(unknown)` quando ação/protocolo faltam.
2. **G-0115 (não-objetivo explícito)** — o limite probatório só aparecia em
   `reconstruct_shellbags()`; `parse_shell_item_list()` agora o declara na
   própria saída, sem alterar a API (a nota é deduplicada em `_notes`).
3. **Verificação automatizada das dimensões da auditoria** — o suíte original
   testava parsers, mas não garantia cobertura documental por ID, fronteira
   offline, não duplicação de G-0101..G-0103 e presença de não-objetivo por ID.
   `tests/test_w3_03a_gaps.py` cobre essas quatro dimensões como regressão.
4. **Nenhuma lacuna de implementação ou offline** — não havia funções ausentes,
   imports de terceiros, acesso a disco/rede/processo nem módulos duplicados.

## Testes de regressão

`tests/test_w3_03a_gaps.py` (12 testes) verifica:

- presença dos 17 IDs em `docs/W3_03A.md` e neste documento, com os três
  primeiros marcados como `**pulado**`;
- G-0101..G-0103 disponíveis apenas em `windows_artifacts`, ausentes de
  `windows_forensics.__all__`, com suas notas de não-objetivo preservadas;
- AST do módulo: apenas imports da biblioteca padrão e nenhuma chamada a
  `open`, rede, subprocesso ou comando de sistema;
- as 21 funções públicas devolvem `notes`, com frases de não-objetivo
  verificadas por ID (G-0104..G-0117), incluindo os dois casos corrigidos.

Comando executado (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w3_03a tests.test_w3_03a_gaps -v
```

Resultado: **36 testes, OK** (24 originais + 12 de regressão), sem execução de
amostras reais, sem rede e sem gravação de artefatos.

O hash do commit desta correção é informado no relatório final da subtarefa.
