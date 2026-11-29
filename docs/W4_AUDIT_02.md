# W4-AUDIT-02 — auditoria das branches w3-03a, w3-03b, w3-03c, w3-04a, w3-04b

Baseline: `orchestration/wave-3`. Diffs auditados com
`git -C "/home/pablo/Documentos/Projeto Padrão/Garbage" diff orchestration/wave-3..orchestration/w3-XX`.
Somente os cinco módulos e testes novos de cada branch foram examinados; nenhum
código de produção foi modificado. Sem rede, sem dependências novas, sem suíte
completa.

## Testes focados executados

| Branch | Comando | Resultado |
| --- | --- | --- |
| w3-03a | `python3 -m unittest discover -s tests -p 'test_w3_*.py'` | 24 testes, OK |
| w3-03b | idem | 39 testes, OK |
| w3-03c | idem | 33 testes, OK |
| w3-04a | idem | 26 testes, OK |
| w3-04b | idem | 36 testes, OK |

Total: 158 testes, todos OK. Os bugs abaixo escapam justamente porque as
fixtures são sintéticas e auto-consistentes com a implementação (ex.: o gerador
de Prefetch e o bloco TrackerDataBlock de `test_w3_03a.py` usam os mesmos
offsets inválidos do parser).

## Resumo

**14 bugs**: 1 alta, 7 médias, 6 baixas.

| # | Bug | Severidade | Branch | Arquivo:linha | Sugestão |
| --- | --- | --- | --- | --- | --- |
| 1 | `parse_prefetch` lê caminho, referências e tabela de execução nos campos errados do cabeçalho: usa `0x10`/`0x14` para offset/tamanho do nome e `0x18`/`0x1C` para offset/contagem de referências. No layout documentado são `0x1C`/`0x20` (nome), `0x0C`/`0x10` (file metrics) e `0x14`/`0x18` (trace chains). Com um arquivo de layout correto o parser gera referências fabricadas (ex.: `'\x00䴀䵁\x04\x00吀...'`) e nota "file reference 128 is outside the file"; o caminho real só aparece como `heuristic_utf16`. Tabela de horários em `0x60`/`0xE0` também não é a tabela FILETIME documentada. | **Alta** | w3-03a | `garbage_intel/windows_forensics.py:520-547`, `:458`, `:553` (fixture cúmplice: `tests/test_w3_03a.py:88-107`) | Usar offsets documentados por versão; validar assinatura e tamanho de cada entrada antes de decodificar; marcar campos não validados como `None` + nota; corrigir a fixture com um cabeçalho realista. |
| 2 | `list_run_keys` não encontra chaves `Wow6432Node`: `_RUN_SUFFIXES` exige o prefixo completo `software\microsoft\...\run`, mas o caminho 32-bit é `software\wow6432node\microsoft\...\run`. Reproduzido: hive com Run sob Wow6432Node retorna `count == 0`, embora `docs/W3_03A.md` afirme explicitamente o contrário. | Média | w3-03a | `garbage_intel/windows_forensics.py:1705-1706`, `:1730`; divergência com `docs/W3_03A.md` (item G-0117) | Casar o sufixo `microsoft\windows\currentversion\run(once)` e registrar o caminho completo; adicionar teste com Wow6432Node. |
| 3 | `parse_lnk` lê o `MachineID` do TrackerDataBlock em `position+0x0C`; no MS-SHLLINK ele começa em `+0x10` (após BlockSize, Signature, Length, Version). Um bloco conforme a especificação (0x58 bytes, `DESKTOP-ABC` em `0x10`) retorna `tracker_machine_id: None`. | Média | w3-03a | `garbage_intel/windows_forensics.py:1461-1464` (`tests/test_w3_03a.py:424-427` codifica o valor em `0x0C`) | Mover a leitura para `+0x10` com `size >= 0x20` e corrigir a fixture. |
| 4 | `parse_srum_export` não trata `csv.Error`: uma linha com `\r` solto provoca `csv.Error: new-line character seen in unquoted field` e aborta o parser, contrariando a regra "linhas desconhecidas viram notas". Reproduzido com `a,b\r1,2\n`. | Média | w3-03a | `garbage_intel/windows_forensics.py:1070-1074` | Usar `io.StringIO(text, newline="")` e capturar `csv.Error` por linha, contando em `skipped`/`notes`. |
| 5 | `correlate_usb_drive_letters` só reconhece tokens `USBSTOR\` / `USB\` com `\\`; dados reais de `\DosDevices\X:` usam separadores `#` (`\??\USBSTOR#Disk&Ven_...#serial#{...}`). Reproduzido: com payload `#` o resultado é `matched_count == 0`, reason "no USB instance in value", embora o dispositivo exista. | Média | w3-03b | `garbage_intel/windows_artifacts_ext.py:306-307`, `:1508-1512` | Normalizar `#` para `\\` antes do hash; aceitar ambos os separadores e o sufixo `{guid}`; testar payload real de MountedDevices. |
| 6 | `parse_auth_log` ignora o perfil selecionado: `relevant` é construído com **todos** os perfis, então `profile='debian'` aceita `unix_chkpwd` (redundant-only) — reproduzido. Além disso, o filtro de processo descarta linhas de processos customizados, de modo que `patterns={'web': [...]}` nunca dispara para `nginx`. | Média | w3-04a | `garbage_intel/unix_artifacts.py:382`, `:402`, `:413-414`; divergência com `docs/W3_04A.md` (G-0154) | Construir `relevant` a partir dos perfis escolhidos; quando `patterns` fornece regras, não aplicar o filtro de processo a essas regras (ou exigir `process` explícito na regra). |
| 7 | `parse_dpkg_log` acessa `parts[0]` sem checar a lista: uma linha `2026-01-01 00:00:00  ` (só espaços após o timestamp) gera `IndexError: list index out of range`, contrariando a promessa de que linhas não reconhecidas viram nota. | Média | w3-04a | `garbage_intel/unix_artifacts.py:960-961` | Verificar `if not parts: _note(...); continue` antes de indexar. |
| 8 | `parse_log_rotations` ordena séries com chave `(1, -date_epoch)` para arquivos com data e `(0, generation)` para números: como o primeiro elemento difere, toda rotação numerada aparece **antes** de qualquer rotação datada, mesmo sendo mais antiga. Saída observada: `app.log`, `app.log.1`, `app.log-20260101`. `mtime` fornecido também é ignorado na ordenação. | Média | w3-04b | `garbage_intel/unix_artifacts_ext.py:438-444`; divergência com `docs/W3_04B.md` (G-0176) | Unificar a chave em um único epoch (data derivada, `mtime` quando disponível, ou `-generation` com sentinela explícita) e documentar a precedência. |
| 9 | `_srum_number` remove vírgulas antes de converter, mas o regex aceita `[.,]`: `"1,5"` vira `15` em vez de `1.5` (decimal de locale). Contamina contagens e somas de `summarize_srum`. | Baixa | w3-03a | `garbage_intel/windows_forensics.py:1043-1055` | Decidir a semântica: tratar `,` como decimal quando há um único separador, como milhar quando há três dígitos à direita; nunca converter silenciosamente para inteiro. |
| 10 | `detect_record_gaps` inverte os rótulos: para um intervalo `1 -> 4` devolve `after_event_record_id: 1` e `before_event_record_id: 4`. Mesmo admitindo a leitura "lacuna depois de 1 / antes de 4", o nome sugere o ID posterior/anterior e é facilmente interpretado ao contrário por consumidores. | Baixa | w3-03a | `garbage_intel/windows_forensics.py:203-220` | Renomear para `lower_bound_event_record_id` / `upper_bound_event_record_id` (ou trocar os valores) e ajustar testes. |
| 11 | `summarize_firewall` não devolve `notes`, embora a doc diga "toda função devolve dict com `notes`". | Baixa | w3-03a | `garbage_intel/windows_forensics.py:433-451`; divergência com `docs/W3_03A.md` ("Regras comuns") | Incluir `notes` explicando que contagens dependem das linhas exportadas. |
| 12 | `_registry_value` mantém `dword`/`qword` como texto cru: `dword:1` e `dword:00000001` são reportados como `modified`, um falso positivo em `diff_audit_policy`. | Baixa | w3-03c | `garbage_intel/windows_artifacts_advanced.py:335-357`, `:421-440` | Normalizar o valor numérico (int) mantendo `type`; comparar por valor, não por representação hexadecimal. |
| 13 | `parse_selinux_avc` extrai o timestamp de `line[:32]`, que não casa nem com o prefixo RFC 3164 (`Nov 14 22:13:20 ...`) nem com `type=AVC msg=audit(1700000000.123:45)`. Reproduzido: `timestamp` é `None` em todas as negações, inclusive em logs auditd reais. | Baixa | w3-04b | `garbage_intel/unix_artifacts_ext.py:1824` | Extrair `audit(<epoch>.<msec>:<serial>)`, ou o prefixo syslog, com regex dedicada; testar ambos os formatos. |
| 14 | `_sources` lança `ValueError` quando há mais de 500 fontes, enquanto `docs/W3_04A.md` afirma que excessos são truncados com nota. Divergência doc↔código que pode derrubar um chamador com inventários grandes. | Baixa | w3-04a | `garbage_intel/unix_artifacts.py:211-225`; divergência com `docs/W3_04A.md` ("Limites e segurança") | Truncar a lista e emitir nota (como fazem `_lines` e os demais limites) ou corrigir a documentação. |

## Top 5 (maior impacto)

1. **#1 — offsets de Prefetch (alta):** produção de caminhos e referências fabricados a partir de bytes arbitrários; é o único risco de *dados inventados* com aparência de evidência forense. A fixture do próprio branch valida o bug.
2. **#2 — Run/RunOnce Wow6432Node (média):** perda silenciosa de entradas de autostart 32-bit justamente no cenário forense mais comum; documentação promete cobertura que não existe.
3. **#5 — MountedDevices com `#` (média):** quebra a correlação USB ↔ letra de unidade em dados reais do Windows, gerando `unmatched_mappings` para devices presentes.
4. **#6 — perfil de auth.log (média):** `profile=` não controla nada e `patterns=` customizados são descartados pelo filtro de processo; a funcionalidade principal do G-0154 é parcialmente inoperante.
5. **#7 / #4 — crashes em linhas malformadas (média):** `parse_dpkg_log` (`IndexError`) e `parse_srum_export` (`csv.Error`) abortam o processamento inteiro, contrariando a política declarada de tolerância a dados ruins.

## Não-objetivos / limitações da auditoria

- Não foi executada a suíte completa, nem qualquer teste de integração, API, DB ou web.
- Nenhuma amostra real de EVTX/Prefetch/hive/ESE/auditd foi usada: o bug #1 é baseado no layout documentado do formato e confirmado por um arquivo sintético montado com esse layout; os demais são reproduzidos com dados sintéticos que exercitam diretamente o código.
- Não foi feita revisão de performance/estilo, nem alteração de código de produção.
