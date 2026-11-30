# W10 — fechamento de lacunas do bloco G-0151..G-0175 (W3-04A)

Branch: `orchestration/w10-w3-04a`. Base: `9105383` (`orchestration/wave-3`).
Referência: `orchestration/w3-04a` (`79d3ad6`), comparada via `git show` —
`docs/W3_04A.md`, `garbage_intel/unix_artifacts.py`,
`garbage_intel/linux_artifacts.py` e `tests/test_w3_04a.py` são idênticos na
árvore integrada. Portanto as lacunas abaixo são do próprio bloco, não
divergência de merge. Nenhum merge, nenhum módulo duplicado e nenhum documento
protegido (README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT*/DEVELOPMENT_STATUS) foi alterado.

## Método

Para cada ID foram conferidos: (a) implementação, (b) descrição em
`docs/W3_04A.md` / `docs/LINUX_ARTIFACTS.md`, (c) teste nominal em
`tests/test_w3_04a.py` / `tests/test_linux_artifacts.py` /
`tests/test_edge_linux_artifacts.py`, (d) fronteira offline (stdlib, texto/bytes
já em memória, sem rede, processo, arquivo, montagem, serviço ou execução de
amostra) e (e) não-objetivos. Foram cruzados `W4_AUDIT_10`, `W5_VERIFY_02`
(itens 6, 7 e 14, confirmados), `W5_VERIFY_11` (item 3, confirmado),
`W5_VERIFY_12` (C2) e as correções já revisadas em `W6_FIX_01`, `W6_FIX_04` e
`W6_FIX_09`, que não haviam chegado à linha `wave-3`.

## Matriz por ID

Legenda: **OK** = verificado; **corrigido** = lacuna encontrada e fechada neste
commit. "Offline" = stdlib, somente dados em memória, sem efeitos externos.

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0151 | `linux_artifacts.parse_journal_export` | `LINUX_ARTIFACTS.md`, `W3_04A.md` (**pulado**) | `test_linux_artifacts`, `test_edge_linux_artifacts` | OK | exportação já coletada; nunca invoca `journalctl` | OK — sem duplicação |
| G-0152 | `linux_artifacts.group_by_boot`, `summarize_boot` | idem | idem | OK | agrupa texto recebido, sem consultar o host | OK — sem duplicação |
| G-0153 | `linux_artifacts.reconstruct_boots`, leitores utmp/lastlog | idem | idem | OK | boot reconstruído é inferência, não evento do sistema vivo | OK — sem duplicação |
| G-0154 | `parse_auth_log` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | nenhum processo do host é executado; rótulos nunca abertos | **corrigido**: perfil e `patterns` agora são honrados (W5-02 #6); regex do operador sobrevive ao filtro de processo |
| G-0155 | `parse_audit_log` | `W3_04A.md` | `test_w3_04a` | OK | somente linhas de texto; sem consulta ao auditd | OK |
| G-0156 | `group_audit_by_serial` | `W3_04A.md` | `test_w3_04a` | OK | agrupa serial declarado, não identidade de pessoas | OK |
| G-0157 | `parse_sudo_log` | `W3_04A.md` | `test_w3_04a` | OK | comando declarado não prova execução | OK |
| G-0158 | `parse_ssh_auth_log`, `group_ssh_by_method` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | nenhuma conexão SSH e nenhuma conta em claro na saída | **corrigido**: `account` e o nome da conta em `message` são redactados (W5-11 #3 / W5-12 C2) |
| G-0159 | `analyze_sshd_config` | `W3_04A.md` | `test_w3_04a` | OK | usa saída coletada; blocos `Match` sinalizados, não assumidos globais | OK |
| G-0160 | `parse_authorized_keys`, `summarize_authorized_keys` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | chaves privadas ignoradas; sem fingerprint de chave privada | **corrigido**: excesso de fontes truncado com nota, sem `ValueError` (W5-02 #14) |
| G-0161 | `parse_known_hosts`, `compare_known_hosts` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | hosts `|1|` comparáveis só com salt igual; sem DNS/rede | **corrigido**: mesmo truncamento com nota em `compare_known_hosts` |
| G-0162 | `parse_dpkg_log`, `parse_apt_history`, `parse_unattended_upgrades`, `parse_apt_log` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | operação declarada ≠ execução observada; nada é instalado | **corrigido**: entrada dpkg vazia vira nota, sem `IndexError` (W5-02 #7) |
| G-0163 | `parse_dnf_log`, `parse_rpm_log` | `W3_04A.md` | `test_w3_04a` | OK | aceita `dnf`/`yum`/`rpm` em texto; sem transação real | OK |
| G-0164 | `parse_pacman_log`, `parse_pacman_desc` | `W3_04A.md` | `test_w3_04a` | OK | metadados locais lidos como texto; sem `pacman` | OK |
| G-0165 | `parse_zypper_log` | `W3_04A.md` | `test_w3_04a` | OK | histórico declarado, sem repositório remoto | OK |
| G-0166 | `parse_apk_history` | `W3_04A.md` | `test_w3_04a` | OK | sequência é a ordem de leitura, não ordem de execução verificada | OK |
| G-0167 | `parse_pkg_add_log`, `parse_openbsd_pkg_meta` | `W3_04A.md` | `test_w3_04a` | OK | inventário histórico; sem `pkg_add` | OK |
| G-0168 | `parse_freebsd_pkg_log`, `parse_pkg_info` | `W3_04A.md` | `test_w3_04a` | OK | inventário declarado; sem `pkg` | OK |
| G-0169 | `inventory_openrc` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | runlevel declarado ≠ serviço ativo | **corrigido**: truncamento de fontes com nota |
| G-0170 | `inventory_systemd_units` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | unidades lidas do texto; nunca consultadas ao systemd | **corrigido**: truncamento de fontes com nota |
| G-0171 | `systemd_dependency_graph` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | grafo descreve **apenas declarações**; nenhuma unidade iniciada | **corrigido**: passou a devolver `notes` (contrato comum do módulo), mantendo `note` por compatibilidade |
| G-0172 | `describe_calendar`, `parse_systemd_timers` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | **não calcula** a próxima execução | **corrigido**: `describe_calendar` declara o limite em `notes` |
| G-0173 | `parse_crontab`, `parse_anacron`, `inventory_cron_sources` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | escalonamento declarado ≠ execução; rótulos sob `/etc/` não são abertos | **corrigido**: truncamento de fontes com nota |
| G-0174 | `parse_at_queue`, `parse_at_log` | `W3_04A.md` | `test_w3_04a` | OK | fila preservada em texto; sem `at`/`atd` | OK |
| G-0175 | `parse_logrotate_config`, `associate_logrotate_rules` | `W3_04A.md` | `test_w3_04a` + `test_w3_04a_gaps` | OK | associação por `fnmatch` sobre nomes; nenhum arquivo de log é lido | **corrigido**: truncamento de configurações com nota |

## Lacunas encontradas e correções

1. **G-0154 — perfil e `patterns` ignorados (W5-02 #6, CONFIRMADO).** O filtro
   usava a união de perfis (`AUTH_PROFILES.values()`) mesmo quando um perfil
   específico era pedido, e descartava linhas cujo processo não estava na lista,
   inclusive quando o chamador fornecia uma regex em `patterns`. Agora `relevant`
   deriva somente dos perfis selecionados e as regras do operador são marcadas e
   avaliadas mesmo para processos desconhecidos, sem inventar categoria quando
   não há match.
2. **G-0158 — conta em claro (W5-11 #3 / W5-12 C2, CONFIRMADO).**
   `parse_ssh_auth_log()` devolvia `account` e `message` com o nome da conta.
   Agora `account` é `<redacted>` e o nome é removido da mensagem; método,
   endereço, porta e agrupamento por método permanecem intactos. Nenhuma consulta
  externa é feita.
3. **G-0162 — `IndexError` em entrada dpkg vazia (W5-02 #7, CONFIRMADO).**
   `"2026-01-01 00:00:00  "` agora gera nota e é ignorada, sem abortar a leitura.
4. **G-0160/0161/0169/0170/0173/0175 — limite de fontes (W5-02 #14,
   CONFIRMADO).** `docs/W3_04A.md` promete "excessos são truncados com nota",
   mas `_sources()` levantava `ValueError` acima de `MAX_SOURCES`, derrubando
   `inventory_cron_sources()` e os demais chamadores. `_sources()` aceita agora
   a lista de notas do chamador e trunca; os seis chamadores foram atualizados.
5. **G-0171/G-0172 — contrato de `notes`.** `systemd_dependency_graph()`
   devolvia `note` (string) e `describe_calendar()` não devolvia `notes`,
   contrariando a regra comum do módulo ("linhas desconhecidas viram notas" e
   resultados serializáveis). Ambos passam a devolver `notes` (lista); `note`
   é mantido em G-0171 por compatibilidade. Os não-objetivos (grafo somente
   declarativo; calendário não calcula a próxima execução) ficam explícitos
   na saída.
6. **Cobertura documental de G-0151..G-0153.** Eram citados apenas no parágrafo
   introdutório de `docs/W3_04A.md`. A tabela "Cobertura por item" agora os
   registra como **pulado**, apontando o módulo e o teste de origem.

Nenhuma lacuna de implementação, teste nominal, fronteira offline ou
duplicação de módulo foi encontrada além das acima: as 25 funções públicas de
`unix_artifacts.__all__` continuam em um único módulo e os três IDs iniciais
continuam apenas em `linux_artifacts.py`.

## Testes de regressão

`tests/test_w3_04a_gaps.py` verifica as quatro dimensões da auditoria e os seis
pontos corrigidos: presença dos 25 IDs nos documentos, marcação de
**pulado** para G-0151..G-0153, ausência de duplicação, AST do módulo com
imports apenas da biblioteca padrão e nenhuma chamada a arquivo/rede/processo,
contrato de `notes` em todas as funções públicas, e os casos de regressão
(perfil/patterns, redação de conta, dpkg vazio, truncamento de fontes, grafo e
calendário).

Comando executado (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w3_04a tests.test_w3_04a_gaps -v
```

O hash do commit desta correção é informado no relatório final da subtarefa.
