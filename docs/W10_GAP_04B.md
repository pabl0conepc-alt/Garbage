# W10 — fechamento de lacunas do bloco G-0176..G-0200 (W3-04B)

Auditoria feita sobre `orchestration/wave-3`. Os três arquivos do bloco
(`garbage_intel/unix_artifacts_ext.py`, `tests/test_w3_04b.py`,
`docs/W3_04B.md`) são byte-idênticos a `orchestration/w3-04b`, conferido com
`git show orchestration/w3-04b:<arquivo>` e `git hash-object`. As lacunas
abaixo são, portanto, do próprio bloco — não divergência de merge.

Fontes de auditoria consultadas (somente leitura, via `git show` de branches
irmãs): `docs/W4_AUDIT_02.md` (bugs #8 e #13, confirmados em
`docs/W5_VERIFY_02.md`), `docs/W4_AUDIT_10.md` (3 helpers só indiretos) e
`docs/W6_FIX_07.md` (23 funções de `__all__` sem teste nominal, 3 neste módulo).
Nenhum módulo foi duplicado: G-0151..G-0175 continuam em
`garbage_intel/unix_artifacts.py`; G-0176..G-0200 continuam, integralmente, em
`garbage_intel/unix_artifacts_ext.py`. Nenhum documento proibido
(README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/DATABASE_SCHEMA/
INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado e não houve merge.

Legenda: **OK** = verificado; **corrigido** = lacuna encontrada e fechada.
"Offline" = somente biblioteca padrão, texto/bytes já em memória, sem rede,
processo, filesystem, carregamento de módulo ou execução de dump.

## Matriz por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0176 | `parse_log_rotations` — série única com mtime > data do nome > geração | `W3_04B.md` + precedência documentada | `test_w3_04b.py` + `test_w3_04b_gaps.py` | OK | nomes de arquivo são rótulos; nenhum arquivo é lido | **corrigido**: ordem misturava séries e ignorava `mtime` |
| G-0177 | `parse_udev_inventory` | `W3_04B.md` | `test_w3_04b.py` | OK | inventário de texto, sem consultar sysfs | OK |
| G-0178 | `parse_network_declarations`, `compare_network_configs` | `W3_04B.md` | `test_w3_04b.py` + constantes no novo teste | OK | comparação declarativa, não prova de equivalência semântica | OK |
| G-0179 | `parse_ip_routes`, `parse_ip_rules`, `compare_ip_snapshots` | `W3_04B.md` | `test_w3_04b.py` | OK | snapshot fornecido, sem invocar `ip` | OK |
| G-0180 | `parse_nftables_ruleset` | `W3_04B.md` | `test_w3_04b.py` | OK | regras exportadas, sem tocar `nft` | OK |
| G-0181 | `parse_iptables_save` | `W3_04B.md` | `test_w3_04b.py` | OK | somente leitura; nenhuma cadeia é alterada | OK |
| G-0182 | `parse_pf_config` | `W3_04B.md` | `test_w3_04b.py` | OK | declaração exportada, sem `pfctl` | OK |
| G-0183 | `parse_kernel_modules` | `W3_04B.md` | `test_w3_04b.py` | OK | lista fornecida, sem `insmod`/`modprobe` | OK |
| G-0184 | `parse_kernel_cmdline`, `compare_kernel_cmdlines` | `W3_04B.md` | `test_w3_04b.py` + contrato direto no novo teste | OK | parâmetros salvos, sem ler `/proc/cmdline` | OK (helper com teste nominal) |
| G-0185 | `parse_sysctl_config`, `check_sysctl_baseline` | `W3_04B.md` | `test_w3_04b.py` | OK | baseline escolhido pelo chamador, sem aplicar valores | OK |
| G-0186 | `parse_dmesg` | `W3_04B.md` | `test_w3_04b.py` | OK | texto preservado, sem `dmesg` em tempo real | OK |
| G-0187 | `build_crash_debug_plan` | `W3_04B.md` | `test_w3_04b.py` + novo teste | OK | `executed=False`, argv com `<working-copy>`, depende de revisão do operador | OK |
| G-0188 | `classify_core_dump`, `inspect_core_dumps` | `W3_04B.md` | `test_w3_04b.py` + constantes no novo teste | OK | `executed=0`, `loaded=False`; magic/hash, nunca carrega o dump | OK |
| G-0189 | `parse_coredumpctl_info` | `W3_04B.md` | `test_w3_04b.py` + novo teste | OK | campos de pessoa/home descartados; só basename, sinal e pacote | OK |
| G-0190 | `parse_service_logs` | `W3_04B.md` | `test_w3_04b.py` + novo teste | OK | tokens de conta redacionados na amostra | **corrigido**: `ruser=` não era redacionado |
| G-0191 | `parse_ip_interfaces`, `compare_interface_snapshots` | `W3_04B.md` | `test_w3_04b.py` | OK | estado comparado é o da coleta, não o vivo | OK |
| G-0192 | `parse_dns_resolver_config`, `compare_resolver_snapshots` | `W3_04B.md` | `test_w3_04b.py` | OK | configuração declarada, sem alterar resolvedor | OK |
| G-0193 | `parse_pam_config`, `check_pam_baseline` | `W3_04B.md` | `test_w3_04b.py` | OK | pilhas não são avaliadas nem executadas | OK |
| G-0194 | `parse_sudoers_text`, `map_sudoers` | `W3_04B.md` | `test_w3_04b.py` + novo teste | OK | privilégios nunca avaliados; seletores e regras não reproduzidos | **corrigido**: `Defaults:user`/`@host`/`!cmd` vazavam identificadores |
| G-0195 | `find_setid_files` | `W3_04B.md` | `test_w3_04b.py` | OK | metadados fornecidos; nenhum `stat` no filesystem | OK |
| G-0196 | `parse_posix_acl`, `compare_directory_snapshots` | `W3_04B.md` | `test_w3_04b.py` | OK | modo/ACL comparados, sem `chmod`/`setfacl` | OK |
| G-0197 | `parse_extended_attributes` | `W3_04B.md` | `test_w3_04b.py` + constante no novo teste | OK | flags lidas de texto; atributos não são modificados | OK |
| G-0198 | `parse_selinux_avc`, `group_avc_denials` | `W3_04B.md` + formatos documentados | `test_w3_04b.py` + novo teste | OK | negações agrupadas; `comm=`/pessoas não são coletados | **corrigido**: timestamp de `audit(...)` e syslog era perdido |
| G-0199 | `parse_apparmor_logs` | `W3_04B.md` | `test_w3_04b.py` + novo teste | OK | perfis under `/home`, `/Users`, `/root` redacionados nos dois lados | **corrigido**: perfil do log vazava diretório de usuário |
| G-0200 | `checklist_for_family`, `build_artifact_checklist`, `FAMILY_ARTIFACTS` | `W3_04B.md` | `test_w3_04b.py` + novo teste | OK | rótulos apenas; nenhuma verificação de existência real | **corrigido**: nota de não-objetivo explícita |

## Lacunas encontradas e correções

1. **G-0176 (W4-AUDIT-02 #8 / W5-VERIFY-02 #8, média).** A chave de ordenação
   era `(1, -date_epoch)` para nomes com data e `(0, generation)` para números;
   como o primeiro elemento diferia, toda rotação numerada vinha antes da
   datada, e `mtime` era gravado no registro mas nunca usado. Agora há uma
   única chave comparável: `mtime` > data do nome > geração, com o arquivo ativo
   (geração 0) como o mais recente quando faltam os dois primeiros. A
   precedência é declarada em `notes`. Regressão:
   `test_g0176_newest_first_across_dates_generations_and_mtime`.
2. **G-0198 (W4-AUDIT-02 #13 / W5-VERIFY-02 #13, baixa).**
   `_parse_timestamp(line[:32])` só aceitava ISO/epoch puro, então
   `timestamp` era sempre `None` em logs RFC 3164 e auditd. Agora extrai
   `audit(<epoch>.<msec>:<serial>)`; prefixes syslog sem ano são preservados
   em `raw_timestamp` com nota, sem inventar ano. Regressão:
   `test_g0198_auditd_epoch_and_yearless_syslog_timestamps`.
3. **G-0190 (não-objetivo "sem perfis de pessoas").** `_redact_principals`
   cobria `for`, `user`, `logname` e `uid`, mas não `ruser=`, deixando contas em
   amostras PAM/sshd. Agora `ruser`/`RUSER` são redacionados nas duas formas.
   Regressão: `test_g0190_ruser_token_is_redacted`.
4. **G-0194 (não-objetivo "regras nunca reproduzidas").** `Defaults:alice`,
   `Defaults@bob`, `Defaults!RESTART` e `Defaults>ops` eram devolvidos em
   `defaults` como se fossem opções, expondo usuário/host/comando. Seletores
   agora são contados e anotados, nunca mantidos. Regressão:
   `test_g0194_defaults_selectors_are_not_reproduced`.
5. **G-0199 (não-objetivo de redação).** O campo `profile` do log era devolvido
   cru; um perfil em `/home/pablo/...` identificava uma pessoa. O caminho agora
   passa por `_safe_resource` também no lado das declarações, de modo que
   `declared` continua correto. Regressão:
   `test_g0199_user_profile_is_redacted_and_declared_match_survives`.
6. **Cobertura (W4-AUDIT-10 / W6-FIX-07).** `parse_kernel_cmdline`,
   `parse_sudoers_text` e `compare_snapshot_items` só eram chamados por
   intermediários; as constantes `MAX_ITEMS`, `CRASH_DUMP_MAGICS`,
   `LSATTR_FLAGS`, `SERVICE_LOG_PATTERNS` e `NETWORK_FIELD_ALIASES` não tinham
   chamada nominal. Passaram a ter contrato direto, assim como as quatro
   dimensões da auditoria (doc por ID, fronteira offline, ausência de
   duplicação e não-objetivos) e o contrato uniforme de `ArtifactReport`.
   `build_artifact_checklist` também passou a declarar explicitamente o
   não-objetivo "labels only; no filesystem existence check".

## Hipóteses refutadas (sem alteração)

- G-0178: `method=auto` e `DHCP=yes` divergem de propósito em `conflict`; a doc
  já define a comparação como declarativa, não semântica.
- G-0187/G-0188: nenhum caminho de código executa depurador, carrega módulo ou
  abre dump; o AST do módulo não contém `open`, `subprocess`, `socket`,
  `eval`, `exec` ou `Popen`.
- G-0195/G-0196/G-0197: modo textual e numérico, ACLs `default:` e flags
  `lsattr`/`getfattr` são lidos apenas do texto fornecido.
- G-0200: `checklist_for_family("plan9")` já levanta `KeyError` (documentado);
  nenhuma família nova foi adicionada.

## Testes de regressão

`tests/test_w3_04b_gaps.py` (18 testes) cobre: os 25 IDs em `W3_04B.md` e neste
documento, com uma coluna de não-objetivo por ID; ausência de API/funções
duplicadas em relação a `unix_artifacts.py`; AST com imports somente stdlib e
sem chamadas de filesystem/rede/processo; recusa de `Path` nas entradas de
texto; `ArtifactReport` para todas as funções públicas; os seis pontos acima;
e os oito símbolos públicos sem chamada nominal.

Comando executado (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w3_04b tests.test_w3_04b_gaps -v
```

Resultado: **54 testes, OK** (36 originais + 18 de regressão), sem rede, sem
amostras reais e sem gravação de artefatos. O hash do commit desta correção é
informado no relatório final da subtarefa.
