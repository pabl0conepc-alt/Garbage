# W10-GAP-12B — fechamento de lacunas de G-0576..G-0600

Auditoria do bloco 12B (`orchestration/w3-12b`, commit de origem
`cf8fd59`) no contexto de `orchestration/wave-3`. Nenhum módulo foi
duplicado: os 25 itens continuam em `garbage_intel/industrial_net.py`,
com testes originais em `tests/test_w3_12b.py` e documentação em
`docs/W3_12B.md`. Nenhum documento proibido foi alterado (README,
TESTING, ARCHITECTURE, API_REFERENCE, ROADMAP, DATABASE_SCHEMA,
INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS).

## Verificação por ID

Colunas: **Impl.** = função pública implementada; **Doc** = linha em
`docs/W3_12B.md`; **Teste** = cobertura em `tests/test_w3_12b.py` (com
regressão nova quando marcado); **Offline** = somente stdlib, sem rede,
subprocessos ou escritura; **Não-objetivos** = sem descoberta ativa,
sem construtor de PDU, sem sessão descriptografada e sem vazamento de
identificador nos campos que prometem mascaramento.

| ID | API | Impl. | Doc | Teste | Offline | Não-objetivos | Lacuna |
| --- | --- | --- | --- | --- | --- | --- | --- |
| G-0576 | `parse_s7comm`, `s7comm_operations` | ok | ok | ok | ok | ok | não |
| G-0577 | `parse_enip`, `enip_summary` | ok | ok | ok | ok | ok | não |
| G-0578 | `parse_profinet_dcp`, `profinet_dcp_inventory` | ok | ok | ok | ok | ok | não |
| G-0579 | `classify_ethertype`, `ethertype_inventory` | ok | ok | ok + nova | ok | ok | **sim** |
| G-0580 | `parse_ptp`, `ptp_offsets`, `ptp_summary` | ok | ok | ok | ok | ok | não |
| G-0581 | `parse_ntp`, `ntp_observations` | ok | ok | ok | ok | ok | não |
| G-0582 | `detect_inconsistent_ntp_servers` | ok | ok | ok | ok | ok | não |
| G-0583 | `FIREWALL_ADAPTERS`, `parse_firewall_log` | ok | ok | ok + nova | ok | ok | **sim** |
| G-0584 | `parse_ipsec_log`, `ipsec_summary` | ok | ok | ok | ok | ok | não |
| G-0585 | `parse_openvpn_log`, `parse_wireguard_log`, `vpn_log_summary` | ok | ok | ok | ok | ok | não |
| G-0586 | `parse_wlan_controller_log`, `wlan_metadata_summary` | ok | ok | ok | ok | ok | não |
| G-0587 | `parse_syslog`, `group_syslog` | ok | ok | ok | ok | ok | não |
| G-0588 | `stp_topology_changes` | ok | ok | ok | ok | ok | não |
| G-0589 | `parse_bgp_log`, `bgp_session_states`, `render_bgp_sessions` | ok | ok | ok | ok | ok | não |
| G-0590 | `parse_bgp_prefixes`, `compare_bgp_prefixes` | ok | ok | ok | ok | ok | não |
| G-0591 | `ospf_adjacency_changes`, `ospf_summary` | ok | ok | ok | ok | ok | não |
| G-0592 | `parse_lldp_inventory`, `parse_cdp_inventory`, `reconstruct_neighbors` | ok | ok | ok | ok | ok | não |
| G-0593 | `parse_arp_table`, `parse_mac_table`, `compare_network_segments` | ok | ok | ok | ok | ok | não |
| G-0594 | `parse_dhcp_snooping_log`, `parse_dai_log`, `switch_security_events` | ok | ok | ok + nova | ok | ok | **sim** |
| G-0595 | `parse_radius_log`, `parse_tacacs_log`, `mask_identifiers`, `aaa_log_summary` | ok | ok | ok + nova | ok | **corrigido** | **sim** |
| G-0596 | `parse_qos_config` | ok | ok | ok | ok | ok | não |
| G-0597 | `parse_acl`, `compare_acls` | ok | ok | ok + nova | ok | ok | **sim** |
| G-0598 | `SYSLOG_FIELD_DICTIONARY`, `normalize_syslog_fields` | ok | ok | ok | ok | ok | não |
| G-0599 | `detect_truncated_syslog` | ok | ok | ok | ok | ok | não |
| G-0600 | `protocol_inventory`, `render_protocol_inventory` | ok | ok | ok | ok | ok | não |

## Lacunas corrigidas

1. **G-0579 — entrada hex inválida abortava o relatório.**
   `classify_ethertype("0xZZ")` chamava `int(value, 16)` sem proteção e
   levantava `ValueError`, contrariando a promessa de que uma linha ou
   pacote inválido é ignorado/sinalizado. Agora a conversão é protegida,
   valores fora de `0..0xFFFF` são marcados como `invalid`, e o item
   continua `recognized=False`/`industrial=False`. Nenhuma captura é
   afetada (EtherTypes de quadros são inteiros válidos).
2. **G-0583 — `action` não era normalizado entre adaptadores.**
   O mesmo bloqueio aparecia como `denied` (iptables), `block` (pfSense),
   `deny` (Fortinet) e `Deny` (Cisco ASA), e um `accepted` virava
   `accepted`. `_fw_event` passa a aplicar `_canonical_action`, que
   colapsa para o vocabulário único `allow`/`deny`; a detecção automática e
   os demais campos permanecem intactos.
3. **G-0594 — negação em DHCP snooping/DAI perdia a ação.**
   A checagem usava `("deny", "drop", "block")` como substring: `denied`
   e `permitted` não casavam e a ação ficava vazia. `_ACTION_RE` passa a
   reconhecer também `permitted`/`discarded`, e ambos os adaptadores
   usam `_canonical_action`, alinhados aos adaptadores de firewall.
4. **G-0595 — comando TACACS+ vazava no registro mascarado.**
   `parse_tacacs_log` não passava `command` na lista de chaves de
   `_aaa_event`; o campo `command` e o texto livre (`message`/`line`)
   mostravam `cmd=reload now` mesmo com `mask=True`, e `masked_fields`
   omitia o campo. Agora `command` é mascarado (`***`), incluído em
   `masked_fields`, e `_AAA_COMMAND_RE` remove o valor inteiro do texto
   livre. `mask=False` continua devolvendo os valores originais.
5. **G-0597 — porta de ACL atribuída ao lado errado.**
   Em `permit tcp 192.0.2.1 eq 80 any`, o analisador deixava
   `src_port` vazio e gravava `dst="eq"`/`dst_port="80"`, gerando
   comparações falsas entre Cisco e iptables. A leitura agora consome
   endereço e operador de porta em sequência para origem e destino,
   preservando máscaras wildcard e a forma `host <ip>`.

## Testes de regressão

Arquivo novo: `tests/test_w10_gap_12b.py` (6 testes).

- `test_g0579_malformed_ethertype_is_reported_not_raised`
- `test_g0583_firewall_adapters_normalize_actions`
- `test_g0594_switch_security_actions_are_canonical`
- `test_g0595_tacacs_command_is_masked_by_default`
- `test_g0597_cisco_acl_ports_stay_on_declared_side`
- `test_module_remains_stdlib_only_and_passive`

Comando executado (somente testes afetados):

```sh
python3 -m unittest tests.test_w3_12b tests.test_w10_gap_12b -q
```

Resultado: **34 testes, 0 falhas** (28 originais + 6 de regressão). A
suíte completa não foi executada. O teste de garantia inspeciona a AST
do módulo: apenas `__future__`, `hashlib`, `ipaddress`, `re`, `struct`,
`collections` e `typing` são importados (além dos módulos internos
`.errors` e `.pcap_offline`); não há funções `build_*`, `craft_*` ou
`send_*`, e capturas inválidas continuam levantando `ValidationError`.

## Arquivos alterados

- `garbage_intel/industrial_net.py` — cinco correções cirúrgicas.
- `tests/test_w10_gap_12b.py` — novo arquivo de regressão.
- `docs/W10_GAP_12B.md` — este documento.

Nenhum merge foi realizado.
