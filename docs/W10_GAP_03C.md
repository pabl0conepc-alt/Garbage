# W10_GAP_03C — Fechamento de lacunas de G-0135..G-0150

Branch: `orchestration/w10-w3-03c` (sem merge). Base: `orchestration/wave-3`.
Fonte conferida com `git show orchestration/w3-03c:...`; o módulo
`garbage_intel/windows_artifacts_advanced.py`, os testes `tests/test_w3_03c.py` e
`docs/W3_03C.md` chegaram idênticos à versão publicada. Nenhum módulo foi
duplicado: todas as correções foram feitas no módulo existente.

Critérios verificados por ideia: implementação presente, documentação em
`docs/W3_03C.md`, teste em `tests/test_w3_03c.py`, operação offline/pura e
respeito aos não-objetivos (nenhuma execução, leitura de arquivo, rede, WMI,
BinXML, firmware, conteúdo de memória, chaves ou identidades).

## Auditoria por ID

| ID | Implementação | Doc | Teste | Offline | Não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0135 | `analyse_service_changes` | Sim | Sim | Sim | Contas/mensagens não copiadas; sem inferência de autoria | OK + reuso do resultado corrigido |
| G-0136 | `parse_audit_policy_snapshot`, `diff_audit_policy` | Sim | Sim | Sim | `.reg` apenas como texto; segredos redigidos por digest | OK |
| G-0137 | `parse_wef_subscriptions`, `analyse_forwarded_events` | Sim | Sim | Sim | Nenhuma coleta/conexão WEF; hosts são rótulos técnicos | OK |
| G-0138 | `import_bitlocker_inventory` | Sim | Sim | Sim | Nenhuma chave/senha/recuperação armazenada | OK + aliases de exportação legível corrigidos |
| G-0139 | `inspect_paging_files` | Sim | Sim | Sim | Nenhum arquivo aberto; campos de conteúdo ignorados | OK + detecção de maiúsculas corrigida |
| G-0140 | `parse_wer_reports`, `group_wer_failures` | Sim | Sim | Sim | Stacks/dumps/usuários não lidos | OK + caminho de aplicação reduzido ao basename |
| G-0141 | `parse_reliability_report` | Sim | Sim | Sim | XML com `DOCTYPE` recusado; texto descritivo ignorado | OK |
| G-0142 | `analyse_secure_boot` | Sim | Sim | Sim | Firmware não consultado; ausência ≠ desativado | OK |
| G-0143 | `parse_appx_inventory`, `diff_appx_inventories` | Sim | Sim | Sim | Campos de conta descartados | OK + contagem de `Author`/`Owner`/`Creator` corrigida |
| G-0144 | `analyse_notification_metadata` | Sim | Sim | Sim | Texto/título/corpo e autoria descartados | OK + autoria da notificação contabilizada |
| G-0145 | `build_completeness_profile` | Sim | Sim | Sim | Cobertura de coleta, não atividade | OK + mapeamento `{fonte: metadados}` aceito |
| G-0146 | `list_uncollected_sources` | Sim | Sim | Sim | Fonte não coletada não implica inatividade | OK + mesmo input de coleta corrigido |
| G-0147 | `render_xpath_query`, `build_evtx_triage_queries` | Sim | Sim | Sim | Consultas inertes (`executed: False`); filtros inválidos em `skipped` | OK + resultado reutilizável como entrada |
| G-0148 | `import_evtx_bookmarks`, `export_evtx_bookmarks` | Sim | Sim | Sim | Somente referências; serialização em memória | OK + ida e volta de export/import corrigida |
| G-0149 | `parser_versions`, `stamp_parser_version` | Sim | Sim | Sim | Selo em todos os 14 resultados | OK |
| G-0150 | `build_synthetic_evtx`, `synthetic_evtx_corpus` | Sim | Sim | Sim | Bytes determinísticos, sem BinXML/Event ID/dados pessoais | OK |

## Lacunas corrigidas

1. **G-0143** — `dropped_user_fields` contava apenas chaves com `user`;
   `Author`, `Owner` e `Creator` eram descartados do conteúdo, mas não
   contabilizados. Agora `_is_person_key()` cobre todos os rótulos de
   autoria/conta.
2. **G-0144** — `dropped_identity_fields` contabilizava apenas tarefas de
   manutenção; `Author` em notificações não era contado. Passou a usar o mesmo
   critério das outras ideias.
3. **G-0140** — `ApplicationName` podia trazer `C:\Users\...`; passou a ser
   reduzido ao basename, como já ocorria com o módulo falho, evitando nomes de
   conta no agrupamento.
4. **G-0145/G-0146** — uma coleta representada como `{fonte: metadados}` era
   interpretada como um único registro sem nome, marcando todas as fontes como
   não coletadas. As chaves do mapeamento passaram a ser reconhecidas como
   fontes quando nenhum campo rotulado é encontrado.
5. **G-0138** — exportações JSON/CSV com rótulos legíveis (`Protection Status`,
   `Encryption Method`, `Key Protectors` com texto separado por vírgulas) não
   eram normalizadas; `_bitlocker_field()` aceita esses aliases, mantendo o
   filtro de material secreto.
6. **G-0139** — `Content`/`RAW` em maiúsculas não eram contados em
   `dropped_content_fields`; a verificação passou a ser insensível a caixa.
7. **G-0147/G-0148/G-0135** — resultados com contêineres `queries`,
   `bookmarks`, `changes` e `reports` não podiam ser reutilizados como entrada.
   `_mapping_records()` passou a reconhecer esses contêineres e
   `import_evtx_bookmarks()` aceita diretamente a saída de
   `export_evtx_bookmarks()`.

Nenhuma versão de parser foi alterada: as correções preservam a API e o selo
`1.0.0` registrado em G-0149.

## Testes

Somente o módulo afetado foi executado:

```
python3 -m unittest tests.test_w3_03c -q
Ran 42 tests in 0.019s — OK
```

Os 9 testes de regressão adicionados em `GapClosureTests` cobrem cada lacuna acima com
dados sintéticos, sem arquivos, processos, soquetes ou rede.
