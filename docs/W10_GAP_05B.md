# W10 — fechamento de lacunas do bloco G-0226..G-0250 (W3-05B)

Auditoria feita sobre `orchestration/wave-3`. Os três arquivos do bloco
(`garbage_intel/macos_inventory.py`, `tests/test_w3_05b.py`, `docs/W3_05B.md`)
foram conferidos com `git show orchestration/w3-05b:...`: são idênticos aos
publicados na branch de origem. Nenhum módulo foi duplicado — as 25 ideias
continuam apenas em `garbage_intel/macos_inventory.py`; G-0238 não reimplementa
a contagem de slices de `garbage_intel/modules/embedded_scan.py` e não há
sobreposição de funções com `garbage_intel/macos_forensics_extra.py` (G-0204..G-0225).
Nenhum documento proibido foi editado.

## Matriz por ID

Legenda: **OK** = verificado; **corrigido** = lacuna encontrada e fechada neste
commit. "Offline" = somente biblioteca padrão, dados já em memória, sem rede,
processo, sistema de arquivos ou execução de amostra.

| ID | Implementação | Doc | Teste | Offline | Não-objetivo | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-0226 | `compare_firmware_inventories` | `W3_05B.md` | `test_w3_05b.py` + `test_w3_05b_gaps.py` | OK | só versões exportadas, sem consulta de hardware | OK |
| G-0227 | `parse_appledouble`, `classify_metadata_name` | idem | idem | OK | bytes do payload nunca devolvidos; nome é `name-only` | OK |
| G-0228 | `parse_xattr_export` | idem | idem | OK | chave→subsistema, não atribuição a pessoa; valor secreto redigido | OK |
| G-0229 | `parse_nfsv4_acl` | idem | idem | OK | principal `user:` mascarado, nenhum resolvido | OK |
| G-0230 | `parse_network_export` | idem | idem | OK | `connections_initiated: 0`, nenhum socket | OK |
| G-0231 | `parse_wifi_diagnostic` | idem | idem | OK | BSSID mascarado em texto, JSON e `Known Networks` | **corrigido** |
| G-0232 | `parse_vpn_configs`, `redact_secrets` | idem | idem | OK | chaves com sufixo/ponto e certificados também redigidos | **corrigido** |
| G-0233 | `parse_browser_extensions` | idem | idem | OK | perfil com identidade mascarado | OK |
| G-0234 | `parse_tcc_export` | idem | idem | OK | valor textual preservado; `allowed` é estado registrado | **corrigido** |
| G-0235 | `compare_tcc_snapshots` | idem | idem | OK | diff só de valores exportados | OK |
| G-0236 | `parse_login_items` | idem | idem | OK | `enabled` explícito prevalece sobre `disabled`; paths de casa mascarados | **corrigido** |
| G-0237 | `detect_rosetta_artifacts` | idem | idem | OK | marcador de inventário ≠ execução | OK |
| G-0238 | `parse_macho_architectures` | idem | idem | OK | magic ambíguo vira `unknown` com aviso; sem módulo duplicado | OK |
| G-0239 | `compare_code_signatures` | idem | idem | OK | autoridade pessoal vira `Papel: [REDACTED]` | OK |
| G-0240 | `parse_signature_report` | idem | idem | OK | nenhuma ferramenta executada | OK |
| G-0241 | `parse_apfs_volumes` | idem | idem | OK | somente campos exportados | OK |
| G-0242 | `parse_apfs_snapshots` | idem | idem | OK | nenhum snapshot montado/descriptografado | OK |
| G-0243 | `analyze_boot_indicators` | idem | idem | OK | `conclusion` sempre `None` | OK |
| G-0244 | `parse_mdm_inventory` | idem | idem | OK | dados de usuário em qualquer profundidade e IDs brutos removidos | **corrigido** |
| G-0245 | `compare_file_sharing` | idem | idem | OK | paths pessoais mascarados | OK |
| G-0246 | `parse_cups_records` | idem | idem | OK | coluna de usuário é `[REDACTED]` | OK |
| G-0247 | `artifact_completeness_profile` | idem | idem | OK | `not_observed` ≠ ausência no sistema | OK |
| G-0248 | `classify_findings` | idem | idem | OK | hipóteses por ausência nunca viram conclusão | OK |
| G-0249 | `synthetic_fixture`, `fixture_manifest`, `validate_synthetic_fixtures` | idem | idem | OK | geradas em memória, marcadas `synthetic` | OK |
| G-0250 | `parser_compatibility_report` | idem | idem | OK | tabela estática; versões não declaradas apenas avisam e ficam fora da matriz | **corrigido** |

## Lacunas encontradas e correções

1. **G-0232 (redação de segredos)** — `_is_secret_key()` reconhecia apenas
   `key` como chave exata e sufixos já conhecidos (`apikey`, `privatekey`, ...).
   Chaves como `com.example.key`, `authkey` e `serverCertificate` devolviam o
   valor em claro, contrariando o não-objetivo "chaves e certificados removidos".
   Agora `_SECRET_HINTS` também casa `key` e `cert` em qualquer posição do
   token normalizado.
2. **G-0244 (inventário MDM)** — a limpeza de campos de usuário e de
   identificadores era rasa: `fields.details.userName`, `fields.details.email`
   e o `deviceId`/`serialNumber` brutos dentro de `fields` eram emitidos.
   `_clean_mdm_fields()` percorre mapeamentos e listas recursivamente, descarta
   chaves de usuário/segredo em qualquer profundidade (listando em
   `redacted_fields`) e mascara identificadores de dispositivo; os campos
   superiores `device_id`/`serial` continuam com apenas o sufixo.
3. **G-0231 (Wi-Fi)** — BSSIDs eram mascarados apenas em linhas de texto com
   rótulo `BSSID`; registros estruturados (`{"label": "BSSID", ...}`) eram
   ignorados e entradas de `Known Networks` podiam conter o BSSID completo.
   Ambos os caminhos agora usam `_mask_mac()`.
4. **G-0250 (matriz de compatibilidade)** — `docs/W3_05B.md` afirma que versões
   e parsers não declarados geram aviso e "não entram na matriz", mas versões
   como `"99"` apareciam em `versions` e nas células com `unknown`. Agora apenas
   versões declaradas entram na matriz; as demais continuam gerando aviso.
5. **G-0234 (TCC)** — valores textuais (`allowed`, `denied`, `limited`) eram
   substituídos pelo número correspondente em `auth_value`, contrariando a
   regra "numérico ou textual é preservado". O texto exportado agora é mantido
   em `auth_value`, com `auth_label` normalizado.
6. **G-0236 (login items)** — `enabled: false` combinado com `disabled: false`
   produzia `enabled: true`, e `disabled: true` sozinho também era lido como
   `enabled: true`. A leitura agora usa chaves explícitas e só infere `enabled`
   quando ele não foi informado.

## Testes de regressão

`tests/test_w3_05b_gaps.py` cobre as cinco dimensões da auditoria:

- os 25 IDs aparecem em `docs/W3_05B.md` e neste documento;
- os três arquivos do bloco não foram duplicados (sem funções novas em
  `embedded_scan.py` nem sobreposição com `macos_forensics_extra.py`);
- AST do módulo: apenas imports da biblioteca padrão e nenhuma chamada a
  `open`, rede, subprocesso ou comando de sistema;
- um não-objetivo verificável por ID, com entradas sintéticas em memória;
- um teste por lacuna corrigida (G-0231, G-0232, G-0234, G-0236, G-0244, G-0250).

Comando executado (somente suítes afetadas):

```bash
python3 -m unittest tests.test_w3_05b tests.test_w3_05b_gaps -v
```

Resultado: **49 testes, OK** (36 originais + 13 de regressão), sem amostras
reais, sem rede e sem gravação de artefatos.

O hash do commit desta correção é informado no relatório final da subtarefa.
