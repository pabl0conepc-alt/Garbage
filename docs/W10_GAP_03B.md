# W10 — fechamento de lacunas G-0118..G-0134 (wave-3 / 03b)

Auditoria de verificação do bloco implementado em
`garbage_intel/windows_artifacts_ext.py` (referência:
`git show orchestration/w3-03b:docs/W3_03B.md`). Nenhum módulo foi duplicado:
`windows_artifacts_advanced.py` cobre G-0135..G-0150 e
`windows_artifacts.py` cobre G-0101..G-0105; o bloco 03b permanece apenas em
`windows_artifacts_ext.py`.

## Verificação por ID

| ID | Função | Implementação | Doc | Teste | Offline | Não-objetivos |
| --- | --- | --- | --- | --- | --- | --- |
| G-0118 | `parse_userassist` | ok | ok | ok | ok | ok |
| G-0119 | `parse_bam_dam` | ok | ok | ok (amplificado) | ok | **lacuna 1** — SID/perfils copiados em `key` |
| G-0120 | `compare_service_image_paths` | ok | ok | ok | ok | ok |
| G-0121 | `parse_task_definition` | ok | ok | ok | ok | ok |
| G-0122 | `compare_task_definitions` | ok | ok | ok | ok | ok |
| G-0123 | `inspect_wmi_repository` | **lacuna 3** — MOF só com classes não reportava classes/namespaces/propriedades | ok | ok (amplificado) | ok | ok |
| G-0124 | `parse_powershell_operational` | ok | ok | ok | ok | ok |
| G-0125 | `parse_psreadline_history` | ok | ok | ok | ok | ok |
| G-0126 | `compare_execution_policies` | ok | ok | ok | ok | ok |
| G-0127 | `parse_msi_install_log` | ok | ok | ok | ok | ok |
| G-0128 | `parse_converted_etl` | ok | ok | ok | ok | **lacuna 4** — faltava nota de ausência parcial |
| G-0129 | `parse_cbs_log` | ok | ok | ok | ok | **lacuna 4** — faltava nota de rotação/truncamento |
| G-0130 | `parse_setupapi_log` | ok | ok | ok | ok | ok |
| G-0131 | `inspect_usb_devices` | ok | ok | ok (amplificado) | ok | **lacuna 2** — sufixo único copiado em `device_class` |
| G-0132 | `correlate_usb_drive_letters` | ok | ok | ok (amplificado) | ok | **lacunas 2 e 4** — sufixo copiado; faltava nota de ausência |
| G-0133 | `parse_rdp_sessions` | ok | ok | ok | ok | ok |
| G-0134 | `group_process_events` | ok | ok | ok | ok | ok |
| aux | `parse_reg_export` | ok | ok | ok | ok | ok |

Offline: todos os 18 pontos de entrada rejeitam `pathlib.Path` e objetos com
`.read()` com `TypeError`; o módulo não importa `os`, `subprocess`, `socket`,
`pathlib` nem abre arquivos/hives.

## Lacunas corrigidas

1. **G-0119 (não-objetivos)** — `parse_bam_dam` devolvia a chave de registro
   completa, incluindo `S-1-5-21-...` de `UserSettings`. Agora a parte de
   perfil/SID é substituída por `{opaque-profile}` (ou `{opaque-sid}` em
   chaves genéricas), sem resolução de identidade. Nota explícita em `notes`.
2. **G-0131/G-0132 (não-objetivos)** — `device_class` copiava o sufixo
   instanciado (`7&ABCDEF&0`), contrariando a regra de que sufixos únicos só
   saem do módulo como SHA-256. Novo auxiliar `_usb_class_label` mantém somente
   o rótulo estável de classe/VID-PID; o hash continua cobrindo o token
   completo e a correlação por `MountedDevices` é preservada.
3. **G-0123 (implementação)** — exportações MOF contendo apenas declarações de
   classe resultavam em `classes`, `namespaces` e propriedades vazios. Passam a
   ser coletados independentemente de haver instâncias; declarações de
   propriedades (nome/tipo, sem valores, sem identidade) ficam em
   `declared_properties`.
4. **G-0128/G-0129/G-0132 (não-objetivos / documentação de limites)** —
   `parse_converted_etl`, `parse_cbs_log` e `correlate_usb_drive_letters` não
   registravam em `notes` que exportação parcial/rotação/ausência de letra não
   implica ausência de atividade. Notas adicionadas.

`docs/W3_03B.md` foi ajustado (contagem de testes e nota sobre
`declared_properties`). Nenhum documento proibido foi alterado.

## Testes de regressão

Adicionados 5 testes em `tests/test_w3_03b.py` (39 → 44):

- `BamDamTests.test_key_redacts_sid_and_profile`
- `WmiTests.test_class_only_mof_reports_declared_structure`
- `UsbInventoryTests.test_unique_instance_suffix_is_never_copied`
- `UsbDriveLetterTests.test_correlation_never_copies_raw_instance_suffix`
- `LimitationNoteTests.test_absence_limitations_are_documented`

Execução isolada (única suíte afetada):

```
python3 -m unittest tests.test_w3_03b -v   # Ran 44 tests — OK
```
