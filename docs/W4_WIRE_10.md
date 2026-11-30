# W4-WIRE-10 — Verificação final de segurança da Onda 3

Este documento **planeja e registra** o cruzamento de segurança dos módulos novos da
Onda 3 com `tools/security_scan.py`. É somente leitura: nenhum código de produção foi
alterado e nenhum documento proibido (README, TESTING, ARCHITECTURE, API_REFERENCE,
ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) foi tocado.

## Escopo e método

- Base: `orchestration/wave-2` (`0af25b5`). Foram examinadas as 60 branches
  `orchestration/w3-*`; 44 têm commits próprios e 16 permanecem na base.
- Corpo analisado: **57 arquivos de produção novos** (49 módulos em
  `garbage_intel/` e 8 arquivos do pacote `garbage_intel/container_formats/`).
  Para cada caminho foi tomada a versão final da branch de maior ordem que o
  contém — um *merge simulado* montado com `git show <branch>:<path>`.
- `tools/security_scan.py` foi importado e executado sobre esse corpus
  (`security_scan.scan_paths`). A ferramenta não abre rede, não executa o código
  inspecionado e não ecoa valores de código; é stdlib-only.
- Complemento: varredura AST/regex para os cinco invariantes abaixo, pois o
  scanner cobre diretamente apenas rede (`GUARD_001`), segredos, XXE, `eval` e
  caminhos. Nenhum teste foi executado e nenhuma dependência foi instalada.

### Invariantes verificados

| ID | Invariante | Como foi verificado |
| --- | --- | --- |
| I1 | Nenhum módulo novo faz rede | `GUARD_001` do scanner + AST de imports/chamadas (`socket`, `urllib`, `http.client`, `requests`, `httpx`, `aiohttp`, `ftplib`, `smtplib`, `urlopen`, `connect`, `fetch`). |
| I2 | Nenhum executa subprocessos | AST de `subprocess`, `os.system/popen/spawn/exec`, `multiprocessing`, `ProcessPoolExecutor`, `eval`/`exec`. |
| I3 | Nenhum escreve em evidências | Busca de `evidence.add_evidence`, `storage_directory`, escrita em `evidence/` e escrita de arquivos em geral, com classificação do destino. |
| I4 | Nenhum emite dados de pessoas | Inspeção manual de campos `author`, `owner`, `account`, `username`, `email`, `phone`, `principal`, coordenadas e de `raw` devolvido; distinção entre máscara/"label" e valor copiado. |
| I5 | Todos respeitam limites de tamanho | Todo arquivo < 2 MiB (`MAX_FILE_BYTES` do scanner) e presença de cotas explícitas (`MAX_*`/`max_*`) nos analisadores; maiores: 135 KiB (`k8s_audit.py`). |

## Resultado consolidado

| Invariante | Situação | Resumo |
| --- | --- | --- |
| I1 — rede | **OK (57/57)** | Zero `GUARD_001`. Único `import socket` é `resilience_checks.py`, usado para **bloquear** `socket.socket`/`create_connection` no filho isolado. `urllib.parse` e `shlex.split` são apenas parse/tokenização; `http.get` em `k8s_audit.py` e `net_protocol_forensics.py` é `.get()` de dicionário. |
| I2 — subprocessos | **1 achado** | `resilience_checks.py` chama `subprocess.run` (isolamento de parser de terceiros, G-1180). É uma exceção explícita e precisa de decisão do orquestrador. |
| I3 — evidências | **OK (57/57)** | Nenhum módulo importa `garbage_intel.evidence`, chama `add_evidence` ou grava no diretório `evidence/`. Escritas existentes vão para `output_dir` do chamador, arquivos temporários, fixtures sintéticos ou um banco SQLite local de filas. Ver ressalvas em `cloud_posture.py`, `data_governance.py` e `capture_review.py`. |
| I4 — dados de pessoas | **6 achados** | `unix_artifacts`, `unix_artifacts_ext`, `detection_lifecycle`, `supply_chain`, `temporal_hunt` e (em menor grau) `cloud_posture` copiam valores de conta/autor/proprietário ou o registro bruto. Os demais 51 módulos mascaram, contam ou descartam esses campos. |
| I5 — limites | **OK (57/57)** | Nenhum arquivo passa de 2 MiB; todos os analisadores declaram cotas de bytes/entradas/profundidade. `container_formats/__init__.py` e `container_formats/support.py` não declaram cotas porque não fazem parsing (são reexports e tabela de capacidades). |

`security_scan.py` emitiu **77 achados**: 3 `XXE_001` (HIGH, todos em `document_containers.py`) e
74 `PATH_001` (MEDIUM, heurísticos, em 22 módulos). **Zero** `SECRET_*`, `EVAL_*`,
`PATH_002` ou `GUARD_001`.

## Tabela módulo / veredito / achado

Vereditos: **APROVADO** = sem achado; **RESSALVA** = apenas `PATH_001` heurístico ou
escrita local inofensiva; **ATENÇÃO** = achado que requer decisão antes do merge final.

| Módulo (versão final) | Veredito | Achado |
| --- | --- | --- |
| `garbage_intel/acquisition_ops.py` (w3-01c) | RESSALVA | `PATH_001`×2; caminhos vêm do chamador, sem OPEN externo. I1–I4 ok. |
| `garbage_intel/acquisition_workflow.py` (w3-01b) | APROVADO | Scanner limpo; assinatura HMAC com chave do operador, nunca gravada. |
| `garbage_intel/forensic_acquisition.py` (w3-01a) | APROVADO | Scanner limpo; cópia só em streams do chamador, sem ferramenta implícita. |
| `garbage_intel/filesystem_layout.py` (w3-02a) | APROVADO | Scanner limpo; 22 cotas explícitas. |
| `garbage_intel/fs_structures.py` (w3-02b) | APROVADO | Scanner limpo; escritas apenas em fixtures sintéticos. |
| `garbage_intel/windows_forensics.py` (w3-03a) | APROVADO | Scanner limpo; leitura de hives/registros fornecidos. |
| `garbage_intel/windows_artifacts_ext.py` (w3-03b) | APROVADO | Scanner limpo; `UserId`/`Author` e sufixos de instância omitidos/hasheados. |
| `garbage_intel/windows_artifacts_advanced.py` (w3-03c) | APROVADO | Scanner limpo; `_PERSON_NAME_RE` impede nomes de pessoas. |
| `garbage_intel/unix_artifacts.py` (w3-04a) | **ATENÇÃO** | **I4:** `parse_ssh_auth_log()` devolve `account` e `message` sem máscara (nomes de conta de SSH). O agrupamento oculta contas, mas os eventos brutos não. |
| `garbage_intel/unix_artifacts_ext.py` (w3-04b) | **ATENÇÃO** | **I4:** `compare_directory_snapshots()` copia `owner`/`group` (contas POSIX) para o diffs; máscara ausente. |
| `garbage_intel/macos_forensics_extra.py` (w3-05a) | RESSALVA | `PATH_001`×4; atributos `author`/recipient/name do Spotlight são mascarados em `_safe_text`. |
| `garbage_intel/macos_inventory.py` (w3-05b) | APROVADO | Scanner limpo; `safe_path` e `parse_mdm_inventory` redactionam e-mail, home e usuários. |
| `garbage_intel/browser_local_artifacts.py` (w3-06a) | RESSALVA | `PATH_001`×4; SQLite aberta em `mode=ro&immutable=1`, credenciais de URL redactionadas. |
| `garbage_intel/browser_profile_artifacts.py` (w3-06b) | RESSALVA | `PATH_001`×2; `username` e demais camidos sensíveis estão na lista de exclusão; sem atribuição a pessoa. |
| `garbage_intel/local_app_artifacts.py` (w3-06c) | RESSALVA | `PATH_001`×6; escritas apenas em fixtures sintéticos locais. I3 ok. |
| `garbage_intel/mobile_diagnostics.py` (w3-07a) | RESSALVA | `PATH_001`×17 (todas heurísticas, p.ex. `_category()`); whitelist de chaves técnicas, owner names redactionados. |
| `garbage_intel/mobile_backup.py` (w3-07b) | RESSALVA | `PATH_001`×1; números de telefone, SMS, contatos e coordenadas são descartados. |
| `garbage_intel/document_containers.py` (w3-08a) | **ATENÇÃO** | **Scanner HIGH:** `XXE_001`×3 (linhas 781, 1172, 1583) — `ET.fromstring()` sem guarda DTD/entidade. Payload limitado a `_MAX_XML` = 2 MiB, mas sem `defusedxml`/rejeição de `<!DOCTYPE>`. |
| `garbage_intel/container_formats/__init__.py` (w3-08b) | APROVADO | Reexports; sem parsing, sem I/O e sem cotas necessárias. |
| `garbage_intel/container_formats/_common.py` (w3-08b) | APROVADO | `urllib.parse` para parsing apenas; 5 cotas (`MAX_INPUT_BYTES`, `MAX_XML_BYTES`, …). |
| `garbage_intel/container_formats/calendar_cards.py` (w3-08b) | APROVADO | vCard/iCal: `personal_values_emitted=False`; somente nomes e contagens de campos. |
| `garbage_intel/container_formats/columnar.py` (w3-08b) | APROVADO | Cotas de profundidade/strings; scanner limpo. |
| `garbage_intel/container_formats/geo_cad.py` (w3-08b) | RESSALVA | `PATH_001`×2; SQLite local somente leitura. |
| `garbage_intel/container_formats/mailboxes.py` (w3-08b) | RESSALVA | `PATH_001`×1; remetente normalizado para `<address>`; sem valor de pessoa. |
| `garbage_intel/container_formats/odf_epub.py` (w3-08b) | APROVADO | Scanner limpo; `MAX_ITEMS`. |
| `garbage_intel/container_formats/support.py` (w3-08b) | APROVADO | Tabela de capacidades; sem parsing e sem I/O. |
| `garbage_intel/container_formats/tabular.py` (w3-08b) | APROVADO | Scanner limpo; cotas de itens/texto. |
| `garbage_intel/cloud_posture.py` (w3-09c) | RESSALVA | `PATH_001`×3; grava **cópias** de arquivos de entrada em `output_dir` do chamador + `manifest.json` — não grava no store de evidências, mas exige garantia de que `output_dir` nunca seja o diretório de evidências. |
| `garbage_intel/cloud_native_audit.py` (w3-10a) | APROVADO | Scanner limpo; identidades humanas registradas como *kind*, nunca como perfil. |
| `garbage_intel/k8s_audit.py` (w3-10b) | APROVADO | Scanner limpo; `http` é dicionário (`.get()` de regra Ingress), não cliente HTTP. |
| `garbage_intel/network_packets.py` (w3-11a) | APROVADO | Scanner limpo; apenas IPs técnicos de DNS, sem atribuição a pessoa. |
| `garbage_intel/net_protocol_forensics.py` (w3-11b) | APROVADO | Scanner limpo; `http.get(...)` é `.get()` de dicionário de fluxo. |
| `garbage_intel/capture_review.py` (w3-11c) | RESSALVA | `PATH_001`×2; `export_flows()` grava em `destination` fornecido pelo chamador (I3 ok, desde que não seja `evidence/`). |
| `garbage_intel/corporate_protocols.py` (w3-12a) | APROVADO | Scanner limpo; sem socket e sem escrita em PLC. |
| `garbage_intel/industrial_protocols.py` (w3-12a) | APROVADO | Scanner limpo; metadados de protocolo passivo. |
| `garbage_intel/industrial_net.py` (w3-12b) | APROVADO | Scanner limpo; `_aaa_event(mask=True)` mascara usuário/sessão/comando por padrão. |
| `garbage_intel/vuln_context.py` (w3-13a) | APROVADO | Scanner limpo. |
| `garbage_intel/vuln_lifecycle.py` (w3-13c) | APROVADO | Scanner limpo; `MAX_ITEMS`/`MAX_TEXT_CHARS`. |
| `garbage_intel/supply_chain.py` (w3-14b) | **ATENÇÃO** | `PATH_001`×2; **I4:** `compare_package_metadata()` devolve os valores de `author`/`maintainers` do pacote; `identifiers` em `:1433` também copia valores. |
| `garbage_intel/code_iac_audit.py` (w3-15a) | RESSALVA | `PATH_001`×4; sem subprocess, shell ou Git remoto. |
| `garbage_intel/iac_code_audit.py` (w3-15b) | RESSALVA | `PATH_001`×4; apenas validação de caminhos locais. |
| `garbage_intel/reverse_static.py` (w3-16a) | APROVADO | Scanner limpo; campos de autoria ignorados, sem carga/execução de sample. |
| `garbage_intel/malware_triage.py` (w3-17a) | APROVADO | Scanner limpo; bibliotecas nunca carregadas. |
| `garbage_intel/static_triage.py` (w3-17c) | RESSALVA | `PATH_001`×2; `os.unlink` atua apenas em arquivo temporário próprio. |
| `garbage_intel/detection_lifecycle.py` (w3-18b) | **ATENÇÃO** | `PATH_001`×1; **I4:** `license_and_attribution()` copia `author` da regra para a saída e para o texto de aviso. Escrita de export vai a `output_dir` do chamador. |
| `garbage_intel/hunt_timeline.py` (w3-19a) | APROVADO | Scanner limpo; sem inferência de identidade. |
| `garbage_intel/temporal_hunt.py` (w3-19b) | **ATENÇÃO** | **I4:** `import_timesketch()` devolve `"raw": dict(record)` e `message` verbatim; autor não agrupa, mas o valor bruto é emitido. |
| `garbage_intel/hunt_workbench.py` (w3-19c) | RESSALVA | `PATH_001`×2; lista explícita de chaves pessoais excluídas; callable do operador nunca avaliado pela tabela. |
| `garbage_intel/ir_dossier.py` (w3-20a) | APROVADO | Scanner limpo; `add_evidence_source()` só registra plano (papéis, não pessoas). |
| `garbage_intel/incident_ops.py` (w3-20b) | APROVADO | Scanner limpo; canais de contato são *kinds* institucionais, não valores pessoais. |
| `garbage_intel/data_governance.py` (w3-21b) | **ATENÇÃO** | `PATH_001`×3; **I3/I5:** `secure_cleanup()` sobrescreve e `os.unlink()` arquivos locais indicados pelo chamador. Deve haver Lista negra explícita de `evidence/` antes do merge. |
| `garbage_intel/privacy_governance.py` (w3-21c) | RESSALVA | `PATH_001`×1; detecta e reporta rótulos/counts, nunca valores (autor, e-mail, telefone). |
| `garbage_intel/workbench.py` (w3-23b) | RESSALVA | `PATH_001`×4; grava estado local atômico em caminho do chamador (I3 ok). |
| `garbage_intel/operator_workbench.py` (w3-23c) | APROVADO | Scanner limpo; coordenadas são cálculo local sobre valores do operador, sem pessoas/domínios reais. |
| `garbage_intel/runtime_reliability.py` (w3-24a) | RESSALVA | `PATH_001`×6; `owner` é `worker_id` opaco; SQLite local de filas. |
| `garbage_intel/resilience_checks.py` (w3-24b) | **ATENÇÃO** | `PATH_001`×2; **I2:** `subprocess.run()` com runner isolado (`-I`, `PATH=""`, limites de CPU/memória, `socket` bloqueado). Viola literalmente "nenhum executa subprocessos"; necessita decisão explícita. |
| `garbage_intel/reliability_assurance.py` (w3-24c) | RESSALVA | `PATH_001`×3; escreve módulo-probe em `TemporaryDirectory`, importa via `importlib` (sem subprocess). |

## Achados que exigem decisão

1. **A1 — XXE sem guarda** (`document_containers.py`, 3 ocorrências HIGH do scanner).
   Corrigir com `defusedxml` ou rejeição antecipada de `<!DOCTYPE>`/`<!ENTITY>` antes
   de `ET.fromstring`, mantendo o limite `_MAX_XML` de 2 MiB.
2. **A2 — subprocesso** (`resilience_checks.py`). O isolamento é intencional e
   endurecido, mas o invariant I2 é absoluto. Alternativas: (a) aceitar como
   exceção documentada, ou (b) trocar por execução em-processo com limites
   cooperativos e sem `subprocess`.
3. **A3 — valores pessoais copiados** (`unix_artifacts`, `unix_artifacts_ext`,
   `detection_lifecycle`, `supply_chain`, `temporal_hunt`, `cloud_posture`).
   Aplicar a mesma política já usada por `mobile_backup.py`,
   `privacy_governance.py`, `hunt_workbench.py` e `windows_artifacts_ext.py`:
   reportar rótulo/count/digest, nunca o valor.
4. **A4 — escrita/destruição local** (`cloud_posture.py`, `capture_review.py`,
   `detection_lifecycle.py`, `workbench.py`, `data_governance.py`). Nenhum grava
   no store de evidências, mas `data_governance.secure_cleanup()` apaga arquivos
   arbitrários do chamador; recomenda-se recusa explícita de caminhos sob
   `evidence/` e do próprio workspace.
5. **A5 — `PATH_001` (74 MEDIUM)**. A regra é heurística: os 74 pontos analisados
   usam caminhos do chamador com validações (`is_file`, `resolve`, `mode=ro`,
   whitelist de sufixo etc.). Nenhum `PATH_002` (travessia literal) foi emitido.
   Manter como ressalva, não como bloqueio.

## Reprodução

```sh
cd ".worktrees/w4-wire-10"
# corpus de merge simulado (57 módulos, versão final por branch w3-*),
# montado com `git show <branch>:<path>` — ver hashes abaixo
python3 -c "import sys; sys.path.insert(0,'tools'); import security_scan, pathlib; \
print(security_scan.format_findings(security_scan.scan_paths([pathlib.Path('/tmp/opencode/w4-wire-10-new')])))"
```

Hashes de rastreabilidade do corpus analisado:

- `MANIFEST_NEW.json` (57 entradas módulo → branch/final):
  `2919a7aa6335277b1d04b5dcd3791342d6ad7b38ec66fee0f2b2a1620512f8b1`
- Concatenação ordenada dos 57 arquivos `.py`:
  `13499794fa42e31377a8d62e4b2bbf031d2da732b3256bc6ce15b1c1a7851b74`

## Não-objetivos

- Não foi executada a suíte de testes; esta é uma auditoria estática de segurança.
- Não houve acesso à rede, instalação de dependências, execução dos módulos
  analisados ou alteração de código de produção.
- Não foi feito merge: o trabalho permanece apenas neste commit da branch
  `orchestration/w4-wire-10`.
- Não foram avaliadas decisões de produto/UX, apenas os cinco invariantes I1–I5.
