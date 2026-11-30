# W11 — resolução dos merges das correções auditadas

Branch: `orchestration/w11-merge-fixes`. Base: `3cbf71e` (`orchestration/wave-3`,
com os 60 merges da Onda 10 + `w7-restore-lost` + `w8-fix-03` + `w7-scan-13`).
Integradas, **sem perda de conteúdo**, as quatro branches de correção em paralelo.
Somente `stdlib`; nenhum documento protegido alterado; nenhum merge na branch principal.

## Merges concluídos (4/4)

| Ordem | Branch | Commit de merge | Arquivos em conflito |
|---|---|---|---|
| 1 | `orchestration/w8-fix-01` | `45b1f86` | 5 |
| 2 | `orchestration/w8-fix-02` | `7970aff` | 3 |
| 3 | `orchestration/w8-fix-04` | `eb2640b` | 6 |
| 4 | `orchestration/w9-fix-privacy` | `0c96e5e` | 2 |

Nenhum merge abortado; nenhum item PENDENTE.

## Resolução arquivo a arquivo

Legenda: **união** = todas as funções/constantes de `ours` (wave-3) e `theirs`
(correção) preservadas; quando a mesma função mudou nos dois lados, prevaleceu a
versão que corrige mais bugs, com a correção do outro lado incorporada.

| Arquivo | Lado/decisão | Funções e correções preservadas | Testes |
|---|---|---|---|
| `acquisition.py` | união | `acquisition_to_json` (theirs, `validation.json_records`) + alias `to_json`; docstring G-0003/4/5/27 (ours) | `test_w8_fix_01` |
| `forensic_acquisition.py` | união | `forensic_acquisition_to_json` (theirs) + alias `to_json`; docstring G-0010 (ours) | `test_w8_fix_01` |
| `local_app_artifacts.py` | união | `artifact_sqlite_integrity` (theirs) + alias `sqlite_integrity`; `_mask_report_paths` aplicado nos dois retornos (ours) | `test_w8_fix_01` |
| `vuln_context.py` | união | `ProductAdvisory` canônico (W6-FIX-07/theirs) com docstring G-0613 (ours); `record_advisory` atualizado | `test_w6_fix_07`, `test_w8_fix_01`, `test_w8_fix_02` |
| `vuln_lifecycle.py` (01) | união | `VulnDependencyNode` (theirs) + alias `DependencyNode`; docstrings G-0620/G-0632; `coverage_gaps` → `vuln_coverage_report` | `test_w6_fix_07`, `test_w8_fix_01` |
| `cloud_posture.py` | theirs (superset) | reserva do `manifest.json` **e** de todos os nomes pré-existentes (W4_AUDIT_04 A1); comentário G-0443 (ours) | `test_w8_fix_02` |
| `net_protocol_forensics.py` | união | `_hpack_entry` com tabela local e documento duplo (G-0522 + W4-05-05); `_redact` nos cabeçalhos indexados (ours, privacidade); comentários W4-05-11/G-0522 | `test_w8_fix_02` |
| `vuln_lifecycle.py` (02) | união | `_sanitize_config`: checagem canônica (G-0633) **e** normalizada (W4-05-12); `compare_patch_baseline`: `observed` por `(pacote, SO)` + baseline genérico/específico (W4-05-09), fallback `|any` explícito (G-0645) | `test_w6_fix_03`, `test_w8_fix_02` |
| `code_iac_audit.py` | união | ours: `_is_security_rule`, `_ISO_DATE`, `_tag_present`, `_count_secrets`, `_as_template`, `_iter_tasks`, `explicit_off`, entradas string; theirs: `_split_hcl_entries`, `literal_ranges`; `Fn::Sub` usa a união dos nomes locais (completos + primeiro segmento) | `test_w8_fix_04` |
| `data_governance.py` (04) | união | theirs: tokenização `person-name` (G-1005), `_SecretValueHolder` com slots + `value` em propriedade (G-1029); ours: `DataRetentionPolicy` canônico + alias `RetentionPolicy` em `__all__` | `test_w8_fix_04` |
| `data_workbench.py` | theirs | `_bounded_match` com `steps >= budget` antes do incremento; `steps_total` global e `budget=remaining` (G-1089) | `test_w8_fix_04` |
| `iac_code_audit.py` | união | ours: parser Rego com profundidade (G-0730), `_port_text` (G-0735), `mask_secret`→`[REDACTED]` (G-0739), `_wide_chmod_mode` (G-0733), regex com `token` (G-0738), metadados Kubernetes (G-0729), redação de argumentos, `_is_loopback_bind`; theirs: substituição exata por span em `redact_text` (`password=password`); `analyze_compose_exposure` canônico + alias `analyze_compose` | `test_w8_fix_04`, `test_w10_gap_11a/b/c` |
| `operator_workbench.py` | theirs | dobra de NUL (G-1117), `_export_csv_cell`/`_export_truncate`, leitura de `masked_record` e `characters_hidden` normalizado (G-1141/G-1144) | `test_w8_fix_04` |
| `privacy_governance.py` (04) | theirs | `CONTACT_ENTITY_TYPES`, `_personal_content` e detecção local de conteúdo pessoal (G-1042) | `test_privacy_governance`, `test_w8_fix_04` |
| `data_governance.py` (w9) | união | ours: nomes/alias de retenção; theirs: regex de segredo exclui `&` (parâmetros de URL não entram no valor) | `test_privacy_governance` |
| `privacy_governance.py` (w9) | theirs (superset) | `_CONTACT_ENTITY_ALIASES`/`_PERSONAL_ENTITY_ALIASES` normalizados por `_field_key`: cobrem todos os aliases do W8-FIX-04 e variantes com espaços/hífens | `test_privacy_governance`, `test_w3_21a/b/c` |

Decisões adicionais (regressões de integração corrigidas após os merges):

- `vuln_context._advisory_precedence`: anotação `Advisory` → `ProductAdvisory`
  (o nome antigo deixou de existir por W6-FIX-07; a anotação ficou pendurada
  após o merge automático de `w8-fix-02`).
- `tests/test_w10_gap_13a.py`: `ID_TAGS` passou a usar `ProductAdvisory` para
  G-0613. A checagem de tag continua idêntica; apenas o nome público canônico
  foi atualizado. Restaurar `Advisory` violaria
  `tests/test_w6_fix_07.py::PublicNameCollisionTests`, que exige a ausência do
  nome antigo.
- `tests/test_w3_07b_gaps.py`: contagem esperada de callables públicos de
  `mobile_backup` 27 → 28, por causa do nome canônico
  `backup_coverage_report` (W8-FIX-01) mantido junto do alias `coverage_report`.
  A asserção de "nenhuma duplicação nos módulos vizinhos" permanece intacta.

## Verificação

- **Funções perdidas: 0.** Comparação AST dos nomes de topo de todos os 13
  arquivos conflitados contra a união dos quatro branches e da base: nenhuma
  função/classe/constante ausente (exceto os renames deliberados
  `Advisory`→`ProductAdvisory`/`NormalizedAdvisory`, que preservam a semântica).
  Nenhum símbolo de `__all__` aponta para nome inexistente.
- **Comando solicitado:** executado; 8 módulos de teste listados não existem
  nesta linhagem (`test_w6_fix_01`, `test_w6_fix_02`, `test_w6_fix_04`,
  `test_w9_fix_privacy`, `test_w10_gap_01c`, `test_w10_gap_13c`,
  `test_w10_gap_21a`, `test_w10_gap_21b`). Os 7 módulos disponíveis
  (`test_w8_fix_01`, `test_w8_fix_02`, `test_w8_fix_04`, `test_w10_gap_01a`,
  `test_w10_gap_01b`, `test_w10_gap_13a`, `test_w10_gap_13b`) passaram:
  **137 testes, OK**.
- Conjuntos adicionais: `test_privacy_governance` + `test_w3_21a/b/c` +
  `test_w8_fix_04` → **130 testes, OK**; `test_w6_fix_07` + `test_w8_fix_01/02` +
  `test_w10_gap_13a` → **91 testes, OK**; `test_w3_07b_gaps` → 15 testes, OK.
- `unittest discover` completo: 3818 testes; as únicas falhas restantes são
  ambientais (`Disk quota exceeded`/`disk I/O error` em testes de sqlite e
  zipapp), além das duas asserções corrigidas acima.

## Hashes

Commits (abreviados): `45b1f86`, `7970aff`, `eb2640b`, `0c96e5e`.
HEAD final: `0c96e5ee0e3539c939f69d637d9349094bbb6ee7` (antes do commit de
correções e deste relatório).

SHA-256 dos 13 módulos conflitados (estado final):

| Arquivo | SHA-256 |
|---|---|
| `acquisition.py` | `998ae11de21ef90f9575eb42eacca7760ecd8698c422ceed2ae1f509bbd87453` |
| `forensic_acquisition.py` | `9f019d2541ec244716b3e7321a0d3edd41f7c3f8ab946198d65106cbf0750c84` |
| `local_app_artifacts.py` | `dc03a26cd3216c8ec6c0e996b1e4a6bffa3fe7856b8be684fd111da09fbe1d19` |
| `vuln_context.py` | `a3953de2ddfe6556c860162801a8544b917acccfce80a5a65777bd63c54b97c8` |
| `vuln_lifecycle.py` | `40147d552640b4d0a61f1a1999cd9002c541a076a489f0ffd7935f1e79472359` |
| `cloud_posture.py` | `d826926f7cabdc003bf4bed6827fbdfb666e1f7d2faecaa9e18c730f8549a498` |
| `net_protocol_forensics.py` | `46ba0569171e23d1b02de28d05ac94d52d18f33414556bcc7855fd1d3c976a91` |
| `code_iac_audit.py` | `2eaf7d7d16cf195fccede03428136fab4cc9fb16c63703684dbac7c5726973b8` |
| `data_governance.py` | `f0154786efd8e2ac91ce3b073e3a21d28cd69f512ac5fd6a43f993ce9e35dc0f` |
| `data_workbench.py` | `f1001999bc918689a130301f9f9c56efaa9dcd4ebe2c5af2a7a2286c0eaa02ec` |
| `iac_code_audit.py` | `61d46763f3b72b54e719bcf8dfd62d47179c76c807e2e099f17a5e7e594079f1` |
| `operator_workbench.py` | `4d4491f91c04d707502bf85d71d20e22f065801f8fd16b22527f6fc24678d9c7` |
| `privacy_governance.py` | `f658b6ec1ab987ae256253e719d23c3178dc9d96a71be8a7afb94107c225cd7c` |
