# W4-WIRE-08 — estratégia de merge das 60 branches `orchestration/w3-*` em `orchestration/wave-3`

**Status: planejamento. Nenhum merge foi executado por este wire.**

## Escopo e não-objetivos

- Planejar ordem, pontos de conflito e verificação pós-merge das 60 branches `orchestration/w3-[0-9]+[abc]`.
- Alvo: `orchestration/wave-3`. Base de referência: `0af25b567e9cecc0d50fe49abbda4c9b3eced9ef` (tip de `wave-3` antes da wave 3).
- Sem rede e sem dependências novas: apenas Python stdlib (`unittest`, `compileall`) e `node --check`.
- Não editar: `README.md`, `DEVELOPMENT_STATUS.md`, `docs/TESTING.md`, `docs/ARCHITECTURE.md`,
  `docs/API_REFERENCE.md`, `docs/ROADMAP.md`, `docs/DATABASE_SCHEMA.md`, `docs/INSTALLATION.md`,
  `docs/PLANO_OSINT_CSINT.md` (o arquivo "PLANO_OSINT" do repositório é `PLANO_OSINT_CSINT.md`).
- Não executar merges reais; não gerar commits de merge; não alterar `wave-3`.

## Snapshot consultado

Cada branch entrega, em geral, três arquivos novos: `garbage_intel/<modulo>.py`,
`docs/W3_XXY.md` e `tests/test_w3_xxy.py`. Exceção: `w3-12a` entrega dois módulos.

No snapshot havia 55 branches com entrega e 5 vazias, apontando exatamente para a base
(`w3-08b`, `w3-16b`, `w3-16c`, `w3-22a`, `w3-22b`). O alvo `wave-3` é móvel: outros
agentes podem estar mesclando branches simultaneamente. Por isso o preflight abaixo é
obrigatório e a ordem deve ser recomputada contra o estado corrente, não copiada cegamente.

## Preflight (antes de qualquer merge)

```sh
BASE=0af25b567e9cecc0d50fe49abbda4c9b3eced9ef
for b in $(git branch --format='%(refname:short)' | grep -E '^orchestration/w3-[0-9]+[abc]$' | sort -V); do
    if git merge-base --is-ancestor "$b" HEAD; then echo "PULAR (já mesclada): $b"; continue; fi
    if [ "$(git rev-parse "$b")" = "$BASE" ]; then echo "PULAR (vazia): $b"; continue; fi
    echo "MESCLAR: $b"
done
```

Branches vazias não devem gerar merge nem commit vazio — apenas registro no relatório.

## Ordem recomendada por área

Regra geral: áreas `01 → 24` em ordem numérica; dentro da área, `a → b → c`.
A ordem agrupa as variantes de um mesmo módulo, para que cada conflito seja resolvido
em uma única sessão, antes de seguir para a próxima área.

| Bloco | Áreas | Branches (ordem) | Atenção |
| --- | --- | --- | --- |
| 1 | 01–08 | 01a, 01b, 01c, 02a, 02b, 03a, 03b, 03c, 04a, 04b, 05a, 05b, 06a, 06b, 06c, 07a, 07b, 08a | Sem colisão de caminho; `08b` vazia |
| 2 | 09 | 09a → 09b → 09c | **Conflito** em `cloud_posture.py` (3 variantes) |
| 3 | 10–12 | 10a, 10b, 11a, 11b, 11c, 12a, 12b | Sem colisão; `12a` adiciona 2 módulos |
| 4 | 13–14 | 13a, 13b, 13c, 14a, 14b | **Conflito** em `vuln_lifecycle.py` e `supply_chain.py` |
| 5 | 15–16 | 15a, 15b, 16a | Sem colisão; nomes espelhados `code_iac_audit`/`iac_code_audit`; `16b`, `16c` vazias |
| 6 | 17–18 | 17a, 17b, 17c, 18a, 18b | **Conflito** em `static_triage.py` e `detection_lifecycle.py` |
| 7 | 19–20 | 19a, 19b, 19c, 20a, 20b | Sem colisão; nomes espelhados `hunt_timeline`/`temporal_hunt` |
| 8 | 21 | 21a, 21b, 21c | **Conflito** em `data_governance.py` |
| 9 | 22–24 | 23a, 23b, 23c, 24a, 24b, 24c | **Conflito** em `operator_workbench.py`; `22a`, `22b` vazias |

Para cada grupo em conflito: mesclar a primeira variante normalmente; **pausar** as
seguintes e resolvê-las com reconciliação manual antes de avançar de bloco.

## Conflitos previstos

### 1. Add/add em módulos com o mesmo caminho (conflito real do git)

Sete grupos, oito merges potencialmente conflitantes. Todos os blobs são distintos,
logo o git não resolve sozinho.

| Módulo | Branches | Blobs (12 hex) |
| --- | --- | --- |
| `garbage_intel/cloud_posture.py` | 09a, 09b, 09c | `6b107edf23`, `6b9cbbef2d`, `dadf3294b7` |
| `garbage_intel/vuln_lifecycle.py` | 13b, 13c | `6db5f7abd2`, `37cdc4e05b` |
| `garbage_intel/supply_chain.py` | 14a, 14b | `206fceea1d`, `ed736ab51b` |
| `garbage_intel/static_triage.py` | 17b, 17c | `c651e93728`, `3544a78fe1` |
| `garbage_intel/detection_lifecycle.py` | 18a, 18b | `02d3761bcf`, `890a2d4aec` |
| `garbage_intel/data_governance.py` | 21a, 21b | `1350ec5faa`, `c9dba2758d` |
| `garbage_intel/operator_workbench.py` | 23a, 23c | `cd9f9d8850`, `e7015d511c` |

Recomendação de reconciliação: manter a variante `a` (ou a primeira do grupo) como
arquivo canônico, incorporar as funções aditivas das demais e decidir explicitamente
quando houver nomes de função idênticos com implementações diferentes. Registrar a
decisão em commit separado, com mensagem `merge: reconcile w3-XX{a,b,c}`. Renomear o
módulo só se estritamente necessário — e, nesse caso, atualizar doc e teste no mesmo commit.

### 2. Docs `W3_*` "duplicados" (conflito semântico, não de caminho)

Os nomes `docs/W3_XXY.md` são únicos por branch e nenhum par tem conteúdo idêntico —
não há colisão de path nem add/add de doc. O risco é documentação divergente: nos grupos
acima, `W3_09A/B/C`, `W3_13B/C`, `W3_14A/B`, `W3_17B/C`, `W3_18A/B`, `W3_21A/B` e
`W3_23A/C` descrevem o **mesmo arquivo** como se fosse módulos distintos. Depois da
reconciliação, todos os docs do grupo devem passar a descrever o módulo unificado;
caso contrário a documentação mente sobre a API final.

### 3. Testes `test_w3_*.py` (conflito semântico, não de caminho)

Os paths `tests/test_w3_xxy.py` também são únicos — nenhuma colisão. O risco está nos
testes das variantes irmãs: eles importam o mesmo módulo e esperam funções diferentes.
Após a reconciliação, rodar **todos** os testes do grupo juntos. Um teste que falha por
`ImportError`/função ausente indica reconciliação incompleta, não teste redundante.

### 4. Outras sobreposições sem colisão de path

- `w3-15a`/`w3-15b`: `code_iac_audit.py` vs `iac_code_audit.py` — nomes espelhados, mesma área.
- `w3-19a`/`w3-19b`: `hunt_timeline.py` vs `temporal_hunt.py` — idem.
- `w3-23a`/`w3-23b`: `operator_workbench.py` vs `workbench.py` — idem (além do grupo 23a/23c).
- `w3-12a`: entrega `corporate_protocols.py` **e** `industrial_protocols.py`; o script de
  verificação aceita múltiplos módulos por branch/doc.

## Verificação pós-merge

Script entregue junto com este plano: `scripts/verify_w3_merge.sh` (somente leitura,
sem rede, sem dependências). Uso:

```sh
bash scripts/verify_w3_merge.sh 0af25b567e9cecc0d50fe49abbda4c9b3eced9ef HEAD
```

Checagens, em ordem:

1. Pré-condições: refs válidas e worktree/índice limpos.
2. Inventário `BASE..HEAD`: módulos novos, docs `W3_*` novos, testes `test_w3_*.py` novos.
3. Cobertura módulo → doc e módulo → teste (busca do caminho/nome do módulo nos arquivos).
4. Cobertura reversa doc → módulo (doc órfão é falha).
5. Testes por módulo: `python3 -m unittest discover -s tests -p 'test_w3_xxy.py' -v` para cada teste novo.
6. `python3 -m compileall -q garbage_intel tests`.
7. `node --check` em `web/*.js` e `tools/*.js`.
8. Nenhum documento proibido alterado em `BASE..HEAD`.

O script imprime `OK` e sai 0 quando tudo passa; caso contrário lista as falhas e sai 1.
Opcional, fora do script: suíte completa `python3 -m unittest discover -s tests -v`
e `python tools/check_test_count_docs.py` (espelham o CI; o último lê
`README.md`/`docs/TESTING.md`, que este wire não altera).

## Critérios de aceite

- Preflight executado; branches já mescladas e vazias marcadas como `PULAR`.
- Um merge por branch entregue; nenhum commit vazio; nenhum merge executado por este wire.
- Cada grupo de conflito tem commit de reconciliação explícito, com docs e testes alinhados.
- `scripts/verify_w3_merge.sh` termina com `OK` e nenhum documento proibido é tocado.

## Apêndice — inventário do snapshot

`Módulo` mostra o(s) arquivo(s) novo(s) em `garbage_intel/`; célula vazia indica branch vazia.

| Branch | Módulo | Doc | Teste |
| --- | --- | --- | --- |
| `w3-01a` | `forensic_acquisition.py` | `W3_01A.md` | `test_w3_01a.py` |
| `w3-01b` | `acquisition_workflow.py` | `W3_01B.md` | `test_w3_01b.py` |
| `w3-01c` | `acquisition_ops.py` | `W3_01C.md` | `test_w3_01c.py` |
| `w3-02a` | `filesystem_layout.py` | `W3_02A.md` | `test_w3_02a.py` |
| `w3-02b` | `fs_structures.py` | `W3_02B.md` | `test_w3_02b.py` |
| `w3-03a` | `windows_forensics.py` | `W3_03A.md` | `test_w3_03a.py` |
| `w3-03b` | `windows_artifacts_ext.py` | `W3_03B.md` | `test_w3_03b.py` |
| `w3-03c` | `windows_artifacts_advanced.py` | `W3_03C.md` | `test_w3_03c.py` |
| `w3-04a` | `unix_artifacts.py` | `W3_04A.md` | `test_w3_04a.py` |
| `w3-04b` | `unix_artifacts_ext.py` | `W3_04B.md` | `test_w3_04b.py` |
| `w3-05a` | `macos_forensics_extra.py` | `W3_05A.md` | `test_w3_05a.py` |
| `w3-05b` | `macos_inventory.py` | `W3_05B.md` | `test_w3_05b.py` |
| `w3-06a` | `browser_local_artifacts.py` | `W3_06A.md` | `test_w3_06a.py` |
| `w3-06b` | `browser_profile_artifacts.py` | `W3_06B.md` | `test_w3_06b.py` |
| `w3-06c` | `local_app_artifacts.py` | `W3_06C.md` | `test_w3_06c.py` |
| `w3-07a` | `mobile_diagnostics.py` | `W3_07A.md` | `test_w3_07a.py` |
| `w3-07b` | `mobile_backup.py` | `W3_07B.md` | `test_w3_07b.py` |
| `w3-08a` | `document_containers.py` | `W3_08A.md` | `test_w3_08a.py` |
| `w3-08b` | vazia | — | — |
| `w3-09a` | `cloud_posture.py` | `W3_09A.md` | `test_w3_09a.py` |
| `w3-09b` | `cloud_posture.py` | `W3_09B.md` | `test_w3_09b.py` |
| `w3-09c` | `cloud_posture.py` | `W3_09C.md` | `test_w3_09c.py` |
| `w3-10a` | `cloud_native_audit.py` | `W3_10A.md` | `test_w3_10a.py` |
| `w3-10b` | `k8s_audit.py` | `W3_10B.md` | `test_w3_10b.py` |
| `w3-11a` | `network_packets.py` | `W3_11A.md` | `test_w3_11a.py` |
| `w3-11b` | `net_protocol_forensics.py` | `W3_11B.md` | `test_w3_11b.py` |
| `w3-11c` | `capture_review.py` | `W3_11C.md` | `test_w3_11c.py` |
| `w3-12a` | `corporate_protocols.py`, `industrial_protocols.py` | `W3_12A.md` | `test_w3_12a.py` |
| `w3-12b` | `industrial_net.py` | `W3_12B.md` | `test_w3_12b.py` |
| `w3-13a` | `vuln_context.py` | `W3_13A.md` | `test_w3_13a.py` |
| `w3-13b` | `vuln_lifecycle.py` | `W3_13B.md` | `test_w3_13b.py` |
| `w3-13c` | `vuln_lifecycle.py` | `W3_13C.md` | `test_w3_13c.py` |
| `w3-14a` | `supply_chain.py` | `W3_14A.md` | `test_w3_14a.py` |
| `w3-14b` | `supply_chain.py` | `W3_14B.md` | `test_w3_14b.py` |
| `w3-15a` | `code_iac_audit.py` | `W3_15A.md` | `test_w3_15a.py` |
| `w3-15b` | `iac_code_audit.py` | `W3_15B.md` | `test_w3_15b.py` |
| `w3-16a` | `reverse_static.py` | `W3_16A.md` | `test_w3_16a.py` |
| `w3-16b` | vazia | — | — |
| `w3-16c` | vazia | — | — |
| `w3-17a` | `malware_triage.py` | `W3_17A.md` | `test_w3_17a.py` |
| `w3-17b` | `static_triage.py` | `W3_17B.md` | `test_w3_17b.py` |
| `w3-17c` | `static_triage.py` | `W3_17C.md` | `test_w3_17c.py` |
| `w3-18a` | `detection_lifecycle.py` | `W3_18A.md` | `test_w3_18a.py` |
| `w3-18b` | `detection_lifecycle.py` | `W3_18B.md` | `test_w3_18b.py` |
| `w3-19a` | `hunt_timeline.py` | `W3_19A.md` | `test_w3_19a.py` |
| `w3-19b` | `temporal_hunt.py` | `W3_19B.md` | `test_w3_19b.py` |
| `w3-19c` | `hunt_workbench.py` | `W3_19C.md` | `test_w3_19c.py` |
| `w3-20a` | `ir_dossier.py` | `W3_20A.md` | `test_w3_20a.py` |
| `w3-20b` | `incident_ops.py` | `W3_20B.md` | `test_w3_20b.py` |
| `w3-21a` | `data_governance.py` | `W3_21A.md` | `test_w3_21a.py` |
| `w3-21b` | `data_governance.py` | `W3_21B.md` | `test_w3_21b.py` |
| `w3-21c` | `privacy_governance.py` | `W3_21C.md` | `test_w3_21c.py` |
| `w3-22a` | vazia | — | — |
| `w3-22b` | vazia | — | — |
| `w3-23a` | `operator_workbench.py` | `W3_23A.md` | `test_w3_23a.py` |
| `w3-23b` | `workbench.py` | `W3_23B.md` | `test_w3_23b.py` |
| `w3-23c` | `operator_workbench.py` | `W3_23C.md` | `test_w3_23c.py` |
| `w3-24a` | `runtime_reliability.py` | `W3_24A.md` | `test_w3_24a.py` |
| `w3-24b` | `resilience_checks.py` | `W3_24B.md` | `test_w3_24b.py` |
| `w3-24c` | `reliability_assurance.py` | `W3_24C.md` | `test_w3_24c.py` |
