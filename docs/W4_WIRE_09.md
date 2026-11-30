# W4-WIRE-09 — fechamento da documentação após a Onda 3

Planejamento apenas. **Nenhuma alteração real** em `README.md`, `docs/TESTING.md`
ou `DEVELOPMENT_STATUS.md` neste wire.

Snapshot observado: base `0af25b5` (wave-2 final, suíte publicada com 1517
testes) e pontas das branches `orchestration/w3-*` em 2026-11-29. Material de
apoio (fora do commit): `/tmp/w4_wire_09_snapshot.txt`.

## 1. Estado observado

- README.md:316-348 — seção *Testing* com `**1517 tests run, OK (5 skipped)**`;
  README.md:61-85 — tabela *Modules and tools added in waves 1 and 2* (2 blocos
  por onda, 12 linhas no total); README.md:375-402 — *Documentation* e
  *Offline module documents* (listas com links pontilhados por tema).
- docs/TESTING.md:31 e DEVELOPMENT_STATUS.md:10 — mesmos números correntes.
- `tools/check_test_count_docs.py` exige **exatamente um** claim
  `**N tests run[,:] OK (K skipped)**` em README e TESTING, com `N = passed + K`,
  e os dois iguais. Snapshots datados (ROADMAP.md:25,
  AUDITORIA_PLATAFORMA.md:20) ficam fora da checagem.
- Onda 3 nas branches: 56 prefixos `w3-*`, **56 com commit próprio**, 4 ainda
  vazias (`16b`, `16c`, `22a`, `22b`). Total de artefatos nas pontas: 56
  `docs/W3_*.md`, 56 `tests/test_w3_*.py`, 57 módulos em `garbage_intel/`.

## 2. Estimativa de novos testes

Método: para cada branch, isolar o commit próprio
(`git log -1 <branch> ^orchestration/w4-wire-09`), contar `def test_` no
`tests/test_w3_*.py` adicionado e cruzar com o `N testes` declarado no
`docs/W3_*.md` (46 docs trazem o número; todos conferem com a contagem de
métodos; 10 docs não declaram e usam a contagem do arquivo).

| Área (índice) | Branches | Novos testes |
| --- | --- | --- |
| A — aquisição e filesystem (`01`–`02`) | 5 | 177 |
| B — artefatos de host (`03`–`07`) | 12 | 331 |
| C — documentos, nuvem e containers (`08`–`10`) | 7 | 226 |
| D — rede, capturas e protocolos (`11`–`12`) | 5 | 155 |
| E — vulnerabilidades, SBOM e supply chain (`13`–`14`) | 5 | 155 |
| F — código/IaC, reverso e triagem (`15`–`17`) | 8 | 167 |
| G — detecções, caça temporal e IR (`18`–`20`) | 7 | 180 |
| H — governança, workbench e confiabilidade (`21`, `23`, `24`) | 11 | 285 |
| **Total de novos testes** | **56** | **1676** |

**Estimativa: 1517 + 1676 ≈ 3193 testes.** Intervalo prudente **3193–3300**: as
4 branches vazias devem somar ~25–30 testes cada quando forem preenchidas.
O número publicado deve ser substituído pelo resultado de uma execução real da
suíte após o merge das branches — a estimativa serve só para dimensionar os
textos. Nenhum doc W3 declara novos skips; manter `K = 5` é a suposição
padrão, a validar no executório.

## 3. Como indexar os ~56 módulos no README sem inflar

Manter a seção existente e **acrescentar um terceiro bloco**, sem quebrar a
âncora `#modules-and-tools-added-in-waves-1-and-2` (que é citada por
DEVELOPMENT_STATUS.md e TESTING.md). Uma linha por área, não por módulo:

```markdown
**Wave 3 — áreas de análise offline (G-0001 a G-1165)**

| Área | Módulos | Detalhes |
| --- | --- | --- |
| Aquisição e filesystem | `forensic_acquisition.py`, `acquisition_workflow.py`, `acquisition_ops.py`, `filesystem_layout.py`, `fs_structures.py` | [Índice W3 §A](docs/W3_INDEX.md#a--aquisição-e-filesystem) |
| Artefatos de host | `windows_forensics.py`, `windows_artifacts_ext.py`, `windows_artifacts_advanced.py`, `unix_artifacts.py`, `unix_artifacts_ext.py`, `macos_*`, `mobile_*`, `browser_*`, `local_app_artifacts.py` | [Índice W3 §B](docs/W3_INDEX.md#b--artefatos-de-host) |
| Documentos, nuvem e containers | `document_containers.py`, `cloud_posture.py`, `cloud_native_audit.py`, `k8s_audit.py` | [Índice W3 §C](docs/W3_INDEX.md#c--documentos-nuvem-e-containers) |
| Rede e protocolos | `network_packets.py`, `net_protocol_forensics.py`, `capture_review.py`, `corporate_protocols.py`, `industrial_protocols.py` | [Índice W3 §D](docs/W3_INDEX.md#d--rede-e-protocolos) |
| Vulnerabilidades e supply chain | `vuln_context.py`, `vuln_lifecycle.py`, `supply_chain.py` | [Índice W3 §E](docs/W3_INDEX.md#e--vulnerabilidades-e-supply-chain) |
| Código, reverso e triagem | `code_iac_audit.py`, `iac_code_audit.py`, `reverse_static.py`, `malware_triage.py`, `static_triage.py` | [Índice W3 §F](docs/W3_INDEX.md#f--código-reverso-e-triagem) |
| Detecções, caça e IR | `detection_lifecycle.py`, `hunt_timeline.py`, `temporal_hunt.py`, `hunt_workbench.py`, `ir_dossier.py`, `incident_ops.py` | [Índice W3 §G](docs/W3_INDEX.md#g--detecções-caça-e-ir) |
| Governança e confiabilidade | `data_governance.py`, `privacy_governance.py`, `operator_workbench.py`, `workbench.py`, `runtime_reliability.py` | [Índice W3 §H](docs/W3_INDEX.md#h--governança-e-confiabilidade) |
```

Custo: 10 linhas no README, nenhuma linha por módulo, links para um único
índice. As âncoras com `§` devem ser conferidas após a criação do arquivo
(GitHub remove acentos e pontuação de âncoras); na dúvida, usar âncoras ASCII
(`#a-aquisicao`, `#b-artefatos`, …).

## 4. Integração dos `docs/W3_*.md` ao índice existente

Criar **`docs/W3_INDEX.md`** como índice único e plano — é o que evita inflar o
README. Conteúdo mínimo:

- uma tabela por área A–H com colunas `Branch | Módulo | Documento | Testes`;
- uma linha por branch (56 linhas) apontando para `docs/W3_0xA.md` etc.;
- nota de que todos os módulos são stdlib-only, offline, sem API/DB/web e com
  testes isolados, e que 4 prefixos (`16b`, `16c`, `22a`, `22b`) seguem vazios.

No README, **duas inclusões de uma linha cada**:

1. em *Documentation*: `- [Wave 3 offline module index](docs/W3_INDEX.md)`
2. em *Offline module documents*:
   `- [Wave 3 — 56 módulos offline (índice)](docs/W3_INDEX.md)`

Alternativa rejeitada: colar os 56 links diretos em *Offline module documents*
em 8 linhas pontilhadas. Fica legível, mas duplica a manutenção do índice e
empurra o README para perto de 32 kB; manter como opção só se o time exigir
acesso de um clique a cada doc.

Nota de higiene (fora do escopo deste wire): README.md:389 já aponta para
`#offline-module-and-tool-index`, mas o título é *Offline module documents* —
link quebrado preexistente. Corrigir em wire separado se desejado.

## 5. Atualização das contagens (a executar depois, em conjunto)

Três pontos ditos "correntes" devem mudar **em lockstep**:

- `README.md:331` — `**3193 tests run, OK (5 skipped)**` + `3188 executed and passed`;
- `docs/TESTING.md:31` — `**3193 tests run: OK (5 skipped)**` + `3188 executed and passed`;
- `DEVELOPMENT_STATUS.md:10` — mesma dupla, e acrescentar em *Implemented and
  tested* um bullet: *Offline library (wave 3): 56 módulos stdlib-only
  (aquisição, artefatos, nuvem, rede, vulnerabilidades, governança…), 56 docs e
  1676 testes isolados; sem rotas HTTP, migrações, rede ou execução de input.*

Substituir 3193/3188 pelo número real da suíte após o merge. Não tocar em
ROADMAP.md nem AUDITORIA_PLATAFORMA.md (snapshots datados, isentos pelo
`check_test_count_docs.py`).

Verificação obrigatória:

```sh
python3 tools/check_test_count_docs.py
python3 -m unittest discover -s tests -v   # fora deste wire: número definitivo
```

Atenção: docs/TESTING.md:56 afirma "All 14 skips", enquanto o claim diz 5
skipped. Reconciliar com a execução real antes de publicar (a checagem só
valida a coerência entre os dois claims, não essa seção).

## 6. Não-objetivos e ressalvas

- Não há execução de testes, merge de branches, alteração de API, DB, `web/`,
  dependências, rede ou docs de índice reais neste wire.
- As pontas das branches w3 são móveis enquanto os agentes da Onda 3 trabalham;
  recontar na hora de aplicar. Snapshot congelado aqui: 56 branches com
  `def test_`, soma 1676, 4 branches vazias.
- `docs/W4_WIRE_09.md` é o único arquivo alterado.

## 7. Checklist para o wire de aplicação

1. Recontar os testes nas pontas finais das branches `w3-*`.
2. Rodar a suíte e obter `N` e `K` definitivos.
3. Criar `docs/W3_INDEX.md` (tabela A–H, 56 linhas).
4. Acrescentar o bloco Wave 3 e os dois links de um linha no README.
5. Atualizar os três claims correntes em lockstep e checar com
   `tools/check_test_count_docs.py`.
6. Reconciliar a seção de skips em TESTING.md.
