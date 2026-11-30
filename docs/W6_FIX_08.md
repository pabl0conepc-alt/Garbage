# W6-FIX-08 — correções adversariais remanescentes (W5-VERIFY-11 / W4-AUDIT-04)

Branch `orchestration/w6-fix-08`. Somente `stdlib`, dados sintéticos em
`TemporaryDirectory`, nenhuma amostra real executada, nenhum documento
proibido alterado (README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/
DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS), nenhum merge.

## Coordenação

`document_containers.py` (C1 do W5-VERIFY-11; A3/A4/A5 do W4-AUDIT_04) é
atacado também pelo agente 02 — **não foi tocado aqui**. Este trabalho cobre
apenas os achados atribuídos a este agente.

## Correções

### C2 — `resilience_checks.isolated_parse()` (`subprocess.run()` real)

- Antes: qualquer chamada iniciava um processo filho que importava e executava
  o módulo escolhido pelo chamador (W5-VERIFY-11 §2, confirmado com PID filho).
- Agora: `isolated_parse(..., allow_execution: bool = False)`. Sem opt-in
  explícito a função valida os argumentos e devolve uma recusa
  (`ok=False`, `engine="disabled"`, `error` com `allow_execution=True`) **sem
  iniciar subprocesso**. O caminho endurecido original (`python -I -c`,
  `PATH=""`, socket bloqueado, `RLIMIT_AS`/CPU/CORE, timeout) só é usado quando
  o chamador afirma explicitamente que revisou e aprovou o módulo.
- Isto remove o "risco latente": nenhum chamador acidental ou orfão pode
  executar código arbitrário; a execução passa a ser uma decisão explícita.

### A6 — `_bucket_range()` com offset (`cloud_posture.py`)

- Antes: `first`/`last` eram construídos em UTC a partir dos componentes
  *locais* de `start`/`end` tz-aware; um evento válido em `04:30Z` era
  descartado e `missing_buckets` apontava o dia errado.
- Agora: `_bucket_utc()` normaliza os limites para UTC (`astimezone`) antes de
  extrair os componentes. Datetimes *naive* continuam sendo interpretados como
  UTC (`replace(tzinfo=utc)`), preservando o comportamento anterior.

### A7 — `_flatten()` / `compare_config_baseline()` (`cloud_posture.py`)

- Antes: `_flatten` parava em `_MAX_PATHS = 500` e o chamador recebia
  `findings={}` para uma divergência real em `k0550` (600 campos).
- Agora: `_flatten_bounded()` devolve `(paths, truncated)`; a comparação de
  baseline usa `_BASELINE_MAX_PATHS = 5_000` e, se qualquer lado atingir o
  limite, emite `BASELINE_TRUNCATED` (MEDIUM) em vez de silenciar a diferença.
  `baseline_fields` usa o mesmo limite.

### A1 — `build_evidence_package()` (`cloud_posture.py`, variante w3-09c)

- Antes: `used` começava vazio; um export `manifest.json` sobrescrevia o próprio
  manifesto gerado e arquivos pré-existentes em `output_dir` eram sobrescritos.
- Agora: `manifest.json` e **todos** os nomes já presentes em `output_dir`
  são reservados antes da cópia; colisões recebem sufixo numérico pelo
  `_safe_filename`. O manifesto escrito passa a corresponder aos bytes
  armazenados (verificado por SHA-256 no teste).

### Ressalva A4 — `capture_review.export_flow_metadata()` (W4-WIRE-10)

- Antes: `destination` aceitava qualquer caminho local, incluindo um sob
  `evidence/` ou um symlink.
- Agora: `_export_destination()` recusa destinos symlink e dentro de qualquer
  diretório `evidence/` (comparação case-insensitive dos componentes-pai),
  sem alterar a API nem os destinos legítimos.

## Testes

Apenas os módulos afetados, executados nesta worktree:

```
python3 -m unittest tests.test_w3_24b tests.test_w3_11c tests.test_w3_09a tests.test_w3_09c
```

- Antes: 142 testes, OK.
- Depois: **148 testes, OK** (6 testes novos: 1 opt-in de subprocess, 1
  destino de export, 2 de baseline/truncamento, 2 de manifesto/buckets UTC).

## Restantes (fora deste agente)

- C1 do W5-VERIFY-11 e A3/A4/A5 do W4-AUDIT_04 — `document_containers.py`
  (agente 02).
- C3 do W5-VERIFY-11 (valores de conta/autor sem máscara) e C4
  (`secure_cleanup`) — outros agentes.
- A2 do W4-AUDIT_04 (gzip sem limite de saída) — outros agentes.

## Não-objetivos

Nenhuma decisão de produto/UX, nenhuma dependência externa, nenhuma mudança
de docs proibidos, nenhuma execução de amostra real, nenhum merge.
