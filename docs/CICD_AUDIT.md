# Auditoria de pipelines CI/CD offline

Módulo: `garbage_intel/cicd_audit.py`, sobre o parser existente `analyze_ci_workflow` (`garbage_intel/iac_code_audit.py`). Nada é executado: nenhum pipeline roda, nenhuma action é resolvida, nenhuma rede é tocada.

## API

### `track_ci_pipelines(snapshots) -> dict`

Cada snapshot é `{"label": str, "workflows": {caminho: documento}}` (o label é opcional; `workflows` também aceita `[{"path", "content"}]`). Um achado é identificado por `(caminho, tipo, detalhe)`; entre snapshots consecutivos, chaves que aparecem vão para `new` e as que somem para `resolved`.

Devolve `snapshots` (label, nº de workflows, nº de achados, achados por tipo), `new`, `resolved`, `counts` e `reason_codes` (`single_snapshot`, `findings_present`/`no_findings`, `new_findings`, `resolved_findings`).

### `correlate_ci_pipelines(workflows, changed_paths) -> dict`

Liga os achados de cada workflow aos caminhos alterados por um patch: o workflow é afetado quando um caminho alterado é o próprio workflow, está no diretório dele ou aparece como texto dentro dele. `changed_paths` é lista de caminhos ou mapping cujas chaves são caminhos.

Devolve `matches` (`path`, `changed_paths`, `findings`), `unaffected`, `counts` e `reason_codes` (`no_workflows`, `no_changed_paths`, `affected_workflows`/`no_affected_workflows`, `findings_in_affected`).

Limites: `MAX_SNAPSHOTS` (1.000), `MAX_WORKFLOWS` (5.000). Entrada malformada levanta `ValidationError`.
