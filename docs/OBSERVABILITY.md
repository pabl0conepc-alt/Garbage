# Observabilidade offline (logs e métricas)

Módulo: `garbage_intel/observability.py`. Biblioteca padrão apenas. Nenhum coletor, agente ou socket: as funções leem registros que o analista já exportou.

## Formato do registro

```python
{"timestamp": "2026-12-04T10:00:00Z" | 1796378400.0,
 "source": "agent", "service": "api",
 "kind": "log" | "metric" | "trace",
 "severity": "info",          # opcional
 "message": "started",        # opcional
 "metric": "cpu", "value": 0.5}  # obrigatórios quando kind == "metric"
```

Limites: `MAX_TELEMETRY_RECORDS` (100.000 registros), `MAX_TEXT_CHARS` (4.096 por campo), `MAX_WINDOW_SECONDS` (86.400 s para correlação).

## API

| Função | O que devolve |
| --- | --- |
| `inventory_telemetry(records)` | contagens por source/service/kind/severity e `time_range` |
| `validate_telemetry(records)` | `valid`, `problems` (todos de uma vez) e `counts` |
| `verify_telemetry_integrity(records)` | `valid`, `issues` (duplicatas, fora de ordem) e `digest` SHA-256 |
| `index_telemetry(records)` | `ordered` (índices cronológicos), `by_service`, `by_severity` |
| `correlate_telemetry(logs, metrics, *, window_seconds=60.0)` | pares métrica↔log do mesmo serviço na janela, mais não pareados |
| `detect_telemetry_changes(before, after)` | `added`, `removed`, `changed` (campos alterados) e `counts` |
| `telemetry_report(records)` | `summary`, `lines`, `facts` e `reason_codes` |
| `compare_telemetry(left, right)` | médias por `service:metric`, `delta`, `regression`/`improvement` e contagem de logs por serviço |
| `export_telemetry(records, *, fmt="json")` | exportação determinística em `json`, `jsonl`, `csv` ou `text` |

Códigos de `telemetry_report`: `logs_present`, `metrics_present`, `traces_present`, `duplicate_records`, `out_of_order`, `invalid_records`.

Entrada de formato errado levanta `ValidationError`; problemas por registro são devolvidos em `problems`, nunca escondidos. Toda saída é determinística (mapas ordenados, listas com ordem estável).
