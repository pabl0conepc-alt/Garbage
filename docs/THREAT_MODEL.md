# Modelagem de ameaças offline (limites de confiança)

Módulo: `garbage_intel/threat_model.py`. Biblioteca padrão apenas; o documento é dado do analista, nada é escaneado, resolvido ou executado.

## Documento

```json
{"system": "payments",
 "boundaries": [
   {"id": "tb-1", "name": "Internet", "trust": "untrusted",
    "components": ["waf", "web"],
    "data_flows": [{"from": "web", "to": "api", "data": ["session"], "direction": "in"}]}],
 "assets": [{"id": "a1", "name": "records", "sensitivity": "high", "boundary": "tb-1"}]}
```

`trust`: `untrusted`, `low`, `medium`, `high`. `direction`: `in` (padrão), `out`, `bidirectional`.

## API

| Função | O que devolve |
| --- | --- |
| `inventory_trust_boundaries` | contagens por trust, componentes únicos, fluxos por direção, assets por sensibilidade |
| `validate_trust_boundaries` | `valid`, `problems` (todos de uma vez) e `counts`; forma errada do documento levanta `ValidationError` |
| `verify_trust_boundaries_integrity` | ids duplicados, referências órfãs (asset→boundary, fluxo→componente) e `digest` SHA-256 |
| `index_trust_boundaries` | índices por id, componente, trust e assets por boundary |
| `classify_trust_boundaries` | classe `external`/`mixed`/`internal` por trust, mais `flags` `inbound`/`outbound` |
| `compare_trust_boundaries` | `added`, `removed`, `changed` (campos alterados) e `counts` |
| `correlate_trust_boundaries` | fluxos que cruzam limites, componentes compartilhados, assets por boundary e órfãos |
| `detect_trust_boundary_changes` | diff por id (campos alterados) |
| `explain_trust_boundaries` | `summary`, `lines`, `facts` e `reason_codes` |
| `export_trust_boundaries` | JSON determinístico (`json`) ou uma boundary por linha ordenada por id (`jsonl`) |
| `track_trust_boundaries` | `new`, `resolved`, `changed` entre snapshots sucessivos (documento ou `{label, document}`) |
| `trust_boundary_report` | `summary`, `sections` (`inventory`, `classification`, `correlation`, `integrity`) e `reason_codes` |

`reason_codes` da explicação: `cross_boundary_flows`, `shared_components`, `unreferenced_assets`, `no_flows`, `assets_present`, `external_boundary_present`, `integrity_issues`.

Limites: `MAX_BOUNDARIES` (10.000), `MAX_FLOWS`/`MAX_ASSETS` (100.000), `MAX_TEXT_CHARS` (4.096). Entrada malformada levanta `ValidationError`; problemas por registro são devolvidos. Saída sempre determinística.
