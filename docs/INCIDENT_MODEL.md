# Modelo de incidente e checklist local (catálogo, área 20)

Módulo: `garbage_intel/incident_model.py`. Somente biblioteca padrão e os
auxiliares internos `errors`/`validation`. Não há banco de dados, API, UI,
automação de resposta nem ação contra sistema algum: o módulo guarda o que o
operador declarou e mantém um checklist local.

- **G-0951** — categoria, escopo e impacto declarados no `Incident`.
- **G-0952** — `classification` separa `confirmed`, `suspected` e `exercise`.
- **G-0953** — `build_checklist`/`update_step` cobrem as seis fases com notas
  do operador preservadas.

## Incidente

```python
from garbage_intel.incident_model import Incident

incident = Incident(
    id="INC-0951",
    title="Phishing recebido por e-mail",
    category="phishing",
    scope="Caixa de entrada de um usuário; nenhum host identificado",
    impact="Credenciais possivelmente expostas; impacto não confirmado",
    classification="suspected",
    timeline=[{"at": "2026-11-29T10:00:00Z", "summary": "E-mail sinalizado"}],
    evidence_refs=["note://triagem-inicial"],
)
```

Campos obrigatórios e não vazios: `id`, `title`, `category`, `scope`, `impact`.
`category`, `scope` e `impact` são **declarações do operador**, não medições:
qualquer texto curto é aceito, sem inferência automática. `classification`
aceita apenas `confirmed`, `suspected` ou `exercise` (padrão: `suspected`); um
exercício simulado é apenas uma etiqueta declarada — não habilita nem
desabilita nenhuma ação, porque não há ações neste módulo.

`timeline` é uma lista de entradas JSON-amigáveis (dicionários com chaves
livres como `at`, `summary` e `source`; uma string vira `summary` com `at`
vazio). `evidence_refs` é uma lista de referências locais/ textual (ids de
evidência, `note://...`, URLs). Textos com caracteres de controle ou acima dos
limites são recusados com `ValidationError`.

## Checklist das seis fases

`IR_PHASES` = `preparation`, `detection`, `analysis`, `containment`,
`eradication`, `recovery` (rótulos em `PHASE_LABELS`). Cada fase contém
etapas com `id`, `title`, `done` e `note`.

```python
from garbage_intel.incident_model import build_checklist, update_step

checklist = build_checklist(incident)          # live; idempotente
update_step(incident, "detection", "signals", True, "E-mail recebido às 10h")
update_step(incident, "analysis", "timeline", False)  # mantém a nota anterior
```

- `build_checklist(incident)` cria as etapas que faltam e devolve o próprio
  `incident.checklist`. Etapas extras adicionadas pelo operador são mantidas.
  Os modelos são copiados: incidentes diferentes nunca compartilham estado.
- `update_step(incident, phase, step_id, done, note=...)` atualiza uma etapa e
  devolve o dict atualizado. Omitir `note` (ou passar `None`) **preserva** a
  nota existente; `""` apaga a nota. Fase ou etapa desconhecida, ou `done` não
  booleano, geram `ValidationError`.
- As etapas são lembretes documentais. Elas não executam contenção, isolamento,
  remoção ou recuperação em nenhum sistema.

## JSON

`to_json()` devolve uma string compacta e estável; `to_dict()` devolve o
snapshot equivalente. `from_json()` aceita string, bytes ou dict e valida
`format` (`garbage-incident`) e `version` (`1`). O checklist, incluindo notas e
etapas extras, faz parte do JSON e sobrevive ao ciclo completo.

```python
from garbage_intel.incident_model import Incident

restored = Incident.from_json(incident.to_json())
assert restored.to_dict() == incident.to_dict()
```

## Testes

`python3 -m unittest tests.test_incident_model -v` (somente este módulo).
