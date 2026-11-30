# W10 — fechamento de lacunas: bloco G-1135..G-1150 (W3-23C)

Escopo: `orchestration/wave-3`, módulo `garbage_intel/operator_workbench.py`,
testes `tests/test_w3_23c.py` e documento `docs/W3_23C.md`. Referência de
origem obtida com `git show orchestration/w3-23c:<arquivo>` (commit `1ec201b`).
Nenhum documento protegido (README, TESTING, ARCHITECTURE, API_REFERENCE,
ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) foi
alterado. Não houve merge.

## Método

Para cada ID foram conferidas cinco dimensões: implementação, documentação,
teste, modo offline e não-objetivos (em especial: **sem reconhecimento facial**).
A versão unificada de `operator_workbench.py` foi comparada funcionalmente com
a versão de `orchestration/w3-23c` em 34 casos (todos idênticos); a divergência
encontrada foi apenas na superfície pública (`__all__`), não no corpo das
funções.

## Matriz por ID

| ID | Implementação | Doc `W3_23C.md` | Teste | Offline / não-objetivos | Situação |
| --- | --- | --- | --- | --- | --- |
| G-1135 | `pixel_grid_spec`, `grid_readout`, `render_pixel_grid_svg` | linha 32 | `PixelGridTests` (3) | `facial_analysis=False`, `network=False` | OK |
| G-1136 | `image_diff_spec`, `render_diff_svg` | linha 33 | `ImageDiffTests` (2) | `facial_analysis=False`, `network=False`, só diferença numérica | OK |
| G-1137 | `map_overlay_spec`, `render_map_overlay_svg` | linha 34 | `MapOverlayTests` (2) | `network=False`, `geocoding=False`, sem tiles | OK (assertiva reforçada) |
| G-1138 | `convert_coordinates`, `COORDINATE_SYSTEMS` | linha 35 | `CoordinateConversionTests` (3) | `network=False`, `geocoding=False`, cálculo local | OK (assertiva reforçada) |
| G-1139 | `timeline_view`, `timeline_window` | linha 36 | `TimelineTests` (2) | `network=False` | OK (assertiva reforçada) |
| G-1140 | `note_boundary`, `shareable_case_payload` | linha 37 | `NotesAndMaskTests` (1) | nota privada nunca exportada | OK |
| G-1141 | `apply_field_masks` | linha 38 | `NotesAndMaskTests` (2) | valor original nunca devolvido | OK |
| G-1142 | `report_preview` | linha 39 | `ReportPreviewTests` (1 → 2) | cinco alertas locais | **Lacuna B corrigida** |
| G-1143 | `reference_index`, `adjacent_reference` | linha 40 | `ReferenceTests` (1) | citações internas, sem rede | OK |
| G-1144 | `presentation_spec`, `presentation_safety_report` | linha 41 | `PresentationTests` (2) | `network=False`, whitelist + máscara | OK (assertiva reforçada) |
| G-1145 | `walkthrough_steps`, `walkthrough_progress`, `DEMO_DATASET` | linha 42 | `WalkthroughTests` (1) | dataset fictício, hashes de bytes fixos | OK |
| G-1146 | `language_settings`, `ui_text`, `with_content_language` | linha 43 | `LanguageTests` (1) | `content_translated=False`, `translated_by_tool=False` | OK |
| G-1147 | `field_glossary`, `glossary_markdown`, `GLOSSARY` (19 campos) | linha 44 | `GlossaryAndHelpTests` (1) | referências só para docs locais | OK |
| G-1148 | `contextual_help`, `help_for_screen`, `HELP_TOPICS` | linha 45 | `GlossaryAndHelpTests` (1) | `url=None`, `network=False`, sem URLs externas | OK (assertiva reforçada) |
| G-1149 | Não implementado de propósito: painel já existe em `web/a11y.js` | linhas 8-11 e `docs/ACCESSIBILITY.md` | `assertNotIn("G-1149", IDEAS)` | sem envio externo | OK (pulado, sem reconhecimento facial) |
| G-1150 | `layout_snapshot`, `restore_layout` | linha 46 | `LayoutRestoreTests` (4) | fallback integral para JSON/checksum/versão/campo inválido | OK |

Não há chamadas de rede, arquivo, banco ou processo, nem qualquer função de
reconhecimento facial, identificação de pessoas, geocodificação ou tradução de
conteúdo no bloco. `IDEAS` continua com 15 IDs únicos, sem G-1149.

## Lacunas encontradas e correções

- **A — API pública (todos os 15 IDs implementados).** O módulo de
  `orchestration/w3-23c` não definia `__all__`, portanto seus 55 nomes públicos
  eram exportados por `import *`. A unificação dos módulos em `wave-3` trouxe o
  `__all__` de `w3-23a`, que não inclui nenhum nome de G-1135..G-1150: 34 nomes
  centrais (funções/constantes documentadas) e 55 nomes no total ficaram fora
  da API star-import. Corrigido acrescentando os 55 nomes a `__all__`, com
  comentário de rastreabilidade.
- **B — G-1142 (teste).** A documentação promete cinco alertas, mas apenas
  três (`empty_page`, `table_cut`, `image_without_alt`) tinham teste. Acrescentado
  `test_page_overflow_and_large_report_alerts` cobrindo `page_overflow` e
  `report_too_large`.
- **C — G-1135/1136/1137/1138/1139/1144/1148 (teste, não-objetivos).** As
  assertivas de `network=False`, `geocoding=False`, `facial_analysis=False` e
  `url=None` estavam dispersas ou ausentes. Acrescentado
  `OfflineContractTests.test_specs_keep_offline_and_non_objective_markers`, que
  verifica esses marcadores para todas as especificações que os expõem.

Arquivos alterados: `garbage_intel/operator_workbench.py`,
`tests/test_w3_23c.py`, `docs/W10_GAP_23C.md`.

## Testes executados (somente afetados)

```sh
python3 -m unittest discover -s tests -p 'test_w3_23c.py' -v   # 31 testes, OK
python3 -m unittest tests.test_w3_23a tests.test_w3_23b tests.test_w3_23c  # 90 testes, OK
```

A suíte do módulo unificado passou de 28 para 31 testes em `test_w3_23c.py`.
O segundo comando inclui `w3_23a`/`w3_23b` porque `__all__` é compartilhado
pelos três incrementos unificados.
