# Stage 01 — audit slice 39 classification (agent 39)

Source slice: `.orchestra/input/clusters/stage01-slice-39.md` (10 capabilities, ids 34993-35964).

Method: searched `README.md`, `docs/**`, `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`
for audio/spectrogram/FFmpeg behavior (`espectrograma|spectrogram|ffmpeg|ffprobe|ffplay|waveform|MFCC|\.wav|\.mp3|\.flac|\.ogg|\.m4a`). All matches are in the generated backlog dump
(`.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md`, `docs/implementation/BACKLOG_CLUSTERS.json`)
and in planning notes; no source/test/UI module implements any of the ten flows.
The registry declares `media-forensics` as `planned`/`0.0.0` — "only hashing and metadata exist today"
(`garbage_intel/db.py:415-422`); `docs/SNIPER.md:328` lists FFmpeg among tools whose
"vídeo/áudio continua planejado"; `docs/AUDITORIA_PLATAFORMA.md:35` reports Mídia as only
partial (EXIF + pHash/dHash, video frames via ffmpeg still missing), with no audio at all.
No Python file invokes ffmpeg/ffprobe (no match in any `.py`). All ten flows operate on
analyst-supplied/local authorized media files and involve no people profiling, unauthorized
access, exploitation, stealth collection or credential theft, so none is `rejected` on policy grounds.
`comparar` and `correlacionar` are distinct signal operations (diff vs cross-stream alignment),
so neither is marked a duplicate.

| # | Capability | Backlog IDs | Status | Evidence | Notes / duplicate-of |
| --- | --- | --- | --- | --- | --- |
| 1 | Áudio — comparar streams e espectrogramas | 35155-35235 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:88843` (tool FFmpeg at `:88929`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35194`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. `garbage_intel/compare.py:1-8` compares saved account/domain lookups, not audio streams. Not a duplicate of #2: compare = before/after diff, correlate = cross-stream alignment. |
| 2 | Áudio — correlacionar streams e espectrogramas | 35236-35316 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:88966` (tool FFmpeg at `:89052`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35275`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. Correlation here is between audio streams/spectrograms, not between people — no policy issue. Not a duplicate of #1 (distinct verb/behavior). |
| 3 | Áudio — detectar alterações streams e espectrogramas | 35398-35478 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89089` (tool FFmpeg at `:89175`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35437`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. No audio change-detection flow; generic timestamp/diff code is for other domains. |
| 4 | Áudio — explicar streams e espectrogramas | 35479-35559 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89212` (tool FFmpeg at `:89298`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35518`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. `garbage_intel/reporting.py` explains case records, not FFmpeg/spectrogram output. |
| 5 | Áudio — exportar streams e espectrogramas | 35560-35640 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89335` (tool FFmpeg at `:89421`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35599`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. `tools/evidence_export.py` / `garbage_intel/reporting.py` export evidence bytes, not extracted audio streams or spectrogram images. |
| 6 | Áudio — gerar relatório streams e espectrogramas | 35641-35721 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89458` (tool FFmpeg at `:89544`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35680`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. Report engine (`garbage_intel/reporting.py`) has no audio section selector. |
| 7 | Áudio — indexar streams e espectrogramas | 35722-35802 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89581` (tool FFmpeg at `:89667`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35761`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. FTS5 search indexes case entities, not audio stream/spectrogram metadata. |
| 8 | Áudio — inventariar streams e espectrogramas | 34993-35073 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89704` (tool FFmpeg at `:89790`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35032`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. `garbage_intel/modules/file_intel.py` inventories generic files (hash/EXIF/PDF/ZIP metadata), not audio streams/spectrograms. |
| 9 | Áudio — validar streams e espectrogramas | 35074-35154 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89827` (tool FFmpeg at `:89913`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35113`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. `garbage_intel/validation.py` validates generic input/schema, not decoded audio stream metadata. |
| 10 | Áudio — verificar integridade streams e espectrogramas | 35884-35964 | planned | `docs/implementation/BACKLOG_CLUSTERS.json:89950` (tool FFmpeg at `:90036`); `.orchestra/input/GARBAGE_59292_PROPOSTAS_FUNCIONALIDADES.md:35923`; no implementation after searching `garbage_intel/**`, `tools/**`, `web/**`, `tests/**`, `README.md` | Backlog only. SHA-256 file hashing/custody exists but no stream-level integrity proof for audio. |

## Gaps

All ten capabilities are `planned` (documented backlog proposals only); none is `existing`, `partial`,
`needs_research` or `rejected`. Common missing pieces: (a) no FFmpeg/ffprobe integration at all —
the dependency is explicitly listed as not integrated (`docs/SNIPER.md:328`) and would need the same
optional/explicit-consent treatment as Tesseract/OCR and video frames (`docs/AUDITORIA_PLATAFORMA.md:35`);
(b) no audio-specific model or schema for streams/spectrograms in `garbage_intel/**` (the `media-forensics`
capability is registered at version `0.0.0`, status `planned`, `garbage_intel/db.py:415-422`);
(c) none of the nine output variants (JSON Lines, CSV, JSON, HTML, SQLite, SARIF, Markdown,
CycloneDX, STIX 2.1) is wired to an audio flow. Per capability:

1. **Comparar** — missing before/after diff of stream/spectrogram metadata; `garbage_intel/compare.py` covers account/domain lookups only.
2. **Correlacionar** — no cross-correlation/alignment of two audio streams or their spectrograms.
3. **Detectar alterações** — no change detection between two captures of the same audio artifact.
4. **Explicar** — no explanation layer turning FFmpeg/spectrogram output into analyst-readable findings.
5. **Exportar** — no export of extracted audio streams or spectrogram images as discrete artifacts.
6. **Gerar relatório** — no report section for audio analysis.
7. **Indexar** — no audio stream/spectrogram index (FTS5 currently indexes case entities only).
8. **Inventariar** — no ffprobe-driven inventory with per-field provenance and stable dedup key; only generic file metadata/hashing exists.
9. **Validar** — no schema validator for audio stream/spectrogram records with per-record errors.
10. **Verificar integridade** — no stream-level integrity verification (only whole-file SHA-256 custody).
