# W7 SCAN 13 — documentação final da Onda 3 (propostas)

Escopo: preparar o índice final da Onda 3 e propor, **sem editar**, as linhas e
os números que devem entrar nos documentos protegidos (`README.md`,
`docs/TESTING.md`, `DEVELOPMENT_STATUS.md`). Nenhum documento protegido foi
modificado; nenhum merge, nenhuma rede, nenhuma dependência externa.

Base de evidência: `git diff --name-status main..orchestration/wave-3`, os 56
arquivos `docs/W3_*.md` presentes em `wave-3`, os 4 documentos das branches
de origem (`W3_16B`, `W3_16C`, `W3_22A`, `W3_22B`) e execução local de
`python3 -m unittest discover -s tests` sobre uma cópia somente leitura da
árvore `wave-3`.

## Índice produzido

`docs/W3_INDEX.md` — 24 seções por área, 60 linhas no formato
`Branch | Módulo | Documento | Testes | IDs G-xxxx`:

- 56 módulos/docos/suítes presentes em `wave-3` (`9105383`);
- 4 módulos/docos/suítes ausentes do tronco por merges `-s ours`
  (`16b`, `16c`, `22a`, `22b`), recuperados das branches de origem e marcados com ⚠;
- 1.676 testes nas suítes presentes + 123 nas suítes ausentes = 1.799 testes W3.

## Duas linhas exatas para o README

1. Em `## Documentation`, imediatamente **após** a linha
   `- [Tool catalogue and scope](docs/CATALOGO_FERRAMENTAS.md)`:

```markdown
- [Wave 3 module index (60 branches)](docs/W3_INDEX.md)
```

2. Em `### Offline module documents`, imediatamente **após** a linha
   `- [CTI export labelling](docs/CTI_EXPORT.md) · [Operator tools](docs/FERRAMENTAS_OPERADOR.md) · [Hex viewer](docs/HEX_VIEWER.md) · [Accessibility](docs/ACCESSIBILITY.md)`:

```markdown
- [Wave 3 — módulos offline por área (60 módulos)](docs/W3_INDEX.md)
```

## Contagem final de testes nos 3 locais

Medição local em `orchestration/wave-3`: `Ran 3193 tests in 447.684s`,
`OK (skipped=34)` → **3.193 executados, 34 pulados, 3.159 aprovados**.
Conferência aritmética: linha de base **1.517** testes + **1.676** testes das
56 suítes W3 = **3.193**. A afirmação antiga de 3.055 testes em
`docs/W3_CONFLICT_RESOLUTION.md` é anterior à entrada das últimas suítes e não
deve ser usada como valor final.

Substituir **apenas** as três linhas abaixo (o restante de cada parágrafo
permanece como está). O `tools/check_test_count_docs.py` aceita `,` em README e
`:` em TESTING, desde que os números concordem.

| Local | Linha exata proposta |
|---|---|
| `README.md:331` (Testing) | `Current result (2026-11-29): **3193 tests run, OK (34 skipped)** — 3159 executed` |
| `docs/TESTING.md:31` (Current result) | `- **3193 tests run: OK (34 skipped)** — 3159 executed and passed; the remaining` |
| `DEVELOPMENT_STATUS.md:10` (Test suite) | `Test suite (2026-11-29): **3193 tests run, OK (34 skipped)** — 3159 executed` |

Continuações inalteradas: `and passed.` (README), `skips depend on optional
native/platform tooling.` (TESTING) e `and passed; the remaining skips depend
on optional native/platform tooling.` (DEVELOPMENT_STATUS).

## Hashes

- `orchestration/wave-3`: `9105383db004739b5937dcc0fcab69a887e0d873`
- `orchestration/w3-fix-conflicts`: `0e5e587b8e77dc71b45f8bd01b6e713f15af7745`
- Pai do commit deste relatório (`orchestration/w7-scan-13` antes da inclusão
  dos dois documentos): `ac7e764b20f66b788bd1c4ba0805769bc0c7349f`

## Não-objetivos

Não alterar README/TESTING/DEVELOPMENT_STATUS, não mesclar branches, não
reescrever `docs/W3_*.md`, não executar testes com dependências ou rede, não
recuperar o conteúdo perdido de `16b`/`16c`/`22a`/`22b` nesta entrega.
