# W10_GAP_23A — fechamento de lacunas de G-1101..G-1117

Auditoria por ID de **implementação, documentação, teste, offline e
não-objetivos** no bloco G-1101..G-1117 de `orchestration/wave-3`, usando
`orchestration/w3-23a` como referência (`git show orchestration/w3-23a:...`).
Branch `orchestration/w10-w3-23a`, base `orchestration/wave-3` (`9105383`);
nenhum merge foi criado e nenhum documento protegido foi editado.

## Comparação com a origem

Os três artefatos publicados por `w3-23a` —
`garbage_intel/operator_workbench.py`, `tests/test_w3_23a.py` e
`docs/W3_23A.md` — chegaram ao wave-3 sem perda: as 45 definições de função
e classe do módulo original estão presentes no arquivo unificado com corpo
byte a byte idêntico, e o teste e o documento originais eram idênticos.
As lacunas abaixo são, portanto, falhas latentes do próprio bloco, não
regressões dos merges. Nenhum módulo foi duplicado e nenhuma assinatura
pública mudou.

## Lacunas encontradas e fechadas

1. **G-1105 / `RecentExaminations.from_json`** — um payload com mais de 200
   itens era carregado e preservado no `to_json()`, descumprindo o limite
   rígido documentado. Agora levanta `PayloadTooLargeError` antes de inserir.
2. **G-1106 / `NavigationHistory.from_json`** — o mesmo buraco com mais de
   200 entradas de histórico. Agora `PayloadTooLargeError`.
3. **G-1107 / `TabWorkspace.from_json`** — um payload com duas abas para o
   mesmo `investigation_id` era aceito, quebrando a regra "reabrir o mesmo
   caso apenas o foca". Agora `ValidationError`.
4. **G-1109 / `LayoutLibrary.from_json`** — mais de 50 layouts eram
   carregados sem controle. Agora `PayloadTooLargeError`.
5. **G-1110 / `WorkspacePanels`** — `pin()`, `move()` e `from_json()` podiam
   ultrapassar 40 painéis por workspace (o limite só valia para layouts
   salvos). Agora `_check_panel_capacity()` cobre as três entradas.
6. **G-1117 / `render_markdown()`** — caracteres de controle eram aceitos.
   Como a função marca trechos seguros com placeholders `\x00N\x00`, um texto
   com `\x00` literal duplicava esses trechos e injetava marcação em posições
   não intencionais. Agora a nota passa por `clean_text()`, que rejeita
   controles antes da renderização.
7. **G-1102 / documentação** — `docs/W3_23A.md` dizia "500 linhas de
   contexto/diferença", mas o código usa 500 hunks e 2 000 linhas emitidas;
   o texto foi corrigido e passou a explicar que payloads JSON acima do limite
   também são rejeitados.
8. **Rastreabilidade** — nenhum símbolo público citava seu ID na docstring.
   Todos os símbolos públicos do bloco passaram a trazer a tag `G-xxxx` e
   `tests/test_w10_gap_23a.py` fixa o mapa ID → símbolo → teste nominal.
9. **Offline / não-objetivos** — não havia guarda consolidada. O novo teste
   executa os 12 IDs implementados com `socket.socket`,
   `socket.create_connection`, `urlopen`, `urlretrieve`, `subprocess.Popen`,
   `subprocess.run`, `os.system`, `builtins.open`, `Path.read_bytes` e
   `tempfile.NamedTemporaryFile` bloqueados,varre o AST da seção do bloco e
   verifica PII, exclusividade relativa, links inseguros e HTML bruto.

## Matriz por ID

Legenda: **I** = implementação chamável; **D** = documentação; **T** = teste
nominal; **O** = offline; **N** = não-objetivos.

| ID | Símbolo / local | I | D | T | O | N | Situação |
| --- | --- | :-: | :-: | :-: | :-: | :-: | --- |
| G-1101 | `compare_binary`, `BinaryHunk` | ✓ | ✓ | ✓ | ✓ | ✓ | OK |
| G-1102 | `diff_text` | ✓ | ✓ | ✓ | ✓ | ✓ | OK (doc de limites corrigida) |
| G-1103 | `Bookmark`, `make_bookmark`, `BookmarkCollection.overlapping` | ✓ | ✓ | ✓ | ✓ | ✓ | OK |
| G-1104 | `BookmarkCollection`, `merge_bookmark_collections` | ✓ | ✓ | ✓ | ✓ | ✓ | OK |
| G-1105 | `RecentItem`, `RecentExaminations` | ✓ | ✓ | ✓ | ✓ | ✓ | **corrigido** (cap no `from_json`) |
| G-1106 | `HistoryEntry`, `NavigationHistory` | ✓ | ✓ | ✓ | ✓ | ✓ | **corrigido** (cap no `from_json`) |
| G-1107 | `InvestigationTab`, `TabWorkspace` | ✓ | ✓ | ✓ | ✓ | ✓ | **corrigido** (casos duplicados) |
| G-1108 | `compare_cases` | ✓ | ✓ | ✓ | ✓ | ✓ | OK |
| G-1109 | `SavedLayout`, `LayoutLibrary` | ✓ | ✓ | ✓ | ✓ | ✓ | **corrigido** (cap no `from_json`) |
| G-1110 | `PanelState`, `WorkspacePanels` | ✓ | ✓ | ✓ | ✓ | ✓ | **corrigido** (40 painéis por workspace) |
| G-1111 | `web/hexview.js` | ✓ | ✓ | ✓ | ✓ | ✓ | pulado (já existe no frontend) |
| G-1112 | `web/hexview.js` | ✓ | ✓ | ✓ | ✓ | ✓ | pulado (já existe no frontend) |
| G-1113 | `web/tools.js` | ✓ | ✓ | ✓ | ✓ | ✓ | pulado (já existe no frontend) |
| G-1114 | `web/tools.js` | ✓ | ✓ | ✓ | ✓ | ✓ | pulado (já existe no frontend) |
| G-1115 | `web/tools.js` | ✓ | ✓ | ✓ | ✓ | ✓ | pulado (já existe no frontend) |
| G-1116 | `JsonDifference`, `compare_json` | ✓ | ✓ | ✓ | ✓ | ✓ | OK |
| G-1117 | `MarkdownPreview`, `render_markdown`, `MarkdownNote` | ✓ | ✓ | ✓ | ✓ | ✓ | **corrigido** (controles/placeholders) |

## Offline e não-objetivos confirmados

- O bloco continua puro e offline: valores de bytes, texto e JSON fornecidos
  pelo chamador; nenhuma abertura de arquivo, subprocesso, socket, download,
  escrita em banco ou execução de expressões do operador.
- Bookmarks rejeitam e-mail e CPF em rótulos e notas; texto de evidência com
  esses valores é apenas diferido, nunca perfilado.
- `compare_cases()` compara só os dois snapshots recebidos: "exclusivo" é
  relativo ao par, nunca uma afirmação sobre outros casos.
- A prévia Markdown continua inerte: HTML bruto escapado, sem `<img>`, sem
  URLs `javascript:`/`data:` e sem recursos externos; controles são rejeitados.
- As duas abas, os 50 layouts, os 40 painéis por workspace, os 200 itens
  recentes e as 200 entradas de histórico são agora impostos também na
  desserialização JSON.

## Testes executados

Somente os módulos afetados (o bloco e os dois blocos vizinhos que compartilham
o mesmo arquivo unificado):

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -q \
  tests.test_w10_gap_23a tests.test_w3_23a tests.test_w3_23b tests.test_w3_23c
# Ran 102 tests in 0.216s — OK
```

Nenhuma suíte completa foi executada. `python3 -m py_compile` não apontou
erros. Documentos protegidos (README, TESTING, ARCHITECTURE, API_REFERENCE,
ROADMAP, DATABASE_SCHEMA, INSTALLATION, PLANO_OSINT, DEVELOPMENT_STATUS) não
foram alterados; `api.py`, `web/` e `db.py` também não.

## Hashes SHA-256 dos arquivos alterados

```
1275f7d97943a68c313f22e31ee3a6707f3f47686ee242e0e29cf2713b149da1  garbage_intel/operator_workbench.py
a92b7f105a255201fe50cbb1780a4700d3fc4461ec8b9d60b6b93e7f7715c490  tests/test_w10_gap_23a.py
104b53355f5c33f79963126765bbefc133c164fa0634fdabc7caabe1bfd4ed7c  docs/W3_23A.md
```
