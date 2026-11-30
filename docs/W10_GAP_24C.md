# W10_GAP_24C — fechamento de lacunas de G-1185..G-1200 (wave-3)

Branch `orchestration/w10-w3-24c` (sem merge), base `orchestration/wave-3` @
`9105383`. Os arquivos do bloco (`garbage_intel/reliability_assurance.py`,
`tests/test_w3_24c.py`, `docs/W3_24C.md`) foram conferidos com
`git show orchestration/w3-24c:...` e chegaram byte-idênticos ao merge. As
lacunas abaixo são defeitos da entrega original, não perda durante os merges.
Nenhum módulo foi duplicado: as correções foram feitas no módulo existente.

Critérios verificados por ideia: **I** implementação presente · **D** documento
com o ID (docstring e `docs/W3_24C.md`) · **T** teste · **O/N** operação offline
(somente stdlib, sem socket, subprocess, download, escrita fora de caminho
fornecido) e respeito aos não-objetivos (sem chave privada, credencial, amostra
real, alteração de parser existente ou de `api.py`/`web/`/`db.py`).

## Auditoria por ID

| ID | Símbolo | I | D | T | O/N | Situação |
| --- | --- | --- | --- | --- | --- | --- |
| G-1185 | `parser_limits` (`Limits`, `check_*`, `read_bounded`) | ok | Sim (`PARSER_LIMITS.md`) | Sim (`test_parser_limits`) | ok | Reaproveitado, não duplicado; sem alteração |
| G-1186 | `make_fuzz_cases`, `fuzz_payload`, `fuzz_parsers` | ok | ID **faltava nas docstrings** | ok | ok — semente fixa, funções puras do chamador | IDs adicionados + guarda de metadados |
| G-1187 | `CrashRecord`, `CrashCorpus` | ok | ID **faltava na docstring** | ok | ok — bytes fornecidos, só em memória | ID adicionado |
| G-1188 | `sanitizer_plan` | ok | ID **faltava na docstring** | ok | ok — plano inerte, allowlist de flags | ID adicionado |
| G-1189 | `ci_assurance_plan`, `check_ci_config` | ok | ID **faltava na docstring** | ok | ok — nenhum job iniciado | ID adicionado |
| G-1190 | `STATIC_ANALYSIS_PLAN`, `check_ci_config` | ok | ID **faltava na docstring** | ok | ok — nenhuma ferramenta executada | ID adicionado |
| G-1191 | `build_tool_inventory`, `release_toolchain_report` | ok | Sim | ok | ok — `shutil.which`, sem subprocess | ID adicionado ao inventário |
| G-1192 | `tools/release_manifest.py` | ok | Sim (`RELEASE_MANIFEST.md`) | Sim (`test_release_manifest`) | ok | Reaproveitado, não duplicado |
| G-1193 | `ed25519_verify` (`release_manifest.py`) | ok | Sim | Sim | ok — só chave pública; assinatura é não-objetivo | Reaproveitado, não duplicado |
| G-1194 | `inspect_zipapp` | **corrigido** | ID **faltava na docstring**; texto ajustado | reforçado | **quebrado**: imports de rede não invalidavam o relatório | imports aninhados detectados e falha real |
| G-1195 | `check_install_paths`, `INSTALL_PATH_PROFILES` | ok | ID faltava; origem da sonda mal descrita | ok | ok — só temporário | Doc corrigida + ID |
| G-1196 | `upgrade_matrix` | ok | ID **faltava na docstring** | ok | ok — bancos temporários | ID adicionado |
| G-1197 | `extract_api_surface`, `compare_api_surfaces`, `api_compatibility_report` | **corrigido** | ID faltava; texto ajustado | reforçado | ok — AST puro | caminhos em string, `/`, veredito |
| G-1198 | `extract_routes`, `render_route_contracts`, `check_route_contracts` | **corrigido** | ID faltava; texto ajustado | reforçado | ok — não importa handlers | caminhos em string |
| G-1199 | `normalize_benchmark_report`, `compare_benchmark_snapshots` | **corrigido** | "lista" corrigido para mapa | reforçado | ok — só dados fornecidos | base zerada com regressão |
| G-1200 | `MemoryProfile`, `profile_limits`, `economy_for_ram` | **corrigido** | ID faltava; texto ajustado | reforçado | ok — perfis congelados e opt-in | RAM pequena aceita |

## Lacunas corrigidas

1. **G-1194 — imports de rede não reprovavam o zipapp.** `network_imports` era
   preenchido mas nunca entrava em `issues`; um arquivo com `import socket`
   passava com `ok=True`. Além disso, só eram vistos imports no nível do módulo,
   então `import ssl` dentro de uma função passava despercebido. Agora a varredura
   usa `ast.walk()` e qualquer import de rede gera uma issue e `ok=False`.
2. **G-1197/G-1198 — caminhos passados como `str` geravam resultado vazio.**
   Os exemplos publicados em `docs/W3_24C.md` chamam
   `extract_routes("garbage_intel/api.py")` e `api_compatibility_report("api_v1.py",
   ...)`. Como `str` era sempre interpretado como código-fonte literal, a
   extração devolvia zero rotas/símbolos e o relatório de compatibilidade dava
   um falso "compatível". Novo auxiliar `_source_text()`: uma string curta de
   uma linha que nomeia um arquivo existente é lida como caminho; qualquer
   outra string continua sendo código literal. Com `Path`, a API real passa a
   produzir 190 rotas e 200 símbolos também via string.
3. **G-1197 — mudança posicional-only invisível.** `_signature()` omitia o
   separador `/`, então `def f(a, /, b=1)` e `def f(a, b=1)` tinham a mesma
   impressão digital e a mudança (que é breaking) não era relatada. O `/` passa
   a fazer parte da assinatura extraída.
4. **G-1197 — veredito de `patch` com adição.** Uma adição em `patch` era
   rejeitada com `verdict="requires-major-bump"`; agora a adição pura informa
   `requires-minor-bump`, enquanto remoções/mudanças continuam exigindo `major`.
5. **G-1199 — baseline zerado escondia regressão.** `median_seconds=0` ou
   `peak_bytes=0` no snapshot base produzia delta zero, então qualquer medição
   positiva atual era classificada como estável. Agora a entrada é marcada como
   regressão, com o motivo em `reasons` (`no usable baseline time` /
   `no usable baseline peak`); ambas zeradas continuam estáveis.
6. **G-1200 — RAM pequena rejeitada.** `economy_for_ram()` exigia no mínimo
   128 MB e lançava `ValueError` para valores como 64 MB — exatamente o caso em
   que o perfil econômico é necessário. Qualquer valor positivo é aceito; zero
   e negativos continuam inválidos.
7. **Documentação por ID.** Adicionados os IDs às docstrings das funções
   públicas de G-1186..G-1200 e corrigidas duas afirmações de `docs/W3_24C.md`:
   o snapshot é um *mapa* (não uma lista) e a sonda de `check_install_paths()` é
   gerada pela própria função (não pelo teste). Um teste de metadados guarda os
   13 IDs implementados e os 3 reaproveitados/pulados.
8. **Guarda de não-objetivos.** Teste AST verifica que o módulo não importa
   `socket`, `ssl`, `http`, `urllib`, `requests`, `httpx`, `aiohttp`,
   `subprocess`, `ftplib` ou `smtplib`.

Nenhuma assinatura pública de parser, limite de constante, `api.py`, `web/`,
`db.py` ou teste de outro módulo foi alterado. G-1185, G-1192 e G-1193
continuam implementados apenas em `parser_limits.py` e `tools/release_manifest.py`.

## Testes

Somente o módulo afetado foi executado (com `TMPDIR` apontado para diretório com
espaço em disco, necessário porque `/tmp` estava saturado e o teste de
`upgrade_matrix()` usa `tempfile`):

```
TMPDIR=<worktree>/.tmp-tests python3 -m unittest tests.test_w3_24c -v
→ Ran 41 tests — OK
```

Os 10 testes de regressão adicionados em `GapClosureTests` cobrem cada lacuna
com dados sintéticos, sem soquete, processo, download ou banco de aplicação.
Nenhum documento proibido (README/TESTING/ARCHITECTURE/API_REFERENCE/ROADMAP/
DATABASE_SCHEMA/INSTALLATION/PLANO_OSINT/DEVELOPMENT_STATUS) foi editado.
