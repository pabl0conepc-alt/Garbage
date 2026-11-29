# Cobertura de testes: módulos novos (wave 2)

Este documento registra a ampliação de cobertura feita no branch
`orchestration/wave2-test-coverage`. Nenhum código de produção foi alterado e
nenhum dos documentos protegidos (`TESTING`, `ARCHITECTURE`, `API_REFERENCE`,
`ROADMAP`, `DATABASE_SCHEMA`, `INSTALLATION`, `PLANO_OSINT`) foi editado.

## 1. Critério de seleção

Os módulos novos de `garbage_intel/` foram triados por **risco × cobertura
existente**. Foram escolhidos os 5 com maior risco relativo, todos do lote de
módulos adicionados recentemente:

| Módulo | Risco principal | Cobertura anterior | Novo arquivo | Testes |
| --- | --- | --- | --- | --- |
| `linux_artifacts.py` | Parsers binários de dados não confiáveis (utmp/lastlog) e reconstrução de boot | 830 linhas, 9 testes | `tests/test_edge_linux_artifacts.py` | 11 |
| `vuln_import.py` | Importadores de scanners com scrub de credenciais e redirecionamento de tipo | 652 linhas, 8 testes | `tests/test_edge_vuln_import.py` | 13 |
| `hunt_notebook.py` | Integridade da cadeia replay/dataset (digest + JSON persistido) | 335 linhas, 9 testes | `tests/test_edge_hunt_notebook.py` | 12 |
| `deletion_audit.py` | Provas de exclusão verificáveis (hash chain + verificação contra o banco) | 427 linhas, 4 testes | `tests/test_edge_deletion_audit.py` | 7 |
| `fixture_audit.py` | Porta de privacidade para fixtures versionadas (documentos e credenciais) | 117 linhas, 5 testes | `tests/test_edge_fixture_audit.py` | 13 |

Os testes são aditivos: os arquivos `test_*.py` existentes não foram
modificados. Cada novo arquivo usa `unittest` e apenas a biblioteca padrão, com
arquivos temporários e nenhum acesso à rede.

## 2. Casos de borda e erro adicionados

### `linux_artifacts`
- Timestamp fora do intervalo de `datetime` (sem representação) e epoch
  negativo; segundos negativos em `lastlog` permanecem sem timestamp.
- `max_entries` / `max_records` com aviso único; blocos vazios; fallback de
  `_SOURCE_REALTIME_TIMESTAMP`; escapes octal/hex e escapes desconhecidos.
- ABI não padrão via `record_size`, tamanho zero/negativo, fragmento de cauda,
  entradas `bytearray`/`memoryview` e recusa de texto/`Path`.
- `lastlog` com UID negativo, dados curtos, bytes extras, `include_never` e
  limite de registros.
- `reconstruct_boots`: janelas negativas, tolerância de cauda após o último
  evento do journal, mudanças de runlevel/relógio, enriquecimento de usuário
  por tty e registros fora de janela (`source="unmatched"`).

### `vuln_import`
- Formatos de segredo: JWT, tokens de nuvem (`AKIA`, `ASIA`, `ghp_`, `gho_`,
  `xoxb-`, `sk-`), userinfo em URL, parâmetros de query, tags XML e atribuições
  com aspas; idem-potência da redação e limites de comprimento mínimo.
- Valores não escalares rejeitados; aliases de severidade e valores fora de
  escala (`10.1`, `-1`, `NaN`, `True`, nível Nessus `5`).
- API de mapeamento de `Finding`, URLs com credenciais e porta inválida.
- SARIF: fallback de `defaultConfiguration.level`, `ruleIndex` fora de faixa,
  `logicalLocations`, BOM e estruturas inválidas, limite global entre runs.
- XML: namespaces, faixas de portas, fallback por CVSS, `ReportHost` aninhado,
  sufixo de protocolo e descarte de `Policy`/`HostProperties`.
- Dispatch: formato desconhecido, objeto não reconhecido, array JSON de nível
  superior e pass-through de `Finding`.

### `hunt_notebook`
- Hash de arquivo maior que um chunk e propagação de arquivo ausente; mudança
  de conteúdo invalida o digest da query.
- Entradas de dataset mistas (`HuntFile`, dict, `Path`) e rejeição de hash,
  tamanho, caminho e campos de query inválidos.
- `from_json`: bytes UTF-8 válidos/inválidos, payload não-dicionário, versão
  diferente, listas malformadas, campos obrigatórios ausentes e conclusão
  longa; `to_json` com versão e chaves estáveis.
- Replay: resultado não serializável, erro longo limitado a `MAX_ERROR` e
  resultado aninhado com Unicode preservado após rodapé JSON.

### `deletion_audit`
- Verificador: tipos de todos os campos de nível superior e de artefatos,
  timestamps ingênuos/inválidos, cadeia de provas, chaves com aridade errada,
  contagens inválidas e resumo divergente (com `digest` recalculado para
  alcançar as validações internas).
- Relatório vazio e verificação após exclusão do caso (snapshot de evidência
  só vale com o caso presente); evidência adicionada depois invalida o report.
- Cache compartilhado com uma execução global (`investigation_id IS NULL`)
  não é purgado; truncamento de chaves com `MAX_KEYS` patchado continua
  verificável.
- Validação de timestamps (com fuso), ator e identificador do caso.

### `fixture_audit`
- Dígitos Unicode e pontuação em CPF/CNPJ, comprimentos incorretos e máscaras
  de dígitos repetidos.
- Todos os prefixos de credenciais no comprimento mínimo e quase-acertos
  abaixo dele; rótulos sensíveis a capitalização e múltiplos em uma linha.
- Valores sintéticos ignorados versus valores realistas detectados.
- Gzip bomba (limite após descompressão), gzip truncado com CRC corrompido,
  arquivo grande esparso e caminho inexistente.
- Varredura recursiva ordenada e saída vazia de `format_findings`.

### Comportamentos existentes documentados (sem alteração de produção)
- `fixture_audit._read_text` captura `OSError`/`EOFError`, mas um fluxo
  deflate corrompido propaga `zlib.error`; o teste registra esse comportamento.
- `linux_artifacts.parse_lastlog` mantém registros com segundos negativos
  (valor é truthy), embora não consiga gerar timestamp para eles.
- `vuln_import._safe_target` devolve o texto já redacionado quando o
  placeholder `[REDACTED]` entre colchetes faz `urlsplit` falhar; por isso
  query/fragmento podem permanecer no alvo (sem credenciais).

## 3. Como executar somente estes testes

A partir da raiz do worktree:

```bash
python3 -m unittest \
  tests.test_edge_fixture_audit \
  tests.test_edge_linux_artifacts \
  tests.test_edge_hunt_notebook \
  tests.test_edge_vuln_import \
  tests.test_edge_deletion_audit
```

Resultado em 2026-11-29: **56 testes, OK** (1,5 s neste host), sem skips.
Não foi executada a suíte completa: o escopo desta tarefa era somente os
testes adicionados.
