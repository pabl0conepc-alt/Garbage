# Validador Sigma local (`garbage_intel/sigma_validator.py`)

Cobre os itens **G-0851** (validador com versão declarada), **G-0852** (regras de
repositório local fixado em commit/hash) e **G-0853** (histórico de alterações
entre revisões) da área 18 do catálogo. É um módulo novo e independente:
`garbage_intel/modules/sigma.py` (catálogo SigmaHQ com `refresh`) não é alterado
nem chamado.

**Limite de ambiente:** sem rede, sem clonar repositórios, sem baixar regras e
sem dependências externas (em especial, sem PyYAML). Nada é verificado contra
um repositório remoto: a fixação e o histórico são declarações do operador.

## API

Todas as funções retornam dicionários; erros de entrada (tipo inválido, caminho
ausente, commit/hash malformado) levantam `SigmaValidatorError`, `SigmaPinError`
ou `SigmaHistoryError`.

### `validate_rule(data, spec_version=None)`

Valida os campos obrigatórios `title`, `id`, `status`, `logsource`, `detection` e
`condition` (este último lido de `detection.condition`, conforme a especificação
Sigma). `detection` deve conter ao menos um identificador nomeado além de
`condition`/`timeframe`, e toda condição deve referenciar apenas esses
identificadores.

`data` aceita:

- `dict` (forma recomendada);
- texto JSON de um objeto;
- um **subconjunto** de YAML: mapeamentos por indentação, listas de escalares,
  escalares simples/citados e blocos `|`/`>`.

Fora desse subconjunto: âncoras, coleções de fluxo (`{...}`, `[...]` em YAML),
listas de mapeamentos e documentos múltiplos. Para regras completas, converta
para `dict`/JSON antes de chamar a função.

`spec_version` pode ser informado no argumento ou no campo `spec_version` da
regra. Se ambos existirem e divergirem, é erro. Se nenhum existir, assume-se
`2.0` com aviso. Versões diferentes de `2.0` geram aviso (os campos básicos
ainda são validados). `id` fora do formato UUID e `status` fora de
`stable/test/experimental/deprecated/unsupported` geram avisos, não erros.

Retorno:

```python
{
    "valid": True | False,
    "errors": [...],            # mensagens lexicograficamente estáveis
    "warnings": [...],
    "spec_version": "2.0",      # declarada, solicitada ou padrão
    "declared_spec_version": "2.0" | None,
    "spec_version_source": "rule" | "argument" | "default",
    "fields": {"title": ..., "id": ..., "status": ..., "logsource": {...}},
    "identifiers": [...],       # seleções nomeadas em detection
    "conditions": [{"expression": ..., "valid": ..., "tokens": [...],
                    "identifiers": [...], "errors": [...]}],
}
```

Exemplo mínimo:

```python
from garbage_intel.sigma_validator import validate_rule

rule = {
    "title": "Execução suspeita",
    "id": "11111111-2222-3333-4444-555555555555",
    "status": "test",
    "spec_version": "2.0",
    "logsource": {"product": "windows", "category": "process_creation"},
    "detection": {
        "selection": {"Image|endswith": "\\cmd.exe"},
        "condition": "selection and not filter",
        "filter": {"User": "SYSTEM"},
    },
}
report = validate_rule(rule)
assert report["valid"]
```

### `parse_condition(expression)`

Valida a gramática básica: identificadores, `AND`, `OR`, `NOT` e parênteses.
Palavras-chave são case-insensitive; identificadores são case-sensitive.
Expressões como `selection and not filter`, `(a or b) and c` e `not not a` são
aceitas. Não são suportadas agregações (`1 of them`, `all of selection*`),
curingas, comparações de campo ou pipes — esses caracteres/termos são
reportados como erro, não interpretados.

Retorno:

```python
{
    "valid": True | False,
    "expression": "...",
    "tokens": [{"type": "IDENT" | "AND" | "OR" | "NOT" | "LPAREN" | "RPAREN",
                "value": "...", "position": 0}],
    "identifiers": [...],
    "ast": {"type": "and", "left": ..., "right": ...} | None,
    "errors": [...],
}
```

### `pin_ruleset(path, commit, hash, *, registry=None)`

Registra localmente a fixação declarada de um diretório/arquivo de regras.
`commit` deve ter 7 a 40 caracteres hexadecimais; `hash` deve ter 32 a 128
caracteres hexadecimais, opcionalmente prefixado por `sha256:`. O caminho deve
existir localmente e não pode ser link simbólico.

O registro é gravado em `.garbage/sigma_validator/pins.json` (ou em `registry`,
se informado), indexado pelo caminho absoluto. Um pin existente é substituído e
o registro anterior aparece em `previous`. **Não há verificação do commit nem
do hash**: o operador é responsável pela declaração; o módulo nunca consulta um
repositório remoto.

Retorno:

```python
{
    "path": "/caminho/absoluto/da/pasta",
    "commit": "abc1234",
    "hash": "sha256:...",
    "registry": "/cwd/.garbage/sigma_validator/pins.json",
    "previous": {...} | None,
    "pinned": True,
}
```

Formato do arquivo de registro:

```json
{
  "version": 1,
  "pins": {
    "/caminho/absoluto/da/pasta": {
      "path": "/caminho/absoluto/da/pasta",
      "commit": "abc1234",
      "hash": "sha256:...",
      "pinned_at": "2026-11-29T12:00:00Z"
    }
  }
}
```

### `rule_history(path, *, max_bytes=2097152)`

Lê arquivos locais versionáveis fornecidos pelo operador. `path` pode ser um
único arquivo `.json`, `.jsonl`, `.md` ou `.txt`, ou um diretório (neste caso,
esses arquivos são lidos em ordem de nome; ocultos são ignorados). Arquivos
acima de `max_bytes` são ignorados com aviso em `errors`.

Formatos aceitos:

- **JSON**: lista de objetos, ou objeto com `revisions`/`history`/`entries`/
  `changes` (lista), ou um objeto único de revisão. Cada objeto usa
  `revision` (ou `commit`/`rev`), `date`, `rule_id` (ou `id`/`rule`), `action`,
  `message` e `changes`/`diff`.
- **JSONL**: um objeto por linha, com as mesmas chaves; linhas inválidas são
  relatadas em `errors` e ignoradas.
- **Texto/Markdown**: linhas `revision <id> [<date>]` definem a revisão atual e
  linhas `rule <id> <action>: <message>` registram alterações. Ações aceitas:
  `added`, `modified`, `removed` (e apelidos como `created`, `updated`,
  `deleted`).

`transitions` resume as diferenças entre revisões consecutivas, na ordem em
que as revisões aparecem nos arquivos:

```python
{
    "path": "...",
    "sources": ["history.jsonl"],
    "count": 3,
    "entries": [{"revision": ..., "date": ..., "rule_id": ..., "action": ...,
                 "message": ..., "changes": ..., "source": ..., "order": 0}],
    "revisions": [{"revision": ..., "date": ..., "count": ...,
                   "rules": [...], "actions": [...]}],
    "transitions": [{"from": "abc1234", "to": "def5678",
                     "added": [...], "modified": [...], "removed": [...],
                     "entry_count": 2}],
    "errors": [],
}
```

## Testes

```bash
python3 -m unittest tests.test_sigma_validator -v
```

Os testes são sintéticos, usam diretórios temporários e não acessam rede nem o
banco de dados do projeto.
