# SARIF e regiões de código (`garbage_intel/sarif_code.py`)

Módulo **stdlib**, sem rede e sem gravação em disco. Cobre as áreas do catálogo
G-0701 (SARIF de analisadores estáticos com validação da versão), G-0702
(exibir regiões de código associadas a findings) e G-0703 (mapear CWE para
descrições/categorias locais). Não é um importador de vulnerabilidades: só
lida com o envelope SARIF, trechos de arquivos locais e rótulos de fraqueza.

## `validate_sarif(data)`

Valida o documento e devolve um resumo normalizado. Lança `ValidationError`
para qualquer entrada inválida.

Regras:

- `data` deve ser um objeto JSON;
- `version` deve ser uma das versões suportadas: `2.0.0`, `2.1.0`
  (`SUPPORTED_VERSIONS`);
- `runs` deve ser uma lista não vazia;
- cada `runs[i]` deve ter `tool.driver.name` como string não vazia;
- `runs[i].results` deve ser uma lista (pode estar vazia — uma varredura
  limpa é válida);
- cada resultado deve ser um objeto; `ruleId` e `level`, quando presentes,
  devem ser strings; `message`, quando presente, deve ser um objeto com
  `text` opcional do tipo string.

Retorno:

```python
{
    "version": "2.1.0",
    "runs": [
        {"tool": "ESLint", "results": [
            {"rule_id": "no-eval", "level": "error", "message": "..."}
        ]}
    ],
    "run_count": 1,
    "result_count": 1,
}
```

Campos ausentes em um resultado viram `""` (`rule_id`, `message`) ou
`"warning"` (`level`). Chaves extras são ignoradas.

## `extract_regions(data, source_root, *, ...)`

Percorre `runs[].results[].locations[].physicalLocation` e devolve trechos
limitados dos arquivos locais referenciados por `artifactLocation.uri`.
Nenhum arquivo é modificado: a abertura é sempre somente leitura.

Por cada região, o trecho vem do arquivo local quando ele é legível
(`source = "file"`); se o arquivo não existir ou estiver fora da raiz, usa o
`region.snippet.text` embutido no SARIF (`source = "sarif"`). Sem arquivo e sem
snippet, a região é ignorada.

Cada entrada contém:

| Chave | Conteúdo |
| --- | --- |
| `uri` | URI original do `artifactLocation` |
| `path` | caminho relativo à raiz (`""` quando só há snippet) |
| `rule_id` | identificador da regra |
| `start_line`, `end_line`, `start_column`, `end_column` | números 1-based ou `None` |
| `lines` | lista de `{"number", "text", "truncated"}` (vazia para snippet) |
| `text` | linhas unidas por `\n`, ou o snippet |
| `source` | `"file"` ou `"sarif"` |
| `truncated` | `True` se linhas/caracteres foram cortados |

Limites por parâmetro (valores padrão): `max_regions=100`, `max_lines=20`,
`max_line_chars=200`, `max_snippet_chars=2000`, `max_file_bytes=2_000_000`.
Arquivos maiores que `max_file_bytes` e diretórios são ignorados.

### Segurança de caminho

`_local_path` rejeita, antes de qualquer leitura:

- esquemas remotos (`http:`, `https:`, `note:`, ...) — apenas `file:` e URIs
  relativas seguem;
- autoridade `file://` diferente de `localhost`/vazia;
- `..` em qualquer posição, inclusive codificado (`%2e%2e`, dupla codificação);
- barras invertidas e unidades do Windows (`C:`), UNC (`//servidor/...`) e NUL;
- caminhos absolutos fora da raiz, e symlinks que resolvam para fora dela.

A checagem final usa `Path.resolve()` + `os.path.commonpath()` contra
`source_root` resolvido, então um `file:///etc/passwd` ou um link simbólico
para fora da raiz nunca é lido. `source_root` precisa ser um diretório
existente, senão há `ValidationError`.

## `map_cwe(ids)`

Resolve identificadores CWE com um catálogo local (`CWE_CATALOG`, ~60
entradas cobrindo OWASP Top 10 e achados comuns de analisadores estáticos).
Aceita um identificador único (`"CWE-79"`, `79`) ou um iterável. Entradas como
`"cwe-0079: XSS"` são normalizadas; duplicatas e valores não reconhecidos
(inclusive `CVE-...`) são ignorados.

```python
map_cwe(["CWE-79", "cwe-89", 502, "CWE-999999"])
# [{"id": "CWE-79", "number": 79, "description": "...", "category": "Injection", "known": True}, ...]
# CWE-999999 -> known=False, category="Unmapped", description="Unknown CWE identifier"
```

A ordem de entrada é preservada. Nenhuma consulta externa é feita; o catálogo
pode ser estendido localmente adicionando entradas a `CWE_CATALOG`.

## Testes

```bash
python3 -m unittest discover -s tests -p 'test_sarif_code.py' -v
```
