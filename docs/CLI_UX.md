# CLI: usabilidade e contrato de saída

`garbage_intel/cli.py` é a interface de linha de comando local do ledger de
evidências. `python -m garbage_intel` executa a mesma CLI, com os mesmos códigos
de saída. Nenhuma dependência externa é necessária.

## Contrato de saída

- **Sucesso:** `0`. A maioria dos comandos imprime um único documento JSON no
  `stdout` (indentado, UTF-8).
- **Falha:** `2`. A mensagem vai para o `stderr` como `garbage: <mensagem>`,
  seguida de `hint: <sugestão>` quando há uma ação óbvia. Erros de argumentos
  do `argparse` também terminam com `2`.
- **`doctor`:** imprime JSON e retorna `2` se alguma verificação de
  compatibilidade falhar (equivalente ao comportamento anterior).
- **`--json`:** aceito antes ou depois de qualquer subcomando (inclusive
  aninhados). Mantém o JSON dos comandos já estruturados e, além disso:
  - `report --format csv|html` passa a imprimir um envelope
    `{"format": ..., "report": "<texto renderizado>"}` em vez de texto puro;
  - `report --format json` passa a imprimir
    `{"format": "json", "report": { ...relatório... }}`;
  - `serve` e `app` imprimem um aviso `{"command": ..., "status": "starting"}`
    antes de bloquear/abrir a janela;
  - erros viram um objeto JSON no `stderr`:
    `{"error": {"message": ..., "hint": ..., "code": ...}, "command": ...}`.
    O `code` aparece quando a exceção deriva de `garbage_intel.errors.AppError`.

Sem `--json`, o comportamento de saída permanece o de antes, inclusive a
renderização bruta de CSV/HTML e o prefixo `garbage:` nos erros.

## Aliases

Os nomes canônicos continuam funcionando. Aliases curtos foram adicionados para
os comandos mais usados; o `dest` do `argparse` continua sendo o nome canônico,
então a saída não muda.

| Comando canônico | Aliases |
| --- | --- |
| `init` | `i` |
| `doctor` | `doc` |
| `investigation` | `inv`, `case` |
| `investigation create` | `new` |
| `investigation list` | `ls` |
| `investigation show` | `get` |
| `investigation timeline` | `tl` |
| `investigation set-status` | `status` |
| `observation` | `obs` |
| `observation add` | `new`, `log` |
| `report` | `rep` |
| `backup` | `bk` |
| `import` | `imp` |
| `intel` | `ti` |
| `intel kev refresh` | `update` |
| `intel kev status` | `show` |
| `intel kev list` | `ls` |
| `forensics` | `fx` |
| `forensics hash-file` | `hash` |
| `forensics document-metadata` | `metadata` |
| `serve` | `web` |
| `app` | `desktop` |

Exemplo equivalente:

```sh
garbage investigation create --name 'Caso 001'
garbage inv new --name 'Caso 001'
```

## Ajuda por comando

`garbage --help` lista exemplos e os aliases. Cada comando tem descrição,
exemplos e ajuda própria para todas as opções:

```sh
garbage --help
garbage investigation --help
garbage observation add --help
garbage forensics --help
garbage report --help
```

`--help` termina com `0`, como de costume.

## Validação antes de abrir o banco

`validate_args()` roda imediatamente após o parsing e antes de `initialize()`.
Isso evita criar um arquivo SQLite quando a chamada já é inválida. São
validados:

- `--database`: precisa ser um caminho de arquivo (não diretório nem symlink
  quebrado);
- `--port` de `serve`/`app`: inteiro entre `0` e `65535`;
- `intel kev list --limit`: inteiro entre `1` e `100`;
- `--investigation-id`, `--name`, `--title`, `--content` e
  `--source-reference`: valores não vazios;
- `--observed-at`: ISO 8601 com timezone, usando o mesmo normalizador do
  armazenamento;
- `--path` em `forensics`: arquivo local regular existente (symlinks não são
  seguidos);
- `--input` em `import`: arquivo regular existente;
- `--output` em `backup`/`report` e o destino de `backup`: caminho novo, cujo
  diretório-pai existe (arquivos existentes nunca são sobrescritos).

Comandos que não usam banco (`doctor`, `forensics document-metadata`) não são
afetados pela validação de `--database`. `backup` valida o arquivo de origem na
camada de armazenamento, como antes.

## Mensagens de erro acionáveis

A mensagem original é preservada para compatibilidade; a linha `hint:` sugere o
próximo passo.

| Erro | Sugestão |
| --- | --- |
| `investigation not found` | `garbage investigation list` |
| `investigation is closed` | reabrir com `investigation set-status ... --status open` |
| `timestamp must be ISO 8601` / sem timezone | exemplo `2025-03-01T10:00:00Z` |
| `port must be between 0 and 65535` | `garbage serve --port 8000` |
| `limit must be between 1 and 100` | `garbage intel kev list --limit 25` |
| `no CISA KEV cache` | `garbage intel kev refresh` |
| `output already exists` / `backup destination already exists` | escolher outro `--output` |
| arquivo inválido ou grande demais | `garbage backup --output archive.json` (máx. 10 MiB) |
| `source database must be an existing regular file` | `garbage init` antes |
| valor obrigatório vazio | consultar `garbage <comando> --help` |
| escolha inválida | consultar `garbage --help` |

As mensagens passam por `sanitize_log`, então nunca incluem credenciais ou
quebras de linha extras.

## Compatibilidade e não-objetivos

- Comandos, opções, formatos de saída e códigos de saída existentes não mudaram.
- Nenhum acesso à rede foi adicionado: apenas `intel kev refresh` continua
  fazendo uma requisição explícita.
- Nenhuma persistência nova é criada por comandos somente-leitura.
- Nenhuma dependência fora da biblioteca padrão foi introduzida.
